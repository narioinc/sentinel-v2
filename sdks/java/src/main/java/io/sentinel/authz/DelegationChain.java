package io.sentinel.authz;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;

/**
 * Cryptographically signed Agent-to-Agent delegation chain helper for Sentinel Agent Mesh.
 * Zero external JSON dependencies (pure Java 21 + javax.crypto).
 * Enforces strict scope attenuation, hop depth limits, and cycle detection across agent hops.
 */
public final class DelegationChain {
    public static final String HEADER_NAME = "X-Sentinel-Delegation";

    public record Payload(
        String rootPrincipal,
        String originRole,
        String tenantId,
        String workflowId,
        int delegationDepth,
        int maxDepth,
        List<String> agentChain,
        List<String> allowedScopes,
        boolean hitlApproved,
        long expiresAtUnix
    ) {}

    public static final class DelegationException extends RuntimeException {
        public DelegationException(String message) { super(message); }
    }

    private final Payload payload;

    public DelegationChain(Payload payload) {
        this.payload = payload;
    }

    public Payload payload() {
        return payload;
    }

    public static DelegationChain start(
        String rootPrincipal,
        String originRole,
        String tenantId,
        String workflowId,
        List<String> allowedScopes,
        int maxDepth,
        long ttlSeconds,
        boolean hitlApproved
    ) {
        if (rootPrincipal == null || rootPrincipal.isBlank()) {
            throw new DelegationException("rootPrincipal is required");
        }
        if (maxDepth < 1) {
            throw new DelegationException("maxDepth must be >= 1");
        }
        List<String> scopes = (allowedScopes == null || allowedScopes.isEmpty())
            ? List.of("order_work", "get_update", "check_completion", "invoke_tool")
            : new ArrayList<>(new LinkedHashSet<>(allowedScopes));

        long expiresAt = Instant.now().getEpochSecond() + Math.max(30, ttlSeconds);
        return new DelegationChain(new Payload(
            rootPrincipal.trim(),
            originRole == null ? "" : originRole.trim(),
            tenantId == null ? "" : tenantId.trim(),
            workflowId == null ? "" : workflowId.trim(),
            0,
            maxDepth,
            List.of(),
            Collections.unmodifiableList(scopes),
            hitlApproved,
            expiresAt
        ));
    }

    public DelegationChain nextHop(String callingAgentId, List<String> attenuateScopes, Boolean hitlApproved) {
        if (callingAgentId == null || callingAgentId.isBlank()) {
            throw new DelegationException("callingAgentId is required");
        }
        String agent = callingAgentId.trim();
        if (payload.agentChain().contains(agent)) {
            throw new DelegationException("Agent invocation loop detected: '" + agent + "' already exists in agent_chain");
        }
        int nextDepth = payload.delegationDepth() + 1;
        if (nextDepth > payload.maxDepth()) {
            throw new DelegationException("Delegation depth " + nextDepth + " exceeds max_depth " + payload.maxDepth());
        }

        List<String> nextScopes;
        if (attenuateScopes != null) {
            Set<String> req = new HashSet<>(attenuateScopes);
            nextScopes = payload.allowedScopes().stream().filter(req::contains).toList();
        } else {
            nextScopes = List.copyOf(payload.allowedScopes());
        }

        List<String> nextChain = new ArrayList<>(payload.agentChain());
        nextChain.add(agent);

        boolean nextHitl = hitlApproved == null ? payload.hitlApproved() : (payload.hitlApproved() || hitlApproved);
        return new DelegationChain(new Payload(
            payload.rootPrincipal(),
            payload.originRole(),
            payload.tenantId(),
            payload.workflowId(),
            nextDepth,
            payload.maxDepth(),
            Collections.unmodifiableList(nextChain),
            Collections.unmodifiableList(nextScopes),
            nextHitl,
            payload.expiresAtUnix()
        ));
    }

    public String sign(String secret) {
        String json = toJson(payload);
        String payloadB64 = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(json.getBytes(StandardCharsets.UTF_8));
        byte[] sig = hmacSha256(secret.getBytes(StandardCharsets.UTF_8), payloadB64);
        String sigB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(sig);
        return payloadB64 + "." + sigB64;
    }

    public Map<String, String> toHeaders(String secret) {
        return Map.of(HEADER_NAME, sign(secret));
    }

    public static DelegationChain verify(String token, String secret) {
        return verify(token, secret, Instant.now().getEpochSecond());
    }

    public static DelegationChain verify(String token, String secret, long nowUnix) {
        if (token == null || token.isBlank()) {
            throw new DelegationException("Malformed X-Sentinel-Delegation token");
        }
        String[] parts = token.trim().split("\\.");
        if (parts.length != 2) {
            throw new DelegationException("Malformed X-Sentinel-Delegation token");
        }

        byte[] providedSig;
        try {
            providedSig = Base64.getUrlDecoder().decode(parts[1]);
        } catch (Exception e) {
            throw new DelegationException("Malformed delegation signature");
        }

        byte[] expectedSig = hmacSha256(secret.getBytes(StandardCharsets.UTF_8), parts[0]);
        if (!MessageDigest.isEqual(providedSig, expectedSig)) {
            throw new DelegationException("Invalid X-Sentinel-Delegation HMAC-SHA256 signature");
        }

        Payload parsed;
        try {
            String json = new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8);
            parsed = fromJson(json);
        } catch (Exception e) {
            throw new DelegationException("Malformed delegation payload JSON: " + e.getMessage());
        }

        if (parsed.expiresAtUnix() > 0 && nowUnix > parsed.expiresAtUnix()) {
            throw new DelegationException("X-Sentinel-Delegation token has expired");
        }
        if (parsed.delegationDepth() > parsed.maxDepth()) {
            throw new DelegationException("Delegation depth " + parsed.delegationDepth() + " exceeds max_depth " + parsed.maxDepth());
        }
        DelegationChain verified = new DelegationChain(parsed);
        recordActiveOtelSpan("verify", parsed);
        return verified;
    }

    public static DelegationChain fromHeaders(Map<String, String> headers, String secret) {
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            if (HEADER_NAME.equalsIgnoreCase(entry.getKey()) && entry.getValue() != null) {
                return verify(entry.getValue(), secret);
            }
        }
        throw new DelegationException("Missing " + HEADER_NAME + " header");
    }

    /**
     * Attaches Sentinel Agent Mesh delegation attributes to a {@link SentinelTelemetry.SpanHandle}
     * (zero-cost no-op when span is null).
     */
    public void attachToSpan(SentinelTelemetry.SpanHandle span) {
        if (span == null) return;
        span.setAttribute("sentinel.delegation.depth", payload.delegationDepth());
        span.setAttribute("sentinel.delegation.max_depth", payload.maxDepth());
        span.setAttribute("sentinel.delegation.root_principal", payload.rootPrincipal());
        span.setAttribute("sentinel.delegation.workflow_id", payload.workflowId());
        span.setAttribute("sentinel.delegation.tenant_id", payload.tenantId());
        span.setAttribute("sentinel.delegation.hitl_approved", payload.hitlApproved());
    }

    private static void recordActiveOtelSpan(String operation, Payload p) {
        try {
            Class<?> spanCls = Class.forName("io.opentelemetry.api.trace.Span");
            Object current = spanCls.getMethod("current").invoke(null);
            if (current == null) return;
            boolean recording = (Boolean) spanCls.getMethod("isRecording").invoke(current);
            if (!recording) return;
            var setStr = spanCls.getMethod("setAttribute", String.class, String.class);
            var setLong = spanCls.getMethod("setAttribute", String.class, long.class);
            var setBool = spanCls.getMethod("setAttribute", String.class, boolean.class);
            setStr.invoke(current, "sentinel.delegation.operation", operation);
            setLong.invoke(current, "sentinel.delegation.depth", (long) p.delegationDepth());
            setLong.invoke(current, "sentinel.delegation.max_depth", (long) p.maxDepth());
            setStr.invoke(current, "sentinel.delegation.root_principal", p.rootPrincipal());
            setStr.invoke(current, "sentinel.delegation.workflow_id", p.workflowId());
            setStr.invoke(current, "sentinel.delegation.tenant_id", p.tenantId());
            setBool.invoke(current, "sentinel.delegation.hitl_approved", p.hitlApproved());
        } catch (Throwable ignored) {
            // Optional OpenTelemetry API not present on classpath — zero-cost no-op
        }
    }

    public Map<String, Object> toSentinelContext(boolean delegationSigned) {
        recordActiveOtelSpan("to_sentinel_context", payload);
        Map<String, Object> ctx = new LinkedHashMap<>();
        ctx.put("workflow_id", payload.workflowId());
        ctx.put("delegation_depth", (long) payload.delegationDepth());
        ctx.put("origin_role", payload.originRole());
        ctx.put("hitl_approved", payload.hitlApproved());
        ctx.put("delegation_signed", delegationSigned);
        ctx.put("root_principal", payload.rootPrincipal());
        ctx.put("agent_chain", payload.agentChain());
        ctx.put("allowed_scopes", payload.allowedScopes());
        return ctx;
    }

    private static byte[] hmacSha256(byte[] secret, String payloadB64) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            return mac.doFinal(payloadB64.getBytes(StandardCharsets.US_ASCII));
        } catch (Exception e) {
            throw new DelegationException("HMAC-SHA256 failed: " + e.getMessage());
        }
    }

    private static String toJson(Payload p) {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        sb.append("\"root_principal\":").append(jsonStr(p.rootPrincipal())).append(",");
        sb.append("\"origin_role\":").append(jsonStr(p.originRole())).append(",");
        sb.append("\"tenant_id\":").append(jsonStr(p.tenantId())).append(",");
        sb.append("\"workflow_id\":").append(jsonStr(p.workflowId())).append(",");
        sb.append("\"delegation_depth\":").append(p.delegationDepth()).append(",");
        sb.append("\"max_depth\":").append(p.maxDepth()).append(",");
        sb.append("\"agent_chain\":").append(jsonArray(p.agentChain())).append(",");
        sb.append("\"allowed_scopes\":").append(jsonArray(p.allowedScopes())).append(",");
        sb.append("\"hitl_approved\":").append(p.hitlApproved()).append(",");
        sb.append("\"expires_at_unix\":").append(p.expiresAtUnix());
        sb.append("}");
        return sb.toString();
    }

    private static String jsonStr(String s) {
        if (s == null) return "\"\"";
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }

    private static String jsonArray(List<String> list) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append(jsonStr(list.get(i)));
        }
        return sb.append("]").toString();
    }

    private static Payload fromJson(String json) {
        Map<String, Object> map = new MiniJsonParser(json).parseObject();
        return new Payload(
            String.valueOf(map.getOrDefault("root_principal", "")),
            String.valueOf(map.getOrDefault("origin_role", "")),
            String.valueOf(map.getOrDefault("tenant_id", "")),
            String.valueOf(map.getOrDefault("workflow_id", "")),
            ((Number) map.getOrDefault("delegation_depth", 0)).intValue(),
            ((Number) map.getOrDefault("max_depth", 0)).intValue(),
            toStringList(map.get("agent_chain")),
            toStringList(map.get("allowed_scopes")),
            Boolean.TRUE.equals(map.get("hitl_approved")),
            ((Number) map.getOrDefault("expires_at_unix", 0L)).longValue()
        );
    }

    @SuppressWarnings("unchecked")
    private static List<String> toStringList(Object obj) {
        if (obj instanceof List<?> list) {
            List<String> out = new ArrayList<>(list.size());
            for (Object item : list) out.add(String.valueOf(item));
            return Collections.unmodifiableList(out);
        }
        return List.of();
    }

    private static final class MiniJsonParser {
        private final String s;
        private int pos = 0;

        MiniJsonParser(String s) { this.s = s; }

        Map<String, Object> parseObject() {
            skipWs();
            expect('{');
            Map<String, Object> map = new LinkedHashMap<>();
            skipWs();
            if (peek() == '}') { pos++; return map; }
            while (true) {
                skipWs();
                String key = parseString();
                skipWs();
                expect(':');
                skipWs();
                map.put(key, parseValue());
                skipWs();
                char c = peek();
                if (c == ',') { pos++; continue; }
                if (c == '}') { pos++; break; }
                throw new IllegalArgumentException("Expected ',' or '}' at " + pos);
            }
            return map;
        }

        Object parseValue() {
            skipWs();
            char c = peek();
            if (c == '"') return parseString();
            if (c == '[') return parseArray();
            if (c == 't') { pos += 4; return Boolean.TRUE; }
            if (c == 'f') { pos += 5; return Boolean.FALSE; }
            if (c == 'n') { pos += 4; return null; }
            int start = pos;
            if (c == '-') pos++;
            while (pos < s.length() && Character.isDigit(s.charAt(pos))) pos++;
            return Long.parseLong(s.substring(start, pos));
        }

        List<Object> parseArray() {
            expect('[');
            List<Object> list = new ArrayList<>();
            skipWs();
            if (peek() == ']') { pos++; return list; }
            while (true) {
                skipWs();
                list.add(parseValue());
                skipWs();
                char c = peek();
                if (c == ',') { pos++; continue; }
                if (c == ']') { pos++; break; }
                throw new IllegalArgumentException("Expected ',' or ']' at " + pos);
            }
            return list;
        }

        String parseString() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (pos < s.length()) {
                char c = s.charAt(pos++);
                if (c == '"') return sb.toString();
                if (c == '\\') {
                    char esc = s.charAt(pos++);
                    sb.append(esc);
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated string");
        }

        void skipWs() { while (pos < s.length() && Character.isWhitespace(s.charAt(pos))) pos++; }
        char peek() { return s.charAt(pos); }
        void expect(char c) { if (s.charAt(pos++) != c) throw new IllegalArgumentException("Expected " + c); }
    }
}
