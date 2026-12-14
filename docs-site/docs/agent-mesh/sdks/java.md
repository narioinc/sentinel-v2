---
id: java
title: Java 21 SDK — Agent Mesh Integration
sidebar_label: Java 21 (Spring Boot / HttpClient)
---

# Java 21 SDK: Sentinel Agent Mesh Integration

`io.sentinel.authz.DelegationChain` is implemented in **pure Java 21** (`javax.crypto.Mac`, `java.security.MessageDigest`, `java.util.Base64`) with **zero external JSON library dependencies** (includes a built-in minimal JSON codec), so it drops cleanly into Spring Boot, Quarkus, Micronaut, or standalone Java 21 services.

---

## 1. Maven Dependency

```xml
<dependency>
  <groupId>io.sentinel.authz</groupId>
  <artifactId>sentinel-sdk</artifactId>
  <version>2.0.0</version>
</dependency>
```

---

## 2. API Reference (`io.sentinel.authz`)

### Constants & Exceptions
- **`DelegationChain.HEADER_NAME = "X-Sentinel-Delegation"`**: Canonical HTTP header name.
- **`public static final class DelegationChain.DelegationException extends RuntimeException`**: Thrown fail-closed on invalid input, malformed tokens, failed constant-time `MessageDigest.isEqual` HMAC verification, expired tokens, cycles, or depth overflows.

### `public record DelegationChain.Payload`
Immutable Java 21 `record` holding all 10 verified delegation claims:
```java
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
```

### `public final class DelegationChain`

| Method | Signature | Description |
| :--- | :--- | :--- |
| **`payload()`** | `Payload payload()` | Returns the immutable `Payload` record. |
| **`DelegationChain.start(...)`** | `(String rootPrincipal, String originRole, String tenantId, String workflowId, List<String> allowedScopes, int maxDepth, long ttlSeconds, boolean hitlApproved)` → `DelegationChain` | Creates a Hop-0 chain, deduplicates scopes, validates `maxDepth >= 1`, and clamps `ttlSeconds >= 30`. |
| **`.nextHop(...)`** | `(String callingAgentId, List<String> attenuateScopes, Boolean hitlApproved)` → `DelegationChain` | Increments `delegationDepth`, appends `callingAgentId` to `agentChain`, and strictly intersects `allowedScopes` when `attenuateScopes != null`. Throws `DelegationException` on loop or depth overflow. |
| **`.sign(secret)`** | `(String secret)` → `String` | Encodes payload to UTF-8 JSON + `base64url` and signs with `HmacSHA256`. |
| **`.toHeaders(secret)`** | `(String secret)` → `Map<String, String>` | Returns an immutable map `Map.of("X-Sentinel-Delegation", sign(secret))`. |
| **`DelegationChain.verify(...)`** | `(String token, String secret)` / `(String token, String secret, long nowUnix)` → `DelegationChain` | Verifies HMAC-SHA256 in constant time (`MessageDigest.isEqual`), parses JSON, and checks expiry and `delegationDepth <= maxDepth`. |
| **`DelegationChain.fromHeaders(...)`** | `(Map<String, String> headers, String secret)` → `DelegationChain` | Case-insensitively finds `X-Sentinel-Delegation` and calls `verify(...)`. |
| **`.toSentinelContext(...)`** | `(boolean delegationSigned)` → `Map<String, Object>` | Returns a `LinkedHashMap` matching Sentinel Agent Mesh's Cedar `context` schema. |

---

## 3. Orchestrator Agent Example (Outbound `HttpClient`)

```java
import io.sentinel.authz.DelegationChain;                            // Line 1
import java.net.URI;                                                 // Line 2
import java.net.http.*;                                              // Line 3
import java.util.List;                                               // Line 4
import java.util.Map;                                                // Line 5

public class SupportOrchestrator {                                   // Line 7
    private static final String DELEGATION_SECRET = System.getenv("SENTINEL_DELEGATION_SECRET"); // Line 8
    private static final String AGENT_KEY = System.getenv("SENTINEL_AGENT_KEY"); // Line 9

    public static String dispatchResearchTask(                       // Line 11
        String userId, String role, String tenantId, String workflowId // Line 12
    ) throws Exception {
        DelegationChain root = DelegationChain.start(                // Line 14
            "User::" + userId,                                       // Line 15
            role,                                                    // Line 16
            tenantId,                                                // Line 17
            workflowId,                                              // Line 18
            List.of("order_work", "get_update", "invoke_tool"),      // Line 19
            3, 600, false                                            // Line 20
        );

        DelegationChain hop1 = root.nextHop(                         // Line 23
            "support-orchestrator",                                  // Line 24
            List.of("order_work", "get_update"),                     // Line 25
            null                                                     // Line 26
        );

        Map<String, String> delegationHeaders = hop1.toHeaders(DELEGATION_SECRET); // Line 29

        String body = """                                            // Line 31
            {"jsonrpc":"2.0","id":"req-1","method":"tasks/send","params":{"id":"task-100","sessionId":"%s","metadata":{"skill":"tasks_send"}}}
            """.formatted(workflowId);                               // Line 33

        HttpRequest.Builder reqBuilder = HttpRequest.newBuilder()    // Line 35
            .uri(URI.create("https://research-agent.internal/a2a"))  // Line 36
            .header("Content-Type", "application/json")              // Line 37
            .header("X-Sentinel-Agent-Key", AGENT_KEY)               // Line 38
            .header("X-Sentinel-Agent-Id", "support-orchestrator")   // Line 39
            .POST(HttpRequest.BodyPublishers.ofString(body));        // Line 40

        delegationHeaders.forEach(reqBuilder::header);               // Line 42

        return HttpClient.newHttpClient()                            // Line 44
            .send(reqBuilder.build(), HttpResponse.BodyHandlers.ofString()) // Line 45
            .body();                                                 // Line 46
    }
}
```

### Line-by-Line Explanation (Orchestrator)
- **Lines 8–9**: Reads the HMAC delegation secret and agent M2M API Key from environment variables.
- **Lines 14–21 (`DelegationChain.start`)**: Creates the Hop-0 root chain with `maxDepth = 3`, `ttlSeconds = 600`, and `hitlApproved = false`.
- **Lines 23–27 (`root.nextHop`)**: Advances to Hop 1, records `"support-orchestrator"`, narrows `allowedScopes` to `["order_work", "get_update"]`, and passes `null` for `hitlApproved` to preserve the parent chain's HITL flag.
- **Lines 29 & 42**: Signs the token and attaches `X-Sentinel-Delegation` onto the Java 21 `HttpRequest` alongside `X-Sentinel-Agent-Key` and `X-Sentinel-Agent-Id`.

---

## 4. Specialist Agent Example (Inbound Verification)

```java
import io.sentinel.authz.DelegationChain;                            // Line 1
import io.sentinel.authz.SentinelClient;                             // Line 2
import io.sentinel.authz.SentinelClientOptions;                      // Line 3
import java.util.Map;                                                // Line 4

public class ResearchAgentHandler {                                  // Line 6
    private final String delegationSecret = System.getenv("SENTINEL_DELEGATION_SECRET"); // Line 7
    private final SentinelClient sentinel = new SentinelClient(      // Line 8
        SentinelClientOptions.builder()                              // Line 9
            .baseUrl(System.getenv("SENTINEL_PDP_URL"))              // Line 10
            .appId("app_ai_mesh")                                    // Line 11
            .apiKey(System.getenv("SENTINEL_PROXY_API_KEY"))         // Line 12
            .build()                                                 // Line 13
    );

    public boolean authorizeIncomingCall(                            // Line 16
        Map<String, String> httpHeaders,                             // Line 17
        String callerAgent,                                          // Line 18
        String targetInterface                                       // Line 19
    ) {
        DelegationChain chain;                                       // Line 21
        try {                                                        // Line 22
            chain = DelegationChain.fromHeaders(httpHeaders, delegationSecret); // Line 23
        } catch (DelegationChain.DelegationException ex) {           // Line 24
            return false;                                            // Line 25
        }

        Map<String, Object> cedarContext = chain.toSentinelContext(true); // Line 28
        return sentinel.can(                                         // Line 29
            "Agent", callerAgent,                                    // Line 30
            "order_work",                                            // Line 31
            "AgentInterface", "research-agent/" + targetInterface,   // Line 32
            cedarContext                                             // Line 33
        );
    }
}
```

### Line-by-Line Explanation (Specialist)
- **Lines 8–14**: Builds a thread-safe `SentinelClient` targeting the Sentinel PDP.
- **Lines 21–26 (`DelegationChain.fromHeaders`)**: Verifies HMAC-SHA256 in constant time, checks expiration, and checks depth limits. Any `DelegationException` fails closed (`return false` → return HTTP `403` + JSON-RPC `-32003` to the caller).
- **Lines 28–34**: Converts the verified claims to a Cedar context map (`delegation_depth` as `Long`) and invokes `sentinel.can(...)` against the application's compiled Agent Mesh policies.
