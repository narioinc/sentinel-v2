package io.sentinel.authz;

import com.sun.net.httpserver.HttpServer;
import java.lang.System.Logger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.text.MessageFormat;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.ResourceBundle;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

public final class SentinelClientTest {

    private record LogEntry(Logger.Level level, String message) {}

    private static final class CapturingLogger implements Logger {
        final List<LogEntry> entries = new CopyOnWriteArrayList<>();

        @Override public String getName() { return "test-sentinel"; }
        @Override public boolean isLoggable(Level level) { return true; }
        @Override public void log(Level level, ResourceBundle bundle, String msg, Throwable thrown) {
            entries.add(new LogEntry(level, msg));
        }
        @Override public void log(Level level, ResourceBundle bundle, String format, Object... params) {
            entries.add(new LogEntry(level, params != null && params.length > 0 ? MessageFormat.format(format, params) : format));
        }
    }

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) throw new AssertionError("Assertion failed: " + msg);
    }

    public static void main(String[] args) throws Exception {
        AtomicReference<String> seenKey = new AtomicReference<>();
        AtomicReference<String> seenAuth = new AtomicReference<>();
        AtomicReference<String> seenAdmin = new AtomicReference<>();
        AtomicReference<String> seenOauth = new AtomicReference<>();
        AtomicReference<String> seenCustom = new AtomicReference<>();
        AtomicReference<String> seenTraceparent = new AtomicReference<>();
        AtomicInteger delayMs = new AtomicInteger(0);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/apps/app_demo/authorize/", ex -> {
            if (delayMs.get() > 0) {
                try { Thread.sleep(delayMs.get()); } catch (InterruptedException ignored) {}
            }
            seenKey.set(ex.getRequestHeaders().getFirst("X-Api-Key"));
            seenAuth.set(ex.getRequestHeaders().getFirst("Authorization"));
            seenAdmin.set(ex.getRequestHeaders().getFirst("X-Platform-Admin-Key"));
            seenOauth.set(ex.getRequestHeaders().getFirst("X-OAuth-Client-Id"));
            seenCustom.set(ex.getRequestHeaders().getFirst("X-Custom-Hmac"));
            seenTraceparent.set(ex.getRequestHeaders().getFirst("traceparent"));

            String p = ex.getRequestURI().getPath();
            String resp = p.endsWith("/can-batch") ? "{\"results\":[{\"correlationId\":\"c1\",\"allowed\":true}]}"
                    : p.endsWith("/permissions") ? "{\"permissions\":[\"View\",\"Edit\"]}"
                    : p.endsWith("/explain") ? "{\"allowed\":true,\"determiningPolicies\":[\"p1\"]}"
                    : "{\"allowed\":true,\"decision\":\"Allow\"}";
            byte[] body = resp.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.createContext("/api/v1/apps/app_demo/api-keys/", ex -> {
            if (ex.getRequestURI().getPath().endsWith("/k-ok")) {
                ex.sendResponseHeaders(204, -1);
            } else {
                byte[] b = "{\"title\":\"not found\"}".getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(404, b.length);
                ex.getResponseBody().write(b);
            }
            ex.close();
        });
        for (int code : new int[]{400, 401, 403, 404, 422, 500}) {
            final int status = code;
            server.createContext("/api/v1/apps/a" + code + "/policies", ex -> {
                byte[] b = ("{\"title\":\"err-" + status + "\"}").getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(status, b.length);
                ex.getResponseBody().write(b);
                ex.close();
            });
        }
        server.start();

        String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        CapturingLogger spyLogger = new CapturingLogger();
        List<String> startedSpans = new ArrayList<>();

        SentinelTelemetry.SpanStarter spySpanStarter = (op, target, attrs) -> {
            startedSpans.add(op);
            return new SentinelTelemetry.SpanHandle() {
                @Override public String traceparent() { return "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"; }
            };
        };

        try (var client = SentinelClient.create(SentinelClientOptions.builder()
                .endpoint(baseUrl)
                .transport(Transport.HTTP)
                .defaultAppId("app_demo")
                .apiKey("snt_live_java_secret")
                .platformAdminKey("adm_java")
                .oauthClientId("m2m_java")
                .bearerTokenProvider(() -> "jwt_java")
                .authHeadersProvider(ctx -> Map.of("X-Custom-Hmac", "sig-java"))
                .logger(spyLogger)
                .enableOpenTelemetry(true)
                .spanStarter(spySpanStarter)
                .slowRequestThresholdMs(50.0))) {

            // 1. INFO log emitted on init without leaking API key
            assertTrue(spyLogger.entries.stream().anyMatch(e -> e.level() == Logger.Level.INFO && e.message().contains("initialized")),
                    "Expected INFO init log");
            assertTrue(spyLogger.entries.stream().noneMatch(e -> e.message().contains("snt_live_java_secret")),
                    "API key must never appear in logs");

            // 2. Data plane methods + all auth headers + traceparent injection
            String can = client.authz().can("{\"principal\":{\"type\":\"User\",\"id\":\"alice\"},\"action\":\"View\",\"resource\":{\"type\":\"Document\",\"id\":\"doc1\"}}");
            assertTrue(can.contains("\"allowed\":true"), "Expected allowed=true");
            assertTrue("snt_live_java_secret".equals(seenKey.get()), "Expected X-Api-Key");
            assertTrue("Bearer jwt_java".equals(seenAuth.get()), "Expected Bearer token");
            assertTrue("adm_java".equals(seenAdmin.get()), "Expected X-Platform-Admin-Key");
            assertTrue("m2m_java".equals(seenOauth.get()), "Expected X-OAuth-Client-Id");
            assertTrue("sig-java".equals(seenCustom.get()), "Expected custom HMAC header");
            assertTrue("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".equals(seenTraceparent.get()), "Expected W3C traceparent header");
            assertTrue(!startedSpans.isEmpty(), "Expected OTel span to be started");

            assertTrue(client.authz().canBatch("{}", "app_demo").contains("\"allowed\":true"), "Expected canBatch");
            assertTrue(client.authz().permissions("{}", "app_demo").contains("Edit"), "Expected permissions");
            assertTrue(client.authz().explain("{}", "app_demo").contains("p1"), "Expected explain");
            assertTrue(spyLogger.entries.stream().anyMatch(e -> e.level() == Logger.Level.TRACE && e.message().contains("status=OK")),
                    "Expected TRACE completion log");

            // 3. Slow request -> WARNING
            delayMs.set(70);
            client.authz().can("{}");
            delayMs.set(0);
            assertTrue(spyLogger.entries.stream().anyMatch(e -> e.level() == Logger.Level.WARNING && e.message().contains("slow request")),
                    "Expected WARNING on slow request");

            // 4. Delete 204 -> true, 404 -> false
            assertTrue(client.apiKeys().revoke("k-ok", "app_demo"), "Expected true on 204");
            assertTrue(!client.apiKeys().revoke("k-missing", "app_demo"), "Expected false on 404");

            // 5. Status code mapping + WARN on 403 + ERROR on 500
            expectThrows(SentinelException.ValidationException.class, () -> client.policies().list("a400"));
            expectThrows(SentinelException.ValidationException.class, () -> client.policies().list("a422"));
            expectThrows(SentinelException.UnauthorizedException.class, () -> client.policies().list("a401"));
            expectThrows(SentinelException.ForbiddenException.class, () -> client.policies().list("a403"));
            expectThrows(SentinelException.NotFoundException.class, () -> client.policies().list("a404"));
            expectThrows(SentinelException.class, () -> client.policies().list("a500"));

            assertTrue(spyLogger.entries.stream().anyMatch(e -> e.level() == Logger.Level.WARNING && e.message().contains("rejected (403)")),
                    "Expected WARNING on 403");
            assertTrue(spyLogger.entries.stream().anyMatch(e -> e.level() == Logger.Level.ERROR && e.message().contains("failure (500)")),
                    "Expected ERROR on 500");

            // 6. Missing appId -> IllegalArgumentException
            try (var noApp = SentinelClient.create(SentinelClientOptions.builder().endpoint(baseUrl))) {
                expectThrows(IllegalArgumentException.class, () -> noApp.policies().list(null));
            }

            System.out.println("Java SDK unit tests: ALL 10 assertions passed!");
        } finally {
            server.stop(0);
        }
    }

    private static <T extends Throwable> void expectThrows(Class<T> type, Runnable action) {
        try {
            action.run();
        } catch (Throwable t) {
            if (type.isInstance(t)) return;
            throw new AssertionError("Expected " + type.getSimpleName() + " but got " + t.getClass().getSimpleName(), t);
        }
        throw new AssertionError("Expected " + type.getSimpleName() + " to be thrown");
    }
}
