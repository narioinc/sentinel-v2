package io.sentinel.authz;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

public final class SentinelClientTest {
    public static void main(String[] args) throws Exception {
        AtomicReference<String> seenKey = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/apps/app_demo/authorize/can", ex -> {
            seenKey.set(ex.getRequestHeaders().getFirst("X-Api-Key"));
            byte[] body = "{\"allowed\":true,\"decision\":\"Allow\"}".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.createContext("/api/v1/apps/app_demo/tenants", ex -> {
            byte[] body = "{\"title\":\"API Key Policy Denied\"}".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(403, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.start();

        try (var client = SentinelClient.create(SentinelClientOptions.builder()
                .endpoint("http://127.0.0.1:" + server.getAddress().getPort())
                .transport(Transport.HTTP)
                .defaultAppId("app_demo")
                .apiKey("snt_live_java_key"))) {

            String res = client.authz().can("{\"principal\":{\"type\":\"User\",\"id\":\"alice\"},\"action\":\"View\",\"resource\":{\"type\":\"Document\",\"id\":\"doc1\"}}");
            if (!res.contains("\"allowed\":true")) throw new AssertionError("Expected allowed=true: " + res);
            if (!"snt_live_java_key".equals(seenKey.get())) throw new AssertionError("Expected X-Api-Key header");

            boolean gotForbidden = false;
            try {
                client.tenants().list();
            } catch (SentinelException.ForbiddenException expected) {
                gotForbidden = true;
            }
            if (!gotForbidden) throw new AssertionError("Expected ForbiddenException on 403");
            System.out.println("Java SDK tests passed!");
        } finally {
            server.stop(0);
        }
    }
}
