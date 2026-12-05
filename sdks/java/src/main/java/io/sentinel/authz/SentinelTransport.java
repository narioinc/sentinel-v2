package io.sentinel.authz;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;

public interface SentinelTransport extends AutoCloseable {
    String post(String path, String jsonBody);
    String put(String path, String jsonBody);
    String get(String path);
    boolean delete(String path);

    @Override
    default void close() {}
}

final class HttpSentinelTransport implements SentinelTransport {
    private final SentinelClientOptions options;
    private final HttpClient http;
    private final String baseUrl;

    HttpSentinelTransport(SentinelClientOptions options) {
        this.options = options;
        this.baseUrl = options.getEndpoint().replaceAll("/+$", "");
        this.http = HttpClient.newBuilder()
                .connectTimeout(options.getTimeout())
                .build();
    }

    private HttpRequest.Builder baseBuilder(String method, String path, String body) {
        var b = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + path))
                .timeout(options.getTimeout())
                .header("Content-Type", "application/json")
                .header("Accept", "application/json");
        if (options.getApiKey() != null && !options.getApiKey().isBlank()) {
            b.header("X-Api-Key", options.getApiKey());
        }
        if (options.getBearerTokenProvider() != null) {
            var token = options.getBearerTokenProvider().get();
            if (token != null && !token.isBlank()) {
                b.header("Authorization", "Bearer " + token);
            }
        }
        if (options.getPlatformAdminKey() != null && !options.getPlatformAdminKey().isBlank()) {
            b.header("X-Platform-Admin-Key", options.getPlatformAdminKey());
        }
        if (options.getOauthClientId() != null && !options.getOauthClientId().isBlank()) {
            b.header("X-OAuth-Client-Id", options.getOauthClientId());
        }
        if (options.getAuthHeadersProvider() != null) {
            var custom = options.getAuthHeadersProvider().apply(
                    new SentinelClientOptions.RequestContext(method, path, body, Transport.HTTP));
            if (custom != null) {
                custom.forEach(b::header);
            }
        }
        return b;
    }

    private String send(HttpRequest req) {
        try {
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            int code = resp.statusCode();
            if (code >= 200 && code < 300) {
                return resp.body();
            }
            throw switch (code) {
                case 401 -> new SentinelException.UnauthorizedException(resp.body());
                case 403 -> new SentinelException.ForbiddenException(resp.body());
                case 404 -> new SentinelException.NotFoundException(resp.body());
                case 400, 422 -> new SentinelException.ValidationException(resp.body());
                default -> new SentinelException("Sentinel HTTP " + code + ": " + resp.body(), code);
            };
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            throw new SentinelException("Sentinel HTTP transport failure: " + e.getMessage(), 0, e);
        }
    }

    @Override
    public String post(String path, String jsonBody) {
        return send(baseBuilder("POST", path, jsonBody).POST(HttpRequest.BodyPublishers.ofString(jsonBody)).build());
    }

    @Override
    public String put(String path, String jsonBody) {
        return send(baseBuilder("PUT", path, jsonBody).PUT(HttpRequest.BodyPublishers.ofString(jsonBody)).build());
    }

    @Override
    public String get(String path) {
        return send(baseBuilder("GET", path, null).GET().build());
    }

    @Override
    public boolean delete(String path) {
        try {
            send(baseBuilder("DELETE", path, null).DELETE().build());
            return true;
        } catch (SentinelException.NotFoundException e) {
            return false;
        }
    }

    static String enc(String v) {
        return URLEncoder.encode(v, StandardCharsets.UTF_8);
    }
}
