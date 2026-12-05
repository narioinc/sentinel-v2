package io.sentinel.authz;

import java.time.Duration;
import java.util.function.Supplier;

public final class SentinelClientOptions {
    private String endpoint = "http://localhost:8080";
    private String grpcEndpoint;
    private Transport transport = Transport.HTTP;
    private String defaultAppId;
    private String apiKey;
    private Supplier<String> bearerTokenProvider;
    private String platformAdminKey;
    private String oauthClientId;
    private Duration timeout = Duration.ofSeconds(5);

    public static SentinelClientOptions builder() { return new SentinelClientOptions(); }

    public SentinelClientOptions endpoint(String endpoint) { this.endpoint = endpoint; return this; }
    public SentinelClientOptions grpcEndpoint(String grpcEndpoint) { this.grpcEndpoint = grpcEndpoint; return this; }
    public SentinelClientOptions transport(Transport transport) { this.transport = transport; return this; }
    public SentinelClientOptions defaultAppId(String defaultAppId) { this.defaultAppId = defaultAppId; return this; }
    public SentinelClientOptions apiKey(String apiKey) { this.apiKey = apiKey; return this; }
    public SentinelClientOptions bearerTokenProvider(Supplier<String> provider) { this.bearerTokenProvider = provider; return this; }
    public SentinelClientOptions platformAdminKey(String key) { this.platformAdminKey = key; return this; }
    public SentinelClientOptions oauthClientId(String clientId) { this.oauthClientId = clientId; return this; }
    public SentinelClientOptions timeout(Duration timeout) { this.timeout = timeout; return this; }

    public String getEndpoint() { return endpoint; }
    public String getGrpcEndpoint() { return grpcEndpoint != null ? grpcEndpoint : endpoint; }
    public Transport getTransport() { return transport; }
    public String getDefaultAppId() { return defaultAppId; }
    public String getApiKey() { return apiKey; }
    public Supplier<String> getBearerTokenProvider() { return bearerTokenProvider; }
    public String getPlatformAdminKey() { return platformAdminKey; }
    public String getOauthClientId() { return oauthClientId; }
    public Duration getTimeout() { return timeout; }
}
