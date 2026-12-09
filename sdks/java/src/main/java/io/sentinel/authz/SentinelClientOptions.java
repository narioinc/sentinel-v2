package io.sentinel.authz;

import java.time.Duration;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Supplier;

public final class SentinelClientOptions {
    public record RequestContext(String method, String path, String body, Transport transport) {}

    private String endpoint = "http://localhost:8080";
    private String grpcEndpoint;
    private Transport transport = Transport.HTTP;
    private String defaultAppId;
    private String apiKey;
    private Function<RequestContext, Map<String, String>> authHeadersProvider;
    private Supplier<String> bearerTokenProvider;
    private String platformAdminKey;
    private String oauthClientId;
    private Duration timeout = Duration.ofSeconds(5);
    private System.Logger logger;
    private boolean enableOpenTelemetry = false;
    private SentinelTelemetry.SpanStarter spanStarter;
    private double slowRequestThresholdMs = 250.0;

    public static SentinelClientOptions builder() { return new SentinelClientOptions(); }

    public SentinelClientOptions endpoint(String endpoint) { this.endpoint = endpoint; return this; }
    public SentinelClientOptions grpcEndpoint(String grpcEndpoint) { this.grpcEndpoint = grpcEndpoint; return this; }
    public SentinelClientOptions transport(Transport transport) { this.transport = transport; return this; }
    public SentinelClientOptions defaultAppId(String defaultAppId) { this.defaultAppId = defaultAppId; return this; }
    public SentinelClientOptions apiKey(String apiKey) { this.apiKey = apiKey; return this; }
    public SentinelClientOptions authHeadersProvider(Function<RequestContext, Map<String, String>> provider) { this.authHeadersProvider = provider; return this; }
    public SentinelClientOptions bearerTokenProvider(Supplier<String> provider) { this.bearerTokenProvider = provider; return this; }
    public SentinelClientOptions platformAdminKey(String key) { this.platformAdminKey = key; return this; }
    public SentinelClientOptions oauthClientId(String clientId) { this.oauthClientId = clientId; return this; }
    public SentinelClientOptions timeout(Duration timeout) { this.timeout = timeout; return this; }
    public SentinelClientOptions logger(System.Logger logger) { this.logger = logger; return this; }
    public SentinelClientOptions enableOpenTelemetry(boolean enable) { this.enableOpenTelemetry = enable; return this; }
    public SentinelClientOptions spanStarter(SentinelTelemetry.SpanStarter starter) { this.spanStarter = starter; return this; }
    public SentinelClientOptions slowRequestThresholdMs(double ms) { this.slowRequestThresholdMs = ms; return this; }

    public String getEndpoint() { return endpoint; }
    public String getGrpcEndpoint() { return grpcEndpoint != null ? grpcEndpoint : endpoint; }
    public Transport getTransport() { return transport; }
    public String getDefaultAppId() { return defaultAppId; }
    public String getApiKey() { return apiKey; }
    public Function<RequestContext, Map<String, String>> getAuthHeadersProvider() { return authHeadersProvider; }
    public Supplier<String> getBearerTokenProvider() { return bearerTokenProvider; }
    public String getPlatformAdminKey() { return platformAdminKey; }
    public String getOauthClientId() { return oauthClientId; }
    public Duration getTimeout() { return timeout; }
    public System.Logger getLogger() { return logger; }
    public boolean isEnableOpenTelemetry() { return enableOpenTelemetry; }
    public SentinelTelemetry.SpanStarter getSpanStarter() { return spanStarter; }
    public double getSlowRequestThresholdMs() { return slowRequestThresholdMs; }
}
