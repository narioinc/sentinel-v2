package io.sentinel.authz;

/**
 * Official Java 21 Sentinel v2 SDK client with canonical sub-clients:
 * authz(), policies(), tenants(), entities(), roles(), audit(), apiKeys(), admin(), playground().
 */
public final class SentinelClient implements AutoCloseable {
    private final SentinelTransport transport;
    private final String defaultAppId;

    private final AuthzClient authz;
    private final PoliciesClient policies;
    private final TenantsClient tenants;
    private final EntitiesClient entities;
    private final RolesClient roles;
    private final AuditClient audit;
    private final ApiKeysClient apiKeys;
    private final AdminClient admin;
    private final PlaygroundClient playground;

    private SentinelClient(SentinelClientOptions options) {
        this.defaultAppId = options.getDefaultAppId();
        var telemetry = new SentinelTelemetry(options);
        telemetry.logInitialized(options);
        this.transport = new HttpSentinelTransport(options, telemetry);
        this.authz = new AuthzClient();
        this.policies = new PoliciesClient();
        this.tenants = new TenantsClient();
        this.entities = new EntitiesClient();
        this.roles = new RolesClient();
        this.audit = new AuditClient();
        this.apiKeys = new ApiKeysClient();
        this.admin = new AdminClient();
        this.playground = new PlaygroundClient();
    }

    public static SentinelClient create(SentinelClientOptions options) {
        return new SentinelClient(options);
    }

    private String resolveAppId(String appId) {
        String resolved = (appId != null && !appId.isBlank()) ? appId : defaultAppId;
        if (resolved == null || resolved.isBlank()) {
            throw new IllegalArgumentException("appId must be provided on the call or via SentinelClientOptions.defaultAppId.");
        }
        return resolved;
    }

    public AuthzClient authz() { return authz; }
    public PoliciesClient policies() { return policies; }
    public TenantsClient tenants() { return tenants; }
    public EntitiesClient entities() { return entities; }
    public RolesClient roles() { return roles; }
    public AuditClient audit() { return audit; }
    public ApiKeysClient apiKeys() { return apiKeys; }
    public AdminClient admin() { return admin; }
    public PlaygroundClient playground() { return playground; }

    @Override
    public void close() { transport.close(); }

    public final class AuthzClient {
        public String can(String requestJson) { return can(requestJson, null); }
        public String can(String requestJson, String appId) {
            return transport.post("/api/v1/apps/" + resolveAppId(appId) + "/authorize/can", requestJson);
        }
        public String canBatch(String requestJson, String appId) {
            return transport.post("/api/v1/apps/" + resolveAppId(appId) + "/authorize/can-batch", requestJson);
        }
        public String permissions(String requestJson, String appId) {
            return transport.post("/api/v1/apps/" + resolveAppId(appId) + "/authorize/permissions", requestJson);
        }
        public String explain(String requestJson, String appId) {
            return transport.post("/api/v1/apps/" + resolveAppId(appId) + "/authorize/explain", requestJson);
        }
    }

    public final class PoliciesClient {
        public String list(String appId) { return transport.get("/api/v1/apps/" + resolveAppId(appId) + "/policies"); }
        public String create(String requestJson, String appId) { return transport.post("/api/v1/apps/" + resolveAppId(appId) + "/policies", requestJson); }
        public String publishBundle(String requestJson, String policyId, String appId) {
            return transport.post("/api/v1/apps/" + resolveAppId(appId) + "/policies/" + policyId + "/bundles", requestJson);
        }
        public String listVersions(String policyId, String appId) {
            return transport.get("/api/v1/apps/" + resolveAppId(appId) + "/policies/" + policyId + "/versions");
        }
        public String getVersion(long version, String policyId, String appId) {
            return transport.get("/api/v1/apps/" + resolveAppId(appId) + "/policies/" + policyId + "/versions/" + version);
        }
        public String activateVersion(long version, String reason, String policyId, String appId) {
            return transport.post("/api/v1/apps/" + resolveAppId(appId) + "/policies/" + policyId + "/versions/" + version + "/activate",
                    "{\"reason\":\"" + reason.replace("\"", "\\\"") + "\"}");
        }
        public String generate(String requestJson, String appId) {
            return transport.post("/api/v1/apps/" + resolveAppId(appId) + "/policies/generate", requestJson);
        }
    }

    public final class TenantsClient {
        public String list() { return list(null); }
        public String list(String appId) { return transport.get("/api/v1/apps/" + resolveAppId(appId) + "/tenants"); }
        public String register(String requestJson, String appId) { return transport.post("/api/v1/apps/" + resolveAppId(appId) + "/tenants", requestJson); }
        public String assignPolicy(String tenantId, String requestJson, String appId) {
            return transport.put("/api/v1/apps/" + resolveAppId(appId) + "/tenants/" + tenantId + "/policy", requestJson);
        }
    }

    public final class EntitiesClient {
        public String sync(String requestJson, String appId) { return transport.put("/api/v1/apps/" + resolveAppId(appId) + "/entities", requestJson); }
        public String list(String appId) { return transport.get("/api/v1/apps/" + resolveAppId(appId) + "/entities"); }
        public String registerServicePrincipal(String requestJson, String appId) {
            return transport.post("/api/v1/apps/" + resolveAppId(appId) + "/service-principals", requestJson);
        }
        public String listM2mClients(String appId) { return transport.get("/api/v1/apps/" + resolveAppId(appId) + "/m2m-clients"); }
    }

    public final class RolesClient {
        public String listGrants(String appId) { return transport.get("/api/v1/apps/" + resolveAppId(appId) + "/role-grants"); }
        public String grantPermanent(String principalType, String principalId, String requestJson, String appId) {
            return transport.post("/api/v1/apps/" + resolveAppId(appId) + "/principals/" + principalType + "/" + principalId + "/roles", requestJson);
        }
        public String grantTemporary(String principalType, String principalId, String requestJson, String appId) {
            return transport.post("/api/v1/apps/" + resolveAppId(appId) + "/principals/" + principalType + "/" + principalId + "/temporary-roles", requestJson);
        }
        public boolean revokeGrant(String principalType, String principalId, String grantId, String appId) {
            return transport.delete("/api/v1/apps/" + resolveAppId(appId) + "/principals/" + principalType + "/" + principalId + "/role-grants/" + grantId);
        }
    }

    public final class AuditClient {
        public String queryApp(String appId) { return transport.get("/api/v1/apps/" + resolveAppId(appId) + "/audit-trail"); }
    }

    public final class ApiKeysClient {
        public String list(String appId) { return transport.get("/api/v1/apps/" + resolveAppId(appId) + "/api-keys"); }
        public String create(String requestJson, String appId) { return transport.post("/api/v1/apps/" + resolveAppId(appId) + "/api-keys", requestJson); }
        public String registerExternal(String requestJson, String appId) { return transport.post("/api/v1/apps/" + resolveAppId(appId) + "/api-keys/external", requestJson); }
        public String updatePolicy(String keyId, String policyJson, String appId) {
            return transport.put("/api/v1/apps/" + resolveAppId(appId) + "/api-keys/" + keyId + "/policy", policyJson);
        }
        public boolean revoke(String keyId, String appId) {
            return transport.delete("/api/v1/apps/" + resolveAppId(appId) + "/api-keys/" + keyId);
        }
    }

    public final class AdminClient {
        public String listApps() { return transport.get("/api/v1/admin/apps"); }
        public String registerApp(String requestJson) { return transport.post("/api/v1/admin/apps", requestJson); }
        public String queryGlobalAudit() { return transport.get("/api/v1/admin/audit-trail"); }
        public String getSystemHealth() { return transport.get("/api/v1/admin/health/components"); }
    }

    public final class PlaygroundClient {
        public String evaluate(String requestJson) { return transport.post("/api/v1/playground/evaluate", requestJson); }
        public String generate(String requestJson) { return transport.post("/api/v1/playground/generate", requestJson); }
    }
}
