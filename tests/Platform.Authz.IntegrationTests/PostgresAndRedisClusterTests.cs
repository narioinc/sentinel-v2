using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Platform.Authz.Contracts.Dtos;
using Testcontainers.PostgreSql;
using Testcontainers.Redis;
using Xunit;

namespace Platform.Authz.IntegrationTests;

/// <summary>
/// Real-infrastructure integration tests backed by Docker PostgreSQL 16 + Redis 7 via Testcontainers.
/// Verifies SQL concurrency, multi-node Redis Pub/Sub cache invalidation, SCIM propagation,
/// and cross-node PostgreSQL persistence.
/// </summary>
public sealed class PostgresAndRedisClusterTests : IAsyncLifetime
{
    private readonly string _adminKey = $"tc_{Guid.NewGuid():N}";
    private readonly PostgreSqlContainer _pg = new PostgreSqlBuilder()
        .WithImage("postgres:16-alpine")
        .WithDatabase("rbac_v3_test")
        .WithUsername("postgres")
        .WithPassword("postgres")
        .Build();

    private readonly RedisContainer _redis = new RedisBuilder()
        .WithImage("redis:7-alpine")
        .Build();

    private WebApplicationFactory<Program>? _nodeA;
    private WebApplicationFactory<Program>? _nodeB;

    public async Task InitializeAsync()
    {
        await Task.WhenAll(_pg.StartAsync(), _redis.StartAsync());

        _nodeA = CreateNodeFactory(seedDemo: true);
        // Trigger Node A startup & schema/demo seeding before starting Node B
        using var warmupA = _nodeA.CreateClient();
        var healthA = await warmupA.GetAsync("/healthz/ready");
        Assert.Equal(HttpStatusCode.OK, healthA.StatusCode);

        // Node B connects to the exact same Postgres + Redis with its own independent L1 HybridCache
        _nodeB = CreateNodeFactory(seedDemo: false);
        using var warmupB = _nodeB.CreateClient();
        var healthB = await warmupB.GetAsync("/healthz/ready");
        Assert.Equal(HttpStatusCode.OK, healthB.StatusCode);
    }

    public async Task DisposeAsync()
    {
        _nodeA?.Dispose();
        _nodeB?.Dispose();
        await Task.WhenAll(_pg.DisposeAsync().AsTask(), _redis.DisposeAsync().AsTask());
    }

    private WebApplicationFactory<Program> CreateNodeFactory(bool seedDemo)
    {
        var pgConn = _pg.GetConnectionString();
        var redisConn = _redis.GetConnectionString();
        return new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseSetting("SeedDemoData", seedDemo ? "true" : "false");
            builder.UseSetting("Storage:Provider", "Postgres");
            builder.UseSetting("ConnectionStrings:PostgresReadWrite", pgConn);
            builder.UseSetting("ConnectionStrings:PostgresReadOnly", pgConn);
            builder.UseSetting("ConnectionStrings:Redis", redisConn);
            builder.UseSetting("Redis:ChannelPrefix", "rbac_v3_tc:");
            builder.UseSetting("Auth:EnableDevHeaders", "true");
            builder.UseSetting("Auth:RequireExplicitCredentials", "true");
            builder.UseSetting("Auth:PlatformAdminKey", _adminKey);
        });
    }

    private HttpClient CreateAdminClient(WebApplicationFactory<Program> node)
    {
        var client = node.CreateClient();
        client.DefaultRequestHeaders.Add("X-Platform-Admin-Key", _adminKey);
        return client;
    }

    [Fact]
    public async Task Postgres_ConcurrentPolicyPublishing_AllocatesUniqueMonotonicVersions()
    {
        using var clientA = CreateAdminClient(_nodeA!);

        var v2 = await clientA.GetFromJsonAsync<PolicyVersionDetailDto>(
            "/api/v1/apps/app_brand_dam/policies/default/versions/2");
        Assert.NotNull(v2);

        // Fire 5 concurrent publish requests against real PostgreSQL
        var tasks = Enumerable.Range(1, 5).Select(i =>
            clientA.PostAsJsonAsync(
                "/api/v1/apps/app_brand_dam/policies/default/bundles",
                new PublishPolicyBundleRequest(v2!.Schema, v2.Policies, $"Concurrent publish #{i}")));

        var responses = await Task.WhenAll(tasks);
        var assignedVersions = new List<long>();
        foreach (var r in responses)
        {
            Assert.Equal(HttpStatusCode.Created, r.StatusCode);
            var dto = await r.Content.ReadFromJsonAsync<PublishedPolicyBundleResponse>();
            assignedVersions.Add(dto!.AssignedVersion);
        }

        // All 5 concurrent publishes must receive strictly distinct versions
        Assert.Equal(5, assignedVersions.Distinct().Count());
    }

    [Fact]
    public async Task TwoNodeCluster_PolicyActivationOnNodeA_InvalidatesNodeBCacheViaRedisPubSub()
    {
        using var clientA = CreateAdminClient(_nodeA!);
        using var clientB = CreateAdminClient(_nodeB!);

        var canReq = new CanRequest(
            new PrincipalCheckInputDto("User", "alice"),
            "View",
            new ResourceCheckInputDto("Asset", "hero-banner-q4"));

        // 1. Warm Node B's L1 cache with v2 (Allow)
        var initialB = await (await clientB.PostAsJsonAsync("/api/v1/apps/app_brand_dam/authorize/can", canReq))
            .Content.ReadFromJsonAsync<CanResponse>();
        Assert.True(initialB!.Allowed);
        Assert.Equal(2, initialB.PolicyVersion);

        // 2. Publish & activate a stricter lockdown policy on Node A
        var v2 = await clientA.GetFromJsonAsync<PolicyVersionDetailDto>(
            "/api/v1/apps/app_brand_dam/policies/default/versions/2");
        var lockdownPolicies = v2!.Policies + "\n@id(\"tc-cluster-lockdown\")\nforbid (principal, action == BrandDamApp::Action::\"View\", resource);\n";
        var pub = await (await clientA.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/policies/default/bundles",
            new PublishPolicyBundleRequest(v2.Schema, lockdownPolicies, "Cluster PubSub test")))
            .Content.ReadFromJsonAsync<PublishedPolicyBundleResponse>();
        var lockdownVer = pub!.AssignedVersion;

        var actResp = await clientA.PostAsJsonAsync(
            $"/api/v1/apps/app_brand_dam/policies/default/versions/{lockdownVer}/activate",
            new ActivateVersionRequest("Cluster invalidation test"));
        Assert.Equal(HttpStatusCode.OK, actResp.StatusCode);

        // 3. Node B MUST observe the new version & Deny via Redis Pub/Sub invalidation
        CanResponse? afterActivateB = null;
        for (var i = 0; i < 20; i++)
        {
            afterActivateB = await (await clientB.PostAsJsonAsync("/api/v1/apps/app_brand_dam/authorize/can", canReq))
                .Content.ReadFromJsonAsync<CanResponse>();
            if (afterActivateB!.PolicyVersion == lockdownVer && !afterActivateB.Allowed)
                break;
            await Task.Delay(100);
        }
        Assert.NotNull(afterActivateB);
        Assert.Equal(lockdownVer, afterActivateB!.PolicyVersion);
        Assert.False(afterActivateB.Allowed);

        // 4. Roll back to v2 on Node A -> Node B returns to Allow
        var rbResp = await clientA.PostAsJsonAsync(
            "/api/v1/apps/app_brand_dam/policies/default/versions/2/activate",
            new ActivateVersionRequest("Rollback to v2"));
        Assert.Equal(HttpStatusCode.OK, rbResp.StatusCode);

        CanResponse? afterRollbackB = null;
        for (var i = 0; i < 20; i++)
        {
            afterRollbackB = await (await clientB.PostAsJsonAsync("/api/v1/apps/app_brand_dam/authorize/can", canReq))
                .Content.ReadFromJsonAsync<CanResponse>();
            if (afterRollbackB!.PolicyVersion == 2 && afterRollbackB.Allowed)
                break;
            await Task.Delay(100);
        }
        Assert.True(afterRollbackB!.Allowed);
        Assert.Equal(2, afterRollbackB.PolicyVersion);
    }

#if SENTINEL_ENTERPRISE
    [Fact]
    public async Task TwoNodeCluster_ScimProvisionAndDeprovisionOnNodeA_PropagatesToNodeB()
    {
        using var clientA = CreateAdminClient(_nodeA!);
        using var clientB = CreateAdminClient(_nodeB!);

        var uid = $"tc_scim_{Guid.NewGuid():N}"[..16];
        var canReq = new CanRequest(
            new PrincipalCheckInputDto("User", uid),
            "View",
            new ResourceCheckInputDto("Asset", "hero-banner-q4"));

        // Initially denied on Node B
        var before = await (await clientB.PostAsJsonAsync("/api/v1/apps/app_brand_dam/authorize/can", canReq))
            .Content.ReadFromJsonAsync<CanResponse>();
        Assert.False(before!.Allowed);

        // Provision user + Viewer group on Node A
        Assert.Equal(HttpStatusCode.Created,
            (await clientA.PostAsJsonAsync("/api/v1/apps/app_brand_dam/scim/v2/Users", new ScimCreateUserRequest(uid))).StatusCode);
        Assert.Equal(HttpStatusCode.Created,
            (await clientA.PostAsJsonAsync("/api/v1/apps/app_brand_dam/scim/v2/Groups",
                new ScimCreateGroupRequest("Viewer", [new ScimGroupMemberDto(uid)]))).StatusCode);

        // Node B must see Allow
        CanResponse? afterGrant = null;
        for (var i = 0; i < 15; i++)
        {
            afterGrant = await (await clientB.PostAsJsonAsync("/api/v1/apps/app_brand_dam/authorize/can", canReq))
                .Content.ReadFromJsonAsync<CanResponse>();
            if (afterGrant!.Allowed) break;
            await Task.Delay(100);
        }
        Assert.True(afterGrant!.Allowed);

        // Deprovision on Node A -> Node B denies immediately
        Assert.Equal(HttpStatusCode.NoContent,
            (await clientA.DeleteAsync($"/api/v1/apps/app_brand_dam/scim/v2/Users/{uid}")).StatusCode);

        CanResponse? afterRevoke = null;
        for (var i = 0; i < 15; i++)
        {
            afterRevoke = await (await clientB.PostAsJsonAsync("/api/v1/apps/app_brand_dam/authorize/can", canReq))
                .Content.ReadFromJsonAsync<CanResponse>();
            if (!afterRevoke!.Allowed) break;
            await Task.Delay(100);
        }
        Assert.False(afterRevoke!.Allowed);
    }

    [Fact]
    public async Task Postgres_GovernanceSettingsAndAuditHashChain_SharedAcrossNodes()
    {
        using var clientA = CreateAdminClient(_nodeA!);
        using var clientB = CreateAdminClient(_nodeB!);

        // Toggle 4-eyes ON via Node A -> verify Node B reads true from real PostgreSQL
        var putResp = await clientA.PutAsJsonAsync(
            "/api/v1/apps/app_brand_dam/governance/settings",
            new UpdateAppGovernanceSettingsRequest(RequireFourEyesApproval: true));
        Assert.Equal(HttpStatusCode.OK, putResp.StatusCode);

        var govB = await clientB.GetFromJsonAsync<AppGovernanceSettingsDto>(
            "/api/v1/apps/app_brand_dam/governance/settings");
        Assert.True(govB!.RequireFourEyesApproval);

        // Reset back to false
        await clientB.PutAsJsonAsync(
            "/api/v1/apps/app_brand_dam/governance/settings",
            new UpdateAppGovernanceSettingsRequest(RequireFourEyesApproval: false));

        // Verify PostgreSQL audit hash chain across both nodes
        var verifyB = await clientB.GetFromJsonAsync<AuditChainVerificationDto>(
            "/api/v1/apps/app_brand_dam/audit-trail/verify");
        Assert.True(verifyB!.Verified);
        Assert.Equal(64, verifyB.ChainRootHash.Length);
    }
#endif
}
