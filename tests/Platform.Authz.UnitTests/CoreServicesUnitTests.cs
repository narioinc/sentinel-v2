using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;
using Platform.Authz.Engines.Cedar.Authoring;
using Platform.Authz.Engines.Cedar.Compilation;
using Platform.Authz.Engines.Cedar.Evaluation;
using Platform.Authz.Infrastructure.Audit;
using Platform.Authz.Infrastructure.Caching;
using Platform.Authz.Infrastructure.Health;
using Platform.Authz.Infrastructure.Persistence;
using Platform.Authz.Infrastructure.Pip;
using Xunit;

namespace Platform.Authz.UnitTests;

public sealed class CoreServicesUnitTests
{
    private const string SampleSchema = """
        namespace Demo {
          entity Role;
          entity User in [Role];
          entity Document { public: Bool };
          action "View", "Edit", "Delete" appliesTo { principal: [User], resource: [Document] };
        }
        """;

    private const string SamplePolicies = """
        @id("allow-public-view")
        permit (principal, action == Demo::Action::"View", resource)
        when { resource.public == true };

        @id("allow-editor-edit")
        permit (principal in Demo::Role::"Editor", action in [Demo::Action::"View", Demo::Action::"Edit"], resource);
        """;

    [Fact]
    public async Task PolicyLifecycle_Tenants_Entities_Roles_Explain_Playground_And_Health_Work()
    {
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 7, 1, 12, 0, 0, TimeSpan.Zero));
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddHybridCache();
        var sp = services.BuildServiceProvider();
        var hybridCache = sp.GetRequiredService<HybridCache>();

        var store = new InMemoryAuthzStore(clock);
        var compiler = new CedarBundleCompiler();
        var policyCache = new TenantPolicyCache(store, compiler, hybridCache, NullLogger<TenantPolicyCache>.Instance);
        var notifier = new PolicySyncNotifier(policyCache);
        var hydrator = new TimeAwareEntitySliceHydrator(store, hybridCache, clock);
        var auditSink = new ChannelAuditSink();
        var engine = new CedarAuthorizationEngine(policyCache, hydrator, compiler, auditSink, clock);
        var lifecycle = new PolicyLifecycleService(store, compiler, notifier, clock);
        var principals = new PrincipalManagementService(store, notifier, clock);
        var generator = new NaturalLanguageCedarGenerator(store, compiler, NullLogger<NaturalLanguageCedarGenerator>.Instance);

        await store.InitializeAsync();
        await lifecycle.RegisterAppAsync(new RegisterAppRequest("app_unit", "Demo", "Unit App", "desc"));

        // Publish v1 with assertion, then v2, then rollback to v1
        var v1 = await lifecycle.PublishBundleAsync("app_unit", new PublishPolicyBundleRequest(
            SampleSchema, SamplePolicies, "v1", "Strict",
            Assertions: [
                new PolicyAssertionDto("Public view allowed",
                    new EntityInputDto("User", "u1"), "View",
                    new EntityInputDto("Document", "d1", Attributes: new Dictionary<string, object?> { ["public"] = true }),
                    ExpectedAllowed: true)
            ]), "dev");
        Assert.Equal(1, v1.AssignedVersion);

        // Failing assertion blocks publishing
        await Assert.ThrowsAsync<AuthzValidationException>(() => lifecycle.PublishBundleAsync("app_unit",
            new PublishPolicyBundleRequest(SampleSchema, SamplePolicies, "bad-assertion", "Strict",
                Assertions: [
                    new PolicyAssertionDto("Should fail",
                        new EntityInputDto("User", "u1"), "Delete",
                        new EntityInputDto("Document", "d1", Attributes: new Dictionary<string, object?> { ["public"] = false }),
                        ExpectedAllowed: true)
                ]), "dev"));

        var v2 = await lifecycle.PublishBundleAsync("app_unit", new PublishPolicyBundleRequest(
            SampleSchema, SamplePolicies + "\n@id(\"allow-delete\") permit(principal in Demo::Role::\"Admin\", action == Demo::Action::\"Delete\", resource);",
            "v2"), "dev");
        Assert.Equal(2, v2.AssignedVersion);

        var rollback = await lifecycle.ActivateExistingVersionAsync("app_unit", 1, new ActivateVersionRequest("Rollback test"), "admin");
        Assert.Equal(1, rollback.ActiveVersion);
        Assert.NotEmpty(await lifecycle.ListActivationHistoryAsync("app_unit"));
        Assert.Equal(2, (await lifecycle.ListVersionsAsync("app_unit")).Count);
        Assert.NotNull(await lifecycle.GetVersionDetailAsync("app_unit", 1));

        // Named policy profile + tenant assignment
        var strict = await lifecycle.CreatePolicyAsync("app_unit", new CreateAppPolicyRequest("strict", "Strict", "desc"));
        await lifecycle.PublishBundleAsync("app_unit", new PublishPolicyBundleRequest(SampleSchema, SamplePolicies, "strict-v1"), "dev", default, strict.PolicyId);
        var tenant = await lifecycle.RegisterOrUpdateTenantAsync("app_unit", new RegisterAppTenantRequest("t1", "Tenant 1", "strict"));
        Assert.Equal("strict", tenant.AssignedPolicyId);
        await lifecycle.AssignTenantPolicyAsync("app_unit", "t1", new AssignTenantPolicyRequest("default"));

        // Entities, Service Principals, Permanent + Temporary JIT Roles
        var synced = await principals.SyncEntitiesAsync("app_unit", new SyncEntitiesRequest([
            new EntityInputDto("Document", "doc_pub", [], new Dictionary<string, object?> { ["public"] = true }),
            new EntityInputDto("Document", "doc_priv", [], new Dictionary<string, object?> { ["public"] = false })
        ]));
        Assert.Equal(2, synced.UpsertedCount);

        var svcPrincipal = await principals.RegisterServicePrincipalAsync("app_unit", new RegisterServicePrincipalRequest("ServicePrincipal", "svc_worker", "oauth-client-1", ["Editor"]), "admin");
        Assert.Equal("svc_worker", svcPrincipal.PrincipalId);
        Assert.NotEmpty(await store.ListM2mClientsAsync("app_unit"));

        var permGrant = await principals.GrantPermanentRoleAsync("app_unit", "User", "alice", new GrantRoleRequest("Editor"), "admin");
        var tempGrant = await principals.GrantTemporaryRoleAsync("app_unit", "User", "bob", new GrantTemporaryRoleRequest("Editor", 15, "INC-1"), "admin");
        Assert.Equal(3, (await principals.ListAppRoleGrantsAsync("app_unit")).Count);

        // Permissions + Explain (including draft simulation) + CanBatch + Playground
        var perms = await engine.GetPermissionsOnResourceAsync("app_unit", new PermissionsRequest(
            new PrincipalCheckInputDto("User", "bob"),
            new ResourceCheckInputDto("Document", "doc_priv"),
            FilterActions: ["View", "Edit", "Delete"]));
        Assert.Contains("Edit", perms.Permissions);
        Assert.DoesNotContain("Delete", perms.Permissions);

        var explain = await engine.ExplainDecisionAsync("app_unit", new ExplainRequest(
            new PrincipalCheckInputDto("User", "bob"), "Edit", new ResourceCheckInputDto("Document", "doc_priv"),
            DraftPolicies: SamplePolicies, DraftSchema: SampleSchema));
        Assert.True(explain.Allowed);
        Assert.True(explain.IsDraftSimulation);

        var batch = await engine.CheckCanBatchAsync("app_unit", new CanBatchRequest(
            new PrincipalCheckInputDto("User", "bob"),
            [
                new CanBatchItemDto("1", "Edit", new ResourceCheckInputDto("Document", "doc_priv")),
                new CanBatchItemDto("2", "Delete", new ResourceCheckInputDto("Document", "doc_priv"))
            ]));
        Assert.True(batch.Results[0].Allowed);
        Assert.False(batch.Results[1].Allowed);

        var pg = await engine.EvaluatePlaygroundAsync(new PlaygroundEvaluateRequest(
            Namespace: "Demo",
            Policies: SamplePolicies,
            Schema: SampleSchema,
            Principal: new PrincipalCheckInputDto("User", "alice", Roles: ["Editor"]),
            Action: "Edit",
            Resource: new ResourceCheckInputDto("Document", "doc_priv", Attributes: new Dictionary<string, object?> { ["public"] = false })));
        Assert.True(pg.Allowed);
        Assert.NotNull(pg.DecisionTree);

        // Advance clock past JIT role expiry -> bob loses Edit
        clock.Advance(TimeSpan.FromMinutes(20));
        var afterExpiry = await engine.CheckCanAsync("app_unit", new CanRequest(
            new PrincipalCheckInputDto("User", "bob"), "Edit", new ResourceCheckInputDto("Document", "doc_priv")));
        Assert.False(afterExpiry.Allowed);

        Assert.True(await principals.RevokeRoleGrantAsync("app_unit", "User", "alice", permGrant.GrantId));
        Assert.True(await principals.RevokeRoleGrantAsync("app_unit", "User", "bob", tempGrant.GrantId));

        // Deterministic NL-to-Cedar fallback generator (app-scoped + stateless playground)
        var genApp = await generator.GenerateAsync("app_unit", new GenerateCedarRequest("Allow Editor to Edit Document"));
        Assert.Contains("permit", genApp.GeneratedPolicies);
        var genStateless = await generator.GenerateStatelessAsync(new PlaygroundGenerateRequest("Demo", "Allow editors to edit documents and admins to delete them"));
        Assert.Contains("namespace", genStateless.GeneratedSchema);

        // Drain audit channel + query audit trail
        var drained = new List<AuditDecisionRecord>();
        while (auditSink.Reader.TryRead(out var entry)) drained.Add(entry);
        await store.AppendAuditBatchAsync(drained);
        var auditTrail = await store.QueryAuditTrailAsync("app_unit", null, null, null, 50);
        Assert.True(auditTrail.Summary.TotalEvents > 0);
    }
}
