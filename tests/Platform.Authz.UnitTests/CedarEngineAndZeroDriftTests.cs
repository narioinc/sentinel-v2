using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Engines.Cedar.Authoring;
using Platform.Authz.Engines.Cedar.Compilation;
using Platform.Authz.Engines.Cedar.Evaluation;
using Platform.Authz.Infrastructure.Audit;
using Platform.Authz.Infrastructure.Caching;
using Platform.Authz.Infrastructure.Persistence;
using Platform.Authz.Infrastructure.Pip;
using Xunit;

namespace Platform.Authz.UnitTests;

public sealed class CedarEngineAndZeroDriftTests
{
    private static async Task<(
        IAuthorizationEngine Engine,
        PolicyLifecycleService Lifecycle,
        PrincipalManagementService Principals,
        INaturalLanguageCedarGenerator NlGenerator,
        FakeTimeProvider Clock)> BuildTestHarnessAsync()
    {
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero));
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
        var audit = new ChannelAuditSink();
        var engine = new CedarAuthorizationEngine(policyCache, hydrator, compiler, audit, clock);
        var lifecycle = new PolicyLifecycleService(store, compiler, notifier, clock);
        var principals = new PrincipalManagementService(store, notifier, clock);
        var nlGen = new NaturalLanguageCedarGenerator(store, compiler, NullLogger<NaturalLanguageCedarGenerator>.Instance);

        await DemoDataSeeder.SeedIfEmptyAsync(store, lifecycle, principals);
        await policyCache.WarmupAllActiveBundlesAsync();

        return (engine, lifecycle, principals, nlGen, clock);
    }

    [Fact]
    public async Task Rbac_And_Permissions_Discovery_Works_And_Respects_Archived_Forbid()
    {
        var (engine, _, _, _, _) = await BuildTestHarnessAsync();

        // Alice is an Editor and owner of hero-banner-q4 (isArchived = false)
        var permsActive = await engine.GetPermissionsOnResourceAsync("app_brand_dam", new PermissionsRequest(
            Principal: new PrincipalCheckInputDto("User", "alice"),
            Resource: new ResourceCheckInputDto("Asset", "hero-banner-q4")));

        Assert.Contains("View", permsActive.Permissions);
        Assert.Contains("EditMetadata", permsActive.Permissions);
        Assert.Contains("UploadVersion", permsActive.Permissions);
        Assert.DoesNotContain("Delete", permsActive.Permissions); // Only Publisher has Delete

        // Transiently mark asset archived -> explicit forbid blocks EditMetadata & UploadVersion while keeping View
        var permsArchived = await engine.GetPermissionsOnResourceAsync("app_brand_dam", new PermissionsRequest(
            Principal: new PrincipalCheckInputDto("User", "alice"),
            Resource: new ResourceCheckInputDto(
                "Asset",
                "hero-banner-q4",
                Attributes: new Dictionary<string, object?> { ["isArchived"] = true }),
            IncludeDeniedDiagnostics: true));

        Assert.Contains("View", permsArchived.Permissions);
        Assert.DoesNotContain("EditMetadata", permsArchived.Permissions);
        Assert.NotNull(permsArchived.Denied);
        Assert.Equal("ExplicitForbid", permsArchived.Denied!["EditMetadata"].Reason);
        Assert.Contains("forbid-archived-mutations", permsArchived.Denied["EditMetadata"].DeterminingPolicies);
    }

    [Fact]
    public async Task Abac_And_Explain_Uncovers_Matched_Permit_Overridden_By_Forbid()
    {
        var (engine, _, _, _, _) = await BuildTestHarnessAsync();

        var ctx = new Dictionary<string, object?>
        {
            ["sourceIp"] = "10.24.12.88",
            ["mfaVerified"] = true,
            ["onCallShiftActive"] = true,
            ["requestTimestampEpoch"] = 1795866370L
        };

        // 1. Normal calibration succeeds
        var allowRes = await engine.CheckCanAsync("app_grid_telemetry", new CanRequest(
            Principal: new PrincipalCheckInputDto("Operator", "u_42"),
            Action: "Calibrate",
            Resource: new ResourceCheckInputDto("SubstationAsset", "sub_east_09"),
            Context: ctx));

        Assert.True(allowRes.Allowed, $"Errors: {string.Join(" | ", allowRes.Errors)}");
        Assert.Contains("abac-critical-control", allowRes.DeterminingPolicies);

        // 2. Activate safetyLockout = true -> Explain proves abac-critical-control STILL matched,
        //    but safety-lockout-forbid overrode it!
        var explain = await engine.ExplainDecisionAsync("app_grid_telemetry", new ExplainRequest(
            Principal: new PrincipalCheckInputDto("Operator", "u_42"),
            Action: "Calibrate",
            Resource: new ResourceCheckInputDto(
                "SubstationAsset",
                "sub_east_09",
                Attributes: new Dictionary<string, object?> { ["safetyLockout"] = true }),
            Context: ctx));

        Assert.False(explain.Allowed);
        Assert.Equal("DeniedByExplicitForbid", explain.ResolutionOutcome);
        Assert.Contains(explain.PolicyTraces, t =>
            t.PolicyId == "abac-critical-control" && t.Matched && t.TraceOutcome == "MatchedPermitOverriddenByForbid");
        Assert.Contains(explain.PolicyTraces, t =>
            t.PolicyId == "safety-lockout-forbid" && t.Matched && t.TraceOutcome == "MatchedForbidAndDenied");
    }

    [Fact]
    public async Task Temporary_Role_Enforces_Zero_Drift_Millisecond_Expiration()
    {
        var (engine, _, principals, _, clock) = await BuildTestHarnessAsync();

        // Initially bob cannot EmergencyPublish
        var before = await engine.CheckCanAsync("app_media_vault", new CanRequest(
            new PrincipalCheckInputDto("User", "bob"),
            "EmergencyPublish",
            new ResourceCheckInputDto("Asset", "launch-keynote")));
        Assert.False(before.Allowed);

        // Grant bob a 30-minute temporary role 'EmergencyReleaseApprover'
        await principals.GrantTemporaryRoleAsync(
            "app_media_vault",
            "User",
            "bob",
            new GrantTemporaryRoleRequest("EmergencyReleaseApprover", DurationMinutes: 30, Reason: "INC-9012"),
            "admin@vault.io");

        // Advance to 29 minutes 59 seconds -> STILL ALLOWED
        clock.Advance(TimeSpan.FromMinutes(29) + TimeSpan.FromSeconds(59));
        var during = await engine.CheckCanAsync("app_media_vault", new CanRequest(
            new PrincipalCheckInputDto("User", "bob"),
            "EmergencyPublish",
            new ResourceCheckInputDto("Asset", "launch-keynote")));
        var duringExplain = await engine.ExplainDecisionAsync("app_media_vault", new ExplainRequest(
            new PrincipalCheckInputDto("User", "bob"),
            "EmergencyPublish",
            new ResourceCheckInputDto("Asset", "launch-keynote")));
        Assert.True(during.Allowed, $"Errors: {string.Join(" | ", during.Errors)} | Parents: {string.Join(",", duringExplain.HydratedSnapshot.Principal.Parents)} | Summary: {duringExplain.Summary}");

        // Advance by 2 seconds (30m 01s) WITHOUT running background reaper -> IMMEDIATELY DENIED (0ms drift!)
        clock.Advance(TimeSpan.FromSeconds(2));
        var after = await engine.CheckCanAsync("app_media_vault", new CanRequest(
            new PrincipalCheckInputDto("User", "bob"),
            "EmergencyPublish",
            new ResourceCheckInputDto("Asset", "launch-keynote")));
        Assert.False(after.Allowed);

        // Explain surfaces that EmergencyReleaseApprover recently expired
        var explain = await engine.ExplainDecisionAsync("app_media_vault", new ExplainRequest(
            new PrincipalCheckInputDto("User", "bob"),
            "EmergencyPublish",
            new ResourceCheckInputDto("Asset", "launch-keynote")));
        Assert.NotEmpty(explain.HydratedSnapshot.RecentlyExpiredRoles);
    }

    [Fact]
    public async Task NonUser_ServicePrincipal_And_M2m_ExternalApp_Checks_Work()
    {
        var (engine, _, _, _, _) = await BuildTestHarnessAsync();

        // ExternalApp::app_analytics_02 can ReadMetadata
        var m2mAllow = await engine.CheckCanAsync("app_media_vault", new CanRequest(
            new PrincipalCheckInputDto("ExternalApp", "app_analytics_02"),
            "ReadMetadata",
            new ResourceCheckInputDto("Asset", "launch-keynote")));
        Assert.True(m2mAllow.Allowed, $"Errors: {string.Join(" | ", m2mAllow.Errors)}");

        // ServicePrincipal::sp_transcoder_01 can WriteRendition, but is FORBIDDEN from PurgeAsset even if given role
        var spWrite = await engine.CheckCanAsync("app_media_vault", new CanRequest(
            new PrincipalCheckInputDto("ServicePrincipal", "sp_transcoder_01"),
            "WriteRendition",
            new ResourceCheckInputDto("Asset", "launch-keynote")));
        Assert.True(spWrite.Allowed);

        var spPurge = await engine.CheckCanAsync("app_media_vault", new CanRequest(
            new PrincipalCheckInputDto("ServicePrincipal", "sp_transcoder_01"),
            "PurgeAsset",
            new ResourceCheckInputDto("Asset", "launch-keynote")));
        Assert.False(spPurge.Allowed);
    }

    [Fact]
    public async Task Api_Managed_Versioning_Rollback_And_Stateless_NlGenerator_Work()
    {
        var (engine, lifecycle, _, nlGen, _) = await BuildTestHarnessAsync();

        // BrandDamApp starts at v2 (Editor role exists in v2, NOT in v1)
        var canEditAtV2 = await engine.CheckCanAsync("app_brand_dam", new CanRequest(
            new PrincipalCheckInputDto("User", "bob", Roles: ["Editor"]),
            "UploadVersion",
            new ResourceCheckInputDto("Asset", "hero-banner-q4")));
        Assert.True(canEditAtV2.Allowed);

        // Rollback BrandDamApp to v1 -> Editor role grant no longer exists in policy v1!
        var rb = await lifecycle.ActivateExistingVersionAsync(
            "app_brand_dam",
            targetVersion: 1,
            new ActivateVersionRequest("Testing instant rollback to v1"),
            "admin@platform.io");

        Assert.Equal(2, rb.PreviousActiveVersion);
        Assert.Equal(1, rb.ActiveVersion);
        Assert.Equal(2, rb.LatestVersion);
        Assert.Equal("Rollback", rb.ActionType);

        var canEditAtV1 = await engine.CheckCanAsync("app_brand_dam", new CanRequest(
            new PrincipalCheckInputDto("User", "bob", Roles: ["Editor"]),
            "UploadVersion",
            new ResourceCheckInputDto("Asset", "hero-banner-q4")));
        Assert.False(canEditAtV1.Allowed);
        Assert.Equal(1, canEditAtV1.PolicyVersion);

        // Plain-English to Cedar generation returns compiler-validated Cedar WITHOUT mutating activeVersion
        var generated = await nlGen.GenerateAsync("app_brand_dam", new GenerateCedarRequest(
            Description: "Users in roles 'Reviewer' and 'Approver' in the same department can 'View', 'Approve', and 'Edit' assets inside folders, except when legalHold is true."));

        Assert.False(generated.Persisted);
        Assert.True(generated.CompilerValidated);
        Assert.Contains("namespace BrandDamApp", generated.GeneratedSchema);
        Assert.Contains("forbid", generated.GeneratedPolicies);

        // Verify active version is STILL v1 (stateless generator did not persist!)
        var versions = await lifecycle.ListVersionsAsync("app_brand_dam");
        Assert.Equal(2, versions.Count);
        Assert.Equal(1, versions.Single(v => v.IsActive).Version);
    }

    [Fact]
    public async Task Playground_Returns_Causal_Decision_Tree()
    {
        var (engine, _, _, _, _) = await BuildTestHarnessAsync();

        var playResp = await engine.EvaluatePlaygroundAsync(new PlaygroundEvaluateRequest(
            Namespace: "DemoApp",
            Schema: null,
            Policies: """
                @id("editor-edit")
                permit(principal in DemoApp::Role::"Editor", action == DemoApp::Action::"Edit", resource)
                when { principal.dept == resource.dept };

                @id("freeze-forbid")
                forbid(principal, action == DemoApp::Action::"Edit", resource)
                when { resource.frozen == true };
                """,
            Principal: new PrincipalCheckInputDto("User", "alice", ["Editor"], new Dictionary<string, object?> { ["dept"] = "eng" }),
            Action: "Edit",
            Resource: new ResourceCheckInputDto("Asset", "a1", Attributes: new Dictionary<string, object?> { ["dept"] = "eng", ["frozen"] = true })));

        Assert.False(playResp.Allowed);
        Assert.Equal("DeniedByExplicitForbid", playResp.ResolutionOutcome);
        Assert.Equal("RootDecision", playResp.DecisionTree.NodeType);
        Assert.True(playResp.DecisionTree.IsOnCausalPath);
        Assert.Contains(playResp.DecisionTree.Children!, g => g.NodeType == "ForbidGate" && g.IsOnCausalPath);
    }
}
