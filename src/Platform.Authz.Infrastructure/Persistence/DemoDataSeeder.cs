using System.Text.Json;
using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;

namespace Platform.Authz.Infrastructure.Persistence;

/// <summary>
/// Seeds the <c>sentinelmock</c> demo organization/admin user and four realistic multi-tenant reference applications
/// (Hierarchical RBAC, Pure ABAC, Global Org Hierarchy, and M2M + Temporary JIT Roles) so Admin UI, Policy Playground,
/// and API checks can be explored immediately while newly registered organizations start completely isolated with 0 apps.
/// </summary>
public static class DemoDataSeeder
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    /// <summary>
    /// Idempotently ensures the <c>sentinelmock</c> demo organization and its admin user
    /// (<c>sentinelmock</c> / <c>sentinelmock@example.com</c> / <c>password</c>) exist to own the sample apps.
    /// </summary>
    public static async Task SeedSentinelMockOrgAsync(
        IOrgIdentityStore orgStore,
        IdentityCryptoAndTotpService crypto,
        TimeProvider clock,
        CancellationToken ct = default)
    {
        var now = clock.GetUtcNow();
        var org = await orgStore.GetOrganizationAsync(AuthzScopes.DefaultMockOrgId, ct);
        if (org is null)
        {
            org = new SentinelOrganization(
                AuthzScopes.DefaultMockOrgId,
                "sentinelmock",
                false,
                "sentinelmock",
                now,
                now);
            await orgStore.UpsertOrganizationAsync(org, ct);
        }

        var defaultPolicyId = $"{AuthzScopes.DefaultMockOrgId}:{OrgIdentityService.DefaultDeveloperAccessPolicyId}";
        if (await orgStore.GetAccessPolicyAsync(defaultPolicyId, ct) is null)
        {
            var defaultDevPolicy = new AppKeyPolicyDto([
                new AppKeyPolicyStatementDto("Allow", ["policies"], ["read", "write", "activate", "generate"]),
                new AppKeyPolicyStatementDto("Allow", ["authorize"], ["check", "explain"]),
                new AppKeyPolicyStatementDto("Allow", ["audit"], ["read"]),
                new AppKeyPolicyStatementDto("Allow", ["playground"], ["*"]),
                new AppKeyPolicyStatementDto("Deny", ["keys"], ["*"])
            ]);

            await orgStore.UpsertAccessPolicyAsync(new SentinelAccessPolicyRecord(
                AccessPolicyId: defaultPolicyId,
                OrgId: AuthzScopes.DefaultMockOrgId,
                DisplayName: "Default Policy Developer",
                Description: "Allows developers to create, publish, activate, and rollback policies, use Playground, and view audit logs on their assigned apps.",
                PolicyJson: JsonSerializer.Serialize(defaultDevPolicy, JsonOpts),
                IsSystemDefault: true,
                CreatedBy: "sentinelmock",
                CreatedAtUtc: now,
                UpdatedAtUtc: now), ct);
        }

        if (await orgStore.GetUserByIdAsync("sentinelmock", ct) is null)
        {
            var mockAdmin = new SentinelUser(
                UserId: "sentinelmock",
                OrgId: AuthzScopes.DefaultMockOrgId,
                Email: "sentinelmock@example.com",
                DisplayName: "Sentinel Mock Admin",
                Role: "Admin",
                PasswordHash: crypto.HashPassword("password"),
                Status: "Active",
                AuthProvider: "local",
                ExternalSubject: null,
                TotpEnabled: false,
                TotpSecretProtected: null,
                TotpPendingSecretProtected: null,
                TotpRecoveryHashesJson: null,
                LastTotpStep: null,
                FailedLoginAttempts: 0,
                LockoutUntilUtc: null,
                MustChangePassword: false,
                CreatedBy: "system",
                CreatedAtUtc: now,
                LastLoginAtUtc: null);
            await orgStore.UpsertUserAsync(mockAdmin, ct);
        }
    }

    public static async Task SeedIfEmptyAsync(
        IAuthzStore store,
        PolicyLifecycleService lifecycle,
        PrincipalManagementService principals,
        CancellationToken ct = default)
    {
        var existing = await store.ListAppsAsync(ct);
        if (existing.Count > 0) return;

        // -----------------------------------------------------------------------
        // App 1: BrandDamApp (Hierarchical RBAC + Folder Inheritance + v1 & v2 history)
        // -----------------------------------------------------------------------
        await lifecycle.RegisterAppAsync(new RegisterAppRequest(
            AppId: "app_brand_dam",
            Namespace: "BrandDamApp",
            DisplayName: "Brand Digital Asset Management",
            Description: "Hierarchical RBAC over Folders and Digital Assets with archived-asset guardrails."), ct);

        const string damSchema =
            """
            namespace BrandDamApp {
              entity Role;
              entity Folder in [Folder];
              entity User in [Role];
              entity Asset in [Folder] {
                owner: User,
                isArchived: Bool
              };

              action "View", "Download", "EditMetadata", "UploadVersion", "Publish", "Delete" appliesTo {
                principal: [User],
                resource: [Asset, Folder]
              };
            }
            """;

        const string damPoliciesV1 =
            """
            @id("global-viewer-read")
            permit (
              principal in BrandDamApp::Role::"Viewer",
              action in [BrandDamApp::Action::"View", BrandDamApp::Action::"Download"],
              resource
            );

            @id("global-publisher-all")
            permit (
              principal in BrandDamApp::Role::"Publisher",
              action,
              resource
            );
            """;

        const string damPoliciesV2 =
            """
            @id("global-viewer-read")
            permit (
              principal in BrandDamApp::Role::"Viewer",
              action in [BrandDamApp::Action::"View", BrandDamApp::Action::"Download"],
              resource
            );

            @id("editor-collaboration")
            permit (
              principal in BrandDamApp::Role::"Editor",
              action in [
                BrandDamApp::Action::"View",
                BrandDamApp::Action::"Download",
                BrandDamApp::Action::"EditMetadata",
                BrandDamApp::Action::"UploadVersion"
              ],
              resource
            );

            @id("global-publisher-all")
            permit (
              principal in BrandDamApp::Role::"Publisher",
              action,
              resource
            );

            @id("owner-self-service")
            permit (
              principal,
              action in [BrandDamApp::Action::"View", BrandDamApp::Action::"EditMetadata"],
              resource is BrandDamApp::Asset
            )
            when {
              resource.owner == principal
            };

            @id("forbid-archived-mutations")
            forbid (
              principal,
              action in [
                BrandDamApp::Action::"EditMetadata",
                BrandDamApp::Action::"UploadVersion",
                BrandDamApp::Action::"Delete"
              ],
              resource is BrandDamApp::Asset
            )
            when {
              resource.isArchived == true
            };
            """;

        await lifecycle.PublishBundleAsync("app_brand_dam", new PublishPolicyBundleRequest(
            Schema: damSchema,
            Policies: damPoliciesV1,
            ChangeNotes: "Initial Viewer and Publisher RBAC model"), "seed@platform.io", ct);

        await lifecycle.PublishBundleAsync("app_brand_dam", new PublishPolicyBundleRequest(
            Schema: damSchema,
            Policies: damPoliciesV2,
            ChangeNotes: "Add Editor role, owner self-service, and archived asset forbid guardrail"), "seed@platform.io", ct);

        await principals.GrantPermanentRoleAsync("app_brand_dam", "User", "alice", new GrantRoleRequest("Editor", "App-wide Marketing Editor (visible across all tenants)"), "seed@platform.io", ct);
        await principals.SyncEntitiesAsync("app_brand_dam", new SyncEntitiesRequest([
            new EntityInputDto("Folder", "emea-2026"),
            new EntityInputDto("Asset", "hero-banner-q4", [new EntityRefDto("Folder", "emea-2026")], new Dictionary<string, object?>
            {
                ["owner"] = "alice",
                ["isArchived"] = false
            })
        ]), ct);

        // Demonstrate N:1 Policy Profiles & Multi-Tenant App Assignment on app_brand_dam
        await lifecycle.CreatePolicyAsync("app_brand_dam", new CreateAppPolicyRequest(
            PolicyId: "enterprise-readonly",
            DisplayName: "Enterprise Strict Read-Only",
            Description: "Strict read-only policy for regulated enterprise tenants; blocks Delete & Publish."), ct);

        const string damStrictPolicy =
            """
            @id("enterprise-view-only")
            permit (
              principal in BrandDamApp::Role::"Editor",
              action == BrandDamApp::Action::"View",
              resource is BrandDamApp::Asset
            );
            """;

        await lifecycle.PublishBundleAsync("app_brand_dam", new PublishPolicyBundleRequest(
            Schema: damSchema,
            Policies: damStrictPolicy,
            ChangeNotes: "Initial enterprise strict read-only profile"), "seed@platform.io", ct, "enterprise-readonly");

        // Two tenants sharing the same "default" policy (N:1), plus one tenant on "enterprise-readonly"
        await lifecycle.RegisterOrUpdateTenantAsync("app_brand_dam", new RegisterAppTenantRequest("tenant_acme", "Acme Corp", "default"), ct);
        await lifecycle.RegisterOrUpdateTenantAsync("app_brand_dam", new RegisterAppTenantRequest("tenant_globex", "Globex Media", "default"), ct);
        await lifecycle.RegisterOrUpdateTenantAsync("app_brand_dam", new RegisterAppTenantRequest("tenant_bigbank", "BigBank Regulated", "enterprise-readonly"), ct);

        // -----------------------------------------------------------------------
        // App 2: GridTelemetryApp (Pure Fine-Grained ABAC + Safety Lockout Forbid)
        // -----------------------------------------------------------------------
        await lifecycle.RegisterAppAsync(new RegisterAppRequest(
            AppId: "app_grid_telemetry",
            Namespace: "GridTelemetryApp",
            DisplayName: "Grid Substation Telemetry & Control",
            Description: "Pure attribute-based authorization (clearance, region, MFA, corporate CIDR, safety lockout)."), ct);

        const string gridSchema =
            """
            namespace GridTelemetryApp {
              type RequestContext = {
                sourceIp: ipaddr,
                mfaVerified: Bool,
                onCallShiftActive: Bool,
                requestTimestampEpoch: Long
              };

              entity Operator {
                department: String,
                assignedRegions: Set<String>,
                clearanceLevel: Long,
                employmentType: String
              };

              entity SubstationAsset {
                region: String,
                ownerDepartment: String,
                classificationLevel: Long,
                safetyLockout: Bool,
                embargoUntilEpoch: Long
              };

              action "ReadTelemetry", "InspectSpecs", "Calibrate", "DispatchCommand", "Decommission" appliesTo {
                principal: [Operator],
                resource: [SubstationAsset],
                context: RequestContext
              };
            }
            """;

        const string gridPolicies =
            """
            @id("abac-regional-telemetry-read")
            permit (
              principal is GridTelemetryApp::Operator,
              action in [
                GridTelemetryApp::Action::"ReadTelemetry",
                GridTelemetryApp::Action::"InspectSpecs"
              ],
              resource is GridTelemetryApp::SubstationAsset
            )
            when {
              principal.assignedRegions.contains(resource.region) &&
              principal.clearanceLevel >= resource.classificationLevel &&
              context.requestTimestampEpoch >= resource.embargoUntilEpoch
            };

            @id("abac-critical-control")
            permit (
              principal is GridTelemetryApp::Operator,
              action in [
                GridTelemetryApp::Action::"Calibrate",
                GridTelemetryApp::Action::"DispatchCommand"
              ],
              resource is GridTelemetryApp::SubstationAsset
            )
            when {
              principal.employmentType == "FTE" &&
              principal.department == resource.ownerDepartment &&
              principal.assignedRegions.contains(resource.region) &&
              principal.clearanceLevel >= 4 &&
              context.mfaVerified == true &&
              context.onCallShiftActive == true &&
              context.sourceIp.isInRange(ip("10.24.0.0/16"))
            };

            @id("safety-lockout-forbid")
            forbid (
              principal,
              action in [
                GridTelemetryApp::Action::"Calibrate",
                GridTelemetryApp::Action::"DispatchCommand",
                GridTelemetryApp::Action::"Decommission"
              ],
              resource is GridTelemetryApp::SubstationAsset
            )
            when {
              resource.safetyLockout == true
            };
            """;

        await lifecycle.PublishBundleAsync("app_grid_telemetry", new PublishPolicyBundleRequest(
            Schema: gridSchema,
            Policies: gridPolicies,
            ChangeNotes: "Initial ABAC clearance, subnet CIDR, and safety lockout rules"), "seed@platform.io", ct);

        await principals.SyncEntitiesAsync("app_grid_telemetry", new SyncEntitiesRequest([
            new EntityInputDto("Operator", "u_42", [], new Dictionary<string, object?>
            {
                ["department"] = "Transmission",
                ["assignedRegions"] = new[] { "us-east", "us-central" },
                ["clearanceLevel"] = 4L,
                ["employmentType"] = "FTE"
            }),
            new EntityInputDto("SubstationAsset", "sub_east_09", [], new Dictionary<string, object?>
            {
                ["region"] = "us-east",
                ["ownerDepartment"] = "Transmission",
                ["classificationLevel"] = 3L,
                ["safetyLockout"] = false,
                ["embargoUntilEpoch"] = 0L
            })
        ]), ct);

        // -----------------------------------------------------------------------
        // App 3: MediaVaultApp (Polymorphic Users, ServicePrincipals, App-to-App M2M & JIT Roles)
        // -----------------------------------------------------------------------
        await lifecycle.RegisterAppAsync(new RegisterAppRequest(
            AppId: "app_media_vault",
            Namespace: "MediaVaultApp",
            DisplayName: "Enterprise Media Vault (M2M & JIT Roles)",
            Description: "Demonstrates ServicePrincipal daemons, cross-app ExternalApp M2M checks, and Temporary JIT user roles."), ct);

        const string vaultSchema =
            """
            namespace MediaVaultApp {
              entity Role;
              entity User in [Role] {
                department: String
              };
              entity ServicePrincipal in [Role] {
                workloadType: String,
                mtlsVerified: Bool
              };
              entity ExternalApp in [Role] {
                callerAppId: String,
                allowedScopes: Set<String>
              };
              entity Asset {
                classification: String,
                status: String
              };

              action "ReadAsset", "ReadMetadata" appliesTo {
                principal: [User, ServicePrincipal, ExternalApp],
                resource: [Asset]
              };
              action "WriteRendition" appliesTo {
                principal: [ServicePrincipal],
                resource: [Asset]
              };
              action "EmergencyPublish", "PurgeAsset" appliesTo {
                principal: [User, ServicePrincipal],
                resource: [Asset]
              };
            }
            """;

        const string vaultPolicies =
            """
            @id("shared-role-asset-reader")
            permit (
              principal in MediaVaultApp::Role::"AssetReader",
              action in [MediaVaultApp::Action::"ReadAsset", MediaVaultApp::Action::"ReadMetadata"],
              resource is MediaVaultApp::Asset
            )
            when {
              resource.classification != "Restricted"
            };

            @id("m2m-peer-app-metadata-sync")
            permit (
              principal is MediaVaultApp::ExternalApp,
              action == MediaVaultApp::Action::"ReadMetadata",
              resource is MediaVaultApp::Asset
            )
            when {
              principal in MediaVaultApp::Role::"CrossAppAnalytics" &&
              principal.allowedScopes.contains("assets.metadata.read")
            };

            @id("service-principal-transcoder")
            permit (
              principal is MediaVaultApp::ServicePrincipal,
              action == MediaVaultApp::Action::"WriteRendition",
              resource is MediaVaultApp::Asset
            )
            when {
              principal in MediaVaultApp::Role::"MediaPipeline" &&
              principal.mtlsVerified == true
            };

            @id("jit-temporary-emergency-publish")
            permit (
              principal is MediaVaultApp::User,
              action == MediaVaultApp::Action::"EmergencyPublish",
              resource is MediaVaultApp::Asset
            )
            when {
              principal in MediaVaultApp::Role::"EmergencyReleaseApprover"
            };

            @id("forbid-non-human-purge")
            forbid (
              principal is MediaVaultApp::ServicePrincipal,
              action == MediaVaultApp::Action::"PurgeAsset",
              resource
            );
            """;

        await lifecycle.PublishBundleAsync("app_media_vault", new PublishPolicyBundleRequest(
            Schema: vaultSchema,
            Policies: vaultPolicies,
            ChangeNotes: "Polymorphic User/ServicePrincipal/ExternalApp M2M & JIT EmergencyReleaseApprover policy"), "seed@platform.io", ct);

        await principals.RegisterServicePrincipalAsync("app_media_vault", new RegisterServicePrincipalRequest(
            PrincipalType: "ExternalApp",
            PrincipalId: "app_analytics_02",
            OAuthClientId: "client_analytics_prod_02",
            AssignedRoles: ["CrossAppAnalytics", "AssetReader"],
            Attributes: new Dictionary<string, object?>
            {
                ["callerAppId"] = "app_analytics_02",
                ["allowedScopes"] = new[] { "assets.metadata.read" }
            }), "seed@platform.io", ct);

        await principals.RegisterServicePrincipalAsync("app_media_vault", new RegisterServicePrincipalRequest(
            PrincipalType: "ServicePrincipal",
            PrincipalId: "sp_transcoder_01",
            OAuthClientId: "client_transcoder_daemon",
            AssignedRoles: ["MediaPipeline"],
            Attributes: new Dictionary<string, object?>
            {
                ["workloadType"] = "FFmpegWorker",
                ["mtlsVerified"] = true
            }), "seed@platform.io", ct);

        await principals.SyncEntitiesAsync("app_media_vault", new SyncEntitiesRequest([
            new EntityInputDto("User", "bob", [], new Dictionary<string, object?> { ["department"] = "ReleaseOps" }),
            new EntityInputDto("Asset", "launch-keynote", [], new Dictionary<string, object?>
            {
                ["classification"] = "Internal",
                ["status"] = "Staged"
            })
        ]), ct);

        // -----------------------------------------------------------------------
        // App 4: GlobalCorpOrg (4-Level Hierarchical Org Tree + Transitive Downward-Only Access,
        //        Clearance Forbids, Legal Hold Guardrails, Budget Approval Limits & Delegated Auditing)
        // -----------------------------------------------------------------------
        await lifecycle.RegisterAppAsync(new RegisterAppRequest(
            AppId: "app_global_corp_hierarchy",
            Namespace: "GlobalCorpOrg",
            DisplayName: "GlobalCorp Hierarchical Organization",
            Description: "4-level org hierarchy (Global HQ -> Region -> Division -> Team) where users access resources at their own org level or below, never above or across sibling branches, combined with clearance forbids, legal holds, budget approval limits, and compliance auditing."), ct);

        const string orgSchema =
            """
            namespace GlobalCorpOrg {
              entity Role;
              entity OrgUnit in [OrgUnit] {
                level: Long,
                regionCode: String
              };
              entity Project in [OrgUnit] {
                costCenter: String
              };
              entity User in [Role] {
                homeOrg: OrgUnit,
                clearanceLevel: Long,
                approvalLimit: Long
              };
              entity Document in [Project, OrgUnit] {
                classificationLevel: Long,
                legalHold: Bool,
                budgetAmount: Long
              };

              action "View", "Edit", "Delete", "ApproveBudget", "ExportAudit" appliesTo {
                principal: [User],
                resource: [Document]
              };
            }
            """;

        const string orgPolicies =
            """
            // 1. Downward-Only Hierarchical Access: OrgAdmin (Root/Exec) & OrgManager (Region/Division)
            //    Cedar's transitive `in` traverses Document -> Project -> Team -> Division -> Region -> Global HQ.
            //    Anything ABOVE principal.homeOrg or in a sibling branch evaluates `resource in principal.homeOrg` to FALSE.
            @id("org-admin-subtree-full")
            permit (
              principal in GlobalCorpOrg::Role::"OrgAdmin",
              action in [
                GlobalCorpOrg::Action::"View",
                GlobalCorpOrg::Action::"Edit",
                GlobalCorpOrg::Action::"Delete",
                GlobalCorpOrg::Action::"ExportAudit"
              ],
              resource is GlobalCorpOrg::Document
            )
            when {
              resource in principal.homeOrg
            };

            @id("org-manager-subtree-read-write")
            permit (
              principal in GlobalCorpOrg::Role::"OrgManager",
              action in [
                GlobalCorpOrg::Action::"View",
                GlobalCorpOrg::Action::"Edit"
              ],
              resource is GlobalCorpOrg::Document
            )
            when {
              resource in principal.homeOrg
            };

            @id("org-contributor-team-access")
            permit (
              principal in GlobalCorpOrg::Role::"OrgContributor",
              action in [
                GlobalCorpOrg::Action::"View",
                GlobalCorpOrg::Action::"Edit"
              ],
              resource is GlobalCorpOrg::Document
            )
            when {
              resource in principal.homeOrg
            };

            // 2. Hierarchical Budget Approval: must be inside user's org subtree AND within their approvalLimit
            @id("org-budget-approval-within-limit")
            permit (
              principal in GlobalCorpOrg::Role::"BudgetApprover",
              action == GlobalCorpOrg::Action::"ApproveBudget",
              resource is GlobalCorpOrg::Document
            )
            when {
              resource in principal.homeOrg &&
              resource.budgetAmount <= principal.approvalLimit
            };

            // 3. Delegated Compliance Auditor: read & export audit across their assigned org subtree (no mutations)
            @id("compliance-auditor-subtree-readonly")
            permit (
              principal in GlobalCorpOrg::Role::"ComplianceAuditor",
              action in [
                GlobalCorpOrg::Action::"View",
                GlobalCorpOrg::Action::"ExportAudit"
              ],
              resource is GlobalCorpOrg::Document
            )
            when {
              resource in principal.homeOrg
            };

            // 4. Forbid Guardrail: Clearance Level Enforcement (even inside your own org subtree!)
            @id("forbid-insufficient-clearance")
            forbid (
              principal is GlobalCorpOrg::User,
              action,
              resource is GlobalCorpOrg::Document
            )
            when {
              resource.classificationLevel > principal.clearanceLevel
            };

            // 5. Forbid Guardrail: Legal Hold freezes Edit & Delete for EVERYONE (even the Global CEO)
            @id("forbid-legal-hold-mutations")
            forbid (
              principal,
              action in [
                GlobalCorpOrg::Action::"Edit",
                GlobalCorpOrg::Action::"Delete"
              ],
              resource is GlobalCorpOrg::Document
            )
            when {
              resource.legalHold == true
            };
            """;

        await lifecycle.PublishBundleAsync("app_global_corp_hierarchy", new PublishPolicyBundleRequest(
            Schema: orgSchema,
            Policies: orgPolicies,
            ChangeNotes: "4-level hierarchical OrgUnit tree with downward-only access, clearance forbids, legal holds, budget limits, and compliance auditing"), "seed@platform.io", ct);

        // Sync 4-level OrgUnit hierarchy, Projects, Documents, and Users at every level
        await principals.SyncEntitiesAsync("app_global_corp_hierarchy", new SyncEntitiesRequest([
            // Level 0: Global HQ
            new EntityInputDto("OrgUnit", "corp_global", [], new Dictionary<string, object?> { ["level"] = 0L, ["regionCode"] = "GLOBAL" }),

            // Level 1: Regions
            new EntityInputDto("OrgUnit", "region_emea", [new EntityRefDto("OrgUnit", "corp_global")], new Dictionary<string, object?> { ["level"] = 1L, ["regionCode"] = "EMEA" }),
            new EntityInputDto("OrgUnit", "region_amer", [new EntityRefDto("OrgUnit", "corp_global")], new Dictionary<string, object?> { ["level"] = 1L, ["regionCode"] = "AMER" }),

            // Level 2: Divisions
            new EntityInputDto("OrgUnit", "div_emea_eng", [new EntityRefDto("OrgUnit", "region_emea")], new Dictionary<string, object?> { ["level"] = 2L, ["regionCode"] = "EMEA" }),
            new EntityInputDto("OrgUnit", "div_emea_fin", [new EntityRefDto("OrgUnit", "region_emea")], new Dictionary<string, object?> { ["level"] = 2L, ["regionCode"] = "EMEA" }),
            new EntityInputDto("OrgUnit", "div_amer_eng", [new EntityRefDto("OrgUnit", "region_amer")], new Dictionary<string, object?> { ["level"] = 2L, ["regionCode"] = "AMER" }),

            // Level 3: Teams
            new EntityInputDto("OrgUnit", "team_eu_platform", [new EntityRefDto("OrgUnit", "div_emea_eng")], new Dictionary<string, object?> { ["level"] = 3L, ["regionCode"] = "EMEA" }),
            new EntityInputDto("OrgUnit", "team_eu_payments", [new EntityRefDto("OrgUnit", "div_emea_fin")], new Dictionary<string, object?> { ["level"] = 3L, ["regionCode"] = "EMEA" }),

            // Projects inside Teams / Divisions
            new EntityInputDto("Project", "proj_k8s_mesh", [new EntityRefDto("OrgUnit", "team_eu_platform")], new Dictionary<string, object?> { ["costCenter"] = "CC-EU-401" }),
            new EntityInputDto("Project", "proj_sepa_core", [new EntityRefDto("OrgUnit", "team_eu_payments")], new Dictionary<string, object?> { ["costCenter"] = "CC-EU-502" }),

            // Documents at every level of the hierarchy (plus edge cases: legalHold & high classificationLevel)
            new EntityInputDto("Document", "doc_global_strategy", [new EntityRefDto("OrgUnit", "corp_global")], new Dictionary<string, object?> { ["classificationLevel"] = 4L, ["legalHold"] = false, ["budgetAmount"] = 5000000L }),
            new EntityInputDto("Document", "doc_emea_q4_plan", [new EntityRefDto("OrgUnit", "region_emea")], new Dictionary<string, object?> { ["classificationLevel"] = 3L, ["legalHold"] = false, ["budgetAmount"] = 250000L }),
            new EntityInputDto("Document", "doc_emea_eng_arch", [new EntityRefDto("OrgUnit", "div_emea_eng")], new Dictionary<string, object?> { ["classificationLevel"] = 2L, ["legalHold"] = false, ["budgetAmount"] = 80000L }),
            new EntityInputDto("Document", "doc_emea_eng_ma_secret", [new EntityRefDto("OrgUnit", "div_emea_eng")], new Dictionary<string, object?> { ["classificationLevel"] = 5L, ["legalHold"] = false, ["budgetAmount"] = 1000000L }),
            new EntityInputDto("Document", "doc_eu_platform_spec", [new EntityRefDto("Project", "proj_k8s_mesh")], new Dictionary<string, object?> { ["classificationLevel"] = 2L, ["legalHold"] = false, ["budgetAmount"] = 45000L }),
            new EntityInputDto("Document", "doc_eu_payments_ledger", [new EntityRefDto("Project", "proj_sepa_core")], new Dictionary<string, object?> { ["classificationLevel"] = 3L, ["legalHold"] = true, ["budgetAmount"] = 120000L }),
            new EntityInputDto("Document", "doc_amer_roadmap", [new EntityRefDto("OrgUnit", "div_amer_eng")], new Dictionary<string, object?> { ["classificationLevel"] = 2L, ["legalHold"] = false, ["budgetAmount"] = 90000L }),

            // Users placed at each level (Level 0, Level 1, Level 2, Level 3 + Delegated EMEA Auditor)
            new EntityInputDto("User", "ceo_elena", [], new Dictionary<string, object?> { ["homeOrg"] = "corp_global", ["clearanceLevel"] = 5L, ["approvalLimit"] = 10000000L }),
            new EntityInputDto("User", "vp_marcus", [], new Dictionary<string, object?> { ["homeOrg"] = "region_emea", ["clearanceLevel"] = 4L, ["approvalLimit"] = 500000L }),
            new EntityInputDto("User", "dir_priya", [], new Dictionary<string, object?> { ["homeOrg"] = "div_emea_eng", ["clearanceLevel"] = 3L, ["approvalLimit"] = 100000L }),
            new EntityInputDto("User", "eng_lucas", [], new Dictionary<string, object?> { ["homeOrg"] = "team_eu_platform", ["clearanceLevel"] = 2L, ["approvalLimit"] = 0L }),
            new EntityInputDto("User", "auditor_sofia", [], new Dictionary<string, object?> { ["homeOrg"] = "region_emea", ["clearanceLevel"] = 4L, ["approvalLimit"] = 0L })
        ]), ct);

        await principals.GrantPermanentRoleAsync("app_global_corp_hierarchy", "User", "ceo_elena", new GrantRoleRequest("OrgAdmin", "Level 0 Global CEO"), "seed@platform.io", ct);
        await principals.GrantPermanentRoleAsync("app_global_corp_hierarchy", "User", "ceo_elena", new GrantRoleRequest("BudgetApprover", "Global Budget Authority"), "seed@platform.io", ct);
        await principals.GrantPermanentRoleAsync("app_global_corp_hierarchy", "User", "vp_marcus", new GrantRoleRequest("OrgManager", "Level 1 EMEA VP"), "seed@platform.io", ct);
        await principals.GrantPermanentRoleAsync("app_global_corp_hierarchy", "User", "vp_marcus", new GrantRoleRequest("BudgetApprover", "EMEA Budget Authority ($500k)"), "seed@platform.io", ct);
        await principals.GrantPermanentRoleAsync("app_global_corp_hierarchy", "User", "dir_priya", new GrantRoleRequest("OrgManager", "Level 2 EMEA Engineering Director"), "seed@platform.io", ct);
        await principals.GrantPermanentRoleAsync("app_global_corp_hierarchy", "User", "dir_priya", new GrantRoleRequest("BudgetApprover", "Division Budget Authority ($100k)"), "seed@platform.io", ct);
        await principals.GrantPermanentRoleAsync("app_global_corp_hierarchy", "User", "eng_lucas", new GrantRoleRequest("OrgContributor", "Level 3 EU Platform Engineer"), "seed@platform.io", ct);
        await principals.GrantPermanentRoleAsync("app_global_corp_hierarchy", "User", "auditor_sofia", new GrantRoleRequest("ComplianceAuditor", "Level 1 EMEA Delegated Compliance Auditor"), "seed@platform.io", ct);
    }
}
