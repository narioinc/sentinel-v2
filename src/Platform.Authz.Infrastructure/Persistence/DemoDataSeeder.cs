using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Infrastructure.Persistence;

/// <summary>
/// Seeds three realistic multi-tenant reference applications (Hierarchical RBAC, Pure ABAC, and M2M + Temporary JIT Roles)
/// when the database is empty so Admin UI, Policy Playground, and API checks can be explored immediately.
/// </summary>
public static class DemoDataSeeder
{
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
    }
}
