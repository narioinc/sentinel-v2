using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Engines.Cedar.Compilation;
using Platform.Authz.Engines.Cedar.Evaluation;
using Platform.Authz.Infrastructure.Audit;
using Platform.Authz.Infrastructure.Caching;
using Platform.Authz.Infrastructure.Persistence;
using Platform.Authz.Infrastructure.Pip;
using Xunit;

namespace Platform.Authz.UnitTests;

/// <summary>
/// Compiles and evaluates all industry-aligned Cedar blueprints from docs-site/docs/examples/
/// against Sentinel's real CedarBundleCompiler and CedarAuthorizationEngine.
/// Guarantees every documented schema and policy compiles cleanly and produces exact Allow/Deny decisions.
/// </summary>
public sealed class IndustryCedarPolicyTests
{
    private readonly CedarAuthorizationEngine _engine;

    public IndustryCedarPolicyTests()
    {
        var services = new ServiceCollection();
        services.AddHybridCache();
        var sp = services.BuildServiceProvider();
        var cache = sp.GetRequiredService<HybridCache>();
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero));
        var store = new InMemoryAuthzStore(clock);
        var compiler = new CedarBundleCompiler();
        var policyCache = new TenantPolicyCache(store, compiler, cache, NullLogger<TenantPolicyCache>.Instance);
        var hydrator = new TimeAwareEntitySliceHydrator(store, cache, clock);
        var audit = new ChannelAuditSink();
        _engine = new CedarAuthorizationEngine(policyCache, hydrator, compiler, audit, clock);
    }

    private (bool Allowed, IReadOnlyList<string> DeterminingPolicies) Eval(
        string ns,
        string schema,
        string policies,
        PrincipalCheckInputDto principal,
        string action,
        ResourceCheckInputDto resource,
        IReadOnlyDictionary<string, object?>? context = null,
        IReadOnlyList<EntityInputDto>? extraEntities = null)
    {
        var req = new PlaygroundEvaluateRequest(
            Namespace: ns,
            Policies: policies,
            Schema: schema,
            Principal: principal,
            Action: action,
            Resource: resource,
            Context: context,
            AdditionalEntities: extraEntities);

        var res = _engine.EvaluatePlaygroundAsync(req).GetAwaiter().GetResult();
        return (res.Allowed, res.DeterminingPolicies);
    }

    // =========================================================================
    // 1. Banking & FinTech — Wire Transfer Approval & Separation of Duties (6 cases)
    // =========================================================================
    private const string FintechSchema = """
        namespace TreasuryBank {
          entity Role;
          entity User in [Role];
          entity WireTransfer {
            amountCents: Long,
            initiator: User,
            isSanctionedDestination: Bool
          };
          action "InitiateWire", "ViewWire", "ApproveWire", "CancelWire" appliesTo {
            principal: [User],
            resource: [WireTransfer],
            context: { mfaVerified: Bool }
          };
        }
        """;

    private const string FintechPolicies = """
        @id("analyst-approve-up-to-10k")
        permit (principal in TreasuryBank::Role::"TreasuryAnalyst", action == TreasuryBank::Action::"ApproveWire", resource is TreasuryBank::WireTransfer)
        when { resource.amountCents <= 1000000 };

        @id("vp-approve-up-to-250k")
        permit (principal in TreasuryBank::Role::"TreasuryVP", action == TreasuryBank::Action::"ApproveWire", resource is TreasuryBank::WireTransfer)
        when { resource.amountCents <= 25000000 };

        @id("officer-approve-high-value-with-mfa")
        permit (principal in TreasuryBank::Role::"TreasuryOfficer", action == TreasuryBank::Action::"ApproveWire", resource is TreasuryBank::WireTransfer)
        when { context.mfaVerified == true };

        @id("forbid-maker-checker-self-approval")
        forbid (principal, action == TreasuryBank::Action::"ApproveWire", resource is TreasuryBank::WireTransfer)
        when { resource.initiator == principal };

        @id("forbid-sanctioned-destinations")
        forbid (principal, action in [TreasuryBank::Action::"InitiateWire", TreasuryBank::Action::"ApproveWire"], resource is TreasuryBank::WireTransfer)
        when { resource.isSanctionedDestination == true };
        """;

    [Theory]
    [InlineData("bob", "TreasuryAnalyst", 500000, "alice", false, false, true)]     // $5k <= $10k -> Allow
    [InlineData("bob", "TreasuryAnalyst", 2000000, "alice", false, false, false)]   // $20k > $10k -> Deny
    [InlineData("bob", "TreasuryVP", 20000000, "alice", false, false, true)]         // $200k <= $250k -> Allow
    [InlineData("bob", "TreasuryOfficer", 50000000, "alice", false, false, false)]   // >$250k without MFA -> Deny
    [InlineData("bob", "TreasuryOfficer", 50000000, "alice", false, true, true)]     // >$250k with MFA -> Allow
    [InlineData("alice", "TreasuryOfficer", 50000000, "alice", false, true, false)]  // Maker-Checker self-approval -> Forbid
    [InlineData("bob", "TreasuryOfficer", 500000, "alice", true, true, false)]       // Sanctioned destination -> Forbid
    public void Fintech_WireTransfer_EnforcesTieredLimitsMfaAndSoD(
        string approver, string role, long amountCents, string initiator, bool sanctioned, bool mfa, bool expected)
    {
        var (allowed, _) = Eval(
            "TreasuryBank",
            FintechSchema,
            FintechPolicies,
            new PrincipalCheckInputDto("User", approver, [role]),
            "ApproveWire",
            new ResourceCheckInputDto("WireTransfer", "w-1", Attributes: new Dictionary<string, object?>
            {
                ["amountCents"] = amountCents,
                ["initiator"] = initiator,
                ["isSanctionedDestination"] = sanctioned,
            }),
            context: new Dictionary<string, object?> { ["mfaVerified"] = mfa },
            extraEntities: [new EntityInputDto("User", initiator)]);

        Assert.Equal(expected, allowed);
    }

    // =========================================================================
    // 2. Healthcare (HIPAA) — Clinical EHR & Break-Glass Access (5 cases)
    // =========================================================================
    private const string EhrSchema = """
        namespace HospitalEhr {
          entity Role;
          entity Clinician in [Role] { department: String, clearance: String };
          entity Chart { department: String, sensitivity: String };
          action "ReadChart", "UpdateChart", "ExportChart", "DeleteChart" appliesTo {
            principal: [Clinician],
            resource: [Chart],
            context: { isEmergency: Bool, breakGlassTicket: String }
          };
        }
        """;

    private const string EhrPolicies = """
        @id("care-team-read-write")
        permit (principal in HospitalEhr::Role::"AttendingPhysician", action in [HospitalEhr::Action::"ReadChart", HospitalEhr::Action::"UpdateChart"], resource is HospitalEhr::Chart)
        when { principal.department == resource.department };

        @id("break-glass-emergency-read")
        permit (principal in HospitalEhr::Role::"AttendingPhysician", action == HospitalEhr::Action::"ReadChart", resource is HospitalEhr::Chart)
        when { context.isEmergency == true && context.breakGlassTicket != "" };

        @id("forbid-restricted-without-clearance")
        forbid (principal, action, resource is HospitalEhr::Chart)
        when { resource.sensitivity == "restricted" && principal.clearance != "restricted" && !(context.isEmergency == true && context.breakGlassTicket != "") };

        @id("forbid-export-or-delete-during-break-glass")
        forbid (principal, action in [HospitalEhr::Action::"ExportChart", HospitalEhr::Action::"DeleteChart"], resource is HospitalEhr::Chart)
        when { context.isEmergency == true };
        """;

    [Theory]
    [InlineData("cardiology", "standard", "cardiology", "standard", "ReadChart", false, "", true)]
    [InlineData("cardiology", "standard", "psychiatry", "restricted", "ReadChart", false, "", false)]
    [InlineData("er", "standard", "psychiatry", "restricted", "ReadChart", true, "ER-4419", true)]
    [InlineData("er", "standard", "psychiatry", "restricted", "ReadChart", true, "", false)]
    [InlineData("cardiology", "restricted", "cardiology", "restricted", "ExportChart", true, "ER-4419", false)]
    public void Healthcare_Ehr_EnforcesMinimumNecessaryAndBreakGlass(
        string pDept, string pClear, string rDept, string rSens, string action, bool isEmerg, string ticket, bool expected)
    {
        var (allowed, _) = Eval(
            "HospitalEhr",
            EhrSchema,
            EhrPolicies,
            new PrincipalCheckInputDto("Clinician", "dr-1", ["AttendingPhysician"],
                new Dictionary<string, object?> { ["department"] = pDept, ["clearance"] = pClear }),
            action,
            new ResourceCheckInputDto("Chart", "c-1", Attributes: new Dictionary<string, object?>
            {
                ["department"] = rDept,
                ["sensitivity"] = rSens,
            }),
            context: new Dictionary<string, object?> { ["isEmergency"] = isEmerg, ["breakGlassTicket"] = ticket });

        Assert.Equal(expected, allowed);
    }

    // =========================================================================
    // 3. Cloud & DevOps — Change Freeze + JIT IncidentResponder (5 cases)
    // =========================================================================
    private const string CloudSchema = """
        namespace CloudPlatform {
          entity Role;
          entity Cluster { tier: String, costCenter: String };
          entity Engineer in [Role] { costCenter: String };
          action "ViewMetrics", "Deploy", "Scale", "DestroyCluster" appliesTo {
            principal: [Engineer],
            resource: [Cluster],
            context: { changeFreezeActive: Bool, incidentId: String }
          };
        }
        """;

    private const string CloudPolicies = """
        @id("engineer-staging")
        permit (principal in CloudPlatform::Role::"AppEngineer", action in [CloudPlatform::Action::"ViewMetrics", CloudPlatform::Action::"Deploy"], resource is CloudPlatform::Cluster)
        when { resource.tier == "staging" && resource.costCenter == principal.costCenter };

        @id("sre-prod")
        permit (principal in CloudPlatform::Role::"SRE", action in [CloudPlatform::Action::"ViewMetrics", CloudPlatform::Action::"Deploy", CloudPlatform::Action::"DestroyCluster"], resource is CloudPlatform::Cluster);

        @id("jit-incident-responder")
        permit (principal in CloudPlatform::Role::"IncidentResponder", action == CloudPlatform::Action::"Deploy", resource is CloudPlatform::Cluster)
        when { context.incidentId != "" };

        @id("forbid-prod-change-freeze")
        forbid (principal, action in [CloudPlatform::Action::"Deploy", CloudPlatform::Action::"Scale", CloudPlatform::Action::"DestroyCluster"], resource is CloudPlatform::Cluster)
        when { resource.tier == "prod" && context.changeFreezeActive == true && !(principal in CloudPlatform::Role::"IncidentResponder" && context.incidentId != "") };

        @id("forbid-prod-destroy-always")
        forbid (principal, action == CloudPlatform::Action::"DestroyCluster", resource is CloudPlatform::Cluster)
        when { resource.tier == "prod" };
        """;

    [Theory]
    [InlineData("AppEngineer", "payments", "staging", "payments", "Deploy", true, "", true)]
    [InlineData("AppEngineer", "payments", "staging", "billing", "Deploy", false, "", false)]
    [InlineData("SRE", "payments", "prod", "payments", "Deploy", true, "", false)]
    [InlineData("IncidentResponder", "payments", "prod", "payments", "Deploy", true, "INC-991", true)]
    [InlineData("SRE", "payments", "prod", "payments", "DestroyCluster", false, "", false)]
    public void CloudDevOps_EnforcesChangeFreezeAndBlastRadiusCaps(
        string role, string pCc, string tier, string rCc, string action, bool freeze, string incId, bool expected)
    {
        var (allowed, _) = Eval(
            "CloudPlatform",
            CloudSchema,
            CloudPolicies,
            new PrincipalCheckInputDto("Engineer", "eng-1", [role], new Dictionary<string, object?> { ["costCenter"] = pCc }),
            action,
            new ResourceCheckInputDto("Cluster", "eks-1", Attributes: new Dictionary<string, object?> { ["tier"] = tier, ["costCenter"] = rCc }),
            context: new Dictionary<string, object?> { ["changeFreezeActive"] = freeze, ["incidentId"] = incId });

        Assert.Equal(expected, allowed);
    }

    // =========================================================================
    // 4. E-Commerce Marketplace — Seller Isolation & Chargeback Guardrails (4 cases)
    // =========================================================================
    private const string EcomSchema = """
        namespace Marketplace {
          entity Role;
          entity User in [Role] { sellerId: String };
          entity Order { sellerId: String, amountCents: Long, status: String, hasChargebackDispute: Bool };
          action "ViewOrder", "FulfillOrder", "CancelOrder", "IssueRefund" appliesTo {
            principal: [User],
            resource: [Order]
          };
        }
        """;

    private const string EcomPolicies = """
        @id("seller-own-orders")
        permit (principal in Marketplace::Role::"SellerAdmin", action in [Marketplace::Action::"ViewOrder", Marketplace::Action::"FulfillOrder", Marketplace::Action::"CancelOrder"], resource is Marketplace::Order)
        when { resource.sellerId == principal.sellerId };

        @id("support-refund-100")
        permit (principal in Marketplace::Role::"SupportAgent", action == Marketplace::Action::"IssueRefund", resource is Marketplace::Order)
        when { resource.amountCents <= 10000 };

        @id("finance-unlimited-refund")
        permit (principal in Marketplace::Role::"FinanceAdmin", action == Marketplace::Action::"IssueRefund", resource is Marketplace::Order);

        @id("forbid-cancel-shipped")
        forbid (principal, action == Marketplace::Action::"CancelOrder", resource is Marketplace::Order)
        when { resource.status == "shipped" };

        @id("forbid-chargeback-non-finance")
        forbid (principal, action == Marketplace::Action::"IssueRefund", resource is Marketplace::Order)
        when { resource.hasChargebackDispute == true && !(principal in Marketplace::Role::"FinanceAdmin") };
        """;

    [Theory]
    [InlineData("SellerAdmin", "acme", "acme", 5000, "paid", false, "FulfillOrder", true)]
    [InlineData("SellerAdmin", "acme", "globex", 5000, "paid", false, "FulfillOrder", false)]
    [InlineData("SellerAdmin", "acme", "acme", 5000, "shipped", false, "CancelOrder", false)]
    [InlineData("SupportAgent", "", "acme", 5000, "paid", true, "IssueRefund", false)]
    [InlineData("FinanceAdmin", "", "acme", 500000, "paid", true, "IssueRefund", true)]
    public void Ecommerce_EnforcesSellerIsolationAndChargebackGuardrails(
        string role, string pSeller, string rSeller, long amt, string status, bool dispute, string action, bool expected)
    {
        var (allowed, _) = Eval(
            "Marketplace",
            EcomSchema,
            EcomPolicies,
            new PrincipalCheckInputDto("User", "u-1", [role], new Dictionary<string, object?> { ["sellerId"] = pSeller }),
            action,
            new ResourceCheckInputDto("Order", "ord-1", Attributes: new Dictionary<string, object?>
            {
                ["sellerId"] = rSeller,
                ["amountCents"] = amt,
                ["status"] = status,
                ["hasChargebackDispute"] = dispute,
            }));

        Assert.Equal(expected, allowed);
    }

    // =========================================================================
    // 5. Media DRM — Geo-Fencing, Embargo & Contractor Master Lock (4 cases)
    // =========================================================================
    private const string MediaSchema = """
        namespace MediaStudio {
          entity Role;
          entity User in [Role] { employmentType: String };
          entity MediaAsset { embargoUntilEpoch: Long, licensedRegions: Set<String>, isMaster: Bool };
          action "StreamProxy", "DownloadMaster" appliesTo {
            principal: [User],
            resource: [MediaAsset],
            context: { country: String, nowEpoch: Long }
          };
        }
        """;

    private const string MediaPolicies = """
        @id("sub-geo-stream")
        permit (principal in MediaStudio::Role::"Subscriber", action == MediaStudio::Action::"StreamProxy", resource is MediaStudio::MediaAsset)
        when { resource.licensedRegions.contains(context.country) };

        @id("agency-editor")
        permit (principal in MediaStudio::Role::"AgencyEditor", action in [MediaStudio::Action::"StreamProxy", MediaStudio::Action::"DownloadMaster"], resource is MediaStudio::MediaAsset);

        @id("forbid-embargo")
        forbid (principal, action == MediaStudio::Action::"StreamProxy", resource is MediaStudio::MediaAsset)
        when { context.nowEpoch < resource.embargoUntilEpoch };

        @id("forbid-contractor-master")
        forbid (principal, action == MediaStudio::Action::"DownloadMaster", resource is MediaStudio::MediaAsset)
        when { principal.employmentType == "contractor" && resource.isMaster == true };
        """;

    [Theory]
    [InlineData("Subscriber", "external", "StreamProxy", "US", 2000, 1000, false, true)]
    [InlineData("Subscriber", "external", "StreamProxy", "JP", 2000, 1000, false, false)]
    [InlineData("Subscriber", "external", "StreamProxy", "US", 500, 1000, false, false)]
    [InlineData("AgencyEditor", "contractor", "DownloadMaster", "US", 2000, 1000, true, false)]
    [InlineData("AgencyEditor", "fte", "DownloadMaster", "US", 2000, 1000, true, true)]
    public void MediaDrm_EnforcesGeoLicensingEmbargoesAndContractorLimits(
        string role, string empType, string action, string country, long nowEpoch, long embargo, bool isMaster, bool expected)
    {
        var (allowed, _) = Eval(
            "MediaStudio",
            MediaSchema,
            MediaPolicies,
            new PrincipalCheckInputDto("User", "u-1", [role], new Dictionary<string, object?> { ["employmentType"] = empType }),
            action,
            new ResourceCheckInputDto("MediaAsset", "m-1", Attributes: new Dictionary<string, object?>
            {
                ["embargoUntilEpoch"] = embargo,
                ["licensedRegions"] = new[] { "US", "GB", "DE" },
                ["isMaster"] = isMaster,
            }),
            context: new Dictionary<string, object?> { ["country"] = country, ["nowEpoch"] = nowEpoch });

        Assert.Equal(expected, allowed);
    }

    // =========================================================================
    // 6. Legal & M&A — Ethical Wall Overriding ManagingPartner + AEO (4 cases)
    // =========================================================================
    private const string LegalSchema = """
        namespace LegalVdr {
          entity Role;
          entity Person in [Role] { activeDeals: Set<String>, conflictedDeals: Set<String>, isLicensedCounsel: Bool };
          entity Document { dealId: String, attorneysEyesOnly: Bool };
          action "ViewWatermarked", "DownloadOriginal" appliesTo {
            principal: [Person],
            resource: [Document]
          };
        }
        """;

    private const string LegalPolicies = """
        @id("managing-partner")
        permit (principal in LegalVdr::Role::"ManagingPartner", action, resource is LegalVdr::Document);

        @id("external-bidder")
        permit (principal in LegalVdr::Role::"ExternalBidder", action == LegalVdr::Action::"ViewWatermarked", resource is LegalVdr::Document)
        when { principal.activeDeals.contains(resource.dealId) };

        @id("forbid-ethical-wall")
        forbid (principal, action, resource is LegalVdr::Document)
        when { principal.conflictedDeals.contains(resource.dealId) };

        @id("forbid-aeo-non-counsel")
        forbid (principal, action, resource is LegalVdr::Document)
        when { resource.attorneysEyesOnly == true && principal.isLicensedCounsel == false };
        """;

    [Theory]
    [InlineData("ManagingPartner", true, "deal-apollo", false, "DownloadOriginal", true)]
    [InlineData("ManagingPartner", true, "deal-titan", false, "ViewWatermarked", false)]   // Ethical wall!
    [InlineData("ExternalBidder", false, "deal-apollo", false, "ViewWatermarked", true)]
    [InlineData("ExternalBidder", false, "deal-apollo", true, "ViewWatermarked", false)]   // AEO non-counsel!
    public void LegalVdr_EnforcesEthicalWallsAndAeo(
        string role, bool isCounsel, string dealId, bool aeo, string action, bool expected)
    {
        var (allowed, _) = Eval(
            "LegalVdr",
            LegalSchema,
            LegalPolicies,
            new PrincipalCheckInputDto("Person", "p-1", [role], new Dictionary<string, object?>
            {
                ["activeDeals"] = new[] { "deal-apollo" },
                ["conflictedDeals"] = new[] { "deal-titan" },
                ["isLicensedCounsel"] = isCounsel,
            }),
            action,
            new ResourceCheckInputDto("Document", "d-1", Attributes: new Dictionary<string, object?>
            {
                ["dealId"] = dealId,
                ["attorneysEyesOnly"] = aeo,
            }));

        Assert.Equal(expected, allowed);
    }
}
