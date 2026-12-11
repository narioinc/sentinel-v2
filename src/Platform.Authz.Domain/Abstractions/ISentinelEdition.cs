using Platform.Authz.Contracts.Dtos;

namespace Platform.Authz.Domain.Abstractions;

public static class SentinelEditions
{
    public const string Oss = "oss";
    public const string Enterprise = "enterprise";
}

public static class SentinelFeatures
{
    public const string SamlSso = "saml-sso";
    public const string FourEyesApproval = "four-eyes-approval";
    public const string AuditReplay = "audit-replay";
    public const string AuditHashChain = "audit-hash-chain";
    public const string ScimProvisioning = "scim-provisioning";

    // Enterprise Suite (Sections 1 & 2 — BSL 1.1 -> GPLv2 after 4 years)
    public const string AccessReviews = "access-reviews";
    public const string PolicyTestSuites = "policy-test-suites";
    public const string SiemWebhooks = "siem-webhooks";
    public const string BlastRadiusAnalytics = "blast-radius-analytics";
    public const string GitOpsSignedBundles = "gitops-signed-bundles";
    public const string JitBreakGlass = "jit-break-glass";
    public const string EnvPromotionPipelines = "env-promotion-pipelines";

    public static readonly IReadOnlyList<string> AllEnterprise =
    [
        SamlSso,
        FourEyesApproval,
        AuditReplay,
        AuditHashChain,
        ScimProvisioning,
        AccessReviews,
        PolicyTestSuites,
        SiemWebhooks,
        BlastRadiusAnalytics,
        GitOpsSignedBundles,
        JitBreakGlass,
        EnvPromotionPipelines
    ];
}

public sealed class EnterpriseFeatureUnavailableException(string feature, string? detail = null)
    : InvalidOperationException(detail ?? $"Feature '{feature}' requires Sentinel Enterprise Edition with a valid license.")
{
    public string Feature { get; } = feature;
}

public interface ISentinelEditionInfo
{
    string Edition { get; }
    string LicenseStatus { get; }
    string? LicensedOrg { get; }
    DateTimeOffset? LicenseExpiresAtUtc { get; }
    IReadOnlyList<string> EnabledFeatures { get; }
    bool IsFeatureEnabled(string feature);
}

public sealed record ValidatedSamlAssertion(
    string AssertionId,
    string NameId,
    string Email,
    string DisplayName,
    IReadOnlyList<string> Groups,
    DateTimeOffset NotOnOrAfterUtc);

public interface ISamlCertificateValidator
{
    void ValidateCertificatePem(string certificatePem);
}

public interface IPolicyGovernanceService
{
    Task<PolicyReplayResultDto> ReplayHistoricalAuditAsync(
        string appId,
        string policyId,
        long candidateVersion,
        PolicyReplayRequest request,
        CancellationToken ct = default);

    Task<AppGovernanceSettingsDto> GetGovernanceSettingsAsync(
        string appId,
        CancellationToken ct = default);

    Task<AppGovernanceSettingsDto> UpdateGovernanceSettingsAsync(
        string appId,
        UpdateAppGovernanceSettingsRequest request,
        string actor,
        CancellationToken ct = default);

    Task<PolicyApprovalRequestDto> SubmitApprovalRequestAsync(
        string appId,
        string policyId,
        long targetVersion,
        CreatePolicyApprovalRequest request,
        string requestedBy,
        CancellationToken ct = default);

    Task<IReadOnlyList<PolicyApprovalRequestDto>> ListApprovalRequestsAsync(
        string appId,
        CancellationToken ct = default);

    Task<PolicyApprovalRequestDto> ApproveRequestAsync(
        string appId,
        string approvalId,
        string reviewer,
        ReviewPolicyApprovalRequest request,
        CancellationToken ct = default);

    Task<PolicyApprovalRequestDto> RejectRequestAsync(
        string appId,
        string approvalId,
        string reviewer,
        ReviewPolicyApprovalRequest request,
        CancellationToken ct = default);

    Task<(IReadOnlyList<ChainedAuditEventDto> Chained, AuditChainVerificationDto Verification)>
        BuildAndVerifyAuditChainAsync(
            string appId,
            int limit = 500,
            bool persistCheckpoint = true,
            CancellationToken ct = default);

    string FormatAuditAsNdjson(IReadOnlyList<ChainedAuditEventDto> events);
    string FormatAuditAsCsv(IReadOnlyList<ChainedAuditEventDto> events);

    Task<ScimListResponseDto<ScimUserResourceDto>> ListScimUsersAsync(
        string appId,
        string? tenantId = null,
        CancellationToken ct = default);

    Task<ScimUserResourceDto> ProvisionScimUserAsync(
        string appId,
        ScimCreateUserRequest req,
        CancellationToken ct = default);

    Task<bool> DeprovisionScimUserAsync(
        string appId,
        string userId,
        string? tenantId = null,
        CancellationToken ct = default);

    Task<ScimListResponseDto<ScimGroupResourceDto>> ListScimGroupsAsync(
        string appId,
        string? tenantId = null,
        CancellationToken ct = default);

    Task<ScimGroupResourceDto> ProvisionScimGroupAsync(
        string appId,
        ScimCreateGroupRequest req,
        string actor,
        CancellationToken ct = default);

    Task<ScimGroupResourceDto> PatchScimGroupAsync(
        string appId,
        string groupName,
        ScimPatchGroupRequest req,
        string actor,
        CancellationToken ct = default);
}
