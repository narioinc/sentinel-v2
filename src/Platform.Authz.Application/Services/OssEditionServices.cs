using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Application.Services;

/// <summary>
/// Default OSS Edition metadata. Registered when Sentinel is compiled without the ee/ Enterprise module.
/// </summary>
public sealed class OssEditionInfo : ISentinelEditionInfo
{
    public string Edition => SentinelEditions.Oss;
    public string LicenseStatus => "oss";
    public string? LicensedOrg => null;
    public DateTimeOffset? LicenseExpiresAtUtc => null;
    public IReadOnlyList<string> EnabledFeatures => Array.Empty<string>();
    public bool IsFeatureEnabled(string feature) => false;
}

/// <summary>
/// OSS fallback certificate validator — rejects SAML configuration because SAML 2.0 is an Enterprise feature.
/// </summary>
public sealed class OssSamlCertificateValidator : ISamlCertificateValidator
{
    public void ValidateCertificatePem(string certificatePem) =>
        throw new EnterpriseFeatureUnavailableException(SentinelFeatures.SamlSso);
}

/// <summary>
/// OSS no-op governance service: direct policy activation is always allowed (4-Eyes is off),
/// while Enterprise-only governance, replay, hash-chain, and SCIM operations throw EnterpriseFeatureUnavailableException.
/// </summary>
public sealed class OssNoOpGovernanceService : IPolicyGovernanceService
{
    public Task<AppGovernanceSettingsDto> GetGovernanceSettingsAsync(string appId, CancellationToken ct = default) =>
        Task.FromResult(new AppGovernanceSettingsDto(appId, RequireFourEyesApproval: false, UpdatedBy: null, UpdatedAtUtc: null));

    public Task<PolicyReplayResultDto> ReplayHistoricalAuditAsync(string appId, string policyId, long candidateVersion, PolicyReplayRequest request, CancellationToken ct = default) =>
        throw new EnterpriseFeatureUnavailableException(SentinelFeatures.AuditReplay);

    public Task<AppGovernanceSettingsDto> UpdateGovernanceSettingsAsync(string appId, UpdateAppGovernanceSettingsRequest request, string actor, CancellationToken ct = default) =>
        throw new EnterpriseFeatureUnavailableException(SentinelFeatures.FourEyesApproval);

    public Task<PolicyApprovalRequestDto> SubmitApprovalRequestAsync(string appId, string policyId, long targetVersion, CreatePolicyApprovalRequest request, string requestedBy, CancellationToken ct = default) =>
        throw new EnterpriseFeatureUnavailableException(SentinelFeatures.FourEyesApproval);

    public Task<IReadOnlyList<PolicyApprovalRequestDto>> ListApprovalRequestsAsync(string appId, CancellationToken ct = default) =>
        throw new EnterpriseFeatureUnavailableException(SentinelFeatures.FourEyesApproval);

    public Task<PolicyApprovalRequestDto> ApproveRequestAsync(string appId, string approvalId, string reviewer, ReviewPolicyApprovalRequest request, CancellationToken ct = default) =>
        throw new EnterpriseFeatureUnavailableException(SentinelFeatures.FourEyesApproval);

    public Task<PolicyApprovalRequestDto> RejectRequestAsync(string appId, string approvalId, string reviewer, ReviewPolicyApprovalRequest request, CancellationToken ct = default) =>
        throw new EnterpriseFeatureUnavailableException(SentinelFeatures.FourEyesApproval);

    public Task<(IReadOnlyList<ChainedAuditEventDto> Chained, AuditChainVerificationDto Verification)> BuildAndVerifyAuditChainAsync(string appId, int limit = 500, bool persistCheckpoint = true, CancellationToken ct = default) =>
        throw new EnterpriseFeatureUnavailableException(SentinelFeatures.AuditHashChain);

    public string FormatAuditAsNdjson(IReadOnlyList<ChainedAuditEventDto> events) =>
        throw new EnterpriseFeatureUnavailableException(SentinelFeatures.AuditHashChain);

    public string FormatAuditAsCsv(IReadOnlyList<ChainedAuditEventDto> events) =>
        throw new EnterpriseFeatureUnavailableException(SentinelFeatures.AuditHashChain);

    public Task<ScimListResponseDto<ScimUserResourceDto>> ListScimUsersAsync(string appId, string? tenantId = null, CancellationToken ct = default) =>
        throw new EnterpriseFeatureUnavailableException(SentinelFeatures.ScimProvisioning);

    public Task<ScimUserResourceDto> ProvisionScimUserAsync(string appId, ScimCreateUserRequest req, CancellationToken ct = default) =>
        throw new EnterpriseFeatureUnavailableException(SentinelFeatures.ScimProvisioning);

    public Task<bool> DeprovisionScimUserAsync(string appId, string userId, string? tenantId = null, CancellationToken ct = default) =>
        throw new EnterpriseFeatureUnavailableException(SentinelFeatures.ScimProvisioning);

    public Task<ScimListResponseDto<ScimGroupResourceDto>> ListScimGroupsAsync(string appId, string? tenantId = null, CancellationToken ct = default) =>
        throw new EnterpriseFeatureUnavailableException(SentinelFeatures.ScimProvisioning);

    public Task<ScimGroupResourceDto> ProvisionScimGroupAsync(string appId, ScimCreateGroupRequest req, string actor, CancellationToken ct = default) =>
        throw new EnterpriseFeatureUnavailableException(SentinelFeatures.ScimProvisioning);

    public Task<ScimGroupResourceDto> PatchScimGroupAsync(string appId, string groupName, ScimPatchGroupRequest req, string actor, CancellationToken ct = default) =>
        throw new EnterpriseFeatureUnavailableException(SentinelFeatures.ScimProvisioning);
}
