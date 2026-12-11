namespace Platform.Authz.Contracts.Dtos;

/// <summary>
/// Describes the active Sentinel edition (OSS vs Enterprise), license status,
/// and enabled feature flags for dynamic UI and API discovery.
/// </summary>
public sealed record SystemCapabilitiesDto(
    string Edition,
    string LicenseStatus,
    string? LicensedOrg,
    DateTimeOffset? LicenseExpiresAtUtc,
    IReadOnlyList<string> Features);
