using System.Collections.Frozen;
using System.Text.Json;
using MonoCloud.Cedar.Model;
using MonoCloud.Cedar.Model.Entity;
using MonoCloud.Cedar.Model.Policy;
using MonoCloud.Cedar.Model.Schema;
using MonoCloud.Cedar.Value;
using Platform.Authz.Contracts.Dtos;

namespace Platform.Authz.Engines.Cedar.Compilation;

public sealed record IndexedCedarPolicy(
    string InternalId,
    string DisplayId,
    string Effect,          // "Permit" | "Forbid"
    string SourceSnippet,
    string PolicyAstJson,
    PolicySet IsolatedSet);

public sealed record HydratedEvaluationSlice(
    ISet<Entity> Entities,
    HydratedSnapshotDto Snapshot);

public sealed record TenantBundleResolution(
    CompiledTenantPolicyBundle? Bundle,
    string PolicyId,
    string? TenantId,
    string? DenialReason = null);

public interface ITenantBundleProvider
{
    Task<CompiledTenantPolicyBundle> GetActiveBundleAsync(string appId, CancellationToken ct = default, string policyId = "default");
    Task<CompiledTenantPolicyBundle> GetVersionBundleAsync(string appId, long version, CancellationToken ct = default, string policyId = "default");
    Task<TenantBundleResolution> ResolveBundleForTenantAsync(string appId, string? tenantId, CancellationToken ct = default);
}

public interface IPipSliceProvider
{
    Task<HydratedEvaluationSlice> HydrateAsync(
        string appId,
        CompiledTenantPolicyBundle bundle,
        PrincipalCheckInputDto principal,
        ResourceCheckInputDto resource,
        IReadOnlyDictionary<string, object?>? context,
        IReadOnlyList<EntityInputDto>? additionalEntities,
        CancellationToken ct = default,
        string? tenantId = null,
        bool includeDiagnostics = false);
}

public sealed class CompiledTenantPolicyBundle
{
    public required string AppId { get; init; }
    public string PolicyId { get; init; } = "default";
    public required string Namespace { get; init; }
    public required long Version { get; init; }
    public required string SchemaSource { get; init; }
    public required string NormalizedSchemaJson { get; init; }
    public required string PoliciesSource { get; init; }
    public required Schema? Schema { get; init; }
    public required PolicySet PolicySet { get; init; }
    public required IReadOnlyList<IndexedCedarPolicy> IndexedPolicies { get; init; }
    public required FrozenDictionary<string, string> InternalToDisplayPolicyIds { get; init; }
    public required FrozenDictionary<(string PrincipalType, string ResourceType), IReadOnlyList<string>> ApplicableActions { get; init; }
    public required IReadOnlyList<Entity> SchemaActionEntities { get; init; }
    public required FrozenDictionary<string, IReadOnlyDictionary<string, SchemaAttrExpectation>> EntityAttributeShapes { get; init; }
    public required FrozenDictionary<string, IReadOnlyDictionary<string, SchemaAttrExpectation>> ActionContextShapes { get; init; }
    public required IReadOnlyList<string> RegisteredEntityTypes { get; init; }
    public required IReadOnlyList<string> RegisteredActions { get; init; }

    public EntityUID QualifyEntity(string rawType, string id) =>
        CedarValueMapper.MakeUid(Namespace, rawType, id);

    public EntityUID QualifyAction(string actionName) =>
        CedarValueMapper.MakeActionUid(Namespace, actionName);

    public string MapPolicyId(string internalId) =>
        InternalToDisplayPolicyIds.TryGetValue(internalId, out var display) ? display : internalId;

    public IReadOnlyDictionary<string, SchemaAttrExpectation>? GetEntityShape(string rawType)
    {
        var qualified = CedarValueMapper.QualifyType(Namespace, rawType);
        return EntityAttributeShapes.TryGetValue(qualified, out var shape) ? shape : null;
    }

    public IReadOnlyDictionary<string, SchemaAttrExpectation>? GetContextShape(string actionName)
    {
        var shortName = ExtractShortActionName(actionName);
        return ActionContextShapes.TryGetValue(shortName, out var shape) ? shape : null;
    }

    public IReadOnlyList<string> GetCandidateActions(string principalType, string resourceType)
    {
        var key = (
            CedarValueMapper.QualifyType(Namespace, principalType),
            CedarValueMapper.QualifyType(Namespace, resourceType));

        return ApplicableActions.TryGetValue(key, out var actions) ? actions : [];
    }

    private static string ExtractShortActionName(string actionName)
    {
        var idx = actionName.IndexOf("::Action::\"", StringComparison.Ordinal);
        if (idx >= 0 && actionName.EndsWith('"'))
            return actionName[(idx + 11)..^1];
        return actionName;
    }
}
