using System.Security.Claims;
using GreenDonut;
using HotChocolate;
using HotChocolate.Execution.Configuration;
using HotChocolate.Resolvers;
using HotChocolate.Types;
using HotChocolate.Types.Descriptors;
using Microsoft.Extensions.DependencyInjection;
using Platform.Authz.Contracts.Dtos;
using Sentinel.Authz.Sdk;

namespace Sentinel.Authz.HotChocolate;

public enum SentinelDenyBehavior
{
    /// <summary>Reports a GraphQL AUTH_NOT_AUTHORIZED error and halts the field.</summary>
    Throw = 0,
    /// <summary>Masks the field value to null without failing the rest of the GraphQL query.</summary>
    Null = 1
}

public sealed class SentinelGraphqlOptions
{
    /// <summary>Optional Sentinel AppId override (defaults to SentinelClientOptions.DefaultAppId).</summary>
    public string? AppId { get; set; }

    /// <summary>Resolves the Sentinel Principal from the current HotChocolate resolver context.</summary>
    public Func<IMiddlewareContext, PrincipalCheckInputDto> PrincipalResolver { get; set; } = DefaultPrincipalResolver;

    /// <summary>Optional tenant ID resolver from the current HotChocolate resolver context.</summary>
    public Func<IMiddlewareContext, string?>? TenantIdResolver { get; set; }

    private static PrincipalCheckInputDto DefaultPrincipalResolver(IMiddlewareContext ctx)
    {
        if (ctx.ContextData.TryGetValue(nameof(ClaimsPrincipal), out var raw) && raw is ClaimsPrincipal cp)
        {
            var id = cp.FindFirst("sub")?.Value
                  ?? cp.FindFirst(ClaimTypes.NameIdentifier)?.Value
                  ?? cp.Identity?.Name
                  ?? "anonymous";
            var roles = cp.FindAll(ClaimTypes.Role).Select(c => c.Value).Distinct().ToList();
            return new PrincipalCheckInputDto("User", id, roles.Count > 0 ? roles : null);
        }
        return new PrincipalCheckInputDto("User", "anonymous");
    }
}

public readonly record struct SentinelAuthzCheckKey(
    string PrincipalType,
    string PrincipalId,
    string? TenantId,
    string Action,
    string ResourceType,
    string ResourceId);

/// <summary>
/// Per-request GreenDonut BatchDataLoader that collapses N concurrent HotChocolate
/// field authorization checks into a single Sentinel <c>CanBatchAsync</c> call.
/// </summary>
public sealed class SentinelAuthzDataLoader : BatchDataLoader<SentinelAuthzCheckKey, bool>
{
    private readonly ISentinelClient _sentinel;
    private readonly SentinelGraphqlOptions _options;

    public SentinelAuthzDataLoader(
        ISentinelClient sentinel,
        SentinelGraphqlOptions options,
        IBatchScheduler batchScheduler,
        DataLoaderOptions? loaderOptions = null)
        : base(batchScheduler, loaderOptions ?? new DataLoaderOptions())
    {
        _sentinel = sentinel;
        _options = options;
    }

    protected override async Task<IReadOnlyDictionary<SentinelAuthzCheckKey, bool>> LoadBatchAsync(
        IReadOnlyList<SentinelAuthzCheckKey> keys,
        CancellationToken cancellationToken)
    {
        var results = new Dictionary<SentinelAuthzCheckKey, bool>(keys.Count);

        // Group by (PrincipalType, PrincipalId, TenantId) — usually 1 group per HTTP request
        foreach (var group in keys.GroupBy(k => (k.PrincipalType, k.PrincipalId, k.TenantId)))
        {
            var list = group.ToList();
            var items = list.Select((k, idx) => new CanBatchItemDto(
                CorrelationId: $"hc-{idx}",
                Action: k.Action,
                Resource: new ResourceCheckInputDto(k.ResourceType, k.ResourceId))).ToList();

            var req = new CanBatchRequest(
                Principal: new PrincipalCheckInputDto(group.Key.PrincipalType, group.Key.PrincipalId),
                Items: items,
                TenantId: group.Key.TenantId);

            var resp = await _sentinel.Authz.CanBatchAsync(req, _options.AppId, cancellationToken);
            var allowedByCid = resp.Results.ToDictionary(r => r.CorrelationId, r => r.Allowed, StringComparer.Ordinal);

            for (var i = 0; i < list.Count; i++)
            {
                results[list[i]] = allowedByCid.TryGetValue($"hc-{i}", out var ok) && ok;
            }
        }

        return results;
    }
}

/// <summary>
/// Declarative HotChocolate field attribute enforcing Sentinel Cedar authorization
/// via per-request batched <see cref="SentinelAuthzDataLoader"/>.
/// </summary>
[AttributeUsage(AttributeTargets.Method | AttributeTargets.Property, AllowMultiple = true)]
public sealed class SentinelAuthorizeAttribute : ObjectFieldDescriptorAttribute
{
    public string Action { get; }
    public string ResourceType { get; }

    /// <summary>GraphQL argument name holding the resource ID (e.g. "id" on a Query/Mutation).</summary>
    public string? ResourceIdArgument { get; set; }

    /// <summary>Parent CLR property name holding the resource ID (default: "Id").</summary>
    public string? ResourceIdProperty { get; set; }

    /// <summary>What to do when Sentinel denies access (default: Throw AUTH_NOT_AUTHORIZED).</summary>
    public SentinelDenyBehavior OnDeny { get; set; } = SentinelDenyBehavior.Throw;

    public SentinelAuthorizeAttribute(string action, string resourceType)
    {
        Action = action;
        ResourceType = resourceType;
    }

    protected override void OnConfigure(
        IDescriptorContext context,
        IObjectFieldDescriptor descriptor,
        System.Reflection.MemberInfo member)
    {
        var action = Action;
        var resType = ResourceType;
        var idArg = ResourceIdArgument;
        var idProp = ResourceIdProperty;
        var onDeny = OnDeny;

        descriptor.Use(next => async ctx =>
        {
            var options = ctx.Services.GetRequiredService<SentinelGraphqlOptions>();
            var loader = ctx.DataLoader<SentinelAuthzDataLoader>();

            var principal = options.PrincipalResolver(ctx);
            var tenantId = options.TenantIdResolver?.Invoke(ctx);
            var resourceId = ResolveResourceId(ctx, idArg, idProp);

            var key = new SentinelAuthzCheckKey(
                principal.Type,
                principal.Id,
                tenantId,
                action,
                resType,
                resourceId);

            var allowed = await loader.LoadAsync(key, ctx.RequestAborted);
            if (!allowed)
            {
                if (onDeny == SentinelDenyBehavior.Null)
                {
                    ctx.Result = null;
                    return;
                }

                ctx.ReportError(ErrorBuilder.New()
                    .SetMessage($"Access denied for action '{action}' on {resType}::\"{resourceId}\".")
                    .SetCode("AUTH_NOT_AUTHORIZED")
                    .SetExtension("sentinelAction", action)
                    .SetExtension("sentinelResourceType", resType)
                    .SetExtension("sentinelResourceId", resourceId)
                    .SetPath(ctx.Path)
                    .Build());
                return;
            }

            await next(ctx);
        });
    }

    private static string ResolveResourceId(IMiddlewareContext ctx, string? idArg, string? idProp)
    {
        if (!string.IsNullOrWhiteSpace(idArg))
        {
            var val = ctx.ArgumentValue<object?>(idArg);
            if (val is not null && !string.IsNullOrWhiteSpace(val.ToString()))
                return val.ToString()!;
        }

        var parent = ctx.Parent<object?>();
        if (parent is not null)
        {
            var propName = string.IsNullOrWhiteSpace(idProp) ? "Id" : idProp;
            var prop = parent.GetType().GetProperty(propName)
                    ?? parent.GetType().GetProperty("id");
            var val = prop?.GetValue(parent);
            if (val is not null && !string.IsNullOrWhiteSpace(val.ToString()))
                return val.ToString()!;
        }

        return "_root";
    }
}

public static class SentinelHotChocolateExtensions
{
    /// <summary>
    /// Registers <see cref="SentinelGraphqlOptions"/> and <see cref="SentinelAuthzDataLoader"/>
    /// on a HotChocolate <see cref="IRequestExecutorBuilder"/>.
    /// </summary>
    public static IRequestExecutorBuilder AddSentinelGraphqlAuthorization(
        this IRequestExecutorBuilder builder,
        Action<SentinelGraphqlOptions>? configure = null)
    {
        var opts = new SentinelGraphqlOptions();
        configure?.Invoke(opts);

        builder.Services.AddSingleton(opts);
        builder.AddDataLoader<SentinelAuthzDataLoader>();
        return builder;
    }
}
