using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Platform.Authz.Api.Auth;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Api.Endpoints;

public static class DataPlaneEndpoints
{
    public static IEndpointRouteBuilder MapDataPlaneEndpoints(this IEndpointRouteBuilder app)
    {
        var store = app.ServiceProvider.GetRequiredService<IAuthzStore>();

        var authzGroup = app.MapGroup("/api/v1/apps/{appId}/authorize")
            .RequireAuthorization()
            .AddEndpointFilter(new AppScopeEndpointFilter(store, allowRegisteredM2mCallers: true));

        authzGroup.MapPost("/can", async (
            string appId,
            CanRequest req,
            IAuthorizationEngine engine,
            CancellationToken ct) =>
            Results.Ok(await engine.CheckCanAsync(appId, req, ct)))
            .RequireKeyPermission("authorize", "check")
            .WithName("CheckCan");

        authzGroup.MapPost("/can-batch", async (
            string appId,
            CanBatchRequest req,
            IAuthorizationEngine engine,
            CancellationToken ct) =>
            Results.Ok(await engine.CheckCanBatchAsync(appId, req, ct)))
            .RequireKeyPermission("authorize", "check")
            .WithName("CheckCanBatch");

        authzGroup.MapPost("/permissions", async (
            string appId,
            PermissionsRequest req,
            IAuthorizationEngine engine,
            CancellationToken ct) =>
            Results.Ok(await engine.GetPermissionsOnResourceAsync(appId, req, ct)))
            .RequireKeyPermission("authorize", "check")
            .WithName("GetPermissionsOnResource");

        authzGroup.MapPost("/explain", async (
            string appId,
            ExplainRequest req,
            IAuthorizationEngine engine,
            CancellationToken ct) =>
            Results.Ok(await engine.ExplainDecisionAsync(appId, req, ct)))
            .RequireKeyPermission("authorize", "explain")
            .WithName("ExplainDecision");

        // Policy Playground Sandbox (protected behind User Authentication; Developer access checked via Sentinel Access Policy)
        app.MapPost("/api/v1/playground/evaluate", async (
            PlaygroundEvaluateRequest req,
            HttpContext http,
            IAuthorizationEngine engine,
            CancellationToken ct) =>
        {
            if (TryDenyDeveloperPlayground(http, "evaluate") is { } denied) return denied;
            return Results.Ok(await engine.EvaluatePlaygroundAsync(req, ct));
        })
        .RequireAuthorization()
        .WithName("EvaluatePolicyPlayground");

        // Plain-English to Cedar Schema + Policy Generator (protected behind User Authentication)
        app.MapPost("/api/v1/playground/generate", async (
            PlaygroundGenerateRequest req,
            HttpContext http,
            INaturalLanguageCedarGenerator generator,
            CancellationToken ct) =>
        {
            if (TryDenyDeveloperPlayground(http, "generate") is { } denied) return denied;
            return Results.Ok(await generator.GenerateStatelessAsync(req, ct));
        })
        .RequireAuthorization()
        .WithName("GeneratePlaygroundSchemaAndPolicies");

        return app;
    }

    private static IResult? TryDenyDeveloperPlayground(HttpContext http, string action)
    {
        if (http.User.IsInRole("Platform.Admin")) return null;
        if (http.Items[UserSessionAuthHandler.UserItemKey] is AuthenticatedUserDto authUser)
        {
            var policy = authUser.EffectiveAccessPolicy ?? new AppKeyPolicyDto([]);
            var decision = Platform.Authz.Application.Services.AppKeyPolicyEvaluator.Evaluate(policy, "playground", action);
            if (!decision.Allowed)
                return Results.Problem(title: "Sentinel Access Policy Denied", detail: decision.Reason, statusCode: StatusCodes.Status403Forbidden);
        }
        return null;
    }
}
