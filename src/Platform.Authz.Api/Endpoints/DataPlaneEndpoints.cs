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

        // Stateless Policy Playground Sandbox (returns Decision + Hierarchical AST Decision Tree)
        app.MapPost("/api/v1/playground/evaluate", async (
            PlaygroundEvaluateRequest req,
            IAuthorizationEngine engine,
            CancellationToken ct) =>
            Results.Ok(await engine.EvaluatePlaygroundAsync(req, ct)))
            .WithName("EvaluatePolicyPlayground");

        // Stateless Plain-English to Cedar Schema + Policy Generator (no registered app required)
        app.MapPost("/api/v1/playground/generate", async (
            PlaygroundGenerateRequest req,
            INaturalLanguageCedarGenerator generator,
            CancellationToken ct) =>
            Results.Ok(await generator.GenerateStatelessAsync(req, ct)))
            .WithName("GeneratePlaygroundSchemaAndPolicies");

        return app;
    }
}
