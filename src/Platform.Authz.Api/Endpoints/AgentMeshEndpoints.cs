using System.Security.Claims;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Platform.Authz.Api.Auth;
using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Api.Endpoints;

/// <summary>
/// Sentinel Agent Mesh Control Plane HTTP Endpoints (OSS Core).
/// Route prefix: /api/v1/apps/{appId}/agent-mesh/...
/// </summary>
public static class AgentMeshEndpoints
{
    public static IEndpointRouteBuilder MapAgentMeshEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/apps/{appId}/agent-mesh")
            .RequireAuthorization()
            .AddEndpointFilter(new AppScopeEndpointFilter(app.ServiceProvider.GetRequiredService<IAuthzStore>()));

        group.MapGet("/", async (string appId, AgentMeshService mesh, CancellationToken ct) =>
            Results.Ok(await mesh.GetMeshAsync(appId, ct)))
            .RequireKeyPermission("policies", "read")
            .WithName("GetAgentMesh");

        group.MapPost("/agents", async (string appId, UpsertAgentNodeRequest req, ClaimsPrincipal user, AgentMeshService mesh, CancellationToken ct) =>
            Results.Ok(await mesh.UpsertAgentAsync(appId, req, ResolveActor(user), ct)))
            .RequireKeyPermission("policies", "write")
            .WithName("UpsertAgentMeshNode");

        group.MapPut("/agents/{agentId}/status", async (string appId, string agentId, UpdateAgentStatusRequest req, ClaimsPrincipal user, AgentMeshService mesh, CancellationToken ct) =>
            Results.Ok(await mesh.UpdateAgentStatusAsync(appId, agentId, req.Status, ResolveActor(user), ct)))
            .RequireKeyPermission("policies", "write")
            .WithName("UpdateAgentMeshNodeStatus");

        group.MapDelete("/agents/{agentId}", async (string appId, string agentId, ClaimsPrincipal user, AgentMeshService mesh, CancellationToken ct) =>
        {
            await mesh.DeleteAgentAsync(appId, agentId, ResolveActor(user), ct);
            return Results.NoContent();
        })
            .RequireKeyPermission("policies", "write")
            .WithName("DeleteAgentMeshNode");

        group.MapPost("/agents/{agentId}/issue-key", async (string appId, string agentId, IssueAgentKeyRequest? req, ClaimsPrincipal user, AgentMeshService mesh, CancellationToken ct) =>
            Results.Ok(await mesh.IssueAgentKeyAsync(appId, agentId, req ?? new IssueAgentKeyRequest(), ResolveActor(user), ct)))
            .RequireKeyPermission("keys", "create")
            .WithName("IssueAgentMeshKey");

        group.MapGet("/agents/{agentId}/proxy-config", async (string appId, string agentId, AgentMeshService mesh, CancellationToken ct) =>
            Results.Ok(await mesh.GenerateProxyConfigAsync(appId, agentId, ct)))
            .RequireKeyPermission("policies", "read")
            .WithName("GetAgentMeshProxyConfig");

        group.MapPost("/rules", async (string appId, UpsertAgentMeshRuleRequest req, ClaimsPrincipal user, AgentMeshService mesh, CancellationToken ct) =>
            Results.Ok(await mesh.UpsertRuleAsync(appId, req, ResolveActor(user), ct)))
            .RequireKeyPermission("policies", "write")
            .WithName("UpsertAgentMeshRule");

        group.MapDelete("/rules/{ruleId}", async (string appId, string ruleId, ClaimsPrincipal user, AgentMeshService mesh, CancellationToken ct) =>
        {
            await mesh.DeleteRuleAsync(appId, ruleId, ResolveActor(user), ct);
            return Results.NoContent();
        })
            .RequireKeyPermission("policies", "write")
            .WithName("DeleteAgentMeshRule");

        group.MapPut("/guardrails", async (string appId, AgentMeshGuardrailsDto req, ClaimsPrincipal user, AgentMeshService mesh, CancellationToken ct) =>
            Results.Ok(await mesh.UpdateGuardrailsAsync(appId, req, ResolveActor(user), ct)))
            .RequireKeyPermission("policies", "write")
            .WithName("UpdateAgentMeshGuardrails");

        group.MapPost("/compile", async (string appId, string? policyId, AgentMeshService mesh, CancellationToken ct) =>
            Results.Ok(await mesh.CompileAsync(appId, policyId, ct)))
            .RequireKeyPermission("policies", "read")
            .WithName("CompileAgentMesh");

        group.MapPost("/publish", async (string appId, PublishAgentMeshRequest? req, ClaimsPrincipal user, AgentMeshService mesh, CancellationToken ct) =>
            Results.Ok(await mesh.PublishAsync(appId, req ?? new PublishAgentMeshRequest(), ResolveActor(user), ct)))
            .RequireKeyPermission("policies", "activate")
            .WithName("PublishAgentMesh");

        group.MapPost("/simulate", async (string appId, SimulateAgentCallRequest req, AgentMeshService mesh, CancellationToken ct) =>
            Results.Ok(await mesh.SimulateCallAsync(appId, req, ct)))
            .RequireKeyPermission("authorize", "explain")
            .WithName("SimulateAgentMeshCall");

        return app;
    }

    private static string ResolveActor(ClaimsPrincipal user) =>
        user.Identity?.Name
        ?? user.FindFirst("email")?.Value
        ?? user.FindFirst(ClaimTypes.NameIdentifier)?.Value
        ?? "platform-admin";
}
