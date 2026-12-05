using System.Security.Claims;
using Grpc.Core;
using Grpc.Core.Interceptors;
using Microsoft.AspNetCore.Http;
using Platform.Authz.Api.Auth;
using Platform.Authz.Application.Services;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Api.Grpc;

/// <summary>
/// Maps Sentinel domain exceptions to standard gRPC StatusCodes across all unary RPCs.
/// </summary>
public sealed class GrpcAuthAndErrorInterceptor : Interceptor
{
    public override async Task<TResponse> UnaryServerHandler<TRequest, TResponse>(
        TRequest request,
        ServerCallContext context,
        UnaryServerMethod<TRequest, TResponse> continuation)
    {
        try
        {
            return await continuation(request, context);
        }
        catch (RpcException)
        {
            throw;
        }
        catch (AuthzValidationException ex)
        {
            throw new RpcException(new Status(StatusCode.InvalidArgument, ex.Message));
        }
        catch (KeyNotFoundException ex)
        {
            throw new RpcException(new Status(StatusCode.NotFound, ex.Message));
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new RpcException(new Status(StatusCode.PermissionDenied, ex.Message));
        }
    }
}

/// <summary>
/// Enforces identical authentication, tenant isolation, and fine-grained App API Key policy checks
/// on gRPC RPCs as <see cref="AppScopeEndpointFilter"/> enforces on HTTP REST endpoints.
/// </summary>
public static class GrpcAuthorizationHelper
{
    public static void EnsurePlatformAdmin(ServerCallContext context)
    {
        var httpContext = context.GetHttpContext();
        var user = httpContext.User;
        if (user.Identity?.IsAuthenticated != true)
            throw new RpcException(new Status(StatusCode.Unauthenticated, "Authentication required."));

        if (!user.IsInRole("Platform.Admin"))
            throw new RpcException(new Status(StatusCode.PermissionDenied, "Platform.Admin role is required."));
    }

    public static async Task EnsureAppPermissionAsync(
        ServerCallContext context,
        IAuthzStore store,
        string appId,
        string resource,
        string action,
        string? subResourceId = null,
        bool allowRegisteredM2m = false,
        bool requirePlatformAdminForNonKeyCallers = false)
    {
        var httpContext = context.GetHttpContext();
        var user = httpContext.User;

        if (user.Identity?.IsAuthenticated != true)
            throw new RpcException(new Status(StatusCode.Unauthenticated, "Authentication required. Supply x-api-key or Bearer token."));

        if (user.IsInRole("Platform.Admin"))
            return;

        if (string.IsNullOrWhiteSpace(appId))
            throw new RpcException(new Status(StatusCode.InvalidArgument, "app_id is required."));

        // Pluggable Authenticator / App API Key path: delegate to ISentinelCallAuthorizer (fail-closed)
        if (string.Equals(user.Identity?.AuthenticationType, ApiKeyAuthHandler.SchemeName, StringComparison.Ordinal))
        {
            if (httpContext.Items[ApiKeyAuthHandler.AuthnResultItemKey] is not SentinelAuthnResult authnResult)
                throw new RpcException(new Status(StatusCode.PermissionDenied, "Caller authentication context could not be resolved."));

            var effectiveResource = string.IsNullOrWhiteSpace(subResourceId)
                ? resource
                : $"{resource}/{subResourceId}";

            var authorizer = httpContext.RequestServices.GetRequiredService<ISentinelCallAuthorizer>();
            SentinelAuthzResult decision;
            try
            {
                decision = await authorizer.AuthorizeAsync(
                    new SentinelAuthzContext(authnResult, appId, effectiveResource, action, "grpc"),
                    context.CancellationToken);
            }
            catch (Exception ex)
            {
                throw new RpcException(new Status(StatusCode.PermissionDenied, $"Authorization hook failed: {ex.Message}"));
            }

            if (!decision.Allowed)
                throw new RpcException(new Status(StatusCode.PermissionDenied, decision.Reason));

            return;
        }

        var tokenAppId = user.FindFirst("app_id")?.Value;
        if (string.Equals(tokenAppId, appId, StringComparison.Ordinal))
        {
            if (requirePlatformAdminForNonKeyCallers)
            {
                throw new RpcException(new Status(
                    StatusCode.PermissionDenied,
                    $"Action '{action}' on '{resource}' requires Platform.Admin role or a scoped App API Key with '{resource}:{action}'."));
            }

            return;
        }

        if (allowRegisteredM2m)
        {
            var clientId = user.FindFirst("client_id")?.Value ?? user.FindFirst("azp")?.Value;
            if (!string.IsNullOrWhiteSpace(clientId))
            {
                var m2m = await store.GetM2mClientAsync(appId, clientId, context.CancellationToken);
                if (m2m is { Enabled: true })
                    return;
            }
        }

        throw new RpcException(new Status(
            StatusCode.PermissionDenied,
            $"Caller is not authorized to access application '{appId}'."));
    }

    public static string GetActorName(ServerCallContext context, string fallback) =>
        context.GetHttpContext().User.FindFirst(ClaimTypes.Name)?.Value
        ?? context.GetHttpContext().User.Identity?.Name
        ?? fallback;
}
