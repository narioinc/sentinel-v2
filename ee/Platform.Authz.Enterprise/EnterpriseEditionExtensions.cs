using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Enterprise.Compliance;
using Platform.Authz.Enterprise.Governance;
using Platform.Authz.Enterprise.Licensing;
using Platform.Authz.Enterprise.Saml;
using Platform.Authz.Enterprise.Workflows;

namespace Platform.Authz.Enterprise;

public delegate RouteHandlerBuilder KeyPermissionDecorator(
    RouteHandlerBuilder builder,
    string resource,
    string action,
    string? subResourceRouteKey = null,
    bool requirePlatformAdminForNonKeyCallers = false);

public sealed record EnterpriseRouteHost(
    RouteGroupBuilder AuthGroup,
    RouteGroupBuilder OrgGroup,
    RouteGroupBuilder? AppGroup,
    KeyPermissionDecorator ApplyKeyPermission,
    Action<HttpContext, string> SetSessionCookie,
    Func<string?, string> SanitizeLocalReturnUrl,
    Func<IAuthzStore, string?, IReadOnlyList<string>?, CancellationToken, Task> EnsureAppsBelongToOrgAsync);

public static class EnterpriseEditionExtensions
{
    public static IServiceCollection AddSentinelEnterprise(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        services.Replace(ServiceDescriptor.Singleton<ISentinelEditionInfo>(sp =>
            new EnterpriseEditionInfo(configuration, sp.GetService<TimeProvider>())));
        services.Replace(ServiceDescriptor.Singleton<ISamlCertificateValidator, EnterpriseSamlCertificateValidator>());
        services.Replace(ServiceDescriptor.Singleton<IPolicyGovernanceService, EnterpriseGovernanceService>());
        services.AddSingleton<EnterpriseComplianceService>();
        services.AddSingleton<EnterpriseWorkflowService>();
        return services;
    }

    public static IEndpointRouteBuilder MapSentinelEnterpriseEndpoints(
        this IEndpointRouteBuilder app,
        EnterpriseRouteHost host)
    {
        EnterpriseSamlEndpoints.Map(host);
        if (host.AppGroup is not null)
        {
            EnterpriseGovernanceAndScimEndpoints.Map(host.AppGroup, host.ApplyKeyPermission);
            EnterpriseSuiteEndpoints.Map(host.AppGroup, host.ApplyKeyPermission);
        }
        return app;
    }
}
