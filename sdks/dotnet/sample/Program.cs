using Platform.Authz.Contracts.Dtos;
using Sentinel.Authz.Sdk;

// Run:
//   export SENTINEL_ENDPOINT=http://localhost:8080
//   export SENTINEL_APP_ID=app_global_corp_hierarchy
//   export SENTINEL_API_KEY=snt_live_...
//   export SENTINEL_TRANSPORT=http   # or grpc
//   dotnet run --project sdks/dotnet/sample/SentinelSample.csproj

var transport = string.Equals(Environment.GetEnvironmentVariable("SENTINEL_TRANSPORT"), "grpc", StringComparison.OrdinalIgnoreCase)
    ? SentinelTransport.Grpc
    : SentinelTransport.Http;

using var sentinel = new SentinelClient(new SentinelClientOptions
{
    Endpoint = Environment.GetEnvironmentVariable("SENTINEL_ENDPOINT") ?? "http://localhost:8080",
    GrpcEndpoint = Environment.GetEnvironmentVariable("SENTINEL_GRPC_ENDPOINT"),
    Transport = transport,
    DefaultAppId = Environment.GetEnvironmentVariable("SENTINEL_APP_ID") ?? "app_global_corp_hierarchy",
    ApiKey = Environment.GetEnvironmentVariable("SENTINEL_API_KEY")
        ?? throw new InvalidOperationException("Set SENTINEL_API_KEY to a scoped App API Key (snt_live_...).")
});

try
{
    var decision = await sentinel.Authz.CanAsync(new CanRequest(
        Principal: new PrincipalCheckInputDto("User", "vp_marcus"),
        Action: "View",
        Resource: new ResourceCheckInputDto("Document", "doc_emea_q4_plan")));

    Console.WriteLine($"[Can] Allowed={decision.Allowed}, Decision={decision.Decision}, PolicyVersion=v{decision.PolicyVersion}");

    var perms = await sentinel.Authz.PermissionsAsync(new PermissionsRequest(
        Principal: new PrincipalCheckInputDto("User", "dir_priya"),
        Resource: new ResourceCheckInputDto("Document", "doc_emea_eng_arch")));

    Console.WriteLine($"[Permissions] Allowed actions: {string.Join(", ", perms.Permissions)}");
}
catch (SentinelForbiddenException ex)
{
    Console.Error.WriteLine($"Denied by App API Key policy: {ex.Message}");
}
catch (SentinelUnauthorizedException ex)
{
    Console.Error.WriteLine($"Invalid, expired, or revoked API key: {ex.Message}");
}
