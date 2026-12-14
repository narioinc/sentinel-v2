using System.ClientModel;
using Microsoft.Extensions.AI;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using OpenAI;
using Platform.Authz.Application.Services;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Engines.Cedar.Authoring;
using Platform.Authz.Engines.Cedar.Compilation;
using Platform.Authz.Engines.Cedar.Evaluation;
using Platform.Authz.Infrastructure.Audit;
using Platform.Authz.Infrastructure.Caching;
using Platform.Authz.Infrastructure.Persistence;
using Platform.Authz.Infrastructure.Pip;
using StackExchange.Redis;

namespace Platform.Authz.Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddAuthzPlatformCore(
        this IServiceCollection services,
        IConfiguration configuration,
        bool registerBackgroundSyncWorkers = true)
    {
        services.AddSingleton(TimeProvider.System);

        // 1. Storage Provider: PostgreSQL (Production / Clustered) or InMemory (Standalone Dev / Tests)
        var storageMode = configuration["Storage:Provider"] ?? "InMemory";
        var rwConn = configuration.GetConnectionString("PostgresReadWrite")
                     ?? configuration.GetConnectionString("Postgres");
        var roConn = configuration.GetConnectionString("PostgresReadOnly") ?? rwConn;

        if (string.Equals(storageMode, "Postgres", StringComparison.OrdinalIgnoreCase) &&
            !string.IsNullOrWhiteSpace(rwConn))
        {
            var rwDs = NpgsqlDataSource.Create(rwConn);
            var roDs = !string.IsNullOrWhiteSpace(roConn) && roConn != rwConn
                ? NpgsqlDataSource.Create(roConn)
                : rwDs;
            services.AddSingleton<IAuthzStore>(new PostgresAuthzStore(rwDs, roDs));
            services.AddSingleton<IOrgIdentityStore>(new PostgresOrgIdentityStore(rwConn, roConn ?? rwConn));
        }
        else
        {
            services.AddSingleton<IAuthzStore, InMemoryAuthzStore>();
            services.AddSingleton<IOrgIdentityStore, InMemoryOrgIdentityStore>();
        }

        // 2. HybridCache (L1 In-Memory + Optional L2 Redis) & Pub/Sub Notifier
        var redisConn = configuration.GetConnectionString("Redis");
        var redisChannelPrefix = configuration["Redis:ChannelPrefix"] ?? "sentinel:";
        IConnectionMultiplexer? mux = null;

        if (!string.IsNullOrWhiteSpace(redisConn))
        {
            try
            {
                var opts = ConfigurationOptions.Parse(redisConn);
                opts.AbortOnConnectFail = false;
                mux = ConnectionMultiplexer.Connect(opts);
                services.AddSingleton(mux);
                services.AddStackExchangeRedisCache(o =>
                {
                    o.ConnectionMultiplexerFactory = () => Task.FromResult(mux);
                    o.InstanceName = redisChannelPrefix;
                });
            }
            catch
            {
                // Graceful fallback to L1-only HybridCache if Redis is unreachable on startup
            }
        }

        services.AddHybridCache();

        // 3. Cedar Compiler, Cache, PIP Hydrator, Engine & Audit Sink
        services.AddSingleton<CedarBundleCompiler>();
        services.AddSingleton<IPolicyBundleCompiler>(sp => sp.GetRequiredService<CedarBundleCompiler>());

        services.AddSingleton<TenantPolicyCache>();
        services.AddSingleton<ITenantBundleProvider>(sp => sp.GetRequiredService<TenantPolicyCache>());

        services.AddSingleton(sp => new PolicySyncNotifier(
            sp.GetRequiredService<TenantPolicyCache>(),
            mux,
            redisChannelPrefix));
        services.AddSingleton<IPolicySyncNotifier>(sp => sp.GetRequiredService<PolicySyncNotifier>());

        services.AddSingleton<IPipSliceProvider, TimeAwareEntitySliceHydrator>();

        services.AddSingleton<ChannelAuditSink>();
        services.AddSingleton<IAuditSink>(sp => sp.GetRequiredService<ChannelAuditSink>());
        services.AddSingleton<Health.OtelDiagnosticsService>();

        services.AddSingleton<IAuthorizationEngine, CedarAuthorizationEngine>();

        // 4. Optional Microsoft.Extensions.AI IChatClient (OpenAI / Azure OpenAI / Gemini OpenAI-compat)
        var aiApiKey = configuration["AI:ApiKey"];
        var aiEndpoint = configuration["AI:Endpoint"];
        var aiModel = configuration["AI:Model"] ?? "gpt-4o-mini";

        if (!string.IsNullOrWhiteSpace(aiApiKey))
        {
            var clientOpts = new OpenAIClientOptions();
            if (!string.IsNullOrWhiteSpace(aiEndpoint) && Uri.TryCreate(aiEndpoint, UriKind.Absolute, out var uri))
                clientOpts.Endpoint = uri;

            var openAiClient = new OpenAIClient(new ApiKeyCredential(aiApiKey), clientOpts);
            IChatClient chatClient = openAiClient.GetChatClient(aiModel).AsIChatClient();
            services.AddSingleton(chatClient);
        }

        services.AddSingleton<INaturalLanguageCedarGenerator, NaturalLanguageCedarGenerator>();

        // 5. Pluggable Secret Storage & AuthN/AuthZ Hooks
        services.TryAddSingleton<ISecretStorageProvider, Secrets.BuiltInSecretStorageProvider>();
        services.TryAddSingleton<SentinelAuthHookOptions>();
        services.TryAddSingleton<ISentinelCallAuthenticator, BuiltInApiKeyAuthenticator>();
        services.TryAddSingleton<ISentinelCallAuthorizer, BuiltInAppKeyPolicyAuthorizer>();

        // 6. Edition Defaults (OSS by default; replaced by ee/Platform.Authz.Enterprise in EE builds)
        services.TryAddSingleton<ISentinelEditionInfo, OssEditionInfo>();
        services.TryAddSingleton<ISamlCertificateValidator, OssSamlCertificateValidator>();
        services.TryAddSingleton<IPolicyGovernanceService, OssNoOpGovernanceService>();

        // 7. Application Orchestration & System Health Services
        services.AddSingleton<PolicyLifecycleService>();
        services.AddSingleton<PrincipalManagementService>();
        services.AddSingleton<AppKeyManagementService>();
        services.AddSingleton<AgentMeshService>();
        services.AddSingleton(_ => new IdentityCryptoAndTotpService(
            configuration["Auth:SessionSigningKey"] ?? configuration["Auth:PlatformAdminKey"]));
        services.AddSingleton<OrgIdentityService>();
        services.AddSingleton<Health.SystemHealthService>();

        if (registerBackgroundSyncWorkers)
        {
            services.AddHostedService<AuditFlushWorker>();
            services.AddHostedService<ClusterPolicySyncWorker>();
        }

        return services;
    }

    /// <summary>
    /// Replaces the default built-in secret storage with a custom external <see cref="ISecretStorageProvider"/>
    /// (e.g., HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, or GCP Secret Manager).
    /// </summary>
    public static IServiceCollection AddSentinelSecretStorage<TProvider>(this IServiceCollection services)
        where TProvider : class, ISecretStorageProvider
    {
        services.RemoveAll<ISecretStorageProvider>();
        services.AddSingleton<ISecretStorageProvider, TProvider>();
        return services;
    }

    /// <summary>
    /// Replaces Sentinel's built-in <c>X-Api-Key</c> authenticator with a developer-provided
    /// <see cref="ISentinelCallAuthenticator"/> (e.g., HMAC request signatures, external gateway keys, or mTLS).
    /// </summary>
    public static IServiceCollection AddSentinelCallAuthenticator<TAuthenticator>(this IServiceCollection services)
        where TAuthenticator : class, ISentinelCallAuthenticator
    {
        services.RemoveAll<ISentinelCallAuthenticator>();
        services.AddSingleton<ISentinelCallAuthenticator, TAuthenticator>();
        services.RemoveAll<SentinelAuthHookOptions>();
        services.AddSingleton(new SentinelAuthHookOptions { HasCustomAuthenticator = true });
        return services;
    }

    /// <summary>
    /// Replaces Sentinel's built-in fine-grained App API Key policy evaluator with a developer-provided
    /// <see cref="ISentinelCallAuthorizer"/>. Enforced fail-closed across both HTTP REST and gRPC endpoints.
    /// </summary>
    public static IServiceCollection AddSentinelCallAuthorizer<TAuthorizer>(this IServiceCollection services)
        where TAuthorizer : class, ISentinelCallAuthorizer
    {
        services.RemoveAll<ISentinelCallAuthorizer>();
        services.AddSingleton<ISentinelCallAuthorizer, TAuthorizer>();
        return services;
    }
}
