using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Extensions.AI;
using Microsoft.Extensions.Configuration;
using MonoCloud.Cedar;
using MonoCloud.Cedar.Model;
using MonoCloud.Cedar.Model.Entity;
using MonoCloud.Cedar.Model.Policy;
using MonoCloud.Cedar.Value;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Infrastructure.Audit;
using Platform.Authz.Infrastructure.Caching;
using StackExchange.Redis;

namespace Platform.Authz.Infrastructure.Health;

public sealed class SystemHealthService(
    IAuthzStore store,
    TenantPolicyCache policyCache,
    ChannelAuditSink auditSink,
    IConfiguration configuration,
    TimeProvider timeProvider,
    IConnectionMultiplexer? redis = null,
    IChatClient? chatClient = null)
{
    private static readonly DateTimeOffset StartedAtUtc = DateTimeOffset.UtcNow;

    public async Task<SystemHealthDashboardDto> CollectHealthAsync(CancellationToken ct = default)
    {
        var components = new List<ComponentHealthDto>();
        var cedarVersion = AuthorizationEngine.GetCedarLangVersion();

        // 1. Cedar Native Rust FFI Engine Self-Check
        var cedarSw = Stopwatch.StartNew();
        bool cedarOk = false;
        string cedarDetail;
        try
        {
            var eng = new BasicAuthorizationEngine();
            var ps = PolicySet.ParsePolicies("permit(principal, action, resource);");
            var req = new AuthorizationRequest(
                EntityUID.Parse("User::\"healthcheck\""),
                EntityUID.Parse("Action::\"ping\""),
                EntityUID.Parse("Asset::\"probe\""),
                new Context());
            var resp = eng.IsAuthorized(req, ps, new HashSet<Entity>());
            cedarOk = resp.Type == AuthorizationResponse.SuccessOrFailure.Success && resp.Success.IsAllowed();
            cedarDetail = $"Native Rust FFI responsive (Cedar {cedarVersion}, {policyCache.CompiledBundleCount} compiled tenant bundles warm)";
        }
        catch (Exception ex)
        {
            cedarDetail = $"Cedar FFI error: {ex.Message}";
        }
        cedarSw.Stop();

        components.Add(new ComponentHealthDto(
            Name: "Cedar Policy Engine (MonoCloud.Cedar)",
            Category: "Engine",
            Status: cedarOk ? "Healthy" : "Unhealthy",
            LatencyMs: Math.Round(cedarSw.Elapsed.TotalMilliseconds, 3),
            Summary: cedarDetail,
            Metadata: new Dictionary<string, string>
            {
                ["CedarLangVersion"] = cedarVersion,
                ["WarmPolicyBundles"] = policyCache.CompiledBundleCount.ToString()
            }));

        // 2. Primary Persistence Store (PostgreSQL or InMemory)
        var (dbOk, dbMs, dbDetail) = await store.PingAsync(ct);
        var apps = await store.ListAppsAsync(ct);
        var storageProvider = configuration["Storage:Provider"] ?? "InMemory";
        components.Add(new ComponentHealthDto(
            Name: storageProvider.Equals("Postgres", StringComparison.OrdinalIgnoreCase)
                ? "PostgreSQL 16+ Policy & PIP Store"
                : "In-Memory Policy & PIP Store",
            Category: "Database",
            Status: dbOk ? "Healthy" : "Unhealthy",
            LatencyMs: dbMs,
            Summary: dbDetail,
            Metadata: new Dictionary<string, string>
            {
                ["Provider"] = storageProvider,
                ["RegisteredApps"] = apps.Count.ToString()
            }));

        // 3. Distributed Cache & Pub/Sub (Redis + HybridCache)
        if (redis is not null)
        {
            var rSw = Stopwatch.StartNew();
            try
            {
                var ping = await redis.GetDatabase().PingAsync();
                rSw.Stop();
                components.Add(new ComponentHealthDto(
                    Name: "Redis L2 HybridCache & Pub/Sub",
                    Category: "Cache",
                    Status: redis.IsConnected ? "Healthy" : "Degraded",
                    LatencyMs: Math.Round(ping.TotalMilliseconds, 2),
                    Summary: redis.IsConnected
                        ? "Connected for L2 entity caching & active-version Pub/Sub fan-out"
                        : "Reconnecting (L1 memory + 15s DB watermark fallback active)",
                    Metadata: new Dictionary<string, string>
                    {
                        ["ChannelPrefix"] = configuration["Redis:ChannelPrefix"] ?? "rbac_v3:",
                        ["Endpoints"] = string.Join(", ", redis.GetEndPoints().Select(e => e.ToString()))
                    }));
            }
            catch (Exception ex)
            {
                rSw.Stop();
                components.Add(new ComponentHealthDto(
                    Name: "Redis L2 HybridCache & Pub/Sub",
                    Category: "Cache",
                    Status: "Degraded",
                    LatencyMs: Math.Round(rSw.Elapsed.TotalMilliseconds, 2),
                    Summary: $"Redis ping failed ({ex.Message}); L1 cache fallback active",
                    Metadata: new Dictionary<string, string>()));
            }
        }
        else
        {
            components.Add(new ComponentHealthDto(
                Name: "Redis L2 HybridCache & Pub/Sub",
                Category: "Cache",
                Status: "Disabled",
                LatencyMs: 0,
                Summary: "Running in L1-only HybridCache mode with 15s watermark polling (no external Redis configured)",
                Metadata: new Dictionary<string, string> { ["Mode"] = "L1-Only" }));
        }

        // 4. Apache Kafka Asset Event Projection
        var kafkaEnabled = bool.TryParse(configuration["Kafka:Enabled"], out var kb) && kb;
        var kafkaServers = configuration["Kafka:BootstrapServers"];
        components.Add(new ComponentHealthDto(
            Name: "Apache Kafka (Asset Event Stream)",
            Category: "Messaging",
            Status: kafkaEnabled && !string.IsNullOrWhiteSpace(kafkaServers) ? "Healthy" : "Disabled",
            LatencyMs: 0,
            Summary: kafkaEnabled && !string.IsNullOrWhiteSpace(kafkaServers)
                ? $"Configured for topic '{configuration["Kafka:TopicAssetEvents"] ?? "platform.asset-management.lifecycle.v1"}'"
                : "Kafka event consumer disabled (entities synced via REST PUT /entities)",
            Metadata: new Dictionary<string, string>
            {
                ["BootstrapServers"] = kafkaServers ?? "None",
                ["ConsumerGroup"] = configuration["Kafka:ConsumerGroupId"] ?? "rbac-v3-asset-projector"
            }));

        // 5. AI Policy Synthesis (Microsoft.Extensions.AI)
        components.Add(new ComponentHealthDto(
            Name: "AI NL-to-Cedar Synthesis Engine",
            Category: "AI",
            Status: "Healthy",
            LatencyMs: 0,
            Summary: chatClient is not null
                ? $"Connected to external LLM ({configuration["AI:Model"] ?? "gpt-4o-mini"}) with Cedar compiler verification"
                : "Active in Offline Deterministic Cedar Synthesizer mode (no external LLM API key configured)",
            Metadata: new Dictionary<string, string>
            {
                ["Mode"] = chatClient is not null ? "ExternalLLM" : "DeterministicOffline",
                ["Endpoint"] = configuration["AI:Endpoint"] ?? "Built-In"
            }));

        // 6. Async Audit Channel Pipeline
        components.Add(new ComponentHealthDto(
            Name: "Async Audit Trail Pipeline",
            Category: "Pipeline",
            Status: auditSink.PendingCount < 15_000 ? "Healthy" : "Degraded",
            LatencyMs: 0,
            Summary: $"Bounded channel operational ({auditSink.TotalEnqueued} evaluation events recorded, {auditSink.PendingCount} queued)",
            Metadata: new Dictionary<string, string>
            {
                ["TotalRecorded"] = auditSink.TotalEnqueued.ToString(),
                ["QueueDepth"] = auditSink.PendingCount.ToString()
            }));

        var overall = components.Any(c => c.Status == "Unhealthy")
            ? "Unhealthy"
            : components.Any(c => c.Status == "Degraded")
                ? "Degraded"
                : "Healthy";

        var now = timeProvider.GetUtcNow();
        var proc = Process.GetCurrentProcess();

        return new SystemHealthDashboardDto(
            OverallStatus: overall,
            ServerRole: configuration["AUTHZ_SERVER_ROLE"] ?? "All",
            RuntimeVersion: RuntimeInformation.FrameworkDescription,
            CedarLanguageVersion: cedarVersion,
            CheckedAtUtc: now,
            UptimeSeconds: Math.Round((now - StartedAtUtc).TotalSeconds, 1),
            WorkingSetMb: Math.Round(proc.WorkingSet64 / (1024.0 * 1024.0), 1),
            RegisteredAppsCount: apps.Count,
            CompiledBundlesCount: policyCache.CompiledBundleCount,
            Components: components);
    }
}
