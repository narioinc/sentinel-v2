using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Configuration;

namespace Platform.Authz.Infrastructure.Health;

/// <summary>
/// Built-in OpenTelemetry-compatible <see cref="ActivityListener"/> ring buffer and runtime metrics collector
/// for the Sentinel Service Admin Portal diagnostics UI. Captures live HTTP, gRPC, database, and Sentinel
/// authorization spans without requiring an external collector, while surfacing any configured OTLP exporter.
/// </summary>
public sealed class OtelDiagnosticsService : IDisposable
{
    public static readonly ActivitySource ActivitySource = new("Sentinel.Authz", "2.2.0");

    private const int MaxBufferedSpans = 500;
    private readonly ConcurrentQueue<OtelSpanEntry> _spans = new();
    private readonly ActivityListener _listener;
    private readonly DateTimeOffset _startedAt = DateTimeOffset.UtcNow;
    private readonly IConfiguration _configuration;
    private int _count;

    public OtelDiagnosticsService(IConfiguration configuration)
    {
        _configuration = configuration;

        _listener = new ActivityListener
        {
            ShouldListenTo = source =>
                source.Name.StartsWith("Microsoft.AspNetCore", StringComparison.OrdinalIgnoreCase)
                || source.Name.StartsWith("Sentinel", StringComparison.OrdinalIgnoreCase)
                || source.Name.StartsWith("Npgsql", StringComparison.OrdinalIgnoreCase)
                || source.Name.StartsWith("Grpc", StringComparison.OrdinalIgnoreCase),
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = OnActivityStopped
        };

        ActivitySource.AddActivityListener(_listener);
    }

    private void OnActivityStopped(Activity activity)
    {
        var tags = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var tag in activity.TagObjects)
        {
            if (tag.Value is not null)
                tags[tag.Key] = tag.Value.ToString() ?? "";
        }

        // Skip noisy self-polling from the OTel diagnostics endpoint itself to keep traces focused
        if (tags.TryGetValue("url.path", out var path) &&
            (path.StartsWith("/api/v1/admin/telemetry/otel", StringComparison.OrdinalIgnoreCase) ||
             path.StartsWith("/healthz/", StringComparison.OrdinalIgnoreCase)))
        {
            return;
        }

        var status = activity.Status switch
        {
            ActivityStatusCode.Error => "Error",
            ActivityStatusCode.Ok => "Ok",
            _ => tags.TryGetValue("http.response.status_code", out var sc) && int.TryParse(sc, out var code) && code >= 500
                ? "Error"
                : "Ok"
        };

        var opName = activity.DisplayName;
        if (tags.TryGetValue("http.request.method", out var method) && tags.TryGetValue("url.path", out var urlPath))
            opName = $"{method} {urlPath}";

        var entry = new OtelSpanEntry(
            TraceId: activity.TraceId.ToString(),
            SpanId: activity.SpanId.ToString(),
            ParentSpanId: activity.ParentSpanId == default ? null : activity.ParentSpanId.ToString(),
            OperationName: opName,
            SourceName: activity.Source.Name,
            Kind: activity.Kind.ToString(),
            Status: status,
            StatusDescription: activity.StatusDescription,
            StartTimeUtc: new DateTimeOffset(activity.StartTimeUtc, TimeSpan.Zero),
            DurationMs: Math.Round(activity.Duration.TotalMilliseconds, 3),
            Tags: tags);

        _spans.Enqueue(entry);
        var current = Interlocked.Increment(ref _count);
        while (current > MaxBufferedSpans && _spans.TryDequeue(out _))
        {
            current = Interlocked.Decrement(ref _count);
        }
    }

    public Contracts.Dtos.OtelDiagnosticsResponseDto CollectDiagnostics(
        string? search = null,
        string? status = null,
        double? minDurationMs = null,
        int limit = 200)
    {
        var all = _spans.ToArray();
        var filtered = all.AsEnumerable();

        if (!string.IsNullOrWhiteSpace(status) && !status.Equals("All", StringComparison.OrdinalIgnoreCase))
            filtered = filtered.Where(s => s.Status.Equals(status, StringComparison.OrdinalIgnoreCase));

        if (minDurationMs is > 0)
            filtered = filtered.Where(s => s.DurationMs >= minDurationMs.Value);

        if (!string.IsNullOrWhiteSpace(search))
        {
            var q = search.Trim();
            filtered = filtered.Where(s =>
                s.OperationName.Contains(q, StringComparison.OrdinalIgnoreCase)
                || s.TraceId.Contains(q, StringComparison.OrdinalIgnoreCase)
                || s.SpanId.Contains(q, StringComparison.OrdinalIgnoreCase)
                || s.SourceName.Contains(q, StringComparison.OrdinalIgnoreCase)
                || s.Tags.Any(kv => kv.Key.Contains(q, StringComparison.OrdinalIgnoreCase) || kv.Value.Contains(q, StringComparison.OrdinalIgnoreCase)));
        }

        var ordered = filtered
            .OrderByDescending(s => s.StartTimeUtc)
            .Take(Math.Clamp(limit, 1, MaxBufferedSpans))
            .Select(s => new Contracts.Dtos.OtelSpanDto(
                s.TraceId,
                s.SpanId,
                s.ParentSpanId,
                s.OperationName,
                s.SourceName,
                s.Kind,
                s.Status,
                s.StatusDescription,
                s.StartTimeUtc,
                s.DurationMs,
                s.Tags))
            .ToList();

        var durations = all.Select(s => s.DurationMs).OrderBy(d => d).ToArray();
        var errorCount = all.Count(s => s.Status == "Error");
        var errorRate = all.Length > 0 ? Math.Round(errorCount * 100.0 / all.Length, 2) : 0;

        using var proc = Process.GetCurrentProcess();
        var metrics = new Contracts.Dtos.OtelMetricsSnapshotDto(
            TotalCapturedSpans: all.Length,
            ErrorSpanCount: errorCount,
            ErrorRatePercent: errorRate,
            P50DurationMs: Percentile(durations, 0.50),
            P95DurationMs: Percentile(durations, 0.95),
            P99DurationMs: Percentile(durations, 0.99),
            GcHeapMb: Math.Round(GC.GetTotalMemory(false) / (1024.0 * 1024.0), 2),
            WorkingSetMb: Math.Round(proc.WorkingSet64 / (1024.0 * 1024.0), 1),
            Gen0Collections: GC.CollectionCount(0),
            Gen1Collections: GC.CollectionCount(1),
            Gen2Collections: GC.CollectionCount(2),
            ThreadPoolThreads: ThreadPool.ThreadCount,
            UptimeSeconds: Math.Round((DateTimeOffset.UtcNow - _startedAt).TotalSeconds, 1));

        var serverRole = _configuration["ServerRole"] ?? "Combined";
        var otlpEndpoint = _configuration["OTEL_EXPORTER_OTLP_ENDPOINT"]
            ?? _configuration["OpenTelemetry:OtlpEndpoint"]
            ?? "";

        var resourceAttrs = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["service.name"] = "sentinel-authz-api",
            ["service.version"] = "2.2.0",
            ["sentinel.server.role"] = serverRole,
            ["host.name"] = Environment.MachineName,
            ["process.runtime.description"] = RuntimeInformation.FrameworkDescription,
            ["os.description"] = RuntimeInformation.OSDescription,
            ["telemetry.sdk.name"] = "opentelemetry-dotnet-activitylistener"
        };

        return new Contracts.Dtos.OtelDiagnosticsResponseDto(
            ServiceName: "sentinel-authz-api",
            ServiceVersion: "2.2.0",
            ServerRole: serverRole,
            OtlpEndpoint: string.IsNullOrWhiteSpace(otlpEndpoint) ? "In-Process Ring Buffer (500 spans)" : otlpEndpoint,
            OtlpConfigured: !string.IsNullOrWhiteSpace(otlpEndpoint),
            CapturedAtUtc: DateTimeOffset.UtcNow,
            ResourceAttributes: resourceAttrs,
            Metrics: metrics,
            Spans: ordered);
    }

    private static double Percentile(double[] sorted, double p)
    {
        if (sorted.Length == 0) return 0;
        var idx = (int)Math.Ceiling(p * sorted.Length) - 1;
        idx = Math.Clamp(idx, 0, sorted.Length - 1);
        return Math.Round(sorted[idx], 3);
    }

    public void Dispose() => _listener.Dispose();

    private sealed record OtelSpanEntry(
        string TraceId,
        string SpanId,
        string? ParentSpanId,
        string OperationName,
        string SourceName,
        string Kind,
        string Status,
        string? StatusDescription,
        DateTimeOffset StartTimeUtc,
        double DurationMs,
        IReadOnlyDictionary<string, string> Tags);
}
