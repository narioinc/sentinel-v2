using System.Diagnostics;
using System.Net.Http.Json;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Telemetry;

namespace Platform.Authz.Infrastructure.Health;

/// <summary>
/// Queries Jaeger's HTTP Trace API when OpenTelemetry is explicitly enabled via environment variables
/// (<c>OpenTelemetry__Enabled=true</c>, <c>OpenTelemetry__OtlpEndpoint</c>, and <c>OpenTelemetry__JaegerQueryUrl</c>).
/// When disabled, no spans are buffered in memory and the Service Admin Portal directs operators to the setup docs.
/// </summary>
public sealed class OtelDiagnosticsService(IConfiguration configuration)
{
    public const string SetupDocsPath = "/docs/administrators/operations/ops-opentelemetry-jaeger";
    public static readonly ActivitySource ActivitySource = SentinelTelemetry.ActivitySource;

    private static readonly DateTimeOffset StartedAt = DateTimeOffset.UtcNow;

    public bool IsEnabled =>
        (bool.TryParse(configuration["OpenTelemetry:Enabled"], out var b1) && b1)
        || (bool.TryParse(configuration["OTEL_ENABLED"], out var b2) && b2);

    public string ServiceName =>
        !string.IsNullOrWhiteSpace(configuration["OpenTelemetry:ServiceName"])
            ? configuration["OpenTelemetry:ServiceName"]!.Trim()
            : !string.IsNullOrWhiteSpace(configuration["OTEL_SERVICE_NAME"])
                ? configuration["OTEL_SERVICE_NAME"]!.Trim()
                : "sentinel-authz-api";

    public string OtlpEndpoint =>
        configuration["OpenTelemetry:OtlpEndpoint"]
        ?? configuration["OTEL_EXPORTER_OTLP_ENDPOINT"]
        ?? "";

    public string JaegerQueryUrl =>
        (configuration["OpenTelemetry:JaegerQueryUrl"]
        ?? configuration["JAEGER_QUERY_URL"]
        ?? "").TrimEnd('/');

    public async Task<OtelDiagnosticsResponseDto> CollectDiagnosticsAsync(
        string? search = null,
        string? status = null,
        double? minDurationMs = null,
        int limit = 100,
        CancellationToken ct = default,
        string? serviceFilter = null)
    {
        var serverRole = configuration["ServerRole"] ?? "Combined";
        var resourceAttrs = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["service.name"] = ServiceName,
            ["service.version"] = "2.3.1",
            ["sentinel.server.role"] = serverRole,
            ["host.name"] = Environment.MachineName,
            ["process.runtime.description"] = RuntimeInformation.FrameworkDescription
        };

        var baseMetrics = BuildRuntimeMetrics([]);

        if (!IsEnabled || string.IsNullOrWhiteSpace(JaegerQueryUrl))
        {
            return new OtelDiagnosticsResponseDto(
                Enabled: false,
                ServiceName: ServiceName,
                ServiceVersion: "2.3.1",
                ServerRole: serverRole,
                OtlpEndpoint: OtlpEndpoint,
                JaegerQueryUrl: string.IsNullOrWhiteSpace(JaegerQueryUrl) ? null : JaegerQueryUrl,
                JaegerError: null,
                DocsPath: SetupDocsPath,
                CapturedAtUtc: DateTimeOffset.UtcNow,
                ResourceAttributes: resourceAttrs,
                Metrics: baseMetrics,
                Spans: [],
                AvailableServices: []);
        }

        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };

            // Discover all Sentinel services registered in Jaeger (sentinel-control-api, sentinel-pdp-api, sentinel-worker, etc.)
            var discoveredServices = new List<string>();
            using (var svcResp = await http.GetAsync($"{JaegerQueryUrl}/api/services", ct))
            {
                if (svcResp.IsSuccessStatusCode)
                {
                    var svcDoc = await svcResp.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: ct);
                    if (svcDoc.TryGetProperty("data", out var arr) && arr.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var item in arr.EnumerateArray())
                        {
                            var name = item.GetString();
                            if (!string.IsNullOrWhiteSpace(name) && !name.StartsWith("jaeger", StringComparison.OrdinalIgnoreCase))
                                discoveredServices.Add(name);
                        }
                    }
                }
            }

            if (discoveredServices.Count == 0)
                discoveredServices.Add(ServiceName);
            discoveredServices.Sort(StringComparer.Ordinal);

            var targetServices = !string.IsNullOrWhiteSpace(serviceFilter) && !serviceFilter.Equals("All", StringComparison.OrdinalIgnoreCase)
                ? [serviceFilter.Trim()]
                : discoveredServices;

            var traceLimitPerSvc = Math.Clamp(limit / Math.Max(1, targetServices.Count), 20, 200);
            var seenSpanKeys = new HashSet<string>(StringComparer.Ordinal);
            var parsedSpans = new List<OtelSpanDto>();

            foreach (var svc in targetServices)
            {
                var url = $"{JaegerQueryUrl}/api/traces?service={Uri.EscapeDataString(svc)}&limit={traceLimitPerSvc}&lookback=1h";
                if (minDurationMs is > 0)
                    url += $"&minDuration={Math.Round(minDurationMs.Value)}ms";

                using var resp = await http.GetAsync(url, ct);
                if (!resp.IsSuccessStatusCode) continue;

                var doc = await resp.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: ct);
                foreach (var sp in ParseJaegerTraces(doc))
                {
                    if (seenSpanKeys.Add($"{sp.TraceId}:{sp.SpanId}"))
                        parsedSpans.Add(sp);
                }
            }

            IEnumerable<OtelSpanDto> filtered = parsedSpans;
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
                .Take(Math.Clamp(limit, 1, 500))
                .ToList();

            return new OtelDiagnosticsResponseDto(
                Enabled: true,
                ServiceName: ServiceName,
                ServiceVersion: "2.3.1",
                ServerRole: serverRole,
                OtlpEndpoint: OtlpEndpoint,
                JaegerQueryUrl: JaegerQueryUrl,
                JaegerError: null,
                DocsPath: SetupDocsPath,
                CapturedAtUtc: DateTimeOffset.UtcNow,
                ResourceAttributes: resourceAttrs,
                Metrics: BuildRuntimeMetrics(parsedSpans),
                Spans: ordered,
                AvailableServices: discoveredServices);
        }
        catch (Exception ex)
        {
            return new OtelDiagnosticsResponseDto(
                Enabled: true,
                ServiceName: ServiceName,
                ServiceVersion: "2.3.1",
                ServerRole: serverRole,
                OtlpEndpoint: OtlpEndpoint,
                JaegerQueryUrl: JaegerQueryUrl,
                JaegerError: $"Failed to query Jaeger at '{JaegerQueryUrl}': {ex.Message}",
                DocsPath: SetupDocsPath,
                CapturedAtUtc: DateTimeOffset.UtcNow,
                ResourceAttributes: resourceAttrs,
                Metrics: baseMetrics,
                Spans: [],
                AvailableServices: []);
        }
    }

    private static List<OtelSpanDto> ParseJaegerTraces(JsonElement root)
    {
        var result = new List<OtelSpanDto>();
        if (!root.TryGetProperty("data", out var dataArr) || dataArr.ValueKind != JsonValueKind.Array)
            return result;

        foreach (var trace in dataArr.EnumerateArray())
        {
            var processMap = new Dictionary<string, string>(StringComparer.Ordinal);
            if (trace.TryGetProperty("processes", out var procs) && procs.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in procs.EnumerateObject())
                {
                    if (prop.Value.TryGetProperty("serviceName", out var sn))
                        processMap[prop.Name] = sn.GetString() ?? "unknown";
                }
            }

            if (!trace.TryGetProperty("spans", out var spansArr) || spansArr.ValueKind != JsonValueKind.Array)
                continue;

            foreach (var sp in spansArr.EnumerateArray())
            {
                var traceId = sp.TryGetProperty("traceID", out var tid) ? tid.GetString() ?? "" : "";
                var spanId = sp.TryGetProperty("spanID", out var sid) ? sid.GetString() ?? "" : "";
                var opName = sp.TryGetProperty("operationName", out var op) ? op.GetString() ?? "" : "";
                var startMicros = sp.TryGetProperty("startTime", out var st) && st.TryGetInt64(out var sm) ? sm : 0;
                var durMicros = sp.TryGetProperty("duration", out var du) && du.TryGetInt64(out var dm) ? dm : 0;
                var procId = sp.TryGetProperty("processID", out var pid) ? pid.GetString() ?? "" : "";

                string? parentSpanId = null;
                if (sp.TryGetProperty("references", out var refs) && refs.ValueKind == JsonValueKind.Array)
                {
                    foreach (var r in refs.EnumerateArray())
                    {
                        if (r.TryGetProperty("refType", out var rt) && rt.GetString() == "CHILD_OF"
                            && r.TryGetProperty("spanID", out var psid))
                        {
                            parentSpanId = psid.GetString();
                            break;
                        }
                    }
                }

                var tags = new Dictionary<string, string>(StringComparer.Ordinal);
                var isError = false;
                var kind = "Internal";
                if (sp.TryGetProperty("tags", out var tagsArr) && tagsArr.ValueKind == JsonValueKind.Array)
                {
                    foreach (var t in tagsArr.EnumerateArray())
                    {
                        var k = t.TryGetProperty("key", out var kp) ? kp.GetString() ?? "" : "";
                        var v = t.TryGetProperty("value", out var vp) ? vp.ToString() : "";
                        if (!string.IsNullOrEmpty(k))
                            tags[k] = v;
                        if (k == "error" && v.Equals("true", StringComparison.OrdinalIgnoreCase))
                            isError = true;
                        if (k == "otel.status_code" && v.Equals("ERROR", StringComparison.OrdinalIgnoreCase))
                            isError = true;
                        if (k == "http.response.status_code" && int.TryParse(v, out var code) && code >= 500)
                            isError = true;
                        if (k == "span.kind" && !string.IsNullOrWhiteSpace(v))
                            kind = v;
                    }
                }

                var startUtc = DateTimeOffset.FromUnixTimeMilliseconds(startMicros / 1000);
                result.Add(new OtelSpanDto(
                    TraceId: traceId,
                    SpanId: spanId,
                    ParentSpanId: parentSpanId,
                    OperationName: opName,
                    SourceName: processMap.GetValueOrDefault(procId, "jaeger"),
                    Kind: kind,
                    Status: isError ? "Error" : "Ok",
                    StatusDescription: tags.GetValueOrDefault("otel.status_description"),
                    StartTimeUtc: startUtc,
                    DurationMs: Math.Round(durMicros / 1000.0, 3),
                    Tags: tags));
            }
        }

        return result;
    }

    private static OtelMetricsSnapshotDto BuildRuntimeMetrics(IReadOnlyList<OtelSpanDto> spans)
    {
        var durations = spans.Select(s => s.DurationMs).OrderBy(d => d).ToArray();
        var errorCount = spans.Count(s => s.Status == "Error");
        var errorRate = spans.Count > 0 ? Math.Round(errorCount * 100.0 / spans.Count, 2) : 0;

        using var proc = Process.GetCurrentProcess();
        return new OtelMetricsSnapshotDto(
            TotalCapturedSpans: spans.Count,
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
            UptimeSeconds: Math.Round((DateTimeOffset.UtcNow - StartedAt).TotalSeconds, 1));
    }

    private static double Percentile(double[] sorted, double p)
    {
        if (sorted.Length == 0) return 0;
        var idx = Math.Clamp((int)Math.Ceiling(p * sorted.Length) - 1, 0, sorted.Length - 1);
        return Math.Round(sorted[idx], 3);
    }
}
