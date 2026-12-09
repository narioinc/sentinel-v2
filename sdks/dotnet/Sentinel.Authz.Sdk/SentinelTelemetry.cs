using System.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Sentinel.Authz.Sdk;

/// <summary>
/// OpenTelemetry <see cref="System.Diagnostics.ActivitySource"/> and structured logging helpers
/// for <see cref="SentinelClient"/>. Register <c>.AddSource(SentinelTelemetry.ActivitySourceName)</c>
/// in your wrapper application's OpenTelemetry TracerProvider when <see cref="SentinelClientOptions.EnableOpenTelemetry"/> is true.
/// </summary>
public static class SentinelTelemetry
{
    public const string ActivitySourceName = "Sentinel.Authz.Sdk";
    public static readonly ActivitySource ActivitySource = new(ActivitySourceName, "2.0.0");
}

internal sealed class SentinelSdkDiagnostics
{
    private readonly ILogger _logger;
    private readonly bool _otelEnabled;
    private readonly double _slowThresholdMs;
    private readonly string _transport;

    public SentinelSdkDiagnostics(SentinelClientOptions options)
    {
        _logger = options.Logger ?? NullLogger.Instance;
        _otelEnabled = options.EnableOpenTelemetry;
        _slowThresholdMs = options.SlowRequestThreshold.TotalMilliseconds;
        _transport = options.Transport.ToString().ToLowerInvariant();
    }

    public void LogInitialized(SentinelClientOptions options)
    {
        var endpoint = options.Transport == SentinelTransport.Grpc && !string.IsNullOrWhiteSpace(options.GrpcEndpoint)
            ? options.GrpcEndpoint
            : options.Endpoint;

        _logger.LogInformation(
            "Sentinel SDK initialized: transport={Transport}, endpoint={Endpoint}, defaultAppId={DefaultAppId}, timeoutMs={TimeoutMs}, otelEnabled={OtelEnabled}",
            _transport,
            endpoint,
            options.DefaultAppId ?? "(none)",
            options.Timeout.TotalMilliseconds,
            _otelEnabled);
    }

    public Activity? StartSpan(string operation, string? target = null)
    {
        if (!_otelEnabled) return null;
        var activity = SentinelTelemetry.ActivitySource.StartActivity($"sentinel.sdk.{operation}", ActivityKind.Client);
        if (activity is not null)
        {
            activity.SetTag("sentinel.transport", _transport);
            activity.SetTag("sentinel.operation", operation);
            if (!string.IsNullOrWhiteSpace(target))
                activity.SetTag("sentinel.target", target);
        }
        return activity;
    }

    public static string? CurrentTraceparent(Activity? activity)
    {
        var active = activity ?? Activity.Current;
        return active?.IdFormat == ActivityIdFormat.W3C ? active.Id : null;
    }

    public void LogTraceStart(string operation, string target, string? traceparent)
    {
        if (_logger.IsEnabled(LogLevel.Trace))
        {
            _logger.LogTrace(
                "Sentinel SDK -> {Operation} ({Transport}) target={Target} traceparent={Traceparent}",
                operation, _transport, target, traceparent ?? "(none)");
        }
    }

    public void LogSuccess(string operation, string target, double durationMs, Activity? activity)
    {
        activity?.SetTag("sentinel.duration_ms", Math.Round(durationMs, 3));
        activity?.SetStatus(ActivityStatusCode.Ok);

        if (durationMs >= _slowThresholdMs)
        {
            _logger.LogWarning(
                "Sentinel SDK slow request: operation={Operation} transport={Transport} target={Target} durationMs={DurationMs:F2} thresholdMs={ThresholdMs:F0}",
                operation, _transport, target, durationMs, _slowThresholdMs);
        }
        else if (_logger.IsEnabled(LogLevel.Trace))
        {
            _logger.LogTrace(
                "Sentinel SDK <- {Operation} ({Transport}) target={Target} status=OK durationMs={DurationMs:F2}",
                operation, _transport, target, durationMs);
        }
    }

    public void LogFailure(string operation, string target, double durationMs, Exception ex, int? statusCode, Activity? activity)
    {
        activity?.SetTag("sentinel.duration_ms", Math.Round(durationMs, 3));
        if (statusCode.HasValue)
            activity?.SetTag("http.response.status_code", statusCode.Value);
        activity?.SetStatus(ActivityStatusCode.Error, ex.Message);

        // 4xx client/auth/validation rejections -> WARN; 5xx/timeouts/transport errors -> ERROR
        if (statusCode is >= 400 and < 500)
        {
            _logger.LogWarning(
                "Sentinel SDK rejected ({StatusCode}): operation={Operation} transport={Transport} target={Target} durationMs={DurationMs:F2} detail={Detail}",
                statusCode, operation, _transport, target, durationMs, ex.Message);
        }
        else
        {
            _logger.LogError(
                ex,
                "Sentinel SDK failure ({StatusCode}): operation={Operation} transport={Transport} target={Target} durationMs={DurationMs:F2}",
                statusCode?.ToString() ?? "transport", operation, _transport, target, durationMs);
        }
    }
}
