using System.Diagnostics;

namespace Platform.Authz.Domain.Telemetry;

/// <summary>
/// Shared OpenTelemetry <see cref="ActivitySource"/> for all Sentinel components
/// (Cedar PDP Engine, Bundle Compiler, PIP Entity Hydrator, L1/L2 Policy Cache,
/// Control Plane Policy Lifecycle, AI Authoring, Background Workers, and Kafka Consumer).
/// <para>
/// Zero-cost when OpenTelemetry is disabled: <c>ActivitySource.StartActivity(...)</c> returns <c>null</c>
/// when no OTLP exporter/listener is registered.
/// </para>
/// </summary>
public static class SentinelTelemetry
{
    public const string SourceName = "Sentinel.Authz";
    public const string Version = "2.3.0";

    public static readonly ActivitySource ActivitySource = new(SourceName, Version);
}
