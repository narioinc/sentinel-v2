using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace Platform.Authz.Domain.Telemetry;

/// <summary>
/// Shared OpenTelemetry <see cref="ActivitySource"/> and <see cref="Meter"/> for all Sentinel components
/// (Cedar PDP Engine, Bundle Compiler, PIP Entity Hydrator, L1/L2 Policy Cache,
/// Control Plane Policy Lifecycle, Sentinel Agent Mesh, Enterprise Suite, AI Authoring,
/// Background Workers, and Kafka Consumer).
/// <para>
/// Zero-cost when OpenTelemetry is disabled: <c>ActivitySource.StartActivity(...)</c> returns <c>null</c>
/// and metric counters/histograms are no-ops when no OTLP exporter/listener is registered.
/// </para>
/// </summary>
public static class SentinelTelemetry
{
    public const string SourceName = "Sentinel.Authz";
    public const string Version = "2.5.0";

    public static readonly ActivitySource ActivitySource = new(SourceName, Version);
    public static readonly Meter Meter = new(SourceName, Version);

    // Core PDP metrics
    public static readonly Counter<long> PdpDecisionsCounter =
        Meter.CreateCounter<long>("sentinel.pdp.decisions", "{decision}", "Total authorization decisions evaluated by Sentinel PDP");

    public static readonly Histogram<double> PdpEvalDurationMs =
        Meter.CreateHistogram<double>("sentinel.pdp.eval_duration_ms", "ms", "Cedar authorization evaluation latency in milliseconds");

    // Sentinel Agent Mesh metrics
    public static readonly Counter<long> AgentMeshDecisionsCounter =
        Meter.CreateCounter<long>("sentinel.agent_mesh.decisions", "{decision}", "Total Agent Mesh authorization evaluations by decision and protocol");

    public static readonly Histogram<int> AgentMeshDelegationDepth =
        Meter.CreateHistogram<int>("sentinel.agent_mesh.delegation_depth", "{hop}", "Observed Agent Mesh delegation chain hop depth");

    // Enterprise Suite metrics
    public static readonly Counter<long> EnterpriseSiemDeliveriesCounter =
        Meter.CreateCounter<long>("sentinel.ee.siem.deliveries", "{delivery}", "Total Enterprise SIEM webhook deliveries by outcome");

    public static readonly Counter<long> EnterpriseBreakGlassCounter =
        Meter.CreateCounter<long>("sentinel.ee.break_glass.events", "{event}", "Total Enterprise JIT Break-Glass lifecycle events");
}
