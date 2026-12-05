using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Telemetry;
using Platform.Authz.Infrastructure;
using Platform.Authz.Infrastructure.Audit;
using Platform.Authz.Messaging.Kafka;

// Zero-curl CLI healthcheck for distroless chiseled worker containers
if (args.Length > 0 && args[0] == "--healthcheck")
{
    if (!File.Exists(WorkerHeartbeatService.HeartbeatFile)) return 1;
    var age = DateTimeOffset.UtcNow - File.GetLastWriteTimeUtc(WorkerHeartbeatService.HeartbeatFile);
    return age < TimeSpan.FromMinutes(2) ? 0 : 1;
}

var builder = Host.CreateApplicationBuilder(args);

// Opt-in OpenTelemetry OTLP trace export for background workers (Kafka, AuditFlush, JIT Role Reaper)
var otelEnabled = (bool.TryParse(builder.Configuration["OpenTelemetry:Enabled"], out var oe1) && oe1)
    || (bool.TryParse(builder.Configuration["OTEL_ENABLED"], out var oe2) && oe2);
var otlpEndpoint = builder.Configuration["OpenTelemetry:OtlpEndpoint"]
    ?? builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"];
if (otelEnabled && !string.IsNullOrWhiteSpace(otlpEndpoint))
{
    var otelServiceName = builder.Configuration["OpenTelemetry:ServiceName"]
        ?? builder.Configuration["OTEL_SERVICE_NAME"]
        ?? "sentinel-authz-api";
    builder.Services.AddOpenTelemetry()
        .ConfigureResource(r => r.AddService(otelServiceName, serviceVersion: SentinelTelemetry.Version))
        .WithTracing(t => t
            .AddSource(SentinelTelemetry.SourceName, "Npgsql")
            .AddOtlpExporter(o => o.Endpoint = new Uri(otlpEndpoint)));
}

builder.Services.AddAuthzPlatformCore(builder.Configuration, registerBackgroundSyncWorkers: true);
builder.Services.AddHostedService<TemporaryRoleExpiryWorker>();
builder.Services.AddHostedService<KafkaAssetEventConsumer>();
builder.Services.AddHostedService<WorkerHeartbeatService>();

var host = builder.Build();
await host.Services.GetRequiredService<IAuthzStore>().InitializeAsync();
await host.RunAsync();
return 0;

internal sealed class WorkerHeartbeatService : BackgroundService
{
    public const string HeartbeatFile = "/tmp/worker-healthy";

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            await File.WriteAllTextAsync(HeartbeatFile, DateTimeOffset.UtcNow.ToString("O"), stoppingToken);
            await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken);
        }
    }
}
