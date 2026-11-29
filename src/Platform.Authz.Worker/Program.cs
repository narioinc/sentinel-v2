using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Platform.Authz.Domain.Abstractions;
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
