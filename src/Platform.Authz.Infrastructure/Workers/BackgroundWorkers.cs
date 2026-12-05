using System.Threading.Channels;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;
using Platform.Authz.Domain.Telemetry;

namespace Platform.Authz.Infrastructure.Audit;

public sealed class ChannelAuditSink : IAuditSink
{
    private long _totalEnqueued;
    private readonly Channel<AuditDecisionRecord> _channel = Channel.CreateBounded<AuditDecisionRecord>(
        new BoundedChannelOptions(20_000)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false
        });

    public ChannelReader<AuditDecisionRecord> Reader => _channel.Reader;
    public int PendingCount => _channel.Reader.Count;
    public long TotalEnqueued => Interlocked.Read(ref _totalEnqueued);

    public void Enqueue(AuditDecisionRecord record)
    {
        Interlocked.Increment(ref _totalEnqueued);
        _channel.Writer.TryWrite(record);
    }
}

public sealed class AuditFlushWorker(
    ChannelAuditSink sink,
    IAuthzStore store,
    ILogger<AuditFlushWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var batch = new List<AuditDecisionRecord>(128);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (!await sink.Reader.WaitToReadAsync(stoppingToken))
                    break;

                batch.Clear();
                while (batch.Count < 128 && sink.Reader.TryRead(out var item))
                    batch.Add(item);

                if (batch.Count > 0)
                {
                    using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.worker.audit_flush");
                    activity?.SetTag("sentinel.batch_size", batch.Count);
                    await store.AppendAuditBatchAsync(batch, stoppingToken);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Transient failure flushing authorization audit batch.");
                await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken);
            }
        }
    }
}

public sealed class TemporaryRoleExpiryWorker(
    IAuthzStore store,
    IPolicySyncNotifier syncNotifier,
    TimeProvider timeProvider,
    ILogger<TemporaryRoleExpiryWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(20));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                var reaped = await store.ReapExpiredTemporaryRolesAsync(timeProvider.GetUtcNow(), 250, stoppingToken);
                if (reaped.Count > 0)
                {
                    using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.worker.reap_expired_jit_roles");
                    activity?.SetTag("sentinel.reaped_count", reaped.Count);
                    foreach (var item in reaped)
                    {
                        await syncNotifier.PublishEntityInvalidatedAsync(item.AppId, item.PrincipalType, item.PrincipalId, stoppingToken);
                    }
                    logger.LogInformation("Marked {Count} expired temporary role grants as Expired.", reaped.Count);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Error during temporary role expiry sweep.");
            }
        }
    }
}
