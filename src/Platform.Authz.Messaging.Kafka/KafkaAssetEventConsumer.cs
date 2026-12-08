using System.Text.Json;
using Confluent.Kafka;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Telemetry;

namespace Platform.Authz.Messaging.Kafka;

public sealed record AssetLifecycleEventMessage(
    string EventType, // "AssetUpserted" | "AssetMoved" | "AssetDeleted"
    string AppId,
    string EntityType,
    string EntityId,
    IReadOnlyList<EntityRefDto>? Parents = null,
    IReadOnlyDictionary<string, object?>? Attributes = null);

/// <summary>
/// Consumes entity lifecycle events from external applications and PaaS services via Apache Kafka (KRaft) and updates
/// PIP entity hierarchy & attribute projections. Isolated in Platform.Authz.Messaging.Kafka
/// so librdkafka native binaries are only shipped in the Worker container, not the API container.
/// </summary>
public sealed class KafkaAssetEventConsumer(
    IConfiguration configuration,
    IAuthzStore store,
    IPolicySyncNotifier syncNotifier,
    ILogger<KafkaAssetEventConsumer> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var enabled = bool.TryParse(configuration["Kafka:Enabled"], out var b) && b;
        var bootstrap = configuration["Kafka:BootstrapServers"];
        if (!enabled || string.IsNullOrWhiteSpace(bootstrap))
        {
            logger.LogInformation("Kafka Asset Event Consumer is disabled (Kafka:Enabled=false or no BootstrapServers).");
            return;
        }

        var topic = configuration["Kafka:TopicAssetEvents"] ?? "platform.entities.lifecycle.v1";
        var groupId = configuration["Kafka:ConsumerGroupId"] ?? "sentinel-asset-projector";

        var config = new ConsumerConfig
        {
            BootstrapServers = bootstrap,
            GroupId = groupId,
            AutoOffsetReset = AutoOffsetReset.Earliest,
            EnableAutoCommit = false
        };

        if (Enum.TryParse<SecurityProtocol>(configuration["Kafka:SecurityProtocol"], true, out var secProto))
            config.SecurityProtocol = secProto;
        if (Enum.TryParse<SaslMechanism>(configuration["Kafka:SaslMechanism"], true, out var saslMech))
            config.SaslMechanism = saslMech;
        if (!string.IsNullOrWhiteSpace(configuration["Kafka:SaslUsername"]))
            config.SaslUsername = configuration["Kafka:SaslUsername"];
        if (!string.IsNullOrWhiteSpace(configuration["Kafka:SaslPassword"]))
            config.SaslPassword = configuration["Kafka:SaslPassword"];

        await Task.Yield();
        using var consumer = new ConsumerBuilder<string, string>(config).Build();
        consumer.Subscribe(topic);
        logger.LogInformation("Subscribed to Apache Kafka topic '{Topic}' on '{Servers}'.", topic, bootstrap);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var cr = consumer.Consume(stoppingToken);
                if (cr?.Message?.Value is null) continue;

                var evt = JsonSerializer.Deserialize<AssetLifecycleEventMessage>(
                    cr.Message.Value,
                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true });

                if (evt is not null && !string.IsNullOrWhiteSpace(evt.AppId))
                {
                    using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.kafka.consume_asset_event");
                    activity?.SetTag("messaging.system", "kafka");
                    activity?.SetTag("messaging.destination.name", topic);
                    activity?.SetTag("sentinel.app_id", evt.AppId);
                    activity?.SetTag("sentinel.entity_type", evt.EntityType);

                    await store.UpsertEntitiesAsync(
                        evt.AppId,
                        [new EntityInputDto(evt.EntityType, evt.EntityId, evt.Parents, evt.Attributes)],
                        stoppingToken);

                    await syncNotifier.PublishEntityInvalidatedAsync(
                        evt.AppId, evt.EntityType, evt.EntityId, stoppingToken);
                }

                consumer.Commit(cr);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Transient error consuming Kafka asset lifecycle event.");
                await Task.Delay(TimeSpan.FromSeconds(3), stoppingToken);
            }
        }
    }
}
