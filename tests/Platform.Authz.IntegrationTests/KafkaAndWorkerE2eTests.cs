using System.Text.Json;
using Confluent.Kafka;
using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Entities;
using Platform.Authz.Engines.Cedar.Compilation;
using Platform.Authz.Infrastructure.Caching;
using Platform.Authz.Infrastructure.Persistence;
using Platform.Authz.Messaging.Kafka;
using Testcontainers.Kafka;
using Testcontainers.PostgreSql;
using Xunit;

namespace Platform.Authz.IntegrationTests;

/// <summary>
/// Real Apache Kafka + PostgreSQL 16 Worker E2E tests via Testcontainers:
///  1. KafkaAssetEventConsumer ingests AssetLifecycleEventMessage from a real Kafka broker into PostgreSQL PIP.
///  2. Background JIT role reaper (ReapExpiredTemporaryRolesAsync) reaps expired temporary grants in real PostgreSQL.
/// </summary>
public sealed class KafkaAndWorkerE2eTests : IAsyncLifetime
{
    private readonly PostgreSqlContainer _pg = new PostgreSqlBuilder()
        .WithImage("postgres:16-alpine")
        .WithDatabase("rbac_v3_worker_test")
        .WithUsername("postgres")
        .WithPassword("postgres")
        .Build();

    private readonly KafkaContainer _kafka = new KafkaBuilder()
        .WithImage("confluentinc/cp-kafka:7.6.1")
        .Build();

    public async Task InitializeAsync()
    {
        await Task.WhenAll(_pg.StartAsync(), _kafka.StartAsync());
    }

    public async Task DisposeAsync()
    {
        await Task.WhenAll(_pg.DisposeAsync().AsTask(), _kafka.DisposeAsync().AsTask());
    }

    [Fact]
    public async Task KafkaAssetConsumer_And_PostgresJitReaper_WorkEndToEnd()
    {
        await using var ds = NpgsqlDataSource.Create(_pg.GetConnectionString());
        var store = new PostgresAuthzStore(ds, ds);
        await store.InitializeAsync();
        await store.RegisterAppAsync(new RegisterAppRequest("app_kafka_e2e", "Kafka E2E App", "KafkaApp", "Test app"));

        // 1. Start real KafkaAssetEventConsumer connected to Testcontainers Kafka + Postgres
        var services = new ServiceCollection();
        services.AddHybridCache();
        var sp = services.BuildServiceProvider();
        var cache = sp.GetRequiredService<HybridCache>();
        var compiler = new CedarBundleCompiler();
        var policyCache = new TenantPolicyCache(store, compiler, cache, NullLogger<TenantPolicyCache>.Instance);
        var notifier = new PolicySyncNotifier(policyCache);

        const string topic = "platform.entities.lifecycle.v1";
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Kafka:Enabled"] = "true",
                ["Kafka:BootstrapServers"] = _kafka.GetBootstrapAddress(),
                ["Kafka:TopicAssetEvents"] = topic,
                ["Kafka:ConsumerGroupId"] = $"e2e-group-{Guid.NewGuid():N}",
            })
            .Build();

        var consumer = new KafkaAssetEventConsumer(
            config,
            store,
            notifier,
            NullLogger<KafkaAssetEventConsumer>.Instance);

        using var cts = new CancellationTokenSource();
        await consumer.StartAsync(cts.Token);

        try
        {
            // Produce real AssetLifecycleEventMessage to Kafka
            using var producer = new ProducerBuilder<string, string>(new ProducerConfig
            {
                BootstrapServers = _kafka.GetBootstrapAddress(),
            }).Build();

            var evt = new AssetLifecycleEventMessage(
                EventType: "AssetUpserted",
                AppId: "app_kafka_e2e",
                EntityType: "Asset",
                EntityId: "kafka-banner-01",
                Parents: [new EntityRefDto("Folder", "emea-2026")],
                Attributes: new Dictionary<string, object?> { ["owner"] = "alice", ["isArchived"] = false });

            var delivery = await producer.ProduceAsync(topic, new Message<string, string>
            {
                Key = "kafka-banner-01",
                Value = JsonSerializer.Serialize(evt),
            });
            Assert.Equal(PersistenceStatus.Persisted, delivery.Status);

            // Wait for Kafka consumer to project entity into real PostgreSQL
            StoredEntity? projected = null;
            for (var i = 0; i < 40; i++)
            {
                projected = await store.GetEntityAsync("app_kafka_e2e", "Asset", "kafka-banner-01");
                if (projected is not null) break;
                await Task.Delay(250);
            }

            Assert.NotNull(projected);
            Assert.Equal("kafka-banner-01", projected!.EntityId);
            Assert.Equal("alice", projected.Attributes["owner"]?.ToString());
        }
        finally
        {
            cts.Cancel();
            await consumer.StopAsync(CancellationToken.None);
        }

        // 2. Verify Background Worker JIT Role Reaper against real PostgreSQL
        var past = DateTimeOffset.UtcNow.AddMinutes(-5);
        await store.CreateRoleGrantAsync(new PrincipalRoleGrant(
            GrantId: $"jit_exp_{Guid.NewGuid():N}"[..16],
            AppId: "app_kafka_e2e",
            PrincipalType: "User",
            PrincipalId: "temp-sre",
            RoleId: "IncidentResponder",
            GrantType: "Temporary",
            Status: "Active",
            ValidFromUtc: past.AddMinutes(-10),
            ExpiresAtUtc: past,
            Reason: "Expired JIT reap test",
            GrantedBy: "ops-admin",
            UpdatedAtUtc: past));

        var reaped = await store.ReapExpiredTemporaryRolesAsync(DateTimeOffset.UtcNow, batchSize: 50);
        Assert.Contains(reaped, r => r.AppId == "app_kafka_e2e" && r.PrincipalId == "temp-sre" && r.RoleId == "IncidentResponder");
    }
}
