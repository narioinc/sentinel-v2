using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Platform.Authz.Contracts.Dtos;
using Sentinel.Authz.Sdk;
using Xunit;

namespace Platform.Authz.UnitTests;

public sealed class SentinelSdkUnitTests
{
    private sealed class StubHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> responder) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            return await responder(request);
        }
    }

    private sealed class CapturingLogger : ILogger
    {
        public ConcurrentQueue<(LogLevel Level, string Message)> Entries { get; } = new();
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Entries.Enqueue((logLevel, formatter(state, exception)));
    }

    private static HttpResponseMessage JsonResponse(HttpStatusCode code, object payload) =>
        new(code)
        {
            Content = new StringContent(JsonSerializer.Serialize(payload, new JsonSerializerOptions(JsonSerializerDefaults.Web)), Encoding.UTF8, "application/json")
        };

    [Fact]
    public async Task HttpTransport_SendsAllAuthHeaders_AndResolvesDefaultAppId()
    {
        var handler = new StubHandler(_ => Task.FromResult(JsonResponse(HttpStatusCode.OK,
            new CanResponse(true, "Allow", 3, ["p1"], [], 0.25, "default"))));

        using var client = new SentinelClient(new SentinelClientOptions
        {
            Endpoint = "http://sentinel.local",
            DefaultAppId = "app_demo",
            ApiKey = "snt_live_secret_123",
            PlatformAdminKey = "adm_secret",
            OAuthClientId = "m2m_client_1",
            BearerTokenProvider = _ => Task.FromResult("jwt_tok_abc"),
            AuthHeadersProvider = (_, _) => Task.FromResult<IReadOnlyDictionary<string, string>>(new Dictionary<string, string> { ["X-Custom-Hmac"] = "sig-999" }),
            HttpMessageHandler = handler
        });

        var res = await client.Authz.CanAsync(new CanRequest(
            new PrincipalCheckInputDto("User", "alice"),
            "View",
            new ResourceCheckInputDto("Doc", "doc-1")));

        Assert.True(res.Allowed);
        Assert.Equal(3, res.PolicyVersion);
        var req = Assert.Single(handler.Requests);
        Assert.Equal("/api/v1/apps/app_demo/authorize/can", req.RequestUri!.AbsolutePath);
        Assert.Equal("snt_live_secret_123", req.Headers.GetValues("X-Api-Key").Single());
        Assert.Equal("Bearer jwt_tok_abc", req.Headers.Authorization!.ToString());
        Assert.Equal("adm_secret", req.Headers.GetValues("X-Platform-Admin-Key").Single());
        Assert.Equal("m2m_client_1", req.Headers.GetValues("X-OAuth-Client-Id").Single());
        Assert.Equal("sig-999", req.Headers.GetValues("X-Custom-Hmac").Single());
    }

    [Fact]
    public async Task HttpTransport_DataPlane_CanBatch_Permissions_Explain_Work()
    {
        var handler = new StubHandler(req =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (path.EndsWith("/can-batch"))
            {
                return Task.FromResult(JsonResponse(HttpStatusCode.OK, new CanBatchResponse(
                    2, [new CanBatchItemResultDto("c1", true, ["p1"])], 0.3)));
            }
            if (path.EndsWith("/permissions"))
            {
                return Task.FromResult(JsonResponse(HttpStatusCode.OK, new PermissionsResponse(
                    "User::\"alice\"", "Doc::\"d1\"", 2, ["View", "Edit"], null, 0.2)));
            }
            if (path.EndsWith("/explain"))
            {
                return Task.FromResult(JsonResponse(HttpStatusCode.OK, new
                {
                    allowed = true,
                    decision = "Allow",
                    summary = "Allowed by p1",
                    appId = "app_demo",
                    policyVersion = 2L,
                    usedDraftBundle = false,
                    determiningPolicies = new[] { "p1" },
                    policyTraces = Array.Empty<object>(),
                    hydratedSnapshot = (object?)null,
                    decisionTree = (object?)null,
                    evaluationDurationMs = 0.4
                }));
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        using var client = new SentinelClient(new SentinelClientOptions
        {
            Endpoint = "http://sentinel.local",
            DefaultAppId = "app_demo",
            HttpMessageHandler = handler
        });

        var batch = await client.Authz.CanBatchAsync(new CanBatchRequest(
            new PrincipalCheckInputDto("User", "alice"),
            [new CanBatchItemDto("c1", "View", new ResourceCheckInputDto("Doc", "d1"))]));
        Assert.Single(batch.Results);
        Assert.True(batch.Results[0].Allowed);

        var perms = await client.Authz.PermissionsAsync(new PermissionsRequest(
            new PrincipalCheckInputDto("User", "alice"),
            new ResourceCheckInputDto("Doc", "d1")));
        Assert.Contains("Edit", perms.Permissions);

        var explain = await client.Authz.ExplainAsync(new ExplainRequest(
            new PrincipalCheckInputDto("User", "alice"),
            "View",
            new ResourceCheckInputDto("Doc", "d1")));
        Assert.True(explain.Allowed);
        Assert.Contains("p1", explain.DeterminingPolicies);
    }

    [Fact]
    public async Task HttpTransport_Delete_ReturnsTrueOn204_AndFalseOn404()
    {
        var handler = new StubHandler(req =>
            Task.FromResult(new HttpResponseMessage(
                req.RequestUri!.AbsolutePath.EndsWith("missing") ? HttpStatusCode.NotFound : HttpStatusCode.NoContent)));

        using var client = new SentinelClient(new SentinelClientOptions
        {
            Endpoint = "http://sentinel.local",
            DefaultAppId = "app_demo",
            HttpMessageHandler = handler
        });

        Assert.True(await client.ApiKeys.RevokeAsync("key-existing"));
        Assert.False(await client.ApiKeys.RevokeAsync("key-missing"));
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest, typeof(SentinelValidationException))]
    [InlineData(HttpStatusCode.UnprocessableEntity, typeof(SentinelValidationException))]
    [InlineData(HttpStatusCode.Unauthorized, typeof(SentinelUnauthorizedException))]
    [InlineData(HttpStatusCode.Forbidden, typeof(SentinelForbiddenException))]
    [InlineData(HttpStatusCode.NotFound, typeof(SentinelNotFoundException))]
    [InlineData(HttpStatusCode.InternalServerError, typeof(SentinelException))]
    public async Task HttpTransport_MapsStatusCodes_ToTypedExceptions(HttpStatusCode code, Type expectedException)
    {
        var handler = new StubHandler(_ => Task.FromResult(new HttpResponseMessage(code)
        {
            Content = new StringContent("{\"detail\":\"boom\"}", Encoding.UTF8, "application/json")
        }));

        using var client = new SentinelClient(new SentinelClientOptions
        {
            Endpoint = "http://sentinel.local",
            DefaultAppId = "app_demo",
            HttpMessageHandler = handler
        });

        var ex = await Assert.ThrowsAsync(expectedException, () => client.Policies.ListAsync());
        Assert.NotNull(ex);
    }

    [Fact]
    public async Task MissingAppId_ThrowsArgumentException()
    {
        using var client = new SentinelClient(new SentinelClientOptions { Endpoint = "http://sentinel.local" });
        await Assert.ThrowsAsync<ArgumentException>(() => client.Policies.ListAsync());
    }

    [Fact]
    public async Task Logging_EmitsInfoWithoutLeakingSecret_TraceOnSuccess_WarnOn4xxAndSlow_ErrorOn5xx()
    {
        var logger = new CapturingLogger();
        var mode = "ok";
        var handler = new StubHandler(async _ =>
        {
            if (mode == "slow") await Task.Delay(260);
            if (mode == "403") return new HttpResponseMessage(HttpStatusCode.Forbidden) { Content = new StringContent("denied") };
            if (mode == "500") return new HttpResponseMessage(HttpStatusCode.InternalServerError) { Content = new StringContent("err") };
            return JsonResponse(HttpStatusCode.OK, new CanResponse(true, "Allow", 1, [], [], 0.1));
        });

        using var client = new SentinelClient(new SentinelClientOptions
        {
            Endpoint = "http://sentinel.local",
            DefaultAppId = "app_demo",
            ApiKey = "snt_live_super_secret_do_not_log",
            Logger = logger,
            SlowRequestThreshold = TimeSpan.FromMilliseconds(200),
            HttpMessageHandler = handler
        });

        // 1. INFO on init without leaking API key
        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Information && e.Message.Contains("Sentinel SDK initialized"));
        Assert.DoesNotContain(logger.Entries, e => e.Message.Contains("snt_live_super_secret_do_not_log"));

        // 2. TRACE on normal call
        await client.Authz.CanAsync(new CanRequest(new("User", "a"), "View", new("Doc", "1")));
        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Trace && e.Message.Contains("status=OK"));

        // 3. WARN on slow call
        mode = "slow";
        await client.Authz.CanAsync(new CanRequest(new("User", "a"), "View", new("Doc", "1")));
        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Warning && e.Message.Contains("slow request"));

        // 4. WARN on 403
        mode = "403";
        await Assert.ThrowsAsync<SentinelForbiddenException>(() =>
            client.Authz.CanAsync(new CanRequest(new("User", "a"), "View", new("Doc", "1"))));
        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Warning && e.Message.Contains("rejected (403)"));

        // 5. ERROR on 500
        mode = "500";
        await Assert.ThrowsAsync<SentinelException>(() =>
            client.Authz.CanAsync(new CanRequest(new("User", "a"), "View", new("Doc", "1"))));
        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Error && e.Message.Contains("failure (500)"));
    }

    [Fact]
    public async Task OpenTelemetry_DisabledByDefault_AndInjectsTraceparentWhenEnabled()
    {
        var recorded = new List<Activity>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = src => src.Name == SentinelTelemetry.ActivitySourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = a => recorded.Add(a)
        };
        ActivitySource.AddActivityListener(listener);

        var handler = new StubHandler(_ => Task.FromResult(JsonResponse(HttpStatusCode.OK,
            new CanResponse(true, "Allow", 1, [], [], 0.1))));

        // Disabled by default -> 0 activities
        using (var offClient = new SentinelClient(new SentinelClientOptions
        {
            Endpoint = "http://sentinel.local",
            DefaultAppId = "app_demo",
            EnableOpenTelemetry = false,
            HttpMessageHandler = handler
        }))
        {
            await offClient.Authz.CanAsync(new CanRequest(new("User", "a"), "View", new("Doc", "1")));
        }
        Assert.Empty(recorded);

        // Enabled -> creates Client Activity and injects W3C traceparent header
        using (var onClient = new SentinelClient(new SentinelClientOptions
        {
            Endpoint = "http://sentinel.local",
            DefaultAppId = "app_demo",
            EnableOpenTelemetry = true,
            HttpMessageHandler = handler
        }))
        {
            await onClient.Authz.CanAsync(new CanRequest(new("User", "a"), "View", new("Doc", "1")));
        }
        var span = Assert.Single(recorded);
        Assert.Equal(ActivityKind.Client, span.Kind);
        Assert.Equal("http", span.GetTagItem("sentinel.transport"));
        var lastReq = handler.Requests.Last();
        Assert.True(lastReq.Headers.TryGetValues("traceparent", out var tpValues));
        Assert.StartsWith("00-", tpValues.Single());
    }

    [Fact]
    public void AddSentinelClient_WiresDiLoggerAndSingletonClient()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSentinelClient(opts =>
        {
            opts.Endpoint = "http://sentinel.local";
            opts.DefaultAppId = "app_di";
        });
        using var sp = services.BuildServiceProvider();
        var client = sp.GetRequiredService<ISentinelClient>();
        Assert.NotNull(client.Authz);
    }
}
