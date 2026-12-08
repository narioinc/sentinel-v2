using System.Security.Claims;
using System.Text.Json;
using HotChocolate;
using HotChocolate.Execution;
using Microsoft.Extensions.DependencyInjection;
using Platform.Authz.Contracts.Dtos;
using Sentinel.Authz.HotChocolate;
using Sentinel.Authz.Sdk;
using Xunit;

namespace Platform.Authz.UnitTests;

public sealed class HotChocolateGraphqlAuthzTests
{
    public sealed class InvoiceRecord
    {
        public string Id { get; init; } = "";

        [SentinelAuthorize("ReadAmount", "Invoice")]
        public decimal Amount { get; init; }

        [SentinelAuthorize("ReadInternalNotes", "Invoice", OnDeny = SentinelDenyBehavior.Null)]
        public string? InternalNotes { get; init; }
    }

    public sealed class BillingQuery
    {
        public IReadOnlyList<InvoiceRecord> GetInvoices() =>
            Enumerable.Range(1, 10)
                .Select(i => new InvoiceRecord
                {
                    Id = $"inv-{i}",
                    Amount = i * 100m,
                    InternalNotes = $"Secret note #{i}"
                })
                .ToList();
    }

    public sealed class BillingMutation
    {
        [SentinelAuthorize("Approve", "Invoice", ResourceIdArgument = "id")]
        public string ApproveInvoice(string id) => $"approved:{id}";
    }

    private sealed class FakeAuthzClient : IAuthzClient
    {
        public int BatchCallCount { get; private set; }
        public int LastBatchItemCount { get; private set; }

        public Task<CanResponse> CanAsync(CanRequest request, string? appId = null, CancellationToken ct = default) =>
            throw new NotSupportedException("HotChocolate middleware must use CanBatchAsync via DataLoader!");

        public Task<CanBatchResponse> CanBatchAsync(CanBatchRequest request, string? appId = null, CancellationToken ct = default)
        {
            BatchCallCount++;
            LastBatchItemCount = request.Items.Count;

            var results = request.Items.Select(item =>
            {
                var allowed = item.Action == "ReadAmount"
                    || (item.Action == "Approve" && request.Principal.Id == "approver-bob");
                return new CanBatchItemResultDto(
                    item.CorrelationId,
                    allowed,
                    allowed ? ["permit-policy"] : []);
            }).ToList();

            return Task.FromResult(new CanBatchResponse(
                PolicyVersion: 1,
                Results: results,
                EvaluationDurationMs: 0.2));
        }

        public Task<PermissionsResponse> PermissionsAsync(PermissionsRequest request, string? appId = null, CancellationToken ct = default) =>
            throw new NotImplementedException();

        public Task<ExplainResponse> ExplainAsync(ExplainRequest request, string? appId = null, CancellationToken ct = default) =>
            throw new NotImplementedException();
    }

    private sealed class FakeSentinelClient(FakeAuthzClient authz) : ISentinelClient
    {
        public IAuthzClient Authz => authz;
        public IPoliciesClient Policies => throw new NotImplementedException();
        public ITenantsClient Tenants => throw new NotImplementedException();
        public IEntitiesClient Entities => throw new NotImplementedException();
        public IRolesClient Roles => throw new NotImplementedException();
        public IAuditClient Audit => throw new NotImplementedException();
        public IApiKeysClient ApiKeys => throw new NotImplementedException();
        public IAdminClient Admin => throw new NotImplementedException();
        public IPlaygroundClient Playground => throw new NotImplementedException();
        public void Dispose() { }
    }

    [Fact]
    public async Task HotChocolate_Batches20FieldChecksIntoSingleCanBatchRpc_AndMasksDeniedFields()
    {
        var fakeAuthz = new FakeAuthzClient();
        var services = new ServiceCollection();
        services.AddSingleton<ISentinelClient>(new FakeSentinelClient(fakeAuthz));

        var executor = await services
            .AddGraphQL()
            .AddQueryType<BillingQuery>()
            .AddMutationType<BillingMutation>()
            .AddSentinelGraphqlAuthorization(opts => opts.AppId = "app_billing")
            .BuildRequestExecutorAsync();

        var alicePrincipal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "alice")]));

        // 1. Query 10 invoices x 2 guarded fields (amount + internalNotes) = 20 checks -> 1 CanBatchAsync RPC!
        var req = OperationRequestBuilder.New()
            .SetDocument("{ invoices { id amount internalNotes } }")
            .SetGlobalState(nameof(ClaimsPrincipal), alicePrincipal)
            .Build();

        var result = await executor.ExecuteAsync(req);
        var json = result.ExpectOperationResult().ToJson();

        Assert.Equal(1, fakeAuthz.BatchCallCount);
        Assert.Equal(20, fakeAuthz.LastBatchItemCount);

        using var doc = JsonDocument.Parse(json);
        Assert.False(doc.RootElement.TryGetProperty("errors", out _), $"Unexpected GraphQL errors: {json}");
        var invoices = doc.RootElement.GetProperty("data").GetProperty("invoices");
        Assert.Equal(10, invoices.GetArrayLength());
        Assert.Equal(100m, invoices[0].GetProperty("amount").GetDecimal());
        // internalNotes was denied with OnDeny = Null -> cleanly masked to null!
        Assert.Equal(JsonValueKind.Null, invoices[0].GetProperty("internalNotes").ValueKind);

        // 2. Denied mutation for alice -> AUTH_NOT_AUTHORIZED error
        var deniedMut = OperationRequestBuilder.New()
            .SetDocument("mutation { approveInvoice(id: \"inv-9\") }")
            .SetGlobalState(nameof(ClaimsPrincipal), alicePrincipal)
            .Build();
        var deniedResult = await executor.ExecuteAsync(deniedMut);
        var deniedJson = deniedResult.ExpectOperationResult().ToJson();
        Assert.Contains("AUTH_NOT_AUTHORIZED", deniedJson);

        // 3. Allowed mutation for approver-bob -> succeeds
        var bobPrincipal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "approver-bob")]));
        var okMut = OperationRequestBuilder.New()
            .SetDocument("mutation { approveInvoice(id: \"inv-9\") }")
            .SetGlobalState(nameof(ClaimsPrincipal), bobPrincipal)
            .Build();
        var okResult = await executor.ExecuteAsync(okMut);
        Assert.Contains("approved:inv-9", okResult.ExpectOperationResult().ToJson());
    }
}
