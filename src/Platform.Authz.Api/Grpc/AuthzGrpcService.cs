using System.Text.Json;
using Grpc.Core;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Contracts.Grpc;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Api.Grpc;

public sealed class AuthzGrpcService(IAuthorizationEngine engine, IAuthzStore store) : InternalAuthz.InternalAuthzBase
{
    public override async Task<GrpcCanResponse> CheckCan(GrpcCanRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(
            context, store, request.AppId, "authorize", "check", allowRegisteredM2m: true);

        var canReq = new CanRequest(
            Principal: new PrincipalCheckInputDto(request.Principal.Type, request.Principal.Id),
            Action: request.Action,
            Resource: new ResourceCheckInputDto(
                request.Resource.Type,
                request.Resource.Id,
                Attributes: ParseOptionalJsonMap(request.TransientResourceAttrsJson)),
            Context: ParseOptionalJsonMap(request.ContextJson));

        var res = await engine.CheckCanAsync(request.AppId, canReq, context.CancellationToken);
        var reply = new GrpcCanResponse
        {
            Allowed = res.Allowed,
            PolicyVersion = res.PolicyVersion,
            EvaluationDurationMs = res.EvaluationDurationMs
        };
        reply.DeterminingPolicies.AddRange(res.DeterminingPolicies);
        return reply;
    }

    public override async Task<GrpcCanBatchResponse> CheckCanBatch(GrpcCanBatchRequest request, ServerCallContext context)
    {
        await GrpcAuthorizationHelper.EnsureAppPermissionAsync(
            context, store, request.AppId, "authorize", "check", allowRegisteredM2m: true);

        var items = request.Items.Select(i => new CanBatchItemDto(
            i.CorrelationId,
            i.Action,
            new ResourceCheckInputDto(
                i.Resource.Type,
                i.Resource.Id,
                Attributes: ParseOptionalJsonMap(i.TransientResourceAttrsJson)))).ToList();

        var batchReq = new CanBatchRequest(
            Principal: new PrincipalCheckInputDto(request.Principal.Type, request.Principal.Id),
            Items: items,
            Context: ParseOptionalJsonMap(request.ContextJson));

        var res = await engine.CheckCanBatchAsync(request.AppId, batchReq, context.CancellationToken);
        var reply = new GrpcCanBatchResponse
        {
            PolicyVersion = res.PolicyVersion,
            EvaluationDurationMs = res.EvaluationDurationMs
        };

        foreach (var itemRes in res.Results)
        {
            var gItem = new GrpcCanBatchItemResult
            {
                CorrelationId = itemRes.CorrelationId,
                Allowed = itemRes.Allowed
            };
            gItem.DeterminingPolicies.AddRange(itemRes.DeterminingPolicies);
            reply.Results.Add(gItem);
        }

        return reply;
    }

    private static IReadOnlyDictionary<string, object?>? ParseOptionalJsonMap(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        return JsonSerializer.Deserialize<Dictionary<string, object?>>(json);
    }
}
