using System.Diagnostics;
using MonoCloud.Cedar;
using MonoCloud.Cedar.Model;
using MonoCloud.Cedar.Model.Entity;
using MonoCloud.Cedar.Value;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Entities;
using Platform.Authz.Domain.Telemetry;
using Platform.Authz.Engines.Cedar.Compilation;
using Platform.Authz.Engines.Cedar.Diagnostics;

namespace Platform.Authz.Engines.Cedar.Evaluation;

public sealed class CedarAuthorizationEngine(
    ITenantBundleProvider bundleProvider,
    IPipSliceProvider sliceProvider,
    CedarBundleCompiler compiler,
    IAuditSink auditSink,
    TimeProvider timeProvider) : IAuthorizationEngine
{
    private readonly BasicAuthorizationEngine _engine = new();
    private readonly CedarDecisionTreeBuilder _treeBuilder = new(new BasicAuthorizationEngine());

    public async Task<CanResponse> CheckCanAsync(string appId, CanRequest request, CancellationToken ct = default)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.pdp.check_can");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.tenant_id", request.TenantId ?? AuthzScopes.AppLevelTenantId);
        activity?.SetTag("sentinel.action", request.Action);

        var sw = Stopwatch.StartNew();
        var resolution = await bundleProvider.ResolveBundleForTenantAsync(appId, request.TenantId, ct);
        if (resolution.Bundle is null)
        {
            sw.Stop();
            var reason = resolution.DenialReason ?? $"Tenant '{request.TenantId}' is not authorized.";
            auditSink.Enqueue(new AuditDecisionRecord(
                timeProvider.GetUtcNow(),
                appId,
                0,
                $"{request.Principal.Type}::\"{request.Principal.Id}\"",
                request.Action,
                $"{request.Resource.Type}::\"{request.Resource.Id}\"",
                false,
                [],
                sw.Elapsed.TotalMilliseconds,
                resolution.TenantId,
                resolution.PolicyId));

            return new CanResponse(
                Allowed: false,
                Decision: "Deny",
                PolicyVersion: 0,
                DeterminingPolicies: [],
                Errors: [reason],
                EvaluationDurationMs: Math.Round(sw.Elapsed.TotalMilliseconds, 3),
                PolicyId: resolution.PolicyId,
                TenantId: resolution.TenantId);
        }

        var bundle = resolution.Bundle;
        var slice = await sliceProvider.HydrateAsync(
            appId, bundle, request.Principal, request.Resource, request.Context, request.AdditionalEntities, ct, resolution.TenantId);

        var principalUid = bundle.QualifyEntity(request.Principal.Type, request.Principal.Id);
        var actionUid = bundle.QualifyAction(request.Action);
        var resourceUid = bundle.QualifyEntity(request.Resource.Type, request.Resource.Id);
        var cedarCtx = CedarValueMapper.ToCedarContext(request.Context, bundle.Namespace, bundle.GetContextShape(request.Action));

        var authReq = BuildAuthRequest(bundle, principalUid, actionUid, resourceUid, cedarCtx);
        var resp = _engine.IsAuthorized(authReq, bundle.PolicySet, slice.Entities);
        sw.Stop();

        var (allowed, reasons, errors) = UnpackResponse(bundle, resp);
        var decisionStr = allowed ? "Allow" : "Deny";
        var evalMs = Math.Round(sw.Elapsed.TotalMilliseconds, 3);

        activity?.SetTag("sentinel.policy_version", bundle.Version);
        activity?.SetTag("sentinel.decision", decisionStr);
        activity?.SetTag("sentinel.eval_ms", evalMs);

        SentinelTelemetry.PdpDecisionsCounter.Add(1,
            new KeyValuePair<string, object?>("sentinel.app_id", appId),
            new KeyValuePair<string, object?>("sentinel.decision", decisionStr));
        SentinelTelemetry.PdpEvalDurationMs.Record(evalMs,
            new KeyValuePair<string, object?>("sentinel.app_id", appId));

        // Enrich span and Agent Mesh metrics when evaluating an Agent principal or delegation context
        var isAgentContext = string.Equals(request.Principal.Type, "Agent", StringComparison.OrdinalIgnoreCase)
            || (request.Context is not null && (
                request.Context.ContainsKey("delegation_depth") ||
                request.Context.ContainsKey("origin_user") ||
                request.Context.ContainsKey("protocol")));
        if (isAgentContext)
        {
            activity?.SetTag("sentinel.agent.caller_id", request.Principal.Id);
            string? protocol = null;
            if (request.Context is not null)
            {
                if (request.Context.TryGetValue("origin_user", out var originObj) && originObj is not null)
                    activity?.SetTag("sentinel.agent.origin_user", originObj.ToString());
                if (request.Context.TryGetValue("protocol", out var protoObj) && protoObj is not null)
                {
                    protocol = protoObj.ToString();
                    activity?.SetTag("sentinel.agent.protocol", protocol);
                }
                if (request.Context.TryGetValue("delegation_depth", out var depthObj) && depthObj is not null &&
                    int.TryParse(depthObj.ToString(), out var depthVal))
                {
                    activity?.SetTag("sentinel.agent.delegation_depth", depthVal);
                    SentinelTelemetry.AgentMeshDelegationDepth.Record(depthVal,
                        new KeyValuePair<string, object?>("sentinel.app_id", appId));
                }
            }
            SentinelTelemetry.AgentMeshDecisionsCounter.Add(1,
                new KeyValuePair<string, object?>("sentinel.app_id", appId),
                new KeyValuePair<string, object?>("sentinel.decision", decisionStr),
                new KeyValuePair<string, object?>("sentinel.agent.protocol", protocol ?? "unknown"));
        }

        auditSink.Enqueue(new AuditDecisionRecord(
            timeProvider.GetUtcNow(),
            appId,
            bundle.Version,
            principalUid.ToString(),
            request.Action,
            resourceUid.ToString(),
            allowed,
            reasons,
            sw.Elapsed.TotalMilliseconds,
            resolution.TenantId,
            resolution.PolicyId));

        return new CanResponse(
            Allowed: allowed,
            Decision: allowed ? "Allow" : "Deny",
            PolicyVersion: bundle.Version,
            DeterminingPolicies: reasons,
            Errors: errors,
            EvaluationDurationMs: Math.Round(sw.Elapsed.TotalMilliseconds, 3),
            PolicyId: resolution.PolicyId,
            TenantId: resolution.TenantId);
    }

    public async Task<CanBatchResponse> CheckCanBatchAsync(string appId, CanBatchRequest request, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var resolution = await bundleProvider.ResolveBundleForTenantAsync(appId, request.TenantId, ct);
        if (resolution.Bundle is null)
        {
            sw.Stop();
            var deniedResults = request.Items
                .Select(i => new CanBatchItemResultDto(i.CorrelationId, false, []))
                .ToList();
            return new CanBatchResponse(
                PolicyVersion: 0,
                Results: deniedResults,
                EvaluationDurationMs: Math.Round(sw.Elapsed.TotalMilliseconds, 3),
                PolicyId: resolution.PolicyId,
                TenantId: resolution.TenantId);
        }

        var bundle = resolution.Bundle;
        var principalUid = bundle.QualifyEntity(request.Principal.Type, request.Principal.Id);
        var results = new List<CanBatchItemResultDto>(request.Items.Count);

        foreach (var item in request.Items)
        {
            var slice = await sliceProvider.HydrateAsync(
                appId, bundle, request.Principal, item.Resource, request.Context, null, ct, resolution.TenantId);

            var actionUid = bundle.QualifyAction(item.Action);
            var resourceUid = bundle.QualifyEntity(item.Resource.Type, item.Resource.Id);
            var cedarCtx = CedarValueMapper.ToCedarContext(request.Context, bundle.Namespace, bundle.GetContextShape(item.Action));

            var authReq = BuildAuthRequest(bundle, principalUid, actionUid, resourceUid, cedarCtx);
            var resp = _engine.IsAuthorized(authReq, bundle.PolicySet, slice.Entities);
            var (allowed, reasons, _) = UnpackResponse(bundle, resp);

            results.Add(new CanBatchItemResultDto(item.CorrelationId, allowed, reasons));
        }

        sw.Stop();
        return new CanBatchResponse(
            PolicyVersion: bundle.Version,
            Results: results,
            EvaluationDurationMs: Math.Round(sw.Elapsed.TotalMilliseconds, 3),
            PolicyId: resolution.PolicyId,
            TenantId: resolution.TenantId);
    }

    public async Task<PermissionsResponse> GetPermissionsOnResourceAsync(
        string appId,
        PermissionsRequest request,
        CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var resolution = await bundleProvider.ResolveBundleForTenantAsync(appId, request.TenantId, ct);
        if (resolution.Bundle is null)
        {
            sw.Stop();
            var deniedMap = request.IncludeDeniedDiagnostics
                ? new Dictionary<string, DeniedPermissionDiagnosticDto>
                {
                    ["*"] = new DeniedPermissionDiagnosticDto("TenantDenied", [resolution.DenialReason ?? "Tenant unregistered or suspended"])
                }
                : null;
            return new PermissionsResponse(
                $"{request.Principal.Type}::\"{request.Principal.Id}\"",
                $"{request.Resource.Type}::\"{request.Resource.Id}\"",
                0,
                [],
                deniedMap,
                Math.Round(sw.Elapsed.TotalMilliseconds, 3),
                resolution.PolicyId,
                resolution.TenantId);
        }

        var bundle = resolution.Bundle;
        var candidates = bundle.GetCandidateActions(request.Principal.Type, request.Resource.Type);
        if (request.FilterActions is { Count: > 0 })
        {
            var filter = request.FilterActions.ToHashSet(StringComparer.Ordinal);
            candidates = candidates.Where(filter.Contains).ToList();
        }

        var principalUid = bundle.QualifyEntity(request.Principal.Type, request.Principal.Id);
        var resourceUid = bundle.QualifyEntity(request.Resource.Type, request.Resource.Id);

        if (candidates.Count == 0)
        {
            sw.Stop();
            return new PermissionsResponse(
                principalUid.ToString(),
                resourceUid.ToString(),
                bundle.Version,
                [],
                request.IncludeDeniedDiagnostics ? new Dictionary<string, DeniedPermissionDiagnosticDto>() : null,
                Math.Round(sw.Elapsed.TotalMilliseconds, 3),
                resolution.PolicyId,
                resolution.TenantId);
        }

        // Hydrate the (Principal + Roles + Resource + Ancestors) slice ONCE across all N actions
        var slice = await sliceProvider.HydrateAsync(
            appId, bundle, request.Principal, request.Resource, request.Context, null, ct, resolution.TenantId);

        var allowedPermissions = new List<string>(candidates.Count);
        var denied = request.IncludeDeniedDiagnostics
            ? new Dictionary<string, DeniedPermissionDiagnosticDto>(StringComparer.Ordinal)
            : null;

        foreach (var actionName in candidates)
        {
            var cedarCtx = CedarValueMapper.ToCedarContext(
                request.Context, bundle.Namespace, bundle.GetContextShape(actionName));

            var authReq = BuildAuthRequest(bundle, principalUid, bundle.QualifyAction(actionName), resourceUid, cedarCtx);
            var resp = _engine.IsAuthorized(authReq, bundle.PolicySet, slice.Entities);
            var (allowed, reasons, errors) = UnpackResponse(bundle, resp);

            if (allowed)
            {
                allowedPermissions.Add(actionName);
            }
            else if (denied is not null)
            {
                var reasonCode = errors.Count > 0
                    ? "EvaluationError"
                    : (reasons.Count > 0 ? "ExplicitForbid" : "NoMatchingPermit");
                denied[actionName] = new DeniedPermissionDiagnosticDto(reasonCode, reasons);
            }
        }

        sw.Stop();
        auditSink.Enqueue(new AuditDecisionRecord(
            timeProvider.GetUtcNow(),
            appId,
            bundle.Version,
            principalUid.ToString(),
            $"Permissions({allowedPermissions.Count}/{candidates.Count})",
            resourceUid.ToString(),
            allowedPermissions.Count > 0,
            allowedPermissions,
            sw.Elapsed.TotalMilliseconds,
            resolution.TenantId,
            resolution.PolicyId));

        return new PermissionsResponse(
            Principal: principalUid.ToString(),
            Resource: resourceUid.ToString(),
            PolicyVersion: bundle.Version,
            Permissions: allowedPermissions,
            Denied: denied,
            EvaluationDurationMs: Math.Round(sw.Elapsed.TotalMilliseconds, 3),
            PolicyId: resolution.PolicyId,
            TenantId: resolution.TenantId);
    }

    public async Task<ExplainResponse> ExplainDecisionAsync(
        string appId,
        ExplainRequest request,
        CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        CompiledTenantPolicyBundle activeBundle;
        string resolvedPolicyId;

        if (!string.IsNullOrWhiteSpace(request.TenantId))
        {
            var resolution = await bundleProvider.ResolveBundleForTenantAsync(appId, request.TenantId, ct);
            if (resolution.Bundle is null)
            {
                sw.Stop();
                var reason = resolution.DenialReason ?? $"Tenant '{request.TenantId}' is not authorized.";
                var emptySnap = new HydratedSnapshotDto(
                    new HydratedEntityViewDto($"{request.Principal.Type}::\"{request.Principal.Id}\"", "TenantDenied", [], new Dictionary<string, object?>()),
                    new HydratedEntityViewDto($"{request.Resource.Type}::\"{request.Resource.Id}\"", "TenantDenied", [], new Dictionary<string, object?>()),
                    new Dictionary<string, object?>(),
                    [],
                    []);
                var denyTree = new DecisionTreeNodeDto("root", "RootDecision", $"Final Decision: DENY ({reason})", "TENANT_CHECK", false, true, Detail: reason, Children: []);
                return new ExplainResponse(false, "Deny", "TenantDenied", reason, 0, false, [], [], emptySnap, denyTree, Math.Round(sw.Elapsed.TotalMilliseconds, 3));
            }
            activeBundle = resolution.Bundle;
            resolvedPolicyId = resolution.PolicyId;
        }
        else
        {
            resolvedPolicyId = string.IsNullOrWhiteSpace(request.PolicyId) ? AuthzScopes.DefaultPolicyId : request.PolicyId.Trim();
            activeBundle = request.TargetPolicyVersion is { } targetVer
                ? await bundleProvider.GetVersionBundleAsync(appId, targetVer, ct, resolvedPolicyId)
                : await bundleProvider.GetActiveBundleAsync(appId, ct, resolvedPolicyId);
        }

        bool isDraft = !string.IsNullOrWhiteSpace(request.DraftPolicies) || !string.IsNullOrWhiteSpace(request.DraftSchema);
        var bundle = isDraft
            ? compiler.Compile(
                appId: appId,
                expectedNamespace: activeBundle.Namespace,
                version: activeBundle.Version,
                schemaSource: !string.IsNullOrWhiteSpace(request.DraftSchema) ? request.DraftSchema : activeBundle.SchemaSource,
                policiesSource: !string.IsNullOrWhiteSpace(request.DraftPolicies) ? request.DraftPolicies! : activeBundle.PoliciesSource,
                strictValidation: !string.IsNullOrWhiteSpace(request.DraftSchema) || !string.IsNullOrWhiteSpace(activeBundle.SchemaSource))
            : activeBundle;

        var slice = await sliceProvider.HydrateAsync(
            appId, bundle, request.Principal, request.Resource, request.Context, request.AdditionalEntities, ct, request.TenantId, includeDiagnostics: true);

        var principalUid = bundle.QualifyEntity(request.Principal.Type, request.Principal.Id);
        var actionUid = bundle.QualifyAction(request.Action);
        var resourceUid = bundle.QualifyEntity(request.Resource.Type, request.Resource.Id);
        var cedarCtx = CedarValueMapper.ToCedarContext(request.Context, bundle.Namespace, bundle.GetContextShape(request.Action));

        var authReq = BuildAuthRequest(bundle, principalUid, actionUid, resourceUid, cedarCtx);
        var aggregateResp = _engine.IsAuthorized(authReq, bundle.PolicySet, slice.Entities);
        var (finalAllowed, determiningIds, topErrors) = UnpackResponse(bundle, aggregateResp);

        var traces = new List<PolicyEvaluationTraceDto>(bundle.IndexedPolicies.Count);
        int matchedPermits = 0, matchedForbids = 0;

        foreach (var indexed in bundle.IndexedPolicies)
        {
            var singleResp = _engine.IsAuthorized(authReq, indexed.IsolatedSet, slice.Entities);
            var (singleAllowed, singleReasons, singleErrors) = UnpackResponse(bundle, singleResp);
            var isPermit = indexed.Effect == "Permit";
            var matched = isPermit ? singleAllowed : singleReasons.Count > 0;

            if (matched)
            {
                if (isPermit) matchedPermits++;
                else matchedForbids++;
            }

            if (!matched && !request.IncludeUnmatchedPolicies && singleErrors.Count == 0)
                continue;

            var outcome = (singleErrors.Count > 0, matched, isPermit, finalAllowed) switch
            {
                (true, _, _, _) => "EvaluationError",
                (false, true, true, true) => "MatchedAndPermitted",
                (false, true, true, false) => "MatchedPermitOverriddenByForbid",
                (false, true, false, _) => "MatchedForbidAndDenied",
                _ => "Unmatched"
            };

            traces.Add(new PolicyEvaluationTraceDto(
                PolicyId: indexed.DisplayId,
                Effect: indexed.Effect,
                Matched: matched,
                TraceOutcome: outcome,
                SourceSnippet: indexed.SourceSnippet,
                Errors: singleErrors));
        }

        var resolutionOutcome = (finalAllowed, matchedForbids > 0, topErrors.Count > 0) switch
        {
            (true, _, _) => "Permitted",
            (false, true, _) => "DeniedByExplicitForbid",
            (false, false, true) => "DeniedWithEvaluationError",
            _ => "ImplicitDenyNoPermitMatched"
        };

        var expiredHint = slice.Snapshot.RecentlyExpiredRoles.Count > 0
            ? $" Note: {slice.Snapshot.RecentlyExpiredRoles.Count} temporary role(s) recently expired ({string.Join(", ", slice.Snapshot.RecentlyExpiredRoles)})."
            : string.Empty;

        var summary = resolutionOutcome switch
        {
            "Permitted" =>
                $"Access ALLOWED: {matchedPermits} permit policy(ies) matched with 0 active forbid policies.",
            "DeniedByExplicitForbid" when matchedPermits > 0 =>
                $"Access DENIED: {matchedPermits} permit policy(ies) matched, but were overridden by {matchedForbids} explicit forbid policy(ies).{expiredHint}",
            "DeniedByExplicitForbid" =>
                $"Access DENIED: {matchedForbids} explicit forbid policy(ies) matched.{expiredHint}",
            "DeniedWithEvaluationError" =>
                $"Access DENIED: Policy evaluation encountered {topErrors.Count} runtime error(s).{expiredHint}",
            _ =>
                $"Access DENIED (Implicit Deny): 0 permit policies matched.{expiredHint}"
        };

        var evalCtx = BuildTreeEvalContext(bundle, slice, principalUid.ToString(), actionUid.ToString(), resourceUid.ToString());
        var tree = _treeBuilder.BuildTree(authReq, bundle, slice.Entities, evalCtx, finalAllowed, matchedForbids > 0);

        sw.Stop();
        if (!isDraft)
        {
            auditSink.Enqueue(new AuditDecisionRecord(
                timeProvider.GetUtcNow(),
                appId,
                bundle.Version,
                principalUid.ToString(),
                $"Explain:{request.Action}",
                resourceUid.ToString(),
                finalAllowed,
                determiningIds,
                sw.Elapsed.TotalMilliseconds,
                request.TenantId,
                resolvedPolicyId));
        }

        return new ExplainResponse(
            Allowed: finalAllowed,
            Decision: finalAllowed ? "Allow" : "Deny",
            ResolutionOutcome: resolutionOutcome,
            Summary: summary,
            PolicyVersion: bundle.Version,
            IsDraftSimulation: isDraft,
            DeterminingPolicies: determiningIds,
            PolicyTraces: traces,
            HydratedSnapshot: slice.Snapshot,
            DecisionTree: tree,
            EvaluationDurationMs: Math.Round(sw.Elapsed.TotalMilliseconds, 3));
    }

    public Task<PlaygroundEvaluateResponse> EvaluatePlaygroundAsync(
        PlaygroundEvaluateRequest request,
        CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var ns = string.IsNullOrWhiteSpace(request.Namespace) ? "" : request.Namespace.Trim();
        var bundle = compiler.Compile(
            appId: "playground",
            expectedNamespace: ns,
            version: 0,
            schemaSource: request.Schema,
            policiesSource: request.Policies,
            strictValidation: !string.IsNullOrWhiteSpace(request.Schema));

        var entities = new HashSet<Entity>(bundle.SchemaActionEntities);
        var principalAncestors = new HashSet<string>(StringComparer.Ordinal);
        var principalParents = new HashSet<EntityUID>();

        foreach (var role in request.Principal.Roles ?? [])
        {
            if (string.IsNullOrWhiteSpace(role)) continue;
            var roleUid = bundle.QualifyEntity("Role", role.Trim());
            principalParents.Add(roleUid);
            principalAncestors.Add(roleUid.ToString());
            entities.Add(new Entity(roleUid));
        }

        var principalUid = bundle.QualifyEntity(request.Principal.Type, request.Principal.Id);
        var pAttrs = CedarValueMapper.ToAttributeDictionary(
            request.Principal.Attributes, ns, bundle.GetEntityShape(request.Principal.Type));
        entities.Add(new Entity(principalUid, pAttrs, principalParents));

        var resourceAncestors = new HashSet<string>(StringComparer.Ordinal);
        var resourceParents = new HashSet<EntityUID>();
        foreach (var parent in request.Resource.Parents ?? [])
        {
            var rParentUid = bundle.QualifyEntity(parent.Type, parent.Id);
            resourceParents.Add(rParentUid);
            resourceAncestors.Add(rParentUid.ToString());
            entities.Add(new Entity(rParentUid));
        }

        var resourceUid = bundle.QualifyEntity(request.Resource.Type, request.Resource.Id);
        var rAttrs = CedarValueMapper.ToAttributeDictionary(
            request.Resource.Attributes, ns, bundle.GetEntityShape(request.Resource.Type));
        entities.Add(new Entity(resourceUid, rAttrs, resourceParents));

        foreach (var extra in request.AdditionalEntities ?? [])
        {
            var eUid = bundle.QualifyEntity(extra.Type, extra.Id);
            var eParents = new HashSet<EntityUID>((extra.Parents ?? []).Select(p => bundle.QualifyEntity(p.Type, p.Id)));
            foreach (var ep in eParents)
            {
                if (resourceAncestors.Contains(eUid.ToString()))
                    resourceAncestors.Add(ep.ToString());
                if (principalAncestors.Contains(eUid.ToString()))
                    principalAncestors.Add(ep.ToString());
                if (entities.All(e => !e.EUID.Equals(ep)))
                    entities.Add(new Entity(ep));
            }
            var eAttrs = CedarValueMapper.ToAttributeDictionary(extra.Attributes, ns, bundle.GetEntityShape(extra.Type));
            entities.RemoveWhere(e => e.EUID.Equals(eUid));
            entities.Add(new Entity(eUid, eAttrs, eParents));
        }

        var actionUid = bundle.QualifyAction(request.Action);
        if (entities.All(e => !e.EUID.Equals(actionUid)))
            entities.Add(new Entity(actionUid));

        var cedarCtx = CedarValueMapper.ToCedarContext(request.Context, ns, bundle.GetContextShape(request.Action));
        var authReq = BuildAuthRequest(bundle, principalUid, actionUid, resourceUid, cedarCtx);

        var resp = _engine.IsAuthorized(authReq, bundle.PolicySet, entities);
        var (allowed, determiningIds, errors) = UnpackResponse(bundle, resp);
        bool anyForbidMatched = !allowed && determiningIds.Count > 0;

        var evalCtx = new DecisionTreeEvalContext(
            Namespace: ns,
            PrincipalUid: principalUid.ToString(),
            PrincipalType: CedarValueMapper.QualifyType(ns, request.Principal.Type),
            PrincipalAncestors: principalAncestors,
            PrincipalAttributes: request.Principal.Attributes ?? new Dictionary<string, object?>(),
            ActionUid: actionUid.ToString(),
            ActionAncestors: new HashSet<string>(StringComparer.Ordinal),
            ResourceUid: resourceUid.ToString(),
            ResourceType: CedarValueMapper.QualifyType(ns, request.Resource.Type),
            ResourceAncestors: resourceAncestors,
            ResourceAttributes: request.Resource.Attributes ?? new Dictionary<string, object?>(),
            ContextAttributes: request.Context ?? new Dictionary<string, object?>());

        var tree = _treeBuilder.BuildTree(authReq, bundle, entities, evalCtx, allowed, anyForbidMatched);

        var resolutionOutcome = (allowed, anyForbidMatched, errors.Count > 0) switch
        {
            (true, _, _) => "Permitted",
            (false, true, _) => "DeniedByExplicitForbid",
            (false, false, true) => "DeniedWithEvaluationError",
            _ => "ImplicitDenyNoPermitMatched"
        };

        sw.Stop();
        return Task.FromResult(new PlaygroundEvaluateResponse(
            Allowed: allowed,
            Decision: allowed ? "Allow" : "Deny",
            ResolutionOutcome: resolutionOutcome,
            Summary: tree.Detail ?? resolutionOutcome,
            DeterminingPolicies: determiningIds,
            CompilerWarningsOrErrors: errors,
            DecisionTree: tree,
            EvaluationDurationMs: Math.Round(sw.Elapsed.TotalMilliseconds, 3)));
    }

    private static AuthorizationRequest BuildAuthRequest(
        CompiledTenantPolicyBundle bundle,
        EntityUID principal,
        EntityUID action,
        EntityUID resource,
        Context context) =>
        bundle.Schema is not null
            ? new AuthorizationRequest(principal, action, resource, context, bundle.Schema, enableRequestValidation: false)
            : new AuthorizationRequest(principal, action, resource, context);

    private static (bool Allowed, IReadOnlyList<string> Reasons, IReadOnlyList<string> Errors) UnpackResponse(
        CompiledTenantPolicyBundle bundle,
        AuthorizationResponse resp)
    {
        if (resp.Type != AuthorizationResponse.SuccessOrFailure.Success || resp.Success is null)
        {
            var topErrs = resp.Errors?.Select(e => e.Message).ToList() ?? ["Cedar engine returned failure response."];
            return (false, [], topErrs);
        }

        var allowed = resp.Success.IsAllowed();
        var mappedReasons = resp.Success.GetReason()
            .Select(bundle.MapPolicyId)
            .ToList();
        var evalErrors = resp.Success.GetErrors()
            .Select(e => $"[{bundle.MapPolicyId(e.PolicyId)}] {e.Error.Message}")
            .ToList();

        return (allowed, mappedReasons, evalErrors);
    }

    private static DecisionTreeEvalContext BuildTreeEvalContext(
        CompiledTenantPolicyBundle bundle,
        HydratedEvaluationSlice slice,
        string principalUid,
        string actionUid,
        string resourceUid) =>
        new(
            Namespace: bundle.Namespace,
            PrincipalUid: principalUid,
            PrincipalType: ExtractTypeFromUid(principalUid),
            PrincipalAncestors: slice.Snapshot.Principal.Parents.ToHashSet(StringComparer.Ordinal),
            PrincipalAttributes: slice.Snapshot.Principal.Attributes,
            ActionUid: actionUid,
            ActionAncestors: new HashSet<string>(StringComparer.Ordinal),
            ResourceUid: resourceUid,
            ResourceType: ExtractTypeFromUid(resourceUid),
            ResourceAncestors: slice.Snapshot.Resource.Parents.ToHashSet(StringComparer.Ordinal),
            ResourceAttributes: slice.Snapshot.Resource.Attributes,
            ContextAttributes: slice.Snapshot.Context);

    private static string ExtractTypeFromUid(string uid)
    {
        var idx = uid.IndexOf("::\"", StringComparison.Ordinal);
        return idx > 0 ? uid[..idx] : uid;
    }
}
