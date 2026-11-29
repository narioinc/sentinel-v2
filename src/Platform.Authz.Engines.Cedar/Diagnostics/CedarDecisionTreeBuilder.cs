using System.Text.Json;
using MonoCloud.Cedar;
using MonoCloud.Cedar.Model;
using MonoCloud.Cedar.Model.Entity;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Engines.Cedar.Compilation;

namespace Platform.Authz.Engines.Cedar.Diagnostics;

public sealed record DecisionTreeEvalContext(
    string Namespace,
    string PrincipalUid,
    string PrincipalType,
    IReadOnlySet<string> PrincipalAncestors,
    IReadOnlyDictionary<string, object?> PrincipalAttributes,
    string ActionUid,
    IReadOnlySet<string> ActionAncestors,
    string ResourceUid,
    string ResourceType,
    IReadOnlySet<string> ResourceAncestors,
    IReadOnlyDictionary<string, object?> ResourceAttributes,
    IReadOnlyDictionary<string, object?> ContextAttributes);

/// <summary>
/// Builds a complete causal Policy Decision Tree by combining MonoCloud.Cedar's authoritative
/// per-policy evaluation with Cedar's canonical JSON AST (Policy.ToJson()) clause decomposition.
/// </summary>
public sealed class CedarDecisionTreeBuilder(BasicAuthorizationEngine engine)
{
    public DecisionTreeNodeDto BuildTree(
        AuthorizationRequest authRequest,
        CompiledTenantPolicyBundle bundle,
        ISet<Entity> entities,
        DecisionTreeEvalContext evalCtx,
        bool finalAllowed,
        bool anyForbidMatched)
    {
        var forbidPolicyNodes = new List<DecisionTreeNodeDto>();
        var permitPolicyNodes = new List<DecisionTreeNodeDto>();

        foreach (var indexed in bundle.IndexedPolicies)
        {
            var singleResp = engine.IsAuthorized(authRequest, indexed.IsolatedSet, entities);
            var isPermit = indexed.Effect == "Permit";
            var matched = singleResp.Type == AuthorizationResponse.SuccessOrFailure.Success &&
                          (isPermit ? singleResp.Success.IsAllowed() : singleResp.Success.GetReason().Count > 0);

            bool policyIsCausal = finalAllowed
                ? (isPermit && matched)
                : (anyForbidMatched ? (!isPermit && matched) : isPermit);

            var clauseChildren = DecomposeAstClauses(indexed, evalCtx, matched, policyIsCausal);

            var statusSuffix = (isPermit, matched, anyForbidMatched) switch
            {
                (true, true, true) => " [PERMIT - Overridden by Forbid]",
                (true, true, false) => " [PERMIT - Matched]",
                (false, true, _) => " [FORBID - Triggered]",
                _ => $" [{indexed.Effect.ToUpperInvariant()}]"
            };

            var policyNode = new DecisionTreeNodeDto(
                NodeId: $"policy:{indexed.DisplayId}",
                NodeType: "Policy",
                Label: $"@id(\"{indexed.DisplayId}\"){statusSuffix}",
                Operator: "AND",
                EvaluatedResult: matched,
                IsOnCausalPath: policyIsCausal,
                PolicyId: indexed.DisplayId,
                Effect: indexed.Effect,
                Detail: indexed.SourceSnippet,
                Children: clauseChildren);

            if (isPermit) permitPolicyNodes.Add(policyNode);
            else forbidPolicyNodes.Add(policyNode);
        }

        var forbidTriggered = forbidPolicyNodes.Any(n => n.EvaluatedResult);
        var permitTriggered = permitPolicyNodes.Any(n => n.EvaluatedResult);

        var children = new List<DecisionTreeNodeDto>();

        if (forbidPolicyNodes.Count > 0)
        {
            children.Add(new DecisionTreeNodeDto(
                NodeId: "gate:forbid",
                NodeType: "ForbidGate",
                Label: $"Forbid Guardrails Gate ({forbidPolicyNodes.Count} policy)",
                Operator: "OR",
                EvaluatedResult: forbidTriggered,
                IsOnCausalPath: forbidTriggered,
                Detail: forbidTriggered
                    ? "At least one 'forbid' policy matched, overriding all 'permit' policies."
                    : "0 'forbid' policies matched (clear).",
                Children: forbidPolicyNodes));
        }

        children.Add(new DecisionTreeNodeDto(
            NodeId: "gate:permit",
            NodeType: "PermitGate",
            Label: $"Permit Grants Gate ({permitPolicyNodes.Count} policy)",
            Operator: "OR",
            EvaluatedResult: permitTriggered,
            IsOnCausalPath: finalAllowed || !forbidTriggered,
            Detail: (permitTriggered && forbidTriggered)
                ? "Permit Gate succeeded, but final decision was blocked by the Forbid Gate."
                : (permitTriggered ? "At least one 'permit' policy matched." : "0 'permit' policies matched (Implicit Deny)."),
            Children: permitPolicyNodes));

        return new DecisionTreeNodeDto(
            NodeId: "root",
            NodeType: "RootDecision",
            Label: finalAllowed ? "Final Decision: ALLOW" : "Final Decision: DENY",
            Operator: "PERMIT_AND_NOT_FORBID",
            EvaluatedResult: finalAllowed,
            IsOnCausalPath: true,
            Detail: finalAllowed
                ? "Access ALLOWED: Permit Gate matched and Forbid Gate did not block."
                : (forbidTriggered
                    ? "Access DENIED (Explicit Forbid): Blocked by active Forbid guardrail."
                    : "Access DENIED (Implicit Deny): No Permit policy satisfied all scope and condition clauses."),
            Children: children);
    }

    private static IReadOnlyList<DecisionTreeNodeDto> DecomposeAstClauses(
        IndexedCedarPolicy policy,
        DecisionTreeEvalContext ctx,
        bool authoritativePolicyMatch,
        bool policyIsCausal)
    {
        var clauses = new List<DecisionTreeNodeDto>();
        try
        {
            using var doc = JsonDocument.Parse(policy.PolicyAstJson);
            var root = doc.RootElement;

            if (root.TryGetProperty("principal", out var pElem))
                clauses.Add(EvaluateScopeConstraint($"{policy.DisplayId}:principal", "PrincipalScope", "principal", pElem, ctx.PrincipalUid, ctx.PrincipalType, ctx.PrincipalAncestors));

            if (root.TryGetProperty("action", out var aElem))
                clauses.Add(EvaluateScopeConstraint($"{policy.DisplayId}:action", "ActionScope", "action", aElem, ctx.ActionUid, "Action", ctx.ActionAncestors));

            if (root.TryGetProperty("resource", out var rElem))
                clauses.Add(EvaluateScopeConstraint($"{policy.DisplayId}:resource", "ResourceScope", "resource", rElem, ctx.ResourceUid, ctx.ResourceType, ctx.ResourceAncestors));

            if (root.TryGetProperty("conditions", out var condArr) && condArr.ValueKind == JsonValueKind.Array)
            {
                int idx = 0;
                foreach (var cond in condArr.EnumerateArray())
                {
                    var kind = cond.TryGetProperty("kind", out var kp) ? kp.GetString() ?? "when" : "when";
                    if (cond.TryGetProperty("body", out var body))
                    {
                        var bodyTree = EvaluateExprAst($"{policy.DisplayId}:{kind}:{idx}", body, ctx);
                        var condMatched = kind == "unless" ? !bodyTree.EvaluatedResult : bodyTree.EvaluatedResult;
                        clauses.Add(new DecisionTreeNodeDto(
                            NodeId: $"{policy.DisplayId}:cond:{idx}",
                            NodeType: kind == "unless" ? "UnlessCondition" : "WhenCondition",
                            Label: $"{kind} {{ ... }}",
                            Operator: kind.ToUpperInvariant(),
                            EvaluatedResult: condMatched,
                            IsOnCausalPath: false,
                            Children: [bodyTree]));
                    }
                    idx++;
                }
            }
        }
        catch
        {
            clauses.Add(new DecisionTreeNodeDto(
                NodeId: $"{policy.DisplayId}:body",
                NodeType: "PolicyBody",
                Label: policy.SourceSnippet,
                Operator: null,
                EvaluatedResult: authoritativePolicyMatch,
                IsOnCausalPath: policyIsCausal));
        }

        // Reconcile causal-path flags across the AND children of this policy
        if (!policyIsCausal) return clauses;

        // If authoritative Cedar evaluation matched, ensure all top-level AND clauses reflect true & causal;
        // if the policy did NOT match, mark the false clause(s) as the causal blockers!
        if (authoritativePolicyMatch)
        {
            return clauses.Select(c => MarkSubtreeCausal(c with { EvaluatedResult = true }, targetResult: true)).ToList();
        }

        var hasAnyFalse = clauses.Any(c => !c.EvaluatedResult);
        if (!hasAnyFalse && clauses.Count > 0)
        {
            // Fallback if an extension function (e.g. CIDR ip range) failed inside when
            var last = clauses[^1];
            clauses[^1] = last with { EvaluatedResult = false };
        }

        return clauses
            .Select(c => !c.EvaluatedResult ? MarkSubtreeCausal(c, targetResult: false) : c)
            .ToList();
    }

    private static DecisionTreeNodeDto MarkSubtreeCausal(DecisionTreeNodeDto node, bool targetResult)
    {
        var updatedChildren = node.Children?
            .Select(ch => ch.EvaluatedResult == targetResult ? MarkSubtreeCausal(ch, targetResult) : ch)
            .ToList();

        return node with
        {
            IsOnCausalPath = true,
            Children = updatedChildren
        };
    }

    private static DecisionTreeNodeDto EvaluateScopeConstraint(
        string nodeId,
        string nodeType,
        string varName,
        JsonElement scopeElem,
        string actualUid,
        string actualType,
        IReadOnlySet<string> ancestors)
    {
        var op = scopeElem.TryGetProperty("op", out var opProp) ? opProp.GetString() ?? "All" : "All";
        bool matched = true;
        string label = $"{varName} (any)";
        var resolved = new Dictionary<string, object?> { [varName] = actualUid };

        switch (op)
        {
            case "All":
                if (scopeElem.TryGetProperty("entity_type", out var isTypeProp))
                {
                    var expectedType = isTypeProp.GetString() ?? "";
                    matched = TypeMatches(actualType, expectedType);
                    label = $"{varName} is {expectedType}";
                    resolved["actualType"] = actualType;
                }
                break;

            case "==":
                var eqTarget = ReadEntityUidString(scopeElem, "entity");
                matched = string.Equals(actualUid, eqTarget, StringComparison.Ordinal);
                label = $"{varName} == {eqTarget}";
                break;

            case "in":
                if (scopeElem.TryGetProperty("entity", out _))
                {
                    var inTarget = ReadEntityUidString(scopeElem, "entity");
                    matched = string.Equals(actualUid, inTarget, StringComparison.Ordinal) || ancestors.Contains(inTarget);
                    if (scopeElem.TryGetProperty("entity_type", out var etProp))
                    {
                        var et = etProp.GetString() ?? "";
                        matched = matched && TypeMatches(actualType, et);
                        label = $"{varName} is {et} in {inTarget}";
                    }
                    else
                    {
                        label = $"{varName} in {inTarget}";
                    }
                    resolved["ancestorsAndRoles"] = ancestors.ToArray();
                }
                else if (scopeElem.TryGetProperty("entities", out var entArr) && entArr.ValueKind == JsonValueKind.Array)
                {
                    var targets = entArr.EnumerateArray().Select(FormatUidElement).ToList();
                    matched = targets.Any(t => string.Equals(actualUid, t, StringComparison.Ordinal) || ancestors.Contains(t));
                    label = $"{varName} in [{string.Join(", ", targets.Select(ShortenUid))}]";
                }
                break;

            case "is":
                var reqType = scopeElem.TryGetProperty("entity_type", out var rp) ? rp.GetString() ?? "" : "";
                matched = TypeMatches(actualType, reqType);
                if (scopeElem.TryGetProperty("in", out var inSub) && inSub.TryGetProperty("entity", out var inEnt))
                {
                    var targetParent = FormatUidElement(inEnt);
                    matched = matched && (string.Equals(actualUid, targetParent, StringComparison.Ordinal) || ancestors.Contains(targetParent));
                    label = $"{varName} is {reqType} in {targetParent}";
                    resolved["ancestorsAndRoles"] = ancestors.ToArray();
                }
                else
                {
                    label = $"{varName} is {reqType}";
                    resolved["actualType"] = actualType;
                }
                break;
        }

        return new DecisionTreeNodeDto(
            NodeId: nodeId,
            NodeType: nodeType,
            Label: label,
            Operator: op,
            EvaluatedResult: matched,
            IsOnCausalPath: false,
            ResolvedValues: resolved);
    }

    private static DecisionTreeNodeDto EvaluateExprAst(string nodeId, JsonElement expr, DecisionTreeEvalContext ctx)
    {
        if (expr.ValueKind != JsonValueKind.Object)
            return new DecisionTreeNodeDto(nodeId, "Expr", expr.ToString(), null, true, false);

        foreach (var prop in expr.EnumerateObject())
        {
            var op = prop.Name;
            var val = prop.Value;

            switch (op)
            {
                case "&&":
                {
                    var left = EvaluateExprAst($"{nodeId}:L", val.GetProperty("left"), ctx);
                    var right = EvaluateExprAst($"{nodeId}:R", val.GetProperty("right"), ctx);
                    var res = left.EvaluatedResult && right.EvaluatedResult;
                    return new DecisionTreeNodeDto(nodeId, "LogicalAnd", "AND (&&)", "&&", res, false, Children: [left, right]);
                }
                case "||":
                {
                    var left = EvaluateExprAst($"{nodeId}:L", val.GetProperty("left"), ctx);
                    var right = EvaluateExprAst($"{nodeId}:R", val.GetProperty("right"), ctx);
                    var res = left.EvaluatedResult || right.EvaluatedResult;
                    return new DecisionTreeNodeDto(nodeId, "LogicalOr", "OR (||)", "||", res, false, Children: [left, right]);
                }
                case "!":
                {
                    var inner = EvaluateExprAst($"{nodeId}:N", val.GetProperty("arg"), ctx);
                    return new DecisionTreeNodeDto(nodeId, "LogicalNot", $"!({inner.Label})", "!", !inner.EvaluatedResult, false, Children: [inner]);
                }
                case "==" or "!=" or "<" or "<=" or ">" or ">=":
                {
                    var (lLabel, lVal) = EvalTerm(val.GetProperty("left"), ctx);
                    var (rLabel, rVal) = EvalTerm(val.GetProperty("right"), ctx);
                    var res = CompareValues(op, lVal, rVal);
                    return new DecisionTreeNodeDto(
                        NodeId: nodeId,
                        NodeType: "BinaryExpr",
                        Label: $"{lLabel} {op} {rLabel}",
                        Operator: op,
                        EvaluatedResult: res,
                        IsOnCausalPath: false,
                        ResolvedValues: new Dictionary<string, object?>
                        {
                            [$"left ({lLabel})"] = lVal,
                            [$"right ({rLabel})"] = rVal
                        });
                }
                case "in":
                {
                    var (lLabel, lVal) = EvalTerm(val.GetProperty("left"), ctx);
                    var (rLabel, rVal) = EvalTerm(val.GetProperty("right"), ctx);
                    var res = EvalInMembership(lVal, rVal, ctx);
                    return new DecisionTreeNodeDto(
                        NodeId: nodeId,
                        NodeType: "HierarchyExpr",
                        Label: $"{lLabel} in {rLabel}",
                        Operator: "in",
                        EvaluatedResult: res,
                        IsOnCausalPath: false,
                        ResolvedValues: new Dictionary<string, object?> { ["member"] = lVal, ["target"] = rVal });
                }
                case "contains":
                {
                    var (lLabel, lVal) = EvalTerm(val.GetProperty("left"), ctx);
                    var (rLabel, rVal) = EvalTerm(val.GetProperty("right"), ctx);
                    var res = lVal is IEnumerable<object?> seq && seq.Any(x => ValuesEqual(x, rVal));
                    return new DecisionTreeNodeDto(
                        NodeId: nodeId,
                        NodeType: "SetContains",
                        Label: $"{lLabel}.contains({rLabel})",
                        Operator: "contains",
                        EvaluatedResult: res,
                        IsOnCausalPath: false,
                        ResolvedValues: new Dictionary<string, object?> { ["set"] = lVal, ["element"] = rVal });
                }
                case "has":
                {
                    var (lLabel, lVal) = EvalTerm(val.GetProperty("left"), ctx);
                    var attr = val.GetProperty("attr").GetString() ?? "";
                    var res = TryLookupAttr(lVal, attr, ctx, out _);
                    return new DecisionTreeNodeDto(
                        NodeId: nodeId,
                        NodeType: "HasAttr",
                        Label: $"{lLabel} has {attr}",
                        Operator: "has",
                        EvaluatedResult: res,
                        IsOnCausalPath: false);
                }
                default:
                {
                    var (lbl, evaluated) = EvalTerm(expr, ctx);
                    var boolRes = evaluated is bool b && b;
                    return new DecisionTreeNodeDto(
                        NodeId: nodeId,
                        NodeType: "ExtensionExpr",
                        Label: lbl,
                        Operator: op,
                        EvaluatedResult: boolRes,
                        IsOnCausalPath: false,
                        ResolvedValues: new Dictionary<string, object?> { ["value"] = evaluated });
                }
            }
        }

        return new DecisionTreeNodeDto(nodeId, "Expr", "true", null, true, false);
    }

    private static (string Label, object? Value) EvalTerm(JsonElement term, DecisionTreeEvalContext ctx)
    {
        if (term.ValueKind != JsonValueKind.Object)
            return (term.ToString(), CedarValueMapper.NormalizeForOutput(term));

        if (term.TryGetProperty("Value", out var valElem))
        {
            if (valElem.ValueKind == JsonValueKind.Object && valElem.TryGetProperty("__entity", out var ent))
            {
                var uid = FormatUidElement(ent);
                return (ShortenUid(uid), uid);
            }
            var norm = CedarValueMapper.NormalizeForOutput(valElem);
            var formatted = norm is string s ? $"\"{s}\"" : (norm?.ToString()?.ToLowerInvariant() ?? "null");
            return (formatted, norm);
        }

        if (term.TryGetProperty("Var", out var varElem))
        {
            var vName = varElem.GetString() ?? "";
            return vName switch
            {
                "principal" => ("principal", ctx.PrincipalUid),
                "action" => ("action", ctx.ActionUid),
                "resource" => ("resource", ctx.ResourceUid),
                "context" => ("context", ctx.ContextAttributes),
                _ => (vName, vName)
            };
        }

        if (term.TryGetProperty(".", out var dotElem))
        {
            var (leftLbl, leftVal) = EvalTerm(dotElem.GetProperty("left"), ctx);
            var attr = dotElem.GetProperty("attr").GetString() ?? "";
            TryLookupAttr(leftVal, attr, ctx, out var resolved);
            return ($"{leftLbl}.{attr}", resolved);
        }

        if (term.TryGetProperty("Set", out var setElem) && setElem.ValueKind == JsonValueKind.Array)
        {
            var items = setElem.EnumerateArray().Select(e => EvalTerm(e, ctx)).ToList();
            return ($"[{string.Join(", ", items.Select(i => i.Label))}]", items.Select(i => i.Value).ToList());
        }

        // Extension functions such as ip("10.24.0.0/16") or isInRange(...)
        foreach (var p in term.EnumerateObject())
        {
            if (p.Value.ValueKind == JsonValueKind.Array)
            {
                var args = p.Value.EnumerateArray().Select(a => EvalTerm(a, ctx)).ToList();
                if (p.Name == "isInRange" && args.Count == 2)
                {
                    var match = CheckIpInRange(args[0].Value?.ToString(), args[1].Value?.ToString());
                    return ($"{args[0].Label}.isInRange({args[1].Label})", match);
                }
                if (p.Name == "ip" && args.Count == 1)
                {
                    return ($"ip({args[0].Label})", args[0].Value);
                }
                return ($"{p.Name}({string.Join(", ", args.Select(a => a.Label))})", args.FirstOrDefault().Value);
            }
        }

        return (term.GetRawText(), null);
    }

    private static bool TryLookupAttr(object? target, string attr, DecisionTreeEvalContext ctx, out object? value)
    {
        IReadOnlyDictionary<string, object?>? bag = null;
        if (target is string uidStr)
        {
            if (uidStr == ctx.PrincipalUid) bag = ctx.PrincipalAttributes;
            else if (uidStr == ctx.ResourceUid) bag = ctx.ResourceAttributes;
        }
        else if (target is IReadOnlyDictionary<string, object?> dict)
        {
            bag = dict;
        }

        if (bag is not null && bag.TryGetValue(attr, out var raw))
        {
            value = NormalizeAttrValue(raw, ctx.Namespace);
            return true;
        }

        value = null;
        return false;
    }

    private static object? NormalizeAttrValue(object? raw, string ns)
    {
        var norm = CedarValueMapper.NormalizeForOutput(raw);
        if (norm is IDictionary<string, object?> d)
        {
            if (d.TryGetValue("type", out var t) && d.TryGetValue("id", out var id) && d.Count == 2)
                return $"{CedarValueMapper.QualifyType(ns, t?.ToString() ?? "")}::\"{id}\"";
            if (d.TryGetValue("__entity", out var ent) && ent is IDictionary<string, object?> ed &&
                ed.TryGetValue("type", out var et) && ed.TryGetValue("id", out var eid))
                return $"{CedarValueMapper.QualifyType(ns, et?.ToString() ?? "")}::\"{eid}\"";
        }
        return norm;
    }

    private static bool EvalInMembership(object? left, object? right, DecisionTreeEvalContext ctx)
    {
        var lStr = left?.ToString() ?? "";
        if (right is string rStr)
        {
            if (lStr == rStr) return true;
            if (lStr == ctx.PrincipalUid) return ctx.PrincipalAncestors.Contains(rStr);
            if (lStr == ctx.ResourceUid) return ctx.ResourceAncestors.Contains(rStr);
            if (lStr == ctx.ActionUid) return ctx.ActionAncestors.Contains(rStr);
        }
        if (right is IEnumerable<object?> rList)
            return rList.Any(item => EvalInMembership(left, item, ctx));
        return false;
    }

    private static bool CompareValues(string op, object? left, object? right)
    {
        if (op == "==") return ValuesEqual(left, right);
        if (op == "!=") return !ValuesEqual(left, right);

        if (TryToDecimal(left, out var ld) && TryToDecimal(right, out var rd))
        {
            return op switch
            {
                "<" => ld < rd,
                "<=" => ld <= rd,
                ">" => ld > rd,
                ">=" => ld >= rd,
                _ => false
            };
        }
        return false;
    }

    private static bool ValuesEqual(object? a, object? b)
    {
        if (a is null && b is null) return true;
        if (a is null || b is null) return false;
        if (TryToDecimal(a, out var ad) && TryToDecimal(b, out var bd))
            return ad == bd;
        return string.Equals(a.ToString(), b.ToString(), StringComparison.Ordinal);
    }

    private static bool TryToDecimal(object? v, out decimal d)
    {
        switch (v)
        {
            case int i: d = i; return true;
            case long l: d = l; return true;
            case double db: d = (decimal)db; return true;
            case decimal dc: d = dc; return true;
            default: d = 0; return false;
        }
    }

    private static bool CheckIpInRange(string? ipStr, string? cidrStr)
    {
        if (string.IsNullOrWhiteSpace(ipStr) || string.IsNullOrWhiteSpace(cidrStr)) return false;
        var parts = cidrStr.Split('/');
        if (!System.Net.IPAddress.TryParse(ipStr, out var ip) || !System.Net.IPAddress.TryParse(parts[0], out var netIp))
            return false;
        if (parts.Length == 1) return ip.Equals(netIp);
        if (!int.TryParse(parts[1], out var prefixLen)) return false;

        var ipBytes = ip.GetAddressBytes();
        var netBytes = netIp.GetAddressBytes();
        if (ipBytes.Length != netBytes.Length) return false;

        int fullBytes = prefixLen / 8;
        int remBits = prefixLen % 8;
        for (int i = 0; i < fullBytes; i++)
            if (ipBytes[i] != netBytes[i]) return false;

        if (remBits > 0)
        {
            byte mask = (byte)(0xFF << (8 - remBits));
            if ((ipBytes[fullBytes] & mask) != (netBytes[fullBytes] & mask)) return false;
        }
        return true;
    }

    private static bool TypeMatches(string actualType, string expectedType) =>
        string.Equals(actualType, expectedType, StringComparison.Ordinal) ||
        actualType.EndsWith($"::{expectedType}", StringComparison.Ordinal) ||
        expectedType.EndsWith($"::{actualType}", StringComparison.Ordinal);

    private static string ReadEntityUidString(JsonElement parent, string prop) =>
        parent.TryGetProperty(prop, out var e) ? FormatUidElement(e) : "";

    private static string FormatUidElement(JsonElement e)
    {
        if (e.TryGetProperty("__entity", out var inner)) e = inner;
        var t = e.TryGetProperty("type", out var tp) ? tp.GetString() ?? "" : "";
        var id = e.TryGetProperty("id", out var ip) ? ip.GetString() ?? "" : "";
        return $"{t}::\"{id}\"";
    }

    private static string ShortenUid(string uid)
    {
        var idx = uid.IndexOf("::Action::\"", StringComparison.Ordinal);
        return idx >= 0 ? uid[(idx + 2)..] : uid;
    }
}
