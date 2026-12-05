using System.Collections.Frozen;
using System.Text.Json;
using MonoCloud.Cedar;
using MonoCloud.Cedar.Model;
using MonoCloud.Cedar.Model.Entity;
using MonoCloud.Cedar.Model.Policy;
using MonoCloud.Cedar.Model.Schema;
using MonoCloud.Cedar.Value;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Domain.Abstractions;
using Platform.Authz.Domain.Telemetry;

namespace Platform.Authz.Engines.Cedar.Compilation;

public sealed class CedarBundleCompiler : IPolicyBundleCompiler
{
    private const int MaxPolicyTextBytes = 256 * 1024;
    private const int MaxPoliciesPerApp = 500;
    private readonly BasicAuthorizationEngine _engine = new();

    public CompiledBundleSummary ValidateAndSummarize(
        string expectedNamespace,
        string schemaSource,
        string policiesSource,
        IReadOnlyList<PolicyAssertionDto>? assertions = null)
    {
        var bundle = Compile(
            appId: "validation",
            expectedNamespace: expectedNamespace,
            version: 0,
            schemaSource: schemaSource,
            policiesSource: policiesSource,
            strictValidation: true);

        if (assertions is { Count: > 0 })
            RunPreFlightAssertions(bundle, assertions);

        return new CompiledBundleSummary(
            Namespace: bundle.Namespace,
            NormalizedSchemaJson: bundle.NormalizedSchemaJson,
            RegisteredEntityTypes: bundle.RegisteredEntityTypes,
            RegisteredActions: bundle.RegisteredActions);
    }

    public CompiledTenantPolicyBundle Compile(
        string appId,
        string expectedNamespace,
        long version,
        string? schemaSource,
        string policiesSource,
        bool strictValidation = true)
    {
        using var activity = SentinelTelemetry.ActivitySource.StartActivity("sentinel.cedar.compile_bundle");
        activity?.SetTag("sentinel.app_id", appId);
        activity?.SetTag("sentinel.namespace", expectedNamespace);
        activity?.SetTag("sentinel.policy_version", version);
        activity?.SetTag("sentinel.schema_bytes", schemaSource?.Length ?? 0);
        activity?.SetTag("sentinel.policies_bytes", policiesSource?.Length ?? 0);

        if (string.IsNullOrWhiteSpace(policiesSource))
            throw new AuthzValidationException("Cedar policies document cannot be empty.");

        if (policiesSource.Length > MaxPolicyTextBytes || (schemaSource?.Length ?? 0) > MaxPolicyTextBytes)
            throw new AuthzValidationException($"Policy or schema exceeds the {MaxPolicyTextBytes / 1024} KB quota.");

        Schema? schema = null;
        string normalizedSchemaJson = "{}";

        if (!string.IsNullOrWhiteSpace(schemaSource))
        {
            var trimmed = schemaSource.TrimStart();
            try
            {
                schema = trimmed.StartsWith('{')
                    ? Schema.Parse(Schema.JsonOrCedar.Json, schemaSource)
                    : Schema.Parse(Schema.JsonOrCedar.Cedar, schemaSource);
                normalizedSchemaJson = schema.ToJsonFormat().GetRawText();
            }
            catch (Exception ex)
            {
                throw new AuthzValidationException($"Invalid Cedar schema: {ex.Message}", [ex.Message]);
            }

            if (strictValidation &&
                !string.IsNullOrWhiteSpace(expectedNamespace) &&
                !normalizedSchemaJson.Contains($"\"{expectedNamespace}\"", StringComparison.Ordinal))
            {
                throw new AuthzValidationException(
                    $"Schema must declare entities and actions under namespace '{expectedNamespace}'.");
            }
        }

        PolicySet policySet;
        try
        {
            policySet = PolicySet.ParsePolicies(policiesSource);
        }
        catch (Exception ex)
        {
            throw new AuthzValidationException($"Invalid Cedar policy syntax: {ex.Message}", [ex.Message]);
        }

        var totalRules = policySet.Policies.Count + policySet.Templates.Count;
        if (totalRules > MaxPoliciesPerApp)
            throw new AuthzValidationException($"Policy count ({totalRules}) exceeds the maximum limit of {MaxPoliciesPerApp}.");

        if (schema is not null && strictValidation)
        {
            var valResponse = _engine.Validate(new ValidationRequest(schema, policySet));
            if (!valResponse.ValidationPassed())
            {
                var errs = new List<string>();
                if (valResponse.ValidationErrors is not null)
                    errs.AddRange(valResponse.ValidationErrors.Select(ve => $"[{ve.PolicyId}] {ve.Error.Message}"));
                if (valResponse.Errors is not null)
                    errs.AddRange(valResponse.Errors.Select(e => e.Message));
                if (errs.Count == 0)
                    errs.Add("Cedar strict schema validation failed.");

                throw new AuthzValidationException("Cedar policy failed strict schema type-checking.", errs);
            }
        }

        // Index individual static policies & templates for /explain and Decision Tree tracing
        var indexedPolicies = new List<IndexedCedarPolicy>();
        var idMap = new Dictionary<string, string>(StringComparer.Ordinal);

        foreach (var p in policySet.Policies)
        {
            var internalId = p.GetID();
            string? annotatedId = null;
            try
            {
                var annotations = p.GetAnnotations();
                if (annotations is not null && annotations.TryGetValue("id", out var idVal) && !string.IsNullOrWhiteSpace(idVal))
                    annotatedId = idVal;
            }
            catch
            {
                // Ignore if policy has no annotations
            }

            var displayId = annotatedId ?? internalId;
            idMap[internalId] = displayId;

            var effectStr = p.Effect() == Effect.Forbid ? "Forbid" : "Permit";
            var isolatedSet = new PolicySet(new HashSet<Policy> { p });

            indexedPolicies.Add(new IndexedCedarPolicy(
                InternalId: internalId,
                DisplayId: displayId,
                Effect: effectStr,
                SourceSnippet: p.GetSource().Trim(),
                PolicyAstJson: p.ToJson(),
                IsolatedSet: isolatedSet));
        }

        foreach (var t in policySet.Templates)
        {
            var internalId = t.GetID();
            string? annotatedId = null;
            try
            {
                var annotations = t.GetAnnotations();
                if (annotations is not null && annotations.TryGetValue("id", out var idVal) && !string.IsNullOrWhiteSpace(idVal))
                    annotatedId = idVal;
            }
            catch { }

            idMap[internalId] = annotatedId ?? internalId;
        }

        var (applicableActions, actionEntities, entityShapes, contextShapes, entityTypes, actionUids) =
            ParseSchemaMetadata(normalizedSchemaJson, expectedNamespace);

        return new CompiledTenantPolicyBundle
        {
            AppId = appId,
            Namespace = expectedNamespace,
            Version = version,
            SchemaSource = schemaSource ?? string.Empty,
            NormalizedSchemaJson = normalizedSchemaJson,
            PoliciesSource = policiesSource,
            Schema = schema,
            PolicySet = policySet,
            IndexedPolicies = indexedPolicies,
            InternalToDisplayPolicyIds = idMap.ToFrozenDictionary(StringComparer.Ordinal),
            ApplicableActions = applicableActions,
            SchemaActionEntities = actionEntities,
            EntityAttributeShapes = entityShapes,
            ActionContextShapes = contextShapes,
            RegisteredEntityTypes = entityTypes,
            RegisteredActions = actionUids
        };
    }

    private void RunPreFlightAssertions(CompiledTenantPolicyBundle bundle, IReadOnlyList<PolicyAssertionDto> assertions)
    {
        var failures = new List<string>();
        foreach (var assertion in assertions)
        {
            var entities = new HashSet<Entity>(bundle.SchemaActionEntities);

            var pParents = new HashSet<EntityUID>();
            foreach (var pr in assertion.Principal.Parents ?? [])
            {
                var pUid = bundle.QualifyEntity(pr.Type, pr.Id);
                pParents.Add(pUid);
                entities.Add(new Entity(pUid));
            }

            var pUidMain = bundle.QualifyEntity(assertion.Principal.Type, assertion.Principal.Id);
            var pAttrs = CedarValueMapper.ToAttributeDictionary(
                assertion.Principal.Attributes,
                bundle.Namespace,
                bundle.GetEntityShape(assertion.Principal.Type));
            entities.Add(new Entity(pUidMain, pAttrs, pParents));

            var rParents = new HashSet<EntityUID>();
            foreach (var rp in assertion.Resource.Parents ?? [])
            {
                var rParentUid = bundle.QualifyEntity(rp.Type, rp.Id);
                rParents.Add(rParentUid);
                entities.Add(new Entity(rParentUid));
            }

            var rUidMain = bundle.QualifyEntity(assertion.Resource.Type, assertion.Resource.Id);
            var rAttrs = CedarValueMapper.ToAttributeDictionary(
                assertion.Resource.Attributes,
                bundle.Namespace,
                bundle.GetEntityShape(assertion.Resource.Type));
            entities.Add(new Entity(rUidMain, rAttrs, rParents));

            var ctx = CedarValueMapper.ToCedarContext(
                assertion.Context,
                bundle.Namespace,
                bundle.GetContextShape(assertion.Action));

            var req = bundle.Schema is not null
                ? new AuthorizationRequest(
                    pUidMain,
                    bundle.QualifyAction(assertion.Action),
                    rUidMain,
                    ctx,
                    bundle.Schema,
                    enableRequestValidation: true)
                : new AuthorizationRequest(
                    pUidMain,
                    bundle.QualifyAction(assertion.Action),
                    rUidMain,
                    ctx);

            var resp = _engine.IsAuthorized(req, bundle.PolicySet, entities);
            var allowed = resp.Type == AuthorizationResponse.SuccessOrFailure.Success && resp.Success.IsAllowed();
            if (allowed != assertion.ExpectedAllowed)
            {
                failures.Add(
                    $"Assertion failed ('{assertion.Description}'): expected Allowed={assertion.ExpectedAllowed}, got Allowed={allowed}.");
            }
        }

        if (failures.Count > 0)
            throw new AuthzValidationException("One or more pre-deployment policy assertions failed.", failures);
    }

    private static (
        FrozenDictionary<(string, string), IReadOnlyList<string>> ApplicableActions,
        IReadOnlyList<Entity> ActionEntities,
        FrozenDictionary<string, IReadOnlyDictionary<string, SchemaAttrExpectation>> EntityShapes,
        FrozenDictionary<string, IReadOnlyDictionary<string, SchemaAttrExpectation>> ContextShapes,
        IReadOnlyList<string> RegisteredEntities,
        IReadOnlyList<string> RegisteredActions)
        ParseSchemaMetadata(string normalizedJson, string defaultNs)
    {
        var actionMap = new Dictionary<(string, string), List<string>>();
        var actionEntities = new List<Entity>();
        var entityShapes = new Dictionary<string, IReadOnlyDictionary<string, SchemaAttrExpectation>>(StringComparer.Ordinal);
        var contextShapes = new Dictionary<string, IReadOnlyDictionary<string, SchemaAttrExpectation>>(StringComparer.Ordinal);
        var entityNames = new List<string>();
        var actionNames = new List<string>();

        using var doc = JsonDocument.Parse(normalizedJson);
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            return (
                actionMap.ToFrozenDictionary(k => k.Key, v => (IReadOnlyList<string>)v.Value),
                actionEntities,
                entityShapes.ToFrozenDictionary(StringComparer.Ordinal),
                contextShapes.ToFrozenDictionary(StringComparer.Ordinal),
                entityNames,
                actionNames);
        }

        foreach (var nsProp in doc.RootElement.EnumerateObject())
        {
            var ns = nsProp.Name; // "" for root un-namespaced, or e.g. "BrandDamApp"
            var nsObj = nsProp.Value;
            if (nsObj.ValueKind != JsonValueKind.Object) continue;

            var commonTypes = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            if (nsObj.TryGetProperty("commonTypes", out var ctElem) && ctElem.ValueKind == JsonValueKind.Object)
            {
                foreach (var cp in ctElem.EnumerateObject())
                    commonTypes[cp.Name] = cp.Value;
            }

            if (nsObj.TryGetProperty("entityTypes", out var etElem) && etElem.ValueKind == JsonValueKind.Object)
            {
                foreach (var ep in etElem.EnumerateObject())
                {
                    var qualifiedEntity = string.IsNullOrEmpty(ns) ? ep.Name : $"{ns}::{ep.Name}";
                    entityNames.Add(qualifiedEntity);

                    if (ep.Value.TryGetProperty("shape", out var shapeElem))
                    {
                        var parsedShape = ParseRecordShape(shapeElem, ns, commonTypes);
                        if (parsedShape.Count > 0)
                            entityShapes[qualifiedEntity] = parsedShape;
                    }
                }
            }

            if (nsObj.TryGetProperty("actions", out var actElem) && actElem.ValueKind == JsonValueKind.Object)
            {
                foreach (var ap in actElem.EnumerateObject())
                {
                    var actionShort = ap.Name;
                    var actionQualified = string.IsNullOrEmpty(ns)
                        ? $"Action::\"{actionShort}\""
                        : $"{ns}::Action::\"{actionShort}\"";
                    actionNames.Add(actionQualified);

                    var parentActionUids = new HashSet<EntityUID>();
                    if (ap.Value.TryGetProperty("memberOf", out var memElem) && memElem.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var m in memElem.EnumerateArray())
                        {
                            var mId = m.TryGetProperty("id", out var idProp) ? idProp.GetString() : null;
                            var mType = m.TryGetProperty("type", out var tProp) ? tProp.GetString() : null;
                            if (!string.IsNullOrWhiteSpace(mId))
                            {
                                var pType = !string.IsNullOrWhiteSpace(mType)
                                    ? mType
                                    : (string.IsNullOrEmpty(ns) ? "Action" : $"{ns}::Action");
                                parentActionUids.Add(new EntityUID(EntityTypeName.Parse(pType), new EntityIdentifier(mId)));
                            }
                        }
                    }

                    actionEntities.Add(new Entity(
                        CedarValueMapper.MakeActionUid(string.IsNullOrEmpty(ns) ? null : ns, actionShort),
                        new Dictionary<string, Value>(),
                        parentActionUids));

                    if (ap.Value.TryGetProperty("appliesTo", out var appTo) && appTo.ValueKind == JsonValueKind.Object)
                    {
                        var principals = ReadTypeList(appTo, "principalTypes", ns);
                        var resources = ReadTypeList(appTo, "resourceTypes", ns);

                        foreach (var pType in principals)
                        {
                            foreach (var rType in resources)
                            {
                                if (!actionMap.TryGetValue((pType, rType), out var list))
                                {
                                    list = [];
                                    actionMap[(pType, rType)] = list;
                                }
                                if (!list.Contains(actionShort, StringComparer.Ordinal))
                                    list.Add(actionShort);
                            }
                        }

                        if (appTo.TryGetProperty("context", out var ctxElem))
                        {
                            var parsedCtx = ParseRecordShape(ctxElem, ns, commonTypes);
                            if (parsedCtx.Count > 0)
                                contextShapes[actionShort] = parsedCtx;
                        }
                    }
                }
            }
        }

        return (
            actionMap.ToFrozenDictionary(kv => kv.Key, kv => (IReadOnlyList<string>)kv.Value.AsReadOnly()),
            actionEntities,
            entityShapes.ToFrozenDictionary(StringComparer.Ordinal),
            contextShapes.ToFrozenDictionary(StringComparer.Ordinal),
            entityNames,
            actionNames);
    }

    private static List<string> ReadTypeList(JsonElement obj, string prop, string ns)
    {
        var list = new List<string>();
        if (obj.TryGetProperty(prop, out var arr) && arr.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in arr.EnumerateArray())
            {
                var raw = item.GetString();
                if (!string.IsNullOrWhiteSpace(raw))
                {
                    list.Add(raw.Contains("::", StringComparison.Ordinal) || string.IsNullOrEmpty(ns)
                        ? raw
                        : $"{ns}::{raw}");
                }
            }
        }
        return list;
    }

    private static IReadOnlyDictionary<string, SchemaAttrExpectation> ParseRecordShape(
        JsonElement shapeElem,
        string ns,
        IReadOnlyDictionary<string, JsonElement> commonTypes)
    {
        var dict = new Dictionary<string, SchemaAttrExpectation>(StringComparer.Ordinal);
        if (shapeElem.ValueKind != JsonValueKind.Object) return dict;

        if (shapeElem.TryGetProperty("type", out var tProp))
        {
            var tName = tProp.GetString();
            if (tName is not null && tName != "Record" && commonTypes.TryGetValue(tName, out var resolved))
                shapeElem = resolved;
        }

        if (!shapeElem.TryGetProperty("attributes", out var attrsElem) || attrsElem.ValueKind != JsonValueKind.Object)
            return dict;

        foreach (var attr in attrsElem.EnumerateObject())
        {
            var exp = ParseTypeExpectation(attr.Value, ns, commonTypes);
            if (exp is not null)
                dict[attr.Name] = exp;
        }

        return dict;
    }

    private static SchemaAttrExpectation? ParseTypeExpectation(
        JsonElement typeElem,
        string ns,
        IReadOnlyDictionary<string, JsonElement> commonTypes)
    {
        if (typeElem.ValueKind != JsonValueKind.Object || !typeElem.TryGetProperty("type", out var tProp))
            return null;

        var t = tProp.GetString();
        return t switch
        {
            "String" or "Long" or "Boolean" => new SchemaAttrExpectation("Primitive"),
            "Entity" => new SchemaAttrExpectation(
                "Entity",
                EntityTypeName: typeElem.TryGetProperty("name", out var n)
                    ? CedarValueMapper.QualifyType(string.IsNullOrEmpty(ns) ? null : ns, n.GetString() ?? "")
                    : null),
            "EntityOrCommon" => ResolveEntityOrCommon(typeElem, ns, commonTypes),
            "Extension" => new SchemaAttrExpectation(
                "Extension",
                ExtensionName: typeElem.TryGetProperty("name", out var ext) ? ext.GetString() : null),
            "Set" => new SchemaAttrExpectation(
                "Set",
                ElementExpectation: typeElem.TryGetProperty("element", out var el)
                    ? ParseTypeExpectation(el, ns, commonTypes)
                    : null),
            "Record" => new SchemaAttrExpectation(
                "Record",
                RecordAttributes: ParseRecordShape(typeElem, ns, commonTypes)),
            _ when t is not null && commonTypes.TryGetValue(t, out var commonDef) =>
                ParseTypeExpectation(commonDef, ns, commonTypes),
            _ => new SchemaAttrExpectation("Entity", EntityTypeName: t is not null ? CedarValueMapper.QualifyType(string.IsNullOrEmpty(ns) ? null : ns, t) : null)
        };
    }

    private static SchemaAttrExpectation? ResolveEntityOrCommon(
        JsonElement typeElem,
        string ns,
        IReadOnlyDictionary<string, JsonElement> commonTypes)
    {
        var name = typeElem.TryGetProperty("name", out var n) ? n.GetString() : null;
        if (name is null) return null;

        if (name is "String" or "Long" or "Bool" or "Boolean")
            return new SchemaAttrExpectation("Primitive");

        if (name is "ipaddr" or "decimal" or "datetime" or "duration")
            return new SchemaAttrExpectation("Extension", ExtensionName: name);

        if (commonTypes.TryGetValue(name, out var commonDef))
            return ParseTypeExpectation(commonDef, ns, commonTypes);

        return new SchemaAttrExpectation(
            "Entity",
            EntityTypeName: CedarValueMapper.QualifyType(string.IsNullOrEmpty(ns) ? null : ns, name));
    }
}
