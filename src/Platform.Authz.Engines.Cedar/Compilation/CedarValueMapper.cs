using System.Net;
using System.Text.Json;
using MonoCloud.Cedar.Model;
using MonoCloud.Cedar.Model.Entity;
using MonoCloud.Cedar.Value;
using Platform.Authz.Contracts.Dtos;

namespace Platform.Authz.Engines.Cedar.Compilation;

public static class CedarValueMapper
{
    public static EntityUID MakeUid(string? ns, string rawType, string id)
    {
        var qualifiedType = QualifyType(ns, rawType);
        return new EntityUID(EntityTypeName.Parse(qualifiedType), new EntityIdentifier(id));
    }

    public static EntityUID MakeActionUid(string? ns, string actionName)
    {
        if (actionName.Contains("::Action::", StringComparison.Ordinal) ||
            actionName.StartsWith("Action::", StringComparison.Ordinal))
        {
            return EntityUID.Parse(actionName);
        }

        var actionType = string.IsNullOrWhiteSpace(ns) ? "Action" : $"{ns}::Action";
        return new EntityUID(EntityTypeName.Parse(actionType), new EntityIdentifier(actionName));
    }

    public static string QualifyType(string? ns, string rawType)
    {
        if (string.IsNullOrWhiteSpace(ns) || rawType.Contains("::", StringComparison.Ordinal))
            return rawType;
        return $"{ns}::{rawType}";
    }

    public static Context ToCedarContext(
        IReadOnlyDictionary<string, object?>? raw,
        string? defaultNamespace = null,
        IReadOnlyDictionary<string, SchemaAttrExpectation>? expectedShape = null)
    {
        if (raw is null || raw.Count == 0)
            return new Context();

        var dict = ToAttributeDictionary(raw, defaultNamespace, expectedShape);
        return new Context(dict);
    }

    public static Dictionary<string, Value> ToAttributeDictionary(
        IReadOnlyDictionary<string, object?>? raw,
        string? defaultNamespace = null,
        IReadOnlyDictionary<string, SchemaAttrExpectation>? expectedShape = null)
    {
        var result = new Dictionary<string, Value>(StringComparer.Ordinal);
        if (raw is null) return result;

        foreach (var (key, val) in raw)
        {
            if (val is null) continue;
            SchemaAttrExpectation? exp = null;
            expectedShape?.TryGetValue(key, out exp);
            var converted = ToCedarValue(val, defaultNamespace, exp);
            if (converted is not null)
                result[key] = converted;
        }

        return result;
    }

    public static Value? ToCedarValue(
        object? raw,
        string? defaultNamespace = null,
        SchemaAttrExpectation? expectation = null)
    {
        if (raw is null) return null;

        if (raw is JsonElement je)
            return FromJsonElement(je, defaultNamespace, expectation);

        switch (raw)
        {
            case Value v:
                return v;
            case bool b:
                return new PrimBool(b);
            case int i:
                return new PrimLong(i);
            case long l:
                return new PrimLong(l);
            case double d when Math.Abs(d % 1) < double.Epsilon:
                return new PrimLong((long)d);
            case double d:
                return new MonoCloud.Cedar.Value.Decimal(d.ToString("0.####", System.Globalization.CultureInfo.InvariantCulture));
            case decimal dec:
                return new MonoCloud.Cedar.Value.Decimal(dec.ToString(System.Globalization.CultureInfo.InvariantCulture));
            case string s:
                return ConvertStringWithExpectation(s, defaultNamespace, expectation);
            case EntityRefDto er:
                return MakeUid(defaultNamespace, er.Type, er.Id);
            case IReadOnlyDictionary<string, object?> roDict:
                return ConvertDictionaryValue(roDict, defaultNamespace, expectation);
            case IDictionary<string, object?> dict:
                return ConvertDictionaryValue(new Dictionary<string, object?>(dict), defaultNamespace, expectation);
            case System.Collections.IEnumerable seq:
                var list = new List<Value>();
                foreach (var item in seq)
                {
                    var cv = ToCedarValue(item, defaultNamespace, expectation?.ElementExpectation);
                    if (cv is not null) list.Add(cv);
                }
                return new CedarList(list);
            default:
                return new PrimString(raw.ToString() ?? string.Empty);
        }
    }

    private static Value? FromJsonElement(
        JsonElement je,
        string? defaultNamespace,
        SchemaAttrExpectation? expectation)
    {
        switch (je.ValueKind)
        {
            case JsonValueKind.Null:
            case JsonValueKind.Undefined:
                return null;
            case JsonValueKind.True:
                return new PrimBool(true);
            case JsonValueKind.False:
                return new PrimBool(false);
            case JsonValueKind.Number:
                if (je.TryGetInt64(out var l))
                    return new PrimLong(l);
                return new MonoCloud.Cedar.Value.Decimal(je.GetRawText());
            case JsonValueKind.String:
                return ConvertStringWithExpectation(je.GetString() ?? string.Empty, defaultNamespace, expectation);
            case JsonValueKind.Array:
                var items = new List<Value>();
                foreach (var elem in je.EnumerateArray())
                {
                    var v = FromJsonElement(elem, defaultNamespace, expectation?.ElementExpectation);
                    if (v is not null) items.Add(v);
                }
                return new CedarList(items);
            case JsonValueKind.Object:
                if (je.TryGetProperty("__entity", out var entObj) &&
                    entObj.TryGetProperty("type", out var tProp) &&
                    entObj.TryGetProperty("id", out var iProp))
                {
                    return MakeUid(defaultNamespace, tProp.GetString()!, iProp.GetString()!);
                }
                if (je.TryGetProperty("type", out var t2) &&
                    je.TryGetProperty("id", out var i2) &&
                    je.EnumerateObject().Count() == 2 &&
                    expectation?.Kind == "Entity")
                {
                    return MakeUid(defaultNamespace, t2.GetString()!, i2.GetString()!);
                }
                if (je.TryGetProperty("__extn", out var extnObj) &&
                    extnObj.TryGetProperty("fn", out var fnProp) &&
                    extnObj.TryGetProperty("arg", out var argProp))
                {
                    var fn = fnProp.GetString();
                    var arg = argProp.GetString() ?? string.Empty;
                    if (fn == "ip") return new IpAddress(arg);
                    if (fn == "decimal") return new MonoCloud.Cedar.Value.Decimal(arg);
                }
                var map = new Dictionary<string, Value>(StringComparer.Ordinal);
                foreach (var prop in je.EnumerateObject())
                {
                    SchemaAttrExpectation? childExp = null;
                    expectation?.RecordAttributes?.TryGetValue(prop.Name, out childExp);
                    var cv = FromJsonElement(prop.Value, defaultNamespace, childExp);
                    if (cv is not null) map[prop.Name] = cv;
                }
                return new CedarMap(map);
            default:
                return new PrimString(je.ToString());
        }
    }

    private static Value ConvertDictionaryValue(
        IReadOnlyDictionary<string, object?> dict,
        string? defaultNamespace,
        SchemaAttrExpectation? expectation)
    {
        if (dict.TryGetValue("type", out var tObj) && dict.TryGetValue("id", out var idObj) &&
            dict.Count == 2 && tObj is string ts && idObj is string ids)
        {
            return MakeUid(defaultNamespace, ts, ids);
        }

        var map = new Dictionary<string, Value>(StringComparer.Ordinal);
        foreach (var (k, v) in dict)
        {
            SchemaAttrExpectation? childExp = null;
            expectation?.RecordAttributes?.TryGetValue(k, out childExp);
            var cv = ToCedarValue(v, defaultNamespace, childExp);
            if (cv is not null) map[k] = cv;
        }
        return new CedarMap(map);
    }

    private static Value ConvertStringWithExpectation(
        string s,
        string? defaultNamespace,
        SchemaAttrExpectation? expectation)
    {
        if (expectation?.Kind == "Extension" && expectation.ExtensionName == "ipaddr")
            return new IpAddress(s);

        if (expectation?.Kind == "Extension" && expectation.ExtensionName == "decimal")
            return new MonoCloud.Cedar.Value.Decimal(s);

        if (expectation?.Kind == "Entity" && !string.IsNullOrWhiteSpace(expectation.EntityTypeName))
        {
            if (s.Contains("::\"", StringComparison.Ordinal))
                return EntityUID.Parse(s);
            return MakeUid(defaultNamespace, expectation.EntityTypeName, s);
        }

        // Heuristic convenience when no schema is supplied (e.g., stateless Playground):
        // auto-detect explicit Cedar entity literals like User::"alice" or IPv4/CIDR when unambiguous
        if (s.Contains("::\"", StringComparison.Ordinal) && s.EndsWith('"'))
        {
            try { return EntityUID.Parse(s); } catch { /* treat as plain string */ }
        }

        if (expectation is null && LooksLikeIpOrCidr(s))
        {
            try { return new IpAddress(s); } catch { /* treat as plain string */ }
        }

        return new PrimString(s);
    }

    private static bool LooksLikeIpOrCidr(string s)
    {
        if (string.IsNullOrWhiteSpace(s) || (!s.Contains('.') && !s.Contains(':')))
            return false;

        var slashIdx = s.IndexOf('/');
        var ipPart = slashIdx >= 0 ? s[..slashIdx] : s;
        if (!IPAddress.TryParse(ipPart, out _))
            return false;

        if (slashIdx >= 0 && !int.TryParse(s[(slashIdx + 1)..], out _))
            return false;

        // Ensure standard numeric IPv4 octets or IPv6 colons (avoid misclassifying decimals like "1.2")
        return ipPart.Count(c => c == '.') == 3 || ipPart.Contains(':');
    }

    public static object? NormalizeForOutput(object? raw)
    {
        if (raw is JsonElement je)
        {
            return je.ValueKind switch
            {
                JsonValueKind.String => je.GetString(),
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                JsonValueKind.Number => je.TryGetInt64(out var l) ? l : je.GetDouble(),
                JsonValueKind.Array => je.EnumerateArray().Select(e => NormalizeForOutput(e)).ToList(),
                JsonValueKind.Object => je.EnumerateObject().ToDictionary(p => p.Name, p => NormalizeForOutput(p.Value)),
                _ => null
            };
        }
        return raw;
    }
}

public sealed record SchemaAttrExpectation(
    string Kind, // "Primitive" | "Entity" | "Extension" | "Set" | "Record"
    string? EntityTypeName = null,
    string? ExtensionName = null,
    SchemaAttrExpectation? ElementExpectation = null,
    IReadOnlyDictionary<string, SchemaAttrExpectation>? RecordAttributes = null);
