using System.Text.Json;
using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Platform.Authz.Contracts.Dtos;
using Platform.Authz.Engines.Cedar.Compilation;
using Platform.Authz.Engines.Cedar.Evaluation;
using Platform.Authz.Infrastructure.Audit;
using Platform.Authz.Infrastructure.Caching;
using Platform.Authz.Infrastructure.Persistence;
using Platform.Authz.Infrastructure.Pip;
using Xunit;

namespace Platform.Authz.UnitTests;

/// <summary>
/// Differential Oracle (.NET side): evaluates every case in `tests/differential/cedar_parity_cases.json`
/// through Sentinel's .NET CedarAuthorizationEngine. The exact same JSON file is also evaluated by
/// Rust `sentinel-proxy` (`differential_cedar_oracle_tests.rs`) to guarantee 100% engine parity.
/// </summary>
public sealed class DifferentialCedarOracleTests
{
    private static string FindFixturePath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "tests", "differential", "cedar_parity_cases.json");
            if (File.Exists(candidate)) return candidate;
            dir = dir.Parent;
        }
        throw new FileNotFoundException("Could not locate tests/differential/cedar_parity_cases.json");
    }

    public static IEnumerable<object[]> ParityCases()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(FindFixturePath()));
        foreach (var c in doc.RootElement.GetProperty("cases").EnumerateArray())
        {
            yield return [c.GetProperty("name").GetString()!, c.GetRawText()];
        }
    }

    [Theory]
    [MemberData(nameof(ParityCases))]
    public async Task DotNetCedarEngine_MatchesSharedDifferentialOracle(string caseName, string caseJson)
    {
        var services = new ServiceCollection();
        services.AddHybridCache();
        var sp = services.BuildServiceProvider();
        var cache = sp.GetRequiredService<HybridCache>();
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero));
        var store = new InMemoryAuthzStore(clock);
        var compiler = new CedarBundleCompiler();
        var policyCache = new TenantPolicyCache(store, compiler, cache, NullLogger<TenantPolicyCache>.Instance);
        var hydrator = new TimeAwareEntitySliceHydrator(store, cache, clock);
        var engine = new CedarAuthorizationEngine(policyCache, hydrator, compiler, new ChannelAuditSink(), clock);

        using var doc = JsonDocument.Parse(caseJson);
        var root = doc.RootElement;
        var ns = root.GetProperty("namespace").GetString()!;
        var schema = root.GetProperty("schema").GetString()!;
        var policies = root.GetProperty("policies").GetString()!;
        var action = root.GetProperty("action").GetString()!;
        var expected = root.GetProperty("expectedAllowed").GetBoolean();

        var pEl = root.GetProperty("principal");
        var pRoles = pEl.TryGetProperty("roles", out var rEl)
            ? rEl.EnumerateArray().Select(x => x.GetString()!).ToList()
            : null;
        var pAttrs = pEl.TryGetProperty("attributes", out var paEl)
            ? ParseAttrMap(paEl)
            : null;
        var principal = new PrincipalCheckInputDto(
            pEl.GetProperty("type").GetString()!,
            pEl.GetProperty("id").GetString()!,
            pRoles,
            pAttrs);

        var resEl = root.GetProperty("resource");
        var resType = resEl.GetProperty("type").GetString()!;
        var resId = resEl.GetProperty("id").GetString()!;

        var extraEntities = new List<EntityInputDto>();
        IReadOnlyDictionary<string, object?>? resAttrs = null;
        IReadOnlyList<EntityRefDto>? resParents = null;

        if (root.TryGetProperty("entities", out var entsEl))
        {
            foreach (var e in entsEl.EnumerateArray())
            {
                var et = e.GetProperty("entityType").GetString()!;
                var eid = e.GetProperty("entityId").GetString()!;
                var parents = e.TryGetProperty("parents", out var prEl)
                    ? prEl.EnumerateArray().Select(p => new EntityRefDto(p.GetProperty("type").GetString()!, p.GetProperty("id").GetString()!)).ToList()
                    : null;
                var attrs = e.TryGetProperty("attributes", out var aEl) ? ParseAttrMap(aEl) : null;

                if (et == resType && eid == resId)
                {
                    resAttrs = attrs;
                    resParents = parents;
                }
                else
                {
                    extraEntities.Add(new EntityInputDto(et, eid, parents, attrs));
                }
            }
        }

        IReadOnlyDictionary<string, object?>? ctx = root.TryGetProperty("context", out var ctxEl)
            ? ParseAttrMap(ctxEl)
            : null;

        var evalResp = await engine.EvaluatePlaygroundAsync(new PlaygroundEvaluateRequest(
            Namespace: ns,
            Policies: policies,
            Schema: schema,
            Principal: principal,
            Action: action,
            Resource: new ResourceCheckInputDto(resType, resId, resParents, resAttrs),
            Context: ctx,
            AdditionalEntities: extraEntities));

        Assert.True(
            evalResp.Allowed == expected,
            $"Oracle case '{caseName}': expected Allowed={expected}, got {evalResp.Allowed}");
    }

    private static Dictionary<string, object?> ParseAttrMap(JsonElement obj)
    {
        var map = new Dictionary<string, object?>();
        foreach (var prop in obj.EnumerateObject())
        {
            map[prop.Name] = ConvertElement(prop.Value);
        }
        return map;
    }

    private static object? ConvertElement(JsonElement el) => el.ValueKind switch
    {
        JsonValueKind.String => el.GetString(),
        JsonValueKind.Number => el.TryGetInt64(out var l) ? l : el.GetDouble(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        JsonValueKind.Array => el.EnumerateArray().Select(ConvertElement).ToArray(),
        _ => null,
    };
}
