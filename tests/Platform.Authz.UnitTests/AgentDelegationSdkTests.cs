using Sentinel.Authz.Sdk;
using Xunit;

namespace Platform.Authz.UnitTests;

public sealed class AgentDelegationSdkTests
{
    private const string Secret = "sentinel-dotnet-delegation-secret";

    [Fact]
    public void Start_NextHop_Attenuate_Sign_Verify_And_Context_Work()
    {
        var root = AgentDelegationChain.Start(
            rootPrincipal: "User::alice",
            originRole: "admin",
            tenantId: "tenant_acme",
            workflowId: "wf_55",
            allowedScopes: ["order_work", "get_update"],
            maxDepth: 2,
            ttlSeconds: 600);

        var hop1 = root.NextHop("orchestrator", attenuateScopes: ["get_update", "cancel_work"], hitlApproved: true);

        Assert.Equal(1, hop1.DelegationDepth);
        Assert.Equal(["orchestrator"], hop1.AgentChain);
        Assert.Equal(["get_update"], hop1.AllowedScopes);
        Assert.True(hop1.HitlApproved);

        var headers = hop1.ToHeaders(Secret);
        var verified = AgentDelegationChain.FromHeaders(headers, Secret);
        Assert.Equal(hop1.RootPrincipal, verified.RootPrincipal);
        Assert.Equal(hop1.DelegationDepth, verified.DelegationDepth);
        Assert.Equal(hop1.AgentChain, verified.AgentChain);

        var ctx = verified.ToSentinelContext();
        Assert.Equal(1L, ctx["delegation_depth"]);
        Assert.Equal(true, ctx["delegation_signed"]);
        Assert.Equal(true, ctx["hitl_approved"]);
    }

    [Fact]
    public void Rejects_Cycles_DepthOverflow_Tamper_And_Expiry()
    {
        var root = AgentDelegationChain.Start("User::bob", "dev", "t1", "wf1", maxDepth: 1, ttlSeconds: 60);
        var hop1 = root.NextHop("agent-a");

        Assert.Throws<DelegationException>(() => hop1.NextHop("agent-a"));
        Assert.Throws<DelegationException>(() => hop1.NextHop("agent-b"));

        var token = hop1.Sign(Secret);
        Assert.Throws<DelegationException>(() => AgentDelegationChain.Verify(token + "X", Secret));
        Assert.Throws<DelegationException>(() => AgentDelegationChain.Verify(token, "wrong-secret"));
        Assert.Throws<DelegationException>(() => AgentDelegationChain.Verify(token, Secret, hop1.ExpiresAtUnix + 10));
    }
}
