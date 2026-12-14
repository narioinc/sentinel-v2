package io.sentinel.authz;

import java.util.List;
import java.util.Map;

public final class DelegationChainTest {
    private static final String SECRET = "sentinel-java-delegation-secret";

    public static void main(String[] args) {
        testStartHopAttenuateSignVerifyAndContext();
        testRejectsCyclesDepthOverflowTamperAndExpiry();
        System.out.println("PASS: DelegationChainTest (2/2 tests passed)");
    }

    private static void testStartHopAttenuateSignVerifyAndContext() {
        DelegationChain root = DelegationChain.start(
            "User::alice", "admin", "tenant_acme", "wf_77",
            List.of("order_work", "get_update"), 2, 600, false);

        DelegationChain hop1 = root.nextHop("orchestrator", List.of("get_update", "cancel_work"), true);
        assertEq(1, hop1.payload().delegationDepth(), "depth");
        assertEq(List.of("orchestrator"), hop1.payload().agentChain(), "chain");
        assertEq(List.of("get_update"), hop1.payload().allowedScopes(), "scopes");
        assertEq(true, hop1.payload().hitlApproved(), "hitl");

        Map<String, String> headers = hop1.toHeaders(SECRET);
        DelegationChain verified = DelegationChain.fromHeaders(headers, SECRET);
        assertEq(hop1.payload(), verified.payload(), "verified payload");

        Map<String, Object> ctx = verified.toSentinelContext(true);
        assertEq(1L, ctx.get("delegation_depth"), "ctx depth");
        assertEq(true, ctx.get("delegation_signed"), "ctx signed");
        assertEq(true, ctx.get("hitl_approved"), "ctx hitl");
    }

    private static void testRejectsCyclesDepthOverflowTamperAndExpiry() {
        DelegationChain root = DelegationChain.start(
            "User::bob", "dev", "t1", "wf1", List.of(), 1, 60, false);
        DelegationChain hop1 = root.nextHop("agent-a", null, null);

        assertThrows(() -> hop1.nextHop("agent-a", null, null), "cycle");
        assertThrows(() -> hop1.nextHop("agent-b", null, null), "depth overflow");

        String token = hop1.sign(SECRET);
        assertThrows(() -> DelegationChain.verify(token + "X", SECRET), "tampered signature");
        assertThrows(() -> DelegationChain.verify(token, "wrong-secret"), "wrong secret");
        assertThrows(
            () -> DelegationChain.verify(token, SECRET, hop1.payload().expiresAtUnix() + 10),
            "expired token");
    }

    private static void assertEq(Object expected, Object actual, String label) {
        if (!java.util.Objects.equals(expected, actual)) {
            throw new AssertionError(label + ": expected=" + expected + " actual=" + actual);
        }
    }

    private static void assertThrows(Runnable fn, String label) {
        try {
            fn.run();
        } catch (DelegationChain.DelegationException expected) {
            return;
        }
        throw new AssertionError("Expected DelegationException for " + label);
    }
}
