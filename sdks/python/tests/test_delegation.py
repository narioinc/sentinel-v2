import unittest

from sentinel_authz import DELEGATION_HEADER, DelegationChain, DelegationError


class DelegationChainTests(unittest.TestCase):
    SECRET = "sentinel-agent-mesh-test-secret"

    def test_start_hop_attenuate_sign_verify_and_context(self):
        root = DelegationChain.start(
            root_principal="User::alice",
            origin_role="support_lead",
            tenant_id="tenant_acme",
            workflow_id="wf_900",
            allowed_scopes=["order_work", "get_update", "invoke_tool"],
            max_depth=3,
            ttl_seconds=600,
        )
        hop1 = root.next_hop("orchestrator", attenuate_scopes=["get_update", "cancel_work"])
        self.assertEqual(hop1.delegation_depth, 1)
        self.assertEqual(hop1.agent_chain, ("orchestrator",))
        # Strict attenuation: cancel_work was never in root scopes so it must be stripped
        self.assertEqual(hop1.allowed_scopes, ("get_update",))

        headers = hop1.to_headers(self.SECRET)
        self.assertIn(DELEGATION_HEADER, headers)

        verified = DelegationChain.from_headers(headers, self.SECRET)
        self.assertEqual(verified, hop1)

        ctx = verified.to_sentinel_context()
        self.assertEqual(ctx["delegation_depth"], 1)
        self.assertEqual(ctx["workflow_id"], "wf_900")
        self.assertTrue(ctx["delegation_signed"])
        self.assertEqual(ctx["agent_chain"], ["orchestrator"])

    def test_rejects_cycles_depth_overflow_tamper_and_expiry(self):
        root = DelegationChain.start(
            root_principal="User::bob",
            origin_role="developer",
            tenant_id="tenant_acme",
            workflow_id="wf_1",
            max_depth=1,
            ttl_seconds=60,
        )
        hop1 = root.next_hop("agent-a")

        with self.assertRaises(DelegationError):
            hop1.next_hop("agent-a")  # cycle

        with self.assertRaises(DelegationError):
            hop1.next_hop("agent-b")  # depth overflow

        token = hop1.sign(self.SECRET)
        with self.assertRaises(DelegationError):
            DelegationChain.verify(token + "X", self.SECRET)

        with self.assertRaises(DelegationError):
            DelegationChain.verify(token, "wrong-secret")

        with self.assertRaises(DelegationError):
            DelegationChain.verify(token, self.SECRET, now_unix=hop1.expires_at_unix + 5)


if __name__ == "__main__":
    unittest.main()
