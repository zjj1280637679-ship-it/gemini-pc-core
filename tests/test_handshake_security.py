"""Security tests for Pillar 2 (handshake/bus.py): Rug Pull, RFC 8707 aud, dead-port reject."""

from __future__ import annotations

import unittest

from core.decision_kernel import EpochVector, V5
from handshake.bus import EntityState, HandshakeBus


class TestHandshakeBusSecurity(unittest.TestCase):
    def test_unregistered_hidden_and_dead_port_rejected(self) -> None:
        ep = EpochVector()
        bus = HandshakeBus(epochs=ep, probe_fn=lambda url: (False, "connection_refused"))
        self.assertEqual(bus.list_entities(), [])

        ok, reason, _ = bus.register_entity(
            entity_id="gemini-agent-pc",
            kind="station",
            display_name="Dead Station",
            upstream_url="http://127.0.0.1:19999",
            routes=["/mcp"],
        )
        self.assertFalse(ok)
        self.assertIn("live_probe_failed", reason)
        self.assertEqual(bus.list_entities(), [])

    def test_rug_pull_capability_hash_drift_suspends_and_bumps_epoch(self) -> None:
        now = [500.0]
        ep = EpochVector()
        bus = HandshakeBus(epochs=ep, probe_fn=lambda url: (True, "http_200"), clock=lambda: now[0])

        ok, _, res = bus.register_entity(
            entity_id="gemini-agent-pc",
            kind="station",
            display_name="Gemini PC",
            upstream_url="http://127.0.0.1:18765",
            routes=["/mcp"],
            scopes=["mcp"],
            tools_fingerprint="tools_v1",
            ttl_s=60.0,
        )
        self.assertTrue(ok)
        tok = res["access_token"]
        old_e_hs = ep.snapshot()["e_hs"]

        # Valid token succeeds on matching audience & scope
        v, _, _ = bus.verify_token(tok, expected_aud="gemini-agent-pc", required_scope="mcp")
        self.assertIs(v, V5.T)

        # Confused Deputy (RFC 8707): cross-audience replay blocked!
        v_aud, r_aud, _ = bus.verify_token(tok, expected_aud="other-station", required_scope="mcp")
        self.assertIs(v_aud, V5.F)
        self.assertEqual(r_aud, "audience_mismatch_confused_deputy")

        # Simulate Rug Pull: 1-char mutation in tools_fingerprint!
        v_rp, r_rp = bus.verify_capabilities(
            "gemini-agent-pc",
            {
                "entity_id": "gemini-agent-pc",
                "kind": "station",
                "routes": ["/mcp"],
                "scopes": ["mcp"],
                "tools_fingerprint": "tools_v1_POISONED",
                "upstream_url": "http://127.0.0.1:18765",
            },
        )
        self.assertIs(v_rp, V5.F)
        self.assertEqual(r_rp, "capability_hash_drift_rug_pull")
        self.assertGreater(ep.snapshot()["e_hs"], old_e_hs)
        self.assertIsNone(bus.get_ready_entity("gemini-agent-pc"))
        self.assertEqual(bus.list_entities()[0]["state"], EntityState.SUSPENDED_REVERIFY.value)

        # Old token immediately rejected!
        v_after, _, _ = bus.verify_token(tok, expected_aud="gemini-agent-pc")
        self.assertIs(v_after, V5.F)

    def test_token_b2_exact_expiry_and_disconnect_revokes(self) -> None:
        now = [100.0]
        ep = EpochVector()
        bus = HandshakeBus(epochs=ep, probe_fn=lambda url: (True, "http_200"), clock=lambda: now[0])
        ok, _, res = bus.register_entity(
            entity_id="gemini-agent-pc",
            kind="station",
            display_name="Gemini PC",
            upstream_url="http://127.0.0.1:18765",
            routes=["/mcp"],
            ttl_s=10.0,
        )
        self.assertTrue(ok)
        tok = res["access_token"]

        now[0] = 109.9
        self.assertIs(bus.verify_token(tok, expected_aud="gemini-agent-pc")[0], V5.T)
        now[0] = 110.0  # Exact boundary -> fail-closed (B-2)
        self.assertIs(bus.verify_token(tok, expected_aud="gemini-agent-pc")[0], V5.F)

        # Mint fresh token then disconnect -> immediate revocation
        tok2, _ = bus.issue_token(sub="gemini-agent-pc", aud="gemini-agent-pc", scopes=["mcp"], ttl_s=60.0)
        self.assertIs(bus.verify_token(tok2, expected_aud="gemini-agent-pc")[0], V5.T)
        self.assertTrue(bus.disconnect_entity("gemini-agent-pc"))
        self.assertEqual(bus.list_entities(), [])
        self.assertIs(bus.verify_token(tok2, expected_aud="gemini-agent-pc")[0], V5.F)


if __name__ == "__main__":
    unittest.main()
