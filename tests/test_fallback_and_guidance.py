"""Tests for 4-tier fallback ingress, custom domain token gate, guidance & failover prompt."""

from __future__ import annotations

import ast
import http.client
import json
import tempfile
import unittest
from pathlib import Path

from core.config_redact import redact_object, scan_text_for_secrets
from core.decision_kernel import EpochVector
from handshake.bus import HandshakeBus
from ingress.line_custom_domain import CustomDomainLine, validate_https_public_url
from ingress.line_tailscale_funnel import TailscaleFunnelLine
from ingress.proxy_listener import IsolatedProxyListener, LineTrustProfile
from ingress.readiness import ActiveReadinessProber, _validate_health_payload
from run_core import _cleanup_stale_tmp_files
from server import ControlPlaneServer, CoreRuntime
from station.gemini_pc_adapter import build_gemini_agent_sandbox_prompt
from tests.test_ingress_framing_and_lines import _start_mock_upstream

ROOT = Path(__file__).resolve().parent.parent


class TestFallbackAndGuidance(unittest.TestCase):
    def test_ast_isolation_includes_custom_domain_and_guidance(self) -> None:
        line_files = {
            "line_cloudflared": ROOT / "ingress" / "line_cloudflared.py",
            "line_ssh_backup": ROOT / "ingress" / "line_ssh_backup.py",
            "line_tailscale_funnel": ROOT / "ingress" / "line_tailscale_funnel.py",
            "line_devtunnel": ROOT / "ingress" / "line_devtunnel.py",
            "line_zrok": ROOT / "ingress" / "line_zrok.py",
            "line_ngrok": ROOT / "ingress" / "line_ngrok.py",
            "line_custom_domain": ROOT / "ingress" / "line_custom_domain.py",
            "guidance": ROOT / "ingress" / "guidance.py",
        }
        for name, path in line_files.items():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            siblings = set(line_files.keys()) - {name}
            for node in ast.walk(tree):
                mods: list[str] = []
                if isinstance(node, ast.Import):
                    mods = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    mods = [node.module]
                for m in mods:
                    for sib in siblings:
                        self.assertNotIn(sib, m, f"{name} must not import sibling {sib}")

    def test_custom_domain_url_validation_and_edge_token_stripping(self) -> None:
        for bad in (
            "",
            "http://example.com",
            "https://user:pass@example.com",
            "https://example.com/path?a=1",
            "https://localhost:8443",
            "https://127.0.0.1",
            "https://bad host.com",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                validate_https_public_url(bad)

        self.assertEqual(validate_https_public_url("https://PC.Example.com/"), "https://pc.example.com")

        up, up_port = _start_mock_upstream()
        ep = EpochVector()
        bus = HandshakeBus(epochs=ep)
        ok, _, res = bus.register_entity(
            entity_id="gemini-agent-pc",
            kind="station",
            display_name="Mock PC",
            upstream_url=f"http://127.0.0.1:{up_port}",
            routes=["/mcp"],
        )
        self.assertTrue(ok)
        biz_tok = res["access_token"]

        with tempfile.TemporaryDirectory() as td:
            line = CustomDomainLine(state_dir=td)
            with self.assertRaises(ValueError):
                line.configure(public_url="https://pc.example.com", bind_port=80)
            line.configure(public_url="https://pc.example.com", bind_port=18096)
            edge_tok = line.generate_token()
            self.assertTrue(edge_tok.startswith("cdtk_"))
            self.assertEqual(redact_object({"note": edge_tok})["note"], "<REDACTED>")
            # Deterministic regression check: base64url tokens ending with '-' must be fully redacted too
            self.assertEqual(redact_object({"note": "cdtk_0123456789abcdef-"})["note"], "<REDACTED>")
            line.start()

            proxy = IsolatedProxyListener(
                profile=LineTrustProfile("custom_domain", "self", require_scoped_token=False),
                bus=bus,
                public_url_getter=line.public_url,
                edge_secret_verifier=line.verify_edge_request,
            )
            pport = proxy.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", pport, timeout=5)
                # Missing edge header -> 401
                conn.request("POST", "/mcp", body=b"{}", headers={"Authorization": f"Bearer {biz_tok}"})
                r1 = conn.getresponse()
                r1.read()
                self.assertEqual(r1.status, 401)

                # Valid edge header -> 200
                conn.request(
                    "POST",
                    "/mcp",
                    body=b"{}",
                    headers={
                        "Authorization": f"Bearer {biz_tok}",
                        "X-Gateway-Token": edge_tok,
                    },
                )
                r2 = conn.getresponse()
                d2 = json.loads(r2.read().decode())
                self.assertEqual(r2.status, 200)
                self.assertEqual(d2["xf_host"], "pc.example.com")
                conn.close()
            finally:
                proxy.stop()
                up.shutdown()
                up.server_close()

    def test_four_tier_overview_guidance_config_redaction_and_failover_prompt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=0)
            srv = ControlPlaneServer(rt, bind_port=0)
            port = srv.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                hdrs = {"Host": f"127.0.0.1:{port}", "X-Core-Token": rt.session_token, "Content-Type": "application/json"}

                # Configure custom domain + generate strong gateway token
                conn.request(
                    "POST",
                    "/api/lines/custom_domain/configure",
                    body=json.dumps({"public_url": "https://my-pc.example.org", "bind_port": 18098, "proxy_note": "Caddy"}).encode(),
                    headers=hdrs,
                )
                r_cfg = conn.getresponse()
                d_cfg = json.loads(r_cfg.read().decode())
                self.assertEqual(r_cfg.status, 200)
                self.assertTrue(d_cfg["ok"])

                conn.request("POST", "/api/lines/custom_domain/generate-token", body=b"{}", headers=hdrs)
                r_gen = conn.getresponse()
                d_gen = json.loads(r_gen.read().decode())
                self.assertEqual(r_gen.status, 200)
                gen_tok = d_gen["gateway_token"]
                self.assertTrue(gen_tok.startswith("cdtk_"))

                # Overview MUST contain all 4 lines, guidance, agent_assist_prompt_zh, and ZERO raw secrets!
                conn.request("GET", "/api/overview", headers={"Host": f"127.0.0.1:{port}", "X-Core-Token": rt.session_token})
                r_ov = conn.getresponse()
                raw_ov = r_ov.read().decode()
                ov = json.loads(raw_ov)
                self.assertEqual(r_ov.status, 200)
                names = [l["name"] for l in ov["lines"]]
                self.assertEqual(
                    set(names),
                    {"cloudflared", "ssh_backup", "tailscale_funnel", "devtunnel", "zrok", "ngrok", "custom_domain"},
                )
                # Under F10 counterfactual ranking, configuring custom_domain promotes it to feasibility_v5='T',
                # so it must rank strictly ahead of unconfigured SUSP lines (tailscale_funnel / ngrok)!
                by_name = {l["name"]: l for l in ov["lines"]}
                self.assertEqual(by_name["custom_domain"]["scores"]["effective"]["feasibility_v5"], "T")
                self.assertEqual(by_name["tailscale_funnel"]["scores"]["total"], 11)  # Intrinsic Tailscale Funnel 5+6=11
                self.assertEqual(by_name["cloudflared"]["scores"]["cold"]["total"], 6)
                self.assertEqual(by_name["ssh_backup"]["scores"]["cold"]["total"], 6)
                self.assertEqual(by_name["custom_domain"]["scores"]["cold"]["total"], 3)
                # Verify F10 ordering invariant: (feasibility_rank↓, effective_cold↓, upgrade↓)
                sort_keys = [
                    (
                        -int(l["scores"]["effective"]["feasibility_rank"]),
                        -int(l["scores"]["effective"]["effective_cold"]),
                        -int(l["scores"]["upgrade"]["total"]),
                    )
                    for l in ov["lines"]
                ]
                self.assertEqual(sort_keys, sorted(sort_keys))
                self.assertNotIn(gen_tok, raw_ov)
                self.assertEqual(scan_text_for_secrets(raw_ov), [])
                for ln in ov["lines"]:
                    g = ln["guidance"]
                    self.assertTrue(g["signup_url"].startswith("https://"))
                    self.assertGreaterEqual(len(g["steps_zh"]), 2)
                    self.assertIn("127.0.0.1", g["agent_assist_prompt_zh"])
                conn.close()
            finally:
                srv.stop()
                rt.stop_all()

            # Persistence check across restart (fresh CoreRuntime on same state_dir!)
            rt2 = CoreRuntime(state_dir=td, control_port=0)
            try:
                cd_diag = rt2.lines["custom_domain"].runner.diagnostics()
                self.assertEqual(cd_diag["public_url"], "https://my-pc.example.org")
                self.assertEqual(cd_diag["bind_port"], 18098)
                self.assertTrue(cd_diag["has_token"])
            finally:
                rt2.stop_all()

        # Failover prompt embeds both primary + standby URLs cleanly
        pr = build_gemini_agent_sandbox_prompt(
            public_url="https://primary.example.com",
            ready_verified=True,
            station_ready=True,
            fallback_endpoints=[
                {"name": "ngrok", "public_url": "https://backup.ngrok-free.dev", "tls_tier": "provider_edge"},
                {"name": "ssh_backup", "public_url": "https://abc.lhr.life", "tls_tier": "untrusted_relay"},
            ],
            mode="full_client",
        )
        self.assertIn("https://primary.example.com", pr)
        self.assertIn("https://backup.ngrok-free.dev", pr)
        self.assertIn("https://abc.lhr.life", pr)
        self.assertIn("ENDPOINTS =", pr)
        self.assertIn("CLIENT_SHA256 =", pr)

    def test_concurrent_multi_channel_route_epoch_monotonicity(self) -> None:
        # Newer global e_route (bumped by sibling line) MUST NOT break an active line's health check
        body_newer = json.dumps({"ok": True, "plane": "ssh_backup", "route_epoch": 5}).encode()
        ok_new, reason_new = _validate_health_payload(
            200, body_newer, expected_plane="ssh_backup", expected_route_epoch=4, dns_tag="system_dns"
        )
        self.assertTrue(ok_new, reason_new)

        # Older stale e_route MUST still be rejected
        body_old = json.dumps({"ok": True, "plane": "ssh_backup", "route_epoch": 3}).encode()
        ok_old, reason_old = _validate_health_payload(
            200, body_old, expected_plane="ssh_backup", expected_route_epoch=4, dns_tag="system_dns"
        )
        self.assertFalse(ok_old)
        self.assertEqual(reason_old, "stale_route_epoch")

    def test_adaptive_prober_backoff_and_stale_tmp_cleanup(self) -> None:
        ep = EpochVector()
        bus = HandshakeBus(epochs=ep)
        prober = ActiveReadinessProber(
            line_name="cloudflared",
            tls_tier="provider_edge",
            epochs=ep,
            bus=bus,
            url_getter=lambda: "https://example.trycloudflare.com",
            running_getter=lambda: True,
            probe_fn=lambda url, **kw: (True, 120.0, "ok(system_dns)"),
            interval_s=4.0,
            steady_interval_s=30.0,
        )
        # STOPPED -> steady 30s (no idle churn)
        self.assertEqual(prober.current_interval_s(), 30.0)
        # STARTING_UNVERIFIED -> fast 4s
        prober.notify_started()
        self.assertEqual(prober.current_interval_s(), 4.0)
        # Once READY_VERIFIED -> relaxes back to steady 30s
        prober.probe_once()
        self.assertEqual(prober.hysteresis.snapshot()["state"], "READY_VERIFIED")
        self.assertEqual(prober.current_interval_s(), 30.0)

        with tempfile.TemporaryDirectory() as td:
            st = Path(td) / "state"
            st.mkdir(parents=True)
            (st / ".line_cloudflared_telemetry.json.abc123.tmp").write_text("stale", encoding="utf-8")
            (st / "line_cloudflared_telemetry.json").write_text("{}", encoding="utf-8")
            removed = _cleanup_stale_tmp_files(Path(td))
            self.assertEqual(removed, 1)
            self.assertTrue((st / "line_cloudflared_telemetry.json").is_file())
            self.assertFalse((st / ".line_cloudflared_telemetry.json.abc123.tmp").exists())

    def test_tailscale_funnel_port_validation_and_status_parsing(self) -> None:
        class _FakeProc:
            returncode = 0
            stdout = json.dumps({"BackendState": "Running", "Self": {"DNSName": "my-win.tail9a8b.ts.net."}})
            stderr = ""

        with tempfile.TemporaryDirectory() as td:
            line = TailscaleFunnelLine(
                state_dir=td,
                local_port=18099,
                binary_path="C:/fake/tailscale.exe",
                run_fn=lambda *a, **kw: _FakeProc(),
            )
            diag = line.diagnostics()
            self.assertTrue(diag["logged_in"])
            self.assertEqual(diag["dns_name"], "my-win.tail9a8b.ts.net")
            line.configure(https_port=8443)
            self.assertEqual(line.status()["https_port"], 8443)
            with self.assertRaises(ValueError):
                line.configure(https_port=8080)


if __name__ == "__main__":
    unittest.main()
