"""Tests for Pillar 1 framing (Keep-Alive 401->200, B-2 413), AST zero cross-imports,
4-case physical line ablation, DNS Rebinding defense, and value-pattern redaction.
"""

from __future__ import annotations

import ast
import http.client
import importlib
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from core.config_redact import redact_object, scan_text_for_secrets
from core.decision_kernel import EpochVector
from handshake.bus import HandshakeBus
from ingress.proxy_listener import IsolatedProxyListener, LineTrustProfile, PUBLIC_ADMIN_DENY_PREFIXES
from server import ControlPlaneServer, CoreRuntime

ROOT = Path(__file__).resolve().parent.parent


def _start_mock_upstream() -> tuple[ThreadingHTTPServer, int]:
    class UpHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            if self.path == "/health":
                body = json.dumps({"ok": True, "version": "mock"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/events":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b"data: {\"seq\": 1}\n\n")
                self.wfile.flush()
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(ln) if ln else b""
            auth = self.headers.get("Authorization") or ""
            resp = json.dumps(
                {
                    "ok": True,
                    "echo_len": len(raw),
                    "saw_auth": auth,
                    "xf_proto": self.headers.get("X-Forwarded-Proto"),
                    "xf_host": self.headers.get("X-Forwarded-Host"),
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), UpHandler)
    port = int(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


class TestIngressFramingAndIsolation(unittest.TestCase):
    def test_ast_zero_cross_imports_and_zero_legacy_imports(self) -> None:
        line_files = {
            "line_cloudflared": ROOT / "ingress" / "line_cloudflared.py",
            "line_ssh_backup": ROOT / "ingress" / "line_ssh_backup.py",
            "line_ngrok": ROOT / "ingress" / "line_ngrok.py",
        }
        forbidden_legacy = {"gateway_server", "console_server", "tunnel_coordinator", "gateway_v4", "pc_bridge"}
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
                        self.assertNotIn(sib, m, f"{name} illegally imports sibling {sib}")
                    for leg in forbidden_legacy:
                        self.assertNotIn(leg, m, f"{name} illegally imports legacy {leg}")

    def test_four_case_ablation_survival(self) -> None:
        real_import = importlib.import_module
        cases = [
            {"ingress.line_cloudflared"},
            {"ingress.line_ssh_backup", "ingress.line_ngrok"},
            {"ingress.line_cloudflared", "ingress.line_ngrok"},
            {"ingress.line_cloudflared", "ingress.line_ssh_backup", "ingress.line_ngrok"},
        ]
        for blocked in cases:
            with tempfile.TemporaryDirectory() as td:
                def fake_import(mod_name, *args, **kwargs):
                    if mod_name in blocked:
                        raise ModuleNotFoundError(mod_name)
                    return real_import(mod_name, *args, **kwargs)

                with mock.patch("server.importlib.import_module", side_effect=fake_import):
                    rt = CoreRuntime(state_dir=td, control_port=0)
                    ov = rt.overview()
                    self.assertTrue(ov["loopback_only"])
                    self.assertEqual(ov["stages"]["ingress"], "DEGRADED")
                    self.assertEqual(len(ov["missing_lines"]), len(blocked))
                    rt.stop_all()

    def test_keepalive_401_to_200_and_b2_413_and_public_admin_403(self) -> None:
        up, up_port = _start_mock_upstream()
        ep = EpochVector()
        bus = HandshakeBus(epochs=ep)
        ok, _, res = bus.register_entity(
            entity_id="gemini-agent-pc",
            kind="station",
            display_name="Mock PC",
            upstream_url=f"http://127.0.0.1:{up_port}",
            routes=["/mcp", "/events"],
        )
        self.assertTrue(ok)
        tok = res["access_token"]

        proxy = IsolatedProxyListener(
            profile=LineTrustProfile("cloudflared", "provider_edge", require_scoped_token=False),
            bus=bus,
            public_url_getter=lambda: "https://unit-test.trycloudflare.com",
            max_body_bytes=1024,
        )
        pport = proxy.start()
        try:
            # Same Keep-Alive connection: 401 with body -> 200 valid -> 200 /health (Pitfall A!)
            conn = http.client.HTTPConnection("127.0.0.1", pport, timeout=5)
            conn.request("POST", "/mcp", body=b'{"method":"ping"}', headers={"Content-Type": "application/json"})
            r1 = conn.getresponse()
            r1.read()
            self.assertEqual(r1.status, 401)
            self.assertIn("https://unit-test.trycloudflare.com/.well-known/oauth-protected-resource/mcp", r1.getheader("WWW-Authenticate") or "")

            conn.request(
                "POST",
                "/mcp",
                body=b'{"method":"ping"}',
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
            )
            r2 = conn.getresponse()
            d2 = json.loads(r2.read().decode())
            self.assertEqual(r2.status, 200)
            self.assertEqual(d2["xf_proto"], "https")
            self.assertEqual(d2["xf_host"], "unit-test.trycloudflare.com")

            # Every admin prefix strictly 403 on public listener
            for prefix in PUBLIC_ADMIN_DENY_PREFIXES:
                conn.request("GET", prefix.rstrip("/") + "/probe")
                ra = conn.getresponse()
                ra.read()
                self.assertEqual(ra.status, 403, f"Admin prefix {prefix} was not 403")

            # Query token case-insensitive blocked
            conn.request("GET", "/mcp?Token=secret123")
            rq = conn.getresponse()
            rq.read()
            self.assertEqual(rq.status, 400)
            conn.close()

            # Axiom B-2 exact boundary len == max_body_bytes (1024) -> 413 + Connection: close
            conn2 = http.client.HTTPConnection("127.0.0.1", pport, timeout=5)
            conn2.request(
                "POST",
                "/mcp",
                body=b"x" * 1024,
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
            )
            r413 = conn2.getresponse()
            r413.read()
            self.assertEqual(r413.status, 413)
            self.assertEqual((r413.getheader("Connection") or "").lower(), "close")
            conn2.close()

            # SSE streaming paired counter returns to 0 after stream ends
            conn3 = http.client.HTTPConnection("127.0.0.1", pport, timeout=5)
            conn3.request("GET", "/events", headers={"Authorization": f"Bearer {tok}"})
            rsse = conn3.getresponse()
            sse_data = rsse.read()
            self.assertEqual(rsse.status, 200)
            self.assertIn(b"data:", sse_data)
            self.assertEqual(proxy.sse_counter.active(), 0)
            conn3.close()
        finally:
            proxy.stop()
            up.shutdown()
            up.server_close()

    def test_untrusted_relay_enforces_scoped_token_and_strips_before_upstream(self) -> None:
        with self.assertRaises(ValueError):
            LineTrustProfile("ssh_backup", "untrusted_relay", require_scoped_token=False)

        up, up_port = _start_mock_upstream()
        ep = EpochVector()
        bus = HandshakeBus(epochs=ep)
        bus.register_entity(
            entity_id="gemini-agent-pc",
            kind="station",
            display_name="Mock PC",
            upstream_url=f"http://127.0.0.1:{up_port}",
            routes=["/mcp"],
        )
        ephemeral = "sshtok_EphemeralOnlyToken_1234567890"
        proxy = IsolatedProxyListener(
            profile=LineTrustProfile("ssh_backup", "untrusted_relay", require_scoped_token=True),
            bus=bus,
            upstream_bearer_getter=lambda: "pcb_local_only_never_leaves_box",
            line_token_verifier=lambda t: t == ephemeral,
        )
        pport = proxy.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", pport, timeout=5)
            # Raw foreign key rejected on untrusted_relay!
            conn.request("POST", "/mcp", body=b"{}", headers={"Authorization": "Bearer pcb_raw_leaked_key"})
            r_rej = conn.getresponse()
            r_rej.read()
            self.assertEqual(r_rej.status, 401)

            # Ephemeral token accepted, stripped before upstream, swapped for local bearer!
            conn.request("POST", "/mcp", body=b"{}", headers={"Authorization": f"Bearer {ephemeral}"})
            r_ok = conn.getresponse()
            data = json.loads(r_ok.read().decode())
            self.assertEqual(r_ok.status, 200)
            self.assertEqual(data["saw_auth"], "Bearer pcb_local_only_never_leaves_box")
            conn.close()
        finally:
            proxy.stop()
            up.shutdown()
            up.server_close()

    def test_control_plane_dns_rebinding_6_way_guard_and_value_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=0)
            srv = ControlPlaneServer(rt, bind_port=0)
            port = srv.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                # Spoofed Host (DNS Rebinding) -> 403
                conn.request("GET", "/api/overview", headers={"Host": "evil.attacker.com", "X-Core-Token": rt.session_token})
                r = conn.getresponse()
                r.read()
                self.assertEqual(r.status, 403)

                # Spoofed Origin -> 403
                conn.request("GET", "/api/overview", headers={"Host": f"127.0.0.1:{port}", "Origin": "https://evil.com", "X-Core-Token": rt.session_token})
                r2 = conn.getresponse()
                r2.read()
                self.assertEqual(r2.status, 403)

                # Spoofed X-Forwarded-For -> 403
                conn.request("GET", "/api/overview", headers={"Host": f"127.0.0.1:{port}", "X-Forwarded-For": "8.8.8.8", "X-Core-Token": rt.session_token})
                r3 = conn.getresponse()
                r3.read()
                self.assertEqual(r3.status, 403)

                # Missing token -> 401
                conn.request("GET", "/api/overview", headers={"Host": f"127.0.0.1:{port}"})
                r4 = conn.getresponse()
                r4.read()
                self.assertEqual(r4.status, 401)

                # Valid 6-way loopback request -> 200
                conn.request("GET", "/api/overview", headers={"Host": f"127.0.0.1:{port}", "X-Core-Token": rt.session_token})
                r5 = conn.getresponse()
                ov = json.loads(r5.read().decode())
                self.assertEqual(r5.status, 200)
                self.assertEqual(ov["plugins_installed"], [])
                conn.close()
            finally:
                srv.stop()
                rt.stop_all()

        # Value-pattern redaction under arbitrary non-secret key name (Pitfall E)
        dirty = {"random_label": "gpc_AbCdEfGhIjKlMnOpQrStUvWx", "ok": "hello"}
        clean = redact_object(dirty)
        self.assertEqual(clean["random_label"], "<REDACTED>")
        self.assertEqual(clean["ok"], "hello")
        self.assertEqual(scan_text_for_secrets(json.dumps(clean)), [])


if __name__ == "__main__":
    unittest.main()
