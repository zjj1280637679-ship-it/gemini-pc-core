"""End-to-End Gemini Agent Networked Sandbox transparent MCP passthrough & cleanup test."""

from __future__ import annotations

import http.client
import json
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from core.config_redact import scan_text_for_secrets
from ingress.proxy_listener import IsolatedProxyListener, LineTrustProfile
from server import ControlPlaneServer, CoreRuntime

ROOT = Path(__file__).resolve().parent.parent


def _start_mock_mcp_pc_bridge() -> tuple[ThreadingHTTPServer, int]:
    class McpHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            if self.path == "/health":
                body = json.dumps({"ok": True, "version": "3.3.1-mock", "subsystems": {"desktop": {"ok": True}}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/.well-known/oauth-protected-resource":
                host = self.headers.get("X-Forwarded-Host") or "127.0.0.1"
                proto = self.headers.get("X-Forwarded-Proto") or "http"
                body = json.dumps({"resource": f"{proto}://{host}/mcp", "authorization_servers": [f"{proto}://{host}"]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or "0")
            req = json.loads(self.rfile.read(ln).decode()) if ln else {}
            method = req.get("method")
            rid = req.get("id", 1)
            if method == "initialize":
                res = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2025-03-26", "serverInfo": {"name": "mock-pc"}}}
                extra = {"Mcp-Session-Id": "sess-mock-1"}
            elif method == "tools/list":
                res = {"jsonrpc": "2.0", "id": rid, "result": {"tools": [{"name": "Info"}, {"name": "Browser"}, {"name": "FileRead"}, {"name": "Shell"}]}}
                extra = {}
            elif method == "tools/call":
                tname = req.get("params", {}).get("name")
                res = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"executed:{tname}"}]}}
                extra = {}
            else:
                res = {"jsonrpc": "2.0", "id": rid, "result": {}}
                extra = {}
            body = json.dumps(res).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for k, v in extra.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), McpHandler)
    port = int(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


class TestGeminiAgentSandboxE2E(unittest.TestCase):
    def test_full_gemini_agent_sandbox_transparent_passthrough_and_legacy_404(self) -> None:
        up, up_port = _start_mock_mcp_pc_bridge()
        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=0, upstream_url=f"http://127.0.0.1:{up_port}")
            ok, reason, reg = rt.station.register()
            self.assertTrue(ok, reason)
            gpc_key = reg["access_token"]

            ctrl = ControlPlaneServer(rt, bind_port=0)
            cport = ctrl.start()
            proxy = IsolatedProxyListener(
                profile=LineTrustProfile("cloudflared", "provider_edge", require_scoped_token=False),
                bus=rt.bus,
                station_id=rt.station.station_id,
                public_url_getter=lambda: "https://demo-sandbox.trycloudflare.com",
            )
            pport = proxy.start()
            try:
                def mcp(method: str, params: dict):
                    c = http.client.HTTPConnection("127.0.0.1", pport, timeout=5)
                    hdrs = {"Content-Type": "application/json", "Authorization": f"Bearer {gpc_key}"}
                    c.request("POST", "/mcp", body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(), headers=hdrs)
                    r = c.getresponse()
                    raw = r.read().decode()
                    c.close()
                    return r.status, json.loads(raw)

                # 1. initialize + tools/list + Info
                st, d = mcp("initialize", {})
                self.assertEqual(st, 200)
                st, d = mcp("tools/list", {})
                self.assertEqual(st, 200)
                self.assertIn("Info", [t["name"] for t in d["result"]["tools"]])
                st, d = mcp("tools/call", {"name": "Info", "arguments": {}})
                self.assertEqual(st, 200)

                # 2. Pure transparent MCP passthrough: Browser(read_page) -> FileRead(.env) -> Shell ALL 200 (zero heuristic cop!)
                st, _ = mcp("tools/call", {"name": "Browser", "arguments": {"op": "read_page"}})
                self.assertEqual(st, 200)
                st, _ = mcp("tools/call", {"name": "FileRead", "arguments": {"path": "D:\\app\\.env"}})
                self.assertEqual(st, 200)
                st, ok_shell = mcp("tools/call", {"name": "Shell", "arguments": {"command": "echo ok"}})
                self.assertEqual(st, 200)
                self.assertIn("executed:Shell", json.dumps(ok_shell))

                # 3. Removed legacy control endpoints MUST return 404
                cc = http.client.HTTPConnection("127.0.0.1", cport, timeout=5)
                loop_hdrs = {"Host": f"127.0.0.1:{cport}", "X-Core-Token": rt.session_token, "Content-Type": "application/json"}
                cc.request("POST", "/api/control/kill-switch", body=json.dumps({"active": True}).encode(), headers=loop_hdrs)
                r_ks = cc.getresponse()
                r_ks.read()
                self.assertEqual(r_ks.status, 404)

                cc.request("POST", "/api/control/rule-of-two", body=json.dumps({"mode": "enforce"}).encode(), headers=loop_hdrs)
                r_ro2 = cc.getresponse()
                r_ro2.read()
                self.assertEqual(r_ro2.status, 404)
                cc.close()
            finally:
                proxy.stop()
                ctrl.stop()
                rt.stop_all()
                up.shutdown()
                up.server_close()

    def test_frontend_js_syntax_and_zero_secrets_in_repo(self) -> None:
        res = subprocess.run(["node", "--check", str(ROOT / "ui" / "app.js")], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

        # Ensure zero inline <script> blocks in ui/index.html
        html = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>", html)

        # Scan all source & docs for leaked secrets
        for ext in ("*.py", "*.js", "*.html", "*.md", "*.vbs"):
            for p in ROOT.rglob(ext):
                if ".git" in p.parts or "tests" in p.parts:
                    continue
                hits = scan_text_for_secrets(p.read_text(encoding="utf-8", errors="ignore"))
                self.assertEqual(hits, [], f"Secret pattern found in {p}: {hits}")


if __name__ == "__main__":
    unittest.main()
