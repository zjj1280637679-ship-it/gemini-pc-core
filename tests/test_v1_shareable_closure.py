"""End-to-end closure tests for Gemini PC Core v1.0.0 (Q1, Q3, Q4).

Verifies:
1. Clean PC auto-fallback to BuiltinWindowsMcpServer when external :18765 is absent,
   full MCP initialize/tools_list/Info/Observe/FileWrite/FileRead + zero secret leaks.
2. Compliant seamless failover: Primary returns HTTP 530 -> sandbox ENDPOINTS loop
   automatically fails over to `ssh_backup` (`untrusted_relay`) using its paired `sshtok_*`
   (primary key NEVER touches relay!) -> succeeds with HTTP 200 from BuiltinWindowsMcpServer!
3. Compiled native `GeminiPCCore_Tray.exe` is packaged in dist with FORBIDDEN_COUNT == 0.
"""

from __future__ import annotations

import http.client
import json
import re
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from core.config_redact import redact_object, scan_text_for_secrets
from ingress.proxy_listener import IsolatedProxyListener, LineTrustProfile
from server import CoreRuntime
from station.gemini_pc_adapter import build_gemini_agent_sandbox_prompt

ROOT = Path(__file__).resolve().parent.parent


class TestV1ShareableClosure(unittest.TestCase):
    def test_clean_pc_auto_fallback_to_builtin_windows_engine(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Point external upstream at an unreachable loopback port to simulate a clean shared PC!
            rt = CoreRuntime(state_dir=td, control_port=0, upstream_url="http://127.0.0.1:19991")
            try:
                ok, reason, _ = rt.register_station_auto()
                self.assertTrue(ok, f"Auto-fallback should activate builtin engine: {reason}")
                self.assertEqual(rt.active_engine, "builtin")
                self.assertTrue(rt.station.upstream_url.startswith("http://127.0.0.1:"))

                key_info = rt.reveal_builtin_key()
                self.assertTrue(key_info["has_builtin_key"])
                bkey = key_info["key"]
                self.assertTrue(bkey.startswith("bpc_"))

                # Overview MUST NEVER expose bpc_* key
                raw_ov = json.dumps(redact_object(rt.overview()), ensure_ascii=False)
                self.assertNotIn(bkey, raw_ov)
                self.assertEqual(scan_text_for_secrets(raw_ov), [])

                # Direct MCP calls against builtin engine via isolated proxy
                proxy = IsolatedProxyListener(
                    profile=LineTrustProfile("cloudflared", "provider_edge", require_scoped_token=False),
                    bus=rt.bus,
                    station_id=rt.station.station_id,
                    public_url_getter=lambda: "https://clean-pc.trycloudflare.com",
                )
                pport = proxy.start()
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", pport, timeout=5)
                    # Wrong key -> 401
                    conn.request(
                        "POST",
                        "/mcp",
                        body=b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}',
                        headers={"Content-Type": "application/json", "Authorization": "Bearer wrong_key"},
                    )
                    r401 = conn.getresponse()
                    r401.read()
                    self.assertEqual(r401.status, 401)

                    # Valid builtin bpc_* key -> initialize -> tools/list -> Info -> FileWrite -> FileRead
                    hdrs = {"Content-Type": "application/json", "Authorization": f"Bearer {bkey}"}
                    conn.request("POST", "/mcp", body=b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}', headers=hdrs)
                    r_init = conn.getresponse()
                    d_init = json.loads(r_init.read().decode())
                    self.assertEqual(r_init.status, 200)
                    self.assertIn("gemini-pc-core-builtin", d_init["result"]["serverInfo"]["name"])

                    conn.request("POST", "/mcp", body=b'{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}', headers=hdrs)
                    r_tl = conn.getresponse()
                    d_tl = json.loads(r_tl.read().decode())
                    names = {t["name"] for t in d_tl["result"]["tools"]}
                    self.assertTrue({"Info", "Observe", "FileRead", "FileSearch", "FileWrite", "Shell", "Act"}.issubset(names))

                    target_file = str(Path(td) / "hello_v1.txt")
                    conn.request(
                        "POST",
                        "/mcp",
                        body=json.dumps(
                            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "FileWrite", "arguments": {"path": target_file, "content": "gemini-v1-ok"}}}
                        ).encode(),
                        headers=hdrs,
                    )
                    r_fw = conn.getresponse()
                    d_fw = json.loads(r_fw.read().decode())
                    self.assertEqual(r_fw.status, 200)
                    self.assertFalse(d_fw["result"]["isError"])

                    conn.request(
                        "POST",
                        "/mcp",
                        body=json.dumps(
                            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "FileRead", "arguments": {"path": target_file}}}
                        ).encode(),
                        headers=hdrs,
                    )
                    r_fr = conn.getresponse()
                    d_fr = json.loads(r_fr.read().decode())
                    self.assertEqual(r_fr.status, 200)
                    inner = json.loads(d_fr["result"]["content"][0]["text"])
                    self.assertEqual(inner["content"], "gemini-v1-ok")
                    conn.close()
                finally:
                    proxy.stop()
            finally:
                rt.stop_all()

    def test_compliant_seamless_failover_primary_530_to_ssh_scoped_200(self) -> None:
        # 1. Mock failing Primary returning Cloudflare 530
        primary_hits: list[str] = []

        class Failing530Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                ln = int(self.headers.get("Content-Length") or "0")
                if ln:
                    self.rfile.read(ln)
                primary_hits.append(self.headers.get("Authorization") or "")
                body = b"error code: 1033"
                self.send_response(530)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        fail_srv = ThreadingHTTPServer(("127.0.0.1", 0), Failing530Handler)
        fail_port = int(fail_srv.server_address[1])
        threading.Thread(target=fail_srv.serve_forever, daemon=True).start()

        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=0, upstream_url="http://127.0.0.1:19992")
            try:
                ok, _, _ = rt.register_station_auto()
                self.assertTrue(ok)
                bkey = rt.reveal_builtin_key()["key"]
                scoped_ssh_tok = "sshtok_ScopedFailoverOnly_9876543210"
                relay_seen_auths: list[str] = []

                def verify_ssh(tok: str) -> bool:
                    relay_seen_auths.append(tok)
                    return tok == scoped_ssh_tok

                ssh_proxy = IsolatedProxyListener(
                    profile=LineTrustProfile("ssh_backup", "untrusted_relay", require_scoped_token=True),
                    bus=rt.bus,
                    station_id=rt.station.station_id,
                    public_url_getter=lambda: "https://failover.app.lhr.life",
                    upstream_bearer_getter=rt.station.get_upstream_bearer,
                    line_token_verifier=verify_ssh,
                )
                ssh_port = ssh_proxy.start()
                try:
                    prompt = build_gemini_agent_sandbox_prompt(
                        public_url=f"http://127.0.0.1:{fail_port}",
                        key_placeholder_or_value=bkey,
                        ready_verified=True,
                        station_ready=True,
                        fallback_endpoints=[
                            {
                                "name": "ssh_backup",
                                "public_url": f"http://127.0.0.1:{ssh_port}",
                                "tls_tier": "untrusted_relay",
                                "scoped_key": scoped_ssh_tok,
                            }
                        ],
                        mode="full_client",
                    )
                    # Extract the generated ENDPOINTS JSON directly from the prompt and run failover logic!
                    m = re.search(r"ENDPOINTS = (\[[\s\S]*?\])\nLINE_EPOCHS =", prompt)
                    self.assertIsNotNone(m, "ENDPOINTS block missing in prompt")
                    endpoints = json.loads(m.group(1))
                    self.assertEqual(len(endpoints), 2)
                    self.assertEqual(endpoints[0]["key"], bkey)
                    self.assertEqual(endpoints[1]["key"], scoped_ssh_tok)
                    # Primary key MUST NOT appear in untrusted_relay endpoint entry!
                    self.assertNotEqual(endpoints[1]["key"], bkey)

                    # Simulate the exact sandbox failover loop
                    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "Info", "arguments": {}}}).encode()
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    result_data = None
                    for idx, ep in enumerate(endpoints):
                        req = urllib.request.Request(
                            f"{ep['url']}/mcp",
                            data=payload,
                            headers={"Content-Type": "application/json", "Authorization": f"Bearer {ep['key']}"},
                            method="POST",
                        )
                        try:
                            with opener.open(req, timeout=5) as resp:
                                result_data = json.loads(resp.read().decode())
                                break
                        except urllib.error.HTTPError as he:
                            if he.code in (502, 503, 504, 530) and idx + 1 < len(endpoints):
                                continue
                            raise

                    self.assertIsNotNone(result_data)
                    self.assertEqual(len(primary_hits), 1)  # Tried primary first -> 530
                    self.assertEqual(relay_seen_auths, [scoped_ssh_tok])  # Relay ONLY saw scoped token, NEVER bkey!
                    info_out = json.loads(result_data["result"]["content"][0]["text"])
                    self.assertTrue(info_out["ok"])
                    self.assertEqual(info_out["engine"], "gemini-pc-core-builtin")
                finally:
                    ssh_proxy.stop()
            finally:
                rt.stop_all()
                fail_srv.shutdown()
                fail_srv.server_close()

    def test_native_tray_exe_packaged_with_zero_secrets(self) -> None:
        zip_p = ROOT / "dist" / "GeminiPCCore_Installer.zip"
        if not zip_p.is_file():
            self.skipTest("Installer zip not built yet")
        with zipfile.ZipFile(zip_p, "r") as zf:
            names = set(zf.namelist())
            self.assertIn("GeminiPCCore_Tray.exe", names)
            self.assertIn("app/station/builtin_win_control.py", names)
            manifest = json.loads(zf.read("dist_manifest.json").decode("utf-8"))
            self.assertEqual(manifest["forbidden_count"], 0)


if __name__ == "__main__":
    unittest.main()
