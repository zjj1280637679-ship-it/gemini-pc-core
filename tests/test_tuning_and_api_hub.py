"""Unit & integration tests for M21 RuntimeTuningStore and M22 ApiHub (`v1.3.0`)."""

from __future__ import annotations

import http.client
import json
import math
import re
import tempfile
import unittest
from pathlib import Path

from core.api_hub import ApiHub
from core.config_redact import scan_text_for_secrets
from core.decision_kernel import EpochVector
from core.tuning import TUNING_DEFAULTS, TUNING_SCHEMA, RuntimeTuningStore
from handshake.bus import HandshakeBus
from ingress.proxy_listener import IsolatedProxyListener, LineTrustProfile
from server import ControlPlaneServer, CoreRuntime

ROOT_DIR = Path(__file__).resolve().parent.parent


class TestTuningAndApiHub(unittest.TestCase):
    def test_m21_schema_30_params_validation_invariants_atomic_rollback_and_hot_reload(self) -> None:
        self.assertEqual(len(TUNING_SCHEMA), 41)
        groups: dict[str, int] = {}
        for spec in TUNING_SCHEMA:
            groups[spec.group] = groups.get(spec.group, 0) + 1
        self.assertEqual(
            groups,
            {"readiness": 6, "connect": 1, "ssh_backup": 8, "proxy": 3, "station": 9, "client": 7, "ui": 3, "browser": 4},
        )

        with tempfile.TemporaryDirectory() as td:
            store = RuntimeTuningStore(td)
            snap0 = store.snapshot()
            self.assertTrue(snap0["ok"])
            self.assertEqual(snap0["revision"], 1)
            self.assertEqual(snap0["overrides"], {})
            self.assertEqual(len(snap0["schema"]), 41)
            self.assertEqual(snap0["values"]["proxy.upstream_timeout_s"], 90.0)
            self.assertEqual(snap0["values"]["station.agy_default_mode"], "accept-edits")
            self.assertEqual(snap0["values"]["station.agy_allow_skip_permissions"], False)
            self.assertEqual(snap0["values"]["browser.default_route"], "auto")
            self.assertEqual(snap0["values"]["browser.cdp_port"], 9246)
            self.assertEqual(snap0["values"]["browser.ext_ws_port"], 18098)
            self.assertEqual(snap0["values"]["browser.allow_private_urls"], False)

            # Reject unknown keys, bool-as-int/float, int-as-bool, NaN, Inf, out-of-range, control chars, secrets
            bad_patches = [
                {"unknown.param": 1},
                {"readiness.hysteresis_k_ok": True},
                {"readiness.probe_interval_fast_s": False},
                {"ui.agent_entry_popup_enabled": 1},
                {"ui.agent_entry_popup_enabled": "true"},
                {"ui.agent_entry_popup_cooldown_s": -1.0},
                {"ui.agent_entry_popup_duration_s": 1.0},
                {"ui.agent_entry_popup_duration_s": 99.0},
                {"readiness.probe_interval_fast_s": math.nan},
                {"readiness.probe_interval_fast_s": math.inf},
                {"readiness.probe_interval_fast_s": 0.1},
                {"readiness.probe_interval_fast_s": 999.0},
                {"client.user_agent": "bad\r\nX-Injected: 1"},
                {"client.user_agent": "ab"},
                {"client.user_agent": "bpc_1234567890abcdef1234567890"},
                # Cross-parameter invariants
                {"readiness.probe_interval_fast_s": 25.0, "readiness.probe_interval_steady_s": 10.0},
                {"ssh_backup.reconnect_base_s": 20.0, "ssh_backup.reconnect_max_s": 10.0},
                {"proxy.mcp_max_body_mib": 12.0, "proxy.upload_max_body_mib": 8.0},
                {"station.agy_default_mode": "yolo-mode"},
                {"station.agy_allow_skip_permissions": "yes"},
                {"browser.default_route": "playwright"},
                {"browser.allow_private_urls": 1},
            ]
            for bp in bad_patches:
                with self.assertRaises(ValueError, msg=f"Should reject {bp}"):
                    store.update(bp)
            self.assertEqual(store.snapshot()["revision"], 1)
            self.assertEqual(store.snapshot()["overrides"], {})

            # Atomic multi-key update + subscriber notification
            events: list[tuple[list[str], dict]] = []
            store.subscribe(lambda ch, vals: (events.append((ch, vals)), {"seen": len(ch)})[1])
            res_up = store.update(
                {
                    "values": {
                        "readiness.probe_interval_fast_s": 5.0,
                        "connect.settle_window_s": 8.0,
                        "client.mcp_timeout_s": 45.0,
                    }
                }
            )
            self.assertTrue(res_up["ok"])
            self.assertEqual(res_up["snapshot"]["revision"], 2)
            self.assertEqual(set(res_up["changed"]), {"readiness.probe_interval_fast_s", "connect.settle_window_s", "client.mcp_timeout_s"})
            self.assertEqual(len(events), 1)
            self.assertTrue(store.path.is_file())
            # Only non-default overrides persisted, zero secrets
            raw_disk = store.path.read_text(encoding="utf-8")
            self.assertEqual(scan_text_for_secrets(raw_disk), [])
            disk_obj = json.loads(raw_disk)
            self.assertEqual(set(disk_obj["overrides"].keys()), {"readiness.probe_interval_fast_s", "connect.settle_window_s", "client.mcp_timeout_s"})

            # External JSON hot reload picks up valid edits
            disk_obj["overrides"]["connect.settle_window_s"] = 15.0
            store.path.write_text(json.dumps(disk_obj, indent=2) + "\n", encoding="utf-8")
            rl_ok = store.reload_if_changed(force=True)
            self.assertTrue(rl_ok["reloaded"])
            self.assertEqual(store.get("connect.settle_window_s"), 15.0)
            self.assertEqual(rl_ok["snapshot"]["last_reload_error"], "")

            # Malformed external JSON preserves last known-good values and records last_reload_error
            store.path.write_text("{broken json", encoding="utf-8")
            rl_bad = store.reload_if_changed(force=True)
            self.assertFalse(rl_bad["reloaded"])
            self.assertTrue(bool(rl_bad["snapshot"]["last_reload_error"]))
            self.assertEqual(store.get("connect.settle_window_s"), 15.0)

            # Partial reset + full reset
            res_r1 = store.reset(keys=["connect.settle_window_s"])
            self.assertEqual(res_r1["snapshot"]["values"]["connect.settle_window_s"], TUNING_DEFAULTS["connect.settle_window_s"])
            self.assertEqual(res_r1["snapshot"]["values"]["client.mcp_timeout_s"], 45.0)
            res_rall = store.reset()
            self.assertEqual(res_rall["snapshot"]["overrides"], {})
            self.assertEqual(res_rall["snapshot"]["values"], TUNING_DEFAULTS)

    def test_m22_api_hub_trust_lattice_ablation_aggregation_and_broadcast(self) -> None:
        hub = ApiHub()
        applied_log: list[str] = []

        hub.register_node(
            node_id="ingress.cloudflared",
            module_id="M06",
            kind="ingress",
            title_zh="CF",
            title_en="CF",
            tls_tier="provider_edge",
            subscribed_tuning_groups=("proxy",),
            actions={
                "apply_tuning": lambda values: applied_log.append("cf"),
                "inband_delivery_stats": lambda: {
                    "delivered_line_epoch": 7,
                    "delivered_target_line": "ssh_backup",
                    "deliveries_count": 3,
                },
            },
        )
        hub.register_node(
            node_id="ingress.ssh_backup",
            module_id="M07",
            kind="ingress",
            title_zh="SSH",
            title_en="SSH",
            tls_tier="untrusted_relay",
            subscribed_tuning_groups=("ssh_backup",),
            actions={
                "apply_tuning": lambda values: applied_log.append("ssh"),
                "active_endpoints": lambda: [
                    {"url": "https://s0.pinggy-free.link", "key": "sshtok_hub_demo_00001", "slot_id": "slot_0"}
                ],
                "line_epoch": lambda: 7,
                "inband_delivery_stats": lambda: {
                    "delivered_line_epoch": 5,
                    "delivered_target_line": "ssh_backup",
                    "deliveries_count": 2,
                },
            },
        )

        # Downward edge allowed: provider_edge -> untrusted_relay
        hub.register_edge(
            edge_id="e_cf_to_ssh",
            source="ingress.cloudflared",
            target="ingress.ssh_backup",
            contract="downward_standby_renew",
            relation="downward_renew",
            trust_direction="downward",
        )
        # Upward reverse edge MUST be rejected by trust lattice!
        with self.assertRaises(ValueError):
            hub.register_edge(
                edge_id="e_evil_upward",
                source="ingress.ssh_backup",
                target="ingress.cloudflared",
                contract="downward_standby_renew",
                relation="downward_renew",
                trust_direction="downward",
            )

        # Downward standby resolve works for provider_edge, returns None for invalid tier
        p = hub.resolve_downward_standby_renew("cloudflared", "provider_edge")
        self.assertIsNotNone(p)
        self.assertEqual(p["line_epoch"], 7)
        self.assertEqual(p["endpoints"][0]["key"], "sshtok_hub_demo_00001")

        # Cross-line delivery aggregation
        agg = hub.aggregate_inband_delivery("ssh_backup")
        self.assertEqual(agg["delivered_line_epoch"], 7)
        self.assertEqual(agg["deliveries_count"], 5)

        # Group-scoped tuning broadcast
        b_res = hub.broadcast_tuning(["ssh_backup.overlap_grace_s"], {"ssh_backup.overlap_grace_s": 60.0})
        self.assertEqual(b_res["applied_nodes"], ["ingress.ssh_backup"])
        self.assertEqual(applied_log, ["ssh"])

        # Topology snapshot schema & call_counts
        topo = hub.topology(hub_version="1.3.0")
        self.assertTrue(topo["ok"])
        self.assertEqual(topo["schema"], "api-hub-topology/v1")
        self.assertEqual(topo["stats"]["node_count"], 2)
        self.assertEqual(topo["stats"]["edge_count"], 1)
        self.assertGreater(topo["stats"]["total_calls"], 0)

        # Physical ablation: unregister ssh_backup -> resolve returns None cleanly without error
        self.assertTrue(hub.unregister_node("ingress.ssh_backup"))
        self.assertIsNone(hub.resolve_downward_standby_renew("cloudflared", "provider_edge"))
        self.assertEqual(hub.topology()["stats"]["edge_count"], 0)

    def test_control_plane_tuning_topology_endpoints_live_propagation_and_public_403(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=0, upstream_url="http://127.0.0.1:19961")
            rt.register_station_auto()
            cp = ControlPlaneServer(rt, bind_port=0)
            cport = cp.start()
            auth_h = {"X-Core-Token": rt.session_token, "Content-Type": "application/json"}
            try:
                # 1) Unauthenticated GET /api/tuning & /api/topology MUST return 401
                for ep_path in ("/api/tuning", "/api/topology"):
                    c0 = http.client.HTTPConnection("127.0.0.1", cport, timeout=5)
                    c0.request("GET", ep_path)
                    r0 = c0.getresponse()
                    r0.read()
                    c0.close()
                    self.assertEqual(r0.status, 401)

                # 2) Authenticated GET /api/tuning & GET /api/topology
                c = http.client.HTTPConnection("127.0.0.1", cport, timeout=5)
                c.request("GET", "/api/tuning", headers=auth_h)
                r_get = c.getresponse()
                d_get = json.loads(r_get.read().decode("utf-8"))
                self.assertEqual(r_get.status, 200)
                self.assertEqual(len(d_get["schema"]), 41)

                c.request("GET", "/api/topology", headers=auth_h)
                r_topo = c.getresponse()
                raw_topo = r_topo.read().decode("utf-8")
                d_topo = json.loads(raw_topo)
                self.assertEqual(r_topo.status, 200)
                self.assertEqual(d_topo["schema"], "api-hub-topology/v1")
                self.assertGreaterEqual(d_topo["stats"]["node_count"], 5)
                self.assertEqual(scan_text_for_secrets(raw_topo), [])

                # 3) PATCH /api/tuning propagates live across runtime, prober, proxy, ssh_backup, builtin_mcp, and prompt!
                patch_body = json.dumps(
                    {
                        "values": {
                            "connect.settle_window_s": 9.0,
                            "readiness.probe_interval_fast_s": 6.0,
                            "proxy.upstream_timeout_s": 75.0,
                            "proxy.upload_max_body_mib": 16.0,
                            "ssh_backup.overlap_grace_s": 60.0,
                            "station.idempotency_ttl_s": 180.0,
                            "client.mcp_timeout_s": 42.0,
                            "client.user_agent": "Mozilla/5.0 (compatible; Google-Agent/1.3)",
                            "ui.agent_entry_popup_enabled": False,
                            "ui.agent_entry_popup_cooldown_s": 120.0,
                            "ui.agent_entry_popup_duration_s": 15.0,
                        }
                    }
                ).encode("utf-8")
                c.request("PATCH", "/api/tuning", body=patch_body, headers=auth_h)
                r_patch = c.getresponse()
                d_patch = json.loads(r_patch.read().decode("utf-8"))
                self.assertEqual(r_patch.status, 200)
                self.assertTrue(d_patch["ok"])
                self.assertEqual(rt.settle_window_s, 9.0)
                self.assertEqual(rt.lines["cloudflared"].prober.interval_s, 6.0)
                self.assertEqual(rt.lines["cloudflared"].proxy.upstream_timeout_s, 75.0)
                self.assertEqual(rt.lines["ssh_backup"].runner.config.overlap_grace_s, 60.0)
                self.assertEqual(rt._builtin_mcp.idem_ttl_s, 180.0)
                self.assertEqual(rt._builtin_mcp.file_transfer.max_chunk_bytes, 16 * 1024 * 1024 - 65536)
                ap = rt.agent_presence_snapshot()
                self.assertFalse(ap["popup_enabled"])
                self.assertEqual(ap["popup_cooldown_s"], 120.0)
                self.assertEqual(ap["popup_duration_s"], 15.0)

                # Post-auth skill_doc reflects client.* tuning cleanly in BOTH ZH & EN and compiles with 0 errors
                for lang_c in ("zh", "en"):
                    pr = rt.build_skill_doc(lang=lang_c)
                    m = re.search(r"```python\s*\n([\s\S]*?)\n```", pr)
                    self.assertIsNotNone(m)
                    code = m.group(1)
                    compile(code, f"<v130_tuned_{lang_c}>", "exec")
                    self.assertIn('"mcp_timeout_s": 42.0', code)
                    self.assertIn("Google-Agent/1.3", code)

                # 4) Invalid PATCH returns 400 cleanly
                c.request("PATCH", "/api/tuning", body=b'{"values":{"readiness.hysteresis_k_ok":true}}', headers=auth_h)
                r_400 = c.getresponse()
                r_400.read()
                self.assertEqual(r_400.status, 400)

                # 5) POST /api/tuning/reload and POST /api/tuning/reset
                c.request("POST", "/api/tuning/reload", body=b"{}", headers=auth_h)
                r_rl = c.getresponse()
                self.assertEqual(r_rl.status, 200)
                r_rl.read()

                c.request("POST", "/api/tuning/reset", body=b"{}", headers=auth_h)
                r_rst = c.getresponse()
                d_rst = json.loads(r_rst.read().decode("utf-8"))
                self.assertEqual(r_rst.status, 200)
                self.assertEqual(d_rst["snapshot"]["overrides"], {})
                self.assertEqual(rt.settle_window_s, 12.0)
                c.close()

                # 6) Public IsolatedProxyListener MUST hard-deny /api/tuning and /api/topology with 403!
                ep = EpochVector()
                bus = HandshakeBus(epochs=ep)
                proxy = IsolatedProxyListener(
                    profile=LineTrustProfile("cloudflared", "provider_edge", require_scoped_token=False),
                    bus=bus,
                )
                pport = proxy.start()
                try:
                    for admin_p in ("/api/tuning", "/api/tuning/reset", "/api/topology", "/api/agent-log", "/api/agent-log/clear"):
                        cpub = http.client.HTTPConnection("127.0.0.1", pport, timeout=5)
                        cpub.request("GET", admin_p)
                        rpub = cpub.getresponse()
                        rpub.read()
                        cpub.close()
                        self.assertEqual(rpub.status, 403, f"Public proxy MUST return 403 for {admin_p}")
                finally:
                    proxy.stop()
            finally:
                cp.stop()
                rt.stop_all()

    def test_build_installer_allowlist_and_forbidden_names_v130(self) -> None:
        ps1_text = (ROOT_DIR / "build_installer.ps1").read_text(encoding="utf-8")
        self.assertIn(r"'core\tuning.py'", ps1_text)
        self.assertIn(r"'core\api_hub.py'", ps1_text)
        self.assertIn(r"'station\gpc_client.py'", ps1_text)
        self.assertIn("'runtime_tuning.json'", ps1_text)
        self.assertIn("'agent_access_log.json'", ps1_text)
        self.assertIn("'cli_session.token'", ps1_text)

    def test_headless_serve_ui_false_and_cli_subcommands_e2e(self) -> None:
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # 1) Offline CLI tuning get / set / reset works with zero daemon running
            p_get0 = subprocess.run(
                [sys.executable, str(ROOT_DIR / "run_core.py"), "tuning", "get", "--data-dir", td, "--json"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_get0.returncode, 0, p_get0.stderr)
            d_get0 = json.loads(p_get0.stdout)
            self.assertEqual(len(d_get0["schema"]), 41)

            p_set0 = subprocess.run(
                [
                    sys.executable,
                    str(ROOT_DIR / "run_core.py"),
                    "tuning",
                    "set",
                    "connect.settle_window_s=7.5",
                    "--data-dir",
                    td,
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_set0.returncode, 0, p_set0.stderr)
            d_set0 = json.loads(p_set0.stdout)
            self.assertEqual(d_set0["snapshot"]["values"]["connect.settle_window_s"], 7.5)

            p_rst0 = subprocess.run(
                [sys.executable, str(ROOT_DIR / "run_core.py"), "tuning", "reset", "--data-dir", td, "--json"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_rst0.returncode, 0, p_rst0.stderr)
            self.assertEqual(json.loads(p_rst0.stdout)["snapshot"]["values"]["connect.settle_window_s"], 12.0)

            # 2) Headless ControlPlaneServer(serve_ui=False): GET / -> pure API JSON, /ui/app.js -> 404,
            #    while /api/overview, /api/tuning, /api/topology & online CLI subcommands all return 200!
            rt = CoreRuntime(state_dir=td_p, control_port=0, upstream_url="http://127.0.0.1:19955")
            rt.register_station_auto()
            cp = ControlPlaneServer(rt, bind_port=0, serve_ui=False)
            cport = cp.start()
            # Persist runtime.json + state/cli_session.token so CLI subcommands auto-discover cleanly
            state_dir = td_p / "state"
            state_dir.mkdir(parents=True, exist_ok=True)
            (state_dir / "cli_session.token").write_text(rt.session_token, encoding="utf-8")
            (state_dir / "runtime.json").write_text(
                json.dumps({"pid": 0, "control_port": cport, "port": cport}),
                encoding="utf-8",
            )
            try:
                c = http.client.HTTPConnection("127.0.0.1", cport, timeout=5)
                c.request("GET", "/")
                r_root = c.getresponse()
                d_root = json.loads(r_root.read().decode("utf-8"))
                self.assertEqual(r_root.status, 200)
                self.assertTrue(d_root["ok"])
                self.assertFalse(d_root["ui_enabled"])
                self.assertIn("/api/tuning", d_root["api_endpoints"])

                c.request("GET", "/ui/app.js")
                r_js = c.getresponse()
                d_js = json.loads(r_js.read().decode("utf-8"))
                self.assertEqual(r_js.status, 404)
                self.assertEqual(d_js["error"], "ui_disabled_or_absent")
                c.close()

                # Online CLI subcommands: status, topology, tuning set/get/reset, disconnect
                for sub_args, check_key in (
                    (["status", "--data-dir", td, "--port", str(cport), "--json"], "ui_enabled"),
                    (["topology", "--data-dir", td, "--port", str(cport), "--json"], "nodes"),
                    (["tuning", "set", "connect.settle_window_s=6.0", "--data-dir", td, "--port", str(cport), "--json"], "changed"),
                    (["tuning", "get", "--data-dir", td, "--port", str(cport), "--json"], "values"),
                    (["tuning", "reset", "--data-dir", td, "--port", str(cport), "--json"], "snapshot"),
                    (["disconnect", "--data-dir", td, "--port", str(cport), "--json"], "ok"),
                ):
                    p_cli = subprocess.run(
                        [sys.executable, str(ROOT_DIR / "run_core.py"), *sub_args],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(p_cli.returncode, 0, f"{sub_args} failed: {p_cli.stderr}")
                    out_obj = json.loads(p_cli.stdout)
                    self.assertIn(check_key, out_obj)
                    self.assertEqual(scan_text_for_secrets(p_cli.stdout), [])
            finally:
                cp.stop()
                rt.stop_all()


if __name__ == "__main__":
    unittest.main()
