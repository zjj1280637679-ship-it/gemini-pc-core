"""Tests for Desktop Software Carrier metrics (C1-C6): 7-frame HiDPI ICO, favicon/manifest,
installer SHA-256 verification, and zero-secret packaging hygiene.
"""

from __future__ import annotations

import http.client
import json
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

from server import ControlPlaneServer, CoreRuntime

ROOT = Path(__file__).resolve().parent.parent


class TestDesktopCarrier(unittest.TestCase):
    def test_c2_seven_frame_hidpi_ico_and_app_identity_endpoints(self) -> None:
        ico = (ROOT / "assets" / "gemini_pc_core.ico").read_bytes()
        reserved, typ, count = struct.unpack("<HHH", ico[:6])
        self.assertEqual((reserved, typ, count), (0, 1, 7))
        widths = []
        for i in range(count):
            w, h, _, _, _, _, size, offset = struct.unpack("<BBBBHHII", ico[6 + i * 16 : 6 + (i + 1) * 16])
            actual_w = 256 if w == 0 else w
            widths.append(actual_w)
            self.assertEqual(ico[offset : offset + 4], b"\x89PNG")
            self.assertGreater(size, 64)
        self.assertEqual(widths, [16, 24, 32, 48, 64, 128, 256])

        with tempfile.TemporaryDirectory() as td:
            rt = CoreRuntime(state_dir=td, control_port=0)
            srv = ControlPlaneServer(rt, bind_port=0)
            port = srv.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                for path, expect_ct in (("/favicon.svg", "image/svg+xml"), ("/icon.png", "image/png"), ("/manifest.json", "application/json")):
                    conn.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
                    r = conn.getresponse()
                    b = r.read()
                    self.assertEqual(r.status, 200, path)
                    self.assertIn(expect_ct, r.getheader("Content-Type") or "")
                    self.assertGreater(len(b), 50)
                conn.close()
            finally:
                srv.stop()
                rt.stop_all()

    def test_c1_dist_installers_present_verified_and_zero_secrets(self) -> None:
        dist = ROOT / "dist"
        zip_p = dist / "GeminiPCCore_Installer.zip"
        exe_p = dist / "GeminiPCCore_Setup.exe"
        ps1_p = dist / "Install_GeminiPCCore.ps1"
        if not zip_p.is_file():
            self.skipTest("dist artifacts not built yet")

        with zipfile.ZipFile(zip_p, "r") as zf:
            names = set(zf.namelist())
            self.assertIn("dist_manifest.json", names)
            self.assertIn("install.ps1", names)
            self.assertIn("app/assets/gemini_pc_core.ico", names)
            manifest = json.loads(zf.read("dist_manifest.json").decode("utf-8"))
            self.assertEqual(manifest["forbidden_count"], 0)
            for forbidden in ("runtime.json", "core.lock", "config.json", ".env", "secret.txt"):
                self.assertFalse(any(n.lower().endswith(forbidden) for n in names), f"Leaked {forbidden}")

        if exe_p.is_file():
            r_exe = subprocess.run([str(exe_p), "-VerifyOnly", "-Quiet"], capture_output=True, text=True)
            self.assertEqual(r_exe.returncode, 0, r_exe.stderr)
        if ps1_p.is_file():
            r_ps = subprocess.run(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1_p), "-VerifyOnly"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_ps.returncode, 0, r_ps.stderr)
            self.assertIn("VERIFY_OK", r_ps.stdout)


if __name__ == "__main__":
    unittest.main()
