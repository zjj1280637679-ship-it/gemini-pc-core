"""Zero-dependency 7-frame HiDPI icon generator for Gemini PC Core.

Generates crisp warm-parchment & terracotta editorial emblem assets:
- assets/gemini_pc_core.svg  (vector favicon / brand source)
- assets/gemini_pc_core.png  (256x256 supersampled PNG)
- assets/gemini_pc_core.ico  (7-frame HiDPI ICO: 16, 24, 32, 48, 64, 128, 256 px)
"""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

ASSETS_DIR = Path(__file__).resolve().parent
SIZES = (16, 24, 32, 48, 64, 128, 256)

SVG_SOURCE = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#FFFDF8"/>
      <stop offset="100%" stop-color="#F5E8D0"/>
    </linearGradient>
    <linearGradient id="ring" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#E47B34"/>
      <stop offset="100%" stop-color="#C85819"/>
    </linearGradient>
  </defs>
  <rect x="12" y="12" width="232" height="232" rx="54" fill="url(#bg)" stroke="url(#ring)" stroke-width="14"/>
  <!-- Three-pillar core emblem: Ingress (left) = Handshake (bridge) = PC Control (right) -->
  <rect x="48" y="88" width="32" height="92" rx="10" fill="#24303C"/>
  <rect x="112" y="64" width="32" height="116" rx="10" fill="#D96B27"/>
  <rect x="176" y="88" width="32" height="92" rx="10" fill="#24303C"/>
  <rect x="66" y="124" width="124" height="18" rx="9" fill="#24303C"/>
  <circle cx="128" cy="133" r="14" fill="#FFFDF8" stroke="#D96B27" stroke-width="6"/>
  <!-- Verified green spark dot -->
  <circle cx="196" cy="60" r="18" fill="#2F6F4E" stroke="#FFFDF8" stroke-width="6"/>
</svg>
"""


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def _encode_rgba_png(w: int, h: int, rgba: bytes) -> bytes:
    stride = w * 4
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        raw.extend(rgba[y * stride : (y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def _sdf_rounded_rect(px: float, py: float, cx: float, cy: float, hw: float, hh: float, r: float) -> float:
    dx = abs(px - cx) - (hw - r)
    dy = abs(py - cy) - (hh - r)
    outside = math.hypot(max(dx, 0.0), max(dy, 0.0))
    inside = min(max(dx, dy), 0.0)
    return outside + inside - r


def _blend(dst: tuple[float, float, float, float], src: tuple[float, float, float, float]) -> tuple[float, float, float, float]:
    sr, sg, sb, sa = src
    dr, dg, db, da = dst
    oa = sa + da * (1.0 - sa)
    if oa <= 1e-6:
        return (0.0, 0.0, 0.0, 0.0)
    r = (sr * sa + dr * da * (1.0 - sa)) / oa
    g = (sg * sa + dg * da * (1.0 - sa)) / oa
    b = (sb * sa + db * da * (1.0 - sa)) / oa
    return (r, g, b, oa)


def _cov(dist: float, aa: float) -> float:
    if dist <= -aa:
        return 1.0
    if dist >= aa:
        return 0.0
    return 0.5 - dist / (2.0 * aa)


def render_icon_rgba(size: int) -> bytes:
    """Render supersampled RGBA bitmap of the 256x256 geometric emblem at exact target size."""
    out = bytearray(size * size * 4)
    scale = 256.0 / float(size)
    aa = max(1.1, 0.75 * scale)

    for y in range(size):
        py = (y + 0.5) * scale
        for x in range(size):
            px = (x + 0.5) * scale
            col = (0.0, 0.0, 0.0, 0.0)

            # 1. Outer warm parchment rounded square + terracotta border
            d_outer = _sdf_rounded_rect(px, py, 128.0, 128.0, 116.0, 116.0, 54.0)
            a_outer = _cov(d_outer, aa)
            if a_outer > 0.0:
                t = (px + py) / 512.0
                bg = (255.0 - 10.0 * t, 253.0 - 21.0 * t, 248.0 - 40.0 * t, a_outer)
                col = _blend(col, bg)

                # Border ring [116-14 .. 116]
                d_inner = _sdf_rounded_rect(px, py, 128.0, 128.0, 102.0, 102.0, 42.0)
                a_border = max(0.0, min(a_outer, 1.0 - _cov(d_inner, aa)))
                if a_border > 0.0:
                    ring_c = (228.0 - 28.0 * t, 123.0 - 35.0 * t, 52.0 - 27.0 * t, a_border)
                    col = _blend(col, ring_c)

            # 2. Three solid core pillars
            d_p1 = _sdf_rounded_rect(px, py, 64.0, 134.0, 16.0, 46.0, 10.0)
            d_p2 = _sdf_rounded_rect(px, py, 128.0, 122.0, 16.0, 58.0, 10.0)
            d_p3 = _sdf_rounded_rect(px, py, 192.0, 134.0, 16.0, 46.0, 10.0)
            d_bar = _sdf_rounded_rect(px, py, 128.0, 133.0, 62.0, 9.0, 9.0)

            a_slate = max(_cov(d_p1, aa), _cov(d_p3, aa))
            if a_slate > 0.0:
                col = _blend(col, (36.0, 48.0, 60.0, a_slate))

            a_p2 = _cov(d_p2, aa)
            if a_p2 > 0.0:
                col = _blend(col, (217.0, 107.0, 39.0, a_p2))

            a_bar = _cov(d_bar, aa)
            if a_bar > 0.0:
                col = _blend(col, (36.0, 48.0, 60.0, a_bar))

            # Center handshake hub circle
            d_hub_ring = math.hypot(px - 128.0, py - 133.0) - 17.0
            a_hr = _cov(d_hub_ring, aa)
            if a_hr > 0.0:
                col = _blend(col, (217.0, 107.0, 39.0, a_hr))
            d_hub_in = math.hypot(px - 128.0, py - 133.0) - 11.0
            a_hi = _cov(d_hub_in, aa)
            if a_hi > 0.0:
                col = _blend(col, (255.0, 253.0, 248.0, a_hi))

            # 3. Top-right sage green verified spark dot with cream halo
            d_sp_halo = math.hypot(px - 196.0, py - 60.0) - 22.0
            a_sh = _cov(d_sp_halo, aa)
            if a_sh > 0.0:
                col = _blend(col, (255.0, 253.0, 248.0, a_sh))
            d_sp = math.hypot(px - 196.0, py - 60.0) - 16.0
            a_sp = _cov(d_sp, aa)
            if a_sp > 0.0:
                col = _blend(col, (47.0, 111.0, 78.0, a_sp))

            idx = (y * size + x) * 4
            out[idx] = int(max(0, min(255, round(col[0]))))
            out[idx + 1] = int(max(0, min(255, round(col[1]))))
            out[idx + 2] = int(max(0, min(255, round(col[2]))))
            out[idx + 3] = int(max(0, min(255, round(col[3] * 255.0))))
    return bytes(out)


def build_ico(frames: list[tuple[int, bytes]]) -> bytes:
    """Pack multiple PNG frames into a standard Windows Vista+ HiDPI .ico file."""
    count = len(frames)
    header = struct.pack("<HHH", 0, 1, count)
    offset = 6 + 16 * count
    entries = bytearray()
    payload = bytearray()
    for sz, png_bytes in frames:
        w_byte = 0 if sz >= 256 else sz
        h_byte = 0 if sz >= 256 else sz
        entries.extend(struct.pack("<BBBBHHII", w_byte, h_byte, 0, 0, 1, 32, len(png_bytes), offset))
        payload.extend(png_bytes)
        offset += len(png_bytes)
    return header + bytes(entries) + bytes(payload)


def generate_all(output_dir: Path | None = None) -> dict[str, Path]:
    out = output_dir or ASSETS_DIR
    out.mkdir(parents=True, exist_ok=True)
    svg_path = out / "gemini_pc_core.svg"
    png_path = out / "gemini_pc_core.png"
    ico_path = out / "gemini_pc_core.ico"

    svg_path.write_text(SVG_SOURCE.strip() + "\n", encoding="utf-8")
    frames: list[tuple[int, bytes]] = []
    for sz in SIZES:
        png_bytes = _encode_rgba_png(sz, sz, render_icon_rgba(sz))
        frames.append((sz, png_bytes))
        if sz == 256:
            png_path.write_bytes(png_bytes)
    ico_path.write_bytes(build_ico(frames))
    return {"svg": svg_path, "png": png_path, "ico": ico_path}


if __name__ == "__main__":
    res = generate_all()
    for k, p in res.items():
        print(f"GENERATED {k}: {p} ({p.stat().st_size} bytes)")
