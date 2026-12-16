#!/usr/bin/env python3
"""Generate a 1024x1024 RGBA PNG app icon for NetLens using pure Python stdlib."""

import math
import os
import struct
import zlib

SIZE = 1024


def clamp(v: float, lo: float = 0.0, hi: float = 255.0) -> int:
    return int(max(lo, min(hi, round(v))))


def smoothstep(edge0: float, edge1: float, x: float) -> float:
    t = max(0.0, min(1.0, (x - edge0) / (edge1 - edge0)))
    return t * t * (3.0 - 2.0 * t)


def squircle_sdf(x: float, y: float, half: float, radius: float) -> float:
    # Approximate macOS continuous superellipse/rounded rect SDF
    ax = abs(x) - (half - radius)
    ay = abs(y) - (half - radius)
    ox = max(ax, 0.0)
    oy = max(ay, 0.0)
    return math.hypot(ox, oy) + min(max(ax, ay), 0.0) - radius


def render_icon() -> bytes:
    cx = SIZE / 2.0
    cy = SIZE / 2.0
    half = 446.0
    corner = 104.0

    # Radar/Wi-Fi origin slightly lower than center
    wc_y = 670.0
    arc_radii = [165.0, 275.0, 385.0]
    arc_half_width = 24.0
    arc_max_angle = math.radians(46.0)

    raw = bytearray()
    for y in range(SIZE):
        raw.append(0)  # PNG filter type 0
        dy_center = y - cy
        dy_w = y - wc_y
        for x in range(SIZE):
            dx_center = x - cx
            d_box = squircle_sdf(dx_center, dy_center, half, corner)
            if d_box > 1.5:
                raw.extend((0, 0, 0, 0))
                continue

            alpha_box = 1.0 - smoothstep(-1.2, 1.2, d_box)

            # Background gradient: deep midnight navy -> rich indigo -> subtle teal glow
            nx = x / SIZE
            ny = y / SIZE
            r = 14 + 26 * (1.0 - ny) + 18 * nx
            g = 22 + 34 * (1.0 - ny) + 28 * nx
            b = 48 + 76 * (1.0 - ny) + 46 * (1.0 - nx)

            # Subtle radial glow behind signal arcs
            dist_glow = math.hypot(x - cx, y - (cy - 10.0))
            glow = math.exp(-(dist_glow * dist_glow) / (2.0 * 240.0 * 240.0))
            r += 24 * glow
            g += 62 * glow
            b += 110 * glow

            # Inner subtle rim highlight
            if -6.0 < d_box <= 1.2:
                rim = smoothstep(-6.0, -1.5, d_box) * (1.0 - smoothstep(-0.5, 1.2, d_box))
                r += 45 * rim
                g += 65 * rim
                b += 110 * rim

            # Wi-Fi / Signal arcs (upward sector)
            dx_w = x - cx
            dist_w = math.hypot(dx_w, dy_w)
            ang = math.atan2(abs(dx_w), -dy_w) if dy_w < 0 else math.pi

            # Center emitter dot
            dot_d = dist_w - 44.0
            if dot_d < 1.5:
                dot_cov = 1.0 - smoothstep(-1.5, 1.5, dot_d)
                # Cyan-emerald core dot
                r = r * (1.0 - dot_cov) + 74.0 * dot_cov
                g = g * (1.0 - dot_cov) + 235.0 * dot_cov
                b = b * (1.0 - dot_cov) + 190.0 * dot_cov

            # Signal arcs
            for idx, rad in enumerate(arc_radii):
                radial_d = abs(dist_w - rad) - arc_half_width
                ang_d = (ang - arc_max_angle) * dist_w
                sdf_arc = max(radial_d, ang_d)
                if sdf_arc < 2.0:
                    cov = 1.0 - smoothstep(-1.5, 1.5, sdf_arc)
                    # Gradient from emerald-cyan (inner) to sky-indigo-white (outer)
                    t = idx / 2.0
                    ar = 96.0 + 130.0 * t
                    ag = 238.0 - 16.0 * t
                    ab = 212.0 + 40.0 * t
                    r = r * (1.0 - cov) + ar * cov
                    g = g * (1.0 - cov) + ag * cov
                    b = b * (1.0 - cov) + ab * cov

            # Subtle diagnostic lens ring around center
            ring_d = abs(dist_glow - 340.0) - 2.0
            if ring_d < 1.5 and dy_w > 60:
                rcov = (1.0 - smoothstep(-1.5, 1.5, ring_d)) * 0.18
                r = r * (1.0 - rcov) + 140.0 * rcov
                g = g * (1.0 - rcov) + 210.0 * rcov
                b = b * (1.0 - rcov) + 255.0 * rcov

            raw.extend((clamp(r), clamp(g), clamp(b), clamp(255.0 * alpha_box)))

    return bytes(raw)


def write_png(path: str, width: int, height: int, raw: bytes) -> None:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(raw, level=6)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(png)


if __name__ == "__main__":
    out_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "resources", "icon.png")
    pixels = render_icon()
    write_png(out_path, SIZE, SIZE, pixels)
    print(f"Generated {out_path} ({os.path.getsize(out_path)} bytes)")
