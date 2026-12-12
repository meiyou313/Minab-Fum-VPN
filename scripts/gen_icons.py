#!/usr/bin/env python3
"""Generate Minab Fum VPN icons (PNG + ICO) with the Python stdlib only.

Icons are generated in CI instead of committed as binaries, so the repo
stays text-only and the artwork is reproducible. Design: dark Orbit
canvas (#04070B), mint ring (#4FE3C1) and a shield silhouette, matching
the Android home dial. This is a placeholder mark until final branding.
"""
import math
import os
import struct
import zlib

OUT = os.path.join(os.path.dirname(__file__), "..", "src-tauri", "icons")

CANVAS = (4, 7, 11, 255)
SURFACE = (11, 17, 22, 255)
MINT = (79, 227, 193, 255)
GREEN = (92, 230, 143, 255)
TRANSPARENT = (0, 0, 0, 0)


def pixel(x, y, size):
    cx = cy = size / 2
    dx, dy = x - cx, y - cy
    r = math.hypot(dx, dy)
    # Rounded-square background
    half = size * 0.5
    corner = size * 0.22
    qx = max(abs(dx) - (half - corner), 0)
    qy = max(abs(dy) - (half - corner), 0)
    if math.hypot(qx, qy) > corner:
        return TRANSPARENT
    color = SURFACE if r < size * 0.46 else CANVAS
    # Orbit ring
    ring_r = size * 0.34
    if abs(r - ring_r) < size * 0.022:
        color = MINT
    # Shield: width narrows toward the bottom point
    sx = dx / (size * 0.20)
    sy = dy / (size * 0.24)
    if -1 < sy < 1:
        width = 1 - 0.55 * max(sy, 0) ** 2
        top = -0.85 + 0.25 * abs(sx)
        if abs(sx) < width and sy > top:
            color = GREEN if abs(sx) < width - 0.18 and sy > top + 0.16 else MINT
    return color


def png_bytes(size):
    raw = bytearray()
    for y in range(size):
        raw.append(0)  # filter: none
        for x in range(size):
            raw.extend(pixel(x, y, size))

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + chunk(b"IEND", b"")
    )


def ico_bytes(sizes):
    images = [(s, png_bytes(s)) for s in sizes]
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries = b""
    body = b""
    for size, data in images:
        entries += struct.pack(
            "<BBBBHHII",
            0 if size >= 256 else size,
            0 if size >= 256 else size,
            0,
            0,
            1,
            32,
            len(data),
            offset,
        )
        body += data
        offset += len(data)
    return header + entries + body


def main():
    os.makedirs(OUT, exist_ok=True)
    for name, size in [("32x32.png", 32), ("128x128.png", 128), ("128x128@2x.png", 256), ("icon.png", 512)]:
        with open(os.path.join(OUT, name), "wb") as f:
            f.write(png_bytes(size))
        print("wrote", name)
    with open(os.path.join(OUT, "icon.ico"), "wb") as f:
        f.write(ico_bytes([16, 32, 48, 64, 128, 256]))
    print("wrote icon.ico")


if __name__ == "__main__":
    main()
