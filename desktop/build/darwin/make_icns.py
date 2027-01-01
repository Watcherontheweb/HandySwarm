#!/usr/bin/env python3
"""Write a multi-resolution icon.icns from the HandySwarm icon geometry.

The source icon (desktop/icon.svg) is a rounded square with three diagonal
strokes. It is redrawn at each size so every entry is crisp. Entries are PNG.
"""
import struct
import sys
from io import BytesIO

from PIL import Image, ImageDraw

# (icns type, pixel size)
ENTRIES = [
    (b"ic11", 32),
    (b"ic12", 64),
    (b"ic07", 128),
    (b"ic08", 256),
    (b"ic13", 256),
    (b"ic09", 512),
    (b"ic14", 512),
    (b"ic10", 1024),
]


def render(size: int) -> bytes:
    scale = 8
    big = size * scale
    img = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    u = big / 64.0
    d.rounded_rectangle([2 * u, 2 * u, 62 * u, 62 * u], radius=12 * u, fill=(0x26, 0x46, 0x6E, 255))
    stroke = (0xF5, 0xF0, 0xE1, 255)
    w = max(1, int(round(4 * u)))
    for (x1, y1), (x2, y2) in [((18, 32), (32, 18)), ((18, 46), (46, 18)), ((32, 46), (46, 32))]:
        d.line([x1 * u, y1 * u, x2 * u, y2 * u], fill=stroke, width=w)
        r = w / 2
        for x, y in ((x1 * u, y1 * u), (x2 * u, y2 * u)):
            d.ellipse([x - r, y - r, x + r, y + r], fill=stroke)
    img = img.resize((size, size), Image.LANCZOS)
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def main() -> None:
    out = sys.argv[1]
    chunks = []
    for kind, size in ENTRIES:
        png = render(size)
        chunks.append(kind + struct.pack(">I", 8 + len(png)) + png)
    body = b"".join(chunks)
    with open(out, "wb") as f:
        f.write(b"icns" + struct.pack(">I", 8 + len(body)) + body)
    print("wrote", out, "with", len(ENTRIES), "sizes")


if __name__ == "__main__":
    main()
