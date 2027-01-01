#!/usr/bin/env python3
"""Render the HandySwarm logo (frontend/public/handyswarm-icon.svg) into app icons.

Writes:
  desktop/assets/icon.png                 256 px, embedded as the window/tray icon
  desktop/build/windows/handyswarm.ico    16, 24, 32, 48, 64, 128, 256 px
  desktop/build/linux/icons/<n>.png       16 .. 512 px for the Linux icon theme

The logo is white artwork on a black square. The icon keeps that look on a
black tile with rounded corners, so the corners outside the tile are
transparent. At 16 and 24 px the artwork is drawn slightly bolder so the
hand and bees stay legible.

Needs headless Chromium (or Chrome) to rasterize the SVG, plus Pillow.
Set CHROME=/path/to/chrome to pick the browser.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

HERE = Path(__file__).resolve().parent
DESKTOP = HERE.parent
ROOT = DESKTOP.parent
SVG = ROOT / "frontend" / "public" / "handyswarm-icon.svg"

ICO_SIZES = [16, 24, 32, 48, 64, 128, 256]
LINUX_SIZES = [16, 24, 32, 48, 64, 128, 256, 512]
SMALL = {16, 24}
MASTER = 1024


def find_chrome() -> str:
    env = os.environ.get("CHROME")
    if env:
        return env
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome"):
        p = shutil.which(name)
        if p:
            return p
    cache = Path.home() / ".cache" / "ms-playwright"
    if cache.is_dir():
        for p in sorted(cache.glob("chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell")):
            return str(p)
    raise SystemExit("no Chromium/Chrome found to render the logo; set CHROME=")


def render_logo(tmp: Path) -> Image.Image:
    html = tmp / "logo.html"
    html.write_text(
        '<!doctype html><html><body style="margin:0;background:transparent">'
        f'<img src="{SVG.as_uri()}" style="width:{MASTER}px;height:{MASTER}px;display:block">'
        "</body></html>"
    )
    out = tmp / "logo.png"
    subprocess.run(
        [find_chrome(), "--headless", "--disable-gpu", "--hide-scrollbars",
         "--default-background-color=00000000", f"--window-size={MASTER},{MASTER}",
         f"--screenshot={out}", html.as_uri()],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    im = Image.open(out).convert("RGBA")
    if im.size != (MASTER, MASTER):
        raise SystemExit(f"unexpected render size {im.size}")
    return im


def tile(art: Image.Image, bold: bool) -> Image.Image:
    S = MASTER
    canvas = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, S - 1, S - 1], radius=int(S * 0.18), fill=255)
    canvas.paste(Image.new("RGBA", (S, S), (0, 0, 0, 255)), (0, 0), mask)
    cw, ch = art.size
    frac = 0.94 if bold else 0.86
    scale = (S * frac) / ch
    nw, nh = max(1, int(cw * scale)), max(1, int(ch * scale))
    a = art.resize((nw, nh), Image.LANCZOS)
    if bold:
        a = a.filter(ImageFilter.MaxFilter(9)).point(lambda v: int(255 * (v / 255) ** 0.7))
    canvas.paste(Image.new("RGBA", (nw, nh), (255, 255, 255, 255)), ((S - nw) // 2, (S - nh) // 2), a)
    return canvas


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        logo = render_logo(Path(td)).convert("L")
    bbox = logo.point(lambda v: 255 if v > 40 else 0).getbbox()
    art = logo.crop(bbox)
    normal = tile(art, bold=False)
    bold = tile(art, bold=True)

    def at(size: int) -> Image.Image:
        return (bold if size in SMALL else normal).resize((size, size), Image.LANCZOS)

    png256 = DESKTOP / "assets" / "icon.png"
    at(256).save(png256)
    print("wrote", png256)

    frames = {s: at(s) for s in ICO_SIZES}
    ico = DESKTOP / "build" / "windows" / "handyswarm.ico"
    frames[256].save(ico, format="ICO", sizes=[(s, s) for s in ICO_SIZES],
                     append_images=[frames[s] for s in ICO_SIZES if s != 256])
    print("wrote", ico)

    linux = DESKTOP / "build" / "linux" / "icons"
    linux.mkdir(parents=True, exist_ok=True)
    for s in LINUX_SIZES:
        at(s).save(linux / f"{s}.png")
    print("wrote", linux)


if __name__ == "__main__":
    main()

