#!/usr/bin/env python3
"""Render poster/index.html to poster/androsec_poster_A1.pdf.

Reads poster/poster_config.json and writes it into the page before printing,
so the author line, supervisor, and co-authors can be changed without editing
the layout. Regenerates poster/assets/github_qr.svg for the configured GitHub
URL.

Renderer order:
  1. WeasyPrint (honours @page size 594mm x 841mm)
  2. Playwright, driving the system Chrome/Chromium if one is installed
  3. Headless Chrome DevTools printToPDF with an explicit A1 paper size

Usage (from the repository root or from poster/):
  python poster/build_poster.py
"""

from __future__ import annotations

import html
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

POSTER = Path(__file__).resolve().parent
INDEX = POSTER / "index.html"
CONFIG_PATH = POSTER / "poster_config.json"
ASSETS = POSTER / "assets"
QR_PATH = ASSETS / "github_qr.svg"
PDF_PATH = POSTER / "androsec_poster_A1.pdf"
GITHUB_DEFAULT = "https://github.com/MaybeKrom/androidsec-framework"

# ISO A1 portrait, in PDF points (1 pt = 1/72 in, 1 in = 25.4 mm).
A1_WIDTH_PT = 594 / 25.4 * 72
A1_HEIGHT_PT = 841 / 25.4 * 72


def load_config() -> dict:
    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    cfg.setdefault("college", "College of Computer and Information Sciences")
    cfg.setdefault("university", "King Saud University (KSU)")
    cfg.setdefault("author", "Abdulkarim Alshehri (MaybeKrom)")
    cfg.setdefault("supervisor", "")
    cfg.setdefault("co_authors", [])
    cfg.setdefault("github_url", GITHUB_DEFAULT)
    cfg.setdefault("qr_label", "Scan for GitHub Repository & Live Walkthrough")
    if not isinstance(cfg["co_authors"], list):
        raise SystemExit("poster_config.json: co_authors must be a list of strings")
    return cfg


def _esc(value) -> str:
    return html.escape(str(value), quote=False)


def meta_line(cfg: dict) -> str:
    parts = [
        f"{_esc(cfg['college'])} — {_esc(cfg['university'])}",
        f"Author: {_esc(cfg['author'])}",
    ]
    supervisor = str(cfg.get("supervisor") or "").strip()
    if supervisor:
        parts.append(f"Supervisor: {_esc(supervisor)}")
    authors = [str(name).strip() for name in cfg.get("co_authors") or [] if str(name).strip()]
    if authors:
        parts.append("Co-authors: " + ", ".join(_esc(name) for name in authors))
    return " | ".join(parts)


def write_qr(path: Path, url: str) -> None:
    """Quiet-zone SVG of filled rectangles. Decodes without a stroke-width quirk."""
    import segno

    qr = segno.make(url, error="h")
    matrix = qr.matrix
    modules = len(matrix)
    border = 4
    size = modules + border * 2
    rects: list[str] = []
    for y, row in enumerate(matrix):
        x = 0
        while x < modules:
            if row[x]:
                x2 = x + 1
                while x2 < modules and row[x2]:
                    x2 += 1
                rects.append(
                    f'<rect x="{x + border}" y="{y + border}" width="{x2 - x}" height="1"/>'
                )
                x = x2
            else:
                x += 1
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" '
        f'shape-rendering="crispEdges" role="img" '
        f'aria-label="QR code for {url}">'
        f'<rect width="{size}" height="{size}" fill="#ffffff"/>'
        f'<g fill="#0B1121">{"".join(rects)}</g></svg>\n'
    )
    path.write_text(svg, encoding="utf-8")


def _replace_once(html: str, start: str, end: str, replacement: str) -> str:
    a = html.find(start)
    b = html.find(end, a + len(start) if a >= 0 else 0)
    if a < 0 or b < 0:
        raise SystemExit(f"poster/index.html is missing the markers {start!r} … {end!r}")
    return html[:a] + replacement + html[b + len(end):]


def prepare_html(cfg: dict) -> str:
    html = INDEX.read_text(encoding="utf-8")
    payload = json.dumps(
        {k: v for k, v in cfg.items() if k != "_help"},
        indent=2,
        ensure_ascii=False,
    )
    # Keep _help out of the page, but the on-disk JSON file still has it.
    html = _replace_once(
        html,
        '<script type="application/json" id="poster-config">',
        "</script>",
        '<script type="application/json" id="poster-config">\n' + payload + "\n</script>",
    )
    html = _replace_once(html, '<p class="meta" id="meta-line">', "</p>", f'<p class="meta" id="meta-line">{meta_line(cfg)}</p>')
    label = str(cfg.get("qr_label") or "Scan for GitHub Repository & Live Walkthrough")
    html = _replace_once(
        html,
        '<p class="qr-label" id="qr-label">',
        "</p>",
        f'<p class="qr-label" id="qr-label">{_esc(label)}</p>',
    )
    url = str(cfg["github_url"])
    html = _replace_once(
        html,
        '<p class="qr-url" id="qr-url">',
        "</p>",
        f'<p class="qr-url" id="qr-url">{_esc(url)}</p>',
    )

    def enable(marker: str, src: str | None) -> None:
        nonlocal html
        if src:
            html = html.replace(f'class="frame is-missing" id="{marker}"', f'class="frame" id="{marker}"', 1)
            # Point the img at whichever file exists. The id's img is the next tag, so
            # replace the known default src that sits inside that frame.
        else:
            if f'id="{marker}"' in html and "is-missing" not in html.split(f'id="{marker}"', 1)[0][-80:]:
                html = html.replace(f'class="frame" id="{marker}"', f'class="frame is-missing" id="{marker}"', 1)

    ksu_png = ASSETS / "ksu_logo.png"
    ksu_svg = ASSETS / "ksu_logo.svg"
    if ksu_png.is_file():
        enable("ksu-slot", "assets/ksu_logo.png")
        html = html.replace('src="assets/ksu_logo.png"', 'src="assets/ksu_logo.png"', 1)
    elif ksu_svg.is_file():
        enable("ksu-slot", "assets/ksu_logo.svg")
        html = html.replace('src="assets/ksu_logo.png"', 'src="assets/ksu_logo.svg"', 1)
    else:
        enable("ksu-slot", None)

    if (ASSETS / "webui_screenshot.png").is_file():
        enable("shot-webui", "assets/webui_screenshot.png")
    else:
        enable("shot-webui", None)
    if (ASSETS / "exploit_pdf_showcase.png").is_file():
        enable("shot-exploit", "assets/exploit_pdf_showcase.png")
    else:
        enable("shot-exploit", None)
    return html


def render_weasy(html_path: Path, pdf_path: Path) -> None:
    from weasyprint import HTML

    HTML(filename=str(html_path), base_url=POSTER.as_uri() + "/").write_pdf(str(pdf_path))


def render_playwright(html_path: Path, pdf_path: Path) -> None:
    from playwright.sync_api import sync_playwright

    chrome = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    launch_kwargs = {"headless": True, "args": ["--no-sandbox", "--disable-gpu"]}
    with sync_playwright() as p:
        if chrome:
            browser = p.chromium.launch(executable_path=chrome, **launch_kwargs)
        else:
            browser = p.chromium.launch(**launch_kwargs)
        page = browser.new_page()
        page.goto(html_path.as_uri(), wait_until="load")
        page.pdf(
            path=str(pdf_path),
            width="594mm",
            height="841mm",
            print_background=True,
            prefer_css_page_size=True,
            margin={"top": "0mm", "right": "0mm", "bottom": "0mm", "left": "0mm"},
        )
        browser.close()


def render_chrome_cdp(html_path: Path, pdf_path: Path) -> None:
    """Playwright-free fallback: Chrome DevTools Page.printToPDF at A1."""
    import base64
    import urllib.request

    chrome = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    if not chrome:
        raise RuntimeError("google-chrome / chromium is not on PATH")
    with tempfile.TemporaryDirectory() as tmp:
        proc = subprocess.Popen(
            [
                chrome,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--remote-debugging-port=0",
                f"--user-data-dir={tmp}",
                "about:blank",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        port = None
        assert proc.stderr is not None
        for _ in range(80):
            line = proc.stderr.readline()
            if not line:
                break
            marker = "DevTools listening on "
            if marker in line:
                port = line.split(marker, 1)[1].strip().rsplit(":", 1)[-1].strip("/")
                break
        if not port:
            proc.kill()
            raise RuntimeError("Chrome did not open a DevTools port")
        try:
            version = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=5))
            ws = version["webSocketDebuggerUrl"]
            # Avoid a websocket dependency: use the HTTP PUT /json/new plus a tiny
            # websocket client implemented with the stdlib is painful. Shell out
            # to a one-shot Python websocket only if playwright is missing.
            import asyncio

            async def _print() -> None:
                import websockets  # type: ignore

                async with websockets.connect(ws, max_size=64 * 1024 * 1024) as sock:
                    async def call(method, params, msg_id):
                        await sock.send(json.dumps({"id": msg_id, "method": method, "params": params}))
                        while True:
                            raw = json.loads(await sock.recv())
                            if raw.get("id") == msg_id:
                                if "error" in raw:
                                    raise RuntimeError(raw["error"])
                                return raw.get("result") or {}

                    await call("Page.enable", {}, 1)
                    await call("Page.navigate", {"url": html_path.as_uri()}, 2)
                    # Give images and fonts a moment. The poster has no network fonts.
                    await call("Runtime.evaluate", {"expression": "document.fonts.ready", "awaitPromise": True}, 3)
                    result = await call(
                        "Page.printToPDF",
                        {
                            "paperWidth": 594 / 25.4,
                            "paperHeight": 841 / 25.4,
                            "marginTop": 0,
                            "marginBottom": 0,
                            "marginLeft": 0,
                            "marginRight": 0,
                            "printBackground": True,
                            "preferCSSPageSize": True,
                        },
                        4,
                    )
                    pdf_path.write_bytes(base64.b64decode(result["data"]))

            try:
                asyncio.run(_print())
            except ImportError:
                proc.kill()
                raise RuntimeError(
                    "Playwright and the websockets package are both missing, "
                    "so the Chrome fallback cannot print an A1 page."
                ) from None
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def render(html_path: Path, pdf_path: Path) -> str:
    try:
        render_weasy(html_path, pdf_path)
        return "weasyprint"
    except Exception as exc:
        weasy_error = exc
    try:
        render_playwright(html_path, pdf_path)
        return "playwright"
    except Exception as exc:
        playwright_error = exc
    try:
        render_chrome_cdp(html_path, pdf_path)
        return "chrome-cdp"
    except Exception as exc:
        raise SystemExit(
            "Could not render the poster.\n"
            f"WeasyPrint: {weasy_error}\n"
            f"Playwright: {playwright_error}\n"
            f"Chrome: {exc}"
        )


def verify(pdf_path: Path) -> None:
    from pypdf import PdfReader

    reader = PdfReader(str(pdf_path))
    if len(reader.pages) != 1:
        raise SystemExit(f"Expected 1 page, found {len(reader.pages)}")
    box = reader.pages[0].mediabox
    width = float(box.width)
    height = float(box.height)
    if abs(width - A1_WIDTH_PT) > 2 or abs(height - A1_HEIGHT_PT) > 2:
        raise SystemExit(
            f"Page size {width:.2f} x {height:.2f} pt is not A1 "
            f"({A1_WIDTH_PT:.2f} x {A1_HEIGHT_PT:.2f} pt, 594 x 841 mm)"
        )
    resources = reader.pages[0].get("/Resources") or {}
    xobjects = resources.get("/XObject") or {}
    images = []
    if xobjects:
        xobjects = xobjects.get_object()
        for name, obj in xobjects.items():
            ref = obj.get_object()
            if ref.get("/Subtype") == "/Image":
                images.append(str(name))
    if not images:
        raise SystemExit("No embedded image found (androsec logo should be on the page)")
    text = reader.pages[0].extract_text() or ""
    for needle in ("androsec", "Abdulkarim Alshehri", "MASVS", "MaybeKrom"):
        if needle not in text:
            raise SystemExit(f"PDF text is missing {needle!r}")
    mm_w = width / 72 * 25.4
    mm_h = height / 72 * 25.4
    print(f"pages=1 size={mm_w:.2f}mm x {mm_h:.2f}mm images={len(images)} bytes={pdf_path.stat().st_size}")


def main() -> None:
    cfg = load_config()
    ASSETS.mkdir(parents=True, exist_ok=True)
    write_qr(QR_PATH, str(cfg["github_url"]))
    html = prepare_html(cfg)
    render_path = POSTER / ".render.html"
    render_path.write_text(html, encoding="utf-8")
    try:
        engine = render(render_path, PDF_PATH)
    finally:
        render_path.unlink(missing_ok=True)
    print(f"renderer={engine}")
    verify(PDF_PATH)
    print(f"wrote {PDF_PATH}")


if __name__ == "__main__":
    main()
