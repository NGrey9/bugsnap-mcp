#!/usr/bin/env python3
"""
Playwright Chromium Subpath Audit for BugSnap MCP (`docs/`).

Mounts `docs/` at GitHub Pages subpath `/bugsnap-mcp/` on 127.0.0.1 and verifies:
  1. Static security hygiene: Strict CSP `connect-src 'none'`, 0 CDNs, 0 raw HTML sinks,
     0 inline on*/style=, 0 pro-pack/ or commercial Pro .zip leakage, and exact 2/2 live
     Polar.sh checkout links with rel="noopener noreferrer".
  2. All 4 HTML pages (`index.html`, `privacy.html`, `terms.html`, `refund.html`) render cleanly
     at Desktop (`1440x900`) and Mobile (`390x844`) with 0 console errors, 0 page errors,
     0 failed responses (>=400), 0 external requests, and 0px horizontal overflow.
  3. Exact 2/2 live Polar.sh USD checkout links (Indie $29 + Team $99) verify in the rendered DOM
     with target="_blank" and rel="noopener noreferrer", and all 3 interactive inspector presets +
     MCP JSON-RPC tab switching pass.
  4. Active XSS probe injected into `#bs-raw-input` triggers zero script execution
     (`window.__xss === undefined`, 0 dialogs).
"""

from __future__ import annotations

import http.server
import json
import os
import re
import socketserver
import struct
import threading
import urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = ROOT / "docs"
SUBPATH = "/bugsnap-mcp"

EXPECTED_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none';"
)

EXPECTED_POLAR_LINKS = {
    "https://buy.polar.sh/polar_cl_R7ydcgNGEYVaz7Nscma25HeWdJer3rkWaJkJS46xwpr",
    "https://buy.polar.sh/polar_cl_G49aQu90RoCFnpbTjUOqicAmTomKp1UQoyTC33DkfoQ",
}

VIEWPORTS = [
    ("desktop-1440x900", {"width": 1440, "height": 900}),
    ("mobile-390x844", {"width": 390, "height": 844}),
]

PAGES = ["index.html", "privacy.html", "terms.html", "refund.html"]


def _launch_browser(p):
    candidates = [
        {"headless": True},
        {"headless": True, "channel": "chrome"},
        {"headless": True, "channel": "msedge"},
    ]
    ms_pw = Path(os.environ.get("LOCALAPPDATA", "")) / "ms-playwright"
    if ms_pw.is_dir():
        for exe in sorted(ms_pw.glob("chromium-*/chrome-win*/chrome.exe"), reverse=True):
            candidates.append({"headless": True, "executable_path": str(exe)})
    for kwargs in candidates:
        try:
            return p.chromium.launch(**kwargs)
        except Exception:
            continue
    raise RuntimeError("No Chromium/Chrome/Edge executable available for Playwright")


class SubpathHandler(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path: str) -> str:
        clean = path.split("?", 1)[0].split("#", 1)[0]
        if clean == SUBPATH or clean == SUBPATH + "/":
            rel = "index.html"
        elif clean.startswith(SUBPATH + "/"):
            rel = clean[len(SUBPATH) + 1 :]
        else:
            return str(DOCS_DIR / "__subpath_violation_404__")
        return str((DOCS_DIR / rel).resolve())

    def log_message(self, format: str, *args) -> None:
        return


class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


def start_local_server():
    server = ReusableTCPServer(("127.0.0.1", 0), SubpathHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def run_static_security_audit() -> None:
    assert not (ROOT / "pro-pack").exists(), "Commercial pro-pack/ directory must not exist in public MIT repo"
    pro_zip_leaks = [
        p for p in ROOT.rglob("*.zip")
        if not any(part in {".git", "node_modules"} for part in p.parts)
        and p.relative_to(ROOT).as_posix() != "dist/bugsnap-mcp-v1.0.0.zip"
    ]
    assert len(pro_zip_leaks) == 0, f"Unexpected ZIP archive leaked into public MIT repo: {pro_zip_leaks}"

    forbidden_html_patterns = [
        (re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE), "inline on* handler"),
        (re.compile(r"\bstyle\s*=", re.IGNORECASE), "inline style="),
        (re.compile(r"https?://(?:cdn\.|unpkg\.|cdnjs\.|fonts\.googleapis|fonts\.gstatic)", re.IGNORECASE), "external CDN"),
    ]
    for page_name in PAGES:
        text = (DOCS_DIR / page_name).read_text(encoding="utf-8")
        assert EXPECTED_CSP in text, f"Missing exact Strict CSP in docs/{page_name}"
        for pat, label in forbidden_html_patterns:
            assert not pat.search(text), f"Forbidden {label} found in docs/{page_name}"

    app_js = (DOCS_DIR / "app.js").read_text(encoding="utf-8")
    for sink in [
        re.compile(r"\binn" + r"erHTML\b"),
        re.compile(r"\bout" + r"erHTML\b"),
        re.compile(r"\binsertAdj" + r"acentHTML\b"),
        re.compile(r"\bdocument\.wr" + r"ite\b"),
        re.compile(r"\bev" + r"al\s*\("),
        re.compile(r"\bnew\s+Fun" + r"ction\b"),
    ]:
        assert not sink.search(app_js), f"Forbidden DOM/code sink {sink.pattern} in docs/app.js"

    index_html = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    found_polar = set(re.findall(r"https://buy\.polar\.sh/[A-Za-z0-9_-]+", index_html))
    assert found_polar == EXPECTED_POLAR_LINKS, f"Expected exact 2 Polar.sh links, got {found_polar}"


def run_audit() -> dict:
    run_static_security_audit()
    server, port = start_local_server()
    base_url = f"http://127.0.0.1:{port}{SUBPATH}"
    summary: dict = {
        "subpathBaseUrl": base_url,
        "pagesChecked": [],
        "polarLinksVerified": 0,
        "presetsVerified": False,
        "xssProbePassed": False,
    }

    try:
        with sync_playwright() as p:
            browser = _launch_browser(p)
            try:
                for page_name in PAGES:
                    for vp_name, vp_size in VIEWPORTS:
                        context = browser.new_context(viewport=vp_size)
                        page = context.new_page()
                        console_errors: list[str] = []
                        page_errors: list[str] = []
                        failed_requests: list[str] = []
                        external_requests: list[str] = []
                        dialogs: list[str] = []

                        page.on(
                            "console",
                            lambda msg: console_errors.append(f"{msg.type}: {msg.text}")
                            if msg.type == "error"
                            else None,
                        )
                        page.on("pageerror", lambda err: page_errors.append(str(err)))
                        page.on("dialog", lambda dlg: (dialogs.append(dlg.message), dlg.dismiss()))
                        page.on(
                            "request",
                            lambda req: external_requests.append(req.url)
                            if not (
                                req.url.startswith(f"http://127.0.0.1:{port}/")
                                or req.url.startswith("data:")
                                or req.url.startswith("blob:")
                            )
                            else None,
                        )
                        page.on(
                            "response",
                            lambda resp: failed_requests.append(f"{resp.status} {resp.url}")
                            if resp.status >= 400
                            else None,
                        )

                        page.goto(f"{base_url}/{page_name}", wait_until="networkidle")
                        metrics = page.evaluate(
                            """() => {
                              const docEl = document.documentElement;
                              const body = document.body;
                              const h1 = document.querySelector('h1');
                              return {
                                innerWidth: window.innerWidth,
                                docScrollWidth: docEl.scrollWidth,
                                bodyScrollWidth: body.scrollWidth,
                                overflowPx: Math.max(docEl.scrollWidth, body.scrollWidth) - window.innerWidth,
                                h1Visible: Boolean(h1 && h1.getBoundingClientRect().height > 0),
                                xssType: typeof window.__xss,
                              };
                            }"""
                        )

                        assert len(console_errors) == 0, f"Console errors on {page_name} ({vp_name}): {console_errors}"
                        assert len(page_errors) == 0, f"Page errors on {page_name} ({vp_name}): {page_errors}"
                        assert len(failed_requests) == 0, f"Failed requests on {page_name} ({vp_name}): {failed_requests}"
                        assert len(external_requests) == 0, f"External requests on {page_name} ({vp_name}): {external_requests}"
                        assert len(dialogs) == 0, f"Unexpected dialogs on {page_name} ({vp_name}): {dialogs}"
                        assert metrics["overflowPx"] <= 0, (
                            f"Horizontal overflow {metrics['overflowPx']}px on {page_name} ({vp_name})"
                        )
                        assert metrics["h1Visible"], f"Missing visible <h1> on {page_name} ({vp_name})"
                        assert metrics["xssType"] == "undefined"

                        if page_name == "index.html" and vp_name == "desktop-1440x900":
                            polar_anchors = page.evaluate(
                                """() => Array.from(document.querySelectorAll('a[href^="https://buy.polar.sh/"]'))
                                  .map((a) => ({
                                    href: a.getAttribute('href'),
                                    rel: a.getAttribute('rel') || '',
                                    target: a.getAttribute('target') || '',
                                  }))"""
                            )
                            polar_hrefs = {item["href"] for item in polar_anchors}
                            assert polar_hrefs == EXPECTED_POLAR_LINKS, (
                                f"DOM Polar.sh link mismatch: got {polar_hrefs}"
                            )
                            for item in polar_anchors:
                                assert item["target"] == "_blank", f"Polar link missing target=_blank: {item}"
                                assert "noopener" in item["rel"] and "noreferrer" in item["rel"], (
                                    f"Polar link missing rel='noopener noreferrer': {item}"
                                )
                            summary["polarLinksVerified"] = len(polar_hrefs)

                            og_meta = page.evaluate(
                                """() => ({
                                  ogImage: document.querySelector('meta[property="og:image"]')?.getAttribute('content') || '',
                                  twitterCard: document.querySelector('meta[name="twitter:card"]')?.getAttribute('content') || '',
                                  twitterImage: document.querySelector('meta[name="twitter:image"]')?.getAttribute('content') || '',
                                  suiteLinks: Array.from(document.querySelectorAll('.suite-strip a[href]')).map((a) => ({
                                    href: a.getAttribute('href'),
                                    target: a.getAttribute('target') || '',
                                    rel: a.getAttribute('rel') || '',
                                  })),
                                })"""
                            )
                            assert og_meta["ogImage"] == "https://ngrey9.github.io/bugsnap-mcp/og-card.png"
                            assert og_meta["twitterCard"] == "summary_large_image"
                            assert og_meta["twitterImage"] == "https://ngrey9.github.io/bugsnap-mcp/og-card.png"
                            suite_hrefs = {item["href"] for item in og_meta["suiteLinks"]}
                            for req_href in (
                                "https://ngrey9.github.io/veristack-studio/",
                                "https://ngrey9.github.io/veristack-studio/#mcp-bundle",
                                "https://ngrey9.github.io/burnclamp/",
                                "https://ngrey9.github.io/pinfence/",
                                "https://ngrey9.github.io/hookguard/",
                                "https://ngrey9.github.io/rowfence/",
                            ):
                                assert req_href in suite_hrefs, f"Footer missing {req_href}"
                            for item in og_meta["suiteLinks"]:
                                assert item["target"] == "_blank" and "noopener" in item["rel"] and "noreferrer" in item["rel"]

                            with urllib.request.urlopen(f"{base_url}/og-card.png") as r:
                                assert r.status == 200
                                png_bytes = r.read()
                                assert png_bytes[:8] == b"\x89PNG\r\n\x1a\n"
                                assert struct.unpack(">II", png_bytes[16:24]) == (1200, 630)
                            for seo_file, needle in [
                                ("llms.txt", "io.github.NGrey9/bugsnap-mcp"),
                                ("robots.txt", "Sitemap: https://ngrey9.github.io/bugsnap-mcp/sitemap.xml"),
                                ("sitemap.xml", "<loc>https://ngrey9.github.io/bugsnap-mcp/llms.txt</loc>"),
                            ]:
                                with urllib.request.urlopen(f"{base_url}/{seo_file}") as r:
                                    assert r.status == 200
                                    assert needle in r.read().decode("utf-8"), f"{seo_file} missing {needle}"

                            # Verify all 3 presets + MCP JSON-RPC preview tab
                            assert "PASS" in page.locator("#kpi-zeroleak-val").inner_text()
                            page.click("#preset-react-graphql")
                            assert "PASS" in page.locator("#kpi-zeroleak-val").inner_text()
                            page.click("#preset-clean-bundle")
                            assert "0" in page.locator("#kpi-blocked-val").inner_text()
                            page.click("#tab-mcp-prompt")
                            assert "get_ai_fix_context" in page.locator("#bs-mcp-request").inner_text()
                            summary["presetsVerified"] = True

                            # Active XSS probe injected into #bs-raw-input
                            xss_payload = (
                                '<img src=x onerror="window.__xss=1">'
                                '<script>window.__xss=2</script> '
                                'email=audit.probe@acme-sec.test'
                            )
                            page.fill("#bs-raw-input", xss_payload)
                            page.wait_for_timeout(150)

                            xss_check = page.evaluate(
                                """() => ({
                                  xssType: typeof window.__xss,
                                  redactedText: document.getElementById('bs-redacted-viewer').textContent || '',
                                  zeroLeakText: document.getElementById('kpi-zeroleak-val').textContent || '',
                                })"""
                            )
                            assert xss_check["xssType"] == "undefined", "XSS executed on BugSnap MCP page!"
                            assert "PASS" in xss_check["zeroLeakText"], "Zero-leak check did not pass on XSS probe"
                            assert "[REDACTED:EMAIL]" in xss_check["redactedText"], "XSS probe email not redacted"
                            assert len(dialogs) == 0, f"Dialogs triggered during XSS probe: {dialogs}"
                            assert len(console_errors) == 0, f"Console errors after XSS probe: {console_errors}"
                            assert len(page_errors) == 0, f"Page errors after XSS probe: {page_errors}"
                            summary["xssProbePassed"] = True

                        summary["pagesChecked"].append(
                            {
                                "page": page_name,
                                "viewport": vp_name,
                                "overflowPx": metrics["overflowPx"],
                                "consoleErrors": len(console_errors),
                                "pageErrors": len(page_errors),
                                "failedRequests": len(failed_requests),
                                "externalRequests": len(external_requests),
                            }
                        )
                        context.close()
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()

    return summary


if __name__ == "__main__":
    result = run_audit()
    print(json.dumps({"status": "PASS", **result}, indent=2))
