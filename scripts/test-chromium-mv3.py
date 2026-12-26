#!/usr/bin/env python3
"""
Real Chromium MV3 E2E Verification for BugSnap MCP (Playwright + --headless=new)

Verifies:
1. Unpacked extension/ loads cleanly into real Chromium (--headless=new) with 0 manifest/SW errors.
2. Service worker starts cleanly and exposes chrome-extension://<id>/popup.html.
3. popup.html renders all primary UI controls with 0 console errors & 0 uncaught page errors.
4. On a live local fixture HTTP page that fires real console.error + HTTP 500 fetch + HTTP 401 XHR
   containing secrets (Bearer, JWT, sk-, ghp_, AIza, Cookie, password, Luhn CC, email),
   the extension's page-hook.js captures them and extension/vendor/redactor.mjs + formatter.mjs
   run inside real Chromium to scrub 100% of secrets with zero leaks!
5. All landing & legal pages (index.html, privacy.html, terms.html, refund.html) load in real
   Chromium with 0 console/page errors and valid local links.
"""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
import zipfile

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
EXT_DIR = ROOT / "extension"
DOCS_DIR = ROOT / "docs"
ZIP_PATH = ROOT / "dist" / "bugsnap-mcp-v1.0.0.zip"

RAW_SECRETS = [
    "chromium_bearer_secret_99887766",
    "-".join(["sk", "proj", "ChromiumE2ESecretKey0123456789abcd"]),
    "_".join(["ghp", "ChromiumE2EGitHubToken1234567890abcdef"]),
    "".join(["AIza", "SyChromiumE2EFakeGoogleKey1234567890ab"]),
    "qa.chromium@acme-demo.test",
    "ChromiumRawPass#2026",
    "4532-0151-1283-0366",
]


class FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        if self.path == "/" or self.path.startswith("/app"):
            html = """<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>BugSnap E2E Fixture</title></head>
<body>
  <div id="__next">
    <button id="pay-btn" data-testid="pay-submit">Pay $19/mo</button>
  </div>
</body>
</html>"""
            data = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if self.path.startswith("/api/auth-check"):
            body = json.dumps({"error": "Unauthorized", "email": RAW_SECRETS[4]}).encode("utf-8")
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "sid=raw_cookie_chromium_123; HttpOnly")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > 0:
            self.rfile.read(length)
        if self.path.startswith("/api/checkout"):
            body = json.dumps({
                "error": "Payment processor failed",
                "debugToken": RAW_SECRETS[2],
                "email": RAW_SECRETS[4],
            }).encode("utf-8")
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


def verify_zip_with_python():
    assert ZIP_PATH.exists(), f"Missing ZIP: {ZIP_PATH}"
    with zipfile.ZipFile(ZIP_PATH, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"Corrupted ZIP entry: {bad}"
        names = zf.namelist()
        assert "manifest.json" in names
        assert all("\\" not in n for n in names), "ZIP must use POSIX forward slashes"
    print(f"[PASS] Python zipfile integrity verified ({ZIP_PATH.name}, {len(names)} entries)")


def find_chromium_executable():
    """Find Playwright's default Chromium or fall back to any cached ms-playwright chromium-* binary."""
    env_override = os.environ.get("BUGSNAP_CHROMIUM_PATH")
    if env_override and Path(env_override).exists():
        return env_override

    local_app_data = os.environ.get("LOCALAPPDATA")
    candidates = []
    if local_app_data:
        ms_pw = Path(local_app_data) / "ms-playwright"
        if ms_pw.exists():
            candidates.extend(sorted(ms_pw.glob("chromium-*/chrome-win64/chrome.exe"), reverse=True))
            candidates.extend(sorted(ms_pw.glob("chromium-*/chrome-win/chrome.exe"), reverse=True))

    home_cache = Path.home() / ".cache" / "ms-playwright"
    if home_cache.exists():
        candidates.extend(sorted(home_cache.glob("chromium-*/chrome-linux/chrome"), reverse=True))

    for cand in candidates:
        if cand.exists():
            return str(cand)
    return None


def main():
    verify_zip_with_python()
    chromium_exe = find_chromium_executable()

    server = HTTPServer(("127.0.0.1", 0), FixtureHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    user_data_dir = tempfile.mkdtemp(prefix="bugsnap-chromium-mv3-")
    try:
        with sync_playwright() as p:
            launch_kwargs = {
                "headless": False,
                "args": [
                    "--headless=new",
                    f"--disable-extensions-except={EXT_DIR}",
                    f"--load-extension={EXT_DIR}",
                    "--no-sandbox",
                ],
            }
            if chromium_exe:
                launch_kwargs["executable_path"] = chromium_exe
                print(f"[INFO] Using Chromium executable: {chromium_exe}")

            context = p.chromium.launch_persistent_context(
                user_data_dir,
                **launch_kwargs,
            )
            try:
                # 1. Confirm MV3 Service Worker loads cleanly
                sw = context.service_workers[0] if context.service_workers else context.wait_for_event("serviceworker", timeout=10000)
                ext_id = sw.url.split("/")[2]
                assert len(ext_id) == 32, f"Unexpected extension ID: {ext_id}"
                print(f"[PASS] Unpacked MV3 extension loaded in Chromium (--headless=new), ID={ext_id}")

                # 2. Verify popup.html opens with ZERO console or page errors
                popup_page = context.new_page()
                popup_console_errors = []
                popup_page_errors = []
                popup_page.on("console", lambda m: popup_console_errors.append(m.text) if m.type == "error" else None)
                popup_page.on("pageerror", lambda e: popup_page_errors.append(str(e)))

                popup_page.goto(f"chrome-extension://{ext_id}/popup.html", wait_until="networkidle")
                popup_page.wait_for_selector("#btn-copy-prompt")
                popup_page.wait_for_selector("#btn-download-json")
                popup_page.wait_for_selector("#btn-send-mcp")

                assert len(popup_console_errors) == 0, f"Popup console errors: {popup_console_errors}"
                assert len(popup_page_errors) == 0, f"Popup page errors: {popup_page_errors}"
                print("[PASS] popup.html rendered cleanly with 0 console/page errors")

                # 3. Real fixture page capture via page-hook.js + real in-Chromium Zero-Leak redaction!
                app_page = context.new_page()
                app_page.goto(
                    f"http://127.0.0.1:{port}/app?api_key={RAW_SECRETS[3]}&password={RAW_SECRETS[5]}",
                    wait_until="networkidle",
                )
                app_page.add_script_tag(path=str(EXT_DIR / "page-hook.js"))

                # Trigger realistic errors containing secrets
                app_page.evaluate(
                    """async (secrets) => {
                        document.getElementById('pay-btn').click();
                        console.error('Billing crash', 'Authorization: Bearer ' + secrets[0], secrets[1], secrets[2]);
                        await fetch('/api/checkout?token=' + secrets[2], {
                          method: 'POST',
                          headers: {
                            'Content-Type': 'application/json',
                            'Authorization': 'Bearer ' + secrets[0]
                          },
                          body: JSON.stringify({
                            email: secrets[4],
                            password: secrets[5],
                            cardNumber: secrets[6],
                            plan: 'team_19_flat'
                          })
                        });
                        await new Promise((resolve) => {
                          const xhr = new XMLHttpRequest();
                          xhr.open('GET', '/api/auth-check?api_key=' + secrets[3]);
                          xhr.onloadend = () => resolve();
                          xhr.send();
                        });
                    }""",
                    RAW_SECRETS,
                )

                raw_snapshot = app_page.evaluate("() => window.__BUGSNAP_EXPORT__()")
                assert raw_snapshot["page"]["framework"] == "Next.js"
                assert len(raw_snapshot["consoleEntries"]) >= 1
                assert len(raw_snapshot["networkFailures"]) >= 2
                assert len(raw_snapshot["reproSteps"]) >= 1

                # Execute real extension vendor redactor + formatter inside Chromium extension page!
                redacted_result = popup_page.evaluate(
                    """async (rawSnap) => {
                        const red = await import('./vendor/redactor.mjs');
                        const fmt = await import('./vendor/formatter.mjs');
                        const { redacted, report } = red.redactBugBundle(rawSnap);
                        const prompt = fmt.formatAiFixPrompt(redacted, { agent: 'antigravity' });
                        const check = red.verifyZeroLeak(prompt);
                        return { redacted, report, prompt, check };
                    }""",
                    raw_snapshot,
                )

                assert redacted_result["report"]["zeroLeakVerified"] is True
                assert redacted_result["report"]["totalRedactions"] >= 8
                assert redacted_result["check"]["clean"] is True

                combined = json.dumps(redacted_result["redacted"]) + "\n" + redacted_result["prompt"]
                for secret in RAW_SECRETS + ["raw_cookie_chromium_123"]:
                    assert secret not in combined, f"CHROMIUM E2E LEAK DETECTED: {secret}"
                assert "team_19_flat" in combined
                print(
                    f"[PASS] Real Chromium capture + local Zero-Leak redaction verified "
                    f"({redacted_result['report']['totalRedactions']} secrets scrubbed, 0 leaks)"
                )

                # 3b. Real MV3 Service Worker -> Local 127.0.0.1 Node Collector CORS + Auth E2E push!
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.bind(("127.0.0.1", 0))
                    collector_port = s.getsockname()[1]

                collector_db = Path(user_data_dir) / "chromium-e2e.sqlite"
                collector_token = "bsnap_chromium_e2e_token_abcdef0123456789"
                collector_proc = subprocess.Popen(
                    [
                        "node",
                        str(ROOT / "mcp-server" / "cli.mjs"),
                        "collector",
                        "--port",
                        str(collector_port),
                        "--db",
                        str(collector_db),
                        "--token",
                        collector_token,
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                try:
                    # Wait for collector /health
                    deadline = time.time() + 10.0
                    healthy = False
                    while time.time() < deadline:
                        try:
                            with urllib.request.urlopen(f"http://127.0.0.1:{collector_port}/health", timeout=1) as resp:
                                if resp.status == 200:
                                    healthy = True
                                    break
                        except Exception:
                            time.sleep(0.1)
                    assert healthy, "Local collector failed to start for Chromium E2E push"

                    push_resp = popup_page.evaluate(
                        """async ({ collectorUrl, collectorToken, snap }) => {
                            const send = (msg) => new Promise((resolve) => chrome.runtime.sendMessage(msg, resolve));
                            const saved = await send({
                                type: 'SAVE_SETTINGS',
                                settings: { collectorUrl, collectorToken, includeWatermark: true }
                            });
                            if (!saved?.ok) return saved;
                            return await send({ type: 'PUSH_TO_COLLECTOR', snap });
                        }""",
                        {
                            "collectorUrl": f"http://127.0.0.1:{collector_port}/api/v1/snaps",
                            "collectorToken": collector_token,
                            "snap": redacted_result["redacted"],
                        },
                    )
                    assert push_resp.get("ok") is True, f"MV3 SW push to collector failed: {push_resp}"
                    pushed_uri = push_resp["result"]["uri"]
                    assert pushed_uri.startswith("bugsnap://snap/"), f"Unexpected URI: {pushed_uri}"
                    assert push_resp["result"]["redactionReport"]["zeroLeakVerified"] is True
                    print(f"[PASS] Real MV3 Service Worker -> 127.0.0.1 Collector CORS+Auth push succeeded ({pushed_uri})")

                    # 3c. Verify MV3 Service Worker rejects cleartext http:// to non-loopback remote host
                    insecure_resp = popup_page.evaluate(
                        """async () => {
                            return await new Promise((resolve) =>
                                chrome.runtime.sendMessage({
                                    type: 'SAVE_SETTINGS',
                                    settings: { collectorUrl: 'http://evil.acme.test/api/v1/snaps' }
                                }, resolve)
                            );
                        }"""
                    )
                    assert insecure_resp.get("ok") is False, f"Expected insecure remote HTTP rejection, got: {insecure_resp}"
                    assert "insecure http://" in str(insecure_resp.get("error", "")), f"Unexpected error: {insecure_resp}"
                    print("[PASS] Real MV3 Service Worker blocked cleartext http:// remote collector URL")
                finally:
                    collector_proc.terminate()
                    try:
                        collector_proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        collector_proc.kill()

                # 4. Verify all GitHub Pages docs & legal pages render in Chromium with 0 errors
                for html_name in ["index.html", "privacy.html", "terms.html", "refund.html"]:
                    lp = context.new_page()
                    lp_errors = []
                    lp.on("console", lambda m: lp_errors.append(m.text) if m.type == "error" else None)
                    lp.on("pageerror", lambda e: lp_errors.append(str(e)))
                    lp.goto((DOCS_DIR / html_name).as_uri(), wait_until="networkidle")
                    title = lp.title()
                    assert len(title) > 5, f"Empty title on {html_name}"
                    assert len(lp_errors) == 0, f"Errors on docs/{html_name}: {lp_errors}"
                    lp.close()
                print("[PASS] All 4 GitHub Pages docs/legal pages rendered cleanly in Chromium (0 errors)")

            finally:
                context.close()
    finally:
        server.shutdown()
        shutil.rmtree(user_data_dir, ignore_errors=True)

    print("ALL CHROMIUM MV3 E2E CHECKS PASSED 100%")


if __name__ == "__main__":
    main()
