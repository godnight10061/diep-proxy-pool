#!/usr/bin/env python3
"""Stage 5: Real Headless Chromium End-to-End Diep.io Verification (Playwright).
Takes candidate_proxies.json from Stage 1-4, opens https://diep.io/ in a real Chromium
browser through each candidate SOCKS5 proxy, and verifies:
  1. No Cloudflare/Turnstile block or error page.
  2. Diep.io WASM game engine boots (window.input.execute is defined).
  3. A real wss://*.diep.io/* game/lobby WebSocket opens and receives live frames.
Only proxies that pass real browser E2E verification are written to processed_proxies.json.
"""
import asyncio
import datetime
import json
import os
import time
from urllib.parse import urlparse
from playwright.async_api import async_playwright

CANDIDATES_FILE = "candidate_proxies.json"
OUT_FILE = "processed_proxies.json"
MAX_CANDIDATES = int(os.environ.get("MAX_BROWSER_CANDIDATES", "60"))
CONCURRENCY = int(os.environ.get("BROWSER_CONCURRENCY", "5"))
NAV_TIMEOUT_MS = int(os.environ.get("BROWSER_NAV_TIMEOUT_MS", "22000"))
READY_WAIT_SECS = int(os.environ.get("BROWSER_READY_WAIT_SECS", "14"))

BLOCKED_HOSTS = (
    "googlesyndication.com", "doubleclick.net", "googletagmanager.com",
    "google-analytics.com", "adnxs.com", "rubiconproject.com", "pubmatic.com",
    "criteo.com", "openx.net", "amazon-adsystem.com", "taboola.com",
    "outbrain.com", "sentry.io", "hotjar.com", "facebook.net", "tiktok.com",
)


def parse_playwright_proxy(socks_url: str) -> dict | None:
    p = urlparse(socks_url)
    if not p.hostname or not p.port:
        return None
    if p.username or p.password:
        return {"server": f"socks5://{p.hostname}:{p.port}", "username": p.username or "", "password": p.password or ""}
    return {"server": f"socks5://{p.hostname}:{p.port}"}


async def verify_one(playwright, item: dict, sem: asyncio.Semaphore) -> dict | None:
    url = item["url"]
    proxy_cfg = parse_playwright_proxy(url)
    if not proxy_cfg:
        return None
    async with sem:
        t0 = time.monotonic()
        browser = None
        try:
            browser = await playwright.chromium.launch(
                headless=True,
                proxy=proxy_cfg,
                args=[
                    "--disable-blink-features=AutomationControlled",
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                ],
            )
            context = await browser.new_context(
                viewport={"width": 1280, "height": 720},
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            )
            page = await context.new_page()

            async def route_filter(route):
                rurl = route.request.url.lower()
                if any(h in rurl for h in BLOCKED_HOSTS):
                    await route.abort()
                else:
                    await route.continue_()

            await page.route("**/*", route_filter)

            ws_state = {"opened": False, "frames": 0, "host": "", "closed_early": False}

            def on_ws(ws):
                wurl = ws.url or ""
                if "diep.io" not in wurl.lower():
                    return
                ws_state["opened"] = True
                try:
                    ws_state["host"] = urlparse(wurl).hostname or ""
                except Exception:
                    pass

                def on_frame(_payload):
                    ws_state["frames"] += 1

                def on_close():
                    if ws_state["frames"] == 0:
                        ws_state["closed_early"] = True

                ws.on("framereceived", on_frame)
                ws.on("close", on_close)

            page.on("websocket", on_ws)

            resp = await page.goto("https://diep.io/", wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
            if resp is None or resp.status >= 400:
                print(f"  [FAIL] {url} -> HTTP {resp.status if resp else 'None'}")
                return None

            deadline = time.monotonic() + READY_WAIT_SECS
            input_ready = False
            blocked_reason = ""

            while time.monotonic() < deadline:
                state = await page.evaluate("""() => {
                    const txt = (document.body && document.body.innerText || '').toLowerCase();
                    const cf = txt.includes('just a moment') || txt.includes('verify you are human') || txt.includes('access denied');
                    const hasInput = !!(window.input && typeof window.input.execute === 'function');
                    let hasPlay = false;
                    function walk(root) {
                        for (const el of root.querySelectorAll('button')) {
                            const t = (el.textContent || '').trim();
                            if (t === 'Maybe later' || t === 'Accept' || t === 'Continue') { try { el.click(); } catch {} }
                            if (/^play!?$/i.test(t)) hasPlay = true;
                        }
                        for (const el of root.querySelectorAll('*')) { if (el.shadowRoot) walk(el.shadowRoot); }
                    }
                    walk(document);
                    return { cf, hasInput, hasPlay };
                }""")
                if state.get("cf"):
                    blocked_reason = "cloudflare-challenge"
                    break
                if state.get("hasInput"):
                    input_ready = True
                if input_ready and ws_state["opened"] and ws_state["frames"] >= 1:
                    browser_ms = int((time.monotonic() - t0) * 1000)
                    print(f"  [PASS] {url} (stage4={item['latencyMs']}ms, browser={browser_ms}ms, ws={ws_state['host']}, frames={ws_state['frames']})")
                    out = dict(item)
                    out["browserVerified"] = True
                    out["browserMs"] = browser_ms
                    if ws_state["host"]:
                        out["wsHost"] = ws_state["host"]
                    return out
                await asyncio.sleep(0.5)

            reason = blocked_reason or f"input={input_ready},ws_open={ws_state['opened']},frames={ws_state['frames']}"
            print(f"  [FAIL] {url} -> {reason}")
            return None
        except Exception as e:
            short_err = str(e).splitlines()[0][:120]
            print(f"  [FAIL] {url} -> {short_err}")
            return None
        finally:
            if browser:
                try:
                    await browser.close()
                except Exception:
                    pass


async def run():
    t0 = time.monotonic()
    if not os.path.isfile(CANDIDATES_FILE):
        print(f"No {CANDIDATES_FILE} found; nothing to verify.")
        return

    with open(CANDIDATES_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)

    candidates = data.get("proxies", [])[:MAX_CANDIDATES]
    print(f"Stage 5 Browser E2E: testing {len(candidates)} candidates (concurrency={CONCURRENCY})...")

    sem = asyncio.Semaphore(CONCURRENCY)
    verified = []
    if candidates:
        async with async_playwright() as pw:
            tasks = [verify_one(pw, item, sem) for item in candidates]
            results = await asyncio.gather(*tasks)
            verified = [r for r in results if r is not None]

    verified.sort(key=lambda x: (x["priority"], x["latencyMs"], x.get("browserMs", 99999)))
    data["updatedAt"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    data["browserTestedCount"] = len(candidates)
    data["liveCount"] = len(verified)
    data["proxies"] = verified

    with open(OUT_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")

    print(
        f"Stage 5 Browser E2E done in {time.monotonic() - t0:.1f}s: "
        f"verified={len(verified)}/{len(candidates)}"
    )


if __name__ == "__main__":
    asyncio.run(run())
