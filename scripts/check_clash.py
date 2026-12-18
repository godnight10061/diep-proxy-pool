#!/usr/bin/env python3
"""Stage 4b & 5b: Check Clash/Mihomo subscription nodes with Diep.io /join + Playwright E2E.

- Fetches CLASH_SUB_URL (from GitHub Actions secret) using Clash Verge User-Agent.
- Generates a temporary multi-listener Mihomo config (1 local SOCKS5 port per Clash node).
- Probes every node in parallel for:
    1. Real public exit IP via https://api.ipify.org (skipping runner direct IP).
    2. https://diep.io/ + https://directory.diep.io/best-region.
    3. Diep.io anti-VPN /join gate: wss://<ws_host><ws_path>?auth=1 -> socketProof ->
       POST https://directory.diep.io/join returning HTTP 200 {"ok":true}.
- Deduplicates Stage-4b passing nodes by unique exit IP (fastest latency per IP).
- Runs Stage-5b real headless Chromium E2E verification (verify_browser_e2e.verify_one)
  to measure browserMs and verify live Diep.io WASM + WebSocket frames.
- Merges verified Clash nodes (name, exitIp, latencyMs, browserMs, browserVerified, wsHost)
  sorted by browserMs ascending into processed_proxies.json under "clashProxies".
- Never writes subscription tokens, passwords, UUIDs, or server credentials to disk/git.
"""
import asyncio
import concurrent.futures
import datetime
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from urllib.parse import urlparse

import yaml
from playwright.async_api import async_playwright

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import check_proxies as cp
import verify_browser_e2e as vbe

OUT_FILE = "processed_proxies.json"
CLASH_BASE_PORT = int(os.environ.get("CLASH_BASE_PORT", "22100"))
CLASH_WORKERS = int(os.environ.get("CLASH_PROBE_WORKERS", "64"))
MAX_CLASH_NODES = int(os.environ.get("MAX_CLASH_NODES", "400"))
MAX_BROWSER_CANDIDATES = int(os.environ.get("MAX_CLASH_BROWSER_CANDIDATES", "35"))
BROWSER_CONCURRENCY = int(os.environ.get("CLASH_BROWSER_CONCURRENCY", "5"))


def fetch_direct_ip() -> str | None:
    try:
        req = urllib.request.Request("https://api.ipify.org", headers={"User-Agent": cp.DIEP_UA})
        with urllib.request.urlopen(req, timeout=5) as resp:
            ip = resp.read().decode("utf-8", "ignore").strip()
            if ip and len(ip) <= 64 and " " not in ip:
                return ip
    except Exception:
        pass
    return None


def discover_join_target() -> dict | None:
    """Discovers (ws_host, ws_path, lobby_id, client_version) from directory.diep.io."""
    try:
        req1 = urllib.request.Request(
            "https://directory.diep.io/best-region",
            headers={"User-Agent": cp.DIEP_UA, "Origin": "https://diep.io"},
        )
        with urllib.request.urlopen(req1, timeout=6) as r1:
            best_doc = json.loads(r1.read().decode("utf-8", "ignore"))
        best_region = best_doc.get("best") or "singapore"

        req2 = urllib.request.Request(
            "https://directory.diep.io/lobbies",
            headers={"User-Agent": cp.DIEP_UA, "Origin": "https://diep.io"},
        )
        with urllib.request.urlopen(req2, timeout=6) as r2:
            lobbies_doc = json.loads(r2.read().decode("utf-8", "ignore"))
        client_version = lobbies_doc.get("version") or "6121cfb9c744dbcb"
        regions = lobbies_doc.get("regions") or []
        chosen_ws = None
        for reg in regions:
            if isinstance(reg, dict) and reg.get("id") == best_region:
                for lob in reg.get("lobbies") or []:
                    if isinstance(lob, dict) and isinstance(lob.get("wsUrl"), str) and lob["wsUrl"].startswith("wss://"):
                        chosen_ws = lob["wsUrl"]
                        break
                if chosen_ws:
                    break
        if not chosen_ws:
            for reg in regions:
                if not isinstance(reg, dict):
                    continue
                for lob in reg.get("lobbies") or []:
                    if isinstance(lob, dict) and isinstance(lob.get("wsUrl"), str) and lob["wsUrl"].startswith("wss://"):
                        chosen_ws = lob["wsUrl"]
                        break
                if chosen_ws:
                    break
        if not chosen_ws:
            return None
        parsed = urlparse(chosen_ws)
        ws_host = parsed.hostname
        ws_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        lobby_id = parsed.path.rsplit("/", 1)[-1]
        if not ws_host or not lobby_id:
            return None
        return {
            "ws_host": ws_host,
            "ws_path": ws_path,
            "lobby_id": lobby_id,
            "client_version": client_version,
        }
    except Exception as e:
        print(f"Warning: discover_join_target failed: {e}")
        return None


def parse_ws_single_frame_payload(buf: bytes) -> bytes | None:
    if len(buf) < 2:
        return None
    b1 = buf[1]
    masked = (b1 & 0x80) != 0
    length = b1 & 0x7F
    off = 2
    if length == 126:
        if len(buf) < 4:
            return None
        length = struct.unpack("!H", buf[2:4])[0]
        off = 4
    elif length == 127:
        if len(buf) < 10:
            return None
        length = struct.unpack("!Q", buf[2:10])[0]
        off = 10
    if masked:
        if len(buf) < off + 4 + length:
            return None
        mask = buf[off : off + 4]
        raw = buf[off + 4 : off + 4 + length]
        return bytes(raw[i] ^ mask[i % 4] for i in range(length))
    if len(buf) < off + length:
        return None
    return buf[off : off + length]


def probe_diep_join(proxy_url: str, ctx: ssl.SSLContext, target: dict, timeout: float = 6.0) -> int | None:
    """Verifies a proxy passes Diep.io's anti-VPN POST /join gate (HTTP 200 {"ok":true})."""
    t0 = time.monotonic()
    ws_s = cp.socks5_connect(proxy_url, target["ws_host"], 443, timeout)
    if not ws_s:
        return None
    ws_tls = None
    dir_s = None
    dir_tls = None
    try:
        ws_tls = ctx.wrap_socket(ws_s, server_hostname=target["ws_host"])
        ws_tls.settimeout(timeout)
        ws_path = target["ws_path"]
        if "auth=1" in ws_path:
            auth_path = ws_path
        elif "?" in ws_path:
            auth_path = f"{ws_path}&auth=1"
        else:
            auth_path = f"{ws_path}?auth=1"
        ws_req = (
            f"GET {auth_path} HTTP/1.1\r\n"
            f"Host: {target['ws_host']}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Origin: https://diep.io\r\n"
            f"User-Agent: {cp.DIEP_UA}\r\n\r\n"
        ).encode()
        ws_tls.sendall(ws_req)

        ws_buf = bytearray()
        hdr_end = None
        payload = None
        while len(ws_buf) < 8192:
            chunk = ws_tls.recv(1024)
            if not chunk:
                return None
            ws_buf.extend(chunk)
            if hdr_end is None:
                pos = ws_buf.find(b"\r\n\r\n")
                if pos != -1:
                    first_line = ws_buf[:pos].decode("latin1", "replace").splitlines()[0]
                    if not first_line.startswith("HTTP/1.1 101"):
                        return None
                    hdr_end = pos + 4
            if hdr_end is not None:
                payload = parse_ws_single_frame_payload(bytes(ws_buf[hdr_end:]))
                if payload is not None:
                    break
        if payload is None:
            return None
        frame_obj = json.loads(payload.decode("utf-8", "ignore"))
        proof = frame_obj.get("proof") if isinstance(frame_obj, dict) else None
        if not isinstance(proof, str) or not proof.startswith("eyJ"):
            return None

        # Keep ws_tls open while calling POST /join so Diep.io validates the live socket proof
        dir_s = cp.socks5_connect(proxy_url, "directory.diep.io", 443, timeout)
        if not dir_s:
            return None
        dir_tls = ctx.wrap_socket(dir_s, server_hostname="directory.diep.io")
        dir_tls.settimeout(timeout)
        body = json.dumps(
            {
                "clientVersion": target["client_version"],
                "lobbyId": target["lobby_id"],
                "socketProof": proof,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        join_req = (
            "POST /join HTTP/1.1\r\n"
            "Host: directory.diep.io\r\n"
            "Origin: https://diep.io\r\n"
            f"User-Agent: {cp.DIEP_UA}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode() + body
        dir_tls.sendall(join_req)

        resp_chunks = []
        total = 0
        while total < 4096:
            c = dir_tls.recv(1024)
            if not c:
                break
            resp_chunks.append(c)
            total += len(c)
            joined = b"".join(resp_chunks).decode("latin1", "replace")
            if '"ok":true' in joined or '"ok":false' in joined:
                break
        resp_text = b"".join(resp_chunks).decode("latin1", "replace")
        first = resp_text.splitlines()[0] if resp_text else ""
        if " 200 " not in first or '"ok":true' not in resp_text:
            return None
        return int((time.monotonic() - t0) * 1000)
    except Exception:
        return None
    finally:
        for sock in (dir_tls, dir_s, ws_tls, ws_s):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass


def fetch_exit_ip_socks5(proxy_url: str, ctx: ssl.SSLContext, timeout: float = 4.5) -> str | None:
    s = cp.socks5_connect(proxy_url, "api.ipify.org", 443, timeout)
    if not s:
        return None
    tls = None
    try:
        tls = ctx.wrap_socket(s, server_hostname="api.ipify.org")
        tls.settimeout(timeout)
        req = (
            "GET / HTTP/1.1\r\n"
            "Host: api.ipify.org\r\n"
            f"User-Agent: {cp.DIEP_UA}\r\n"
            "Connection: close\r\n\r\n"
        ).encode()
        tls.sendall(req)
        chunks = []
        total = 0
        while total < 4096:
            data = tls.recv(1024)
            if not data:
                break
            chunks.append(data)
            total += len(data)
        raw = b"".join(chunks).decode("latin1", "replace")
        if "\r\n\r\n" not in raw:
            return None
        hdr, body = raw.split("\r\n\r\n", 1)
        first = hdr.splitlines()[0] if hdr else ""
        if " 200 " not in first:
            return None
        ip = body.strip().splitlines()[-1].strip() if body.strip() else ""
        if ip and len(ip) <= 64 and " " not in ip and "<" not in ip:
            return ip
        return None
    except Exception:
        return None
    finally:
        try:
            (tls or s).close()
        except Exception:
            pass


def fetch_clash_subscription(sub_url: str) -> list[dict]:
    req = urllib.request.Request(
        sub_url,
        headers={
            "User-Agent": "clash-verge/v2.0.0",
            "Accept": "*/*",
        },
    )
    with urllib.request.urlopen(req, timeout=25) as resp:
        raw = resp.read().decode("utf-8", "replace")
    doc = yaml.safe_load(raw)
    if not isinstance(doc, dict):
        return []
    proxies = doc.get("proxies")
    if not isinstance(proxies, list):
        return []
    out = []
    seen_names = set()
    for p in proxies:
        if not isinstance(p, dict):
            continue
        name = p.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        if name in seen_names:
            continue
        seen_names.add(name)
        out.append(p)
        if len(out) >= MAX_CLASH_NODES:
            break
    return out


def wait_for_port(port: int, timeout_secs: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except Exception:
            time.sleep(0.15)
    return False


async def run_browser_stage(candidates: list[dict]) -> list[dict]:
    if not candidates:
        return []
    sem = asyncio.Semaphore(BROWSER_CONCURRENCY)
    async with async_playwright() as pw:
        tasks = [vbe.verify_one(pw, item, sem) for item in candidates]
        results = await asyncio.gather(*tasks)
    return [r for r in results if r is not None]


def main():
    t0 = time.monotonic()
    sub_url = os.environ.get("CLASH_SUB_URL", "").strip()
    if not sub_url:
        print("CLASH_SUB_URL not set; skipping Clash subscription check.")
        return

    mihomo_bin = os.environ.get("MIHOMO_BIN", "").strip() or shutil.which("mihomo")
    if not mihomo_bin or not os.path.isfile(mihomo_bin):
        print(f"Mihomo binary not found ({mihomo_bin}); skipping Clash subscription check.")
        return

    try:
        proxies = fetch_clash_subscription(sub_url)
    except Exception as e:
        print(f"Warning: failed to fetch/parse Clash subscription: {type(e).__name__}: {e}")
        return

    if not proxies:
        print("Clash subscription returned 0 proxies; skipping.")
        return

    print(f"Clash Stage 4b: fetched {len(proxies)} unique nodes from subscription.")

    listeners = []
    node_entries = []
    for idx, p in enumerate(proxies):
        port = CLASH_BASE_PORT + idx
        name = p["name"]
        listeners.append({
            "name": f"node-{idx}",
            "type": "socks",
            "port": port,
            "listen": "127.0.0.1",
            "proxy": name,
        })
        node_entries.append((f"socks5://127.0.0.1:{port}", name))

    cfg = {
        "log-level": "warning",
        "allow-lan": False,
        "ipv6": False,
        "listeners": listeners,
        "proxies": proxies,
        "rules": ["MATCH,DIRECT"],
    }

    tmp_dir = tempfile.mkdtemp(prefix="clash_check_")
    cfg_path = os.path.join(tmp_dir, "config.yaml")
    log_path = os.path.join(tmp_dir, "mihomo.log")
    proc = None
    try:
        with open(cfg_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)

        with open(log_path, "w", encoding="utf-8") as log_f:
            proc = subprocess.Popen(
                [mihomo_bin, "-d", tmp_dir, "-f", cfg_path],
                stdout=log_f,
                stderr=subprocess.STDOUT,
            )

        if not wait_for_port(CLASH_BASE_PORT, timeout_secs=12.0):
            print("Warning: Mihomo failed to bind first listener port; aborting Clash check.")
            try:
                with open(log_path, "r", encoding="utf-8", errors="ignore") as lf:
                    print(lf.read()[:1200])
            except Exception:
                pass
            return

        direct_ip = fetch_direct_ip()
        join_target = discover_join_target()
        ws_target = cp.discover_ws_target()
        if join_target:
            print(
                f"Clash Stage 4b: enforcing Diep.io POST /join anti-VPN gate "
                f"(ws={join_target['ws_host']}, lobby={join_target['lobby_id']})"
            )
        ctx = ssl.create_default_context()

        def probe_node(entry):
            local_url, name = entry
            exit_ip = fetch_exit_ip_socks5(local_url, ctx, timeout=4.5)
            if not exit_ip or (direct_ip and exit_ip == direct_ip):
                return None
            m_ms = cp.probe_https_target(local_url, ctx, "diep.io", "/", "diep.io")
            if m_ms is None:
                return None
            if join_target:
                j_ms = probe_diep_join(local_url, ctx, join_target, timeout=6.5)
                if j_ms is None:
                    return None
                lat = j_ms
            else:
                d_ms = cp.probe_https_target(local_url, ctx, "directory.diep.io", "/best-region", '"regions"')
                if d_ms is None:
                    return None
                if ws_target:
                    w_ms = cp.probe_wss_target(local_url, ctx, ws_target[0], ws_target[1])
                    if w_ms is None:
                        return None
                    lat = w_ms
                else:
                    lat = (m_ms + d_ms) // 2
            return {
                "url": local_url,
                "name": name,
                "exitIp": exit_ip,
                "latencyMs": lat,
                "priority": 0,
            }

        raw_passed = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=CLASH_WORKERS) as ex:
            for res in ex.map(probe_node, node_entries):
                if res is not None:
                    raw_passed.append(res)

        # Deduplicate by exitIp, keeping lowest Stage-4b latency per unique IP
        raw_passed.sort(key=lambda x: x["latencyMs"])
        by_ip: dict[str, dict] = {}
        for item in raw_passed:
            ip = item["exitIp"]
            if ip not in by_ip:
                by_ip[ip] = item
        stage4_unique = sorted(by_ip.values(), key=lambda x: x["latencyMs"])
        browser_candidates = stage4_unique[:MAX_BROWSER_CANDIDATES]

        print(
            f"Clash Stage 4b done in {time.monotonic() - t0:.1f}s: "
            f"passed_join={len(raw_passed)}/{len(node_entries)}, "
            f"uniqueIps={len(stage4_unique)}, testing_browser={len(browser_candidates)}"
        )

        # Stage 5b: real Playwright Chromium E2E while Mihomo is still running
        verified_raw = asyncio.run(run_browser_stage(browser_candidates))

        # Deduplicate by exitIp and strip local loopback url so no internal port info leaks
        verified_raw.sort(key=lambda x: (x.get("browserMs", 99999), x.get("latencyMs", 99999)))
        verified_clash = []
        seen_ips = set()
        for r in verified_raw:
            ip = r.get("exitIp", "")
            if ip and ip in seen_ips:
                continue
            if ip:
                seen_ips.add(ip)
            entry = {
                "name": r["name"],
                "exitIp": ip,
                "latencyMs": int(r["latencyMs"]),
                "browserMs": int(r["browserMs"]),
                "browserVerified": True,
                "joinVerified": bool(join_target),
            }
            if r.get("wsHost"):
                entry["wsHost"] = r["wsHost"]
            verified_clash.append(entry)

        # Merge into processed_proxies.json
        data = cp.load_json(OUT_FILE, {"proxies": []})
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        data["updatedAt"] = now_iso
        data["clashTotalNodes"] = len(node_entries)
        data["clashStage4Count"] = len(stage4_unique)
        data["clashLiveCount"] = len(verified_clash)
        data["clashProxies"] = verified_clash

        with open(OUT_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")

        print(
            f"Clash Stage 5b done in {time.monotonic() - t0:.1f}s: "
            f"verified={len(verified_clash)}/{len(browser_candidates)} join+browser verified Clash nodes."
        )
    finally:
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()