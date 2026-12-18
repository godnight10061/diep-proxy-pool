#!/usr/bin/env python3
"""Stateful, resumable 4-stage SOCKS5 proxy checker (Stage 1-4) for GitHub Actions.
- Pulls fresh SOCKS5 proxies from upstream public lists (proxifly, TheSpeedX, monosans, zloi-user/hideip.me)
  plus local niceData.txt (priority 0) and data.txt (priority 1).
- Re-verifies niceData.txt + previously live proxies from processed_proxies.json first.
- Scans unchecked proxies in parallel batches until RUN_BUDGET_SECS is reached,
  saving progress in proxy_state.json.
- Outputs candidate_proxies.json for Stage 5 headless Chromium E2E verification
  (scripts/verify_browser_e2e.py), or writes processed_proxies.json directly when
  SKIP_BROWSER_E2E=1.
"""
import concurrent.futures
import datetime
import json
import os
import socket
import ssl
import struct
import time
import urllib.request

DIEP_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
WORKERS = int(os.environ.get("PROBE_WORKERS", "180"))
BATCH_SIZE = int(os.environ.get("PROBE_BATCH_SIZE", "360"))
RUN_BUDGET_SECS = int(os.environ.get("RUN_BUDGET_SECS", "270"))
TIMEOUT = 3.0
STATE_FILE = "proxy_state.json"
OUT_FILE = "processed_proxies.json"
CANDIDATES_FILE = "candidate_proxies.json"

UPSTREAM_SOURCES = [
    ("https://raw.githubusercontent.com/proxifly/free-proxy-list/refs/heads/main/proxies/all/data.txt", False),
    ("https://raw.githubusercontent.com/TheSpeedX/PROXY-List/refs/heads/master/socks5.txt", True),
    ("https://raw.githubusercontent.com/monosans/proxy-list/refs/heads/main/proxies/socks5.txt", True),
    ("https://raw.githubusercontent.com/zloi-user/hideip.me/refs/heads/main/socks5.txt", True),
]


def parse_nice_proxies(text: str) -> list[str]:
    seen, out = set(), []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        low = line.lower()
        if low.startswith("socks5://"):
            rest = line[9:].split("#", 1)[0].strip()
            if ":" not in rest:
                continue
            norm = f"socks5://{rest}"
        elif "://" in low:
            continue
        else:
            parts = [p.strip() for p in line.split(":")]
            if len(parts) == 4 and parts[0] and parts[1].isdigit():
                norm = f"socks5://{parts[2]}:{parts[3]}@{parts[0]}:{parts[1]}"
            elif len(parts) == 3 and parts[0] and parts[1].isdigit() and parts[2]:
                norm = f"socks5://{parts[0]}:{parts[1]}"
            elif len(parts) == 2 and parts[0] and parts[1].isdigit():
                norm = f"socks5://{parts[0]}:{parts[1]}"
            else:
                continue
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def parse_socks5_proxies(text: str, allow_bare_ip_port: bool = False) -> list[str]:
    seen, out = set(), []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        low = line.lower()
        if low.startswith("socks5://"):
            rest = line[9:].split("#", 1)[0].strip()
            if not rest or ":" not in rest:
                continue
            norm = f"socks5://{rest}"
        elif "://" not in low:
            parts = [p.strip() for p in line.split(":")]
            if len(parts) == 3 and parts[0] and parts[1].isdigit() and parts[2]:
                norm = f"socks5://{parts[0]}:{parts[1]}"
            elif allow_bare_ip_port and len(parts) == 2 and parts[0] and parts[1].isdigit():
                norm = f"socks5://{parts[0]}:{parts[1]}"
            else:
                continue
        else:
            continue
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def fetch_upstream_proxies() -> tuple[list[str], dict[str, int]]:
    merged, seen = [], set()
    counts: dict[str, int] = {}
    for url, allow_bare in UPSTREAM_SOURCES:
        short = url.split("/")[3] + "/" + url.split("/")[-1]
        try:
            req = urllib.request.Request(url, headers={"User-Agent": DIEP_UA})
            with urllib.request.urlopen(req, timeout=15) as resp:
                body = resp.read().decode("utf-8", "ignore")
            parsed = parse_socks5_proxies(body, allow_bare_ip_port=allow_bare)
            added = 0
            for p in parsed:
                if p not in seen:
                    seen.add(p)
                    merged.append(p)
                    added += 1
            counts[short] = added
            print(f"Fetched {short}: {len(parsed)} socks5 ({added} new unique)")
        except Exception as e:
            counts[short] = 0
            print(f"Warning: failed to fetch {url}: {e}")
    return merged, counts


def split_socks5_url(url: str):
    if not url.startswith("socks5://"):
        return None
    rest = url[9:]
    creds = None
    if "@" in rest:
        auth, hp = rest.rsplit("@", 1)
        if ":" not in auth:
            return None
        creds = tuple(auth.split(":", 1))
    else:
        hp = rest
    if ":" not in hp:
        return None
    host, port_s = hp.rsplit(":", 1)
    try:
        return host, int(port_s), creds
    except ValueError:
        return None


def socks5_connect(proxy_url: str, dst_host: str, dst_port: int, timeout: float):
    parsed = split_socks5_url(proxy_url)
    if not parsed:
        return None
    ph, pp, creds = parsed
    try:
        s = socket.create_connection((ph, pp), timeout=timeout)
    except Exception:
        return None
    s.settimeout(timeout)
    try:
        if creds:
            s.sendall(b"\x05\x02\x00\x02")
        else:
            s.sendall(b"\x05\x01\x00")
        greet = s.recv(2)
        if len(greet) != 2 or greet[0] != 5:
            s.close()
            return None
        if greet[1] == 2:
            if not creds:
                s.close()
                return None
            ub, pb = creds[0].encode(), creds[1].encode()
            s.sendall(bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb)
            aresp = s.recv(2)
            if len(aresp) != 2 or aresp[1] != 0:
                s.close()
                return None
        elif greet[1] != 0:
            s.close()
            return None

        hb = dst_host.encode()
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", dst_port))
        hdr = s.recv(4)
        if len(hdr) != 4 or hdr[0] != 5 or hdr[1] != 0:
            s.close()
            return None
        atyp = hdr[3]
        if atyp == 1:
            s.recv(6)
        elif atyp == 3:
            dlen = s.recv(1)[0]
            s.recv(dlen + 2)
        elif atyp == 4:
            s.recv(18)
        else:
            s.close()
            return None
        return s
    except Exception:
        s.close()
        return None


def probe_google_fast(proxy_url: str) -> int | None:
    t0 = time.monotonic()
    s = socks5_connect(proxy_url, "www.google.com", 80, 1.8)
    if not s:
        return None
    try:
        s.sendall(b"GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\nConnection: close\r\n\r\n")
        resp = s.recv(128).decode("latin1", "replace")
        first = resp.splitlines()[0] if resp else ""
        if not (first.startswith("HTTP/1.1 204") or first.startswith("HTTP/1.0 204")):
            return None
        return int((time.monotonic() - t0) * 1000)
    except Exception:
        return None
    finally:
        s.close()


def probe_https_target(proxy_url: str, ctx: ssl.SSLContext, host: str, path: str, marker: str) -> int | None:
    t0 = time.monotonic()
    s = socks5_connect(proxy_url, host, 443, TIMEOUT)
    if not s:
        return None
    ts = None
    try:
        ts = ctx.wrap_socket(s, server_hostname=host)
        req = (
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: https://diep.io\r\n"
            f"User-Agent: {DIEP_UA}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        ).encode()
        ts.sendall(req)
        data = b""
        while len(data) < 2048:
            ch = ts.recv(1024)
            if not ch:
                break
            data += ch
            if b"\r\n\r\n" in data and (not marker or marker.encode() in data):
                break
        text = data.decode("latin1", "replace")
        first = text.splitlines()[0] if text else ""
        if not (first.startswith("HTTP/1.1 200") or first.startswith("HTTP/1.0 200")):
            return None
        if marker and marker not in text:
            return None
        return int((time.monotonic() - t0) * 1000)
    except Exception:
        return None
    finally:
        if ts:
            ts.close()
        else:
            s.close()


def probe_wss_target(proxy_url: str, ctx: ssl.SSLContext, host: str, path: str) -> int | None:
    t0 = time.monotonic()
    s = socks5_connect(proxy_url, host, 443, TIMEOUT)
    if not s:
        return None
    ts = None
    try:
        ts = ctx.wrap_socket(s, server_hostname=host)
        req = (
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            f"Sec-WebSocket-Version: 13\r\nOrigin: https://diep.io\r\n"
            f"User-Agent: {DIEP_UA}\r\n\r\n"
        ).encode()
        ts.sendall(req)
        resp = ts.recv(512).decode("latin1", "replace")
        first = resp.splitlines()[0] if resp else ""
        if not first.startswith("HTTP/1.1 101"):
            return None
        ms = int((time.monotonic() - t0) * 1000)
        return ms if ms <= 2800 else None
    except Exception:
        return None
    finally:
        if ts:
            ts.close()
        else:
            s.close()


def discover_ws_target():
    try:
        req = urllib.request.Request(
            "https://directory.diep.io/lobbies",
            headers={"User-Agent": DIEP_UA, "Origin": "https://diep.io"},
        )
        data = json.loads(urllib.request.urlopen(req, timeout=8).read().decode())
        for pref in ("singapore", None):
            for reg in data.get("regions", []):
                if pref and reg.get("id") != pref:
                    continue
                for lob in reg.get("lobbies", []):
                    ws_url = lob.get("wsUrl", "")
                    if ws_url.startswith("wss://"):
                        rest = ws_url[6:]
                        host, path = rest.split("/", 1)
                        return host, "/" + path
    except Exception:
        pass
    return None


def load_json(path: str, default):
    if not os.path.isfile(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def main():
    t_start = time.monotonic()

    nice_list = []
    if os.path.isfile("niceData.txt"):
        with open("niceData.txt", "r", encoding="utf-8", errors="ignore") as f:
            nice_list = parse_nice_proxies(f.read())
    nice_set = set(nice_list)

    local_data = []
    if os.path.isfile("data.txt"):
        with open("data.txt", "r", encoding="utf-8", errors="ignore") as f:
            local_data = parse_socks5_proxies(f.read(), allow_bare_ip_port=True)

    upstream_data, upstream_counts = fetch_upstream_proxies()

    data_list, data_seen = [], set()
    for u in local_data + upstream_data:
        if u not in nice_set and u not in data_seen:
            data_seen.add(u)
            data_list.append(u)

    state = load_json(STATE_FILE, {"cycle": 1, "checked": []})
    cycle = int(state.get("cycle", 1))
    checked_set = set(state.get("checked", [])) & data_seen

    prev_out = load_json(OUT_FILE, {"proxies": []})
    prev_live_data = [
        p["url"] for p in prev_out.get("proxies", [])
        if isinstance(p, dict) and isinstance(p.get("url"), str) and p["url"] not in nice_set
    ]

    ws_target = discover_ws_target()
    target_desc = (
        f"google:204 + diep.io + directory.diep.io + wss://{ws_target[0]}{ws_target[1]} + browser-e2e"
        if ws_target
        else "google:204 + diep.io + directory.diep.io + browser-e2e"
    )
    ctx = ssl.create_default_context()

    def check_one(item):
        prio, url = item
        if probe_google_fast(url) is None:
            return None
        m_ms = probe_https_target(url, ctx, "diep.io", "/", "diep.io")
        if m_ms is None:
            return None
        d_ms = probe_https_target(url, ctx, "directory.diep.io", "/best-region", '"regions"')
        if d_ms is None:
            return None
        if ws_target:
            w_ms = probe_wss_target(url, ctx, ws_target[0], ws_target[1])
            if w_ms is None:
                return None
            lat = w_ms
        else:
            lat = (m_ms + d_ms) // 2
        return {"url": url, "latencyMs": lat, "priority": prio}

    live_map: dict[str, dict] = {}
    scanned_this_run = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as ex:
        refresh_items = [(0, u) for u in nice_list] + [(1, u) for u in prev_live_data]
        if refresh_items:
            for res in ex.map(check_one, refresh_items):
                if res is not None:
                    live_map[res["url"]] = res

        unchecked = [u for u in data_list if u not in checked_set]
        for idx in range(0, len(unchecked), BATCH_SIZE):
            elapsed = time.monotonic() - t_start
            if elapsed >= RUN_BUDGET_SECS:
                print(f"Reached time budget ({elapsed:.1f}s >= {RUN_BUDGET_SECS}s); saving progress for next run.")
                break
            batch = unchecked[idx : idx + BATCH_SIZE]
            for res in ex.map(check_one, [(1, u) for u in batch]):
                if res is not None:
                    live_map[res["url"]] = res
            checked_set.update(batch)
            scanned_this_run += len(batch)

    remaining = len(data_list) - len(checked_set)
    completed_cycle = remaining <= 0 and len(data_list) > 0
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if completed_cycle:
        print(f"Completed full pass (cycle {cycle}) over all {len(data_list)} proxies! Resetting for next cycle.")
        next_state = {
            "cycle": cycle + 1,
            "checked": [],
            "lastCompletedAt": now_iso,
            "totalData": len(data_list),
            "checkedCount": 0,
            "remaining": len(data_list),
            "upstreamCounts": upstream_counts,
        }
    else:
        next_state = {
            "cycle": cycle,
            "checked": sorted(checked_set),
            "updatedAt": now_iso,
            "totalData": len(data_list),
            "checkedCount": len(checked_set),
            "remaining": remaining,
            "upstreamCounts": upstream_counts,
        }

    candidates = sorted(live_map.values(), key=lambda x: (x["priority"], x["latencyMs"]))
    out = {
        "updatedAt": now_iso,
        "probeTarget": target_desc,
        "cycle": cycle,
        "totalInput": len(nice_list) + len(data_list),
        "checkedSoFar": len(checked_set),
        "remainingInCycle": remaining,
        "scannedThisRun": scanned_this_run,
        "stage4Count": len(candidates),
        "liveCount": len(candidates),
        "upstreamCounts": upstream_counts,
        "proxies": candidates,
    }
    with open(CANDIDATES_FILE, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
        f.write("\n")
    if os.environ.get("SKIP_BROWSER_E2E") == "1":
        with open(OUT_FILE, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=2)
            f.write("\n")
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(next_state, f, indent=2)
        f.write("\n")

    print(
        f"Stage 1-4 done in {time.monotonic() - t_start:.1f}s: cycle={cycle}, "
        f"scanned={scanned_this_run}, checked={len(checked_set)}/{len(data_list)}, "
        f"remaining={remaining}, stage4_candidates={len(candidates)}"
    )


if __name__ == "__main__":
    main()
