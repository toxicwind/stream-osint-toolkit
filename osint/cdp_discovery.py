#!/usr/bin/env python3
"""
cdp_discovery.py — Use Chrome DevTools Protocol to discover stream endpoints.
Navigates to known IPTV panels, extracts network requests, finds HLS/M3U8 URLs.
"""
import json, subprocess, sys, time, os

CDP_PORT = int(os.environ.get("CDP_PORT", "9222"))
TARGETS = [
    "http://162.55.97.99:12972",  # Xtream panel
    "https://darrenrok.github.io/Dji-you/",
]

def cdp_cmd(method, params=None):
    """Send CDP command via curl."""
    url = f"http://localhost:{CDP_PORT}/json/version"
    r = subprocess.run(
        ["curl", "-s", url],
        capture_output=True, text=True
    )
    if r.returncode != 0:
        print(f"[CDP] Cannot connect to Chrome on port {CDP_PORT}")
        return None

    # Get websocket URL
    try:
        info = json.loads(r.stdout)
        ws_url = info.get("webSocketDebuggerUrl", "")
    except Exception:
        print(f"[CDP] Invalid response: {r.stdout[:200]}")
        return None

    # Use websocat or wscat if available, else fallback to curl + CDP HTTP
    # CDP also has HTTP endpoint: /json/new?{url} then /json/close/{id}
    return ws_url

def discover_via_cdp():
    """Main discovery loop using CDP."""
    print("[CDP] Starting discovery...")
    ws_url = cdp_cmd("")
    if not ws_url:
        print("[CDP] No CDP endpoint found. Is Chrome running with --remote-debugging-port?")
        return []

    print(f"[CDP] Connected: {ws_url[:60]}...")

    # For each target, navigate and capture network
    discovered = []
    for target in TARGETS:
        print(f"[CDP] Navigating to {target}...")
        # Use CDP HTTP API to create a new tab
        r = subprocess.run(
            ["curl", "-s", f"http://localhost:{CDP_PORT}/json/new?{target}"],
            capture_output=True, text=True
        )
        try:
            tab = json.loads(r.stdout)
            tab_id = tab.get("id", "")
        except Exception:
            continue

        time.sleep(3)  # Let page load

        # Get network log via CDP
        # In real implementation, we'd use websocket to send Network.enable
        # then collect Network.requestWillBeSent events
        # For now, use a simpler approach: grep the page source for URLs
        r2 = subprocess.run(
            ["curl", "-s", "-L", target],
            capture_output=True, text=True, timeout=15
        )
        if r2.returncode == 0:
            import re
            urls = re.findall(r'https?://[^\s"\'<>\)\]\}]+', r2.stdout)
            m3u8s = [u for u in urls if ".m3u8" in u or ".m3u" in u or "/live/" in u]
            discovered.extend(m3u8s)
            print(f"  Found {len(m3u8s)} stream URLs")

        # Close tab
        subprocess.run(
            ["curl", "-s", f"http://localhost:{CDP_PORT}/json/close/{tab_id}"],
            capture_output=True, text=True
        )

    return list(set(discovered))

def main():
    urls = discover_via_cdp()
    out_path = "db/cdp_discovered.json"
    with open(out_path, "w") as f:
        json.dump({"urls": urls, "count": len(urls, ensure_ascii=False, separators=(",", ":")), "timestamp": time.time()}, f)
    print(f"[CDP] Wrote {len(urls)} URLs to {out_path}")

if __name__ == "__main__":
    main()
