#!/usr/bin/env python3
"""
scan_24.py — Scan /24 ranges for open HTTP/HTTPS ports using subprocess curl.
No Python socket operations. Pure subprocess for reliability.
"""
import subprocess, json, os, time
from concurrent.futures import ThreadPoolExecutor, as_completed

RANGES = [
    "162.55.97.0/24",   # Xtream panel known
    "103.143.17.0/24",  # From Frog King analysis
    "8.147.223.0/24",   # From Frog King analysis
]
PORTS = [80, 443, 8080, 8000, 12972, 25463, 25461, 9000]
TIMEOUT = 5
MAX_WORKERS = 50
OUT_PATH = "db/scan_24_results.json"

def check_ip_port(ip, port):
    """Use curl to check if port is open. Returns dict or None."""
    url = f"http://{ip}:{port}"
    try:
        r = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}|%{content_type}|%{time_total}",
             "--max-time", str(TIMEOUT), "--connect-timeout", "2", url],
            capture_output=True, text=True, timeout=TIMEOUT + 2
        )
        if r.returncode == 0 and r.stdout:
            parts = r.stdout.strip().split("|")
            status = parts[0]
            ct = parts[1] if len(parts) > 1 else ""
            latency = parts[2] if len(parts) > 2 else "0"
            if status and status != "000":
                return {
                    "ip": ip, "port": port, "status": status,
                    "content_type": ct, "latency_sec": float(latency),
                    "url": url, "scheme": "http"
                }
    except Exception:
        pass

    # Try HTTPS
    url = f"https://{ip}:{port}"
    try:
        r = subprocess.run(
            ["curl", "-s", "-k", "-o", "/dev/null", "-w", "%{http_code}|%{content_type}|%{time_total}",
             "--max-time", str(TIMEOUT), "--connect-timeout", "2", url],
            capture_output=True, text=True, timeout=TIMEOUT + 2
        )
        if r.returncode == 0 and r.stdout:
            parts = r.stdout.strip().split("|")
            status = parts[0]
            ct = parts[1] if len(parts) > 1 else ""
            latency = parts[2] if len(parts) > 2 else "0"
            if status and status != "000":
                return {
                    "ip": ip, "port": port, "status": status,
                    "content_type": ct, "latency_sec": float(latency),
                    "url": url, "scheme": "https"
                }
    except Exception:
        pass
    return None

def expand_cidr(cidr):
    """Expand /24 CIDR to list of IPs."""
    base, mask = cidr.split("/")
    if mask != "24":
        return []
    octets = base.split(".")
    return [f"{octets[0]}.{octets[1]}.{octets[2]}.{i}" for i in range(1, 255)]

def main():
    all_ips = []
    for cidr in RANGES:
        all_ips.extend(expand_cidr(cidr))

    total_checks = len(all_ips) * len(PORTS)
    print(f"[SCAN] {len(all_ips)} IPs x {len(PORTS)} ports = {total_checks} checks")
    print(f"[SCAN] Using {MAX_WORKERS} workers, timeout={TIMEOUT}s")

    found = []
    checked = 0

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futures = {}
        for ip in all_ips:
            for port in PORTS:
                f = ex.submit(check_ip_port, ip, port)
                futures[f] = (ip, port)

        for future in as_completed(futures):
            checked += 1
            result = future.result()
            if result:
                found.append(result)
                print(f"  [HIT] {result['url']} -> {result['status']} ({result['content_type']})")
            if checked % 500 == 0:
                print(f"  [SCAN] {checked}/{total_checks} done, {len(found)} hits")

    print(f"\n[SCAN] Complete: {len(found)} open ports found")

    with open(OUT_PATH, "w") as f:
        json.dump({
            "found": found,
            "total_checked": checked,
            "timestamp": time.time(),
            "ranges": RANGES,
            "ports": PORTS,
        }, f, separators=(",", ":"))
    print(f"[SCAN] Results written to {OUT_PATH}")

if __name__ == "__main__":
    main()
