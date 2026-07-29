#!/usr/bin/env python3
"""
akamai_detector.py — Find Akamai and other CDN origins for stream URLs.
Uses HTTP headers, DNS resolution, and path pattern analysis.
"""
import subprocess, json, re, os, time
from urllib.parse import urlparse

OUT_PATH = "db/akamai_origins.json"

def detect_cdn(url):
    """Detect CDN provider and origin for a URL."""
    try:
        r = subprocess.run(
            ["curl", "-s", "-I", "-L", "-k", "--max-time", "10",
             "-H", "User-Agent: Mozilla/5.0", url],
            capture_output=True, text=True, timeout=12
        )
        headers = r.stdout.lower()

        cdn = "unknown"
        origin = ""

        if "akamai" in headers or "x-akamai" in headers:
            cdn = "akamai"
        elif "cloudfront" in headers or "x-amz-cf" in headers:
            cdn = "cloudfront"
        elif "fastly" in headers:
            cdn = "fastly"
        elif "cloudflare" in headers:
            cdn = "cloudflare"
        elif "edgecast" in headers:
            cdn = "edgecast"
        elif "level3" in headers or "l3-" in headers:
            cdn = "level3"

        # Try to find origin IP via DNS
        parsed = urlparse(url)
        domain = parsed.netloc.split(":")[0]

        dns_r = subprocess.run(
            ["dig", "+short", domain],
            capture_output=True, text=True, timeout=5
        )
        ips = [l.strip() for l in dns_r.stdout.strip().split("\n") if l.strip() and re.match(r"^\d+\.\d+\.\d+\.\d+$", l.strip())]

        return {
            "url": url,
            "cdn": cdn,
            "resolved_ips": ips,
            "domain": domain,
            "has_cdn_headers": cdn != "unknown",
        }
    except Exception as e:
        return {"url": url, "cdn": "error", "error": str(e)}

def main():
    # Load a sample of URLs from the DB
    db_path = "db/channels.jsonl"
    urls = []
    if os.path.exists(db_path):
        with open(db_path, "r") as f:
            for i, line in enumerate(f):
                if i >= 500:
                    break
                try:
                    r = json.loads(line)
                    urls.append(r.get("url", ""))
                except Exception:
                    pass

    print(f"[AKAMAI] Analyzing {len(urls)} URLs for CDN origins...")

    results = []
    for url in urls:
        if not url:
            continue
        result = detect_cdn(url)
        if result.get("has_cdn_headers") or result.get("resolved_ips"):
            results.append(result)
            print(f"  {result['cdn']:12s} {result['domain'][:40]:40s} {result.get('resolved_ips', [])}")

    with open(OUT_PATH, "w") as f:
        json.dump({
            "results": results,
            "cdn_counts": {},
            "timestamp": time.time(),
        }, f, separators=(",", ":"))

    print(f"\n[AKAMAI] Wrote {len(results)} CDN detections to {OUT_PATH}")

if __name__ == "__main__":
    main()
