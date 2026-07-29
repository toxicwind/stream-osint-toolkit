#!/usr/bin/env python3
"""
subdomain_enum.py — Enumerate subdomains using public cert transparency logs.
No API keys needed. Uses crt.sh, certspotter, and DNS brute force.
"""
import subprocess, json, re, os, time

DOMAINS = [
    "1tv41.icu", "p2premium.club", "mundo2.pro", "mundo2.vip",
    "flixtv.uk", "flixtv.host", "dplatino.net", "ceoapps.org",
    "jmp2.uk", "moonshot.cn", "kimi.com", "kimi.team",
]
OUT_PATH = "db/subdomains.json"

def crt_sh(domain):
    """Query crt.sh for subdomains."""
    try:
        r = subprocess.run(
            ["curl", "-s", f"https://crt.sh/?q=%.{domain}&output=json"],
            capture_output=True, text=True, timeout=20
        )
        data = json.loads(r.stdout)
        subs = set()
        for entry in data:
            name = entry.get("name_value", "")
            for sub in name.split("\n"):
                sub = sub.strip().lstrip("*.")
                if sub.endswith(domain) and sub != domain:
                    subs.add(sub)
        return sorted(subs)
    except Exception as e:
        return []

def certspotter(domain):
    """Query CertSpotter API (no key needed for basic)."""
    try:
        r = subprocess.run(
            ["curl", "-s", f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"],
            capture_output=True, text=True, timeout=20
        )
        data = json.loads(r.stdout)
        subs = set()
        for entry in data:
            for name in entry.get("dns_names", []):
                name = name.strip().lstrip("*.")
                if name.endswith(domain) and name != domain:
                    subs.add(name)
        return sorted(subs)
    except Exception:
        return []

def dns_brute(domain, wordlist=None):
    """Brute force common subdomains via dig."""
    common = wordlist or [
        "www", "api", "app", "admin", "panel", "stream", "live",
        "vod", "cdn", "edge", "origin", "backup", "dev", "test",
        "staging", "proxy", "gateway", "auth", "login", "portal",
        "player", "embed", "m3u8", "hls", "dash", "rtmp",
    ]
    found = []
    for sub in common:
        fqdn = f"{sub}.{domain}"
        try:
            r = subprocess.run(
                ["dig", "+short", fqdn],
                capture_output=True, text=True, timeout=3
            )
            ips = [l.strip() for l in r.stdout.strip().split("\n") 
                   if l.strip() and re.match(r"^\d+\.\d+\.\d+\.\d+$", l.strip())]
            if ips:
                found.append({"subdomain": fqdn, "ips": ips})
                print(f"  [DNS] {fqdn} -> {ips}")
        except Exception:
            pass
    return found

def main():
    all_results = {}
    for domain in DOMAINS:
        print(f"\n[SUB] Enumerating {domain}...")
        subs = set()

        # crt.sh
        crt = crt_sh(domain)
        subs.update(crt)
        print(f"  crt.sh: {len(crt)} subdomains")

        # certspotter
        cs = certspotter(domain)
        subs.update(cs)
        print(f"  certspotter: {len(cs)} subdomains")

        # DNS brute
        brute = dns_brute(domain)
        for b in brute:
            subs.add(b["subdomain"])
        print(f"  DNS brute: {len(brute)} subdomains")

        all_results[domain] = {
            "subdomains": sorted(subs),
            "dns_brute": brute,
            "total": len(subs),
        }

    with open(OUT_PATH, "w") as f:
        json.dump(all_results, f, separators=(",", ":"))
    print(f"\n[SUB] Wrote results to {OUT_PATH}")
    total = sum(v["total"] for v in all_results.values())
    print(f"[SUB] Total subdomains found: {total}")

if __name__ == "__main__":
    main()
