#!/usr/bin/env python3
"""
pattern_reverse_engineer.py — Extract URL DNA and generate hypothesized mirrors.

Reads channels.json, decomposes every URL into structural patterns,
discovers the 'parent underlying CDN', and generates fallback/mirror URLs.
Writes enriched records back to channels.json.
"""
from __future__ import annotations
import json, re, hashlib, os, sys
from urllib.parse import urlparse, urlunparse, parse_qs, urlencode
from collections import defaultdict, Counter
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Set, Tuple

DB_PATH = os.environ.get("DB_PATH", "db/channels.json")


@dataclass
class UrlPattern:
    """Decomposed URL structure."""
    original: str
    scheme: str
    netloc: str
    domain: str
    port: str
    path: str
    path_segments: List[str]
    query_params: Dict[str, List[str]]
    fragment: str

    # Derived
    is_xtream: bool = False
    is_stalker: bool = False
    is_hls_master: bool = False
    is_hls_variant: bool = False
    is_auth_token: bool = False
    is_ip_based: bool = False
    parent_cdn_hint: str = ""

    # Pattern signatures
    path_signature: str = ""
    query_signature: str = ""
    auth_type: str = ""  # xtream, stalker, token, none


class PatternReverseEngineer:
    """Reverse-engineer stream URL patterns to find parent CDNs and mirrors."""

    # Known CDN / reseller domain mappings (discovered → likely parent)
    CDN_PARENT_MAP = {
        "1tv41.icu": "mass_relay_a",
        "p2premium.club": "mass_relay_b",
        "mundo2.pro": "mundo_relay",
        "mundo2.vip": "mundo_vip",
        "flixtv.uk": "flixtv_cdn",
        "flixtv.host": "flixtv_backup",
        "dplatino.net": "platinum_relay",
        "ceoapps.org": "ceoapps_relay",
        "jmp2.uk": "jmp_proxy",
        "162.55.97.99": "xtream_panel_direct",
    }

    # Known Xtream path patterns
    XTREAM_PATTERNS = [
        r"^/live/([^/]+)/([^/]+)/(\d+)\.ts$",
        r"^/movie/([^/]+)/([^/]+)/(\d+)\.[^/]+$",
        r"^/series/([^/]+)/([^/]+)/(\d+)/(\d+)/(\d+)\.[^/]+$",
        r"^/([^/]+)/([^/]+)/(\d+)$",  # short form
    ]

    # Known Stalker path patterns
    STALKER_PATTERNS = [
        r"stalker_portal",
        r"server/load\.php",
        r"type=stb",
        r"type=itv",
        r"action=handshake",
        r"action=create_link",
    ]

    # Domain pattern families (same operator, different TLD/port)
    DOMAIN_FAMILIES = [
        ["1tv41.icu", "1tv41.com", "1tv41.net", "1tv41.org"],
        ["p2premium.club", "p2premium.net", "p2premium.tv"],
        ["mundo2.pro", "mundo2.vip", "mundo2.tv", "mundo2.net"],
        ["flixtv.uk", "flixtv.host", "flixtv.tv", "flixtv.net"],
        ["dplatino.net", "dplatino.tv", "dplatino.pro"],
    ]

    def __init__(self):
        self.patterns: Dict[str, UrlPattern] = {}
        self.domain_stats: Counter = Counter()
        self.path_signatures: Counter = Counter()
        self.query_signatures: Counter = Counter()
        self.auth_types: Counter = Counter()

    def analyze(self, records: List[dict]) -> List[dict]:
        """Analyze all records and enrich with pattern data + hypothesized mirrors."""
        print(f"[PATTERN] Analyzing {len(records)} records...")

        # Phase 1: Decompose every URL
        for rec in records:
            url = rec.get("url", "")
            if not url:
                continue
            pat = self._decompose(url)
            self.patterns[url] = pat
            self.domain_stats[pat.domain] += 1
            self.path_signatures[pat.path_signature] += 1
            self.query_signatures[pat.query_signature] += 1
            self.auth_types[pat.auth_type] += 1

        print(f"[PATTERN] Unique domains: {len(self.domain_stats)}")
        print(f"[PATTERN] Auth types: {dict(self.auth_types.most_common(10))}")

        # Phase 2: Generate mirrors and enrich records
        enriched = []
        for rec in records:
            url = rec.get("url", "")
            pat = self.patterns.get(url)
            if not pat:
                enriched.append(rec)
                continue

            rec["url_pattern"] = asdict(pat)
            rec["parent_cdn"] = pat.parent_cdn_hint
            rec["auth_type"] = pat.auth_type

            # Generate hypothesized mirrors
            mirrors = self._generate_mirrors(pat)
            rec["hypothesized_mirrors"] = mirrors

            # Generate fallback chain
            fallbacks = self._generate_fallbacks(pat, mirrors)
            rec["fallback_chain"] = fallbacks

            # Generate path variants (different endpoints for same content)
            variants = self._generate_variants(pat)
            rec["path_variants"] = variants

            enriched.append(rec)

        return enriched

    def _decompose(self, url: str) -> UrlPattern:
        parsed = urlparse(url)
        domain = parsed.netloc.split(":")[0]
        port = parsed.netloc.split(":")[1] if ":" in parsed.netloc else ""
        segments = [s for s in parsed.path.split("/") if s]
        qparams = parse_qs(parsed.query)

        # Detect type
        is_xtream = any(re.search(p, parsed.path) for p in self.XTREAM_PATTERNS)
        is_stalker = any(re.search(p, parsed.path) for p in self.STALKER_PATTERNS)
        is_hls_master = parsed.path.endswith(".m3u8") or parsed.path.endswith(".m3u")
        is_hls_variant = ".ts" in parsed.path or ".aac" in parsed.path
        is_auth_token = bool(qparams) and any(
            k.lower() in ["token", "auth", "signature", "expires", "jwt", "mac", "sn"]
            for k in qparams.keys()
        )
        is_ip = bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", domain))

        # Path signature (replace IDs with placeholders)
        path_sig = self._path_signature(parsed.path)
        query_sig = self._query_signature(qparams)

        # Auth type
        if is_xtream:
            auth_type = "xtream"
        elif is_stalker:
            auth_type = "stalker"
        elif "token" in qparams or "auth" in qparams or "signature" in qparams:
            auth_type = "token"
        elif "mac" in qparams or "sn" in qparams:
            auth_type = "mac"
        elif qparams:
            auth_type = "param"
        else:
            auth_type = "none"

        # Parent CDN hint
        parent = self.CDN_PARENT_MAP.get(domain, "")
        if not parent and is_ip:
            parent = "direct_ip"

        return UrlPattern(
            original=url,
            scheme=parsed.scheme,
            netloc=parsed.netloc,
            domain=domain,
            port=port,
            path=parsed.path,
            path_segments=segments,
            query_params={k: v for k, v in qparams.items()},
            fragment=parsed.fragment,
            is_xtream=is_xtream,
            is_stalker=is_stalker,
            is_hls_master=is_hls_master,
            is_hls_variant=is_hls_variant,
            is_auth_token=is_auth_token,
            is_ip_based=is_ip,
            parent_cdn_hint=parent,
            path_signature=path_sig,
            query_signature=query_sig,
            auth_type=auth_type,
        )

    def _path_signature(self, path: str) -> str:
        """Replace variable segments with placeholders."""
        sig = path
        # Replace numeric IDs
        sig = re.sub(r"/\d+\.ts$", "/{id}.ts", sig)
        sig = re.sub(r"/\d+\.m3u8$", "/{id}.m3u8", sig)
        sig = re.sub(r"/\d+\.mp4$", "/{id}.mp4", sig)
        sig = re.sub(r"/\d+$", "/{id}", sig)
        # Replace usernames/passwords in Xtream paths
        sig = re.sub(r"/live/[^/]+/[^/]+/", "/live/{user}/{pass}/", sig)
        sig = re.sub(r"/movie/[^/]+/[^/]+/", "/movie/{user}/{pass}/", sig)
        sig = re.sub(r"/series/[^/]+/[^/]+/", "/series/{user}/{pass}/", sig)
        return sig

    def _query_signature(self, qparams: dict) -> str:
        """Create a signature of query parameter keys."""
        keys = sorted(qparams.keys())
        return "&".join(keys)

    def _generate_mirrors(self, pat: UrlPattern) -> List[str]:
        """Generate hypothesized mirror URLs based on pattern."""
        mirrors = []

        # Try same path on different domains in family
        for family in self.DOMAIN_FAMILIES:
            if pat.domain in family:
                for alt_domain in family:
                    if alt_domain != pat.domain:
                        alt_netloc = alt_domain
                        if pat.port:
                            alt_netloc += f":{pat.port}"
                        alt_url = urlunparse((
                            pat.scheme, alt_netloc, pat.path,
                            "", urlencode(pat.query_params, doseq=True), pat.fragment
                        ))
                        mirrors.append(alt_url)

        # Try HTTP vs HTTPS flip
        alt_scheme = "https" if pat.scheme == "http" else "http"
        mirrors.append(urlunparse((
            alt_scheme, pat.netloc, pat.path,
            "", urlencode(pat.query_params, doseq=True), pat.fragment
        )))

        # For Xtream URLs, try common port variants
        if pat.is_xtream and pat.port in ["80", "443", ""]:
            for alt_port in ["8080", "8000", "25463", "12972"]:
                alt_netloc = f"{pat.domain}:{alt_port}"
                mirrors.append(urlunparse((
                    pat.scheme, alt_netloc, pat.path,
                    "", urlencode(pat.query_params, doseq=True), pat.fragment
                )))

        return mirrors[:20]  # cap at 20

    def _generate_fallbacks(self, pat: UrlPattern, mirrors: List[str]) -> List[str]:
        """Generate ordered fallback chain (best first)."""
        chain = [pat.original]

        # Add mirrors that change domain but keep auth
        for m in mirrors:
            if m not in chain:
                chain.append(m)

        # For token-based URLs, try stripping token (sometimes works)
        if pat.is_auth_token and pat.query_params:
            stripped_qs = {k: v for k, v in pat.query_params.items() 
                          if k.lower() not in ["token", "auth", "signature", "expires"]}
            if stripped_qs:
                stripped = urlunparse((
                    pat.scheme, pat.netloc, pat.path,
                    "", urlencode(stripped_qs, doseq=True), pat.fragment
                ))
                if stripped not in chain:
                    chain.append(stripped)

        return chain[:10]

    def _generate_variants(self, pat: UrlPattern) -> List[str]:
        """Generate path variants for same content."""
        variants = []

        # HLS master → variant playlist
        if pat.is_hls_master:
            # Try common variant names
            base = pat.path.rsplit(".", 1)[0]
            for suffix in ["_1080p", "_720p", "_480p", "_360p", "_high", "_mid", "_low"]:
                variants.append(urlunparse((
                    pat.scheme, pat.netloc, f"{base}{suffix}.m3u8",
                    "", urlencode(pat.query_params, doseq=True), ""
                )))

        # MPEG-TS → try HLS equivalent
        if pat.path.endswith(".ts"):
            base = pat.path.rsplit(".", 1)[0]
            variants.append(urlunparse((
                pat.scheme, pat.netloc, f"{base}.m3u8",
                "", urlencode(pat.query_params, doseq=True), ""
            )))

        return variants[:10]

    def dump_stats(self, out_path: str = "db/pattern_stats.json") -> None:
        """Dump pattern statistics for analysis."""
        stats = {
            "domain_stats": dict(self.domain_stats.most_common(100)),
            "path_signatures": dict(self.path_signatures.most_common(100)),
            "query_signatures": dict(self.query_signatures.most_common(50)),
            "auth_types": dict(self.auth_types.most_common(10)),
            "cdn_parent_map": self.CDN_PARENT_MAP,
        }
        os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
        with open(out_path, "w") as fh:
            json.dump(stats, fh, separators=(",", ":"))
        print(f"[PATTERN] Stats written to {out_path}")


def main():
    print("[PATTERN] Loading channels.json...")
    with open(DB_PATH, "r", encoding="utf-8") as fh:
        records = json.load(fh)

    engine = PatternReverseEngineer()
    enriched = engine.analyze(records)
    engine.dump_stats()

    # Write back
    with open(DB_PATH, "w", encoding="utf-8") as fh:
        json.dump(enriched, fh, ensure_ascii=False, separators=(",", ":"))

    sz = os.path.getsize(DB_PATH)
    print(f"[PATTERN] Enriched DB written: {sz:,} bytes")
    print(f"[PATTERN] Records: {len(enriched)}")


if __name__ == "__main__":
    main()
