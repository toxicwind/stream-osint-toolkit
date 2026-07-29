#!/usr/bin/env python3
"""
stream_resolver.py — Discover new streams by reverse-engineering URL patterns.

Analyzes working URLs in the DB, extracts structural DNA, and generates
hypothesized new URLs for the same or similar content. Adds them as new
DB entries with source='auto_discovered'.
"""
from __future__ import annotations
import json, os, re, hashlib
from urllib.parse import urlparse, urlunparse, urlencode
from collections import defaultdict, Counter
from typing import Dict, List, Optional, Set, Tuple

DB_PATH = os.environ.get("DB_PATH", "db/channels.json")
MAX_NEW = int(os.environ.get("MAX_NEW", "10000"))


class StreamResolver:
    """Reverse-engineer stream URLs to discover new endpoints."""

    # Known Xtream panel port patterns
    XTREAM_PORTS = [80, 8080, 8000, 25463, 12972, 25461, 80, 443]

    # Common path patterns for IPTV panels
    PANEL_PATHS = [
        "/live/{user}/{passwd}/{id}.ts",
        "/movie/{user}/{passwd}/{id}.mp4",
        "/series/{user}/{passwd}/{id}.mp4",
        "/{user}/{passwd}/{id}",
        "/stream/{id}",
        "/hls/{id}",
        "/{id}/live",
    ]

    # Known working credentials from the DB
    CREDENTIALS = [
        ("Petko_Vitezevo", "D3ZpmZMmnX"),
    ]

    # Domain mutations to try
    DOMAIN_MUTATIONS = [
        lambda d: d.replace(".icu", ".com"),
        lambda d: d.replace(".club", ".net"),
        lambda d: d.replace(".pro", ".tv"),
        lambda d: d.replace(".vip", ".net"),
        lambda d: d.replace(".host", ".tv"),
        lambda d: d.replace(".uk", ".com"),
        lambda d: d.replace(".net", ".tv"),
        lambda d: d.replace(".org", ".com"),
        lambda d: d.replace(".tv", ".net"),
        lambda d: f"www.{d}",
        lambda d: d.replace("www.", ""),
    ]

    def __init__(self):
        self.existing_urls: Set[str] = set()
        self.existing_hashes: Set[str] = set()
        self.pattern_stats: Counter = Counter()
        self.new_entries: List[dict] = []

    def load_db(self) -> List[dict]:
        print(f"[RESOLVER] Loading {DB_PATH}")
        with open(DB_PATH, "r", encoding="utf-8") as fh:
            records = json.load(fh)
        for r in records:
            url = r.get("url", "")
            self.existing_urls.add(url)
            self.existing_hashes.add(hashlib.sha256(url.encode()).hexdigest()[:16])
        print(f"[RESOLVER] Loaded {len(records)} existing, {len(self.existing_urls)} unique URLs")
        return records

    def resolve(self, records: List[dict]) -> List[dict]:
        """Generate new entries from pattern analysis."""
        # Extract all unique domains and their patterns
        domain_patterns: Dict[str, List[dict]] = defaultdict(list)
        for r in records:
            domain = r.get("domain", "")
            if domain:
                domain_patterns[domain].append(r)

        print(f"[RESOLVER] Analyzing {len(domain_patterns)} domains...")

        # For each domain with working URLs, generate mutations
        for domain, recs in domain_patterns.items():
            if len(recs) < 5:  # skip sparse domains
                continue

            # Analyze path patterns
            path_sigs = Counter()
            for r in recs:
                path = r.get("path", "")
                sig = self._path_signature(path)
                path_sigs[sig] += 1

            # Get top path pattern
            if not path_sigs:
                continue
            top_sig, count = path_sigs.most_common(1)[0]

            # Only process if we have enough samples
            if count < 3:
                continue

            # Generate domain mutations
            for mutator in self.DOMAIN_MUTATIONS:
                try:
                    new_domain = mutator(domain)
                except Exception:
                    continue
                if new_domain == domain:
                    continue
                if new_domain in domain_patterns:
                    continue  # already known

                # Generate sample URLs using the top pattern
                for r in recs[:min(5, len(recs))]:
                    new_url = self._mutate_url(r, new_domain, top_sig)
                    if new_url and new_url not in self.existing_urls:
                        new_entry = self._create_entry(r, new_url, "domain_mutation")
                        self.new_entries.append(new_entry)
                        self.existing_urls.add(new_url)

                        if len(self.new_entries) >= MAX_NEW:
                            print(f"[RESOLVER] Reached MAX_NEW={MAX_NEW}")
                            return records + self.new_entries

            # Generate port mutations for IP-based domains
            for r in recs:
                parsed = urlparse(r.get("url", ""))
                netloc = parsed.netloc
                if ":" not in netloc:
                    continue
                domain_part, port_part = netloc.rsplit(":", 1)
                try:
                    current_port = int(port_part)
                except Exception:
                    continue

                for alt_port in self.XTREAM_PORTS:
                    if alt_port == current_port:
                        continue
                    new_netloc = f"{domain_part}:{alt_port}"
                    new_url = urlunparse((
                        parsed.scheme, new_netloc, parsed.path,
                        parsed.params, parsed.query, parsed.fragment
                    ))
                    if new_url not in self.existing_urls:
                        new_entry = self._create_entry(r, new_url, "port_mutation")
                        self.new_entries.append(new_entry)
                        self.existing_urls.add(new_url)

                        if len(self.new_entries) >= MAX_NEW:
                            print(f"[RESOLVER] Reached MAX_NEW={MAX_NEW}")
                            return records + self.new_entries

        # Generate Xtream credential permutations for known panels
        for r in records:
            if r.get("auth_type") == "xtream":
                for user, passwd in self.CREDENTIALS:
                    new_url = self._swap_xtream_creds(r, user, passwd)
                    if new_url and new_url not in self.existing_urls:
                        new_entry = self._create_entry(r, new_url, "credential_permutation")
                        self.new_entries.append(new_entry)
                        self.existing_urls.add(new_url)

                        if len(self.new_entries) >= MAX_NEW:
                            print(f"[RESOLVER] Reached MAX_NEW={MAX_NEW}")
                            return records + self.new_entries

        # Generate ID enumeration for numeric stream IDs
        for r in records:
            url = r.get("url", "")
            m = re.search(r"/(\d+)(?:\.ts|\.m3u8|\.mp4)?(?:\?|$)", url)
            if m:
                base_id = int(m.group(1))
                # Try adjacent IDs
                for delta in [-1, 1, -2, 2, -5, 5, 10, -10]:
                    new_id = base_id + delta
                    if new_id <= 0:
                        continue
                    new_url = re.sub(
                        r"/(\d+)(\.ts|\.m3u8|\.mp4)?(\?|$)",
                        f"/{new_id}\\2\\3",
                        url,
                        count=1
                    )
                    if new_url not in self.existing_urls:
                        new_entry = self._create_entry(r, new_url, "id_enumeration")
                        self.new_entries.append(new_entry)
                        self.existing_urls.add(new_url)

                        if len(self.new_entries) >= MAX_NEW:
                            print(f"[RESOLVER] Reached MAX_NEW={MAX_NEW}")
                            return records + self.new_entries

        return records + self.new_entries

    def _path_signature(self, path: str) -> str:
        sig = path
        sig = re.sub(r"/\d+\.ts$", "/{id}.ts", sig)
        sig = re.sub(r"/\d+\.m3u8$", "/{id}.m3u8", sig)
        sig = re.sub(r"/\d+\.mp4$", "/{id}.mp4", sig)
        sig = re.sub(r"/\d+$", "/{id}", sig)
        sig = re.sub(r"/live/[^/]+/[^/]+/", "/live/{user}/{pass}/", sig)
        sig = re.sub(r"/movie/[^/]+/[^/]+/", "/movie/{user}/{pass}/", sig)
        return sig

    def _mutate_url(self, record: dict, new_domain: str, path_sig: str) -> Optional[str]:
        url = record.get("url", "")
        parsed = urlparse(url)
        port = ""
        if ":" in parsed.netloc:
            port = ":" + parsed.netloc.split(":")[1]
        new_netloc = new_domain + port
        return urlunparse((
            parsed.scheme, new_netloc, parsed.path,
            parsed.params, parsed.query, parsed.fragment
        ))

    def _swap_xtream_creds(self, record: dict, user: str, passwd: str) -> Optional[str]:
        url = record.get("url", "")
        # Pattern: /live/USER/PASS/ID.ts or similar
        new_url = re.sub(
            r"/(live|movie|series)/[^/]+/[^/]+/",
            f"/\\1/{user}/{passwd}/",
            url
        )
        return new_url if new_url != url else None

    def _create_entry(self, base_record: dict, new_url: str, discovery_method: str) -> dict:
        """Create a new DB entry based on a template record."""
        parsed = urlparse(new_url)
        domain = parsed.netloc.split(":")[0]
        port = parsed.netloc.split(":")[1] if ":" in parsed.netloc else ""

        entry = dict(base_record)
        entry["id"] = f"auto_{hashlib.sha256(new_url.encode()).hexdigest()[:12]}"
        entry["url"] = new_url
        entry["domain"] = domain
        entry["port"] = port
        entry["netloc"] = parsed.netloc
        entry["path"] = parsed.path
        entry["query"] = parsed.query
        entry["url_hash"] = hashlib.sha256(new_url.encode()).hexdigest()[:16]
        entry["source_file"] = "auto_discovered"
        entry["discovery_method"] = discovery_method
        entry["verification_status"] = "pending"
        entry["parent_id"] = base_record.get("id", "")
        entry["parent_url"] = base_record.get("url", "")
        entry["title"] = f"[AUTO] {base_record.get('title', 'Unknown')}"
        return entry


def main():
    resolver = StreamResolver()
    records = resolver.load_db()

    print(f"[RESOLVER] Starting pattern resolution...")
    all_records = resolver.resolve(records)

    print(f"[RESOLVER] Generated {len(resolver.new_entries)} new entries")
    print(f"[RESOLVER] Total DB size: {len(all_records)}")

    # Write back
    tmp_path = DB_PATH + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(all_records, fh, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp_path, DB_PATH)

    sz = os.path.getsize(DB_PATH)
    print(f"[RESOLVER] DB written: {sz:,} bytes")

    # Discovery method stats
    methods = Counter(e.get("discovery_method", "unknown") for e in resolver.new_entries)
    print(f"[RESOLVER] Discovery methods: {dict(methods)}")


if __name__ == "__main__":
    main()
