#!/usr/bin/env python3
"""
osint_stream_probe.py — Async multi-fallback stream validator with DB mutation.

Reads channels.json, probes each URL through its fallback_chain,
updates verification_status, working_url, latency, and discovered mirrors.
Writes back to channels.json atomically.
"""
from __future__ import annotations
import asyncio, json, os, sys, time, logging
from dataclasses import dataclass
from typing import Dict, List, Optional, Set
from urllib.parse import urlparse

import aiohttp

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(message)s",
)
logger = logging.getLogger("osint_probe")

DB_PATH = os.environ.get("DB_PATH", "db/channels.json")
BATCH_SIZE = int(os.environ.get("BATCH_SIZE", "500"))
CONCURRENCY = int(os.environ.get("CONCURRENCY", "100"))
TIMEOUT = float(os.environ.get("TIMEOUT", "8.0"))


@dataclass
class ProbeResult:
    url: str
    status: int = 0
    ok: bool = False
    content_type: str = ""
    latency_ms: float = 0.0
    error: Optional[str] = None
    redirect_url: Optional[str] = None
    checked_at: float = 0.0


class OsintStreamProbe:
    """Probe streams through multi-fallback chains and mutate DB."""

    GOOD_STATUS = {200, 204, 301, 302, 307, 308}
    GOOD_CT = {
        "application/vnd.apple.mpegurl",
        "application/x-mpegurl",
        "audio/mpegurl",
        "video/mp2t",
        "video/mp4",
        "audio/aac",
        "audio/mp3",
        "application/octet-stream",
        "text/plain",
        "application/json",
    }

    def __init__(self, concurrency: int = 100, timeout: float = 8.0):
        self.concurrency = concurrency
        self.timeout = timeout
        self.semaphore = asyncio.Semaphore(concurrency)
        self.session: Optional[aiohttp.ClientSession] = None

    async def __aenter__(self):
        connector = aiohttp.TCPConnector(
            limit=200, ssl=False, enable_cleanup_closed=True, force_close=True
        )
        timeout = aiohttp.ClientTimeout(total=self.timeout, connect=5.0)
        self.session = aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/126.0.0.0 Safari/537.36"
                ),
                "Accept": "*/*",
                "Accept-Encoding": "identity",
                "Connection": "keep-alive",
            },
        )
        return self

    async def __aexit__(self, *args):
        if self.session:
            await self.session.close()

    async def probe_record(self, rec: dict) -> dict:
        """Probe a single record through its fallback chain. Mutates and returns."""
        chain = rec.get("fallback_chain", [rec.get("url", "")])
        if not chain or not chain[0]:
            rec["verification_status"] = "no_url"
            rec["last_probed"] = time.time()
            return rec

        # Try each URL in chain until one works
        for url in chain:
            result = await self._probe_url(url)

            if result.ok:
                rec["verification_status"] = "working"
                rec["working_url"] = url
                rec["working_latency_ms"] = result.latency_ms
                rec["working_content_type"] = result.content_type
                rec["working_status"] = result.status
                rec["last_probed"] = time.time()
                rec["probe_attempts"] = rec.get("probe_attempts", 0) + 1

                # If we found a working mirror different from original, note it
                if url != rec.get("url", ""):
                    mirrors = rec.get("discovered_mirrors", [])
                    if url not in mirrors:
                        mirrors.append(url)
                        rec["discovered_mirrors"] = mirrors

                return rec

        # None worked
        rec["verification_status"] = "dead"
        rec["last_probed"] = time.time()
        rec["probe_attempts"] = rec.get("probe_attempts", 0) + 1
        return rec

    async def _probe_url(self, url: str) -> ProbeResult:
        async with self.semaphore:
            t0 = time.perf_counter()
            try:
                async with self.session.head(
                    url, allow_redirects=True, ssl=False
                ) as resp:
                    latency = (time.perf_counter() - t0) * 1000
                    ct = resp.headers.get("Content-Type", "").split(";")[0].strip().lower()
                    redirect = str(resp.url) if str(resp.url) != url else None

                    ok = resp.status in self.GOOD_STATUS
                    if ok and ct:
                        ok = any(ct.startswith(g) for g in self.GOOD_CT) or ct == ""

                    return ProbeResult(
                        url=url,
                        status=resp.status,
                        ok=ok,
                        content_type=ct,
                        latency_ms=latency,
                        redirect_url=redirect,
                        checked_at=time.time(),
                    )
            except asyncio.TimeoutError:
                return ProbeResult(
                    url=url, status=0, ok=False, error="timeout",
                    latency_ms=(time.perf_counter() - t0) * 1000,
                    checked_at=time.time(),
                )
            except Exception as exc:
                return ProbeResult(
                    url=url, status=0, ok=False, error=str(exc)[:200],
                    latency_ms=(time.perf_counter() - t0) * 1000,
                    checked_at=time.time(),
                )

    async def probe_batch(self, records: List[dict]) -> List[dict]:
        """Probe a batch concurrently."""
        tasks = [self.probe_record(r) for r in records]
        return await asyncio.gather(*tasks, return_exceptions=True)


async def main():
    print(f"[PROBE] Loading DB from {DB_PATH}")
    with open(DB_PATH, "r", encoding="utf-8") as fh:
        records = json.load(fh)
    print(f"[PROBE] Total records: {len(records)}")

    # Filter to only records that haven't been probed recently or are new
    to_probe = [r for r in records if r.get("verification_status") in (None, "", "pending", "no_url")]
    print(f"[PROBE] Records to probe: {len(to_probe)}")

    if not to_probe:
        print("[PROBE] Nothing to probe. Exiting.")
        return

    # Limit batch
    to_probe = to_probe[:BATCH_SIZE]
    print(f"[PROBE] Probing batch of {len(to_probe)} (BATCH_SIZE={BATCH_SIZE})")

    async with OsintStreamProbe(concurrency=CONCURRENCY, timeout=TIMEOUT) as probe:
        results = await probe.probe_batch(to_probe)

    # Merge results back into full records
    result_map = {r.get("id", i): r for i, r in enumerate(results) if isinstance(r, dict)}
    updated = 0
    for i, rec in enumerate(records):
        rid = rec.get("id", i)
        if rid in result_map:
            records[i] = result_map[rid]
            updated += 1

    print(f"[PROBE] Updated {updated} records")

    # Write back
    tmp_path = DB_PATH + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(records, fh, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp_path, DB_PATH)

    sz = os.path.getsize(DB_PATH)
    print(f"[PROBE] DB written: {sz:,} bytes")

    # Stats
    statuses = {}
    for r in records:
        s = r.get("verification_status", "unknown")
        statuses[s] = statuses.get(s, 0) + 1
    print(f"[PROBE] Status distribution: {statuses}")


if __name__ == "__main__":
    asyncio.run(main())
