#!/usr/bin/env python3
"""
osint_master.py — Orchestrate the full JMP2 OSINT pipeline.

Phase 1: pattern_reverse_engineer.py
  → Decompose all URLs, extract structural DNA, generate fallback chains

Phase 2: stream_resolver.py
  → Discover new URLs via domain mutations, port scans, ID enumeration

Phase 3: osint_stream_probe.py
  → Async validate URLs through multi-fallback chains

Usage:
    DB_PATH=db/channels.json BATCH_SIZE=500 CONCURRENCY=100 python3 osint_master.py
"""
from __future__ import annotations
import os, sys, subprocess, time, json

def run_phase(name: str, cmd: list[str], env: dict = None) -> int:
    print(f"\n{'='*60}")
    print(f"PHASE: {name}")
    print(f"{'='*60}")
    t0 = time.time()

    merged_env = dict(os.environ)
    if env:
        merged_env.update(env)

    result = subprocess.run(
        cmd,
        env=merged_env,
        cwd=os.path.dirname(os.path.abspath(__file__)) + "/.."
    )

    elapsed = time.time() - t0
    print(f"[MASTER] Phase '{name}' completed in {elapsed:.1f}s (exit={result.returncode})")
    return result.returncode


def main():
    db_path = os.environ.get("DB_PATH", "db/channels.json")

    # Ensure DB exists
    if not os.path.exists(db_path):
        print(f"[MASTER] ERROR: DB not found: {db_path}")
        sys.exit(1)

    print(f"[MASTER] DB: {db_path}")
    print(f"[MASTER] Starting full OSINT pipeline...")

    # Phase 1: Pattern reverse engineering
    rc = run_phase(
        "Pattern Reverse Engineering",
        [sys.executable, "-m", "osint.pattern_reverse_engineer"],
        {"DB_PATH": db_path}
    )
    if rc != 0:
        print("[MASTER] WARNING: Phase 1 had errors, continuing...")

    # Phase 2: Stream resolution (discover new URLs)
    rc = run_phase(
        "Stream Resolution (Auto-Discovery)",
        [sys.executable, "-m", "osint.stream_resolver"],
        {"DB_PATH": db_path, "MAX_NEW": "10000"}
    )
    if rc != 0:
        print("[MASTER] WARNING: Phase 2 had errors, continuing...")

    # Phase 3: Async probing
    rc = run_phase(
        "Async Stream Probing",
        [sys.executable, "-m", "osint.osint_stream_probe"],
        {
            "DB_PATH": db_path,
            "BATCH_SIZE": "500",
            "CONCURRENCY": "100",
            "TIMEOUT": "8.0",
        }
    )
    if rc != 0:
        print("[MASTER] WARNING: Phase 3 had errors, continuing...")

    # Final stats
    print(f"\n{'='*60}")
    print("PIPELINE COMPLETE")
    print(f"{'='*60}")

    with open(db_path, "r", encoding="utf-8") as fh:
        records = json.load(fh)

    total = len(records)
    statuses = {}
    discovery_methods = {}
    for r in records:
        s = r.get("verification_status", "unknown")
        statuses[s] = statuses.get(s, 0) + 1
        d = r.get("discovery_method", "original")
        discovery_methods[d] = discovery_methods.get(d, 0) + 1

    print(f"Total records: {total}")
    print(f"Verification status: {statuses}")
    print(f"Discovery methods: {dict(list(discovery_methods.items())[:20])}")


if __name__ == "__main__":
    main()
