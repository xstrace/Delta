#!/usr/bin/env python3
"""Live DNS liveness verifier for Delta domain KB entries.

Checks authoritative NS, apex A, and random-subdomain wildcard resolution for every
domain indicator in kb/, flagging NXDOMAIN or known domain-parking nameservers.
"""

from __future__ import annotations

import concurrent.futures
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.validator import load_kb_entities

PARKING_NS_HINTS = (
    "abovedomains.com",
    "sedoparking.com",
    "bodis.com",
    "parkingcrew.net",
    "dan.com",
    "afternic.com",
    "spaceship.net",
    "hugedomains.com",
)


def _dig(qname: str, rtype: str) -> list[str]:
    try:
        out = subprocess.check_output(
            ["dig", "+short", "+time=3", "+tries=1", rtype, qname],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        return [line.strip() for line in out.splitlines() if line.strip()]
    except Exception:
        return []


def check_domain(item: tuple[str, str, str]) -> tuple[str, str, str, list[str], list[str], list[str]]:
    eid, cat, pattern = item
    base = pattern[2:] if pattern.startswith("*.") else pattern
    if cat == "risky_tld":
        ns = _dig(f"{base}.", "NS")
        status = "LIVE-TLD" if ns else "DEAD"
        return eid, pattern, status, ns[:2], [], []
    ns = _dig(base, "NS")
    a = _dig(base, "A")
    wc = _dig(f"delta-liveness-9x8k2m.{base}", "A") if pattern.startswith("*.") else []

    ns_joined = " ".join(ns).lower()
    if any(p in ns_joined for p in PARKING_NS_HINTS):
        status = "PARKED"
    elif wc:
        status = "LIVE-WC"
    elif ns or a:
        status = "LIVE-ZONE"
    else:
        soa = _dig(base, "SOA")
        status = "LIVE-SOA" if soa else "DEAD"
    return eid, pattern, status, ns[:2], a[:2], wc[:2]


def main() -> int:
    entities, errors = load_kb_entities()
    if errors:
        print(f"KB load errors: {len(errors)}", file=sys.stderr)
        return 1

    targets = [(e.id, e.category, d.value) for e in entities for d in e.domains]
    if not targets:
        print("No domain indicators found in kb/.")
        return 0

    print(f"=== Delta Live DNS Verification ({len(targets)} indicators) ===")
    bad = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        for eid, pat, status, ns, a, wc in ex.map(check_domain, targets):
            print(f"  {status:9s} | {eid:20s} | {pat:30s} | NS={ns} | A={a} | WC={wc}")
            if status in ("DEAD", "PARKED"):
                bad += 1

    print(f"\nSummary: {len(targets) - bad}/{len(targets)} live, {bad} dead/parked.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
