#!/usr/bin/env python3
"""DoH-only domain health & parking auditor for Delta KB.

OPSEC & Reliability guarantees:
  1. Uses DNS-over-HTTPS (Cloudflare primary + Google fallback, or DELTA_DOH_URL / --doh-url)
     exclusively — ZERO plaintext UDP/53 queries that could trigger local SOC/NDR alerts.
  2. Never treats a single resolution failure as permanently dead: tracks consecutive
     failure strikes across distinct dates in .dns_health_state.json (gitignored).
     Only domains failing >= --min-strikes (default 3) distinct days escalate to STALE,
     while explicit domain-parking nameservers immediately alert as PARKED (FP hazard).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.doh import doh_query
from src.validator import load_kb_entities

STATE_FILE = ROOT / ".dns_health_state.json"
TODAY = datetime.now(timezone.utc).strftime("%Y-%m-%d")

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


def _load_state() -> Dict[str, dict]:
    if not STATE_FILE.exists():
        return {}
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_state(state: Dict[str, dict]) -> None:
    STATE_FILE.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def check_domain(
    item: Tuple[str, str, str],
    endpoints: Tuple[str, ...] | None = None,
) -> Tuple[str, str, str, List[str], List[str], List[str]]:
    eid, cat, pattern = item
    base = pattern[2:] if pattern.startswith("*.") else pattern

    if cat == "risky_tld":
        rc, ns = doh_query(f"{base}.", "NS", endpoints=endpoints)
        status = "LIVE-TLD" if ns else ("ERR-DOH" if rc == -1 else "UNRESOLVED")
        return eid, pattern, status, ns[:2], [], []

    rc_ns, ns = doh_query(base, "NS", endpoints=endpoints)
    rc_a, a = doh_query(base, "A", endpoints=endpoints)
    wc: List[str] = []
    if pattern.startswith("*."):
        _, wc = doh_query(f"delta-liveness-9x8k2m.{base}", "A", endpoints=endpoints)

    ns_joined = " ".join(ns).lower()
    if any(p in ns_joined for p in PARKING_NS_HINTS):
        status = "PARKED"
    elif wc:
        status = "LIVE-WC"
    elif ns or a:
        status = "LIVE-ZONE"
    else:
        rc_soa, soa = doh_query(base, "SOA", endpoints=endpoints)
        if soa:
            status = "LIVE-SOA"
        elif rc_ns == -1 and rc_a == -1 and rc_soa == -1:
            status = "ERR-DOH"
        else:
            status = "UNRESOLVED"
    return eid, pattern, status, ns[:2], a[:2], wc[:2]


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit Delta KB domains via DNS-over-HTTPS (DoH) with multi-day cooldown.")
    parser.add_argument("--doh-url", default="", help="Custom DoH JSON endpoint (e.g. https://dns.alidns.com/resolve)")
    parser.add_argument("--min-strikes", type=int, default=3, help="Distinct-day consecutive failures before marking STALE (default: 3)")
    parser.add_argument("--no-state", action="store_true", help="Do not read/write .dns_health_state.json")
    args = parser.parse_args()

    endpoints = (args.doh_url.strip(),) if args.doh_url.strip() else None

    entities, errors = load_kb_entities()
    if errors:
        print(f"KB load errors: {len(errors)}", file=sys.stderr)
        return 1

    targets = [(e.id, e.category, d.value) for e in entities for d in e.domains]
    if not targets:
        print("No domain indicators found in kb/.")
        return 0

    state = {} if args.no_state else _load_state()

    print(f"=== Delta DoH Domain Health Audit ({len(targets)} indicators | cooldown={args.min_strikes} days) ===")
    live_cnt = parked_cnt = transient_cnt = stale_cnt = doh_err_cnt = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        results = list(ex.map(lambda item: check_domain(item, endpoints=endpoints), targets))

    for eid, pat, status, ns, a, wc in results:
        display_status = status
        if status.startswith("LIVE"):
            live_cnt += 1
            state.pop(pat, None)
        elif status == "PARKED":
            parked_cnt += 1
        elif status == "ERR-DOH":
            doh_err_cnt += 1
        else:
            # UNRESOLVED: apply distinct-day strike hysteresis so temporary outages don't trigger deletion
            rec = state.get(pat) or {"strikes": 0, "first_failed": TODAY, "last_failed": ""}
            if rec["last_failed"] != TODAY:
                rec["strikes"] = int(rec.get("strikes", 0)) + 1
                rec["last_failed"] = TODAY
            state[pat] = rec
            if rec["strikes"] >= args.min_strikes:
                display_status = f"STALE({rec['strikes']}/{args.min_strikes})"
                stale_cnt += 1
            else:
                display_status = f"WARN({rec['strikes']}/{args.min_strikes})"
                transient_cnt += 1

        print(f"  {display_status:11s} | {eid:20s} | {pat:30s} | NS={ns} | A={a} | WC={wc}")

    if not args.no_state:
        _save_state(state)

    print(
        f"\nSummary (DoH): {live_cnt}/{len(targets)} live | "
        f"{transient_cnt} transient-warn (<{args.min_strikes}d) | "
        f"{stale_cnt} stale-candidate (>={args.min_strikes}d) | "
        f"{parked_cnt} parked (FP risk) | {doh_err_cnt} doh-network-err."
    )
    # Only fail non-zero on immediate FP hazard (PARKED) or confirmed multi-day STALE
    return 1 if (parked_cnt or stale_cnt) else 0


if __name__ == "__main__":
    sys.exit(main())
