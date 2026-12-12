#!/usr/bin/env python3
"""Delta Intelligence Compiler: validates kb/ profiles and builds standard CSV feeds/."""

from __future__ import annotations

import csv
import hashlib
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.models import CSV_HEADERS, EntityProfile, UA_CATEGORY_TO_FILE
from src.validator import run_all_gates

FEEDS_DIR = ROOT / "feeds"
TODAY = datetime.now(timezone.utc).strftime("%Y-%m-%d")


def write_csv(path: Path, headers: List[str], rows: List[List[str]]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(headers)
        writer.writerows(rows)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()[:12]
    return digest


def build_useragent_feeds(entities: List[EntityProfile]) -> List[List[str]]:
    ua_dir = FEEDS_DIR / "useragent"
    by_cat: Dict[str, List[List[str]]] = defaultdict(list)
    all_rows: List[List[str]] = []

    for ent in entities:
        if ent.category not in UA_CATEGORY_TO_FILE:
            continue
        for ua in ent.user_agents:
            row = [
                ua.value,
                ent.category,
                ent.id,
                ua.confidence or ent.confidence,
                ua.action or ent.action,
                ua.evidence_type,
                ua.source,
                ua.first_seen or ent.first_seen or TODAY,
                ua.last_verified or ent.last_verified or TODAY,
            ]
            by_cat[ent.category].append(row)
            all_rows.append(row)

    manifest_rows: List[List[str]] = []

    for cat, filename in sorted(UA_CATEGORY_TO_FILE.items()):
        rows = sorted(by_cat.get(cat, []), key=lambda r: (r[2], r[0].lower()))
        if not rows:
            continue
        out_path = ua_dir / filename
        sha = write_csv(out_path, CSV_HEADERS, rows)
        manifest_rows.append([
            str(out_path.relative_to(ROOT)),
            "useragent",
            cat,
            str(len(rows)),
            "curated_kb",
            TODAY,
            "ok",
            sha,
        ])

    all_rows_sorted = sorted(all_rows, key=lambda r: (r[1], r[2], r[0].lower()))
    all_path = ua_dir / "all.csv"
    all_sha = write_csv(all_path, CSV_HEADERS, all_rows_sorted)
    manifest_rows.append([
        str(all_path.relative_to(ROOT)),
        "useragent",
        "all",
        str(len(all_rows_sorted)),
        "compiled_rollup",
        TODAY,
        "ok",
        all_sha,
    ])
    return manifest_rows


def main() -> int:
    ok, entities, summary = run_all_gates()
    all_vals = [ua.value for e in entities for ua in e.user_agents]
    n_lead = sum(1 for v in all_vals if v.startswith("*"))
    n_pref = sum(1 for v in all_vals if not v.startswith("*") and v.endswith("*"))
    n_exact = sum(1 for v in all_vals if not v.startswith("*") and not v.endswith("*"))
    print("=== Delta Quality Gates Report ===")
    print(f"  KB Entities Loaded       : {summary['entity_count']}")
    print(f"  UA Indicators            : {summary['ua_indicator_count']} (exact={n_exact}, prefix*={n_pref}, leading-wildcard={n_lead})")
    print(f"  Gate 2 Benign UA Corpus  : {summary['benign_corpus_size']:,} real browser/app UAs checked")
    print(f"  Gate 3 Fixture Tests     : {summary['positive_tests']} TP / {summary['negative_tests']} FP checks")

    crs = summary["crs_benchmark"]
    if crs.get("available"):
        ev_str = ", ".join(f"{k}={v}" for k, v in sorted(crs.get("evidence_breakdown", {}).items()))
        print(f"  Gate 1B Primary Evidence : {ev_str}")
        print(f"  Gate 4 OWASP CRS v4 Ref  : {crs['crs_covered']}/{crs['crs_total']} baseline entries matched")

    if not ok:
        print(f"\n[FAIL] {len(summary['errors'])} quality gate error(s) detected; build aborted:")
        for err in summary["errors"]:
            print(f"  - {err}")
        return 1

    print("\n[PASS] All 4 quality gates passed with ZERO errors and ZERO benign UA collisions!")

    manifest_rows = build_useragent_feeds(entities)
    manifest_path = FEEDS_DIR / "manifest.csv"
    write_csv(
        manifest_path,
        ["feed_path", "indicator_group", "category", "row_count", "update_mode", "last_updated", "status", "sha256_12"],
        manifest_rows,
    )
    print("\n=== Compiled CSV Feeds ===")
    for r in manifest_rows:
        print(f"  {r[0]:38s} | rows={r[3]:>4s} | sha256={r[7]} | {r[6]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
