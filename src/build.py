#!/usr/bin/env python3
"""Delta Intelligence Compiler: validates kb/ profiles and builds unified 14-column CSV feeds/ + master feeds/all.csv."""

from __future__ import annotations

import csv
import hashlib
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.models import (
    CMDLINE_CATEGORY_TO_FILE,
    CSV_HEADERS,
    DOMAIN_CATEGORY_TO_FILE,
    EntityProfile,
    PROCESS_CATEGORY_TO_FILE,
    UA_CATEGORY_TO_FILE,
    URL_CATEGORY_TO_FILE,
)
from src.validator import run_all_gates

FEEDS_DIR = ROOT / "feeds"
TODAY = datetime.now(timezone.utc).strftime("%Y-%m-%d")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
TYPE_ORDER = {"useragent": 0, "domain": 1, "url": 2, "process_name": 3, "cmdline": 4}


def write_csv(path: Path, headers: List[str], rows: List[List[str]]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(headers)
        writer.writerows(rows)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()[:12]
    return digest


def _sort_key_all(row: List[str]):
    # CSV columns: 0=indicator, 1=indicator_type, 2=category, 3=entity, 4=platform, 5=severity
    return (
        SEVERITY_ORDER.get(row[5], 9),
        TYPE_ORDER.get(row[1], 9),
        row[2],
        row[3],
        row[0].lower(),
    )


IMPACT_HINTS = {
    ("useragent", "attack_tool"): "Inbound hits indicate automated vulnerability scanning or active exploitation.",
    ("useragent", "offensive_ai_agent"): "Inbound hits indicate autonomous AI-driven reconnaissance or exploitation.",
    ("useragent", "tunnel"): "Indicates reverse-tunneling client traffic potentially bypassing perimeter controls.",
    ("url", "attack_tool"): "Inbound probe URI indicates active automated web vulnerability scanning.",
    ("process_name", "attack_tool"): "Host execution indicates active scanning or exploitation launched from this endpoint.",
    ("cmdline", "attack_tool"): "Command-line signature indicates active exploitation even if the binary was renamed.",
    ("process_name", "hacktool"): "Host execution indicates credential theft, lateral movement, privilege escalation, or C2 activity.",
    ("cmdline", "hacktool"): "Command-line signature indicates offensive post-exploitation even if the binary was renamed.",
    ("process_name", "tunnel"): "Host execution indicates reverse-tunneling or intranet pivoting from this endpoint.",
}


def _resolve_description(ent: EntityProfile, ind, indicator_type: str) -> str:
    if ind.description:
        return " ".join(ind.description.split())
    base = " ".join(ent.summary.split()).rstrip(".")
    if not base:
        return f"{ent.name} ({ent.category})"
    # Append concise SOC impact hint when entity summary is brief (<110 chars) and lacks an explicit impact clause
    hint = IMPACT_HINTS.get((indicator_type, ent.category))
    if hint and len(base) < 110 and ";" not in base:
        return f"{base}. {hint}"
    return base + "."


def _compile_group(
    entities: List[EntityProfile],
    group_name: str,
    indicator_type: str,
    cat_to_file: Dict[str, str],
    attr_name: str,
) -> Tuple[List[List[str]], List[List[str]]]:
    group_dir = FEEDS_DIR / group_name
    by_cat: Dict[str, List[List[str]]] = defaultdict(list)
    all_rows: List[List[str]] = []

    for ent in entities:
        if ent.category not in cat_to_file:
            continue
        for ind in getattr(ent, attr_name):
            row = [
                ind.value,
                indicator_type,
                ent.category,
                ent.id,
                ind.platform or ent.platform or "any",
                ind.severity or ent.severity,
                ind.confidence or ent.confidence,
                ind.dc_action or ent.dc_action,
                ind.office_action or ent.office_action,
                _resolve_description(ent, ind, indicator_type),
                ind.evidence_type,
                ind.source,
                ind.first_seen or ent.first_seen or TODAY,
                ind.last_verified or ent.last_verified or TODAY,
            ]
            by_cat[ent.category].append(row)
            all_rows.append(row)

    manifest_rows: List[List[str]] = []
    if not all_rows:
        return manifest_rows, []

    for cat, filename in sorted(cat_to_file.items()):
        rows = sorted(by_cat.get(cat, []), key=lambda r: (SEVERITY_ORDER.get(r[5], 9), r[3], r[0].lower()))
        if not rows:
            continue
        out_path = group_dir / filename
        sha = write_csv(out_path, CSV_HEADERS, rows)
        manifest_rows.append([
            str(out_path.relative_to(ROOT)),
            group_name,
            cat,
            str(len(rows)),
            "curated_kb",
            TODAY,
            "ok",
            sha,
        ])

    all_rows_sorted = sorted(all_rows, key=_sort_key_all)
    if group_name == "domain":
        sh_path = group_dir / "oast_selfhosted.csv"
        if sh_path.exists():
            with sh_path.open("r", encoding="utf-8", newline="") as f:
                reader = csv.reader(f)
                next(reader, None)
                sh_rows = [r for r in reader if len(r) == len(CSV_HEADERS)]
            if sh_rows:
                sh_sha = hashlib.sha256(sh_path.read_bytes()).hexdigest()[:12]
                manifest_rows.append([
                    str(sh_path.relative_to(ROOT)),
                    group_name,
                    "oast_selfhosted",
                    str(len(sh_rows)),
                    "live_collector",
                    TODAY,
                    "ok",
                    sh_sha,
                ])
                all_rows_sorted = sorted(all_rows_sorted + sh_rows, key=_sort_key_all)

    all_path = group_dir / "all.csv"
    all_sha = write_csv(all_path, CSV_HEADERS, all_rows_sorted)
    manifest_rows.append([
        str(all_path.relative_to(ROOT)),
        group_name,
        "all",
        str(len(all_rows_sorted)),
        "compiled_rollup",
        TODAY,
        "ok",
        all_sha,
    ])
    return manifest_rows, all_rows_sorted


def main() -> int:
    ok, entities, summary = run_all_gates()
    ua_vals = [ua.value for e in entities for ua in e.user_agents]
    n_lead = sum(1 for v in ua_vals if v.startswith("*"))
    n_pref = sum(1 for v in ua_vals if not v.startswith("*") and v.endswith("*"))
    n_exact = sum(1 for v in ua_vals if not v.startswith("*") and not v.endswith("*"))

    dom_vals = [d.value for e in entities for d in e.domains]
    d_sub = sum(1 for v in dom_vals if v.startswith("*."))
    d_exact = sum(1 for v in dom_vals if not v.startswith("*."))

    url_vals = [u.value for e in entities for u in e.urls]
    u_host = sum(1 for v in url_vals if not v.startswith("*/"))
    u_path = sum(1 for v in url_vals if v.startswith("*/"))

    proc_vals = [p.value for e in entities for p in e.process_names]
    p_exact = sum(1 for v in proc_vals if not v.endswith("*"))
    p_pref = sum(1 for v in proc_vals if v.endswith("*"))

    fx = summary["fixtures"]

    print("=== Delta Quality Gates Report ===")
    print(f"  KB Entities Loaded          : {summary['entity_count']}")
    print(f"  UA Indicators               : {summary['ua_indicator_count']} (exact={n_exact}, prefix*={n_pref}, leading-wildcard={n_lead})")
    print(f"  Domain Indicators           : {summary['domain_indicator_count']} (*.wildcard={d_sub}, exact={d_exact})")
    print(f"  URL Indicators              : {summary['url_indicator_count']} (host/path={u_host}, */probe-path={u_path})")
    print(f"  Process Name Indicators     : {summary['process_indicator_count']} (exact={p_exact}, prefix*={p_pref})")
    print(f"  Cmdline Indicators          : {summary['cmdline_indicator_count']} (single-token, zero-regex)")
    print(f"  Gate 2 Benign UA Corpus     : {summary['benign_ua_corpus_size']:,} real browser/app UAs checked")
    if summary["benign_domain_corpus_size"]:
        print(f"  Gate 2 Benign Domain Corpus : {summary['benign_domain_corpus_size']:,} Tranco Top domains checked")
    if summary["benign_process_corpus_size"]:
        print(f"  Gate 2 Benign Process Corpus: {summary['benign_process_corpus_size']:,} standard OS binaries checked")
    if summary["benign_cmdline_corpus_size"]:
        print(f"  Gate 2 Benign Cmdline Corpus: {summary['benign_cmdline_corpus_size']:,} real admin/dev commands checked")
    print(
        f"  Gate 3 Fixture Tests        : UA {fx['ua_pos']} TP/{fx['ua_neg']} FP"
        + (f" | Dom {fx['dom_pos']} TP/{fx['dom_neg']} FP" if summary["domain_indicator_count"] else "")
        + (f" | URL {fx['url_pos']} TP/{fx['url_neg']} FP" if summary["url_indicator_count"] else "")
        + (f" | Proc {fx['proc_pos']} TP/{fx['proc_neg']} FP" if summary["process_indicator_count"] else "")
        + (f" | Cmd {fx['cmd_pos']} TP/{fx['cmd_neg']} FP" if summary["cmdline_indicator_count"] else "")
    )

    crs = summary["crs_benchmark"]
    ev_str = ", ".join(f"{k}={v}" for k, v in sorted(crs.get("evidence_breakdown", {}).items()))
    print(f"  Gate 1B Primary Evidence    : {ev_str}")
    if crs.get("available"):
        print(f"  Gate 4 OWASP CRS v4 Ref     : {crs['crs_covered']}/{crs['crs_total']} baseline entries matched")

    if not ok:
        print(f"\n[FAIL] {len(summary['errors'])} quality gate error(s) detected; build aborted:")
        for err in summary["errors"]:
            print(f"  - {err}")
        return 1

    print("\n[PASS] All quality gates passed with ZERO errors and ZERO benign collisions!")

    manifest_rows: List[List[str]] = []
    master_rows: List[List[str]] = []

    for group_name, ind_type, cat_map, attr in [
        ("useragent", "useragent", UA_CATEGORY_TO_FILE, "user_agents"),
        ("domain", "domain", DOMAIN_CATEGORY_TO_FILE, "domains"),
        ("url", "url", URL_CATEGORY_TO_FILE, "urls"),
        ("process", "process_name", PROCESS_CATEGORY_TO_FILE, "process_names"),
        ("cmdline", "cmdline", CMDLINE_CATEGORY_TO_FILE, "cmdlines"),
    ]:
        m_rows, g_rows = _compile_group(entities, group_name, ind_type, cat_map, attr)
        manifest_rows.extend(m_rows)
        master_rows.extend(g_rows)

    master_sorted = sorted(master_rows, key=_sort_key_all)
    master_path = FEEDS_DIR / "all.csv"
    master_sha = write_csv(master_path, CSV_HEADERS, master_sorted)
    manifest_rows.append([
        str(master_path.relative_to(ROOT)),
        "all",
        "all",
        str(len(master_sorted)),
        "master_rollup",
        TODAY,
        "ok",
        master_sha,
    ])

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
