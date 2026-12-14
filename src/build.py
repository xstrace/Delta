#!/usr/bin/env python3
"""Delta Intelligence Compiler: validates kb/ profiles and builds unified 15-column CSV feeds/ + master feeds/all.csv."""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import re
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
    DRIVER_CATEGORY_TO_FILE,
    EntityProfile,
    PROCESS_CATEGORY_TO_FILE,
    UA_CATEGORY_TO_FILE,
    URL_CATEGORY_TO_FILE,
    VALID_ACTIONS,
    VALID_DIRECTIONS,
)
from src.sigma_compiler import compile_kb_sigma_rules
from src.sigma_validator import (
    SIGMA_ALLOWED_BUCKETS,
    SIGMA_INDEX_HEADERS,
    SigmaRuleRecord,
    run_benign_sigma_corpus_gate,
    validate_kb_sigma_rules,
)
from src.validator import run_all_gates

FEEDS_DIR = ROOT / "feeds"
DOCS_DIR = ROOT / "docs"
TODAY = datetime.now(timezone.utc).strftime("%Y-%m-%d")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
TYPE_ORDER = {"useragent": 0, "domain": 1, "url": 2, "process_name": 3, "cmdline": 4, "driver_name": 5}


def _render_csv_bytes(headers: List[str], rows: List[List[str]]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)
    writer.writerows(rows)
    return buf.getvalue().encode("utf-8")


def _write_bytes(path: Path, payload: bytes, check_only: bool = False, drift: List[str] = None) -> str:
    digest = hashlib.sha256(payload).hexdigest()[:12]
    if check_only:
        if not path.exists() or path.read_bytes() != payload:
            if drift is not None:
                drift.append(str(path.relative_to(ROOT)))
        return digest
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    return digest


def write_csv(path: Path, headers: List[str], rows: List[List[str]], check_only: bool = False, drift: List[str] = None) -> str:
    payload = _render_csv_bytes(headers, rows)
    return _write_bytes(path, payload, check_only=check_only, drift=drift)


def write_pages_data(
    entities: List[EntityProfile],
    master_rows: List[List[str]],
    manifest_rows: List[List[str]],
    summary: Dict[str, object],
    sigma_rules: List[SigmaRuleRecord] = None,
    check_only: bool = False,
    drift: List[str] = None,
) -> str:
    """Compile deterministic docs/data.js for zero-backend GitHub Pages explorer."""
    entity_cards = []
    for e in sorted(entities, key=lambda x: (x.category, x.id)):
        counts = {
            "useragent": len(e.user_agents),
            "domain": len(e.domains),
            "url": len(e.urls),
            "process_name": len(e.process_names),
            "cmdline": len(e.cmdlines),
            "driver_name": len(e.driver_names),
        }
        total_iocs = sum(counts.values())
        non_proc = counts["useragent"] + counts["domain"] + counts["url"] + counts["cmdline"] + counts["driver_name"]
        if total_iocs == 0:
            resilience = "kb_only"
        elif non_proc > 0:
            resilience = "resilient"
        else:
            resilience = "proc_only"

        rich_iocs = []
        for tname, attr in (
            ("useragent", "user_agents"),
            ("domain", "domains"),
            ("url", "urls"),
            ("process_name", "process_names"),
            ("cmdline", "cmdlines"),
            ("driver_name", "driver_names"),
        ):
            for ind in getattr(e, attr):
                rich_iocs.append({
                    "t": tname,
                    "v": ind.value,
                    "dir": ind.direction,
                    "p": ind.platform,
                    "sev": ind.severity,
                    "dc": ind.dc_action,
                    "off": ind.office_action,
                    "et": ind.evidence_type,
                    "src": ind.source,
                    "ref": ind.evidence_ref,
                    "q": ind.evidence_quote,
                    "n": ind.notes,
                })

        pos_tests = (
            list(e.positive_ua[:3])
            + list(e.positive_domains[:3])
            + list(e.positive_urls[:3])
            + list(e.positive_process_names[:3])
            + list(e.positive_cmdlines[:3])
            + list(e.positive_driver_names[:3])
        )
        neg_tests = (
            list(e.negative_ua[:2])
            + list(e.negative_domains[:2])
            + list(e.negative_urls[:2])
            + list(e.negative_process_names[:2])
            + list(e.negative_cmdlines[:2])
            + list(e.negative_driver_names[:2])
        )

        entity_cards.append({
            "id": e.id,
            "name": e.name,
            "group": (
                "techniques" if e.file_path.startswith("kb/techniques/")
                else "services" if e.file_path.startswith("kb/services/")
                else "tools"
            ),
            "category": e.category,
            "stage": e.stage,
            "ioc_status": "has_iocs" if total_iocs > 0 else "kb_only",
            "resilience": resilience,
            "no_ioc_reason": " ".join(e.no_ioc_reason.replace("`", "").split()),
            "platform": e.platform,
            "severity": e.severity,
            "confidence": e.confidence,
            "dc_action": e.dc_action,
            "office_action": e.office_action,
            "summary": " ".join(e.summary.replace("`", "").split()),
            "repo": e.repo,
            "homepage": e.homepage,
            "file_path": e.file_path,
            "tags": e.tags,
            "first_seen": e.first_seen,
            "last_verified": e.last_verified,
            "counts": counts,
            "iocs": rich_iocs,
            "pos": pos_tests[:8],
            "neg": neg_tests[:6],
        })

    payload_obj = {
        "schema": CSV_HEADERS,
        "last_updated": _latest_date(master_rows),
        "stats": {
            "total_indicators": len(master_rows),
            "total_sigma_rules": len(sigma_rules or []),
            "total_entities": len(entities),
            "ioc_entities": summary.get("ioc_entity_count", len(entities)),
            "kb_only_entities": summary.get("kb_only_entity_count", 0),
            "benign_corpora": {
                "useragent": summary.get("benign_ua_corpus_size", 0),
                "domain": summary.get("benign_domain_corpus_size", 0),
                "process_name": summary.get("benign_process_corpus_size", 0),
                "cmdline": summary.get("benign_cmdline_corpus_size", 0),
            },
        },
        "feeds": [
            {
                "path": r[0],
                "group": r[1],
                "category": r[2],
                "rows": int(r[3]),
                "mode": r[4],
                "updated": r[5],
                "sha256": r[7],
            }
            for r in manifest_rows
        ],
        "entities": entity_cards,
        "rows": master_rows,
        "sigma_rules": [
            {
                "id": sr.rule_id,
                "title": sr.title,
                "bucket": sr.bucket,
                "origin": sr.origin,
                "filename": sr.filename,
                "src_path": sr.src_path,
                "feed_path": sr.feed_path,
                "status": sr.status,
                "level": sr.level,
                "direction": sr.direction,
                "dc_action": sr.dc_action,
                "office_action": sr.office_action,
                "entities": sr.entities,
                "tags": sr.tags,
                "description": sr.description,
                "date": sr.date,
                "modified": sr.modified,
                "references": sr.references,
                "yaml": sr.clean_yaml,
                "pos": sr.pos_count,
                "neg": sr.neg_count,
            }
            for sr in (sigma_rules or [])
        ],
    }
    js = "window.DELTA_DATA = " + json.dumps(payload_obj, ensure_ascii=False, separators=(",", ":")) + ";\n"
    digest = _write_bytes(DOCS_DIR / "data.js", js.encode("utf-8"), check_only=check_only, drift=drift)
    index_path = DOCS_DIR / "index.html"
    if index_path.exists():
        html = index_path.read_text(encoding="utf-8")
        updated_html = re.sub(
            r'src="data\.js(?:\?v=[0-9a-f]+)?"',
            f'src="data.js?v={digest}"',
            html,
            count=1,
        )
        if updated_html != html:
            _write_bytes(index_path, updated_html.encode("utf-8"), check_only=check_only, drift=drift)
    return digest


def _latest_date(rows: List[List[str]]) -> str:
    dates = [r[-1] for r in rows if r and r[-1]]
    return max(dates) if dates else TODAY


def _sort_key_all(row: List[str]):
    # CSV columns: 0=indicator, 1=indicator_type, 2=direction, 3=category, 4=entity, 5=platform, 6=severity
    return (
        SEVERITY_ORDER.get(row[6], 9),
        TYPE_ORDER.get(row[1], 9),
        row[3],
        row[4],
        row[0].lower(),
    )


IMPACT_HINTS = {
    ("useragent", "scanner"): "HTTP hits indicate automated vulnerability scanning (treat external inbound as hunting noise, internal/outbound as potential compromise).",
    ("useragent", "exploit"): "HTTP hits indicate automated exploitation or brute-force attempts (escalate to high-priority alert if internal/outbound).",
    ("useragent", "offensive_ai_agent"): "HTTP hits indicate autonomous AI-driven reconnaissance or exploitation.",
    ("useragent", "tunnel"): "Indicates outbound reverse-tunneling client traffic potentially bypassing perimeter controls.",
    ("url", "scanner"): "HTTP probe URI indicates automated web vulnerability scanning (escalate if initiated from an internal host).",
    ("process_name", "scanner"): "Host execution indicates active scanning or network discovery launched from this endpoint.",
    ("cmdline", "scanner"): "Command-line signature indicates active scanning even if the binary was renamed.",
    ("process_name", "exploit"): "Host execution indicates exploitation, brute-force, or local privilege escalation activity.",
    ("cmdline", "exploit"): "Command-line signature indicates active exploitation even if the binary was renamed.",
    ("driver_name", "exploit"): "Known-vulnerable signed kernel driver (BYOVD) load; heavily abused to terminate EDR/AV or gain kernel execution.",
    ("process_name", "credential"): "Host execution indicates credential dumping, ticket forging, or offline password cracking.",
    ("cmdline", "credential"): "Command-line signature indicates credential theft or Kerberos/ADCS abuse even if renamed.",
    ("process_name", "lateral"): "Host execution indicates internal lateral movement or remote command execution.",
    ("cmdline", "lateral"): "Command-line signature indicates lateral movement tooling even if renamed.",
    ("process_name", "c2"): "Host execution indicates active Command & Control (C2) framework server/operator or implant tooling.",
    ("cmdline", "c2"): "Command-line signature indicates Command & Control (C2) framework execution.",
    ("process_name", "webshell"): "Host execution indicates webshell management client or HTTP tunnel operator tooling.",
    ("cmdline", "webshell"): "Command-line signature matches known webshell virtual-terminal execution wrapper.",
    ("process_name", "cloud_attack"): "Host execution indicates offensive cloud/Kubernetes enumeration or container-escape tooling.",
    ("cmdline", "cloud_attack"): "Command-line signature indicates offensive cloud/Kubernetes attack tooling.",
    ("process_name", "exfil_tool"): "Host execution on production servers indicates potential bulk data staging or cloud exfiltration.",
    ("process_name", "rmm"): "Host execution indicates legitimate RMM remote-access software; verify against approved IT inventory (BYO-RMM).",
    ("process_name", "proxyware"): "Host execution indicates residential proxy/bandwidth-sharing software; highly suspicious on enterprise/DC hosts.",
    ("process_name", "tunnel"): "Host execution indicates reverse-tunneling or intranet pivoting from this endpoint.",
    ("process_name", "offensive_ai_agent"): "Host execution indicates an autonomous AI pentesting agent or offensive MCP server running on this endpoint.",
    ("cmdline", "offensive_ai_agent"): "Command-line signature indicates an autonomous offensive AI agent, MCP bridge, or no-approval bypass execution.",
    ("domain", "offensive_ai_agent"): "Outbound connection to hosted offensive AI agent control/telemetry infrastructure.",
}


def _resolve_description(ent: EntityProfile, ind, indicator_type: str) -> str:
    if ind.description:
        return " ".join(ind.description.replace("`", "").split())
    base = " ".join(ent.summary.replace("`", "").split()).rstrip(".")
    if not base:
        return f"{ent.name} ({ent.category})"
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
    check_only: bool = False,
    drift: List[str] = None,
    collector_errors: List[str] = None,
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
                ind.direction,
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
        rows = sorted(by_cat.get(cat, []), key=lambda r: (SEVERITY_ORDER.get(r[6], 9), r[4], r[0].lower()))
        if not rows:
            continue
        out_path = group_dir / filename
        sha = write_csv(out_path, CSV_HEADERS, rows, check_only=check_only, drift=drift)
        manifest_rows.append([
            str(out_path.relative_to(ROOT)),
            group_name,
            cat,
            str(len(rows)),
            "curated_kb",
            _latest_date(rows),
            "ok",
            sha,
        ])

    all_rows_sorted = sorted(all_rows, key=_sort_key_all)
    if group_name == "domain":
        sh_path = group_dir / "oast_selfhosted.csv"
        if sh_path.exists():
            with sh_path.open("r", encoding="utf-8", newline="") as f:
                reader = csv.reader(f)
                sh_hdr = next(reader, [])
                sh_rows = list(reader)
            if sh_hdr != CSV_HEADERS and collector_errors is not None:
                collector_errors.append(f"[COLLECTOR_SCHEMA] {sh_path.relative_to(ROOT)} header mismatch")
            curated_dom_set = {r[0].lower() for r in all_rows}
            valid_sh_rows: List[List[str]] = []
            seen_sh = set()
            for idx, r in enumerate(sh_rows, 2):
                if len(r) != len(CSV_HEADERS) or not r[10].strip():
                    if collector_errors is not None:
                        collector_errors.append(f"[COLLECTOR_ROW] {sh_path.relative_to(ROOT)}:{idx} invalid column count or empty description")
                    continue
                if r[2] not in VALID_DIRECTIONS or r[8] not in VALID_ACTIONS or r[9] not in VALID_ACTIONS:
                    if collector_errors is not None:
                        collector_errors.append(f"[COLLECTOR_POLICY] {sh_path.relative_to(ROOT)}:{idx} invalid direction/action: dir={r[2]!r} dc={r[8]!r} off={r[9]!r}")
                    continue
                low = r[0].lower()
                if low in seen_sh or low in curated_dom_set:
                    if collector_errors is not None:
                        collector_errors.append(f"[COLLECTOR_DUP] {sh_path.relative_to(ROOT)}:{idx} duplicate/overlap with curated kb: {r[0]!r}")
                    continue
                seen_sh.add(low)
                valid_sh_rows.append(r)
            if valid_sh_rows:
                sh_sha = hashlib.sha256(sh_path.read_bytes()).hexdigest()[:12]
                manifest_rows.append([
                    str(sh_path.relative_to(ROOT)),
                    group_name,
                    "oast_selfhosted",
                    str(len(valid_sh_rows)),
                    "live_collector",
                    _latest_date(valid_sh_rows),
                    "ok",
                    sh_sha,
                ])
                all_rows_sorted = sorted(all_rows_sorted + valid_sh_rows, key=_sort_key_all)

    all_path = group_dir / "all.csv"
    all_sha = write_csv(all_path, CSV_HEADERS, all_rows_sorted, check_only=check_only, drift=drift)
    manifest_rows.append([
        str(all_path.relative_to(ROOT)),
        group_name,
        "all",
        str(len(all_rows_sorted)),
        "compiled_rollup",
        _latest_date(all_rows_sorted),
        "ok",
        all_sha,
    ])
    return manifest_rows, all_rows_sorted


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Delta KB and compile CSV feeds.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="CI verification mode: run all gates and verify feeds/ on disk match compiled kb/ without writing files.",
    )
    args = parser.parse_args()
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
    print(
        f"  KB Entities Loaded          : {summary['entity_count']} "
        f"(has_iocs={summary['ioc_entity_count']}, kb_only={summary['kb_only_entity_count']})"
    )
    print(f"  UA Indicators               : {summary['ua_indicator_count']} (exact={n_exact}, prefix*={n_pref}, leading-wildcard={n_lead})")
    print(f"  Domain Indicators           : {summary['domain_indicator_count']} (*.wildcard={d_sub}, exact={d_exact})")
    print(f"  URL Indicators              : {summary['url_indicator_count']} (host/path={u_host}, */probe-path={u_path})")
    print(f"  Process Name Indicators     : {summary['process_indicator_count']} (exact={p_exact}, prefix*={p_pref})")
    print(f"  Cmdline Indicators          : {summary['cmdline_indicator_count']} (single-token, zero-regex)")
    print(f"  Driver Name Indicators      : {summary['driver_indicator_count']} (exact Windows .sys BYOVD)")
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
        + (f" | Drv {fx['drv_pos']} TP/{fx['drv_neg']} FP" if summary["driver_indicator_count"] else "")
    )

    crs = summary["crs_benchmark"]
    ev_str = ", ".join(f"{k}={v}" for k, v in sorted(crs.get("evidence_breakdown", {}).items()))
    print(f"  Gate 1B Primary Evidence    : {ev_str}")
    if crs.get("available"):
        print(f"  Gate 4 OWASP CRS v4 Ref     : {crs['crs_covered']}/{crs['crs_total']} baseline entries matched")

    curated_sigma, curated_sigma_errors, curated_sigma_stats = validate_kb_sigma_rules(entities)
    compiled_sigma, compiled_sigma_errors, compiled_sigma_stats = compile_kb_sigma_rules(entities)
    sigma_rules = curated_sigma + compiled_sigma
    benign_sigma_errors, benign_sigma_stats = run_benign_sigma_corpus_gate(sigma_rules)
    sigma_errors = curated_sigma_errors + compiled_sigma_errors + benign_sigma_errors
    print(
        f"  Gate 5 Sigma Rules          : {len(sigma_rules)} total "
        f"(curated={curated_sigma_stats['rule_count']} [{curated_sigma_stats['pos_tests']} TP/{curated_sigma_stats['neg_tests']} FP], "
        f"compiled_kb={compiled_sigma_stats['rule_count']} [{compiled_sigma_stats['pos_tests']} TP/{compiled_sigma_stats['neg_tests']} FP])"
    )
    print(
        f"  Gate 5B Sigma Benign Corpus : {benign_sigma_stats['benign_events']} enterprise events x "
        f"{len(sigma_rules)} rules = {benign_sigma_stats['evaluations']:,} evaluations "
        f"(collisions={benign_sigma_stats['collisions']})"
    )

    all_errors = list(summary["errors"]) + sigma_errors
    if not ok or sigma_errors:
        print(f"\n[FAIL] {len(all_errors)} quality gate error(s) detected; build aborted:")
        for err in all_errors:
            print(f"  - {err}")
        return 1

    print("\n[PASS] All quality gates passed with ZERO errors and ZERO benign collisions!")

    manifest_rows: List[List[str]] = []
    master_rows: List[List[str]] = []
    drift: List[str] = []
    collector_errors: List[str] = []

    for group_name, ind_type, cat_map, attr in [
        ("useragent", "useragent", UA_CATEGORY_TO_FILE, "user_agents"),
        ("domain", "domain", DOMAIN_CATEGORY_TO_FILE, "domains"),
        ("url", "url", URL_CATEGORY_TO_FILE, "urls"),
        ("process", "process_name", PROCESS_CATEGORY_TO_FILE, "process_names"),
        ("cmdline", "cmdline", CMDLINE_CATEGORY_TO_FILE, "cmdlines"),
        ("driver", "driver_name", DRIVER_CATEGORY_TO_FILE, "driver_names"),
    ]:
        m_rows, g_rows = _compile_group(
            entities, group_name, ind_type, cat_map, attr,
            check_only=args.check, drift=drift, collector_errors=collector_errors,
        )
        manifest_rows.extend(m_rows)
        master_rows.extend(g_rows)

    if collector_errors:
        print(f"\n[FAIL] {len(collector_errors)} live-collector feed error(s) detected:")
        for err in collector_errors:
            print(f"  - {err}")
        return 1

    master_sorted = sorted(master_rows, key=_sort_key_all)
    master_path = FEEDS_DIR / "all.csv"
    master_sha = write_csv(master_path, CSV_HEADERS, master_sorted, check_only=args.check, drift=drift)
    manifest_rows.append([
        str(master_path.relative_to(ROOT)),
        "all",
        "all",
        str(len(master_sorted)),
        "master_rollup",
        _latest_date(master_sorted),
        "ok",
        master_sha,
    ])

    # Compile Sigma feed (pure standard Sigma YAML + feeds/sigma/index.csv)
    if sigma_rules:
        sigma_dir = FEEDS_DIR / "sigma"
        expected_sigma_files = set()
        sigma_index_rows: List[List[str]] = []
        level_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
        origin_order = {"curated": 0, "compiled_kb": 1}
        sigma_sorted = sorted(
            sigma_rules,
            key=lambda s: (s.bucket, origin_order.get(s.origin, 9), level_order.get(s.level, 9), s.filename),
        )
        for sr in sigma_sorted:
            out_yml = ROOT / sr.feed_path
            expected_sigma_files.add(out_yml)
            _write_bytes(out_yml, sr.clean_yaml.encode("utf-8"), check_only=args.check, drift=drift)
            sigma_index_rows.append([
                sr.rule_id,
                sr.title,
                sr.bucket,
                sr.origin,
                sr.status,
                sr.level,
                sr.direction,
                sr.dc_action,
                sr.office_action,
                "|".join(sr.entities),
                "|".join(sr.tags),
                sr.feed_path,
                sr.description,
                sr.date,
                sr.modified,
            ])

        # Detect or prune stale Sigma YAML files in feeds/sigma/
        if sigma_dir.exists():
            for existing in sorted(sigma_dir.rglob("*.yml")):
                if existing not in expected_sigma_files:
                    if args.check:
                        drift.append(str(existing.relative_to(ROOT)))
                    else:
                        existing.unlink()

        sigma_idx_path = sigma_dir / "index.csv"
        sigma_idx_sha = write_csv(sigma_idx_path, SIGMA_INDEX_HEADERS, sigma_index_rows, check_only=args.check, drift=drift)
        manifest_rows.append([
            str(sigma_idx_path.relative_to(ROOT)),
            "sigma",
            "all",
            str(len(sigma_index_rows)),
            "curated_sigma",
            _latest_date(sigma_index_rows),
            "ok",
            sigma_idx_sha,
        ])

    manifest_path = FEEDS_DIR / "manifest.csv"
    write_csv(
        manifest_path,
        ["feed_path", "indicator_group", "category", "row_count", "update_mode", "last_updated", "status", "sha256_12"],
        manifest_rows,
        check_only=args.check,
        drift=drift,
    )

    pages_sha = write_pages_data(
        entities, master_sorted, manifest_rows, summary,
        sigma_rules=sigma_rules, check_only=args.check, drift=drift,
    )

    if args.check:
        if drift:
            print(f"\n[FAIL] {len(drift)} compiled artifact(s) are out of sync with kb/ (run `python3 src/build.py`):")
            for d in drift:
                print(f"  - {d}")
            return 1
        print("\n[PASS] --check verified all compiled feeds/ and docs/data.js match kb/ byte-for-byte!")
        return 0

    print("\n=== Compiled CSV Feeds ===")
    for r in manifest_rows:
        print(f"  {r[0]:38s} | rows={r[3]:>4s} | sha256={r[7]} | {r[6]}")
    print(f"  {'docs/data.js':38s} | rows={len(master_sorted):>4d} | sha256={pages_sha} | ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
