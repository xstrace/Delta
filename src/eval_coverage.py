#!/usr/bin/env python3
"""Delta Attacker-Perspective Coverage & Rename-Resilience Evaluator.

Replays realistic end-to-end attack chains (in BOTH default and binary-renamed
adversarial modes) plus real-world DFIR blind-test cases against Delta's compiled
feeds/all.csv using the exact zero-regex matchers in src/models.py.

Also audits all kb/ entities for rename fragility (process_name-only entities).

Usage:
    python3 src/eval_coverage.py
    python3 src/eval_coverage.py --json
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Tuple

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from models import (  # noqa: E402
    match_cmdline,
    match_domain,
    match_process_name,
    match_ua,
    match_url,
)

FEEDS_ALL = ROOT / "feeds" / "all.csv"
SCENARIOS_FILE = ROOT / "tests" / "scenarios" / "attack_chains.yml"
KB_DIR = ROOT / "kb"

MATCHERS = {
    "useragent": match_ua,
    "domain": match_domain,
    "url": match_url,
    "process_name": match_process_name,
    "cmdline": match_cmdline,
    "driver_name": match_process_name,
}


def load_feed_index(feed_path: Path = FEEDS_ALL) -> Dict[str, List[dict]]:
    by_type: Dict[str, List[dict]] = defaultdict(list)
    with feed_path.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            by_type[row["indicator_type"]].append(row)
    return by_type


def match_event(
    feed_by_type: Dict[str, List[dict]], ev_type: str, ev_value: str
) -> List[dict]:
    fn = MATCHERS.get(ev_type)
    if not fn or not ev_value:
        return []
    hits = []
    for row in feed_by_type.get(ev_type, []):
        if fn(ev_value, row["indicator"]):
            hits.append(row)
    return hits


def evaluate_scenario(
    feed_by_type: Dict[str, List[dict]], scenario: dict, renamed: bool = False
) -> dict:
    steps_out = []
    caught_stages = set()
    total_steps = len(scenario["steps"])
    caught_steps = 0
    in_scope_total = 0
    in_scope_caught = 0

    for step in scenario["steps"]:
        step_hits = []
        for ev in step.get("events", []):
            val = ev.get("renamed_value", ev["value"]) if renamed else ev["value"]
            hits = match_event(feed_by_type, ev["type"], val)
            for h in hits:
                step_hits.append(
                    {
                        "type": ev["type"],
                        "direction": h["direction"],
                        "value": val,
                        "indicator": h["indicator"],
                        "entity": h["entity"],
                        "severity": h["severity"],
                        "dc_action": h["dc_action"],
                        "office_action": h["office_action"],
                    }
                )
        detected = bool(step_hits)
        is_boundary = bool(step.get("expected_static_boundary", False))
        if detected:
            caught_steps += 1
            caught_stages.add(step["stage"])
        if not is_boundary:
            in_scope_total += 1
            if detected:
                in_scope_caught += 1
        steps_out.append(
            {
                "stage": step["stage"],
                "label": step["label"],
                "expected_static_boundary": is_boundary,
                "detected": detected,
                "hits": step_hits,
            }
        )

    return {
        "id": scenario["id"],
        "name": scenario["name"],
        "total_steps": total_steps,
        "caught_steps": caught_steps,
        "in_scope_total": in_scope_total,
        "in_scope_caught": in_scope_caught,
        "distinct_stages_caught": len(caught_stages),
        "steps": steps_out,
    }


def audit_rename_fragility() -> dict:
    resilient = []
    fragile = []
    kb_only = []
    for p in sorted(KB_DIR.rglob("*.yml")):
        d = yaml.load(p.read_text(encoding="utf-8"), Loader=yaml.CSafeLoader)
        inds = d.get("indicators") or {}
        has_proc = bool(inds.get("process_names"))
        non_proc = [
            k
            for k in ("cmdlines", "domains", "urls", "user_agents", "driver_names")
            if inds.get(k)
        ]
        if not has_proc and not non_proc:
            kb_only.append(d["id"])
        elif has_proc and not non_proc:
            fragile.append(
                {
                    "id": d["id"],
                    "category": d["category"],
                    "severity": d.get("severity", ""),
                    "procs": [x["value"] for x in inds["process_names"]],
                }
            )
        else:
            resilient.append(d["id"])

    by_cat = Counter(x["category"] for x in fragile)
    return {
        "total_entities": len(resilient) + len(fragile) + len(kb_only),
        "resilient_count": len(resilient),
        "fragile_proc_only_count": len(fragile),
        "kb_only_count": len(kb_only),
        "fragile_by_category": dict(by_cat.most_common()),
        "fragile_critical_high": [
            x for x in fragile if x["severity"] in ("critical", "high")
        ],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Delta attacker-perspective coverage evaluator")
    ap.add_argument("--json", action="store_true", help="Emit full JSON report")
    args = ap.parse_args()

    feed_by_type = load_feed_index()
    spec = yaml.load(SCENARIOS_FILE.read_text(encoding="utf-8"), Loader=yaml.CSafeLoader)

    chain_results = []
    for sc in spec.get("attack_chains", []):
        default_res = evaluate_scenario(feed_by_type, sc, renamed=False)
        renamed_res = evaluate_scenario(feed_by_type, sc, renamed=True)
        chain_results.append({"default": default_res, "renamed": renamed_res})

    dfir_results = []
    for sc in spec.get("dfir_blind_tests", []):
        default_res = evaluate_scenario(feed_by_type, sc, renamed=False)
        renamed_res = evaluate_scenario(feed_by_type, sc, renamed=True)
        dfir_results.append({"default": default_res, "renamed": renamed_res})

    fragility = audit_rename_fragility()

    if args.json:
        print(
            json.dumps(
                {
                    "attack_chains": chain_results,
                    "dfir_blind_tests": dfir_results,
                    "rename_fragility": fragility,
                },
                indent=2,
            )
        )
        return 0

    print("=== 1. End-to-End Attack Chain Replay (Default vs. Binary-Renamed Evasion) ===")
    tot_def_c = tot_def_t = tot_ren_c = 0
    for item in chain_results:
        d, r = item["default"], item["renamed"]
        tot_def_c += d["caught_steps"]
        tot_def_t += d["total_steps"]
        tot_ren_c += r["caught_steps"]
        print(
            f"  {d['id']:30s} | Default: {d['caught_steps']}/{d['total_steps']} steps "
            f"({d['distinct_stages_caught']} stages) | Renamed: {r['caught_steps']}/{r['total_steps']} steps "
            f"({r['distinct_stages_caught']} stages)"
        )
        for st_d, st_r in zip(d["steps"], r["steps"]):
            d_mark = "HIT " if st_d["detected"] else "MISS"
            r_mark = "HIT " if st_r["detected"] else "MISS"
            if not st_d["detected"] or not st_r["detected"]:
                reason = " [EVADED BY RENAME]" if (st_d["detected"] and not st_r["detected"]) else " [GAP]"
                print(f"      [{st_d['stage']:20s}] def={d_mark} ren={r_mark}{reason} :: {st_d['label']}")

    print(
        f"\n  OVERALL CHAINS: Default {tot_def_c}/{tot_def_t} ({100*tot_def_c/tot_def_t:.1f}%) "
        f"-> Renamed {tot_ren_c}/{tot_def_t} ({100*tot_ren_c/tot_def_t:.1f}%)\n"
    )

    print("=== 2. Real 2025 The DFIR Report Blind-Test Cases ===")
    for item in dfir_results:
        d, r = item["default"], item["renamed"]
        print(
            f"  {d['name']}\n"
            f"    Total: Default {d['caught_steps']}/{d['total_steps']} | Renamed {r['caught_steps']}/{r['total_steps']} "
            f"(In-Scope Static: Default {d['in_scope_caught']}/{d['in_scope_total']}, Renamed {r['in_scope_caught']}/{r['in_scope_total']})"
        )
        for st_d, st_r in zip(d["steps"], r["steps"]):
            tag = "[STATIC_BOUNDARY]" if st_d["expected_static_boundary"] else (
                "[OK]" if (st_d["detected"] and st_r["detected"]) else (
                    "[EVADED_BY_RENAME]" if st_d["detected"] else "[REAL_GAP]"
                )
            )
            hit_summary = ", ".join(sorted({f"{h['entity']}:{h['type']}" for h in st_d["hits"]})) or "-"
            print(f"      {tag:19s} {st_d['stage']:18s} | {st_d['label']} (hits: {hit_summary})")

    print(f"\n=== 3. KB Rename-Fragility Audit ({fragility['total_entities']} Entities) ===")
    print(
        f"  Rename-Resilient (domain/url/ua/cmdline/driver): {fragility['resilient_count']}/{fragility['total_entities']}\n"
        f"  Rename-Fragile (process_name-ONLY)             : {fragility['fragile_proc_only_count']}/{fragility['total_entities']} "
        f"(critical/high={len(fragility['fragile_critical_high'])})\n"
        f"  KB-Only (no static IOC by design)              : {fragility['kb_only_count']}/{fragility['total_entities']}\n"
        f"  Fragile breakdown by category                  : {fragility['fragile_by_category']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
