#!/usr/bin/env python3
"""CLI for the Delta Elastic -> Unified IR -> Splunk SPL / Sigma transpiler MVP."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from transpiler.emit_sigma import emit_sigma
from transpiler.emit_splunk import emit_splunk
from transpiler.parser import ParseError, parse_elastic_toml

MAPPINGS_PATH = ROOT / "transpiler" / "field_mappings.yaml"
ELASTIC_LINUX_DIR = ROOT / "external" / "elastic-detection-rules" / "rules" / "linux"

DEMO_5_RULES = [
    "privilege_escalation_docker_escape_via_nsenter.toml",
    "persistence_webserver_suspicious_child_execution.toml",
    "command_and_control_auditd_curl_wget_from_container.toml",
    "discovery_ping_sweep_detected.toml",
    "command_and_control_cat_network_activity.toml",
]


def load_profiles() -> dict:
    return yaml.safe_load(MAPPINGS_PATH.read_text(encoding="utf-8"))["profiles"]


def run_benchmark(splunk_profile_name: str = "splunk_linux_5field") -> int:
    profiles = load_profiles()
    sp_prof = profiles[splunk_profile_name]
    sg_prof = profiles["sigma_linux_5field"]

    files = sorted(ELASTIC_LINUX_DIR.glob("*.toml"))
    stats = Counter()
    err_samples = []
    spl_clean = 0
    spl_ai = 0
    sg_emitted = 0
    sg_clean = 0

    for p in files:
        try:
            ir = parse_elastic_toml(p)
            stats["parsed_ok"] += 1
            stats[f"kind:{ir.kind}"] += 1

            _spl, sp_diag = emit_splunk(ir, splunk_profile_name, sp_prof)
            if sp_diag["needs_ai_rewrite"]:
                spl_ai += 1
            else:
                spl_clean += 1

            yml, sg_diag = emit_sigma(ir, sg_prof)
            if yml:
                sg_emitted += 1
                if not sg_diag["needs_ai_rewrite"]:
                    sg_clean += 1
        except ParseError as exc:
            if "esql" in str(exc).lower():
                stats["skipped_esql"] += 1
            else:
                stats["parse_error"] += 1
                if len(err_samples) < 8:
                    err_samples.append((p.name, str(exc)))

    total = len(files)
    non_esql = total - stats["skipped_esql"]
    print(f"=== Full-Corpus Parser & Emitter Benchmark ({total} Elastic Linux Rules) ===")
    print(f"  Non-ES|QL rules (EQL/KQL): {non_esql}")
    print(f"  AST Parsed OK            : {stats['parsed_ok']}/{non_esql} ({stats['parsed_ok']*100/max(1,non_esql):.1f}%)")
    print(f"  Parse errors             : {stats['parse_error']}")
    print(f"  Skipped ES|QL            : {stats['skipped_esql']}")
    print(f"  IR kinds                 : single={stats['kind:single']}, sequence={stats['kind:sequence']}, new_terms={stats['kind:new_terms']}, threshold={stats['kind:threshold']}")
    print(f"  Splunk ({splunk_profile_name}): {spl_clean} direct-clean / {spl_ai} flagged-for-AI-rewrite")
    print(f"  Sigma  (sigma_linux_5field): {sg_emitted} emitted ({sg_clean} clean, {sg_emitted - sg_clean} flagged-for-AI-rewrite)")
    if err_samples:
        print("\nSample parse errors:")
        for fn, msg in err_samples:
            print(f"  - {fn}: {msg[:120]}")
    return 0


def run_demo(out_dir: Path, splunk_profile_name: str = "splunk_linux_5field") -> int:
    profiles = load_profiles()
    sp_prof = profiles[splunk_profile_name]
    sg_prof = profiles["sigma_linux_5field"]
    out_dir.mkdir(parents=True, exist_ok=True)

    for fn in DEMO_5_RULES:
        p = ELASTIC_LINUX_DIR / fn
        ir = parse_elastic_toml(p)
        spl, sp_diag = emit_splunk(ir, splunk_profile_name, sp_prof)
        yml, sg_diag = emit_sigma(ir, sg_prof)

        ir.diagnostics.unmapped_fields = sp_diag["unmapped_fields"]
        ir.diagnostics.warnings = sp_diag["warnings"]
        ir.diagnostics.needs_ai_rewrite = sp_diag["needs_ai_rewrite"]

        stem = p.stem
        (out_dir / f"{stem}.ir.json").write_text(json.dumps(ir.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
        (out_dir / f"{stem}.spl").write_text(spl, encoding="utf-8")
        if yml:
            (out_dir / f"{stem}.sigma.yml").write_text(yml, encoding="utf-8")

        print(f"\n==================== {fn} ====================")
        print(f"IR kind={ir.kind} | stages={len(ir.stages)} | fields={len(ir.diagnostics.referenced_fields)}")
        print(f"Splunk diagnostics: needs_ai={sp_diag['needs_ai_rewrite']} | warnings={sp_diag['warnings']}")
        print("--- Splunk SPL ---")
        print(spl.strip())
        if yml:
            print(f"--- Sigma YAML ({'CLEAN' if not sg_diag['needs_ai_rewrite'] else 'NEEDS_AI'}) ---")
            print("\n".join(yml.splitlines()[:28]))
        else:
            print(f"--- Sigma YAML: SKIPPED ({sg_diag['warnings']}) ---")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Elastic -> Unified IR -> Splunk SPL / Sigma MVP")
    ap.add_argument("--benchmark", action="store_true", help="Benchmark AST parser across all 377 Elastic Linux rules")
    ap.add_argument("--demo", action="store_true", help="Run 5-rule demo and save IR/SPL/Sigma outputs")
    ap.add_argument("--profile", default="splunk_linux_5field", choices=["splunk_linux_5field", "splunk_cim"])
    ap.add_argument("--out", default=str(ROOT / "transpiler" / "demo_output"))
    args = ap.parse_args()

    if args.benchmark:
        run_benchmark(args.profile)
    if args.demo or not args.benchmark:
        run_demo(Path(args.out), args.profile)
    return 0


if __name__ == "__main__":
    sys.exit(main())
