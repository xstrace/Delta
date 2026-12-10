#!/usr/bin/env python3
"""CLI for the Delta Elastic -> Unified IR -> Splunk SPL / Sigma multi-platform transpiler."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Tuple

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from transpiler.emit_sigma import emit_sigma
from transpiler.emit_splunk import emit_splunk
from transpiler.parser import ParseError, parse_elastic_toml

MAPPINGS_PATH = ROOT / "transpiler" / "field_mappings.yaml"
ELASTIC_RULES_DIR = ROOT / "external" / "elastic-detection-rules" / "rules"

DOMAIN_PROFILES: Dict[str, Tuple[str, str]] = {
    "network": ("splunk_network_6field", "sigma_network"),
    "linux": ("splunk_linux_5field", "sigma_linux_5field"),
    "windows": ("splunk_windows_sysmon", "sigma_windows"),
}

DEMO_15_RULES: Dict[str, List[str]] = {
    "network": [
        "command_and_control_first_seen_rmm_network_domain.toml",
        "command_and_control_download_rar_powershell_from_internet.toml",
        "credential_access_cloud_imds_credential_http_request.toml",
        "discovery_potential_network_sweep_detected.toml",
        "command_and_control_rdp_remote_desktop_protocol_from_the_internet.toml",
    ],
    "linux": [
        "privilege_escalation_docker_escape_via_nsenter.toml",
        "privilege_escalation_docker_mount_chroot_container_escape.toml",
        "persistence_webserver_suspicious_child_execution.toml",
        "command_and_control_auditd_curl_wget_from_container.toml",
        "discovery_ping_sweep_detected.toml",
    ],
    "windows": [
        "defense_evasion_suspicious_certutil_commands.toml",
        "impact_volume_shadow_copy_deletion_or_resized_via_vssadmin.toml",
        "credential_access_copy_ntds_sam_volshadowcp_cmdline.toml",
        "defense_evasion_mshta_beacon.toml",
        "credential_access_mimikatz_powershell_module.toml",
    ],
}


def load_profiles() -> dict:
    return yaml.safe_load(MAPPINGS_PATH.read_text(encoding="utf-8"))["profiles"]


def run_benchmark(domains: List[str]) -> int:
    profiles = load_profiles()
    grand_total = grand_non_esql = grand_ok = grand_err = grand_esql = 0

    for domain in domains:
        sp_name, sg_name = DOMAIN_PROFILES[domain]
        sp_prof = profiles[sp_name]
        sg_prof = profiles[sg_name]

        files = sorted((ELASTIC_RULES_DIR / domain).glob("*.toml"))
        stats = Counter()
        err_samples = []
        spl_clean = spl_ai = sg_emitted = sg_clean = 0

        for p in files:
            try:
                ir = parse_elastic_toml(p)
                stats["parsed_ok"] += 1
                stats[f"kind:{ir.kind}"] += 1

                _spl, sp_diag = emit_splunk(ir, sp_name, sp_prof)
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
                    if len(err_samples) < 5:
                        err_samples.append((p.name, str(exc)))

        total = len(files)
        non_esql = total - stats["skipped_esql"]
        grand_total += total
        grand_non_esql += non_esql
        grand_ok += stats["parsed_ok"]
        grand_err += stats["parse_error"]
        grand_esql += stats["skipped_esql"]

        print(f"\n=== Benchmark: {domain.upper()} ({total} Elastic rules) ===")
        print(f"  Non-ES|QL (EQL/KQL) : {non_esql} (skipped ES|QL: {stats['skipped_esql']})")
        print(f"  AST Parsed OK       : {stats['parsed_ok']}/{non_esql} ({stats['parsed_ok']*100/max(1, non_esql):.1f}%) | errors={stats['parse_error']}")
        print(f"  IR kinds            : single={stats['kind:single']}, sequence={stats['kind:sequence']}, new_terms={stats['kind:new_terms']}, threshold={stats['kind:threshold']}")
        print(f"  Splunk ({sp_name}): {spl_clean} clean / {spl_ai} flagged-for-review")
        print(f"  Sigma  ({sg_name}): {sg_emitted} emitted ({sg_clean} clean, {sg_emitted - sg_clean} flagged-for-review)")
        for fn, msg in err_samples:
            print(f"    ERR {fn}: {msg[:120]}")

    print(f"\n=== GRAND TOTAL ({len(domains)} domains, {grand_total} rules) ===")
    print(f"  AST Parsed OK (non-ES|QL): {grand_ok}/{grand_non_esql} ({grand_ok*100/max(1, grand_non_esql):.1f}%) | errors={grand_err} | skipped_esql={grand_esql}")
    return 0


def run_demo(out_dir: Path, domains: List[str]) -> int:
    profiles = load_profiles()
    summary_rows = []

    for domain in domains:
        sp_name, sg_name = DOMAIN_PROFILES[domain]
        sp_prof = profiles[sp_name]
        sg_prof = profiles[sg_name]
        dom_out = out_dir / domain
        dom_out.mkdir(parents=True, exist_ok=True)

        print(f"\n############################################################")
        print(f"# DOMAIN: {domain.upper()}  (Splunk={sp_name}, Sigma={sg_name})")
        print(f"############################################################")

        for fn in DEMO_15_RULES[domain]:
            p = ELASTIC_RULES_DIR / domain / fn
            ir = parse_elastic_toml(p)
            spl, sp_diag = emit_splunk(ir, sp_name, sp_prof)
            yml, sg_diag = emit_sigma(ir, sg_prof)

            ir.diagnostics.unmapped_fields = sp_diag["unmapped_fields"]
            ir.diagnostics.warnings = sp_diag["warnings"]
            ir.diagnostics.needs_ai_rewrite = sp_diag["needs_ai_rewrite"]

            stem = p.stem
            (dom_out / f"{stem}.ir.json").write_text(json.dumps(ir.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
            (dom_out / f"{stem}.spl").write_text(spl, encoding="utf-8")
            if yml:
                (dom_out / f"{stem}.sigma.yml").write_text(yml, encoding="utf-8")

            summary_rows.append({
                "domain": domain,
                "file": fn,
                "name": ir.name,
                "src_type": ir.source_type,
                "ir_kind": ir.kind,
                "spl_status": "NEEDS_AI" if sp_diag["needs_ai_rewrite"] else "CLEAN",
                "spl_warnings": sp_diag["warnings"],
                "spl_unmapped": sp_diag["unmapped_fields"],
                "sigma_status": ("CLEAN" if not sg_diag["needs_ai_rewrite"] else "NEEDS_AI") if yml else "SKIPPED",
                "sigma_warnings": sg_diag["warnings"],
            })

            print(f"\n--- [{domain}] {fn} ---")
            print(f"Name      : {ir.name}")
            print(f"IR        : kind={ir.kind} | src={ir.source_type}/{ir.source_language} | stages={len(ir.stages)}")
            print(f"Splunk    : {'NEEDS_AI' if sp_diag['needs_ai_rewrite'] else 'CLEAN'} | warnings={sp_diag['warnings']}")
            print(f"Sigma     : {('CLEAN' if not sg_diag['needs_ai_rewrite'] else 'NEEDS_AI') if yml else 'SKIPPED'} | warnings={sg_diag['warnings']}")
            print("SPL>>")
            print(spl.strip())

    (out_dir / "demo_summary.json").write_text(json.dumps(summary_rows, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Elastic -> Unified IR -> Splunk SPL / Sigma Transpiler")
    ap.add_argument("--benchmark", action="store_true", help="Benchmark AST parser & emitters across Elastic rules")
    ap.add_argument("--demo", action="store_true", help="Run 15-rule demo (5 network + 5 linux + 5 windows)")
    ap.add_argument("--domains", nargs="+", default=["network", "linux", "windows"], choices=["network", "linux", "windows"])
    ap.add_argument("--out", default=str(ROOT / "transpiler" / "demo_output"))
    args = ap.parse_args()

    if args.benchmark:
        run_benchmark(args.domains)
    if args.demo or not args.benchmark:
        run_demo(Path(args.out), args.domains)
    return 0


if __name__ == "__main__":
    sys.exit(main())
