#!/usr/bin/env python3
"""Quantitative feasibility analyzer for converting Elastic Linux rules to Sigma & Splunk SPL."""

from __future__ import annotations

import csv
import re
import sys
import tomllib
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Set

ROOT = Path(__file__).resolve().parent.parent
ELASTIC_LINUX_DIR = ROOT / "external" / "elastic-detection-rules" / "rules" / "linux"
OUT_CSV = ROOT / "research" / "catalogs" / "elastic_linux_feasibility.csv"

# ECS fields mappable directly to our 5-field Linux process_creation schema
# (ParentImage, CurrentDirectory, Image, CommandLine, User) + boilerplate event routing fields
BASIC_PROC_FIELDS = {
    "host.os.type",
    "event.category",
    "event.type",
    "event.action",
    "event.dataset",
    "process.executable",
    "process.name",
    "process.args",
    "process.args_count",
    "process.command_line",
    "process.working_directory",
    "process.parent.executable",
    "process.parent.name",
    "user.name",
    "user.id",
    "user.effective.id",
    "user.effective.name",
}

# Field regex for dotted ECS fields inside EQL / KQL / ES|QL queries
ECS_FIELD_RE = re.compile(
    r"\b(?:process|file|network|destination|source|dns|http|url|user|group|host|container|kubernetes|"
    r"event|auditd|system|service|rule|threat|registry|dll|elf|pe)\.[a-zA-Z0-9_.]+\b"
)


def extract_fields(query: str) -> Set[str]:
    # Strip quoted string literals first so paths like /etc/host.conf don't pollute field detection
    cleaned = re.sub(r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"[^"\\]*(?:\\.[^"\\]*)*"|\'[^\'\\]*(?:\\.[^\'\\]*)*\'', ' ', query)
    return set(ECS_FIELD_RE.findall(cleaned))


def analyze_rule(path: Path) -> Dict[str, str]:
    with path.open("rb") as f:
        doc = tomllib.load(f)

    rule = doc.get("rule", {})
    rtype = rule.get("type", "unknown")
    lang = rule.get("language", "")
    query = rule.get("query", "") or ""
    indices = rule.get("index", []) or []
    severity = rule.get("severity", "")
    name = rule.get("name", path.stem)
    rule_id = rule.get("rule_id", "")

    q_low = query.lower()
    is_sequence = bool(re.search(r"\bsequence\b", q_low))
    uses_descendant = "descendant of" in q_low
    uses_regex = bool(re.search(r"(?:\bregex\b|\s~\s)", q_low))
    uses_eql_funcs = sorted(
        {
            fn
            for fn in ("length(", "stringcontains(", "indexof(", "modulo(", "number(", "concat(", "cidrmatch(", "endswith(", "startswith(", "wildcard")
            if fn in q_low
        }
    )
    has_complex_func = bool(set(uses_eql_funcs) & {"length(", "indexof(", "modulo(", "number(", "concat("})

    fields = extract_fields(query)
    # Also include threshold/new_terms fields
    if "threshold" in rule and isinstance(rule["threshold"], dict):
        for tf in rule["threshold"].get("field", []) or []:
            fields.add(tf)
    if "new_terms_fields" in rule:
        for nf in rule.get("new_terms_fields", []) or []:
            fields.add(nf)

    # Detect primary telemetry domain
    domains = set()
    if any(f.startswith("process.") for f in fields) or re.search(r"\bprocess\s+where\b", q_low):
        domains.add("process")
    if any(f.startswith("file.") for f in fields) or re.search(r"\bfile\s+where\b", q_low):
        domains.add("file")
    if any(f.startswith(("network.", "destination.", "source.", "dns.", "url.", "http.")) for f in fields) or re.search(r"\bnetwork\s+where\b", q_low):
        domains.add("network")
    if any(f.startswith("container.") or f.startswith("kubernetes.") for f in fields):
        domains.add("container")
    if any(f.startswith("auditd.") for f in fields) or any("auditd" in idx for idx in indices):
        domains.add("auditd")
    if any("auth" in idx for idx in indices) or "authentication" in q_low:
        domains.add("auth")
    if not domains:
        domains.add("other")

    uses_parent_cmdline = any(f in fields for f in ("process.parent.args", "process.parent.command_line"))
    uses_elastic_ext = any(".Ext." in f or ".ext." in f or f.startswith("process.entity_id") for f in fields)
    extra_fields = sorted(f for f in fields if f not in BASIC_PROC_FIELDS)

    is_pure_process_start = (
        "process" in domains
        and not (domains & {"file", "network", "auth"})
        and not is_sequence
        and rtype in {"eql", "query"}
    )

    # --- Sigma Feasibility (General Sigma YAML) ---
    sigma_blockers: List[str] = []
    if rtype in {"machine_learning", "new_terms", "esql", "threat_match"}:
        sigma_blockers.append(f"rule_type:{rtype}")
    if rtype == "threshold":
        sigma_blockers.append("threshold_aggregation")
    if is_sequence:
        sigma_blockers.append("eql_sequence")
    if uses_descendant:
        sigma_blockers.append("process_tree_descendant")
    if uses_elastic_ext:
        sigma_blockers.append("elastic_proprietary_fields")
    if has_complex_func:
        sigma_blockers.append("complex_eql_funcs")

    if not sigma_blockers and rtype in {"eql", "query"}:
        sigma_feasibility = "Direct"
    elif rtype in {"machine_learning", "new_terms", "esql"} or is_sequence:
        sigma_feasibility = "Hard"
    else:
        sigma_feasibility = "Partial"

    # --- Sigma Feasibility under Delta's strict 5-field process_creation + zero-regex constraint ---
    delta_blockers: List[str] = []
    if not is_pure_process_start:
        delta_blockers.append("non_single_process_event")
    if uses_descendant:
        delta_blockers.append("descendant_of")
    if uses_regex:
        delta_blockers.append("uses_regex")
    if uses_parent_cmdline:
        delta_blockers.append("parent_cmdline")
    if extra_fields:
        delta_blockers.append(f"extra_fields({len(extra_fields)})")

    if not delta_blockers:
        delta_5field_compat = "Direct"
    elif is_pure_process_start and not uses_descendant and not any(f.startswith(("file.", "network.", "auditd.", "container.")) for f in extra_fields) and not uses_elastic_ext:
        delta_5field_compat = "Adaptable"
    else:
        delta_5field_compat = "No"

    # --- Splunk SPL Feasibility ---
    splunk_blockers: List[str] = []
    if rtype == "machine_learning":
        splunk_blockers.append("elastic_ml_job")
    if uses_descendant:
        splunk_blockers.append("arbitrary_depth_process_tree")
    if uses_elastic_ext:
        splunk_blockers.append("elastic_defend_proprietary_fields")
    if is_sequence:
        splunk_blockers.append("needs_spl_correlation_stats_or_transaction")
    if rtype == "new_terms":
        splunk_blockers.append("needs_splunk_baseline_lookup")

    if not splunk_blockers and rtype in {"eql", "query", "threshold", "esql"}:
        splunk_feasibility = "Direct"
    elif rtype == "machine_learning" or uses_elastic_ext or uses_descendant:
        splunk_feasibility = "Hard"
    else:
        splunk_feasibility = "Correlated"

    return {
        "file": path.name,
        "name": name,
        "rule_id": rule_id,
        "type": rtype,
        "language": lang,
        "severity": severity,
        "domains": "; ".join(sorted(domains)),
        "is_sequence": str(is_sequence),
        "uses_descendant": str(uses_descendant),
        "uses_regex": str(uses_regex),
        "uses_parent_cmdline": str(uses_parent_cmdline),
        "uses_elastic_ext": str(uses_elastic_ext),
        "sigma_feasibility": sigma_feasibility,
        "delta_5field_compat": delta_5field_compat,
        "splunk_feasibility": splunk_feasibility,
        "sigma_blockers": "; ".join(sigma_blockers),
        "splunk_blockers": "; ".join(splunk_blockers),
        "extra_fields_sample": "; ".join(extra_fields[:8]),
    }


def main() -> int:
    if not ELASTIC_LINUX_DIR.exists():
        print(f"ERROR: {ELASTIC_LINUX_DIR} does not exist yet.", file=sys.stderr)
        return 1

    files = sorted(ELASTIC_LINUX_DIR.glob("*.toml"))
    rows = [analyze_rule(p) for p in files]

    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    with OUT_CSV.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    def pct(n: int) -> str:
        return f"{n:3d} ({n * 100.0 / len(rows):4.1f}%)"

    print(f"=== Elastic Linux Rules Quantitative Analysis (Total: {len(rows)}) ===")
    for col in ("type", "language", "sigma_feasibility", "delta_5field_compat", "splunk_feasibility"):
        c = Counter(r[col] for r in rows)
        print(f"\nBy {col}:")
        for k, v in c.most_common():
            print(f"  {k or '(none)':22s}: {pct(v)}")

    print("\nKey Structural Characteristics:")
    for flag in ("is_sequence", "uses_descendant", "uses_regex", "uses_parent_cmdline", "uses_elastic_ext"):
        cnt = sum(1 for r in rows if r[flag] == "True")
        print(f"  {flag:22s}: {pct(cnt)}")

    dom_c = Counter()
    for r in rows:
        for d in r["domains"].split("; "):
            dom_c[d] += 1
    print("\nTelemetry Domains Referenced (non-exclusive):")
    for k, v in dom_c.most_common():
        print(f"  {k:22s}: {pct(v)}")

    blk_c = Counter()
    for r in rows:
        if r["sigma_blockers"]:
            for b in r["sigma_blockers"].split("; "):
                blk_c[b] += 1
    print("\nTop Sigma Conversion Blockers:")
    for k, v in blk_c.most_common(10):
        print(f"  {k:28s}: {pct(v)}")

    print(f"\nExported detailed per-rule CSV -> {OUT_CSV}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
