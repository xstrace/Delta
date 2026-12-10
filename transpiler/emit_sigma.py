"""Unified IR -> Sigma YAML emitter (single-event rules, zero regex, ELv2 notice)."""

from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional, Tuple

import yaml

from .ir import BoolOp, Compare, ExprNode, FuncCall, NotOp, RuleIR


def _wildcard_to_sigma_key(base_field: str, val: str) -> Tuple[str, str]:
    """Convert `*foo*`, `foo*`, `*foo`, `foo` into fast Sigma string modifiers (zero regex)."""
    if "|" in base_field:
        # e.g. Image|endswith already specified
        clean = val.strip("*")
        if val.startswith("*") and val.endswith("*"):
            return base_field.split("|")[0] + "|contains", clean
        if val.endswith("*"):
            return base_field.split("|")[0] + "|contains", "/" + clean if base_field.startswith(("Image", "ParentImage")) else clean
        return base_field, "/" + clean if base_field.startswith(("Image", "ParentImage")) and not clean.startswith("/") else clean

    if val.startswith("*") and val.endswith("*"):
        return f"{base_field}|contains", val.strip("*")
    if val.startswith("*"):
        return f"{base_field}|endswith", val.lstrip("*")
    if val.endswith("*"):
        return f"{base_field}|startswith", val.rstrip("*")
    return base_field, val


def emit_sigma(ir: RuleIR, profile: Dict[str, Any]) -> Tuple[Optional[str], Dict[str, Any]]:
    unmapped: set[str] = set()
    warnings: set[str] = set()

    if ir.kind != "single":
        warnings.add(f"SIGMA_UNSUPPORTED_KIND:{ir.kind}_requires_correlation_or_splunk")
        return None, {
            "unmapped_fields": [],
            "warnings": sorted(warnings),
            "needs_ai_rewrite": True,
        }

    st = ir.stages[0]
    fmap = profile.get("fields", {})
    drop_fields = set(profile.get("drop_boilerplate_fields", []))
    arr_fields = set(profile.get("array_to_string_fields", []))

    detection: Dict[str, Any] = {}
    sel_counter = 0
    flt_counter = 0

    def next_sel(prefix: str = "selection") -> str:
        nonlocal sel_counter, flt_counter
        if prefix == "filter":
            flt_counter += 1
            return f"filter_main_{flt_counter}"
        sel_counter += 1
        return f"selection_{sel_counter}"

    def compile_node(node: Optional[ExprNode], neg_ctx: bool = False) -> Optional[str]:
        if node is None:
            return None

        if isinstance(node, BoolOp):
            parts = []
            for c in node.children:
                ref = compile_node(c, neg_ctx=neg_ctx)
                if ref:
                    parts.append(ref)
            if not parts:
                return None
            if len(parts) == 1:
                return parts[0]
            op = " and " if node.op == "and" else " or "
            return "(" + op.join(parts) + ")"

        if isinstance(node, NotOp):
            inner = compile_node(node.child, neg_ctx=True)
            if not inner:
                return None
            return f"not {inner}" if inner.startswith("(") else f"not ({inner})"

        if isinstance(node, FuncCall):
            warnings.add(f"SIGMA_UNSUPPORTED_FUNC:{node.name}")
            return None

        if isinstance(node, Compare):
            if node.field in drop_fields:
                return None
            if node.field not in fmap:
                unmapped.add(node.field)
                warnings.add(f"DROPPED_UNMAPPED_FIELD:{node.field}")
                return None
            if node.op in {"gt", "gte", "lt", "lte"}:
                warnings.add(f"SIGMA_UNSUPPORTED_NUMERIC_OP:{node.field}_{node.op}")
                return None
            if node.op == "regex":
                warnings.add(f"REGEX_FORBIDDEN_SKIPPED:{node.field}")
                return None

            tf = fmap[node.field]
            is_arr = node.field in arr_fields
            if is_arr:
                warnings.add(f"ARGS_ARRAY_TO_STRING_RISK:{node.field}->{tf}")

            vals = node.value if isinstance(node.value, list) else [node.value]
            grouped: Dict[str, List[str]] = {}
            for v in vals:
                if v is None:
                    continue
                sv = str(v)
                if is_arr and node.op in {"eq", "in"}:
                    if len(sv) <= 3 or sv.startswith("-"):
                        warnings.add(f"SHORT_FLAG_SUBSTRING_FP_RISK:{node.field}={sv!r}")
                    k, val_out = f"{tf}|contains", sv
                else:
                    k, val_out = _wildcard_to_sigma_key(tf, sv)
                grouped.setdefault(k, []).append(val_out)

            if not grouped:
                return None

            if len(grouped) == 1:
                sname = next_sel("filter" if neg_ctx else "selection")
                k, vs = next(iter(grouped.items()))
                detection[sname] = {k: vs[0] if len(vs) == 1 else vs}
                return sname

            # Multiple modifier buckets -> OR sub-selections
            sub_refs = []
            for k, vs in grouped.items():
                sname = next_sel("filter" if neg_ctx else "selection")
                detection[sname] = {k: vs[0] if len(vs) == 1 else vs}
                sub_refs.append(sname)
            return "(" + " or ".join(sub_refs) + ")"

        return None

    cond = compile_node(st.expr)
    if not cond:
        warnings.add("EMPTY_SIGMA_CONDITION")
        return None, {
            "unmapped_fields": sorted(unmapped),
            "warnings": sorted(warnings),
            "needs_ai_rewrite": True,
        }

    # Strip redundant outer parens
    if cond.startswith("(") and cond.endswith(")"):
        cond = cond[1:-1]
    detection["condition"] = cond

    sigma_doc = {
        "title": ir.name,
        "id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"delta-elastic-mvp:{ir.rule_id}")),
        "status": "experimental",
        "description": (
            f"Derived from Elastic Detection Rules ({ir.source_license}): {ir.source_file}; "
            f"auto-converted for internal use. {ir.description[:180]}"
        ).strip(),
        "references": [
            f"https://github.com/elastic/detection-rules/blob/main/rules/linux/{ir.source_file}"
        ],
        "author": "Elastic (converted internally by Delta Transpiler MVP)",
        "date": "2026-12-10",
        "logsource": {
            "category": "process_creation" if st.event_type == "process" else st.event_type,
            "product": "linux",
        },
        "detection": detection,
        "falsepositives": ["Review auto-converted exclusions and process.args mappings"],
        "level": ir.severity if ir.severity in {"low", "medium", "high", "critical"} else "medium",
    }

    diag = {
        "unmapped_fields": sorted(unmapped),
        "warnings": sorted(warnings),
        "needs_ai_rewrite": bool(unmapped or warnings),
    }
    header = (
        f"# Derived from Elastic Detection Rules ({ir.source_license}): {ir.source_file}\n"
        f"# Modified/converted for internal use. Diagnostics: {', '.join(diag['warnings']) or 'CLEAN'}\n"
    )
    yml_text = header + yaml.safe_dump(sigma_doc, sort_keys=False, allow_unicode=True, width=120)
    return yml_text, diag
