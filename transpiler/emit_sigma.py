"""Unified IR -> Sigma YAML emitter (single-event rules, zero regex, multi-platform)."""

from __future__ import annotations

import ipaddress
import uuid
from typing import Any, Dict, List, Optional, Tuple

import yaml

from .ir import BoolOp, Compare, ExprNode, FuncCall, NotOp, RuleIR


def _is_cidr(val: str) -> bool:
    if "/" not in val:
        return False
    try:
        ipaddress.ip_network(val.strip(), strict=False)
        return True
    except ValueError:
        return False


def _wildcard_to_sigma_key(base_field: str, val: str, path_sep: str = "/") -> Tuple[str, str]:
    """Convert `*foo*`, `foo*`, `*foo`, `foo` into fast Sigma string modifiers (zero regex)."""
    if "|" in base_field:
        # e.g. Image|endswith already specified
        clean = val.strip("*")
        prefix = path_sep if base_field.startswith(("Image", "ParentImage")) else ""
        if val.startswith("*") and val.endswith("*"):
            return base_field.split("|")[0] + "|contains", clean
        if val.endswith("*"):
            return base_field.split("|")[0] + "|contains", (prefix + clean) if prefix and not clean.startswith(prefix) else clean
        return base_field, (prefix + clean) if prefix and not clean.startswith(prefix) else clean

    if val.startswith("*") and val.endswith("*"):
        return f"{base_field}|contains", val.strip("*")
    if val.startswith("*"):
        return f"{base_field}|endswith", val.lstrip("*")
    if val.endswith("*"):
        return f"{base_field}|startswith", val.rstrip("*")
    return base_field, val


def _infer_logsource(ir: RuleIR, event_type: str) -> Dict[str, str]:
    dom = ir.source_domain
    fields = set(ir.diagnostics.referenced_fields)
    if dom == "network":
        if any(f.startswith("dns.") for f in fields) or event_type == "dns":
            return {"category": "dns"}
        if any(f.startswith(("url.", "http.")) for f in fields) or event_type == "http":
            return {"category": "proxy"}
        return {"category": "firewall"}
    if dom == "windows":
        if any(f.startswith("powershell.") for f in fields) or event_type == "powershell":
            return {"category": "ps_script", "product": "windows"}
        cat_map = {
            "process": "process_creation",
            "file": "file_event",
            "registry": "registry_event",
            "network": "network_connection",
            "library": "image_load",
        }
        return {"category": cat_map.get(event_type, event_type), "product": "windows"}
    return {
        "category": "process_creation" if event_type == "process" else event_type,
        "product": "linux",
    }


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
    ft_fields = set(profile.get("fulltext_substring_fields", []))
    path_sep = profile.get("path_sep", "/")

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
            fn = node.name.lower().rstrip("~")
            if fn == "cidrmatch" and len(node.args) >= 2:
                f_arg = node.args[0]
                ecs_f = f_arg["ref"] if isinstance(f_arg, dict) and "ref" in f_arg else str(f_arg)
                if ecs_f in fmap:
                    tf = fmap[ecs_f]
                    cidrs = [a for a in node.args[1:] if isinstance(a, str)]
                    sname = next_sel("filter" if neg_ctx else "selection")
                    detection[sname] = {f"{tf}|cidr": cidrs[0] if len(cidrs) == 1 else cidrs}
                    return sname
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
            if node.op == "exists":
                return None

            tf = fmap[node.field]
            is_arr = node.field in arr_fields
            is_ft = node.field in ft_fields
            if is_arr:
                warnings.add(f"ARGS_ARRAY_TO_STRING_RISK:{node.field}->{tf}")

            vals = node.value if isinstance(node.value, list) else [node.value]
            grouped: Dict[str, List[Any]] = {}
            for v in vals:
                if v is None:
                    continue
                sv = str(v)
                if "?" in sv and node.op in {"like", "ilike", "eq", "in"}:
                    warnings.add(f"SINGLE_CHAR_WILDCARD_QMARK_RISK:{node.field}={sv!r}")
                if _is_cidr(sv):
                    k, val_out = f"{tf}|cidr", sv
                elif (is_arr or is_ft) and node.op in {"eq", "in", "like", "ilike"}:
                    if is_arr and (len(sv) <= 3 or sv.startswith("-")):
                        warnings.add(f"SHORT_FLAG_SUBSTRING_FP_RISK:{node.field}={sv!r}")
                    k, val_out = f"{tf}|contains", sv.strip("*")
                elif isinstance(v, (int, float)) and not isinstance(v, bool):
                    k, val_out = tf, v
                else:
                    k, val_out = _wildcard_to_sigma_key(tf, sv, path_sep=path_sep)
                grouped.setdefault(k, []).append(val_out)

            if not grouped:
                return None

            is_neq = node.op == "neq"
            bucket_prefix = "filter" if (neg_ctx or is_neq) else "selection"

            if len(grouped) == 1:
                sname = next_sel(bucket_prefix)
                k, vs = next(iter(grouped.items()))
                detection[sname] = {k: vs[0] if len(vs) == 1 else vs}
                return f"not {sname}" if is_neq else sname

            sub_refs = []
            for k, vs in grouped.items():
                sname = next_sel(bucket_prefix)
                detection[sname] = {k: vs[0] if len(vs) == 1 else vs}
                sub_refs.append(sname)
            joined = "(" + " or ".join(sub_refs) + ")"
            return f"not {joined}" if is_neq else joined

        return None

    cond = compile_node(st.expr)
    if not cond:
        warnings.add("EMPTY_SIGMA_CONDITION")
        return None, {
            "unmapped_fields": sorted(unmapped),
            "warnings": sorted(warnings),
            "needs_ai_rewrite": True,
        }

    if cond.startswith("(") and cond.endswith(")"):
        cond = cond[1:-1]
    detection["condition"] = cond

    sigma_doc = {
        "title": ir.name,
        "id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"delta-elastic-mvp:{ir.rule_id}")),
        "status": "experimental",
        "description": (
            f"Derived from Elastic Detection Rules ({ir.source_license}): {ir.source_domain}/{ir.source_file}; "
            f"auto-converted for internal use. {ir.description[:180]}"
        ).strip(),
        "references": [
            f"https://github.com/elastic/detection-rules/blob/main/rules/{ir.source_domain}/{ir.source_file}"
        ],
        "author": "Elastic (converted internally by Delta Transpiler MVP)",
        "date": "2026-12-10",
        "logsource": _infer_logsource(ir, st.event_type),
        "detection": detection,
        "falsepositives": ["Review auto-converted exclusions and field mappings"],
        "level": ir.severity if ir.severity in {"low", "medium", "high", "critical"} else "medium",
    }

    diag = {
        "unmapped_fields": sorted(unmapped),
        "warnings": sorted(warnings),
        "needs_ai_rewrite": bool(unmapped or warnings),
    }
    header = (
        f"# Derived from Elastic Detection Rules ({ir.source_license}): {ir.source_domain}/{ir.source_file}\n"
        f"# Modified/converted for internal use. Diagnostics: {', '.join(diag['warnings']) or 'CLEAN'}\n"
    )
    yml_text = header + yaml.safe_dump(sigma_doc, sort_keys=False, allow_unicode=True, width=120)
    return yml_text, diag
