"""Unified IR -> Splunk SPL emitter with field mapping & semantic diagnostics."""

from __future__ import annotations

import ipaddress
from typing import Any, Dict, List, Optional, Tuple

from .ir import BoolOp, Compare, EventStage, ExprNode, FuncCall, NotOp, RuleIR


def is_cidr(val: Any) -> bool:
    if not isinstance(val, str) or "/" not in val:
        return False
    try:
        ipaddress.ip_network(val.strip(), strict=False)
        return True
    except ValueError:
        return False


def _has_cidr_vals(node: Compare) -> bool:
    vals = node.value if isinstance(node.value, list) else [node.value]
    return any(is_cidr(v) for v in vals)


def spl_quote(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    s = str(val).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{s}"'


def map_field(ecs_field: str, profile: Dict[str, Any], unmapped: set[str]) -> Optional[str]:
    if ecs_field in set(profile.get("drop_boilerplate_fields", [])):
        return None
    fmap = profile.get("fields", {})
    if ecs_field in fmap:
        return fmap[ecs_field]
    unmapped.add(ecs_field)
    return f"UNMAPPED_{ecs_field.replace('.', '_')}"


def _emit_expr(
    node: Optional[ExprNode],
    profile: Dict[str, Any],
    unmapped: set[str],
    warnings: set[str],
    eval_mode: bool = False,
) -> Optional[str]:
    if node is None:
        return None

    if isinstance(node, BoolOp):
        parts = []
        for c in node.children:
            emitted = _emit_expr(c, profile, unmapped, warnings, eval_mode=eval_mode)
            if emitted:
                parts.append(emitted)
        if not parts:
            return None
        if len(parts) == 1:
            return parts[0]
        joiner = " AND " if node.op == "and" else " OR "
        return "(" + joiner.join(parts) + ")"

    if isinstance(node, NotOp):
        inner = _emit_expr(node.child, profile, unmapped, warnings, eval_mode=eval_mode)
        if not inner:
            return None
        return f"NOT {inner}" if inner.startswith("(") else f"NOT ({inner})"

    if isinstance(node, FuncCall):
        fn = node.name.lower().rstrip("~")
        if fn == "cidrmatch" and len(node.args) >= 2:
            f_arg = node.args[0]
            ecs_f = f_arg["ref"] if isinstance(f_arg, dict) and "ref" in f_arg else str(f_arg)
            tf = map_field(ecs_f, profile, unmapped) or ecs_f
            cidrs = [a for a in node.args[1:] if isinstance(a, str)]
            clauses = [f"cidrmatch({spl_quote(c)}, {tf})" for c in cidrs]
            expr = "(" + " OR ".join(clauses) + ")" if len(clauses) > 1 else clauses[0]
            return expr if eval_mode else f"where {expr}"
        warnings.add(f"UNHANDLED_FUNC:{node.name}")
        return f"/* TODO_FUNC {node.name} */"

    if isinstance(node, Compare):
        tf = map_field(node.field, profile, unmapped)
        if tf is None:
            return None
        is_array_to_str = node.field in set(profile.get("array_to_string_fields", []))
        is_fulltext = node.field in set(profile.get("fulltext_substring_fields", []))
        if is_array_to_str:
            warnings.add(f"ARGS_ARRAY_TO_STRING_RISK:{node.field}->{tf}")

        # Handle null comparisons
        if node.value is None:
            if node.op == "eq":
                return f"isnull({tf})" if eval_mode else f"NOT {tf}=*"
            if node.op == "neq":
                return f"isnotnull({tf})" if eval_mode else f"{tf}=*"

        if node.op == "exists":
            return f"isnotnull({tf})" if eval_mode else f"{tf}=*"

        vals = node.value if isinstance(node.value, list) else [node.value]

        # Warn on EQL single-char `?` wildcards (Splunk search `=` only treats `*` as wildcard)
        for v in vals:
            if isinstance(v, str) and "?" in v and node.op in {"like", "ilike", "eq", "in"}:
                warnings.add(f"SINGLE_CHAR_WILDCARD_QMARK_RISK:{node.field}={v!r}")

        # CIDR matching (KQL `source.ip:(10.0.0.0/8 or ...)` -> `cidrmatch(...)`)
        if _has_cidr_vals(node) and node.op in {"eq", "in", "ilike"}:
            clauses = []
            for v in vals:
                sv = str(v)
                if is_cidr(sv):
                    clauses.append(f"cidrmatch({spl_quote(sv)}, {tf})" if eval_mode else f"{tf}={spl_quote(sv)}")
                else:
                    clauses.append(f"{tf}=={spl_quote(sv)}" if eval_mode else f"{tf}={spl_quote(sv)}")
            return "(" + " OR ".join(clauses) + ")" if len(clauses) > 1 else clauses[0]

        # Array-to-string or full-text substring conversion
        if (is_array_to_str or is_fulltext) and node.op in {"eq", "in", "like", "ilike"}:
            wc_vals = []
            for v in vals:
                sv = str(v)
                if is_array_to_str and (len(sv) <= 3 or sv.startswith("-")):
                    warnings.add(f"SHORT_FLAG_SUBSTRING_FP_RISK:{node.field}={sv!r}")
                wc = sv if (sv.startswith("*") and sv.endswith("*")) else f"*{sv.strip('*')}*"
                wc_vals.append(wc)
            if eval_mode:
                parts = [f'like({tf}, {spl_quote(w.replace("*", "%").replace("?", "_"))})' for w in wc_vals]
                return "(" + " OR ".join(parts) + ")" if len(parts) > 1 else parts[0]
            if len(wc_vals) == 1:
                return f"{tf}={spl_quote(wc_vals[0])}"
            return "(" + " OR ".join(f"{tf}={spl_quote(w)}" for w in wc_vals) + ")"

        if node.op == "in":
            if eval_mode:
                return f"in({tf}, {', '.join(spl_quote(v) for v in vals)})"
            return f"{tf} IN ({', '.join(spl_quote(v) for v in vals)})"

        if node.op in {"like", "ilike"}:
            if eval_mode:
                parts = [f'like({tf}, {spl_quote(str(v).replace("*", "%").replace("?", "_"))})' for v in vals]
                return "(" + " OR ".join(parts) + ")" if len(parts) > 1 else parts[0]
            if len(vals) == 1:
                return f"{tf}={spl_quote(vals[0])}"
            return "(" + " OR ".join(f"{tf}={spl_quote(v)}" for v in vals) + ")"

        if node.op == "regex":
            warnings.add(f"REGEX_USED:{node.field}")
            return f"match({tf}, {spl_quote(vals[0])})"

        sym = {"eq": "=", "neq": "!=", "gt": ">", "gte": ">=", "lt": "<", "lte": "<="}.get(node.op, "=")
        if eval_mode and sym == "=":
            sym = "=="
        return f"{tf}{sym}{spl_quote(vals[0])}"

    return None


def _split_top_and_where(expr: Optional[ExprNode]) -> Tuple[List[ExprNode], List[ExprNode]]:
    """Separate search-stage predicates from eval/where-only predicates (cidrmatch/regex/CIDR)."""
    if expr is None:
        return [], []
    items = expr.children if isinstance(expr, BoolOp) and expr.op == "and" else [expr]
    search_items: List[ExprNode] = []
    where_items: List[ExprNode] = []

    def needs_where(n: ExprNode) -> bool:
        if isinstance(n, FuncCall):
            return True
        if isinstance(n, Compare) and (n.op == "regex" or n.value is None or _has_cidr_vals(n)):
            return True
        if isinstance(n, NotOp):
            return needs_where(n.child)
        if isinstance(n, BoolOp):
            return any(needs_where(c) for c in n.children)
        return False

    for it in items:
        if needs_where(it):
            where_items.append(it)
        else:
            search_items.append(it)
    return search_items, where_items


def emit_splunk(ir: RuleIR, profile_name: str, profile: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    unmapped: set[str] = set()
    warnings: set[str] = set()

    header = [
        f'`comment("Derived from Elastic Detection Rules ({ir.source_license}): {ir.source_domain}/{ir.source_file}; converted for internal use.")`',
        f'`comment("Rule: {ir.name} | Type: {ir.kind} | Profile: {profile_name}")`',
    ]

    idx_map = profile.get("index_by_event", {"any": "index=main"})
    domain = profile.get("domain", ir.source_domain or "main")

    if ir.kind == "single":
        st = ir.stages[0]
        base_idx = idx_map.get(st.event_type, idx_map.get("any", "index=main"))
        s_nodes, w_nodes = _split_top_and_where(st.expr)
        s_parts = [p for n in s_nodes if (p := _emit_expr(n, profile, unmapped, warnings, eval_mode=False))]
        w_parts = [p for n in w_nodes if (p := _emit_expr(n, profile, unmapped, warnings, eval_mode=True))]
        lines = header + [f"{base_idx} " + " ".join(s_parts)]
        for wp in w_parts:
            lines.append(f"| where {wp}")

    elif ir.kind == "threshold":
        st = ir.stages[0]
        base_idx = idx_map.get(st.event_type, idx_map.get("any", "index=main"))
        s_nodes, w_nodes = _split_top_and_where(st.expr)
        s_parts = [p for n in s_nodes if (p := _emit_expr(n, profile, unmapped, warnings, eval_mode=False))]
        w_parts = [p for n in w_nodes if (p := _emit_expr(n, profile, unmapped, warnings, eval_mode=True))]
        lines = header + [f"{base_idx} " + " ".join(s_parts)]
        for wp in w_parts:
            lines.append(f"| where {wp}")

        corr = ir.correlation
        by_mapped = [map_field(f, profile, unmapped) or f for f in (corr.by_fields if corr else [])]
        agg_parts = ["count as event_count"]
        where_conds = []
        if corr and corr.threshold_value is not None:
            where_conds.append(f"event_count >= {corr.threshold_value}")
        for idx_c, card in enumerate((corr.cardinality if corr else []), 1):
            cf = map_field(card["field"], profile, unmapped) or card["field"]
            agg_parts.append(f"dc({cf}) as card_{idx_c}")
            where_conds.append(f"card_{idx_c} >= {card['value']}")
        by_clause = f" by {', '.join(by_mapped)}" if by_mapped else ""
        lines.append(f"| stats {' '.join(agg_parts)}{by_clause}")
        if where_conds:
            lines.append(f"| where {' AND '.join(where_conds)}")

    elif ir.kind == "new_terms":
        st = ir.stages[0]
        base_idx = idx_map.get(st.event_type, idx_map.get("any", "index=main"))
        s_nodes, w_nodes = _split_top_and_where(st.expr)
        s_parts = [p for n in s_nodes if (p := _emit_expr(n, profile, unmapped, warnings, eval_mode=False))]
        w_parts = [p for n in w_nodes if (p := _emit_expr(n, profile, unmapped, warnings, eval_mode=True))]
        nt_fields = [map_field(f, profile, unmapped) or f for f in (ir.correlation.new_terms_fields if ir.correlation else [])]
        warnings.add("NEW_TERMS_REQUIRES_BASELINE_LOOKUP")
        lines = header + [f"{base_idx} " + " ".join(s_parts)]
        for wp in w_parts:
            lines.append(f"| where {wp}")
        keys = ", ".join(nt_fields or ["host"])
        lines.extend([
            f"| stats earliest(_time) as first_seen count by {keys}",
            f"| lookup {domain}_new_terms_baseline.csv {keys} OUTPUT first_seen as known_seen",
            "| where isnull(known_seen)",
        ])

    elif ir.kind == "sequence":
        warnings.add("SEQUENCE_COMPILED_TO_STATS_CORRELATION")
        corr = ir.correlation
        by_mapped = [map_field(f, profile, unmapped) or f for f in (corr.by_fields if corr else ["host.id"])]
        ev_types = sorted({s.event_type for s in ir.stages})
        idxs = sorted({idx_map.get(et, idx_map.get("any", "index=main")) for et in ev_types})
        base_idx = "(" + " OR ".join(idxs) + ")" if len(idxs) > 1 else idxs[0]

        stage_filters = profile.get("stage_eval_filter", {})
        multi_ev = len(ev_types) > 1
        case_branches = []
        for idx_s, st in enumerate(ir.stages, 1):
            cond_eval = _emit_expr(st.expr, profile, unmapped, warnings, eval_mode=True) or "true()"
            if multi_ev and st.event_type in stage_filters:
                sf = stage_filters[st.event_type]
                cond_eval = f"({sf} AND {cond_eval})"
            case_branches.append(f"{cond_eval}, {idx_s}")

        lines = header + [
            f"{base_idx}",
            "| eval _stage=case(\n    " + ",\n    ".join(case_branches) + "\n  )",
            "| where isnotnull(_stage)",
            f"| stats earliest(_time) as first_ts latest(_time) as last_ts values(_stage) as stages by {', '.join(by_mapped)}",
        ]
        stage_checks = [f'mvfind(stages, "{i}") >= 0' for i in range(1, len(ir.stages) + 1)]
        if corr and corr.maxspan_seconds:
            stage_checks.append(f"(last_ts - first_ts) <= {corr.maxspan_seconds}")
        lines.append("| where " + " AND ".join(stage_checks))
    else:
        lines = header + [f"/* Unsupported IR kind: {ir.kind} */"]

    if unmapped:
        warnings.add(f"UNMAPPED_FIELDS:{','.join(sorted(unmapped))}")

    diag = {
        "unmapped_fields": sorted(unmapped),
        "warnings": sorted(warnings),
        "needs_ai_rewrite": bool(
            unmapped
            or any(
                w.startswith(("SHORT_FLAG", "SINGLE_CHAR_WILDCARD", "SEQUENCE", "NEW_TERMS", "REGEX", "UNHANDLED"))
                for w in warnings
            )
        ),
    }
    if diag["warnings"]:
        lines.insert(2, f'`comment("DIAGNOSTICS (review/AI-rewrite): {"; ".join(diag["warnings"])}")`')

    return "\n".join(lines) + "\n", diag
