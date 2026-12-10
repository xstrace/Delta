"""Zero-dependency EQL and KQL lexer + recursive-descent parser -> Unified IR."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, List, Optional, Tuple

from .ir import (
    BoolOp,
    Compare,
    CorrelationSpec,
    Diagnostics,
    EventStage,
    ExprNode,
    FuncCall,
    NotOp,
    RuleIR,
    collect_fields,
)


class ParseError(ValueError):
    pass


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def parse_duration_seconds(raw: str) -> Optional[int]:
    m = re.match(r"^\s*(\d+)\s*([smhd]|ms)\s*$", raw.strip().lower())
    if not m:
        return None
    val = int(m.group(1))
    unit = m.group(2)
    mult = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return max(1, int(val * mult))


# ---------------------------------------------------------------------------
# EQL Lexer & Recursive-Descent Parser
# ---------------------------------------------------------------------------
@dataclass
class Token:
    kind: str
    value: str
    pos: int


EQL_TOKEN_SPEC = [
    ("WS", r"[ \t\r\n]+"),
    ("COMMENT", r"//[^\n]*|/\*[\s\S]*?\*/"),
    ("TRIPLE_STR", r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\''),
    ("RAW_STR", r'\?\'[^\']*\'|\?"[^"]*"'),
    ("STRING", r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''),
    ("OP2", r"==|!=|<=|>=|like~|regex"),
    ("OP1", r"[:<>~+-]"),
    ("LPAREN", r"\("),
    ("RPAREN", r"\)"),
    ("LBRACK", r"\["),
    ("RBRACK", r"\]"),
    ("COMMA", r","),
    ("EQUALS", r"="),
    ("DURATION", r"\d+(?:ms|[smhd])(?=[ \t\r\n,\)\]\;]|$)"),
    ("NUMBER", r"-?\d+(?:\.\d+)?(?=[ \t\r\n,\)\]\;]|$)"),
    ("IDENT", r"\??[A-Za-z_@][A-Za-z0-9_.\-@]*"),
]
EQL_MASTER_RE = re.compile("|".join(f"(?P<{k}>{v})" for k, v in EQL_TOKEN_SPEC))


def unquote_eql(raw: str) -> str:
    if raw.startswith('"""') and raw.endswith('"""'):
        return raw[3:-3]
    if raw.startswith("'''") and raw.endswith("'''"):
        return raw[3:-3]
    if raw.startswith('?"') or raw.startswith("?'"):
        return raw[2:-1]
    q = raw[0]
    inner = raw[1:-1]
    if q == '"':
        inner = inner.replace('\\"', '"').replace("\\\\", "\\")
    else:
        inner = inner.replace("\\'", "'").replace("\\\\", "\\")
    return inner


def tokenize_eql(text: str) -> List[Token]:
    tokens: List[Token] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = EQL_MASTER_RE.match(text, pos)
        if not m:
            snippet = text[pos : pos + 30].replace("\n", "\\n")
            raise ParseError(f"EQL unexpected char at {pos}: {snippet!r}")
        kind = m.lastgroup or ""
        val = m.group(0)
        pos = m.end()
        if kind in {"WS", "COMMENT"}:
            continue
        if kind == "IDENT":
            val = val.lstrip("?")
            low = val.lower()
            if low in {
                "sequence", "by", "with", "where", "and", "or", "not",
                "in", "like", "until", "true", "false", "null", "runs",
                "maxspan", "size", "join", "sample", "head", "tail",
            }:
                tokens.append(Token("KW", low, m.start()))
            else:
                tokens.append(Token("IDENT", val, m.start()))
        elif kind in {"TRIPLE_STR", "RAW_STR", "STRING"}:
            tokens.append(Token("STRING", unquote_eql(val), m.start()))
        else:
            tokens.append(Token(kind, val, m.start()))
    tokens.append(Token("EOF", "", n))
    return tokens


class EQLParser:
    def __init__(self, tokens: List[Token]) -> None:
        self.toks = tokens
        self.i = 0

    def peek(self, offset: int = 0) -> Token:
        idx = min(self.i + offset, len(self.toks) - 1)
        return self.toks[idx]

    def eat(self, kind: Optional[str] = None, value: Optional[str] = None) -> Token:
        t = self.peek()
        if kind and t.kind != kind:
            raise ParseError(f"Expected {kind}, got {t.kind}({t.value!r}) at {t.pos}")
        if value and t.value != value:
            raise ParseError(f"Expected {value!r}, got {t.value!r} at {t.pos}")
        self.i += 1
        return t

    def match_kw(self, kw: str) -> bool:
        t = self.peek()
        if t.kind == "KW" and t.value == kw:
            self.i += 1
            return True
        return False

    def parse_query(self) -> Tuple[str, List[EventStage], Optional[CorrelationSpec]]:
        if self.match_kw("sequence") or self.match_kw("join") or self.match_kw("sample"):
            return self.parse_sequence()
        stage = self.parse_event_query()
        return "single", [stage], None

    def parse_sequence(self) -> Tuple[str, List[EventStage], CorrelationSpec]:
        by_fields: List[str] = []
        maxspan_raw: Optional[str] = None
        if self.match_kw("by"):
            by_fields = self.parse_field_list()
        if self.match_kw("with"):
            while self.peek().kind in {"KW", "IDENT"} and self.peek().value in {"maxspan", "runs", "size"}:
                opt = self.eat().value
                self.eat("EQUALS")
                val_tok = self.eat()
                # e.g. 15s may tokenize as NUMBER + IDENT or single IDENT
                val_str = val_tok.value
                if val_tok.kind == "NUMBER" and self.peek().kind == "IDENT":
                    val_str += self.eat().value
                if opt == "maxspan":
                    maxspan_raw = val_str
                if self.peek().kind == "COMMA":
                    self.eat("COMMA")

        stages: List[EventStage] = []
        while self.peek().kind == "LBRACK":
            self.eat("LBRACK")
            st = self.parse_event_query()
            self.eat("RBRACK")
            # Optional `by field` per stage
            if self.match_kw("by"):
                stage_by = self.parse_field_list()
                if not by_fields:
                    by_fields = stage_by
            # Optional `with runs=...`
            if self.match_kw("with"):
                while self.peek().kind in {"KW", "IDENT"} and self.peek().value in {"runs", "maxspan"}:
                    self.eat()
                    self.eat("EQUALS")
                    self.eat()
                    if self.peek().kind == "IDENT":
                        self.eat()
            stages.append(st)

        until_stage: Optional[EventStage] = None
        if self.match_kw("until") and self.peek().kind == "LBRACK":
            self.eat("LBRACK")
            until_stage = self.parse_event_query()
            self.eat("RBRACK")

        corr = CorrelationSpec(
            by_fields=by_fields,
            maxspan_raw=maxspan_raw,
            maxspan_seconds=parse_duration_seconds(maxspan_raw) if maxspan_raw else None,
            until_stage=until_stage,
        )
        return "sequence", stages, corr

    def parse_field_list(self) -> List[str]:
        fields = [self.eat("IDENT").value]
        while self.peek().kind == "COMMA":
            self.eat("COMMA")
            fields.append(self.eat("IDENT").value)
        return fields

    def parse_event_query(self) -> EventStage:
        ev_tok = self.eat()
        event_type = ev_tok.value.lower()
        self.eat("KW", "where")
        expr = self.parse_or()
        return EventStage(event_type=event_type, expr=expr)

    def parse_or(self) -> ExprNode:
        nodes = [self.parse_and()]
        while self.match_kw("or"):
            nodes.append(self.parse_and())
        return nodes[0] if len(nodes) == 1 else BoolOp(op="or", children=nodes)

    def parse_and(self) -> ExprNode:
        nodes = [self.parse_not()]
        while self.match_kw("and"):
            nodes.append(self.parse_not())
        return nodes[0] if len(nodes) == 1 else BoolOp(op="and", children=nodes)

    def parse_not(self) -> ExprNode:
        if self.match_kw("not"):
            return NotOp(child=self.parse_not())
        return self.parse_atom()

    def parse_atom(self) -> ExprNode:
        if self.peek().kind == "LPAREN":
            self.eat("LPAREN")
            node = self.parse_or()
            self.eat("RPAREN")
            return node

        # Function call or field comparison
        lhs = self.parse_term()

        # Standalone boolean function call like cidrmatch(...) or stringContains(...)
        if isinstance(lhs, FuncCall):
            t = self.peek()
            if t.kind in {"OP2", "OP1"} or (t.kind == "KW" and t.value in {"in", "like"}):
                return self.parse_comparison_rhs(f"{lhs.name}(...)", lhs)
            return lhs

        if not isinstance(lhs, dict) or "ref" not in lhs:
            raise ParseError(f"Expected field reference on LHS, got {lhs!r}")

        field_name = lhs["ref"]
        return self.parse_comparison_rhs(field_name, lhs)

    def parse_comparison_rhs(self, field_name: str, lhs_obj: Any) -> ExprNode:
        t = self.peek()
        # Handle `not in`, `not like`
        negated = False
        if t.kind == "KW" and t.value == "not":
            self.eat()
            negated = True
            t = self.peek()

        op_map = {
            "==": "eq",
            "!=": "neq",
            "<": "lt",
            "<=": "lte",
            ">": "gt",
            ">=": "gte",
            ":": "ilike",
            "like": "like",
            "like~": "ilike",
            "~": "ilike",
            "regex": "regex",
            "in": "in",
        }
        if t.value in op_map or (t.kind == "KW" and t.value in op_map):
            raw_op = self.eat().value
            # Optional case-insensitive `~` after any comparison operator (in~, like~, :~, regex~)
            if self.peek().value == "~":
                self.eat()
                if raw_op == "like":
                    raw_op = "like~"
            op = op_map[raw_op]

            # RHS can be parenthesized list `(a, b, c)` or scalar
            if self.peek().kind == "LPAREN":
                vals = self.parse_value_list()
                if op == "eq":
                    op = "in"
                node: ExprNode = Compare(field=field_name, op=op, value=vals)
            else:
                val = self.parse_scalar()
                node = Compare(field=field_name, op=op, value=val)
            return NotOp(child=node) if negated else node

        raise ParseError(f"Expected comparison operator after {field_name!r}, got {t.kind}({t.value!r}) at {t.pos}")

    def parse_term(self) -> Any:
        t = self.peek()
        is_fn = t.kind in {"IDENT", "KW"} and (
            self.peek(1).kind == "LPAREN"
            or (self.peek(1).value == "~" and self.peek(2).kind == "LPAREN")
        )
        if is_fn:
            fn_name = self.eat().value
            if self.peek().value == "~":
                self.eat()
                fn_name += "~"
            self.eat("LPAREN")
            args: List[Any] = []
            if self.peek().kind != "RPAREN":
                args.append(self.parse_func_arg())
                while self.peek().kind == "COMMA":
                    self.eat("COMMA")
                    args.append(self.parse_func_arg())
            self.eat("RPAREN")
            return FuncCall(name=fn_name, args=args)
        if t.kind == "IDENT":
            return {"ref": self.eat("IDENT").value}
        return self.parse_scalar()

    def parse_func_arg(self) -> Any:
        lhs = self.parse_func_primary()
        while self.peek().kind == "OP1" and self.peek().value in {"+", "-"}:
            op = self.eat("OP1").value
            rhs = self.parse_func_primary()
            lhs = FuncCall(name=f"arith_{op}", args=[lhs, rhs])
        return lhs

    def parse_func_primary(self) -> Any:
        t = self.peek()
        if t.kind == "LPAREN":
            self.eat("LPAREN")
            inner = self.parse_func_arg()
            self.eat("RPAREN")
            return inner
        if t.kind in {"IDENT", "KW"} and (
            self.peek(1).kind == "LPAREN"
            or (self.peek(1).value == "~" and self.peek(2).kind == "LPAREN")
        ):
            return self.parse_term()
        if t.kind == "IDENT":
            return {"ref": self.eat("IDENT").value}
        return self.parse_scalar()

    def parse_value_list(self) -> List[Any]:
        self.eat("LPAREN")
        vals: List[Any] = []
        if self.peek().kind != "RPAREN":
            vals.append(self.parse_scalar())
            while self.peek().kind == "COMMA":
                self.eat("COMMA")
                if self.peek().kind == "RPAREN":
                    break
                vals.append(self.parse_scalar())
        self.eat("RPAREN")
        return vals

    def parse_scalar(self) -> Any:
        t = self.peek()
        if t.kind == "OP1" and t.value == "-" and self.peek(1).kind == "NUMBER":
            self.eat("OP1")
            raw = self.eat("NUMBER").value
            return -(float(raw) if "." in raw else int(raw))
        if t.kind == "STRING":
            return self.eat("STRING").value
        if t.kind == "NUMBER":
            raw = self.eat("NUMBER").value
            return float(raw) if "." in raw else int(raw)
        if t.kind == "KW" and t.value == "null":
            self.eat()
            return None
        if t.kind == "KW" and t.value in {"true", "false"}:
            return self.eat().value == "true"
        if t.kind == "IDENT":
            return {"ref": self.eat("IDENT").value}
        raise ParseError(f"Expected scalar value, got {t.kind}({t.value!r}) at {t.pos}")


# ---------------------------------------------------------------------------
# KQL Lexer & Recursive-Descent Parser
# ---------------------------------------------------------------------------
KQL_TOKEN_SPEC = [
    ("WS", r"[ \t\r\n]+"),
    ("STRING", r'"(?:\\.|[^"\\])*"'),
    ("LPAREN", r"\("),
    ("RPAREN", r"\)"),
    ("COLON", r":"),
    ("COMP", r"<=|>=|<|>"),
    ("WORD", r'(?:\\.|[^\s():"<>])+'),
]
KQL_MASTER_RE = re.compile("|".join(f"(?P<{k}>{v})" for k, v in KQL_TOKEN_SPEC))


def unescape_kql_word(raw: str) -> str:
    return re.sub(r'\\([:()"\s\\])', r"\1", raw)


def tokenize_kql(text: str) -> List[Token]:
    tokens: List[Token] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = KQL_MASTER_RE.match(text, pos)
        if not m:
            raise ParseError(f"KQL unexpected char at {pos}: {text[pos:pos+25]!r}")
        kind = m.lastgroup or ""
        val = m.group(0)
        pos = m.end()
        if kind == "WS":
            continue
        if kind == "STRING":
            tokens.append(Token("STRING", val[1:-1].replace('\\"', '"').replace("\\\\", "\\"), m.start()))
        elif kind == "WORD" and val.lower() in {"and", "or", "not"}:
            tokens.append(Token("KW", val.lower(), m.start()))
        elif kind == "WORD":
            tokens.append(Token("WORD", unescape_kql_word(val), m.start()))
        else:
            tokens.append(Token(kind, val, m.start()))
    tokens.append(Token("EOF", "", n))
    return tokens


class KQLParser:
    def __init__(self, tokens: List[Token]) -> None:
        self.toks = tokens
        self.i = 0

    def peek(self, offset: int = 0) -> Token:
        return self.toks[min(self.i + offset, len(self.toks) - 1)]

    def eat(self, kind: Optional[str] = None) -> Token:
        t = self.peek()
        if kind and t.kind != kind:
            raise ParseError(f"KQL expected {kind}, got {t.kind}({t.value!r}) at {t.pos}")
        self.i += 1
        return t

    def match_kw(self, kw: str) -> bool:
        if self.peek().kind == "KW" and self.peek().value == kw:
            self.i += 1
            return True
        return False

    def parse(self) -> ExprNode:
        return self.parse_or()

    def parse_or(self) -> ExprNode:
        nodes = [self.parse_and()]
        while self.match_kw("or"):
            nodes.append(self.parse_and())
        return nodes[0] if len(nodes) == 1 else BoolOp(op="or", children=nodes)

    def parse_and(self) -> ExprNode:
        nodes = [self.parse_not()]
        while self.match_kw("and"):
            nodes.append(self.parse_not())
        return nodes[0] if len(nodes) == 1 else BoolOp(op="and", children=nodes)

    def parse_not(self) -> ExprNode:
        if self.match_kw("not"):
            return NotOp(child=self.parse_not())
        return self.parse_atom()

    def parse_atom(self) -> ExprNode:
        if self.peek().kind == "LPAREN":
            self.eat("LPAREN")
            node = self.parse_or()
            self.eat("RPAREN")
            return node

        field_tok = self.eat()
        field_name = field_tok.value
        if self.peek().kind == "COLON":
            self.eat("COLON")
            if self.peek().kind == "LPAREN":
                self.eat("LPAREN")
                node = self.parse_val_or(field_name)
                self.eat("RPAREN")
                return node
            return self.make_kql_compare(field_name, self.read_kql_value())
        if self.peek().kind == "COMP":
            comp = self.eat("COMP").value
            op = {"<": "lt", "<=": "lte", ">": "gt", ">=": "gte"}[comp]
            val = self.read_kql_value()
            try:
                val = int(val)
            except ValueError:
                pass
            return Compare(field=field_name, op=op, value=val)
        raise ParseError(f"KQL unexpected token after {field_name!r}: {self.peek()}")

    def parse_val_or(self, field_name: str) -> ExprNode:
        nodes = [self.parse_val_and(field_name)]
        while self.match_kw("or"):
            nodes.append(self.parse_val_and(field_name))
        # Collapse simple OR of Compare on the same field into a single `in`/`ilike` list if uniform
        if len(nodes) > 1 and all(isinstance(n, Compare) and n.field == field_name and not isinstance(n.value, list) for n in nodes):
            vals = [n.value for n in nodes]
            op = "ilike" if any("*" in str(v) for v in vals) else "in"
            return Compare(field=field_name, op=op, value=vals)
        return nodes[0] if len(nodes) == 1 else BoolOp(op="or", children=nodes)

    def parse_val_and(self, field_name: str) -> ExprNode:
        nodes = [self.parse_val_atom(field_name)]
        while self.match_kw("and"):
            nodes.append(self.parse_val_atom(field_name))
        return nodes[0] if len(nodes) == 1 else BoolOp(op="and", children=nodes)

    def parse_val_atom(self, field_name: str) -> ExprNode:
        if self.match_kw("not"):
            return NotOp(child=self.parse_val_atom(field_name))
        if self.peek().kind == "LPAREN":
            self.eat("LPAREN")
            n = self.parse_val_or(field_name)
            self.eat("RPAREN")
            return n
        return self.make_kql_compare(field_name, self.read_kql_value())

    def read_kql_value(self) -> str:
        t = self.peek()
        if t.kind == "STRING":
            return self.eat("STRING").value
        # Unquoted KQL values can span multiple tokens until keyword/rparen (e.g. `* curl*`)
        parts = [self.eat().value]
        while self.peek().kind == "WORD":
            parts.append(self.eat("WORD").value)
        return " ".join(parts)

    def make_kql_compare(self, field_name: str, val: str) -> Compare:
        if val == "*":
            return Compare(field=field_name, op="exists", value=True)
        op = "ilike" if "*" in val else "eq"
        return Compare(field=field_name, op=op, value=val)


# ---------------------------------------------------------------------------
# Entry Point: Elastic TOML -> Unified RuleIR
# ---------------------------------------------------------------------------
def parse_elastic_toml(toml_path: Path) -> RuleIR:
    with toml_path.open("rb") as f:
        doc = tomllib.load(f)

    rule = doc.get("rule", {})
    rtype = rule.get("type", "unknown")
    lang = rule.get("language", "")
    query = (rule.get("query") or "").strip()

    stages: List[EventStage] = []
    corr: Optional[CorrelationSpec] = None
    kind = "single"

    if rtype == "eql" or lang == "eql":
        kind, stages, corr = EQLParser(tokenize_eql(query)).parse_query()
    elif lang == "kuery" or rtype in {"query", "threshold", "new_terms"}:
        expr = KQLParser(tokenize_kql(query)).parse()
        ql = query.lower()
        if "powershell." in ql:
            ev_type = "powershell"
        elif "event.category:process" in ql or "process." in ql:
            ev_type = "process"
        elif "dns." in ql:
            ev_type = "dns"
        elif "url." in ql or "http." in ql:
            ev_type = "http"
        elif "destination.ip" in ql or "source.ip" in ql or "network." in ql:
            ev_type = "network"
        else:
            ev_type = "any"
        stages = [EventStage(event_type=ev_type, expr=expr)]
        if rtype == "threshold":
            kind = "threshold"
            th = rule.get("threshold") or {}
            corr = CorrelationSpec(
                by_fields=list(th.get("field") or []),
                threshold_value=th.get("value"),
                cardinality=list(th.get("cardinality") or []),
            )
        elif rtype == "new_terms":
            kind = "new_terms"
            nt_fields = list(rule.get("new_terms_fields") or [])
            if not nt_fields and isinstance(rule.get("new_terms"), dict):
                nt_fields = list(rule["new_terms"].get("value") or [])
            corr = CorrelationSpec(
                new_terms_fields=nt_fields,
            )
    else:
        raise ParseError(f"Unsupported Elastic rule type/language: {rtype}/{lang}")

    all_fields: set[str] = set()
    for st in stages:
        all_fields.update(collect_fields(st.expr))
    if corr:
        all_fields.update(corr.by_fields)
        for c in corr.cardinality:
            if c.get("field"):
                all_fields.add(c["field"])
        all_fields.update(corr.new_terms_fields)

    return RuleIR(
        rule_id=rule.get("rule_id", ""),
        name=rule.get("name", toml_path.stem),
        severity=rule.get("severity", "medium"),
        description=(rule.get("description") or "").strip(),
        source_file=toml_path.name,
        source_domain=toml_path.parent.name,
        source_type=rtype,
        source_language=lang,
        source_license="Elastic License 2.0",
        kind=kind,
        stages=stages,
        correlation=corr,
        diagnostics=Diagnostics(referenced_fields=sorted(all_fields)),
    )
