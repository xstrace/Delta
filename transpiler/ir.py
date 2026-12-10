"""Unified Intermediate Representation (IR) for detection rule transpilation.

Target-agnostic AST representation between Elastic (EQL / KQL / threshold /
new_terms) and downstream SIEM backends (Splunk SPL, Sigma YAML, etc.).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Union


@dataclass
class Compare:
    field: str
    op: str  # eq, neq, in, like, ilike, regex, gt, gte, lt, lte, exists
    value: Any  # scalar or list of scalars
    node_type: str = "compare"


@dataclass
class FuncCall:
    name: str
    args: List[Any]
    node_type: str = "func"


@dataclass
class NotOp:
    child: "ExprNode"
    node_type: str = "not"


@dataclass
class BoolOp:
    op: str  # and | or
    children: List["ExprNode"]
    node_type: str = "bool"


ExprNode = Union[Compare, FuncCall, NotOp, BoolOp]


@dataclass
class EventStage:
    event_type: str  # process, file, network, any, ...
    expr: Optional[ExprNode]
    max_matches: Optional[int] = None


@dataclass
class CorrelationSpec:
    by_fields: List[str] = field(default_factory=list)
    maxspan_seconds: Optional[int] = None
    maxspan_raw: Optional[str] = None
    threshold_value: Optional[int] = None
    cardinality: List[Dict[str, Any]] = field(default_factory=list)
    new_terms_fields: List[str] = field(default_factory=list)
    until_stage: Optional[EventStage] = None


@dataclass
class Diagnostics:
    referenced_fields: List[str] = field(default_factory=list)
    unmapped_fields: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    needs_ai_rewrite: bool = False


@dataclass
class RuleIR:
    rule_id: str
    name: str
    severity: str
    description: str
    source_file: str
    source_domain: str  # network, linux, windows, etc.
    source_type: str  # eql, query, threshold, new_terms, esql
    source_language: str
    source_license: str
    kind: str  # single, sequence, threshold, new_terms
    stages: List[EventStage] = field(default_factory=list)
    correlation: Optional[CorrelationSpec] = None
    diagnostics: Diagnostics = field(default_factory=Diagnostics)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def collect_fields(node: Optional[ExprNode]) -> List[str]:
    fields: set[str] = set()

    def walk(n: Optional[ExprNode]) -> None:
        if n is None:
            return
        if isinstance(n, Compare):
            fields.add(n.field)
        elif isinstance(n, NotOp):
            walk(n.child)
        elif isinstance(n, BoolOp):
            for c in n.children:
                walk(c)
        elif isinstance(n, FuncCall):
            for a in n.args:
                if isinstance(a, dict) and a.get("ref"):
                    fields.add(a["ref"])
                elif isinstance(a, (Compare, FuncCall, NotOp, BoolOp)):
                    walk(a)

    walk(node)
    return sorted(fields)
