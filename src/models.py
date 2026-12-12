"""Unified data models and constants for Delta Intelligence Engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

CSV_HEADERS = [
    "indicator",
    "match_type",
    "category",
    "entity",
    "confidence",
    "action",
    "evidence_type",
    "source",
    "first_seen",
    "last_verified",
]

VALID_CATEGORIES = {
    # useragent
    "attack_tool",
    "scanner_crawler",
    "script_client",
    # ip (future)
    "tor_exit",
    "commercial_vpn",
    "known_scanner",
    "cloud_egress",
    # domain (future)
    "oast",
    "tunnel",
    "temp_drop",
    "free_ddns",
    "rmm",
    "mining_pool",
}

UA_CATEGORY_TO_FILE = {
    "attack_tool": "attack_tools.csv",
    "scanner_crawler": "scanners_crawlers.csv",
    "script_client": "script_clients.csv",
}

VALID_UA_MATCH_TYPES = {"exact", "prefix", "substring"}
VALID_CONFIDENCE = {"official", "high", "medium"}
VALID_ACTIONS = {"block_candidate", "alert_inbound", "alert_outbound", "tag_only"}
VALID_EVIDENCE_TYPES = {"source_code", "official_docs", "research_article"}


@dataclass
class UAIndicator:
    value: str
    match_type: str
    evidence_type: str
    source: str
    evidence_ref: str
    evidence_quote: str
    notes: str = ""
    confidence: str = ""
    action: str = ""
    first_seen: str = ""
    last_verified: str = ""


@dataclass
class EntityProfile:
    id: str
    name: str
    category: str
    summary: str
    confidence: str
    action: str
    file_path: str
    homepage: str = ""
    repo: str = ""
    tags: List[str] = field(default_factory=list)
    user_agents: List[UAIndicator] = field(default_factory=list)
    positive_ua: List[str] = field(default_factory=list)
    negative_ua: List[str] = field(default_factory=list)
    first_seen: str = ""
    last_verified: str = ""


def match_ua(candidate: str, pattern: str, match_type: str) -> bool:
    """Case-insensitive deterministic UA matching (zero regex)."""
    c = candidate.lower()
    p = pattern.lower()
    if match_type == "exact":
        return c == p
    if match_type == "prefix":
        return c.startswith(p)
    if match_type == "substring":
        return p in c
    raise ValueError(f"Unsupported UA match_type: {match_type}")
