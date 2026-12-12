"""Unified data models and constants for Delta Intelligence Engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import List

CSV_HEADERS = [
    "indicator",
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
    "offensive_ai_agent",
    "scanner_crawler",
    "script_client",
    # ip (future)
    "tor_exit",
    "commercial_vpn",
    "known_scanner",
    "cloud_egress",
    # domain
    "oast",
    "oast_selfhosted",
    "tunnel",
    "temp_drop",
    "free_ddns",
    "rmm",
    "mining_pool",
}

UA_CATEGORY_TO_FILE = {
    "attack_tool": "attack_tools.csv",
    "offensive_ai_agent": "offensive_ai_agents.csv",
    "tunnel": "tunnel_tools.csv",
    "scanner_crawler": "scanners_crawlers.csv",
    "script_client": "script_clients.csv",
}

DOMAIN_CATEGORY_TO_FILE = {
    "oast": "oast.csv",
    "oast_selfhosted": "oast_selfhosted.csv",
    "tunnel": "tunnels.csv",
    "temp_drop": "temp_drops.csv",
    "free_ddns": "free_ddns.csv",
    "rmm": "rmm.csv",
    "mining_pool": "mining_pools.csv",
}

VALID_CONFIDENCE = {"official", "high", "medium"}
VALID_ACTIONS = {"block_candidate", "alert_inbound", "alert_outbound", "tag_only"}
VALID_EVIDENCE_TYPES = {"source_code", "official_docs", "research_article"}


@dataclass
class UAIndicator:
    value: str  # Wildcard pattern: *contains*, prefix*, *suffix, or exact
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
class DomainIndicator:
    value: str  # Wildcard DNS pattern: *.base.domain or exact apex.domain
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
    domains: List[DomainIndicator] = field(default_factory=list)
    positive_ua: List[str] = field(default_factory=list)
    negative_ua: List[str] = field(default_factory=list)
    positive_domains: List[str] = field(default_factory=list)
    negative_domains: List[str] = field(default_factory=list)
    first_seen: str = ""
    last_verified: str = ""


def match_ua(candidate: str, pattern: str) -> bool:
    """Case-insensitive wildcard UA matching (zero regex).

    Semantics:
      - `*foo*` -> substring contains
      - `foo*`  -> prefix match
      - `*foo`  -> suffix match
      - `foo`   -> exact match
      - internal `*` -> glob match via fnmatchcase (literals escaped for ? and [])
    """
    c = candidate.lower()
    p = pattern.lower()
    core = p.strip("*")
    if "*" not in core:
        starts = p.startswith("*")
        ends = p.endswith("*")
        if starts and ends:
            return core in c
        if ends:
            return c.startswith(core)
        if starts:
            return c.endswith(core)
        return c == core
    # Escape fnmatch special chars other than '*' so brackets like [en] match literally
    escaped = "".join(f"[{ch}]" if ch in ("?", "[", "]") else ch for ch in p)
    return fnmatchcase(c, escaped)


def match_domain(candidate: str, pattern: str) -> bool:
    """Case-insensitive DNS-label-boundary wildcard matching (zero regex).

    Semantics:
      - `*.example.com` -> strictly matches any subdomain (`a.example.com`, `x.y.example.com`),
                           NOT bare `example.com`, NOT `myexample.com`, NOT `example.com.evil.com`.
      - `example.com`   -> exact FQDN match only.
    Trailing DNS root dot (`.`) is normalized away.
    """
    c = candidate.lower().strip().rstrip(".")
    p = pattern.lower().strip().rstrip(".")
    if not c or not p:
        return False
    if p.startswith("*."):
        suffix = p[1:]  # ".example.com"
        return c.endswith(suffix) and len(c) > len(suffix)
    return c == p
