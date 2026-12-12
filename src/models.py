"""Unified data models and constants for Delta Intelligence Engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Dict, List, Tuple

CSV_HEADERS = [
    "indicator",
    "category",
    "entity",
    "severity",
    "confidence",
    "dc_action",
    "office_action",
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
    # domain / url
    "oast",
    "oast_selfhosted",
    "tunnel",
    "wildcard_dns",
    "temp_drop",
    "exfil_webhook",
    "free_ddns",
    "risky_tld",
    "rmm",
    "mining_pool",
}

UA_CATEGORY_TO_FILE = {
    "attack_tool": "attack_tools.csv",
    "offensive_ai_agent": "offensive_ai_agents.csv",
    "tunnel": "tunnel_tools.csv",
    "rmm": "rmm.csv",
    "scanner_crawler": "scanners_crawlers.csv",
    "script_client": "script_clients.csv",
}

DOMAIN_CATEGORY_TO_FILE = {
    "oast": "oast.csv",
    "oast_selfhosted": "oast_selfhosted.csv",
    "tunnel": "tunnels.csv",
    "wildcard_dns": "wildcard_dns.csv",
    "temp_drop": "temp_drops.csv",
    "exfil_webhook": "exfil_webhooks.csv",
    "free_ddns": "free_ddns.csv",
    "risky_tld": "risky_tlds.csv",
    "rmm": "rmm.csv",
    "mining_pool": "mining_pools.csv",
}

URL_CATEGORY_TO_FILE = {
    "attack_tool": "attack_tools.csv",
    "offensive_ai_agent": "offensive_ai_agents.csv",
    "oast": "oast.csv",
    "tunnel": "tunnels.csv",
    "temp_drop": "temp_drops.csv",
    "exfil_webhook": "exfil_webhooks.csv",
    "rmm": "rmm.csv",
}

VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}
VALID_CONFIDENCE = {"official", "high", "medium"}
VALID_ACTIONS = {"block_candidate", "alert_inbound", "alert_outbound", "hunt", "tag_only"}
VALID_EVIDENCE_TYPES = {"source_code", "official_docs", "research_article"}

# Category policy defaults: (severity, dc_action, office_action)
# Applied automatically when a KB profile omits explicit severity/dc_action/office_action.
CATEGORY_POLICY_DEFAULTS: Dict[str, Tuple[str, str, str]] = {
    "attack_tool": ("critical", "block_candidate", "block_candidate"),
    "offensive_ai_agent": ("critical", "block_candidate", "block_candidate"),
    "oast": ("critical", "alert_outbound", "alert_outbound"),
    "oast_selfhosted": ("critical", "alert_outbound", "alert_outbound"),
    "tunnel": ("high", "alert_outbound", "hunt"),
    "temp_drop": ("high", "alert_outbound", "hunt"),
    "exfil_webhook": ("high", "alert_outbound", "hunt"),
    "rmm": ("high", "alert_outbound", "tag_only"),
    "free_ddns": ("medium", "alert_outbound", "tag_only"),
    "wildcard_dns": ("low", "tag_only", "tag_only"),
    "risky_tld": ("low", "tag_only", "tag_only"),
    "scanner_crawler": ("info", "tag_only", "tag_only"),
    "script_client": ("info", "tag_only", "tag_only"),
}


def resolve_policy(
    category: str,
    legacy_action: str,
    severity: str = "",
    dc_action: str = "",
    office_action: str = "",
) -> Tuple[str, str, str]:
    """Resolve (severity, dc_action, office_action) cleanly from explicit fields or category policy."""
    def_sev, def_dc, def_off = CATEGORY_POLICY_DEFAULTS.get(category, ("medium", legacy_action or "tag_only", "tag_only"))

    # Respect explicit entity-level action=tag_only or alert_inbound (e.g. Tailscale, Slack, commercial scanners)
    if legacy_action == "tag_only":
        eff_sev = severity or ("low" if def_sev in ("critical", "high", "medium") else def_sev)
        eff_dc = dc_action or "tag_only"
        eff_off = office_action or "tag_only"
    elif legacy_action == "alert_inbound":
        eff_sev = severity or "high"
        eff_dc = dc_action or "alert_inbound"
        eff_off = office_action or "alert_inbound"
    else:
        eff_sev = severity or def_sev
        eff_dc = dc_action or legacy_action or def_dc
        eff_off = office_action or def_off

    return eff_sev, eff_dc, eff_off


@dataclass
class UAIndicator:
    value: str
    evidence_type: str
    source: str
    evidence_ref: str
    evidence_quote: str
    notes: str = ""
    severity: str = ""
    confidence: str = ""
    action: str = ""
    dc_action: str = ""
    office_action: str = ""
    first_seen: str = ""
    last_verified: str = ""


@dataclass
class DomainIndicator:
    value: str
    evidence_type: str
    source: str
    evidence_ref: str
    evidence_quote: str
    notes: str = ""
    severity: str = ""
    confidence: str = ""
    action: str = ""
    dc_action: str = ""
    office_action: str = ""
    first_seen: str = ""
    last_verified: str = ""


@dataclass
class URLIndicator:
    value: str
    evidence_type: str
    source: str
    evidence_ref: str
    evidence_quote: str
    notes: str = ""
    severity: str = ""
    confidence: str = ""
    action: str = ""
    dc_action: str = ""
    office_action: str = ""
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
    severity: str = ""
    dc_action: str = ""
    office_action: str = ""
    homepage: str = ""
    repo: str = ""
    tags: List[str] = field(default_factory=list)
    user_agents: List[UAIndicator] = field(default_factory=list)
    domains: List[DomainIndicator] = field(default_factory=list)
    urls: List[URLIndicator] = field(default_factory=list)
    positive_ua: List[str] = field(default_factory=list)
    negative_ua: List[str] = field(default_factory=list)
    positive_domains: List[str] = field(default_factory=list)
    negative_domains: List[str] = field(default_factory=list)
    positive_urls: List[str] = field(default_factory=list)
    negative_urls: List[str] = field(default_factory=list)
    first_seen: str = ""
    last_verified: str = ""


def _glob_match(candidate: str, pattern: str) -> bool:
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
    escaped = "".join(f"[{ch}]" if ch in ("?", "[", "]") else ch for ch in p)
    return fnmatchcase(c, escaped)


def match_ua(candidate: str, pattern: str) -> bool:
    """Case-insensitive wildcard UA matching (zero regex)."""
    return _glob_match(candidate, pattern)


def match_domain(candidate: str, pattern: str) -> bool:
    """Case-insensitive DNS-label-boundary wildcard matching (zero regex)."""
    c = candidate.lower().strip().rstrip(".")
    p = pattern.lower().strip().rstrip(".")
    if not c or not p:
        return False
    if p.startswith("*."):
        suffix = p[1:]
        return c.endswith(suffix) and len(c) > len(suffix)
    return c == p


def match_url(candidate: str, pattern: str) -> bool:
    """Case-insensitive scheme-agnostic wildcard URL matching (zero regex)."""
    c = candidate.strip().lower()
    for scheme in ("https://", "http://"):
        if c.startswith(scheme):
            c = c[len(scheme):]
            break
    p = pattern.strip().lower()
    if not c or not p:
        return False
    return _glob_match(c, p)
