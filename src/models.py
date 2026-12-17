"""Unified data models and constants for Delta Intelligence Engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Dict, List, Tuple, Union

CSV_HEADERS = [
    "indicator",
    "indicator_type",
    "direction",
    "category",
    "entity",
    "platform",
    "severity",
    "confidence",
    "dc_action",
    "office_action",
    "description",
    "evidence_type",
    "source",
    "first_seen",
    "last_verified",
]

HOST_INDICATOR_TYPES = {"process_name", "cmdline", "driver_name"}
NETWORK_INDICATOR_TYPES = {"useragent", "domain", "url"}
VALID_DIRECTIONS = {"inbound", "outbound", "all", "host"}

VALID_INDICATOR_TYPES = {
    "useragent",
    "domain",
    "url",
    "process_name",
    "cmdline",
    "driver_name",
}

PLATFORM_ORDER = ("windows", "linux", "macos")
VALID_PLATFORM_TOKENS = {"any", "windows", "linux", "macos"}

VALID_STAGES = {
    "recon",
    "oast",
    "exploitation",
    "credential_access",
    "privilege_escalation",
    "defense_evasion",
    "lateral_movement",
    "tunneling",
    "c2",
    "webshell",
    "cloud_k8s",
    "exfiltration",
    "temp_staging",
    "rmm",
    "proxyware",
    "infrastructure",
}

VALID_CATEGORIES = {
    # Offensive tool categories (clear tactical separation)
    "scanner",
    "exploit",
    "credential",
    "lateral",
    "c2",
    "webshell",
    "cloud_attack",
    "exfil_tool",
    "offensive_ai_agent",
    # Threat infrastructure & abused legitimate services
    "oast",
    "oast_selfhosted",
    "tunnel",
    "rmm",
    "temp_drop",
    "exfil_webhook",
    "proxyware",
    "free_ddns",
    "wildcard_dns",
    "risky_tld",
    # Behavioral post-compromise techniques (detected via Sigma rules)
    "reverse_shell",
    "privesc",
    "container_escape",
    "ad_attack",
    "cmd_obfuscation",
    "agentic_behavior",
    # Future / optional categories
    "scanner_crawler",
    "script_client",
    "tor_exit",
    "commercial_vpn",
    "known_scanner",
    "cloud_egress",
    "mining_pool",
}

CATEGORY_STAGE_DEFAULTS: Dict[str, str] = {
    "scanner": "recon",
    "exploit": "exploitation",
    "credential": "credential_access",
    "lateral": "lateral_movement",
    "c2": "c2",
    "webshell": "webshell",
    "cloud_attack": "cloud_k8s",
    "exfil_tool": "exfiltration",
    "offensive_ai_agent": "recon",
    "oast": "oast",
    "oast_selfhosted": "oast",
    "tunnel": "tunneling",
    "rmm": "rmm",
    "temp_drop": "temp_staging",
    "exfil_webhook": "exfiltration",
    "proxyware": "proxyware",
    "free_ddns": "infrastructure",
    "wildcard_dns": "infrastructure",
    "risky_tld": "infrastructure",
    "reverse_shell": "c2",
    "privesc": "privilege_escalation",
    "container_escape": "cloud_k8s",
    "ad_attack": "credential_access",
    "cmd_obfuscation": "defense_evasion",
    "agentic_behavior": "recon",
    "scanner_crawler": "recon",
    "script_client": "recon",
}

UA_CATEGORY_TO_FILE = {
    "scanner": "scanners.csv",
    "exploit": "exploits.csv",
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
    "proxyware": "proxyware.csv",
    "mining_pool": "mining_pools.csv",
    "offensive_ai_agent": "offensive_ai_agents.csv",
}

URL_CATEGORY_TO_FILE = {
    "scanner": "scanners.csv",
    "exploit": "exploits.csv",
    "offensive_ai_agent": "offensive_ai_agents.csv",
    "oast": "oast.csv",
    "tunnel": "tunnels.csv",
    "temp_drop": "temp_drops.csv",
    "exfil_webhook": "exfil_webhooks.csv",
    "rmm": "rmm.csv",
}

PROCESS_CATEGORY_TO_FILE = {
    "scanner": "scanners.csv",
    "exploit": "exploits.csv",
    "credential": "credentials.csv",
    "lateral": "lateral.csv",
    "c2": "c2.csv",
    "webshell": "webshells.csv",
    "cloud_attack": "cloud_tools.csv",
    "exfil_tool": "exfil_tools.csv",
    "tunnel": "tunnels.csv",
    "rmm": "rmm.csv",
    "proxyware": "proxyware.csv",
    "offensive_ai_agent": "offensive_ai_agents.csv",
}

CMDLINE_CATEGORY_TO_FILE = {
    "scanner": "scanners.csv",
    "exploit": "exploits.csv",
    "credential": "credentials.csv",
    "lateral": "lateral.csv",
    "c2": "c2.csv",
    "webshell": "webshells.csv",
    "cloud_attack": "cloud_tools.csv",
    "exfil_tool": "exfil_tools.csv",
    "tunnel": "tunnels.csv",
    "offensive_ai_agent": "offensive_ai_agents.csv",
}

DRIVER_CATEGORY_TO_FILE = {
    "exploit": "byovd.csv",
}

VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}
VALID_CONFIDENCE = {"official", "high", "medium"}
VALID_ACTIONS = {"alert", "hunting"}
VALID_EVIDENCE_TYPES = {"source_code", "official_docs", "research_article"}

# Category policy defaults: (severity, dc_action, office_action)
CATEGORY_POLICY_DEFAULTS: Dict[str, Tuple[str, str, str]] = {
    "scanner": ("high", "alert", "hunting"),
    "exploit": ("critical", "alert", "alert"),
    "credential": ("critical", "alert", "alert"),
    "lateral": ("critical", "alert", "alert"),
    "c2": ("critical", "alert", "alert"),
    "webshell": ("critical", "alert", "alert"),
    "cloud_attack": ("high", "alert", "hunting"),
    "exfil_tool": ("high", "alert", "hunting"),
    "offensive_ai_agent": ("critical", "alert", "alert"),
    "oast": ("critical", "alert", "alert"),
    "oast_selfhosted": ("critical", "alert", "alert"),
    "tunnel": ("high", "alert", "hunting"),
    "temp_drop": ("high", "alert", "hunting"),
    "exfil_webhook": ("high", "alert", "hunting"),
    "rmm": ("high", "alert", "hunting"),
    "proxyware": ("high", "alert", "hunting"),
    "free_ddns": ("medium", "alert", "hunting"),
    "wildcard_dns": ("low", "hunting", "hunting"),
    "risky_tld": ("low", "hunting", "hunting"),
    "reverse_shell": ("critical", "alert", "alert"),
    "privesc": ("critical", "alert", "alert"),
    "container_escape": ("critical", "alert", "alert"),
    "ad_attack": ("critical", "alert", "alert"),
    "cmd_obfuscation": ("high", "alert", "hunting"),
    "agentic_behavior": ("high", "alert", "hunting"),
    "scanner_crawler": ("info", "hunting", "hunting"),
    "script_client": ("info", "hunting", "hunting"),
}


def normalize_platform(raw: Union[str, List[str], None], default: str = "") -> Tuple[str, bool]:
    """Canonicalize platform spec into 'any' or pipe-joined 'windows|linux|macos'."""
    if raw is None or raw == "" or raw == []:
        return (default, bool(default))
    if isinstance(raw, list):
        tokens = [str(x).strip().lower() for x in raw if str(x).strip()]
    else:
        s = str(raw).strip().lower().replace(",", "|")
        tokens = [t.strip() for t in s.split("|") if t.strip()]
    if not tokens:
        return (default, bool(default))
    alias_map = {"mac": "macos", "osx": "macos", "darwin": "macos", "win": "windows"}
    norm_tokens = [alias_map.get(t, t) for t in tokens]
    if any(t not in VALID_PLATFORM_TOKENS for t in norm_tokens):
        return ("|".join(norm_tokens), False)
    if "any" in norm_tokens:
        if len(set(norm_tokens)) > 1:
            return ("|".join(norm_tokens), False)
        return ("any", True)
    ordered = [p for p in PLATFORM_ORDER if p in set(norm_tokens)]
    return ("|".join(ordered), True)


def resolve_direction(indicator_type: str, category: str, explicit: str = "") -> str:
    """Resolve indicator telemetry direction: inbound | outbound | all | host."""
    raw = explicit.strip().lower()
    if raw:
        return raw
    if indicator_type in HOST_INDICATOR_TYPES:
        return "host"
    if indicator_type == "domain":
        return "outbound"
    if indicator_type == "url":
        if category in {"scanner", "exploit", "offensive_ai_agent"}:
            return "all"
        return "outbound"
    if indicator_type == "useragent":
        if category in {"tunnel", "rmm", "oast", "temp_drop", "exfil_webhook", "proxyware"}:
            return "outbound"
        return "all"
    return "all"


def resolve_policy(
    category: str,
    severity: str = "",
    dc_action: str = "",
    office_action: str = "",
) -> Tuple[str, str, str]:
    """Resolve (severity, dc_action, office_action) cleanly from explicit fields or category policy."""
    def_sev, def_dc, def_off = CATEGORY_POLICY_DEFAULTS.get(category, ("medium", "hunting", "hunting"))
    eff_sev = severity or def_sev
    eff_dc = dc_action or def_dc
    eff_off = office_action or def_off
    return eff_sev, eff_dc, eff_off


@dataclass
class BaseIndicator:
    value: str
    evidence_type: str
    source: str
    evidence_ref: str
    evidence_quote: str
    notes: str = ""
    description: str = ""
    direction: str = ""
    platform: str = "any"
    severity: str = ""
    confidence: str = ""
    dc_action: str = ""
    office_action: str = ""
    first_seen: str = ""
    last_verified: str = ""


@dataclass
class UAIndicator(BaseIndicator):
    pass


@dataclass
class DomainIndicator(BaseIndicator):
    pass


@dataclass
class URLIndicator(BaseIndicator):
    pass


@dataclass
class ProcessNameIndicator(BaseIndicator):
    pass


@dataclass
class CmdlineIndicator(BaseIndicator):
    pass


@dataclass
class DriverNameIndicator(BaseIndicator):
    pass


@dataclass
class EntityProfile:
    id: str
    name: str
    category: str
    summary: str
    confidence: str
    file_path: str
    stage: str = ""
    no_ioc_reason: str = ""
    platform: str = "any"
    severity: str = ""
    dc_action: str = ""
    office_action: str = ""
    homepage: str = ""
    repo: str = ""
    tags: List[str] = field(default_factory=list)
    user_agents: List[UAIndicator] = field(default_factory=list)
    domains: List[DomainIndicator] = field(default_factory=list)
    urls: List[URLIndicator] = field(default_factory=list)
    process_names: List[ProcessNameIndicator] = field(default_factory=list)
    cmdlines: List[CmdlineIndicator] = field(default_factory=list)
    driver_names: List[DriverNameIndicator] = field(default_factory=list)
    sigma_rules: List[dict] = field(default_factory=list)
    positive_ua: List[str] = field(default_factory=list)
    negative_ua: List[str] = field(default_factory=list)
    positive_domains: List[str] = field(default_factory=list)
    negative_domains: List[str] = field(default_factory=list)
    positive_urls: List[str] = field(default_factory=list)
    negative_urls: List[str] = field(default_factory=list)
    positive_process_names: List[str] = field(default_factory=list)
    negative_process_names: List[str] = field(default_factory=list)
    positive_cmdlines: List[str] = field(default_factory=list)
    negative_cmdlines: List[str] = field(default_factory=list)
    positive_driver_names: List[str] = field(default_factory=list)
    negative_driver_names: List[str] = field(default_factory=list)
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


def extract_process_basename(candidate: str) -> str:
    """Extract executable basename cleanly from Linux/macOS/Windows paths."""
    c = candidate.strip().strip('"').strip("'")
    if not c:
        return ""
    return c.replace("\\", "/").rsplit("/", 1)[-1].lower()


def match_process_name(candidate: str, pattern: str) -> bool:
    """Case-insensitive executable basename exact/prefix matching (zero regex)."""
    base = extract_process_basename(candidate)
    p = pattern.strip().lower()
    if not base or not p:
        return False
    if p.endswith("*") and "*" not in p[:-1]:
        return base.startswith(p[:-1])
    return base == p


def match_cmdline(candidate: str, pattern: str) -> bool:
    """Case-insensitive single-token wildcard command-line matching (zero regex)."""
    c = candidate.strip()
    p = pattern.strip()
    if not c or not p:
        return False
    return _glob_match(c, p)
