"""Quality Assurance & Strict Provenance Engine for Delta KB.

Wildcard indicators (zero regex):
  - User-Agent: `foo*` (prefix), `foo` (exact), `*foo*` (contains)
  - Domain: `*.base.tld` (any subdomain at DNS dot-boundary), `base.tld` (exact FQDN), `*.tld` (risky_tld only)
  - URL: scheme-agnostic `host/path*` or `*/unique-probe-path*`
  - Process Name: exact executable basename (`mimikatz.exe`, `nmap`, `fscan`) or safe trailing prefix (`linpeas*`)
  - Cmdline: single high-signal token wildcard (`*sekurlsa::*`, `*--os-shell*`) — no multi-arg combos, no regex

Every indicator MUST provide verifiable primary evidence:
  - `source_code`: exact code file URL with `#L<line>` anchor + `evidence_ref` + verbatim `evidence_quote`
  - `official_docs`: official vendor documentation / live API endpoint URL (not bare homepage) + section ref + quote
  - `research_article`: primary threat-research / analyst write-up URL + title ref + quote
Secondary blocklists/aggregators (e.g. OWASP CRS .ra, SigmaHQ, awesome-lists) are REJECTED as primary sources.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Tuple
from urllib.parse import urlparse

import yaml

from .models import (
    CATEGORY_STAGE_DEFAULTS,
    CmdlineIndicator,
    DomainIndicator,
    DriverNameIndicator,
    EntityProfile,
    ProcessNameIndicator,
    UAIndicator,
    URLIndicator,
    VALID_ACTIONS,
    VALID_CATEGORIES,
    VALID_CONFIDENCE,
    VALID_DIRECTIONS,
    VALID_EVIDENCE_TYPES,
    VALID_SEVERITIES,
    VALID_STAGES,
    match_cmdline,
    match_domain,
    match_process_name,
    match_ua,
    match_url,
    normalize_platform,
    resolve_direction,
    resolve_policy,
)

ROOT = Path(__file__).resolve().parent.parent
KB_DIR = ROOT / "kb"
ALLOWLIST_DIR = ROOT / "src" / "allowlists"
BENIGN_UA_FILE = ALLOWLIST_DIR / "benign_user_agents.txt"
BENIGN_DOMAIN_FILE = ALLOWLIST_DIR / "benign_domains.txt"
BENIGN_PROCESS_FILE = ALLOWLIST_DIR / "benign_processes.txt"
BENIGN_CMDLINE_FILE = ALLOWLIST_DIR / "benign_cmdlines.txt"
OWASP_CRS_FILE = ALLOWLIST_DIR / "owasp_crs_913100.txt"

HARDCODED_PATCH_VER_RE = re.compile(r"/\d+\.\d+(\.\d+)?")
LINE_ANCHOR_RE = re.compile(r"#L\d+(?:-L\d+)?$")
REF_LINE_RE = re.compile(r":L\d+(?:-L?\d+)?$")
BARE_GITHUB_REPO_RE = re.compile(r"^https?://github\.com/[^/]+/[^/]+/?$")
DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
PROC_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}\*?$")

BROAD_CORES = {"", "mozilla/5.0", "mozilla/4.0", "mozilla/", "http/", "python", "java", "go", "bot", "scan"}

BANNED_GENERIC_URL_PATHS = {
    "/admin", "/login", "/wp-login.php", "/.env", "/.git", "/api", "/index.html", "/robots.txt", "/test", "/",
}

BANNED_GENERIC_CMDLINE_CORES = {
    "-h", "-p", "-t", "-u", "-v", "-c", "-s", "-o", "-i", "-l", "-r", "-a", "-m",
    "client", "server", "scan", "dump", "exec", "shell", "proxy", "socks", "reverse",
    "http://", "https://", "--help", "--version", "--output", "--config", "--target", "--threads",
}

BANNED_SECONDARY_SOURCE_SUBSTRINGS = (
    "coreruleset/coreruleset",
    "sigmahq/sigma",
    "mthcht/awesome-lists",
    "firehol/blocklist-ipsets",
    "mitchellkrogza/",
)

# National ccTLD second-levels & major cloud hosting roots that must NEVER appear directly as wildcard indicators
BANNED_CCTLD_AND_CLOUD_ROOTS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "co.jp", "ne.jp", "or.jp", "com.au", "com.br", "com.tw", "com.hk", "co.kr",
    "amazonaws.com", "cloudfront.net", "azurewebsites.net", "windows.net", "googleapis.com",
    "github.io", "gitlab.io", "pages.dev", "workers.dev", "netlify.app", "vercel.app",
    "herokuapp.com", "appspot.com", "firebaseapp.com", "web.app", "fly.dev", "onrender.com",
}

# Free-subdomain roots blocked in oast/tunnel (where specific sub-zones must be used), allowed ONLY in free_ddns
FREE_SUBDOMAIN_ROOTS = {
    "eu.org", "pp.ua", "qzz.io", "dpdns.org", "ru.net", "cloudns.ph", "cloudns.nz", "cloudns.be", "cloudns.ch",
}

# Backwards-compatible alias for collectors
BANNED_PUBLIC_SUFFIXES = BANNED_CCTLD_AND_CLOUD_ROOTS | FREE_SUBDOMAIN_ROOTS

# Mainstream or high-FP TLDs that must NEVER be added to risky_tld
BANNED_MAINSTREAM_TLDS = {
    "com", "net", "org", "io", "gov", "edu", "mil", "int",
    "cn", "uk", "de", "jp", "fr", "ca", "au", "ru", "br", "in", "kr", "tw", "hk", "sg", "nl", "se", "ch", "it", "es", "pl",
    "app", "dev", "ai", "co", "me", "info", "biz", "tv", "cc", "top", "xyz", "icu", "cloud", "online", "site", "store", "tech", "pro",
}

BENIGN_URL_SANITY_CORPUS = [
    "https://www.google.com/search?q=security",
    "https://github.com/projectdiscovery/nuclei",
    "https://example.com/index.html",
    "https://example.com/api/v1/users",
    "https://example.com/login",
    "https://example.com/admin/dashboard",
    "https://example.com/static/app.js",
    "https://pastebin.com/",
    "https://pastebin.com/doc_api",
    "https://rentry.co/",
    "https://rentry.co/how",
    "https://catbox.moe/",
    "https://catbox.moe/tools.php",
    "https://litterbox.catbox.moe/",
    "https://tmpfiles.org/",
    "https://tmpfiles.org/api",
    "https://pixeldrain.com/",
    "https://temp.sh/",
    "https://dpaste.com/",
    "https://discord.com/",
    "https://telegram.org/",
    "https://slack.com/",
]


def _parse_indicators(
    items: list,
    cls,
    kind: str,
    indicator_type: str,
    rel: str,
    ent_cat: str,
    default_conf: str,
    default_sev: str,
    default_dc: str,
    default_off: str,
    default_platform: str,
    is_host_kind: bool,
    doc: dict,
    errors: List[str],
) -> list:
    parsed = []
    for idx, item in enumerate(items or []):
        if not isinstance(item, dict):
            errors.append(f"[SCHEMA] {rel}: {kind}[{idx}] must be mapping")
            continue
        if "match_type" in item:
            errors.append(
                f"[SCHEMA] {rel}: {kind}[{idx}] must not use 'match_type'; encode wildcards directly in 'value'"
            )
        if "action" in item:
            errors.append(
                f"[SCHEMA] {rel}: {kind}[{idx}] must not use legacy 'action'; use 'dc_action' / 'office_action' (alert|hunting)"
            )
        val = str(item.get("value", ""))
        etype = str(item.get("evidence_type", ""))
        src = str(item.get("source", ""))
        eref = str(item.get("evidence_ref", ""))
        equote = str(item.get("evidence_quote", ""))

        if not val:
            errors.append(f"[SCHEMA] {rel}: {kind}[{idx}] empty value")
        if etype not in VALID_EVIDENCE_TYPES:
            errors.append(
                f"[PROVENANCE] {rel}: {kind}[{idx}] invalid/missing evidence_type '{etype}' "
                f"(must be one of {sorted(VALID_EVIDENCE_TYPES)})"
            )
        if not src.startswith(("http://", "https://")):
            errors.append(f"[PROVENANCE] {rel}: {kind}[{idx}] source must be http(s) URL, got '{src}'")
        if not eref.strip():
            errors.append(f"[PROVENANCE] {rel}: {kind}[{idx}] missing required 'evidence_ref'")
        if not equote.strip():
            errors.append(f"[PROVENANCE] {rel}: {kind}[{idx}] missing required 'evidence_quote'")

        raw_plat = item.get("platform")
        fallback_plat = default_platform if is_host_kind else "any"
        norm_plat, plat_ok = normalize_platform(raw_plat, default=fallback_plat)
        if not plat_ok:
            errors.append(f"[SCHEMA] {rel}: {kind}[{idx}] invalid platform '{raw_plat}'")

        raw_dir = str(item.get("direction", "") or "")
        eff_dir = resolve_direction(indicator_type, ent_cat, explicit=raw_dir)
        if eff_dir not in VALID_DIRECTIONS:
            errors.append(f"[SCHEMA] {rel}: {kind}[{idx}] invalid direction '{eff_dir}' (allowed: {sorted(VALID_DIRECTIONS)})")

        item_sev = str(item.get("severity", "") or default_sev)
        item_dc = str(item.get("dc_action", "") or default_dc)
        item_off = str(item.get("office_action", "") or default_off)
        eff_sev, eff_dc, eff_off = resolve_policy(ent_cat, item_sev, item_dc, item_off)

        if eff_sev not in VALID_SEVERITIES:
            errors.append(f"[SCHEMA] {rel}: {kind}[{idx}] invalid severity '{eff_sev}'")
        if eff_dc not in VALID_ACTIONS:
            errors.append(f"[SCHEMA] {rel}: {kind}[{idx}] invalid dc_action '{eff_dc}' (allowed: {sorted(VALID_ACTIONS)})")
        if eff_off not in VALID_ACTIONS:
            errors.append(f"[SCHEMA] {rel}: {kind}[{idx}] invalid office_action '{eff_off}' (allowed: {sorted(VALID_ACTIONS)})")

        if is_host_kind:
            if eff_dir != "host":
                errors.append(f"[POLICY] {rel}: {kind}[{idx}] host indicator must use direction='host', got {eff_dir!r}")
        else:
            if norm_plat != "any":
                errors.append(f"[POLICY] {rel}: {kind}[{idx}] network indicator must use platform='any', got {norm_plat!r}")
            if eff_dir == "host":
                errors.append(f"[POLICY] {rel}: {kind}[{idx}] network indicator cannot use direction='host'")

        parsed.append(
            cls(
                value=val,
                evidence_type=etype,
                source=src,
                evidence_ref=eref,
                evidence_quote=equote,
                notes=str(item.get("notes", "")),
                description=" ".join(str(item.get("description", "")).split()),
                direction=eff_dir,
                platform=norm_plat,
                severity=eff_sev,
                confidence=str(item.get("confidence", "") or default_conf),
                dc_action=eff_dc,
                office_action=eff_off,
                first_seen=str(item.get("first_seen", "") or doc.get("first_seen", "")),
                last_verified=str(item.get("last_verified", "") or doc.get("last_verified", "")),
            )
        )
    return parsed


def load_kb_entities(kb_dir: Path = KB_DIR) -> Tuple[List[EntityProfile], List[str]]:
    entities: List[EntityProfile] = []
    errors: List[str] = []
    seen_ids: Dict[str, str] = {}

    for p in sorted(kb_dir.rglob("*.yml")):
        rel = str(p.relative_to(ROOT))
        try:
            doc = yaml.load(p.read_text(encoding="utf-8"), Loader=yaml.CSafeLoader)
        except Exception as exc:
            errors.append(f"[YAML_PARSE] {rel}: {exc}")
            continue

        if not isinstance(doc, dict):
            errors.append(f"[SCHEMA] {rel}: root must be a YAML mapping")
            continue

        for req in ("id", "name", "category", "summary", "confidence", "dc_action", "office_action"):
            if req not in doc or doc[req] in (None, ""):
                errors.append(f"[SCHEMA] {rel}: missing required field '{req}'")
        if "action" in doc:
            errors.append(f"[SCHEMA] {rel}: legacy 'action' field is retired; use 'dc_action' and 'office_action' (alert|hunting)")

        eid = str(doc.get("id", "")).strip()
        if eid:
            if eid in seen_ids:
                errors.append(f"[DUPLICATE_ID] {rel}: duplicate entity id '{eid}' (also in {seen_ids[eid]})")
            seen_ids[eid] = rel

        cat = str(doc.get("category", ""))
        conf = str(doc.get("confidence", ""))
        raw_sev = str(doc.get("severity", ""))
        raw_dc = str(doc.get("dc_action", ""))
        raw_off = str(doc.get("office_action", ""))
        ent_plat, ent_plat_ok = normalize_platform(doc.get("platform"), default="any")

        if cat not in VALID_CATEGORIES:
            errors.append(f"[SCHEMA] {rel}: invalid category '{cat}'")
        if conf not in VALID_CONFIDENCE:
            errors.append(f"[SCHEMA] {rel}: invalid confidence '{conf}'")
        if raw_dc and raw_dc not in VALID_ACTIONS:
            errors.append(f"[SCHEMA] {rel}: invalid dc_action '{raw_dc}' (allowed: {sorted(VALID_ACTIONS)})")
        if raw_off and raw_off not in VALID_ACTIONS:
            errors.append(f"[SCHEMA] {rel}: invalid office_action '{raw_off}' (allowed: {sorted(VALID_ACTIONS)})")
        if not ent_plat_ok:
            errors.append(f"[SCHEMA] {rel}: invalid platform '{doc.get('platform')}'")

        eff_sev, eff_dc, eff_off = resolve_policy(cat, raw_sev, raw_dc, raw_off)

        ind_block = doc.get("indicators") or {}
        ua_list = _parse_indicators(ind_block.get("user_agents"), UAIndicator, "user_agents", "useragent", rel, cat, conf, eff_sev, eff_dc, eff_off, ent_plat, False, doc, errors)
        dom_list = _parse_indicators(ind_block.get("domains"), DomainIndicator, "domains", "domain", rel, cat, conf, eff_sev, eff_dc, eff_off, ent_plat, False, doc, errors)
        url_list = _parse_indicators(ind_block.get("urls"), URLIndicator, "urls", "url", rel, cat, conf, eff_sev, eff_dc, eff_off, ent_plat, False, doc, errors)
        proc_list = _parse_indicators(ind_block.get("process_names"), ProcessNameIndicator, "process_names", "process_name", rel, cat, conf, eff_sev, eff_dc, eff_off, ent_plat, True, doc, errors)
        cmd_list = _parse_indicators(ind_block.get("cmdlines"), CmdlineIndicator, "cmdlines", "cmdline", rel, cat, conf, eff_sev, eff_dc, eff_off, ent_plat, True, doc, errors)
        drv_list = _parse_indicators(ind_block.get("driver_names"), DriverNameIndicator, "driver_names", "driver_name", rel, cat, conf, eff_sev, eff_dc, eff_off, ent_plat, True, doc, errors)

        tests = doc.get("tests") or {}
        raw_stage = str(doc.get("stage", "")).strip().lower()
        eff_stage = raw_stage or CATEGORY_STAGE_DEFAULTS.get(cat, "recon")
        if eff_stage not in VALID_STAGES:
            errors.append(f"[SCHEMA] {rel}: invalid stage '{eff_stage}' (allowed: {sorted(VALID_STAGES)})")

        summary_clean = " ".join(str(doc.get("summary", "")).split())
        if summary_clean and len(summary_clean) < 15:
            errors.append(f"[SCHEMA] {rel}: summary is too short (<15 chars): {summary_clean!r}")

        entities.append(
            EntityProfile(
                id=eid,
                name=str(doc.get("name", "")),
                category=cat,
                summary=summary_clean,
                confidence=conf,
                file_path=rel,
                stage=eff_stage,
                no_ioc_reason=" ".join(str(doc.get("no_ioc_reason", "")).split()),
                platform=ent_plat,
                severity=eff_sev,
                dc_action=eff_dc,
                office_action=eff_off,
                homepage=str(doc.get("homepage", "")),
                repo=str(doc.get("repo", "")),
                tags=list(doc.get("tags") or []),
                user_agents=ua_list,
                domains=dom_list,
                urls=url_list,
                process_names=proc_list,
                cmdlines=cmd_list,
                driver_names=drv_list,
                sigma_rules=list(doc.get("sigma_rules") or []),
                positive_ua=[str(x) for x in (tests.get("positive_ua") or [])],
                negative_ua=[str(x) for x in (tests.get("negative_ua") or [])],
                positive_domains=[str(x) for x in (tests.get("positive_domains") or [])],
                negative_domains=[str(x) for x in (tests.get("negative_domains") or [])],
                positive_urls=[str(x) for x in (tests.get("positive_urls") or [])],
                negative_urls=[str(x) for x in (tests.get("negative_urls") or [])],
                positive_process_names=[str(x) for x in (tests.get("positive_process_names") or [])],
                negative_process_names=[str(x) for x in (tests.get("negative_process_names") or [])],
                positive_cmdlines=[str(x) for x in (tests.get("positive_cmdlines") or [])],
                negative_cmdlines=[str(x) for x in (tests.get("negative_cmdlines") or [])],
                positive_driver_names=[str(x) for x in (tests.get("positive_driver_names") or [])],
                negative_driver_names=[str(x) for x in (tests.get("negative_driver_names") or [])],
                first_seen=str(doc.get("first_seen", "")),
                last_verified=str(doc.get("last_verified", "")),
            )
        )

    return entities, errors


def _validate_provenance(file_path: str, ind, errors: List[str]) -> None:
    src_low = ind.source.lower()
    for banned in BANNED_SECONDARY_SOURCE_SUBSTRINGS:
        if banned in src_low:
            errors.append(
                f"[PROVENANCE] {file_path}: banned secondary list source {ind.source!r}; "
                f"must cite primary source code (#Lxx), official vendor docs, or a primary research article"
            )

    if BARE_GITHUB_REPO_RE.match(ind.source):
        errors.append(
            f"[PROVENANCE] {file_path}: bare GitHub repo URL {ind.source!r} is not allowed; "
            f"cite exact file path and line anchor (e.g. .../blob/main/path/file.go#L42)"
        )

    parsed = urlparse(ind.source)
    if ind.evidence_type == "source_code":
        if not LINE_ANCHOR_RE.search(ind.source):
            errors.append(
                f"[PROVENANCE] {file_path}: evidence_type=source_code requires exact '#L<num>' anchor in source URL: {ind.source!r}"
            )
        if not REF_LINE_RE.search(ind.evidence_ref):
            errors.append(
                f"[PROVENANCE] {file_path}: evidence_type=source_code requires '<file>:L<num>' in evidence_ref: {ind.evidence_ref!r}"
            )
    elif ind.evidence_type in {"official_docs", "research_article"}:
        if parsed.path in ("", "/"):
            errors.append(
                f"[PROVENANCE] {file_path}: bare homepage URL {ind.source!r} is not allowed for {ind.evidence_type}; "
                f"cite the exact documentation page, API endpoint, or technical article URL"
            )

    if len(ind.evidence_quote.strip()) < 8:
        errors.append(
            f"[PROVENANCE] {file_path}: evidence_quote is too short ({ind.evidence_quote!r}); include verbatim code/doc excerpt"
        )


def _validate_domain_hygiene(file_path: str, category: str, value: str, errors: List[str]) -> None:
    if value != value.lower() or value != value.strip():
        errors.append(f"[DOMAIN_HYGIENE] {file_path}: domain {value!r} must be lowercase with no surrounding whitespace")
    if "://" in value or "/" in value or " " in value or value.endswith("."):
        errors.append(f"[DOMAIN_HYGIENE] {file_path}: domain {value!r} must be bare FQDN or *.fqdn (no scheme/path/trailing dot)")
        return

    if category == "risky_tld":
        if not value.startswith("*.") or value.count("*") > 1:
            errors.append(f"[DOMAIN_HYGIENE] {file_path}: risky_tld {value!r} must use '*.<tld>' format (e.g. '*.cfd')")
            return
        tld = value[2:]
        if "." in tld or not DNS_LABEL_RE.match(tld) or len(tld) < 2:
            errors.append(f"[DOMAIN_HYGIENE] {file_path}: invalid TLD {tld!r} in {value!r}")
            return
        if tld in BANNED_MAINSTREAM_TLDS:
            errors.append(f"[DOMAIN_HYGIENE] {file_path}: mainstream/high-FP TLD {value!r} is forbidden in risky_tld")
        return

    if "*" in value:
        if not value.startswith("*.") or value.count("*") > 1:
            errors.append(
                f"[DOMAIN_HYGIENE] {file_path}: invalid wildcard domain {value!r}; only leading '*.' is allowed (e.g. '*.oast.pro')"
            )
            return
        base = value[2:]
    else:
        base = value

    labels = base.split(".")
    if len(labels) < 2:
        errors.append(f"[DOMAIN_HYGIENE] {file_path}: domain {value!r} must have at least two DNS labels (no bare TLDs)")
        return
    for lbl in labels:
        if not DNS_LABEL_RE.match(lbl):
            errors.append(f"[DOMAIN_HYGIENE] {file_path}: invalid DNS label {lbl!r} in {value!r}")
            return
    if base in BANNED_CCTLD_AND_CLOUD_ROOTS:
        errors.append(
            f"[DOMAIN_HYGIENE] {file_path}: {value!r} targets a banned ccTLD/cloud root ({base!r}); "
            f"specify a dedicated subdomain zone instead"
        )
    elif category != "free_ddns" and base in FREE_SUBDOMAIN_ROOTS:
        errors.append(
            f"[DOMAIN_HYGIENE] {file_path}: {value!r} targets a free-subdomain root ({base!r}); "
            f"only category=free_ddns may match root-level free DDNS zones"
        )


def _validate_url_hygiene(file_path: str, value: str, errors: List[str]) -> None:
    if value != value.strip() or " " in value:
        errors.append(f"[URL_HYGIENE] {file_path}: URL {value!r} must not contain whitespace")
    if value.lower().startswith(("http://", "https://")):
        errors.append(f"[URL_HYGIENE] {file_path}: URL {value!r} must be scheme-agnostic (omit http:// or https://)")
        return
    if "/" not in value:
        errors.append(f"[URL_HYGIENE] {file_path}: URL {value!r} must include a '/' path component (bare domains belong in domains)")
        return

    host_part, path_part = value.split("/", 1)
    path_with_slash = "/" + path_part
    path_core = path_with_slash.strip("*").lower()

    if host_part == "*" and (len(path_core) < 6 or path_core in BANNED_GENERIC_URL_PATHS):
        errors.append(f"[URL_HYGIENE] {file_path}: path-only URL {value!r} is too short or generic (high FP risk)")
    if host_part != "*" and "." not in host_part.lower():
        errors.append(f"[URL_HYGIENE] {file_path}: invalid host {host_part!r} in URL {value!r}")


def _validate_process_name_hygiene(file_path: str, ind: ProcessNameIndicator, errors: List[str]) -> None:
    val = ind.value
    if val != val.lower() or val != val.strip():
        errors.append(f"[PROC_HYGIENE] {file_path}: process_name {val!r} must be lowercase with no whitespace")
        return
    if "/" in val or "\\" in val or " " in val:
        errors.append(f"[PROC_HYGIENE] {file_path}: process_name {val!r} must be bare executable basename (no path/space)")
        return
    if val.startswith("*"):
        errors.append(f"[PROC_HYGIENE] {file_path}: process_name {val!r} must not have leading wildcard")
        return
    if not PROC_NAME_RE.match(val):
        errors.append(f"[PROC_HYGIENE] {file_path}: invalid process_name {val!r}")
        return
    if val.endswith("*") and len(val[:-1]) < 5:
        errors.append(f"[PROC_HYGIENE] {file_path}: prefix process_name {val!r} stem too short (<5 chars)")
    if ind.platform == "any":
        errors.append(f"[PROC_HYGIENE] {file_path}: process_name {val!r} must specify explicit OS platform (not 'any')")
    if val.endswith(".exe") and ind.platform != "windows":
        errors.append(f"[PROC_HYGIENE] {file_path}: Windows .exe process_name {val!r} must use platform='windows', got {ind.platform!r}")
    if val.endswith((".py", ".sh", ".pl", ".rb", ".ps1", ".js", ".php", ".bat", ".cmd")):
        errors.append(
            f"[PROC_HYGIENE] {file_path}: script filename {val!r} must not be placed in process_names "
            f"(Linux/macOS/Windows kernels resolve interpreters or #! shebangs in Image/exe; put '*{val}*' in cmdlines instead)"
        )


def _validate_cmdline_hygiene(file_path: str, ind: CmdlineIndicator, errors: List[str]) -> None:
    val = ind.value
    if val != val.strip():
        errors.append(f"[CMD_HYGIENE] {file_path}: cmdline {val!r} must not have leading/trailing whitespace outside wildcards")
    if "&&" in val or "||" in val:
        errors.append(f"[CMD_HYGIENE] {file_path}: cmdline {val!r} must be a single-token pattern (no multi-arg && / || combos)")
    if not (val.startswith("*") and val.endswith("*")):
        errors.append(f"[CMD_HYGIENE] {file_path}: cmdline {val!r} must use '*token*' wildcard format")
        return
    core = val.strip("*")
    core_stripped = core.strip().lower()
    if core_stripped in BANNED_GENERIC_CMDLINE_CORES:
        errors.append(f"[CMD_HYGIENE] {file_path}: cmdline {val!r} is overly generic")
    has_strong_syntax = any(tok in core for tok in ("::", "--", "/", "="))
    if len(core_stripped) < 5 or (len(core_stripped) < 6 and not has_strong_syntax):
        errors.append(f"[CMD_HYGIENE] {file_path}: cmdline {val!r} core too short (high FP risk)")
    if ind.platform == "any":
        errors.append(f"[CMD_HYGIENE] {file_path}: cmdline {val!r} must specify explicit OS platform (e.g. 'windows' or 'windows|linux|macos')")


def gate1_pattern_and_provenance(entities: List[EntityProfile]) -> List[str]:
    """Enforce strict primary provenance + wildcard pattern hygiene across all 5 indicator types."""
    errors: List[str] = []
    seen_ua: Dict[str, str] = {}
    seen_dom: Dict[str, str] = {}
    seen_url: Dict[str, str] = {}
    seen_proc: Dict[str, str] = {}
    seen_cmd: Dict[str, str] = {}
    seen_drv: Dict[str, str] = {}
    wildcard_bases: List[Tuple[str, str, str, str]] = []  # (base, full_val, file_path, category)

    for ent in entities:
        has_iocs = bool(ent.user_agents or ent.domains or ent.urls or ent.process_names or ent.cmdlines or ent.driver_names)
        if not has_iocs and not ent.sigma_rules:
            if len(ent.no_ioc_reason) < 15:
                errors.append(
                    f"[KB_ONLY] {ent.file_path}: entity has no static indicators; must provide concise 'no_ioc_reason' (>=15 chars)"
                )
            if not (ent.repo.startswith(("http://", "https://")) or ent.homepage.startswith(("http://", "https://"))):
                errors.append(
                    f"[KB_ONLY] {ent.file_path}: entity without static indicators must cite upstream 'repo' or 'homepage' URL"
                )

        for ua in ent.user_agents:
            low = ua.value.lower().strip()
            if low in seen_ua:
                errors.append(f"[DUPLICATE_INDICATOR] {ent.file_path}: {ua.value!r} already defined in {seen_ua[low]}")
            seen_ua[low] = ent.file_path
            _validate_provenance(ent.file_path, ua, errors)

            core = ua.value.strip("*")
            core_low = core.lower().strip()
            if core_low in BROAD_CORES:
                errors.append(f"[HYGIENE] {ent.file_path}: overly broad UA indicator {ua.value!r}")

            if ua.value.startswith("*") and ua.value.endswith("*"):
                has_delim = any(ch in core for ch in ("/", "(", ")", ";", " ", "-", "."))
                if len(core) < 4 or (len(core) < 5 and not has_delim):
                    errors.append(
                        f"[HYGIENE] {ent.file_path}: short bare contains pattern {ua.value!r} risks false positives; add delimiter or anchor as prefix*"
                    )

            if HARDCODED_PATCH_VER_RE.search(core) and not any(
                allowed in core_low for allowed in ("mozilla/1.22", "mozilla/4.0", "mozilla/5.0", "applewebkit/537.36", "zgrab/0.")
            ):
                errors.append(f"[HYGIENE] {ent.file_path}: hardcoded version in {ua.value!r}; generalize to prefix/delimiter")

        for dom in ent.domains:
            low = dom.value.lower().strip()
            if low in seen_dom:
                errors.append(f"[DUPLICATE_INDICATOR] {ent.file_path}: {dom.value!r} already defined in {seen_dom[low]}")
            seen_dom[low] = ent.file_path
            _validate_provenance(ent.file_path, dom, errors)
            _validate_domain_hygiene(ent.file_path, ent.category, dom.value, errors)
            if low.startswith("*.") and ent.category != "risky_tld":
                wildcard_bases.append((low[2:], dom.value, ent.file_path, ent.category))

        for u in ent.urls:
            low = u.value.lower().strip()
            if low in seen_url:
                errors.append(f"[DUPLICATE_INDICATOR] {ent.file_path}: URL {u.value!r} already defined in {seen_url[low]}")
            seen_url[low] = ent.file_path
            _validate_provenance(ent.file_path, u, errors)
            _validate_url_hygiene(ent.file_path, u.value, errors)

        for pn in ent.process_names:
            low = pn.value.lower().strip()
            if low in seen_proc:
                errors.append(f"[DUPLICATE_INDICATOR] {ent.file_path}: process_name {pn.value!r} already defined in {seen_proc[low]}")
            seen_proc[low] = ent.file_path
            _validate_provenance(ent.file_path, pn, errors)
            _validate_process_name_hygiene(ent.file_path, pn, errors)

        for cmd in ent.cmdlines:
            low = cmd.value.lower().strip()
            if low in seen_cmd:
                errors.append(f"[DUPLICATE_INDICATOR] {ent.file_path}: cmdline {cmd.value!r} already defined in {seen_cmd[low]}")
            seen_cmd[low] = ent.file_path
            _validate_provenance(ent.file_path, cmd, errors)
            _validate_cmdline_hygiene(ent.file_path, cmd, errors)

        for drv in ent.driver_names:
            low = drv.value.lower().strip()
            if low in seen_drv:
                errors.append(f"[DUPLICATE_INDICATOR] {ent.file_path}: driver_name {drv.value!r} already defined in {seen_drv[low]}")
            seen_drv[low] = ent.file_path
            _validate_provenance(ent.file_path, drv, errors)
            if low != drv.value or not low.endswith(".sys") or "/" in low or "\\" in low or "*" in low:
                errors.append(f"[DRV_HYGIENE] {ent.file_path}: driver_name {drv.value!r} must be exact lowercase *.sys filename")
            if drv.platform != "windows":
                errors.append(f"[DRV_HYGIENE] {ent.file_path}: Windows .sys driver_name {drv.value!r} must use platform='windows'")

    for base_a, val_a, fp_a, cat_a in wildcard_bases:
        for base_b, val_b, fp_b, cat_b in wildcard_bases:
            if cat_a == cat_b and base_a != base_b and base_a.endswith("." + base_b):
                errors.append(
                    f"[DOMAIN_REDUNDANT] {fp_a}: {val_a!r} is already shadowed by broader wildcard {val_b!r} in {fp_b}"
                )

    return errors


def gate2_benign_fp_collision(entities: List[EntityProfile]) -> Tuple[List[str], int, int, int, int]:
    """Zero-FP collision check against benign UAs, Tranco domains, benign OS binaries, and benign cmdlines."""
    errors: List[str] = []

    ua_count = 0
    if not BENIGN_UA_FILE.exists():
        errors.append(f"[BENIGN_CORPUS_MISSING] {BENIGN_UA_FILE} not found")
    else:
        benign_uas = [
            line.strip()
            for line in BENIGN_UA_FILE.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        ]
        ua_count = len(benign_uas)
        for ent in entities:
            if ent.category == "script_client":
                continue
            for ua in ent.user_agents:
                hits = [b for b in benign_uas if match_ua(b, ua.value)]
                if hits:
                    errors.append(
                        f"[FP_COLLISION] {ent.file_path}: UA indicator {ua.value!r} collided with "
                        f"{len(hits)}/{ua_count} benign UAs! Example: {hits[0][:100]!r}"
                    )

    dom_count = 0
    if any(e.domains for e in entities):
        if not BENIGN_DOMAIN_FILE.exists():
            errors.append(f"[BENIGN_CORPUS_MISSING] {BENIGN_DOMAIN_FILE} not found")
        else:
            benign_domains = [
                line.strip().lower()
                for line in BENIGN_DOMAIN_FILE.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.startswith("#")
            ]
            dom_count = len(benign_domains)
            benign_set = set(benign_domains)
            for ent in entities:
                if ent.category == "risky_tld":
                    continue
                for dom in ent.domains:
                    pat = dom.value.lower().strip()
                    hits: List[str] = []
                    if pat.startswith("*."):
                        base = pat[2:]
                        if base in benign_set:
                            hits.append(base)
                        else:
                            suffix = "." + base
                            hits = [b for b in benign_domains if b.endswith(suffix)]
                    else:
                        if pat in benign_set:
                            hits.append(pat)
                    if hits:
                        errors.append(
                            f"[DOMAIN_FP_COLLISION] {ent.file_path}: domain indicator {dom.value!r} collided with "
                            f"Tranco benign domain(s): {hits[:3]}"
                        )

    for ent in entities:
        for u in ent.urls:
            hits = [b for b in BENIGN_URL_SANITY_CORPUS if match_url(b, u.value)]
            if hits:
                errors.append(
                    f"[URL_FP_COLLISION] {ent.file_path}: URL indicator {u.value!r} collided with benign URL(s): {hits[:3]}"
                )

    proc_count = 0
    if any(e.process_names for e in entities):
        if not BENIGN_PROCESS_FILE.exists():
            errors.append(f"[BENIGN_CORPUS_MISSING] {BENIGN_PROCESS_FILE} not found")
        else:
            benign_procs = [
                line.strip().lower()
                for line in BENIGN_PROCESS_FILE.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.startswith("#")
            ]
            proc_count = len(benign_procs)
            for ent in entities:
                for pn in ent.process_names:
                    hits = [b for b in benign_procs if match_process_name(b, pn.value)]
                    if hits:
                        errors.append(
                            f"[PROC_FP_COLLISION] {ent.file_path}: process_name {pn.value!r} collided with "
                            f"benign OS binary(ies): {hits[:5]}"
                        )

    cmd_count = 0
    if any(e.cmdlines for e in entities):
        if not BENIGN_CMDLINE_FILE.exists():
            errors.append(f"[BENIGN_CORPUS_MISSING] {BENIGN_CMDLINE_FILE} not found")
        else:
            benign_cmds = [
                line.strip()
                for line in BENIGN_CMDLINE_FILE.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.startswith("#")
            ]
            cmd_count = len(benign_cmds)
            for ent in entities:
                for cmd in ent.cmdlines:
                    hits = [b for b in benign_cmds if match_cmdline(b, cmd.value)]
                    if hits:
                        errors.append(
                            f"[CMD_FP_COLLISION] {ent.file_path}: cmdline {cmd.value!r} collided with "
                            f"benign command(s): {hits[:3]}"
                        )

    return errors, ua_count, dom_count, proc_count, cmd_count


def gate3_fixture_and_disjoint_tests(entities: List[EntityProfile]) -> Tuple[List[str], Dict[str, int]]:
    """Verify positive/negative fixtures and cross-entity disjointness across all 5 indicator types."""
    errors: List[str] = []
    counts = {
        "ua_pos": 0, "ua_neg": 0,
        "dom_pos": 0, "dom_neg": 0,
        "url_pos": 0, "url_neg": 0,
        "proc_pos": 0, "proc_neg": 0,
        "cmd_pos": 0, "cmd_neg": 0,
        "drv_pos": 0, "drv_neg": 0,
    }

    all_ua_rules = [(ent.id, ent.category, ua) for ent in entities for ua in ent.user_agents]
    all_dom_rules = [(ent.id, ent.category, dom) for ent in entities for dom in ent.domains]
    all_url_rules = [(ent.id, ent.category, u) for ent in entities for u in ent.urls]
    all_proc_rules = [(ent.id, ent.category, pn) for ent in entities for pn in ent.process_names]
    all_cmd_rules = [(ent.id, ent.category, cmd) for ent in entities for cmd in ent.cmdlines]
    all_drv_rules = [(ent.id, ent.category, drv) for ent in entities for drv in ent.driver_names]

    for ent in entities:
        if ent.user_agents:
            if not ent.positive_ua:
                errors.append(f"[TESTS] {ent.file_path}: must provide at least 1 positive_ua test sample")
            for sample in ent.positive_ua:
                counts["ua_pos"] += 1
                if not any(match_ua(sample, ua.value) for ua in ent.user_agents):
                    errors.append(f"[TP_MISS] {ent.file_path}: positive_ua {sample!r} did NOT match own indicators")
                other_hits = [f"{oid}({oua.value!r})" for oid, _oc, oua in all_ua_rules if oid != ent.id and match_ua(sample, oua.value)]
                if other_hits:
                    errors.append(f"[CROSS_ENTITY_OVERLAP] {ent.file_path}: positive_ua {sample!r} also matched {', '.join(other_hits)}")
            for sample in ent.negative_ua:
                counts["ua_neg"] += 1
                bad_hits = [f"{oid}({oua.value!r})" for oid, _oc, oua in all_ua_rules if match_ua(sample, oua.value)]
                if bad_hits:
                    errors.append(f"[NEG_FP] {ent.file_path}: negative_ua {sample!r} matched {', '.join(bad_hits)}")

        if ent.domains:
            if not ent.positive_domains:
                errors.append(f"[TESTS] {ent.file_path}: must provide at least 1 positive_domains test sample")
            if not ent.negative_domains:
                errors.append(f"[TESTS] {ent.file_path}: must provide at least 1 negative_domains boundary test sample")
            for sample in ent.positive_domains:
                counts["dom_pos"] += 1
                if not any(match_domain(sample, d.value) for d in ent.domains):
                    errors.append(f"[TP_MISS] {ent.file_path}: positive_domains {sample!r} did NOT match own indicators")
                other_hits = [
                    f"{oid}({od.value!r})"
                    for oid, ocat, od in all_dom_rules
                    if oid != ent.id and ocat == ent.category and match_domain(sample, od.value)
                ]
                if other_hits:
                    errors.append(f"[CROSS_ENTITY_OVERLAP] {ent.file_path}: positive_domains {sample!r} also matched {', '.join(other_hits)}")
            for sample in ent.negative_domains:
                counts["dom_neg"] += 1
                bad_hits = [
                    f"{oid}({od.value!r})"
                    for oid, ocat, od in all_dom_rules
                    if ocat == ent.category and match_domain(sample, od.value)
                ]
                if bad_hits:
                    errors.append(f"[NEG_FP] {ent.file_path}: negative_domains {sample!r} matched {', '.join(bad_hits)}")

        if ent.urls:
            if not ent.positive_urls:
                errors.append(f"[TESTS] {ent.file_path}: must provide at least 1 positive_urls test sample")
            if not ent.negative_urls:
                errors.append(f"[TESTS] {ent.file_path}: must provide at least 1 negative_urls boundary test sample")
            for sample in ent.positive_urls:
                counts["url_pos"] += 1
                if not any(match_url(sample, u.value) for u in ent.urls):
                    errors.append(f"[TP_MISS] {ent.file_path}: positive_urls {sample!r} did NOT match own indicators")
                other_hits = [f"{oid}({ou.value!r})" for oid, _oc, ou in all_url_rules if oid != ent.id and match_url(sample, ou.value)]
                if other_hits:
                    errors.append(f"[CROSS_ENTITY_OVERLAP] {ent.file_path}: positive_urls {sample!r} also matched {', '.join(other_hits)}")
            for sample in ent.negative_urls:
                counts["url_neg"] += 1
                bad_hits = [f"{oid}({ou.value!r})" for oid, _oc, ou in all_url_rules if match_url(sample, ou.value)]
                if bad_hits:
                    errors.append(f"[NEG_FP] {ent.file_path}: negative_urls {sample!r} matched {', '.join(bad_hits)}")

        if ent.process_names:
            if not ent.positive_process_names:
                errors.append(f"[TESTS] {ent.file_path}: must provide at least 1 positive_process_names test sample")
            if not ent.negative_process_names:
                errors.append(f"[TESTS] {ent.file_path}: must provide at least 1 negative_process_names test sample")
            for sample in ent.positive_process_names:
                counts["proc_pos"] += 1
                if not any(match_process_name(sample, pn.value) for pn in ent.process_names):
                    errors.append(f"[TP_MISS] {ent.file_path}: positive_process_names {sample!r} did NOT match own indicators")
                other_hits = [f"{oid}({opn.value!r})" for oid, _oc, opn in all_proc_rules if oid != ent.id and match_process_name(sample, opn.value)]
                if other_hits:
                    errors.append(f"[CROSS_ENTITY_OVERLAP] {ent.file_path}: positive_process_names {sample!r} also matched {', '.join(other_hits)}")
            for sample in ent.negative_process_names:
                counts["proc_neg"] += 1
                bad_hits = [f"{oid}({opn.value!r})" for oid, _oc, opn in all_proc_rules if match_process_name(sample, opn.value)]
                if bad_hits:
                    errors.append(f"[NEG_FP] {ent.file_path}: negative_process_names {sample!r} matched {', '.join(bad_hits)}")

        if ent.cmdlines:
            if not ent.positive_cmdlines:
                errors.append(f"[TESTS] {ent.file_path}: must provide at least 1 positive_cmdlines test sample")
            if not ent.negative_cmdlines:
                errors.append(f"[TESTS] {ent.file_path}: must provide at least 1 negative_cmdlines test sample")
            for sample in ent.positive_cmdlines:
                counts["cmd_pos"] += 1
                if not any(match_cmdline(sample, c.value) for c in ent.cmdlines):
                    errors.append(f"[TP_MISS] {ent.file_path}: positive_cmdlines {sample!r} did NOT match own indicators")
                other_hits = [f"{oid}({ocmd.value!r})" for oid, _oc, ocmd in all_cmd_rules if oid != ent.id and match_cmdline(sample, ocmd.value)]
                if other_hits:
                    errors.append(f"[CROSS_ENTITY_OVERLAP] {ent.file_path}: positive_cmdlines {sample!r} also matched {', '.join(other_hits)}")
            for sample in ent.negative_cmdlines:
                counts["cmd_neg"] += 1
                bad_hits = [f"{oid}({ocmd.value!r})" for oid, _oc, ocmd in all_cmd_rules if match_cmdline(sample, ocmd.value)]
                if bad_hits:
                    errors.append(f"[NEG_FP] {ent.file_path}: negative_cmdlines {sample!r} matched {', '.join(bad_hits)}")

        if ent.driver_names:
            if not ent.positive_driver_names:
                errors.append(f"[TESTS] {ent.file_path}: must provide at least 1 positive_driver_names test sample")
            if not ent.negative_driver_names:
                errors.append(f"[TESTS] {ent.file_path}: must provide at least 1 negative_driver_names test sample")
            for sample in ent.positive_driver_names:
                counts["drv_pos"] += 1
                if not any(match_process_name(sample, drv.value) for drv in ent.driver_names):
                    errors.append(f"[TP_MISS] {ent.file_path}: positive_driver_names {sample!r} did NOT match own indicators")
            for sample in ent.negative_driver_names:
                counts["drv_neg"] += 1
                bad_hits = [f"{oid}({odrv.value!r})" for oid, _oc, odrv in all_drv_rules if match_process_name(sample, odrv.value)]
                if bad_hits:
                    errors.append(f"[NEG_FP] {ent.file_path}: negative_driver_names {sample!r} matched {', '.join(bad_hits)}")

    return errors, counts


def gate4_owasp_crs_benchmark(entities: List[EntityProfile]) -> Dict[str, object]:
    """Benchmark UA KB coverage against OWASP CRS v4 913100.ra + overall provenance stats."""
    all_uas = [(ent.id, ua) for ent in entities for ua in ent.user_agents]
    all_doms = [(ent.id, d) for ent in entities for d in ent.domains]
    all_urls = [(ent.id, u) for ent in entities for u in ent.urls]
    all_procs = [(ent.id, p) for ent in entities for p in ent.process_names]
    all_cmds = [(ent.id, c) for ent in entities for c in ent.cmdlines]
    all_drvs = [(ent.id, dv) for ent in entities for dv in ent.driver_names]

    by_ev_type: Dict[str, int] = {}
    for _, ind in all_uas + all_doms + all_urls + all_procs + all_cmds + all_drvs:
        by_ev_type[ind.evidence_type] = by_ev_type.get(ind.evidence_type, 0) + 1

    if not OWASP_CRS_FILE.exists():
        return {"available": False, "evidence_breakdown": by_ev_type}

    crs_entries = [l.strip() for l in OWASP_CRS_FILE.read_text(encoding="utf-8").splitlines() if l.strip()]
    covered: List[str] = []
    uncovered: List[str] = []
    for raw in crs_entries:
        probe = raw.replace("^", "").replace("$", "").replace("\\.", ".").replace("\\(", "(").replace("\\)", ")")
        hit = any(
            match_ua(probe, ua.value)
            or match_ua(probe + "/1.0", ua.value)
            or match_ua(probe + " 1.0", ua.value)
            or match_ua(probe + " v1.0", ua.value)
            or match_ua(probe + "-VT 1.0", ua.value)
            for _eid, ua in all_uas
        )
        if hit:
            covered.append(raw)
        else:
            uncovered.append(raw)

    return {
        "available": True,
        "crs_total": len(crs_entries),
        "crs_covered": len(covered),
        "crs_uncovered_count": len(uncovered),
        "evidence_breakdown": by_ev_type,
    }


def run_all_gates() -> Tuple[bool, List[EntityProfile], Dict[str, object]]:
    entities, load_errors = load_kb_entities()
    g1_errors = gate1_pattern_and_provenance(entities)
    g2_errors, ua_benign, dom_benign, proc_benign, cmd_benign = gate2_benign_fp_collision(entities)
    g3_errors, fixture_counts = gate3_fixture_and_disjoint_tests(entities)
    g4_report = gate4_owasp_crs_benchmark(entities)

    all_errors = load_errors + g1_errors + g2_errors + g3_errors
    kb_only_count = sum(
        1 for e in entities if not (e.user_agents or e.domains or e.urls or e.process_names or e.cmdlines or e.driver_names)
    )
    summary = {
        "entity_count": len(entities),
        "kb_only_entity_count": kb_only_count,
        "ioc_entity_count": len(entities) - kb_only_count,
        "ua_indicator_count": sum(len(e.user_agents) for e in entities),
        "domain_indicator_count": sum(len(e.domains) for e in entities),
        "url_indicator_count": sum(len(e.urls) for e in entities),
        "process_indicator_count": sum(len(e.process_names) for e in entities),
        "cmdline_indicator_count": sum(len(e.cmdlines) for e in entities),
        "driver_indicator_count": sum(len(e.driver_names) for e in entities),
        "benign_ua_corpus_size": ua_benign,
        "benign_domain_corpus_size": dom_benign,
        "benign_process_corpus_size": proc_benign,
        "benign_cmdline_corpus_size": cmd_benign,
        "fixtures": fixture_counts,
        "errors": all_errors,
        "crs_benchmark": g4_report,
    }
    return len(all_errors) == 0, entities, summary
