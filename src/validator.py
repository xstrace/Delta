"""Quality Assurance & Strict Provenance Engine for Delta KB.

Wildcard indicators:
  - User-Agent: `foo*` (prefix), `foo` (exact), `*foo*` (contains)
  - Domain: `*.base.tld` (any subdomain at DNS dot-boundary), `base.tld` (exact FQDN), `*.tld` (risky_tld only)
  - URL: scheme-agnostic `host/path*` or `*/unique-probe-path*`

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
    DOMAIN_CATEGORY_TO_FILE,
    DomainIndicator,
    EntityProfile,
    UA_CATEGORY_TO_FILE,
    UAIndicator,
    URL_CATEGORY_TO_FILE,
    URLIndicator,
    VALID_ACTIONS,
    VALID_CATEGORIES,
    VALID_CONFIDENCE,
    VALID_EVIDENCE_TYPES,
    VALID_SEVERITIES,
    match_domain,
    match_ua,
    match_url,
    resolve_policy,
)

ROOT = Path(__file__).resolve().parent.parent
KB_DIR = ROOT / "kb"
ALLOWLIST_DIR = ROOT / "src" / "allowlists"
BENIGN_UA_FILE = ALLOWLIST_DIR / "benign_user_agents.txt"
BENIGN_DOMAIN_FILE = ALLOWLIST_DIR / "benign_domains.txt"
OWASP_CRS_FILE = ALLOWLIST_DIR / "owasp_crs_913100.txt"

HARDCODED_PATCH_VER_RE = re.compile(r"/\d+\.\d+(\.\d+)?")
LINE_ANCHOR_RE = re.compile(r"#L\d+(?:-L\d+)?$")
REF_LINE_RE = re.compile(r":L\d+(?:-L?\d+)?$")
BARE_GITHUB_REPO_RE = re.compile(r"^https?://github\.com/[^/]+/[^/]+/?$")
DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

BROAD_CORES = {"", "mozilla/5.0", "mozilla/4.0", "mozilla/", "http/", "python", "java", "go", "bot", "scan"}

BANNED_GENERIC_URL_PATHS = {
    "/admin", "/login", "/wp-login.php", "/.env", "/.git", "/api", "/index.html", "/robots.txt", "/test", "/",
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
    rel: str,
    ent_cat: str,
    default_conf: str,
    default_act: str,
    default_sev: str,
    default_dc: str,
    default_off: str,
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

        item_act = str(item.get("action", "") or default_act)
        item_sev = str(item.get("severity", "") or default_sev)
        item_dc = str(item.get("dc_action", "") or default_dc)
        item_off = str(item.get("office_action", "") or default_off)
        eff_sev, eff_dc, eff_off = resolve_policy(ent_cat, item_act, item_sev, item_dc, item_off)

        if eff_sev not in VALID_SEVERITIES:
            errors.append(f"[SCHEMA] {rel}: {kind}[{idx}] invalid severity '{eff_sev}'")
        if eff_dc not in VALID_ACTIONS:
            errors.append(f"[SCHEMA] {rel}: {kind}[{idx}] invalid dc_action '{eff_dc}'")
        if eff_off not in VALID_ACTIONS:
            errors.append(f"[SCHEMA] {rel}: {kind}[{idx}] invalid office_action '{eff_off}'")

        parsed.append(
            cls(
                value=val,
                evidence_type=etype,
                source=src,
                evidence_ref=eref,
                evidence_quote=equote,
                notes=str(item.get("notes", "")),
                severity=eff_sev,
                confidence=str(item.get("confidence", "") or default_conf),
                action=item_act,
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

        for req in ("id", "name", "category", "summary", "confidence", "action", "indicators", "tests"):
            if req not in doc or doc[req] in (None, ""):
                errors.append(f"[SCHEMA] {rel}: missing required field '{req}'")

        eid = str(doc.get("id", "")).strip()
        if eid:
            if eid in seen_ids:
                errors.append(f"[DUPLICATE_ID] {rel}: duplicate entity id '{eid}' (also in {seen_ids[eid]})")
            seen_ids[eid] = rel

        cat = str(doc.get("category", ""))
        conf = str(doc.get("confidence", ""))
        act = str(doc.get("action", ""))
        raw_sev = str(doc.get("severity", ""))
        raw_dc = str(doc.get("dc_action", ""))
        raw_off = str(doc.get("office_action", ""))

        if cat not in VALID_CATEGORIES:
            errors.append(f"[SCHEMA] {rel}: invalid category '{cat}'")
        if conf not in VALID_CONFIDENCE:
            errors.append(f"[SCHEMA] {rel}: invalid confidence '{conf}'")
        if act not in VALID_ACTIONS:
            errors.append(f"[SCHEMA] {rel}: invalid action '{act}'")

        eff_sev, eff_dc, eff_off = resolve_policy(cat, act, raw_sev, raw_dc, raw_off)

        ind_block = doc.get("indicators") or {}
        ua_list = _parse_indicators(ind_block.get("user_agents"), UAIndicator, "user_agents", rel, cat, conf, act, eff_sev, eff_dc, eff_off, doc, errors)
        dom_list = _parse_indicators(ind_block.get("domains"), DomainIndicator, "domains", rel, cat, conf, act, eff_sev, eff_dc, eff_off, doc, errors)
        url_list = _parse_indicators(ind_block.get("urls"), URLIndicator, "urls", rel, cat, conf, act, eff_sev, eff_dc, eff_off, doc, errors)

        tests = doc.get("tests") or {}
        entities.append(
            EntityProfile(
                id=eid,
                name=str(doc.get("name", "")),
                category=cat,
                summary=str(doc.get("summary", "")),
                confidence=conf,
                action=act,
                file_path=rel,
                severity=eff_sev,
                dc_action=eff_dc,
                office_action=eff_off,
                homepage=str(doc.get("homepage", "")),
                repo=str(doc.get("repo", "")),
                tags=list(doc.get("tags") or []),
                user_agents=ua_list,
                domains=dom_list,
                urls=url_list,
                positive_ua=[str(x) for x in (tests.get("positive_ua") or [])],
                negative_ua=[str(x) for x in (tests.get("negative_ua") or [])],
                positive_domains=[str(x) for x in (tests.get("positive_domains") or [])],
                negative_domains=[str(x) for x in (tests.get("negative_domains") or [])],
                positive_urls=[str(x) for x in (tests.get("positive_urls") or [])],
                negative_urls=[str(x) for x in (tests.get("negative_urls") or [])],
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


def gate1_pattern_and_provenance(entities: List[EntityProfile]) -> List[str]:
    """Enforce strict primary provenance + wildcard pattern hygiene for UA, Domain, and URL indicators."""
    errors: List[str] = []
    seen_ua: Dict[str, str] = {}
    seen_dom: Dict[str, str] = {}
    seen_url: Dict[str, str] = {}
    wildcard_bases: List[Tuple[str, str, str, str]] = []  # (base, full_val, file_path, category)

    for ent in entities:
        if not ent.user_agents and not ent.domains and not ent.urls:
            errors.append(f"[HYGIENE] {ent.file_path}: entity has no indicators")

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

    # Check redundant nested wildcards ONLY within the same category (e.g. oast *.log.dnslog.pp.ua legitimately sits underneath free_ddns *.pp.ua!)
    for base_a, val_a, fp_a, cat_a in wildcard_bases:
        for base_b, val_b, fp_b, cat_b in wildcard_bases:
            if cat_a == cat_b and base_a != base_b and base_a.endswith("." + base_b):
                errors.append(
                    f"[DOMAIN_REDUNDANT] {fp_a}: {val_a!r} is already shadowed by broader wildcard {val_b!r} in {fp_b}"
                )

    return errors


def gate2_benign_fp_collision(entities: List[EntityProfile]) -> Tuple[List[str], int, int]:
    """Test UA against benign UA corpus, Domain against Tranco benign domains, URL against benign URL sanity corpus."""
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

    return errors, ua_count, dom_count


def gate3_fixture_and_disjoint_tests(entities: List[EntityProfile]) -> Tuple[List[str], int, int, int, int, int, int]:
    """Verify positive/negative UA, Domain & URL fixtures and same-category disjointness."""
    errors: List[str] = []
    ua_pos = ua_neg = dom_pos = dom_neg = url_pos = url_neg = 0

    all_ua_rules = [(ent.id, ent.category, ua) for ent in entities for ua in ent.user_agents]
    all_dom_rules = [(ent.id, ent.category, dom) for ent in entities for dom in ent.domains]
    all_url_rules = [(ent.id, ent.category, u) for ent in entities for u in ent.urls]

    for ent in entities:
        if ent.user_agents:
            if not ent.positive_ua:
                errors.append(f"[TESTS] {ent.file_path}: must provide at least 1 positive_ua test sample")
            for sample in ent.positive_ua:
                ua_pos += 1
                if not any(match_ua(sample, ua.value) for ua in ent.user_agents):
                    errors.append(f"[TP_MISS] {ent.file_path}: positive_ua {sample!r} did NOT match own indicators")
                other_hits = [f"{oid}({oua.value!r})" for oid, _oc, oua in all_ua_rules if oid != ent.id and match_ua(sample, oua.value)]
                if other_hits:
                    errors.append(f"[CROSS_ENTITY_OVERLAP] {ent.file_path}: positive_ua {sample!r} also matched {', '.join(other_hits)}")
            for sample in ent.negative_ua:
                ua_neg += 1
                bad_hits = [f"{oid}({oua.value!r})" for oid, _oc, oua in all_ua_rules if match_ua(sample, oua.value)]
                if bad_hits:
                    errors.append(f"[NEG_FP] {ent.file_path}: negative_ua {sample!r} matched {', '.join(bad_hits)}")

        if ent.domains:
            if not ent.positive_domains:
                errors.append(f"[TESTS] {ent.file_path}: must provide at least 1 positive_domains test sample")
            if not ent.negative_domains:
                errors.append(f"[TESTS] {ent.file_path}: must provide at least 1 negative_domains boundary test sample")
            for sample in ent.positive_domains:
                dom_pos += 1
                if not any(match_domain(sample, d.value) for d in ent.domains):
                    errors.append(f"[TP_MISS] {ent.file_path}: positive_domains {sample!r} did NOT match own indicators")
                # Same-category disjointness (higher-priority oast *.log.dnslog.pp.ua may legitimately fall under lower-priority free_ddns *.pp.ua)
                other_hits = [
                    f"{oid}({od.value!r})"
                    for oid, ocat, od in all_dom_rules
                    if oid != ent.id and ocat == ent.category and match_domain(sample, od.value)
                ]
                if other_hits:
                    errors.append(f"[CROSS_ENTITY_OVERLAP] {ent.file_path}: positive_domains {sample!r} also matched {', '.join(other_hits)}")
            for sample in ent.negative_domains:
                dom_neg += 1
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
                url_pos += 1
                if not any(match_url(sample, u.value) for u in ent.urls):
                    errors.append(f"[TP_MISS] {ent.file_path}: positive_urls {sample!r} did NOT match own indicators")
                other_hits = [f"{oid}({ou.value!r})" for oid, _oc, ou in all_url_rules if oid != ent.id and match_url(sample, ou.value)]
                if other_hits:
                    errors.append(f"[CROSS_ENTITY_OVERLAP] {ent.file_path}: positive_urls {sample!r} also matched {', '.join(other_hits)}")
            for sample in ent.negative_urls:
                url_neg += 1
                bad_hits = [f"{oid}({ou.value!r})" for oid, _oc, ou in all_url_rules if match_url(sample, ou.value)]
                if bad_hits:
                    errors.append(f"[NEG_FP] {ent.file_path}: negative_urls {sample!r} matched {', '.join(bad_hits)}")

    return errors, ua_pos, ua_neg, dom_pos, dom_neg, url_pos, url_neg


def gate4_owasp_crs_benchmark(entities: List[EntityProfile]) -> Dict[str, object]:
    """Benchmark UA KB coverage against OWASP CRS v4 913100.ra + overall provenance stats."""
    all_uas = [(ent.id, ua) for ent in entities for ua in ent.user_agents]
    all_doms = [(ent.id, d) for ent in entities for d in ent.domains]
    all_urls = [(ent.id, u) for ent in entities for u in ent.urls]

    by_ev_type: Dict[str, int] = {}
    for _, ind in all_uas + all_doms + all_urls:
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
    g2_errors, ua_benign_count, dom_benign_count = gate2_benign_fp_collision(entities)
    g3_errors, ua_pos, ua_neg, dom_pos, dom_neg, url_pos, url_neg = gate3_fixture_and_disjoint_tests(entities)
    g4_report = gate4_owasp_crs_benchmark(entities)

    all_errors = load_errors + g1_errors + g2_errors + g3_errors
    summary = {
        "entity_count": len(entities),
        "ua_indicator_count": sum(len(e.user_agents) for e in entities),
        "domain_indicator_count": sum(len(e.domains) for e in entities),
        "url_indicator_count": sum(len(e.urls) for e in entities),
        "benign_ua_corpus_size": ua_benign_count,
        "benign_domain_corpus_size": dom_benign_count,
        "ua_positive_tests": ua_pos,
        "ua_negative_tests": ua_neg,
        "domain_positive_tests": dom_pos,
        "domain_negative_tests": dom_neg,
        "url_positive_tests": url_pos,
        "url_negative_tests": url_neg,
        "errors": all_errors,
        "crs_benchmark": g4_report,
    }
    return len(all_errors) == 0, entities, summary
