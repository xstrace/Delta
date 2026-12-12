"""5-Gate Quality Assurance & Strict Provenance Engine for Delta KB.

Every indicator MUST provide verifiable primary evidence:
  - `source_code`: exact code file URL with `#L<line>` anchor + `evidence_ref` + verbatim `evidence_quote`
  - `official_docs`: official vendor documentation page URL (not bare homepage) + section ref + quote
  - `research_article`: primary threat-research / analyst write-up URL + title ref + quote
Secondary blocklists/aggregators (e.g. OWASP CRS .ra, awesome-lists) are REJECTED as primary sources.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Tuple
from urllib.parse import urlparse

import yaml

from .models import (
    EntityProfile,
    UAIndicator,
    VALID_ACTIONS,
    VALID_CATEGORIES,
    VALID_CONFIDENCE,
    VALID_EVIDENCE_TYPES,
    VALID_UA_MATCH_TYPES,
    match_ua,
)

ROOT = Path(__file__).resolve().parent.parent
KB_DIR = ROOT / "kb"
ALLOWLIST_DIR = ROOT / "src" / "allowlists"
BENIGN_UA_FILE = ALLOWLIST_DIR / "benign_user_agents.txt"
OWASP_CRS_FILE = ALLOWLIST_DIR / "owasp_crs_913100.txt"

HARDCODED_PATCH_VER_RE = re.compile(r"/\d+\.\d+(\.\d+)?")
LINE_ANCHOR_RE = re.compile(r"#L\d+(?:-L\d+)?$")
REF_LINE_RE = re.compile(r":L\d+(?:-L?\d+)?$")
BARE_GITHUB_REPO_RE = re.compile(r"^https?://github\.com/[^/]+/[^/]+/?$")

BROAD_PREFIXES = {"mozilla/5.0", "mozilla/4.0", "mozilla/", "http/", "python", "java", "go", "bot", "scan"}

# Secondary aggregators & generic lists cannot be used as sole primary provenance
BANNED_SECONDARY_SOURCE_SUBSTRINGS = (
    "coreruleset/coreruleset",
    "mthcht/awesome-lists",
    "firehol/blocklist-ipsets",
    "mitchellkrogza/",
)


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
        if cat not in VALID_CATEGORIES:
            errors.append(f"[SCHEMA] {rel}: invalid category '{cat}'")
        if conf not in VALID_CONFIDENCE:
            errors.append(f"[SCHEMA] {rel}: invalid confidence '{conf}'")
        if act not in VALID_ACTIONS:
            errors.append(f"[SCHEMA] {rel}: invalid action '{act}'")

        ind_block = doc.get("indicators") or {}
        ua_list: List[UAIndicator] = []
        for idx, item in enumerate(ind_block.get("user_agents") or []):
            if not isinstance(item, dict):
                errors.append(f"[SCHEMA] {rel}: user_agents[{idx}] must be mapping")
                continue
            val = str(item.get("value", ""))
            mt = str(item.get("match_type", ""))
            etype = str(item.get("evidence_type", ""))
            src = str(item.get("source", ""))
            eref = str(item.get("evidence_ref", ""))
            equote = str(item.get("evidence_quote", ""))

            if not val:
                errors.append(f"[SCHEMA] {rel}: user_agents[{idx}] empty value")
            if mt not in VALID_UA_MATCH_TYPES:
                errors.append(f"[SCHEMA] {rel}: user_agents[{idx}] invalid match_type '{mt}'")
            if etype not in VALID_EVIDENCE_TYPES:
                errors.append(
                    f"[PROVENANCE] {rel}: user_agents[{idx}] invalid/missing evidence_type '{etype}' "
                    f"(must be one of {sorted(VALID_EVIDENCE_TYPES)})"
                )
            if not src.startswith(("http://", "https://")):
                errors.append(f"[PROVENANCE] {rel}: user_agents[{idx}] source must be http(s) URL, got '{src}'")
            if not eref.strip():
                errors.append(f"[PROVENANCE] {rel}: user_agents[{idx}] missing required 'evidence_ref'")
            if not equote.strip():
                errors.append(f"[PROVENANCE] {rel}: user_agents[{idx}] missing required 'evidence_quote'")

            ua_list.append(
                UAIndicator(
                    value=val,
                    match_type=mt,
                    evidence_type=etype,
                    source=src,
                    evidence_ref=eref,
                    evidence_quote=equote,
                    notes=str(item.get("notes", "")),
                    confidence=str(item.get("confidence", "") or conf),
                    action=str(item.get("action", "") or act),
                    first_seen=str(item.get("first_seen", "") or doc.get("first_seen", "")),
                    last_verified=str(item.get("last_verified", "") or doc.get("last_verified", "")),
                )
            )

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
                homepage=str(doc.get("homepage", "")),
                repo=str(doc.get("repo", "")),
                tags=list(doc.get("tags") or []),
                user_agents=ua_list,
                positive_ua=[str(x) for x in (tests.get("positive_ua") or [])],
                negative_ua=[str(x) for x in (tests.get("negative_ua") or [])],
                first_seen=str(doc.get("first_seen", "")),
                last_verified=str(doc.get("last_verified", "")),
            )
        )

    return entities, errors


def gate1_pattern_and_provenance(entities: List[EntityProfile]) -> List[str]:
    """Enforce strict primary provenance + pattern hygiene."""
    errors: List[str] = []
    seen_patterns: Dict[Tuple[str, str], str] = {}

    for ent in entities:
        if not ent.user_agents:
            errors.append(f"[HYGIENE] {ent.file_path}: entity has no user_agents indicators")

        for ua in ent.user_agents:
            low = ua.value.lower().strip()
            key = (low, ua.match_type)
            if key in seen_patterns:
                errors.append(
                    f"[DUPLICATE_INDICATOR] {ent.file_path}: ({ua.value!r}, {ua.match_type}) already defined in {seen_patterns[key]}"
                )
            seen_patterns[key] = ent.file_path

            # --- Strict Primary Provenance Rules ---
            src_low = ua.source.lower()
            for banned in BANNED_SECONDARY_SOURCE_SUBSTRINGS:
                if banned in src_low:
                    errors.append(
                        f"[PROVENANCE] {ent.file_path}: banned secondary list source {ua.source!r}; "
                        f"must cite primary source code (#Lxx), official vendor docs, or a primary research article"
                    )

            if BARE_GITHUB_REPO_RE.match(ua.source):
                errors.append(
                    f"[PROVENANCE] {ent.file_path}: bare GitHub repo URL {ua.source!r} is not allowed; "
                    f"cite exact file path and line anchor (e.g. .../blob/main/path/file.go#L42)"
                )

            parsed = urlparse(ua.source)
            if ua.evidence_type == "source_code":
                if not LINE_ANCHOR_RE.search(ua.source):
                    errors.append(
                        f"[PROVENANCE] {ent.file_path}: evidence_type=source_code requires exact '#L<num>' anchor in source URL: {ua.source!r}"
                    )
                if not REF_LINE_RE.search(ua.evidence_ref):
                    errors.append(
                        f"[PROVENANCE] {ent.file_path}: evidence_type=source_code requires '<file>:L<num>' in evidence_ref: {ua.evidence_ref!r}"
                    )
            elif ua.evidence_type in {"official_docs", "research_article"}:
                if parsed.path in ("", "/"):
                    errors.append(
                        f"[PROVENANCE] {ent.file_path}: bare homepage URL {ua.source!r} is not allowed for {ua.evidence_type}; "
                        f"cite the exact documentation page or technical article URL"
                    )

            if len(ua.evidence_quote.strip()) < 8:
                errors.append(
                    f"[PROVENANCE] {ent.file_path}: evidence_quote is too short ({ua.evidence_quote!r}); include verbatim code/doc excerpt"
                )

            # --- Pattern Hygiene Rules ---
            if low in BROAD_PREFIXES:
                errors.append(f"[HYGIENE] {ent.file_path}: overly broad UA indicator {ua.value!r}")

            if ua.match_type == "substring":
                has_delim = any(ch in ua.value for ch in ("/", "(", ")", ";", " ", "-", "."))
                if len(ua.value) < 4 or (len(ua.value) < 5 and not has_delim):
                    errors.append(
                        f"[HYGIENE] {ent.file_path}: short bare substring {ua.value!r} risks false positives; add delimiter or use exact/prefix"
                    )

            if HARDCODED_PATCH_VER_RE.search(ua.value) and not any(
                allowed in low for allowed in ("mozilla/4.0", "mozilla/5.0", "zgrab/0.")
            ):
                errors.append(
                    f"[HYGIENE] {ent.file_path}: hardcoded version in {ua.value!r}; generalize to prefix/delimiter"
                )

    return errors


def gate2_benign_fp_collision(entities: List[EntityProfile]) -> Tuple[List[str], int]:
    """Test every attack_tool / scanner_crawler UA against 14k+ real benign UAs."""
    if not BENIGN_UA_FILE.exists():
        return [f"[BENIGN_CORPUS_MISSING] {BENIGN_UA_FILE} not found"], 0

    benign_uas = [
        line.strip()
        for line in BENIGN_UA_FILE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]

    errors: List[str] = []
    for ent in entities:
        if ent.category == "script_client":
            continue
        for ua in ent.user_agents:
            hits = [b for b in benign_uas if match_ua(b, ua.value, ua.match_type)]
            if hits:
                sample = hits[0][:100]
                errors.append(
                    f"[FP_COLLISION] {ent.file_path}: indicator {ua.value!r} ({ua.match_type}) collided with "
                    f"{len(hits)}/{len(benign_uas)} benign UAs! Example: {sample!r}"
                )
    return errors, len(benign_uas)


def gate3_fixture_and_disjoint_tests(entities: List[EntityProfile]) -> Tuple[List[str], int, int]:
    """Verify positive_ua matches own entity (and not others), negative_ua matches nothing."""
    errors: List[str] = []
    pos_count = 0
    neg_count = 0

    all_rules: List[Tuple[str, str, UAIndicator]] = []
    for ent in entities:
        for ua in ent.user_agents:
            all_rules.append((ent.id, ent.category, ua))

    for ent in entities:
        if not ent.positive_ua:
            errors.append(f"[TESTS] {ent.file_path}: must provide at least 1 positive_ua test sample")
        for sample in ent.positive_ua:
            pos_count += 1
            own_hit = any(match_ua(sample, ua.value, ua.match_type) for ua in ent.user_agents)
            if not own_hit:
                errors.append(f"[TP_MISS] {ent.file_path}: positive_ua {sample!r} did NOT match own indicators")
            other_hits = [
                f"{oid}({oua.value!r})"
                for oid, _ocat, oua in all_rules
                if oid != ent.id and match_ua(sample, oua.value, oua.match_type)
            ]
            if other_hits:
                errors.append(
                    f"[CROSS_ENTITY_OVERLAP] {ent.file_path}: positive_ua {sample!r} also matched {', '.join(other_hits)}"
                )

        for sample in ent.negative_ua:
            neg_count += 1
            bad_hits = [
                f"{oid}({oua.value!r})"
                for oid, _ocat, oua in all_rules
                if match_ua(sample, oua.value, oua.match_type)
            ]
            if bad_hits:
                errors.append(
                    f"[NEG_FP] {ent.file_path}: negative_ua {sample!r} matched {', '.join(bad_hits)}"
                )

    return errors, pos_count, neg_count


def gate4_owasp_crs_benchmark(entities: List[EntityProfile]) -> Dict[str, object]:
    """Benchmark our KB coverage against OWASP CRS v4 913100.ra (82 entries)."""
    if not OWASP_CRS_FILE.exists():
        return {"available": False}

    crs_entries = [l.strip() for l in OWASP_CRS_FILE.read_text(encoding="utf-8").splitlines() if l.strip()]
    all_uas = [(ent.id, ua) for ent in entities for ua in ent.user_agents]

    covered: List[str] = []
    uncovered: List[str] = []
    for raw in crs_entries:
        probe = raw.replace("^", "").replace("$", "").replace("\\.", ".").replace("\\(", "(").replace("\\)", ")")
        hit = any(
            match_ua(probe, ua.value, ua.match_type)
            or match_ua(probe + "/1.0", ua.value, ua.match_type)
            or match_ua(probe + " 1.0", ua.value, ua.match_type)
            or match_ua(probe + " v1.0", ua.value, ua.match_type)
            or match_ua(probe + "-VT 1.0", ua.value, ua.match_type)
            for _eid, ua in all_uas
        )
        if hit:
            covered.append(raw)
        else:
            uncovered.append(raw)

    by_ev_type: Dict[str, int] = {}
    for _eid, ua in all_uas:
        by_ev_type[ua.evidence_type] = by_ev_type.get(ua.evidence_type, 0) + 1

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
    g2_errors, benign_count = gate2_benign_fp_collision(entities)
    g3_errors, pos_count, neg_count = gate3_fixture_and_disjoint_tests(entities)
    g4_report = gate4_owasp_crs_benchmark(entities)

    all_errors = load_errors + g1_errors + g2_errors + g3_errors
    summary = {
        "entity_count": len(entities),
        "ua_indicator_count": sum(len(e.user_agents) for e in entities),
        "benign_corpus_size": benign_count,
        "positive_tests": pos_count,
        "negative_tests": neg_count,
        "errors": all_errors,
        "crs_benchmark": g4_report,
    }
    return len(all_errors) == 0, entities, summary
