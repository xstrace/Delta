"""Sigma Rule Quality Gate, Behavioral Test Evaluator & Clean Compiler for Delta.

Strictly constrains Delta's Sigma feed to 7 canonical logsource buckets:
  - linux/process_creation   (category: process_creation, product: linux)
  - windows/process_creation (category: process_creation, product: windows)
  - windows/security         (product: windows, service: security)
  - windows/system           (product: windows, service: system)
  - macos/process_creation   (category: process_creation, product: macos)
  - network/dns              (category: dns)
  - network/http             (category: webserver | proxy)

Single Source of Truth: behavioral Sigma rules live directly inside their owning
`kb/` entity YAML under `sigma_rules:` (with inline `tests:` fixtures). Compiled
outputs in `feeds/sigma/<bucket>/*.yml` emit 100% pure, spec-compliant Sigma YAML.
"""

from __future__ import annotations

import fnmatch
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

import yaml

from .models import VALID_ACTIONS, VALID_DIRECTIONS

ROOT = Path(__file__).resolve().parent.parent
RULES_SIGMA_DIR = ROOT / "rules" / "sigma"
BENIGN_SIGMA_CORPUS_PATH = ROOT / "src" / "allowlists" / "benign_sigma_events.yml"

SIGMA_INDEX_HEADERS = [
    "id",
    "title",
    "bucket",
    "origin",
    "status",
    "level",
    "direction",
    "dc_action",
    "office_action",
    "entities",
    "tags",
    "feed_path",
    "description",
    "date",
    "modified",
]

SIGMA_ALLOWED_BUCKETS: Dict[str, List[Dict[str, str]]] = {
    "linux/process_creation": [{"category": "process_creation", "product": "linux"}],
    "windows/process_creation": [{"category": "process_creation", "product": "windows"}],
    "windows/security": [{"product": "windows", "service": "security"}],
    "windows/system": [{"product": "windows", "service": "system"}],
    "macos/process_creation": [{"category": "process_creation", "product": "macos"}],
    "network/dns": [{"category": "dns"}],
    "network/http": [{"category": "webserver"}, {"category": "proxy"}],
}

SIGMA_ALLOWED_FIELDS: Dict[str, Set[str]] = {
    "linux/process_creation": {
        "Image", "ParentImage", "CommandLine", "ParentCommandLine", "CurrentDirectory", "User",
    },
    "windows/process_creation": {
        "Image", "OriginalFileName", "ParentImage", "CommandLine", "ParentCommandLine", "CurrentDirectory", "User",
    },
    "windows/security": {
        "EventID", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
        "TargetUserName", "TargetDomainName", "TargetSid",
        "ObjectType", "ObjectName", "ObjectDN", "ObjectClass", "Properties", "AccessMask", "OperationType",
        "AttributeLDAPDisplayName", "AttributeValue",
        "TicketEncryptionType", "TicketOptions", "PreAuthType",
        "ServiceName", "ServiceFileName",
        "LogonType", "LogonProcessName", "AuthenticationPackageName", "LmPackageName",
        "IpAddress", "WorkstationName", "Status",
        "Attributes", "Requester", "SidHistory",
        "ShareName", "RelativeTargetName", "MemberName",
    },
    "windows/system": {
        "EventID", "Provider_Name", "ServiceName", "ImagePath",
        "ServiceType", "StartType", "AccountName", "Channel",
    },
    "macos/process_creation": {
        "Image", "ParentImage", "CommandLine", "ParentCommandLine", "CurrentDirectory", "User",
    },
    "network/dns": {
        "query", "record_type", "answers", "src_ip", "dst_ip",
    },
    "network/http": {
        "c-useragent", "cs-uri", "cs-uri-query", "cs-uri-stem", "cs-method", "cs-host", "sc-status", "c-ip",
    },
}

VALID_SIGMA_LEVELS = {"critical", "high", "medium", "low", "informational"}
VALID_SIGMA_STATUS = {"experimental", "test", "stable"}
VALID_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "cased"}

SIGMA_KEY_ORDER = [
    "title", "id", "status", "description", "references", "author",
    "date", "modified", "tags", "logsource", "detection", "falsepositives", "level",
]


@dataclass
class SigmaRuleRecord:
    rule_id: str
    title: str
    bucket: str
    filename: str
    src_path: str
    feed_path: str
    status: str
    level: str
    direction: str
    dc_action: str
    office_action: str
    entities: List[str]
    tags: List[str]
    description: str
    date: str
    modified: str
    references: List[str]
    clean_yaml: str
    pos_count: int = 0
    neg_count: int = 0
    origin: str = "curated"


def _match_scalar(event_val: Any, pattern: Any, modifiers: Set[str]) -> bool:
    if event_val is None:
        return False
    if isinstance(event_val, list):
        return any(_match_scalar(v, pattern, modifiers) for v in event_val)
    ev = str(event_val)
    pat = str(pattern)
    cased = "cased" in modifiers

    if "re" in modifiers:
        flags = 0 if cased else re.IGNORECASE
        return re.search(pat, ev, flags=flags) is not None

    ev_cmp = ev if cased else ev.lower()
    pat_cmp = pat if cased else pat.lower()

    if "contains" in modifiers:
        return pat_cmp in ev_cmp
    if "startswith" in modifiers:
        return ev_cmp.startswith(pat_cmp)
    if "endswith" in modifiers:
        return ev_cmp.endswith(pat_cmp)
    if "*" in pat_cmp or "?" in pat_cmp:
        return fnmatch.fnmatchcase(ev_cmp, pat_cmp)
    return ev_cmp == pat_cmp


def _match_field_spec(event: Dict[str, Any], field_expr: str, expected: Any) -> bool:
    parts = field_expr.split("|")
    field_name = parts[0]
    modifiers = set(parts[1:])
    ev_val = event.get(field_name)

    if isinstance(expected, list):
        if "all" in modifiers:
            return all(_match_scalar(ev_val, item, modifiers) for item in expected)
        return any(_match_scalar(ev_val, item, modifiers) for item in expected)
    return _match_scalar(ev_val, expected, modifiers)


def _match_selection(event: Dict[str, Any], spec: Any) -> bool:
    if isinstance(spec, list):
        # List of dicts (OR of AND-maps) or list of bare values (not used here)
        return any(_match_selection(event, sub) for sub in spec)
    if isinstance(spec, dict):
        return all(_match_field_spec(event, k, v) for k, v in spec.items())
    return False


def _eval_condition(condition: str, results: Dict[str, bool]) -> bool:
    """Evaluate standard Sigma condition expressions safely (no arbitrary code eval)."""
    tokens: List[str] = []
    # Expand `1 of ...` / `all of ...`
    expr = condition.strip()

    def _expand_quantifier(m: re.Match) -> str:
        quant = m.group(1).lower()
        target = m.group(2)
        if target == "them":
            names = list(results.keys())
        else:
            names = [k for k in results if fnmatch.fnmatchcase(k, target)]
        if not names:
            return "False"
        val = all(results[n] for n in names) if quant == "all" else any(results[n] for n in names)
        return "True" if val else "False"

    expr = re.sub(r"\b(1|all)\s+of\s+([A-Za-z0-9_*]+)(?![A-Za-z0-9_*])", _expand_quantifier, expr)

    # Tokenize safely
    raw_tokens = re.findall(r"\(|\)|\band\b|\bor\b|\bnot\b|True|False|[A-Za-z0-9_]+", expr)
    for tok in raw_tokens:
        if tok in ("(", ")", "and", "or", "not", "True", "False"):
            tokens.append(tok)
        elif tok in results:
            tokens.append("True" if results[tok] else "False")
        else:
            raise ValueError(f"Unknown identifier {tok!r} in Sigma condition {condition!r}")

    return bool(eval(" ".join(tokens), {"__builtins__": {}}, {}))


def evaluate_sigma_detection(detection: Dict[str, Any], event: Dict[str, Any]) -> bool:
    condition = str(detection.get("condition", "")).strip()
    if not condition:
        return False
    sel_results: Dict[str, bool] = {}
    for k, v in detection.items():
        if k in ("condition", "timeframe"):
            continue
        sel_results[k] = _match_selection(event, v)
    return _eval_condition(condition, sel_results)


def _render_clean_sigma_yaml(doc: Dict[str, Any]) -> str:
    ordered: Dict[str, Any] = {}
    for k in SIGMA_KEY_ORDER:
        if k in doc:
            ordered[k] = doc[k]
    for k, v in doc.items():
        if k == "x_delta" or k in ordered:
            continue
        ordered[k] = v
    return yaml.safe_dump(ordered, sort_keys=False, allow_unicode=True, width=1000)


def validate_kb_sigma_rules(
    entities: List[Any],
) -> Tuple[List[SigmaRuleRecord], List[str], Dict[str, int]]:
    """Validate all behavioral Sigma rules embedded in kb/ EntityProfile.sigma_rules."""
    records: List[SigmaRuleRecord] = []
    errors: List[str] = []
    stats = {"rule_count": 0, "pos_tests": 0, "neg_tests": 0}
    valid_entity_ids = {e.id for e in entities}

    seen_ids: Dict[str, str] = {}
    seen_titles: Dict[str, str] = {}
    seen_feed_paths: Dict[str, str] = {}

    for ent in entities:
        for idx_r, doc in enumerate(ent.sigma_rules or []):
            loc = f"{ent.file_path}:sigma_rules[{idx_r}]"
            if not isinstance(doc, dict):
                errors.append(f"[SIGMA_SCHEMA] {loc}: entry must be a YAML mapping")
                continue

            bucket = str(doc.get("bucket", "")).strip()
            if bucket not in SIGMA_ALLOWED_BUCKETS:
                errors.append(
                    f"[SIGMA_BUCKET] {loc}: bucket {bucket!r} is not allowed "
                    f"(allowed: {sorted(SIGMA_ALLOWED_BUCKETS)})"
                )
                continue

            fname = str(doc.get("filename", "")).strip()
            if not fname.endswith(".yml") or "/" in fname or "\\" in fname:
                errors.append(f"[SIGMA_SCHEMA] {loc}: invalid filename {fname!r} (must be bare '<name>.yml')")
                continue
            feed_path = f"feeds/sigma/{bucket}/{fname}"
            if feed_path in seen_feed_paths:
                errors.append(f"[SIGMA_DUP] {loc}: duplicate feed_path {feed_path!r} (also in {seen_feed_paths[feed_path]})")
            seen_feed_paths[feed_path] = loc

            for req in ("title", "id", "status", "description", "references", "author", "date", "modified", "tags", "logsource", "detection", "falsepositives", "level"):
                if req not in doc or doc[req] in (None, "", []):
                    errors.append(f"[SIGMA_SCHEMA] {loc}: missing required Sigma field '{req}'")

            rid = str(doc.get("id", "")).strip()
            try:
                uuid.UUID(rid)
            except Exception:
                errors.append(f"[SIGMA_SCHEMA] {loc}: 'id' must be a valid UUID, got {rid!r}")
            if rid in seen_ids:
                errors.append(f"[SIGMA_DUP] {loc}: duplicate rule id {rid!r} (also in {seen_ids[rid]})")
            seen_ids[rid] = loc

            title = str(doc.get("title", "")).strip()
            if title.lower() in seen_titles:
                errors.append(f"[SIGMA_DUP] {loc}: duplicate rule title {title!r} (also in {seen_titles[title.lower()]})")
            seen_titles[title.lower()] = loc

            status = str(doc.get("status", "")).strip().lower()
            if status not in VALID_SIGMA_STATUS:
                errors.append(f"[SIGMA_SCHEMA] {loc}: invalid status {status!r} (allowed: {sorted(VALID_SIGMA_STATUS)})")

            level = str(doc.get("level", "")).strip().lower()
            if level not in VALID_SIGMA_LEVELS:
                errors.append(f"[SIGMA_SCHEMA] {loc}: invalid level {level!r} (allowed: {sorted(VALID_SIGMA_LEVELS)})")

            desc = " ".join(str(doc.get("description", "")).split())
            if len(desc) < 25:
                errors.append(f"[SIGMA_SCHEMA] {loc}: description too short (<25 chars)")

            refs = [str(r) for r in (doc.get("references") or [])]
            if not refs or any(not r.startswith(("http://", "https://")) for r in refs):
                errors.append(f"[SIGMA_PROVENANCE] {loc}: references must contain valid http(s) primary URLs")

            ls = doc.get("logsource") or {}
            if not isinstance(ls, dict) or ls not in SIGMA_ALLOWED_BUCKETS[bucket]:
                errors.append(
                    f"[SIGMA_LOGSOURCE] {loc}: logsource {ls!r} does not match bucket {bucket!r} "
                    f"(expected one of {SIGMA_ALLOWED_BUCKETS[bucket]})"
                )

            det = doc.get("detection") or {}
            if not isinstance(det, dict) or not str(det.get("condition", "")).strip():
                errors.append(f"[SIGMA_DETECTION] {loc}: detection must define a non-empty 'condition'")
            else:
                allowed_flds = SIGMA_ALLOWED_FIELDS[bucket]
                for sel_name, sel_val in det.items():
                    if sel_name in ("condition", "timeframe"):
                        continue
                    maps = sel_val if isinstance(sel_val, list) else [sel_val]
                    for m in maps:
                        if not isinstance(m, dict):
                            errors.append(f"[SIGMA_DETECTION] {loc}: selection {sel_name!r} entries must be field mappings")
                            continue
                        for fexpr in m.keys():
                            fparts = str(fexpr).split("|")
                            fname_fld, mods = fparts[0], fparts[1:]
                            if fname_fld not in allowed_flds:
                                errors.append(
                                    f"[SIGMA_FIELD] {loc}: field {fname_fld!r} in {sel_name!r} is not in allowed standard fields "
                                    f"for {bucket!r} ({sorted(allowed_flds)})"
                                )
                            for mod in mods:
                                if mod not in VALID_MODIFIERS:
                                    errors.append(f"[SIGMA_MODIFIER] {loc}: unsupported modifier {mod!r} in {fexpr!r}")

            dc_act = str(doc.get("dc_action", "") or ent.dc_action).strip().lower()
            off_act = str(doc.get("office_action", "") or ent.office_action).strip().lower()
            is_host_bucket = bucket.endswith("/process_creation") or bucket in ("windows/security", "windows/system")
            default_dir = "host" if is_host_bucket else ("outbound" if bucket == "network/dns" else "all")
            direction = str(doc.get("direction", "") or default_dir).strip().lower()
            linked = [ent.id] + [str(x).strip() for x in (doc.get("linked_entities") or []) if str(x).strip()]
            linked = list(dict.fromkeys(linked))

            if dc_act not in VALID_ACTIONS:
                errors.append(f"[SIGMA_POLICY] {loc}: invalid dc_action {dc_act!r}")
            if off_act not in VALID_ACTIONS:
                errors.append(f"[SIGMA_POLICY] {loc}: invalid office_action {off_act!r}")
            if direction not in VALID_DIRECTIONS:
                errors.append(f"[SIGMA_POLICY] {loc}: invalid direction {direction!r}")
            if is_host_bucket and direction != "host":
                errors.append(f"[SIGMA_POLICY] {loc}: {bucket} rule must use direction='host', got {direction!r}")
            if bucket == "network/dns" and direction != "outbound":
                errors.append(f"[SIGMA_POLICY] {loc}: network/dns rule must use direction='outbound', got {direction!r}")
            if bucket == "network/http" and direction == "host":
                errors.append(f"[SIGMA_POLICY] {loc}: network/http rule cannot use direction='host'")

            for eid in linked:
                if eid not in valid_entity_ids:
                    errors.append(f"[SIGMA_ENTITY] {loc}: linked_entities references unknown KB entity {eid!r}")

            tests = doc.get("tests") or {}
            pos_events = tests.get("positive") or []
            neg_events = tests.get("negative") or []
            if len(pos_events) < 2:
                errors.append(f"[SIGMA_TESTS] {loc}: must provide at least 2 positive test events in tests.positive")
            if len(neg_events) < 2:
                errors.append(f"[SIGMA_TESTS] {loc}: must provide at least 2 negative test events in tests.negative")

            for tidx, ev in enumerate(pos_events):
                try:
                    matched = evaluate_sigma_detection(det, ev)
                except Exception as exc:
                    errors.append(f"[SIGMA_EVAL] {loc}: error evaluating positive[{tidx}]: {exc}")
                    continue
                if not matched:
                    errors.append(f"[SIGMA_TEST_FN] {loc}: positive[{tidx}] FAILED to match rule: {ev!r}")
                stats["pos_tests"] += 1

            for tidx, ev in enumerate(neg_events):
                try:
                    matched = evaluate_sigma_detection(det, ev)
                except Exception as exc:
                    errors.append(f"[SIGMA_EVAL] {loc}: error evaluating negative[{tidx}]: {exc}")
                    continue
                if matched:
                    errors.append(f"[SIGMA_TEST_FP] {loc}: negative[{tidx}] FALSE POSITIVE matched rule: {ev!r}")
                stats["neg_tests"] += 1

            clean_doc = {k: doc[k] for k in SIGMA_KEY_ORDER if k in doc}
            clean_yaml = _render_clean_sigma_yaml(clean_doc)
            records.append(
                SigmaRuleRecord(
                    rule_id=rid,
                    title=title,
                    bucket=bucket,
                    filename=fname,
                    src_path=ent.file_path,
                    feed_path=feed_path,
                    status=status,
                    level=level,
                    direction=direction,
                    dc_action=dc_act,
                    office_action=off_act,
                    entities=linked,
                    tags=[str(t) for t in (doc.get("tags") or [])],
                    description=desc,
                    date=str(doc.get("date", "")),
                    modified=str(doc.get("modified", "")),
                    references=refs,
                    clean_yaml=clean_yaml,
                    pos_count=len(pos_events),
                    neg_count=len(neg_events),
                    origin="curated",
                )
            )

    stats["rule_count"] = len(records)
    return records, errors, stats


def validate_sigma_rules(
    rules_dir: Path = RULES_SIGMA_DIR,
    valid_entity_ids: Set[str] | None = None,
) -> Tuple[List[SigmaRuleRecord], List[str], Dict[str, int]]:
    """Validate all Sigma rules under rules/sigma/ and replay their positive/negative fixtures."""
    records: List[SigmaRuleRecord] = []
    errors: List[str] = []
    stats = {"rule_count": 0, "pos_tests": 0, "neg_tests": 0}

    if not rules_dir.exists():
        return records, errors, stats

    seen_ids: Dict[str, str] = {}
    seen_titles: Dict[str, str] = {}

    for p in sorted(rules_dir.rglob("*.yml")):
        rel = str(p.relative_to(ROOT))
        rel_sub = p.relative_to(rules_dir)
        parts = rel_sub.parts
        if len(parts) != 3:
            errors.append(
                f"[SIGMA_BUCKET] {rel}: rule must live at rules/sigma/<group>/<subtype>/<rule>.yml "
                f"(allowed buckets: {sorted(SIGMA_ALLOWED_BUCKETS)})"
            )
            continue
        bucket = f"{parts[0]}/{parts[1]}"
        if bucket not in SIGMA_ALLOWED_BUCKETS:
            errors.append(
                f"[SIGMA_BUCKET] {rel}: bucket {bucket!r} is not allowed "
                f"(allowed: {sorted(SIGMA_ALLOWED_BUCKETS)})"
            )
            continue

        try:
            doc = yaml.load(p.read_text(encoding="utf-8"), Loader=yaml.CSafeLoader)
        except Exception as exc:
            errors.append(f"[SIGMA_PARSE] {rel}: {exc}")
            continue
        if not isinstance(doc, dict):
            errors.append(f"[SIGMA_SCHEMA] {rel}: root must be YAML mapping")
            continue

        # 1. Core Sigma required fields
        for req in ("title", "id", "status", "description", "references", "author", "date", "modified", "tags", "logsource", "detection", "falsepositives", "level"):
            if req not in doc or doc[req] in (None, "", []):
                errors.append(f"[SIGMA_SCHEMA] {rel}: missing required Sigma field '{req}'")

        rid = str(doc.get("id", "")).strip()
        try:
            uuid.UUID(rid)
        except Exception:
            errors.append(f"[SIGMA_SCHEMA] {rel}: 'id' must be a valid UUID, got {rid!r}")
        if rid in seen_ids:
            errors.append(f"[SIGMA_DUP] {rel}: duplicate rule id {rid!r} (also in {seen_ids[rid]})")
        seen_ids[rid] = rel

        title = str(doc.get("title", "")).strip()
        if title.lower() in seen_titles:
            errors.append(f"[SIGMA_DUP] {rel}: duplicate rule title {title!r} (also in {seen_titles[title.lower()]})")
        seen_titles[title.lower()] = rel

        status = str(doc.get("status", "")).strip().lower()
        if status not in VALID_SIGMA_STATUS:
            errors.append(f"[SIGMA_SCHEMA] {rel}: invalid status {status!r} (allowed: {sorted(VALID_SIGMA_STATUS)})")

        level = str(doc.get("level", "")).strip().lower()
        if level not in VALID_SIGMA_LEVELS:
            errors.append(f"[SIGMA_SCHEMA] {rel}: invalid level {level!r} (allowed: {sorted(VALID_SIGMA_LEVELS)})")

        desc = " ".join(str(doc.get("description", "")).split())
        if len(desc) < 25:
            errors.append(f"[SIGMA_SCHEMA] {rel}: description too short (<25 chars)")

        refs = [str(r) for r in (doc.get("references") or [])]
        if not refs or any(not r.startswith(("http://", "https://")) for r in refs):
            errors.append(f"[SIGMA_PROVENANCE] {rel}: references must contain valid http(s) primary URLs")

        # 2. Strict logsource <-> bucket match
        ls = doc.get("logsource") or {}
        if not isinstance(ls, dict) or ls not in SIGMA_ALLOWED_BUCKETS[bucket]:
            errors.append(
                f"[SIGMA_LOGSOURCE] {rel}: logsource {ls!r} does not match bucket {bucket!r} "
                f"(expected one of {SIGMA_ALLOWED_BUCKETS[bucket]})"
            )

        # 3. Validate detection fields & modifiers
        det = doc.get("detection") or {}
        if not isinstance(det, dict) or not str(det.get("condition", "")).strip():
            errors.append(f"[SIGMA_DETECTION] {rel}: detection must define a non-empty 'condition'")
        else:
            allowed_flds = SIGMA_ALLOWED_FIELDS[bucket]
            for sel_name, sel_val in det.items():
                if sel_name in ("condition", "timeframe"):
                    continue
                maps = sel_val if isinstance(sel_val, list) else [sel_val]
                for m in maps:
                    if not isinstance(m, dict):
                        errors.append(f"[SIGMA_DETECTION] {rel}: selection {sel_name!r} entries must be field mappings")
                        continue
                    for fexpr in m.keys():
                        fparts = str(fexpr).split("|")
                        fname, mods = fparts[0], fparts[1:]
                        if fname not in allowed_flds:
                            errors.append(
                                f"[SIGMA_FIELD] {rel}: field {fname!r} in {sel_name!r} is not in allowed standard fields "
                                f"for {bucket!r} ({sorted(allowed_flds)})"
                            )
                        for mod in mods:
                            if mod not in VALID_MODIFIERS:
                                errors.append(f"[SIGMA_MODIFIER] {rel}: unsupported modifier {mod!r} in {fexpr!r}")

        # 4. Validate x_delta policy & tests
        xd = doc.get("x_delta")
        if not isinstance(xd, dict):
            errors.append(f"[SIGMA_DELTA] {rel}: missing required 'x_delta' metadata/tests block")
            continue

        dc_act = str(xd.get("dc_action", "")).strip().lower()
        off_act = str(xd.get("office_action", "")).strip().lower()
        direction = str(xd.get("direction", "")).strip().lower()
        entities = [str(x).strip() for x in (xd.get("entities") or []) if str(x).strip()]

        if dc_act not in VALID_ACTIONS:
            errors.append(f"[SIGMA_POLICY] {rel}: invalid x_delta.dc_action {dc_act!r}")
        if off_act not in VALID_ACTIONS:
            errors.append(f"[SIGMA_POLICY] {rel}: invalid x_delta.office_action {off_act!r}")
        if direction not in VALID_DIRECTIONS:
            errors.append(f"[SIGMA_POLICY] {rel}: invalid x_delta.direction {direction!r}")
        if bucket.endswith("/process_creation") and direction != "host":
            errors.append(f"[SIGMA_POLICY] {rel}: process_creation rule must use direction='host', got {direction!r}")
        if bucket == "network/dns" and direction != "outbound":
            errors.append(f"[SIGMA_POLICY] {rel}: network/dns rule must use direction='outbound', got {direction!r}")
        if bucket == "network/http" and direction == "host":
            errors.append(f"[SIGMA_POLICY] {rel}: network/http rule cannot use direction='host'")

        if valid_entity_ids is not None:
            for eid in entities:
                if eid not in valid_entity_ids:
                    errors.append(f"[SIGMA_ENTITY] {rel}: x_delta.entities references unknown KB entity {eid!r}")

        tests = xd.get("tests") or {}
        pos_events = tests.get("positive") or []
        neg_events = tests.get("negative") or []
        if len(pos_events) < 2:
            errors.append(f"[SIGMA_TESTS] {rel}: must provide at least 2 positive test events in x_delta.tests.positive")
        if len(neg_events) < 2:
            errors.append(f"[SIGMA_TESTS] {rel}: must provide at least 2 negative test events in x_delta.tests.negative")

        # 5. Replay positive & negative events against the actual Sigma detection logic
        for idx, ev in enumerate(pos_events):
            try:
                matched = evaluate_sigma_detection(det, ev)
            except Exception as exc:
                errors.append(f"[SIGMA_EVAL] {rel}: error evaluating positive[{idx}]: {exc}")
                continue
            if not matched:
                errors.append(f"[SIGMA_TEST_FN] {rel}: positive[{idx}] FAILED to match rule: {ev!r}")
            stats["pos_tests"] += 1

        for idx, ev in enumerate(neg_events):
            try:
                matched = evaluate_sigma_detection(det, ev)
            except Exception as exc:
                errors.append(f"[SIGMA_EVAL] {rel}: error evaluating negative[{idx}]: {exc}")
                continue
            if matched:
                errors.append(f"[SIGMA_TEST_FP] {rel}: negative[{idx}] FALSE POSITIVE matched rule: {ev!r}")
            stats["neg_tests"] += 1

        clean_yaml = _render_clean_sigma_yaml(doc)
        feed_path = f"feeds/sigma/{bucket}/{p.name}"
        records.append(
            SigmaRuleRecord(
                rule_id=rid,
                title=title,
                bucket=bucket,
                filename=p.name,
                src_path=rel,
                feed_path=feed_path,
                status=status,
                level=level,
                direction=direction,
                dc_action=dc_act,
                office_action=off_act,
                entities=entities,
                tags=[str(t) for t in (doc.get("tags") or [])],
                description=desc,
                date=str(doc.get("date", "")),
                modified=str(doc.get("modified", "")),
                references=refs,
                clean_yaml=clean_yaml,
                pos_count=len(pos_events),
                neg_count=len(neg_events),
            )
        )

    stats["rule_count"] = len(records)
    return records, errors, stats


def run_benign_sigma_corpus_gate(
    sigma_rules: List[SigmaRuleRecord],
    corpus_path: Path = BENIGN_SIGMA_CORPUS_PATH,
) -> Tuple[List[str], Dict[str, int]]:
    """Gate 5B: Stress-test EVERY compiled & curated Sigma rule against the global benign enterprise corpus."""
    errors: List[str] = []
    stats = {"benign_events": 0, "evaluations": 0, "collisions": 0}
    if not corpus_path.exists():
        return errors, stats

    raw = yaml.load(corpus_path.read_text(encoding="utf-8"), Loader=yaml.CSafeLoader) or {}
    if not isinstance(raw, dict):
        errors.append(f"[SIGMA_CORPUS] {corpus_path}: root must be mapping of bucket -> event list")
        return errors, stats

    events_by_bucket: Dict[str, List[Dict[str, Any]]] = {}
    for bucket, evs in raw.items():
        if bucket not in SIGMA_ALLOWED_BUCKETS:
            errors.append(f"[SIGMA_CORPUS] unknown bucket {bucket!r} in {corpus_path.name}")
            continue
        if isinstance(evs, list):
            events_by_bucket[bucket] = evs
            stats["benign_events"] += len(evs)

    for sr in sigma_rules:
        evs = events_by_bucket.get(sr.bucket)
        if not evs:
            continue
        doc = yaml.load(sr.clean_yaml, Loader=yaml.CSafeLoader) or {}
        det = doc.get("detection") or {}
        for idx, ev in enumerate(evs):
            stats["evaluations"] += 1
            try:
                if evaluate_sigma_detection(det, ev):
                    stats["collisions"] += 1
                    desc = ev.get("desc", f"event[{idx}]")
                    errors.append(
                        f"[SIGMA_BENIGN_FP] {sr.feed_path} FALSE POSITIVE on benign corpus "
                        f"{sr.bucket}[{idx}] ({desc})"
                    )
            except Exception as exc:
                errors.append(f"[SIGMA_CORPUS_EVAL] {sr.feed_path} error on {sr.bucket}[{idx}]: {exc}")

    return errors, stats
