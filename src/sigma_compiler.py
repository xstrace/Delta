"""Auto-compiler for Category-Merged Tool & Service Sigma Rules from Delta KB.

Reads validated EntityProfiles from `kb/` (Single Source of Truth) and compiles
category-grouped, standard SigmaHQ-compatible YAML rules across Delta's 5
canonical logsource buckets:
  - linux/process_creation
  - windows/process_creation
  - macos/process_creation
  - network/dns
  - network/http

Every compiled rule uses a deterministic UUID v5 (stable across rebuilds),
pure standard Sigma field names, and is automatically verified against the
positive/negative fixtures of all contributing KB entities.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from typing import Any, Dict, List, Set, Tuple

import yaml

from .models import EntityProfile
from .sigma_validator import (
    SIGMA_KEY_ORDER,
    SigmaRuleRecord,
    evaluate_sigma_detection,
)

DELTA_SIGMA_NS = uuid.UUID("7f3b9a10-4c6e-5d2a-8b1f-3e9c5a7d2b01")

# Merged process-creation tactical groups: group_slug -> (title_label, categories, level, dc, off, attack_tags, fp_note)
PROC_GROUPS: Dict[str, Tuple[str, Tuple[str, ...], str, str, str, List[str], str]] = {
    "scanners": (
        "Reconnaissance and Vulnerability Scanners",
        ("scanner",),
        "high", "alert", "hunting",
        ["attack.discovery", "attack.t1046"],
        "Authorized security scanners or vulnerability management hosts; exclude approved scanner subnets or office SecOps laptops.",
    ),
    "exploits": (
        "Exploitation, PrivEsc and EDR Evasion Tools",
        ("exploit",),
        "critical", "alert", "alert",
        ["attack.privilege_escalation", "attack.defense_evasion", "attack.t1068"],
        "Authorized penetration testing or red-team exercises.",
    ),
    "credentials": (
        "Credential Dumping, Kerberos and ADCS Attack Tools",
        ("credential",),
        "critical", "alert", "alert",
        ["attack.credential_access", "attack.t1003"],
        "Authorized red-team assessments; investigate immediately in production environments.",
    ),
    "lateral": (
        "Lateral Movement and Remote Execution Toolkits",
        ("lateral",),
        "critical", "alert", "alert",
        ["attack.lateral_movement", "attack.t1021"],
        "Authorized administrative jump-hosts or red-team testing.",
    ),
    "c2_webshells": (
        "C2 Frameworks and WebShell Management Tooling",
        ("c2", "webshell"),
        "critical", "alert", "alert",
        ["attack.command_and_control", "attack.persistence", "attack.t1071", "attack.t1505.003"],
        "Authorized red-team infrastructure only.",
    ),
    "cloud_attack": (
        "Cloud, Entra ID and Kubernetes Attack Tools",
        ("cloud_attack",),
        "high", "alert", "hunting",
        ["attack.discovery", "attack.credential_access", "attack.t1526"],
        "Authorized cloud security auditing or CSPM tooling on dedicated security hosts.",
    ),
    "exfil_tools": (
        "Cloud Storage and SFTP Data Exfiltration Clients",
        ("exfil_tool",),
        "high", "alert", "hunting",
        ["attack.exfiltration", "attack.t1567"],
        "Legitimate backup/sync jobs or developer workstations using rclone, azcopy, ossutil, or WinSCP; baseline approved hosts.",
    ),
    "tunnels": (
        "Reverse Tunneling, Pivoting and Mesh VPN Clients",
        ("tunnel",),
        "high", "alert", "hunting",
        ["attack.command_and_control", "attack.t1572"],
        "Developers legitimately running ngrok, cloudflared, or Tailscale on office endpoints; alert strictly on production servers.",
    ),
    "rmm": (
        "Legitimate RMM Software Execution (BYO-RMM)",
        ("rmm",),
        "high", "alert", "hunting",
        ["attack.command_and_control", "attack.t1219"],
        "Corporate IT-approved remote support tools; filter out your organization's authorized RMM vendor.",
    ),
    "proxyware": (
        "Residential Proxyware and Bandwidth-Sharing Clients",
        ("proxyware",),
        "high", "alert", "hunting",
        ["attack.command_and_control", "attack.t1090"],
        "Unauthorized personal software on corporate workstations; highly anomalous on production servers.",
    ),
    "offensive_ai_agents": (
        "Offensive AI Pentesting Agents and Autonomous Bypass Flags",
        ("offensive_ai_agent",),
        "critical", "alert", "alert",
        ["attack.execution", "attack.reconnaissance", "attack.t1059"],
        "Authorized AppSec/red-team hosts or developer workstations intentionally running autonomous coding CLIs.",
    ),
}

DNS_GROUPS: Dict[str, Tuple[str, str, str, str, List[str], str]] = {
    "oast": (
        "Public OAST / Blind Vulnerability Callback Domains",
        "critical", "alert", "alert",
        ["attack.initial_access", "attack.exfiltration", "attack.t1190"],
        "Authorized AppSec DAST/pentest scanning infrastructure.",
    ),
    "tunnel": (
        "Reverse Tunneling and Mesh VPN Infrastructure Domains",
        "high", "alert", "hunting",
        ["attack.command_and_control", "attack.t1572"],
        "Developers using ngrok, Cloudflare Tunnels, or Tailscale on office networks; investigate strictly on production servers.",
    ),
    "rmm": (
        "Legitimate RMM Remote Access Domains (BYO-RMM)",
        "high", "alert", "hunting",
        ["attack.command_and_control", "attack.t1219"],
        "Organization-approved RMM vendors; exclude your IT-sanctioned tool domains.",
    ),
    "temp_drop": (
        "Anonymous Paste, Ephemeral Drop and Exfil Cloud Domains",
        "high", "alert", "hunting",
        ["attack.exfiltration", "attack.command_and_control", "attack.t1567.002"],
        "Developers sharing snippets on Pastebin or uploading temporary files from office endpoints; alert on production DC egress.",
    ),
    "exfil_webhook": (
        "Abused Webhook and Instant-Messaging Exfiltration Domains",
        "high", "alert", "hunting",
        ["attack.exfiltration", "attack.t1567"],
        "Legitimate ChatOps/alerting integrations (Discord, Telegram, Slack, DingTalk, Feishu) from approved servers.",
    ),
    "proxyware": (
        "Residential Proxyware Network Domains",
        "high", "alert", "hunting",
        ["attack.command_and_control", "attack.t1090"],
        "Personal bandwidth-sharing software on unmanaged workstations; investigate immediately on servers.",
    ),
    "free_ddns": (
        "Abused Free Dynamic DNS (DDNS) Provider Domains",
        "medium", "alert", "hunting",
        ["attack.command_and_control", "attack.t1568"],
        "Legitimate homelab or partner services hosted on free DDNS domains; prioritize production server egress.",
    ),
    "wildcard_dns": (
        "IP-Encoding Wildcard DNS Services (Rebinding / SSRF)",
        "low", "hunting", "hunting",
        ["attack.initial_access", "attack.t1190"],
        "Developers testing local Kubernetes/ingress setups using nip.io or sslip.io.",
    ),
    "risky_tld": (
        "High-Abuse Risky Top-Level Domains (Context Enrichment)",
        "low", "hunting", "hunting",
        ["attack.command_and_control", "attack.t1583.001"],
        "Legitimate websites registered on low-cost TLDs; use for hunting and risk correlation rather than standalone blocking.",
    ),
    "offensive_ai_agent": (
        "Offensive AI Agent Control and Telemetry Domains",
        "critical", "alert", "alert",
        ["attack.command_and_control", "attack.reconnaissance", "attack.t1071.004"],
        "Authorized AppSec servers running PentAGI or ZeroSecurity.",
    ),
}

HTTP_GROUPS: Dict[str, Tuple[str, str, str, str, str, str, List[str], str]] = {
    # cat -> (title_label, logsource_cat, direction, level, dc, off, tags, fp_note)
    "scanner": (
        "Web Vulnerability Scanners and Reconnaissance Probes (HTTP)",
        "webserver", "all", "medium", "hunting", "hunting",
        ["attack.reconnaissance", "attack.t1595.002"],
        "Routine Internet background scanning on public WAF/ingress; escalate to alert when initiated from internal hosts.",
    ),
    "exploit": (
        "Automated Web Exploitation and Brute-Force Tools (HTTP)",
        "webserver", "all", "high", "alert", "hunting",
        ["attack.initial_access", "attack.credential_access", "attack.t1190"],
        "External automated exploitation attempts; correlate with HTTP status codes and escalate internal/outbound hits immediately.",
    ),
    "offensive_ai_agent": (
        "Offensive AI Pentesting Agent HTTP Fingerprints and Probes",
        "webserver", "all", "critical", "alert", "alert",
        ["attack.reconnaissance", "attack.initial_access", "attack.t1595.002"],
        "Authorized AI-assisted security assessments from approved ranges.",
    ),
    "tunnel": (
        "Reverse Tunnel Client HTTP User-Agents",
        "proxy", "outbound", "high", "alert", "hunting",
        ["attack.command_and_control", "attack.t1572"],
        "Developers legitimately running cloudflared or VS Code Dev Tunnels on office networks.",
    ),
    "oast": (
        "Outbound HTTP Callbacks to OAST Platforms",
        "proxy", "outbound", "critical", "alert", "alert",
        ["attack.initial_access", "attack.exfiltration", "attack.t1190"],
        "Authorized AppSec scanning infrastructure.",
    ),
    "temp_drop": (
        "Outbound HTTP Staging or Exfiltration via Temp Drop Services",
        "proxy", "outbound", "high", "alert", "hunting",
        ["attack.exfiltration", "attack.t1567.002"],
        "Office users accessing paste or temporary file-sharing sites; alert strictly on production DC egress.",
    ),
    "exfil_webhook": (
        "Outbound HTTP Exfiltration via Messaging Webhooks",
        "proxy", "outbound", "high", "alert", "hunting",
        ["attack.exfiltration", "attack.t1567"],
        "Approved ChatOps notification webhooks from designated application servers.",
    ),
}

OS_META = {
    "linux": ("lnx", "Linux", "/", "linux/process_creation"),
    "windows": ("win", "Windows", "\\", "windows/process_creation"),
    "macos": ("macos", "macOS", "/", "macos/process_creation"),
}


def _render_yaml(doc: Dict[str, Any]) -> str:
    ordered: Dict[str, Any] = {}
    for k in SIGMA_KEY_ORDER:
        if k in doc:
            ordered[k] = doc[k]
    return yaml.safe_dump(ordered, sort_keys=False, allow_unicode=True, width=1000)


def _latest(dates: List[str]) -> str:
    clean = [d for d in dates if d]
    return max(clean) if clean else "2026-12-13"


def _earliest(dates: List[str]) -> str:
    clean = [d for d in dates if d]
    return min(clean) if clean else "2026-12-13"


def _platform_matches(plat_str: str, target_os: str) -> bool:
    tokens = {t.strip().lower() for t in (plat_str or "").split("|") if t.strip()}
    return target_os in tokens


def _make_record(
    slug: str,
    bucket: str,
    title: str,
    description: str,
    logsource: Dict[str, str],
    detection: Dict[str, Any],
    level: str,
    direction: str,
    dc_action: str,
    office_action: str,
    entities: List[str],
    tags: List[str],
    references: List[str],
    fp_note: str,
    date: str,
    modified: str,
    pos_count: int,
    neg_count: int,
) -> SigmaRuleRecord:
    rid = str(uuid.uuid5(DELTA_SIGMA_NS, f"{bucket}/{slug}"))
    filename = f"{slug}.yml"
    feed_path = f"feeds/sigma/{bucket}/{filename}"
    doc = {
        "title": title,
        "id": rid,
        "status": "test",
        "description": description,
        "references": references[:12],
        "author": "Delta Threat Intelligence (Auto-Compiled from kb/)",
        "date": date,
        "modified": modified,
        "tags": tags,
        "logsource": logsource,
        "detection": detection,
        "falsepositives": [fp_note],
        "level": level,
    }
    return SigmaRuleRecord(
        rule_id=rid,
        title=title,
        bucket=bucket,
        filename=filename,
        src_path="kb/ (auto-compiled)",
        feed_path=feed_path,
        status="test",
        level=level,
        direction=direction,
        dc_action=dc_action,
        office_action=office_action,
        entities=sorted(set(entities)),
        tags=tags,
        description=description,
        date=date,
        modified=modified,
        references=references[:12],
        clean_yaml=_render_yaml(doc),
        pos_count=pos_count,
        neg_count=neg_count,
        origin="compiled_kb",
    )


def compile_kb_sigma_rules(
    entities: List[EntityProfile],
) -> Tuple[List[SigmaRuleRecord], List[str], Dict[str, int]]:
    """Compile category-merged Sigma rules from kb/ and verify against entity fixtures."""
    records: List[SigmaRuleRecord] = []
    errors: List[str] = []
    stats = {"rule_count": 0, "pos_tests": 0, "neg_tests": 0}

    # ---------- 1. Process Creation (Linux / Windows / macOS) ----------
    for target_os, (os_short, os_label, sep, bucket) in OS_META.items():
        for gslug, (glabel, cats, level, dc, off, tags, fp_note) in PROC_GROUPS.items():
            exact_imgs: List[str] = []
            prefix_imgs: List[str] = []
            orig_exact: List[str] = []
            orig_prefix: List[str] = []
            cmd_tokens: List[str] = []
            contrib_ents: List[EntityProfile] = []
            refs: List[str] = ["https://github.com/xstrace/Delta"]
            seen_refs: Set[str] = set(refs)
            first_dates: List[str] = []
            mod_dates: List[str] = []

            for e in entities:
                if e.category not in cats:
                    continue
                matched_any = False
                for p in e.process_names:
                    if not _platform_matches(p.platform, target_os):
                        continue
                    matched_any = True
                    # Defensive guard: script files (.py/.sh/.pl/...) are executed by interpreters
                    # so kernel Image/exe is python/perl/bash, never the script path.
                    if p.value.rstrip("*").endswith((".py", ".sh", ".pl", ".rb", ".ps1", ".js", ".php", ".bat", ".cmd")):
                        cmd_tokens.append(p.value.rstrip("*"))
                    elif p.value.endswith("*"):
                        prefix_imgs.append(sep + p.value[:-1])
                        if target_os == "windows":
                            orig_prefix.append(p.value[:-1])
                    else:
                        exact_imgs.append(sep + p.value)
                        if target_os == "windows" and p.value.lower().endswith(".exe"):
                            orig_exact.append(p.value)
                    if p.source and p.source not in seen_refs:
                        seen_refs.add(p.source)
                        refs.append(p.source)
                    first_dates.append(p.first_seen or e.first_seen)
                    mod_dates.append(p.last_verified or e.last_verified)
                for c in e.cmdlines:
                    if not _platform_matches(c.platform, target_os):
                        continue
                    matched_any = True
                    cmd_tokens.append(c.value.strip("*"))
                    if c.source and c.source not in seen_refs:
                        seen_refs.add(c.source)
                        refs.append(c.source)
                    first_dates.append(c.first_seen or e.first_seen)
                    mod_dates.append(c.last_verified or e.last_verified)
                if matched_any:
                    contrib_ents.append(e)

            exact_imgs = sorted(set(exact_imgs))
            prefix_imgs = sorted(set(prefix_imgs))
            orig_exact = sorted(set(orig_exact))
            orig_prefix = sorted(set(orig_prefix))
            cmd_tokens = sorted(set(cmd_tokens))
            if not (exact_imgs or prefix_imgs or cmd_tokens):
                continue

            det: Dict[str, Any] = {}
            cond_parts: List[str] = []
            if exact_imgs:
                det["selection_image_exact"] = {"Image|endswith": exact_imgs}
                cond_parts.append("selection_image_exact")
            if prefix_imgs:
                det["selection_image_prefix"] = {"Image|contains": prefix_imgs}
                cond_parts.append("selection_image_prefix")
            if orig_exact:
                det["selection_orig_filename"] = {"OriginalFileName": orig_exact}
                cond_parts.append("selection_orig_filename")
            if orig_prefix:
                det["selection_orig_prefix"] = {"OriginalFileName|startswith": orig_prefix}
                cond_parts.append("selection_orig_prefix")
            if cmd_tokens:
                det["selection_cmdline"] = {"CommandLine|contains": cmd_tokens}
                cond_parts.append("selection_cmdline")
            det["condition"] = " or ".join(cond_parts)

            # Verify against negative fixtures of contributing entities for this OS
            pos_c = 0
            neg_c = 0
            for e in contrib_ents:
                for pval in e.positive_process_names:
                    # Only test positive path matching this OS separator
                    is_win_path = ("\\" in pval) or pval.lower().endswith(".exe")
                    if target_os == "windows" and not is_win_path:
                        continue
                    if target_os != "windows" and is_win_path:
                        continue
                    # Only assert if this entity actually has a matching process_name on this OS
                    if not any(_platform_matches(p.platform, target_os) for p in e.process_names):
                        continue
                    img_ev = pval if sep in pval else (sep + pval)
                    pos_c += 1
                    stats["pos_tests"] += 1
                    if not evaluate_sigma_detection(det, {"Image": img_ev, "CommandLine": ""}):
                        # Only report if the positive fixture matches one of the OS patterns
                        if any(
                            (p.value.endswith("*") and pval.replace("\\", "/").rsplit("/", 1)[-1].lower().startswith(p.value[:-1].lower()))
                            or pval.replace("\\", "/").rsplit("/", 1)[-1].lower() == p.value.lower()
                            for p in e.process_names if _platform_matches(p.platform, target_os)
                        ):
                            errors.append(f"[SIGMA_COMPILED_FN] {bucket}/proc_creation_{os_short}_hacktool_{gslug}.yml missed positive proc {pval!r}")
                for nval in e.negative_process_names:
                    img_ev = nval if sep in nval else (sep + nval)
                    neg_c += 1
                    stats["neg_tests"] += 1
                    if evaluate_sigma_detection(det, {"Image": img_ev, "CommandLine": ""}):
                        errors.append(f"[SIGMA_COMPILED_FP] {bucket}/proc_creation_{os_short}_hacktool_{gslug}.yml false-positive on negative proc {nval!r}")
                for cval in e.negative_cmdlines:
                    neg_c += 1
                    stats["neg_tests"] += 1
                    if evaluate_sigma_detection(det, {"Image": "", "CommandLine": cval}):
                        errors.append(f"[SIGMA_COMPILED_FP] {bucket}/proc_creation_{os_short}_hacktool_{gslug}.yml false-positive on negative cmdline {cval!r}")

            ent_ids = [e.id for e in contrib_ents]
            desc = (
                f"Auto-compiled from Delta KB ({len(contrib_ents)} entities, "
                f"{len(exact_imgs) + len(prefix_imgs)} process names, {len(cmd_tokens)} cmdline signatures): "
                f"detects {glabel.lower()} execution on {os_label}."
            )
            records.append(
                _make_record(
                    slug=f"proc_creation_{os_short}_hacktool_{gslug}",
                    bucket=bucket,
                    title=f"{glabel} Execution ({os_label})",
                    description=desc,
                    logsource={"category": "process_creation", "product": target_os},
                    detection=det,
                    level=level,
                    direction="host",
                    dc_action=dc,
                    office_action=off,
                    entities=ent_ids,
                    tags=tags,
                    references=refs,
                    fp_note=fp_note,
                    date=_earliest(first_dates),
                    modified=_latest(mod_dates),
                    pos_count=pos_c,
                    neg_count=neg_c,
                )
            )

    # ---------- 2. Network DNS (Merged by Domain Category) ----------
    for cat, (glabel, level, dc, off, tags, fp_note) in DNS_GROUPS.items():
        exact_doms: List[str] = []
        sub_doms: List[str] = []
        contrib_ents: List[EntityProfile] = []
        refs: List[str] = ["https://github.com/xstrace/Delta"]
        seen_refs: Set[str] = set(refs)
        first_dates: List[str] = []
        mod_dates: List[str] = []

        for e in entities:
            if e.category != cat or not e.domains:
                continue
            contrib_ents.append(e)
            for d in e.domains:
                if d.value.startswith("*."):
                    sub_doms.append(d.value[1:])  # ".oast.pro" enforces DNS dot-boundary
                else:
                    exact_doms.append(d.value)
                if d.source and d.source not in seen_refs:
                    seen_refs.add(d.source)
                    refs.append(d.source)
                first_dates.append(d.first_seen or e.first_seen)
                mod_dates.append(d.last_verified or e.last_verified)

        exact_doms = sorted(set(exact_doms))
        sub_doms = sorted(set(sub_doms))
        if not (exact_doms or sub_doms):
            continue

        det = {}
        cond_parts = []
        if exact_doms:
            det["selection_exact"] = {"query": exact_doms}
            cond_parts.append("selection_exact")
        if sub_doms:
            det["selection_subdomains"] = {"query|endswith": sub_doms}
            cond_parts.append("selection_subdomains")
        det["condition"] = " or ".join(cond_parts)

        pos_c = 0
        neg_c = 0
        for e in contrib_ents:
            for dval in e.positive_domains:
                pos_c += 1
                stats["pos_tests"] += 1
                if not evaluate_sigma_detection(det, {"query": dval}):
                    errors.append(f"[SIGMA_COMPILED_FN] network/dns/net_dns_{cat}_domains.yml missed positive domain {dval!r}")
            for dval in e.negative_domains:
                neg_c += 1
                stats["neg_tests"] += 1
                if evaluate_sigma_detection(det, {"query": dval}):
                    errors.append(f"[SIGMA_COMPILED_FP] network/dns/net_dns_{cat}_domains.yml false-positive on negative domain {dval!r}")

        extra_note = " For the 446 live-fingerprinted self-hosted OAST domains, see feeds/domain/oast_selfhosted.csv." if cat == "oast" else ""
        desc = (
            f"Auto-compiled from Delta KB ({len(contrib_ents)} entities, "
            f"{len(exact_doms) + len(sub_doms)} verified domains): "
            f"detects outbound DNS queries to {glabel.lower()}.{extra_note}"
        )
        records.append(
            _make_record(
                slug=f"net_dns_{cat}_domains",
                bucket="network/dns",
                title=f"{glabel} (DNS)",
                description=desc,
                logsource={"category": "dns"},
                detection=det,
                level=level,
                direction="outbound",
                dc_action=dc,
                office_action=off,
                entities=[e.id for e in contrib_ents],
                tags=tags,
                references=refs,
                fp_note=fp_note,
                date=_earliest(first_dates),
                modified=_latest(mod_dates),
                pos_count=pos_c,
                neg_count=neg_c,
            )
        )

    # ---------- 3. Network HTTP (Merged UA + URL by Category) ----------
    for cat, (glabel, ls_cat, direction, level, dc, off, tags, fp_note) in HTTP_GROUPS.items():
        ua_exact_or_wc: List[str] = []
        ua_prefix: List[str] = []
        ua_contains: List[str] = []
        url_contains: List[str] = []
        url_wildcard: List[str] = []
        contrib_ents: List[EntityProfile] = []
        refs: List[str] = ["https://github.com/xstrace/Delta"]
        seen_refs: Set[str] = set(refs)
        first_dates: List[str] = []
        mod_dates: List[str] = []

        for e in entities:
            if e.category != cat:
                continue
            if not (e.user_agents or e.urls):
                continue
            contrib_ents.append(e)
            for u in e.user_agents:
                v = u.value
                core = v.strip("*")
                if "*" in core:
                    ua_exact_or_wc.append(v)
                elif v.startswith("*") and v.endswith("*"):
                    ua_contains.append(core)
                elif v.endswith("*"):
                    ua_prefix.append(v[:-1])
                else:
                    ua_exact_or_wc.append(v)
                if u.source and u.source not in seen_refs:
                    seen_refs.add(u.source)
                    refs.append(u.source)
                first_dates.append(u.first_seen or e.first_seen)
                mod_dates.append(u.last_verified or e.last_verified)
            for u in e.urls:
                v = u.value
                if v.startswith("*/*") and v.endswith("*") and "*" not in v[3:-1]:
                    url_contains.append(v[3:-1])
                elif v.startswith("*/") and "*" not in v[2:].rstrip("*"):
                    url_contains.append("/" + v[2:].rstrip("*"))
                elif "*" in v.rstrip("*"):
                    # Internal wildcard (e.g. api.telegram.org/bot*/sendMessage* or */nikto-test-*.html)
                    url_wildcard.append(v if v.startswith("*") else ("*" + v))
                else:
                    url_contains.append(v.rstrip("*"))
                if u.source and u.source not in seen_refs:
                    seen_refs.add(u.source)
                    refs.append(u.source)
                first_dates.append(u.first_seen or e.first_seen)
                mod_dates.append(u.last_verified or e.last_verified)

        ua_exact_or_wc = sorted(set(ua_exact_or_wc))
        ua_prefix = sorted(set(ua_prefix))
        ua_contains = sorted(set(ua_contains))
        url_contains = sorted(set(url_contains))
        url_wildcard = sorted(set(url_wildcard))
        if not (ua_exact_or_wc or ua_prefix or ua_contains or url_contains or url_wildcard):
            continue

        det = {}
        cond_parts = []
        if ua_prefix:
            det["selection_ua_prefix"] = {"c-useragent|startswith": ua_prefix}
            cond_parts.append("selection_ua_prefix")
        if ua_exact_or_wc:
            det["selection_ua_exact"] = {"c-useragent": ua_exact_or_wc}
            cond_parts.append("selection_ua_exact")
        if ua_contains:
            det["selection_ua_contains"] = {"c-useragent|contains": ua_contains}
            cond_parts.append("selection_ua_contains")
        if url_contains:
            det["selection_uri_contains"] = {"cs-uri|contains": url_contains}
            cond_parts.append("selection_uri_contains")
        if url_wildcard:
            det["selection_uri_wildcard"] = {"cs-uri": url_wildcard}
            cond_parts.append("selection_uri_wildcard")
        det["condition"] = " or ".join(cond_parts)

        pos_c = 0
        neg_c = 0
        for e in contrib_ents:
            for v in e.positive_ua:
                pos_c += 1
                stats["pos_tests"] += 1
                if not evaluate_sigma_detection(det, {"c-useragent": v, "cs-uri": ""}):
                    errors.append(f"[SIGMA_COMPILED_FN] network/http/net_http_{cat}_indicators.yml missed positive UA {v!r}")
            for v in e.negative_ua:
                neg_c += 1
                stats["neg_tests"] += 1
                if evaluate_sigma_detection(det, {"c-useragent": v, "cs-uri": ""}):
                    errors.append(f"[SIGMA_COMPILED_FP] network/http/net_http_{cat}_indicators.yml false-positive on negative UA {v!r}")
            for v in e.positive_urls:
                pos_c += 1
                stats["pos_tests"] += 1
                if not evaluate_sigma_detection(det, {"c-useragent": "", "cs-uri": v}):
                    errors.append(f"[SIGMA_COMPILED_FN] network/http/net_http_{cat}_indicators.yml missed positive URL {v!r}")
            for v in e.negative_urls:
                neg_c += 1
                stats["neg_tests"] += 1
                if evaluate_sigma_detection(det, {"c-useragent": "", "cs-uri": v}):
                    errors.append(f"[SIGMA_COMPILED_FP] network/http/net_http_{cat}_indicators.yml false-positive on negative URL {v!r}")

        ua_total = len(ua_exact_or_wc) + len(ua_prefix) + len(ua_contains)
        url_total = len(url_contains) + len(url_wildcard)
        desc = (
            f"Auto-compiled from Delta KB ({len(contrib_ents)} entities, "
            f"{ua_total} User-Agent + {url_total} URL signatures): "
            f"detects {glabel.lower()}."
        )
        records.append(
            _make_record(
                slug=f"net_http_{cat}_indicators",
                bucket="network/http",
                title=f"{glabel}",
                description=desc,
                logsource={"category": ls_cat},
                detection=det,
                level=level,
                direction=direction,
                dc_action=dc,
                office_action=off,
                entities=[e.id for e in contrib_ents],
                tags=tags,
                references=refs,
                fp_note=fp_note,
                date=_earliest(first_dates),
                modified=_latest(mod_dates),
                pos_count=pos_c,
                neg_count=neg_c,
            )
        )

    stats["rule_count"] = len(records)
    return records, errors, stats
