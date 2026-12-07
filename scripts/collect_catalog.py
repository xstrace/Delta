#!/usr/bin/env python3
"""Automated multi-source collector for the Delta Linux hacktools catalog.

Fetches raw, machine-readable security tool catalogs from authoritative public
sources, deduplicates entries across sources, scores priority by multi-source
consensus, and generates both the full catalog and a high-priority rule queue.

Sources:
  1. MITRE ATT&CK Enterprise STIX (attack-stix-data)
  2. BlackArch Linux official tool database (BlackArch/blackarch-site)
  3. Kali Linux official metapackages (kali-meta debian/control)
  4. Threekiii/Awesome-Redteam (domestic + international red team tools)
  5. infosecn1nja/Red-Teaming-Toolkit
  6. enaqx/awesome-pentest
"""

from __future__ import annotations

import csv
import json
import os
import re
import sys
import urllib.request
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
RESEARCH_DIR = ROOT / "research" / "catalogs" / "hacktools"
FULL_CATALOG_CSV = RESEARCH_DIR / "linux_hacktools_full.csv"
PRIORITY_CATALOG_CSV = RESEARCH_DIR / "linux_hacktools_priority.csv"

USER_AGENT = "Delta-Sigma-Catalog-Collector/1.0"

URLS = {
    "mitre_stix": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
    "blackarch": "https://raw.githubusercontent.com/BlackArch/blackarch-site/master/data/tools",
    "kali_meta": "https://gitlab.com/kalilinux/packages/kali-meta/-/raw/kali/master/debian/control",
    "awesome_redteam_cn": "https://raw.githubusercontent.com/Threekiii/Awesome-Redteam/master/README.md",
    "red_teaming_toolkit": "https://raw.githubusercontent.com/infosecn1nja/Red-Teaming-Toolkit/master/README.md",
    "awesome_pentest": "https://raw.githubusercontent.com/enaqx/awesome-pentest/master/README.md",
}

BLACKARCH_ALLOWED_GROUPS = {
    "blackarch-anti-forensic",
    "blackarch-automation",
    "blackarch-backdoor",
    "blackarch-cracker",
    "blackarch-database",
    "blackarch-dos",
    "blackarch-exploitation",
    "blackarch-fingerprint",
    "blackarch-fuzzer",
    "blackarch-keylogger",
    "blackarch-malware",
    "blackarch-networking",
    "blackarch-proxy",
    "blackarch-recon",
    "blackarch-scanner",
    "blackarch-sniffer",
    "blackarch-social",
    "blackarch-spoof",
    "blackarch-tunnel",
    "blackarch-webapp",
}

BLACKARCH_CORE_POSTEX_GROUPS = {
    "blackarch-backdoor",
    "blackarch-tunnel",
    "blackarch-proxy",
    "blackarch-keylogger",
    "blackarch-anti-forensic",
    "blackarch-malware",
}

KALI_ALLOWED_METAS = {
    "kali-tools-top10",
    "kali-tools-information-gathering",
    "kali-tools-vulnerability",
    "kali-tools-web",
    "kali-tools-database",
    "kali-tools-passwords",
    "kali-tools-exploitation",
    "kali-tools-post-exploitation",
    "kali-tools-sniffing-spoofing",
    "kali-tools-social-engineering",
    "kali-tools-fuzzing",
}

# Packages in kali-meta that are metapackages, runtimes, or generic OS dependencies rather than hacktools
KALI_SKIP_PACKAGES = {
    "kali-linux-core",
    "kali-linux-default",
    "kali-linux-headless",
    "kali-tools-top10",
    "kali-tools-information-gathering",
    "kali-tools-vulnerability",
    "kali-tools-web",
    "kali-tools-database",
    "kali-tools-passwords",
    "kali-tools-exploitation",
    "kali-tools-post-exploitation",
    "kali-tools-sniffing-spoofing",
    "kali-tools-social-engineering",
    "kali-tools-fuzzing",
    "kali-tools-windows-resources",
    "default-mysql-client",
    "mariadb-client",
    "postgresql-client",
    "sqlite3",
    "sqlitebrowser",
    "python3",
    "python3-pip",
    "ruby",
    "golang",
    "perl",
    "git",
    "curl",
    "wget",
    "firefox-esr",
    "chromium",
    "seclists",
    "wordlists",
    "payloadsallthethings",
    "webshells",
    "exploitdb",
    "exploitdb-bin-sploits",
    "exploitdb-papers",
    "windows-binaries",
    "windows-privesc-check",
    "powersploit",
    "nishang",
    "mimikatz",
    "sbd",
    "exe2hexbat",
    "shellter",
    "veil",
    "hyperion",
    "backdoor-factory",
    "bdfproxy",
    "maltego",
    "burpsuite",
    "zaproxy",
    "wireshark",
    "tshark",
    "tcpdump",
    "openssh-client",
    "openssh-server",
    "ftp",
    "telnet",
    "whois",
    "dnsutils",
    "net-tools",
    "iputils-ping",
    "traceroute",
    "vim",
    "tmux",
    "screen",
    "jq",
}

# Canonical name alias mapping to unify packaging differences across catalogs
NAME_ALIASES = {
    "metasploit-framework": "metasploit",
    "metasploit framework": "metasploit",
    "impacket-scripts": "impacket",
    "python3-impacket": "impacket",
    "python-impacket": "impacket",
    "thc-hydra": "hydra",
    "hydra-gtk": "hydra",
    "johntheripper": "john",
    "john-the-ripper": "john",
    "peass-ng": "linpeas",
    "peass": "linpeas",
    "crackmapexec": "netexec",
    "nxc": "netexec",
    "proxychains4": "proxychains-ng",
    "proxychains": "proxychains-ng",
    "frpc": "frp",
    "frps": "frp",
    "frp (frpc/frps)": "frp",
    "nps (npc)": "nps",
    "npc": "nps",
    "gs-netcat": "gsocket",
    "gsocket (gs-netcat)": "gsocket",
    "lse": "linux-smart-enumeration",
    "lse (linux-smart-enumeration)": "linux-smart-enumeration",
    "les": "linux-exploit-suggester",
    "neo-regeorg": "neo-regeorg",
    "regeorg": "regeorg",
    "weevely3": "weevely",
    "mythic (poseidon)": "mythic",
    "netexec (crackmapexec)": "netexec",
    "gobuster": "gobuster",
    "nuclei": "nuclei",
    "nmap": "nmap",
    "masscan": "masscan",
    "sqlmap": "sqlmap",
    "hashcat": "hashcat",
    "responder": "responder",
    "behinder": "behinder",
    "冰蝎": "behinder",
    "godzilla": "godzilla",
    "哥斯拉": "godzilla",
    "antsword": "antsword",
    "蚁剑": "antsword",
    "fscan": "fscan",
    "chisel": "chisel",
    "ligolo-ng": "ligolo-ng",
    "stowaway": "stowaway",
    "suo5": "suo5",
    "sliver": "sliver",
    "havoc": "havoc",
    "pspy": "pspy",
    "lazagne": "lazagne",
    "rclone": "rclone",
    "gost": "gost",
    "cdk": "cdk",
    "ffuf": "ffuf",
    "feroxbuster": "feroxbuster",
    "rustscan": "rustscan",
    "naabu": "naabu",
    "httpx": "httpx",
    "subfinder": "subfinder",
    "amass": "amass",
    "nikto": "nikto",
    "dirsearch": "dirsearch",
    "dirb": "dirb",
    "wfuzz": "wfuzz",
    "wpscan": "wpscan",
    "medusa": "medusa",
    "ncrack": "ncrack",
    "patator": "patator",
    "bettercap": "bettercap",
    "ettercap": "ettercap",
    "ettercap-text-only": "ettercap",
    "ettercap-graphical": "ettercap",
    "mitm6": "mitm6",
    "evil-winrm": "evil-winrm",
    "bloodhound": "bloodhound",
    "bloodhound.py": "bloodhound-python",
    "kerbrute": "kerbrute",
    "certipy": "certipy",
    "certipy-ad": "certipy",
    "coercer": "coercer",
    "petitpotam": "petitpotam",
    "dnscat2": "dnscat2",
    "iodine": "iodine",
    "ptunnel-ng": "ptunnel-ng",
    "sshuttle": "sshuttle",
    "socat": "socat",
    "netcat-traditional": "netcat",
    "netcat-openbsd": "netcat",
    "ncat": "nmap",
    "pupy": "pupy",
    "merlin": "merlin",
    "empire": "empire",
    "powershell-empire": "empire",
    "cobalt strike": "cobalt-strike",
    "cobaltstrike": "cobalt-strike",
    "xray": "xray",
    "afrog": "afrog",
    "kscan": "kscan",
    "goby": "goby",
    "vscan": "vscan",
    "ladon": "ladon",
    "venom": "venom",
    "ew": "earthworm",
    "earthworm": "earthworm",
    "trufflehog": "trufflehog",
    "gitleaks": "gitleaks",
}

# Heuristic patterns to filter out Windows-only tooling from general awesome lists
WINDOWS_ONLY_NAME_RE = re.compile(
    r"^(sharp|rubeus|seatbelt|winpeas|power|invoke-|mimikatz|safetykatz|nanodump|pypykatz-win|"
    r"certify|ghostpack|spoolsample|juicypotato|sweetpotato|godpotato|printspoofer|roguepotato|"
    r"badpotato|efspotato|whisker|standin|klist|adcs|donut|scarecrow|freeze|amber|sRDI|"
    r"inlineexecute|bof|cobaltstrike-bof|cna-|aggressor|beaconobject|edrsilencer|kill-edr)",
    re.IGNORECASE,
)
WINDOWS_ONLY_DESC_RE = re.compile(
    r"\b(windows[- ]only|active directory.*c#|\.net assembly|beacon object file|\bbof\b|"
    r"cobalt strike.*script|aggressor script|powershell script|c# implementation|lsass dump|"
    r"amsi bypass|etw patch|uac bypass|win32|ntdll|pe loader|dll sideload|meterpreter.*windows|"
    r"仅支持\s*windows|免杀.*exe|cs\s*插件|cobalt\s*strike\s*插件)\b",
    re.IGNORECASE,
)

# Non-tool links often present in awesome lists
SKIP_DOMAINS = {
    "twitter.com",
    "x.com",
    "youtube.com",
    "youtu.be",
    "medium.com",
    "reddit.com",
    "wikipedia.org",
    "en.wikipedia.org",
    "book.hacktricks.xyz",
    "book.hacktricks.wiki",
    "owasp.org",
    "nist.gov",
    "cve.mitre.org",
    "nvd.nist.gov",
    "exploit-db.com",
    "hackthebox.com",
    "tryhackme.com",
    "portswigger.net",
    "shodan.io",
    "censys.io",
    "fofa.info",
    "zoomeye.org",
    "virustotal.com",
    "t.me",
    "discord.gg",
    "gitbook.io",
    "readthedocs.io",
    "slideshare.net",
    "speakerdeck.com",
    "amazon.com",
    "oreilly.com",
    "nostarch.com",
    "sans.org",
    "defcon.org",
    "blackhat.com",
    "badgen.net",
    "shields.io",
    "img.shields.io",
}

SKIP_REPO_PATTERNS = re.compile(
    r"(awesome-|cheatsheet|cheat-sheet|handbook|wiki|notes|blog|books|papers|payloads|"
    r"wordlists|seclists|interview|roadmap|ctf-|writeup|learning|tutorial|course|"
    r"methodology|checklist|mindmap|resources|awesome_|tips|guide|awesome$)",
    re.IGNORECASE,
)


@dataclass
class ToolRecord:
    canonical_name: str
    display_name: str
    categories: Dict[str, int] = field(default_factory=lambda: defaultdict(int))
    raw_groups: Set[str] = field(default_factory=set)
    sources: Set[str] = field(default_factory=set)
    urls: Set[str] = field(default_factory=set)
    github_repo: str = ""
    mitre_id: str = ""
    kali_top10: bool = False
    kali_postex: bool = False
    blackarch_core_postex: bool = False
    descriptions: List[str] = field(default_factory=list)
    rule_status: str = "todo"
    rule_path: str = ""
    notes: str = ""


def fetch_text(url: str, timeout: int = 45) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def normalize_github_repo(url: str) -> str:
    if not url:
        return ""
    m = re.match(r"https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", url.strip())
    if not m:
        return ""
    owner, repo = m.group(1), m.group(2)
    if repo.endswith(".git"):
        repo = repo[:-4]
    if owner.lower() in {"topics", "search", "orgs", "features", "sponsors", "about"}:
        return ""
    return f"https://github.com/{owner.lower()}/{repo.lower()}"


def canonicalize_name(name: str) -> str:
    s = name.strip().lower()
    s = re.sub(r"[\u200b\ufeff`*_]", "", s)
    s = re.sub(r"\s+", " ", s).strip()
    if s in NAME_ALIASES:
        return NAME_ALIASES[s]
    s_clean = re.sub(r"^(python3?-|ruby-|perl-|golang-)", "", s)
    s_clean = re.sub(r"(-git|-bin|-linux|-cli|\.py|\.sh|\.rb|\.pl|\.go)$", "", s_clean)
    s_clean = s_clean.replace("_", "-").replace(" ", "-")
    s_clean = re.sub(r"-+", "-", s_clean).strip("-")
    return NAME_ALIASES.get(s_clean, s_clean)


def map_category(raw_tag: str) -> str:
    t = raw_tag.lower()
    if re.search(r"tunnel|proxy|内网穿透|pivot", t):
        return "Tunneling & Proxy"
    if re.search(r"command and control|\bc2\b|\brat\b|remote access", t):
        return "C2 & RAT"
    if re.search(r"backdoor|webshell|malware|implant", t):
        return "Webshell & Backdoor"
    if re.search(r"credential|password|cracker|凭证|爆破|brute", t):
        return "Credential Access"
    if re.search(r"persist|权限维持|keylogger", t):
        return "Persistence"
    if re.search(r"privilege|权限提升|post-exploitation|post exploitation|后渗透|situational awareness", t):
        return "Privilege Escalation & Post-Ex"
    if re.search(r"exfil", t):
        return "Data Exfiltration"
    if re.search(r"cloud|container|云|docker|kubernetes", t):
        return "Cloud & Container"
    if re.search(r"evasion|anti-forensic|规避|bypass", t):
        return "Defense Evasion"
    if re.search(r"lateral|sniffer|spoof", t):
        return "Lateral Movement & Network"
    if re.search(r"webapp|\bweb\b|sql|xss|ssrf|fuzzer|\bfuzz", t):
        return "Web & App Exploitation"
    if re.search(r"scanner|recon|information-gathering|fingerprint|信息收集|discovery|vulnerability|network", t):
        return "Recon & Scanning"
    if re.search(r"exploit|漏洞利用|payload|database|\bdos\b|social", t):
        return "Exploitation"
    return "General Offensive"


def is_windows_only(name: str, desc: str) -> bool:
    if WINDOWS_ONLY_NAME_RE.search(name):
        return True
    if desc and WINDOWS_ONLY_DESC_RE.search(desc):
        if "linux" not in desc.lower() and "cross-platform" not in desc.lower() and "unix" not in desc.lower():
            return True
    return False


class CatalogMerger:
    def __init__(self) -> None:
        self.by_name: Dict[str, ToolRecord] = {}
        self.repo_to_name: Dict[str, str] = {}

    def add(
        self,
        name: str,
        source: str,
        category: str,
        url: str = "",
        description: str = "",
        raw_group: str = "",
        mitre_id: str = "",
        kali_top10: bool = False,
        kali_postex: bool = False,
        blackarch_core_postex: bool = False,
    ) -> None:
        cname = canonicalize_name(name)
        if not cname or len(cname) < 2 or len(cname) > 64:
            return
        gh_repo = normalize_github_repo(url)
        if gh_repo and SKIP_REPO_PATTERNS.search(gh_repo.split("/")[-1]):
            return

        # Unify by GitHub repository URL first, then canonical name
        target_key = None
        if gh_repo and gh_repo in self.repo_to_name:
            target_key = self.repo_to_name[gh_repo]
        elif cname in self.by_name:
            target_key = cname

        if target_key is None:
            rec = ToolRecord(canonical_name=cname, display_name=name.strip())
            self.by_name[cname] = rec
            target_key = cname
        else:
            rec = self.by_name[target_key]

        if gh_repo:
            if not rec.github_repo:
                rec.github_repo = gh_repo
            self.repo_to_name[gh_repo] = target_key

        rec.sources.add(source)
        if category:
            rec.categories[category] += 1
        if raw_group:
            rec.raw_groups.add(raw_group)
        if url:
            rec.urls.add(url.strip())
        if mitre_id and not rec.mitre_id:
            rec.mitre_id = mitre_id
        if kali_top10:
            rec.kali_top10 = True
        if kali_postex:
            rec.kali_postex = True
        if blackarch_core_postex:
            rec.blackarch_core_postex = True
        if description:
            clean_desc = re.sub(r"\s+", " ", description).strip()
            if clean_desc and clean_desc not in rec.descriptions:
                rec.descriptions.append(clean_desc)


def collect_mitre_stix(merger: CatalogMerger) -> int:
    print("[*] Fetching MITRE ATT&CK Enterprise STIX...", flush=True)
    data = json.loads(fetch_text(URLS["mitre_stix"], timeout=90))
    count = 0
    for obj in data.get("objects", []):
        if obj.get("type") not in {"tool", "malware"}:
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        platforms = [p.lower() for p in obj.get("x_mitre_platforms", [])]
        if "linux" not in platforms:
            continue
        name = obj.get("name", "").strip()
        if not name:
            continue
        desc = (obj.get("description") or "").split("\n")[0][:240]
        mitre_id = ""
        ref_url = ""
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                mitre_id = ref.get("external_id", "")
                if not ref_url:
                    ref_url = ref.get("url", "")
            elif "github.com" in (ref.get("url") or ""):
                ref_url = ref["url"]
        cat = "C2 & RAT" if obj.get("type") == "malware" else "General Offensive"
        # Refine category from description keywords
        dlow = desc.lower()
        if any(k in dlow for k in ("tunnel", "proxy", "socks")):
            cat = "Tunneling & Proxy"
        elif any(k in dlow for k in ("credential", "password", "dump")):
            cat = "Credential Access"
        elif any(k in dlow for k in ("backdoor", "rootkit", "webshell")):
            cat = "Webshell & Backdoor"
        elif any(k in dlow for k in ("scan", "enumerat", "recon")):
            cat = "Recon & Scanning"
        elif any(k in dlow for k in ("exfil", "cloud storage")):
            cat = "Data Exfiltration"

        merger.add(
            name=name,
            source="MITRE ATT&CK",
            category=cat,
            url=ref_url,
            description=desc,
            raw_group=f"mitre-{obj.get('type')}",
            mitre_id=mitre_id,
        )
        count += 1
    print(f"    -> Collected {count} Linux software entries from MITRE ATT&CK")
    return count


def collect_blackarch(merger: CatalogMerger) -> int:
    print("[*] Fetching BlackArch tools database...", flush=True)
    text = fetch_text(URLS["blackarch"])
    count = 0
    for line in text.splitlines():
        parts = line.split("|")
        if len(parts) < 5:
            continue
        name, _ver, desc, groups_str, url = [p.strip() for p in parts[:5]]
        groups = set(groups_str.split())
        if "blackarch-windows" in groups and not (groups & (BLACKARCH_ALLOWED_GROUPS - {"blackarch-exploitation"})):
            continue
        matched = groups & BLACKARCH_ALLOWED_GROUPS
        if not matched:
            continue
        if is_windows_only(name, desc):
            continue
        is_core_postex = bool(groups & BLACKARCH_CORE_POSTEX_GROUPS)
        primary_group = sorted(matched)[0]
        merger.add(
            name=name,
            source="BlackArch",
            category=map_category(primary_group),
            url=url,
            description=desc[:240],
            raw_group=" ".join(sorted(matched)),
            blackarch_core_postex=is_core_postex,
        )
        count += 1
    print(f"    -> Collected {count} Linux offensive tools from BlackArch")
    return count


def collect_kali(merger: CatalogMerger) -> int:
    print("[*] Fetching Kali Linux kali-meta package index...", flush=True)
    text = fetch_text(URLS["kali_meta"])
    blocks = text.split("\n\n")
    count = 0
    for block in blocks:
        m_pkg = re.search(r"^Package:\s*(\S+)", block, re.M)
        if not m_pkg:
            continue
        meta_name = m_pkg.group(1).strip()
        if meta_name not in KALI_ALLOWED_METAS:
            continue
        # Extract Depends and Recommends fields (handling multi-line continuations)
        pkg_names: List[str] = []
        for field_name in ("Depends", "Recommends"):
            m_field = re.search(rf"^{field_name}:(.*?)(?=^\S+:|\Z)", block, re.M | re.S)
            if not m_field:
                continue
            raw_val = m_field.group(1)
            for item in raw_val.split(","):
                item = item.strip()
                # Handle alternatives `a | b`
                for alt in item.split("|"):
                    tok = re.split(r"[\s(\[]", alt.strip())[0]
                    if not tok or tok.startswith("${") or tok in KALI_SKIP_PACKAGES:
                        continue
                    if tok.startswith("kali-"):
                        continue
                    pkg_names.append(tok)

        for pkg in set(pkg_names):
            if is_windows_only(pkg, ""):
                continue
            merger.add(
                name=pkg,
                source="Kali Linux",
                category=map_category(meta_name),
                url=f"https://www.kali.org/tools/{pkg}/",
                raw_group=meta_name,
                kali_top10=(meta_name == "kali-tools-top10"),
                kali_postex=(meta_name == "kali-tools-post-exploitation"),
            )
            count += 1
    print(f"    -> Collected {count} package-category entries from Kali Linux")
    return count


def collect_markdown_awesome(
    merger: CatalogMerger,
    source_name: str,
    url: str,
    allowed_section_keywords: Tuple[str, ...],
    blocked_section_keywords: Tuple[str, ...],
) -> int:
    print(f"[*] Fetching {source_name}...", flush=True)
    text = fetch_text(url)
    h2 = ""
    h3 = ""
    count = 0
    md_link_re = re.compile(r"\[([^\]]{2,80})\]\((https?://[^\s)]+)\)")
    bare_url_re = re.compile(r"(https?://[^\s|)>]+)")

    for line in text.splitlines():
        s = line.strip()
        if s.startswith("## ") and not s.startswith("### "):
            h2 = s[3:].strip()
            h3 = ""
            continue
        if s.startswith("### "):
            h3 = s[4:].strip()
            continue
        if not (s.startswith("-") or s.startswith("*") or s.startswith("|")):
            continue
        if s.startswith("|---") or s.lower().startswith("|name|"):
            continue

        sec = f"{h2} > {h3}".lower()
        if any(b in sec for b in blocked_section_keywords):
            continue
        if allowed_section_keywords and not any(a in sec for a in allowed_section_keywords):
            continue

        link_text = ""
        link_url = ""
        after = ""

        # Format 1: Markdown table |Name|Description|URL|
        if s.startswith("|"):
            cols = [c.strip() for c in s.strip("|").split("|")]
            if len(cols) >= 3:
                m_u = bare_url_re.search(cols[2])
                if m_u:
                    link_text = re.sub(r"[`*_]", "", cols[0]).strip()
                    after = cols[1].strip()
                    link_url = m_u.group(1).strip()
        # Format 2: Markdown link [Name](URL) - desc
        if not link_url:
            m = md_link_re.search(s)
            if m:
                link_text, link_url = m.group(1).strip(), m.group(2).strip()
                after = s[m.end():].strip()
                after = re.sub(r"^[\s\-–—:|]+", "", after)
                after = re.sub(r"\|.*$", "", after).strip()
        # Format 3: Bullet `- Name: https://...` or `- https://...`
        if not link_url:
            m_b = bare_url_re.search(s)
            if m_b:
                link_url = m_b.group(1).strip()
                before = s[:m_b.start()].lstrip("-* ").strip().rstrip(":：- ")
                after = s[m_b.end():].strip().lstrip(" -–—:|")
                link_text = before

        if not link_url:
            continue
        if any(dom in link_url.lower() for dom in SKIP_DOMAINS):
            continue

        gh_repo = normalize_github_repo(link_url)
        if not gh_repo and not any(
            h in link_url.lower()
            for h in (
                "gitlab.com",
                "nmap.org",
                "sqlmap.org",
                "hashcat.net",
                "openwall.com",
                "metasploit.com",
                "ngrok.com",
                "cobaltstrike.com",
                "bruteratel.com",
                "sliver.sh",
            )
        ):
            continue

        tool_name = link_text
        if not tool_name or (gh_repo and (len(tool_name) > 35 or re.search(r"[\u4e00-\u9fff]", tool_name))):
            tool_name = gh_repo.split("/")[-1] if gh_repo else link_text

        if is_windows_only(tool_name, after):
            continue

        merger.add(
            name=tool_name,
            source=source_name,
            category=map_category(sec),
            url=gh_repo or link_url,
            description=after[:240],
            raw_group=f"{h2}/{h3}".strip("/"),
        )
        count += 1
    print(f"    -> Collected {count} tool entries from {source_name}")
    return count


def load_existing_tracking(csv_path: Path) -> Dict[str, Tuple[str, str, str]]:
    """Preserve existing manual rule_status, rule_path, and notes."""
    existing: Dict[str, Tuple[str, str, str]] = {}
    if not csv_path.exists():
        return existing
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            cname = canonicalize_name(row.get("tool_name", ""))
            status = (row.get("rule_status") or "").strip()
            rpath = (row.get("rule_path") or "").strip()
            notes = (row.get("notes") or "").strip()
            if cname and (status == "done" or rpath):
                existing[cname] = (status or "done", rpath, notes)
    return existing


def compute_priority(rec: ToolRecord) -> str:
    sc = len(rec.sources)
    if sc >= 3 or rec.kali_top10 or ("MITRE ATT&CK" in rec.sources and sc >= 2):
        return "P0"
    if sc == 2 or "MITRE ATT&CK" in rec.sources or rec.kali_postex:
        return "P1"
    if "Kali Linux" in rec.sources or rec.blackarch_core_postex or any(
        s in rec.sources for s in ("Awesome-Redteam", "Red-Teaming-Toolkit")
    ):
        return "P2"
    return "P3"


def pick_primary_url(rec: ToolRecord) -> str:
    if rec.github_repo:
        return rec.github_repo
    for u in sorted(rec.urls):
        if "kali.org/tools/" not in u:
            return u
    return sorted(rec.urls)[0] if rec.urls else ""


def pick_primary_category(rec: ToolRecord) -> str:
    if not rec.categories:
        return "General Offensive"
    specific = {k: v for k, v in rec.categories.items() if k != "General Offensive"}
    pool = specific or rec.categories
    priority_order = {
        "Tunneling & Proxy": 0,
        "C2 & RAT": 1,
        "Webshell & Backdoor": 2,
        "Credential Access": 3,
        "Persistence": 4,
        "Privilege Escalation & Post-Ex": 5,
        "Data Exfiltration": 6,
        "Cloud & Container": 7,
        "Defense Evasion": 8,
        "Lateral Movement & Network": 9,
        "Recon & Scanning": 10,
        "Web & App Exploitation": 11,
        "Exploitation": 12,
        "General Offensive": 13,
    }
    return min(pool.keys(), key=lambda c: (-pool[c], priority_order.get(c, 99)))


def write_catalogs(merger: CatalogMerger, existing_tracking: Dict[str, Tuple[str, str, str]]) -> None:
    RESEARCH_DIR.mkdir(parents=True, exist_ok=True)
    tier_rank = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}

    rows = []
    for cname, rec in merger.by_name.items():
        if cname in existing_tracking:
            rec.rule_status, rec.rule_path, rec.notes = existing_tracking[cname]
        tier = compute_priority(rec)
        desc = rec.descriptions[0] if rec.descriptions else ""
        rows.append(
            {
                "priority_tier": tier,
                "source_count": len(rec.sources),
                "tool_name": rec.canonical_name,
                "category": pick_primary_category(rec),
                "sources": "; ".join(sorted(rec.sources)),
                "mitre_id": rec.mitre_id,
                "repo_or_ref": pick_primary_url(rec),
                "description": desc,
                "rule_status": rec.rule_status,
                "rule_path": rec.rule_path,
                "notes": rec.notes,
            }
        )

    rows.sort(key=lambda r: (tier_rank[r["priority_tier"]], -r["source_count"], r["tool_name"]))

    fieldnames = [
        "priority_tier",
        "source_count",
        "tool_name",
        "category",
        "sources",
        "mitre_id",
        "repo_or_ref",
        "description",
        "rule_status",
        "rule_path",
        "notes",
    ]

    with FULL_CATALOG_CSV.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    priority_rows = [r for r in rows if r["priority_tier"] in {"P0", "P1"}]
    with PRIORITY_CATALOG_CSV.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(priority_rows)

    tier_counts = defaultdict(int)
    for r in rows:
        tier_counts[r["priority_tier"]] += 1

    print("\n=== Collection Summary ===")
    print(f"Total deduplicated tools : {len(rows)}")
    for t in ("P0", "P1", "P2", "P3"):
        print(f"  {t}: {tier_counts[t]}")
    print(f"Full catalog written     : {FULL_CATALOG_CSV}")
    print(f"P0/P1 priority queue     : {PRIORITY_CATALOG_CSV} ({len(priority_rows)} tools)")


def main() -> int:
    existing = load_existing_tracking(FULL_CATALOG_CSV)
    merger = CatalogMerger()

    collect_mitre_stix(merger)
    collect_blackarch(merger)
    collect_kali(merger)

    collect_markdown_awesome(
        merger,
        source_name="Awesome-Redteam",
        url=URLS["awesome_redteam_cn"],
        allowed_section_keywords=(
            "信息收集",
            "reconnaissance",
            "漏洞利用",
            "vulnerability exploits",
            "渗透测试",
            "penetration testing",
            "内网渗透",
            "red teaming and offensive security",
            "云原生",
            "cloud native",
            "云服务",
            "cloud services",
        ),
        blocked_section_keywords=(
            "防御性安全",
            "blue teaming",
            "开源导航",
            "项目导航",
            "目录",
            "域渗透",
            "active directory",
            "漏洞环境",
            "提高生产力",
            "社会工程学",
            "移动端",
            "mobile",
            "开源资源",
        ),
    )

    collect_markdown_awesome(
        merger,
        source_name="Red-Teaming-Toolkit",
        url=URLS["red_teaming_toolkit"],
        allowed_section_keywords=(
            "reconnaissance",
            "initial access",
            "command and control",
            "situational awareness",
            "credential dumping",
            "privilege escalation",
            "defense evasion",
            "persistence",
            "lateral movement",
            "exfiltration",
            "cloud",
        ),
        blocked_section_keywords=(
            "table of contents",
            "phishing",
            "watering hole",
            "domain situational",
            "reporting",
            "threat intelligence",
            "devops",
            "license",
        ),
    )

    collect_markdown_awesome(
        merger,
        source_name="Awesome-Pentest",
        url=URLS["awesome_pentest"],
        allowed_section_keywords=(
            "network",
            "web",
            "exploit",
            "vulnerability",
            "scanner",
            "password",
            "brute",
            "post",
            "proxy",
            "tunnel",
            "recon",
            "osint",
            "shell",
            "linux",
            "docker",
            "cloud",
        ),
        blocked_section_keywords=(
            "books",
            "podcasts",
            "blogs",
            "courses",
            "ctf",
            "conferences",
            "operating systems",
            "windows",
            "android",
            "ios",
            "hardware",
            "wireless",
            "radio",
            "social",
            "cheat",
            "resources",
            "awesome",
        ),
    )

    write_catalogs(merger, existing)
    return 0


if __name__ == "__main__":
    sys.exit(main())
