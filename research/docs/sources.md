# Authoritative Data Sources for Linux Hacktools

This document tracks both **integrated automated sources** and **high-value backlog sources** for continuous research.

## 1. Integrated Automated Sources (`scripts/collect_catalog.py`)

| Source | Value | Raw Endpoint / Access | Strengths & Limitations |
| :--- | :---: | :--- | :--- |
| **MITRE ATT&CK STIX** | High | `mitre-attack/attack-stix-data` (`enterprise-attack.json`) | Grounded in real-world intrusion reports; clean Linux platform tags; slower to add niche/domestic tools. |
| **BlackArch Linux** | High | `BlackArch/blackarch-site` (`data/tools`, pipe-delimited) | Broadest machine-readable Linux offensive tool index (~2,870 total, ~1,870 Linux offensive); omits tools already in Arch `core/extra` (e.g., `nmap`, `sqlmap`, `hydra`, `socat`). |
| **Kali Linux (`kali-meta`)** | High | `kalilinux/packages/kali-meta` (`debian/control`) | Curated mainstream tools & `kali-tools-top10` signal; covers core tools BlackArch skips; package names occasionally differ from upstream repo names. |
| **Threekiii/Awesome-Redteam** | High | `Threekiii/Awesome-Redteam` (`README.md`) | Best coverage of domestic & APAC red-team tools (`fscan`, `behinder`, `godzilla`, `suo5`, `stowaway`, `nps`, `xray`, `afrog`, `cdk`). |
| **infosecn1nja/Red-Teaming-Toolkit** | Medium-High | `infosecn1nja/Red-Teaming-Toolkit` (`README.md`) | Strong Western red-team C2, tunneling, and post-exploitation coverage. |
| **enaqx/awesome-pentest** | Medium | `enaqx/awesome-pentest` (`README.md`) | Strong classic scanner/web/network tool baseline for cross-source consensus scoring. |
| **GTFOBins** | High | `GTFOBins/GTFOBins.github.io` tarball (`scripts/collect_gtfobins.py`) | Extracts all ~458 Unix binaries with abuse capability tags (`shell`, `reverse-shell`, `upload`, `privilege-escalation`, `library-load`). |
| **Elastic / Splunk / Falco / Azure Sentinel / SigmaHQ Emerging Threats / RevShellGen** | High | GitHub API / raw rule metadata cross-check | Cross-validated 133 real-world Linux techniques in `research/techniques/` across App RCE, Reverse Shell, PrivEsc, and Data Exfiltration. |

## 2. High-Value Backlog Sources (Planned for Future Integration)

| Source | Value | Access Method | Why It Matters |
| :--- | :---: | :--- | :--- |
| **The C2 Matrix** | High | Web / CSV (`thec2matrix.com`) | Dedicated matrix of C2 frameworks filtered by Linux implant support and transport protocols. |
| **Malpedia (Fraunhofer FKIE)** | High | Public API / web (`malpedia.fraunhofer.de`) | Tracks real-world Linux ELF backdoors, rootkits, and implants beyond public pentest distros. |
| **GitHub Topic & Star Miner** | Medium-High | `gh api search/repositories` | Discovers newly trending Linux offensive/pivoting tools before Kali/BlackArch package them. |
| **Arch Linux Official Repos** | Medium | Arch pkg API (`archlinux.org/packages/search/json/`) | Backfills mainstream CLI tools omitted by BlackArch (`nmap`, `socat`, `hashcat`, `john`, `rclone`, `proxychains-ng`). |
| **CISA / Vendor IR Advisories** | Medium-High | Periodic manual / RSS review | Captures newly abused dual-use utilities (e.g., `cloudflared`, `ngrok`, `rclone`, `gsocket`) in active intrusions. |

## 3. Refresh Command

Re-run at any time to pull upstream updates while preserving existing `rule_status`, `rule_path`, and `notes`:

```bash
python3 scripts/collect_catalog.py
```
