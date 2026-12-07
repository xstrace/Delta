# Authoritative Data Sources for Linux Hacktools

Tool collection is automated and reproducible via [collect_catalog.py](../scripts/collect_catalog.py), which pulls raw machine-readable datasets directly from 6 public sources, deduplicates by GitHub repository URL and canonical tool name, and ranks tools into `P0`–`P3` tiers by multi-source consensus.

| Source | Raw Endpoint | Coverage |
| :--- | :--- | :--- |
| **MITRE ATT&CK Enterprise STIX** | `mitre-attack/attack-stix-data` (`enterprise-attack.json`) | Linux-platform `tool` and `malware` objects with ATT&CK IDs |
| **BlackArch Linux** | `BlackArch/blackarch-site` (`data/tools`) | ~1,870+ Linux offensive packages across 20 intrusion/recon/tunnel/backdoor groups |
| **Kali Linux** | `kalilinux/packages/kali-meta` (`debian/control`) | Official offensive metapackages (`kali-tools-top10`, `post-exploitation`, `passwords`, `web`, `vulnerability`, etc.) |
| **Awesome-Redteam** | `Threekiii/Awesome-Redteam` (`README.md`) | Domestic & international red-team tools (`behinder`, `godzilla`, `fscan`, `nuclei`, `xray`, `suo5`, `stowaway`, `frp`, `nps`, etc.) |
| **Red-Teaming-Toolkit** | `infosecn1nja/Red-Teaming-Toolkit` (`README.md`) | Curated C2, tunneling, credential access, evasion, and post-exploitation tools |
| **Awesome-Pentest** | `enaqx/awesome-pentest` (`README.md`) | Classic pentesting scanners, exploit frameworks, and web/network utilities |

## Generated Artifacts

- `research/linux_hacktools_catalog.csv` — Full deduplicated master catalog (sorted by priority tier and cross-source count).
- `research/linux_hacktools_priority.csv` — High-signal `P0` + `P1` work queue (multi-source consensus, Kali Top 10, MITRE ATT&CK Linux software, or Kali post-exploitation).

Re-run at any time to refresh while preserving completed rule mappings:

```bash
python3 scripts/collect_catalog.py
```
