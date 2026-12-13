# Delta — Open Threat Knowledge Base & Detection Intelligence

> **Live Web Explorer**: **https://xstrace.github.io/Delta/** (Interactive KB browser, Coverage Matrix, Live Zero-Regex Matcher & CSV/JSON/TXT exporter)
>
> **High-signal, primary-source-verified, zero-noise threat knowledge base & detection feeds** compiled from entity YAML profiles (`kb/`) and live-fingerprinted collectors (`src/collectors/`) into flat, zero-regex CSV feeds (`feeds/`) and a static interactive web explorer (`docs/`).
>
> **Core Rule — Strict Primary Provenance**: Every curated indicator MUST be backed by verifiable primary evidence enforced by `src/validator.py` — exact code file + line number (`#Lxx`) + verbatim quote for open-source tools, or exact official vendor documentation / LOLDrivers / primary analyst article. Entities without low-FP static IOCs (`kb_only`) are tracked in `kb/` with explicit `no_ioc_reason` and upstream references without polluting `feeds/*.csv`.

## Repository Layout

```text
Delta/
├── kb/                      # Single Source of Truth: 1 entity = 1 YAML profile (335 entities: 291 has_iocs + 44 kb_only)
│   ├── scanners/            # 49 recon, AD/ADWS, port/web/vuln & ransomware-abused GUI scanners (nmap, fscan, tscanplus, soaphound, sharpview, pingcastle, netscan, advanced_ip_scanner...)
│   ├── exploits/            # 41 exploit, PrivEsc, non-BYOVD EDR evasion & BYOVD profiles (edrsilencer, defendnot, kdu, pchunter, gmer, system_informer, sharpsuccessor, Potato family, 14 BYOVD .sys...)
│   ├── credentials/         # 17 credential dumping, LSASS bypass & Kerberos/ADCS tools (mimikatz, rubeus, sharpdpapi, procdump, handlekatz, dumpert, safetykatz, webbrowserpassview...)
│   ├── lateral/             # 10 lateral movement & PsExec-alternative suites (impacket + victim-side wmiexec/smbexec cmdlines, netexec, psexec, paexec, remcom, csexec, sharpwmi, sharpsqltools...)
│   ├── c2/                  # 10 C2 frameworks (cobalt_strike, sliver, havoc, mythic, brute_ratel, adaptix_c2, viper, poshc2, covenant, empire)
│   ├── webshells/           # 10 webshell & HTTP tunnel operators (behinder, godzilla, antsword, china_chopper, suo5, neo_regeorg, weevely, jmg...)
│   ├── cloud_attack/        # 8 cloud, Entra ID & Kubernetes attack tools (cdk, peirates, pacu, aadinternals, roadtools, mailsniper, scoutsuite, kubehound)
│   ├── exfil_tools/         # 13 cloud/object-storage & SFTP exfiltration clients (rclone, megacmd/megasync, winscp, filezilla, azcopy, s5cmd, s3cmd, s3browser, cyberduck, gdrive, ossutil, coscli, obsutil)
│   ├── offensive_ai_agents/ # 30 autonomous offensive AI pentest frameworks, offensive MCP servers & bypass-mode agents (ARTEX, HexStrike, CyberStrikeAI, Strix, Shannon, RedAmon, PentestAgent, MCP-Kali-Server, Cairn, T3MP3ST...)
│   ├── oast/                # 17 live-DNS public & commercial OAST platforms
│   ├── tunnels/             # 33 reverse-tunneling, proxy & mesh-VPN clients (ngrok, cloudflared, code-tunnel, plink, powercat, 3proxy, proxychains, frp, stowaway, gost, earthworm, zerotier, easytier...)
│   ├── rmm/                 # 36 legitimate BYO-RMM tools with domains + host process names (AnyDesk, TeamViewer, ScreenConnect, GoTo Resolve, Level, AnyViewer, DWService, RayLink, UU Remote, Sunlogin, ToDesk...)
│   ├── temp_drops/          # 28 anonymous paste, ephemeral drops & ransomware exfil cloud hosts (Pastebin, Catbox, Gofile, Mega, Backblaze B2, Wasabi, Dropbox API, WeTransfer, transfer.zip...)
│   ├── exfil_webhooks/      # 9 supply-chain / stealer exfiltration webhook & catcher services (Discord, Telegram, Slack, Webhook.site...)
│   ├── proxyware/           # 4 residential-proxy bandwidth-sharing networks (Honeygain, EarnApp, PacketStream, Pawns)
│   ├── free_ddns/           # 12 PSL/official-verified abused free-subdomain & free-DDNS registrars (it.com, us.kg, duckdns, No-IP, 3322...)
│   ├── wildcard_dns/        # 5 IP-encoding / loopback wildcard DNS services (sslip.io, nip.io, traefik.me...)
│   ├── risky_tlds/          # 3 IANA/Spamhaus-verified high-abuse TLD sets (25 TLDs, tag_only; excludes .top/.xyz/.icu)
│   ├── excluded_tools.csv   # Audit log of excluded tool indicator types
│   └── excluded_domains.csv # Audit log of audited dead/parked/hijacked/high-FP domains
├── src/                     # Validation, live fingerprinting & compilation engine (zero heavy dependencies)
│   ├── allowlists/          # 14,323 benign UAs + 49,913 Tranco domains + 2,002 OS binaries + 60 admin/dev cmdlines
│   ├── collectors/          # Live-verified dynamic collectors (oast_selfhosted.py via SOA/HTTP fingerprinting)
│   ├── models.py            # Unified 14-column schema & zero-regex wildcard matchers across 6 indicator types
│   ├── validator.py         # Quality, PSL/TLD, OS-platform, zero-FP & strict primary-provenance gates
│   ├── build.py             # Validates kb/ and compiles feeds/, feeds/all.csv, and docs/data.js
│   ├── doh.py               # Zero-dependency DNS-over-HTTPS (DoH) resolver (zero plaintext UDP/53 queries)
│   ├── verify_dns.py        # DoH-only domain health & parking auditor with multi-day strike cooldown
│   └── eval_coverage.py     # Attacker-perspective kill-chain replay, DFIR blind tests & rename-fragility audit
├── tests/scenarios/         # Real-world end-to-end attack chains & 2025 DFIR Report blind-test benchmarks
├── docs/                    # Zero-workflow analyst workbench (ATT&CK/LOLBAS-style tree + dossier, GitHub Pages ready)
│   ├── index.html           # Taxonomy tree, entity dossiers, primary-source quotes, Splunk/KQL generator, ATT&CK matrix & batch log triage
│   ├── data.js              # Auto-compiled deterministic data bundle (generated by src/build.py)
│   └── .nojekyll            # Serves static files directly without Jekyll processing
└── feeds/                   # Auto-compiled standard UTF-8 CSV outputs (do not edit manually)
    ├── all.csv              # MASTER ROLLUP across all 6 indicator types (1,171 indicators, severity-sorted)
    ├── manifest.csv         # Feed index, row counts, update mode, SHA256
    ├── useragent/           # scanners.csv, exploits.csv, offensive_ai_agents.csv, tunnel_tools.csv, all.csv (64)
    ├── domain/              # oast.csv, oast_selfhosted.csv (446), tunnels.csv, rmm.csv, temp_drops.csv, proxyware.csv, free_ddns.csv, risky_tlds.csv, exfil_webhooks.csv, wildcard_dns.csv, offensive_ai_agents.csv, all.csv (661)
    ├── url/                 # scanners.csv, oast.csv, temp_drops.csv, exfil_webhooks.csv, all.csv (34)
    ├── process/             # scanners.csv, exploits.csv, credentials.csv, lateral.csv, c2.csv, cloud_tools.csv, exfil_tools.csv, rmm.csv, tunnels.csv, proxyware.csv, offensive_ai_agents.csv, all.csv (310)
    ├── cmdline/             # credentials.csv, lateral.csv, scanners.csv, exploits.csv, exfil_tools.csv, cloud_tools.csv, tunnels.csv, webshells.csv, offensive_ai_agents.csv, all.csv (88)
    └── driver/              # byovd.csv, all.csv (14 Windows .sys BYOVD EDR-killer drivers)
```

## Unified CSV Schema (14 Columns — Multi-Type, OS-Aware, Self-Describing)

```csv
indicator,indicator_type,category,entity,platform,severity,confidence,dc_action,office_action,description,evidence_type,source,first_seen,last_verified
```

- **`indicator_type`**: `useragent` | `domain` | `url` | `process_name` | `cmdline` | `driver_name`.
- **`platform`**: `any` (network indicators) or pipe-delimited OS scope (`windows`, `linux`, `macos`, `linux|macos`, `windows|linux|macos`).
- **`severity`**: `critical` | `high` | `medium` | `low` | `info` (`all.csv` sorted `critical → info`).
- **`dc_action` / `office_action`**: `block_candidate` | `alert_inbound` | `alert_outbound` | `alert_host` | `hunt` | `tag_only`.
- **`description`**: Concise single-line SOC alert summary explaining what the tool/infrastructure is and its security impact.
- **`evidence_type`**: `source_code` | `official_docs` | `research_article`.

## Usage & Update Workflow

See **[WORKFLOW.md](WORKFLOW.md)** for the manual update SOP (adding KB entities, refreshing collectors, DNS health audit, FP triage, and YAML templates).

```bash
python3 src/build.py                      # Validate kb/ and rebuild feeds/ + feeds/all.csv + docs/data.js
python3 src/build.py --check              # Verify feeds/ and docs/data.js match kb/ byte-for-byte
python3 src/verify_dns.py                 # Live DNS NS/A/wildcard/IANA-TLD & domain-parking audit
python3 src/collectors/oast_selfhosted.py # Refresh live-fingerprinted self-hosted OAST fleet (then re-run build.py)
```

---

*Previous v1 Sigma/Transpiler work is permanently archived on branch `archive/v1-sigma-transpiler` (tag `v1-archive`).*
