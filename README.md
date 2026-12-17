# Delta — Open Threat Knowledge Base & Detection Intelligence

> **Live Web Explorer**: **https://xstrace.github.io/Delta/** (Minimal 2-tab KB & Indicators tree explorer with CSV/TXT export)
>
> **High-signal, primary-source-verified, zero-noise threat knowledge base & detection feeds** compiled from entity YAML profiles (`kb/`) and live-fingerprinted collectors (`src/collectors/`) into flat, zero-regex CSV feeds (`feeds/`) and a static interactive web explorer (`docs/`).
>
> **Core Rule — Strict Primary Provenance**: Every curated indicator MUST be backed by verifiable primary evidence enforced by `src/validator.py` — exact code file + line number (`#Lxx`) + verbatim quote for open-source tools, or exact official vendor documentation / LOLDrivers / primary analyst article. Entities without low-FP static IOCs (`kb_only`) are tracked in `kb/` with explicit `no_ioc_reason` and upstream references without polluting `feeds/*.csv`.

## Repository Layout

```text
Delta/
├── kb/                        # Single Source of Truth: ALL feeds/ (CSV + Sigma) compile from kb/ (358 entities)
│   ├── tools/                 # Offensive Tooling (9 categories, 188 entities)
│   │   ├── scanners/          # 49 recon, AD/ADWS, port/web/vuln & ransomware-abused GUI scanners
│   │   ├── exploits/          # 41 exploit, PrivEsc, non-BYOVD EDR evasion & 14 BYOVD .sys drivers
│   │   ├── credentials/       # 17 credential dumping, LSASS bypass & Kerberos/ADCS tools
│   │   ├── lateral/           # 10 lateral movement & PsExec-alternative suites
│   │   ├── c2/                # 10 C2 frameworks (cobalt_strike, sliver, havoc, mythic...)
│   │   ├── webshells/         # 10 webshell & HTTP tunnel operators (behinder, godzilla, antsword...)
│   │   ├── cloud_attack/      # 8 cloud, Entra ID & Kubernetes attack tools
│   │   ├── exfil_tools/       # 13 cloud/object-storage & SFTP exfiltration clients (rclone, winscp, azcopy, ossutil...)
│   │   └── offensive_ai_agents/ # 30 autonomous offensive AI pentest frameworks, offensive MCPs & bypass-mode agents
│   ├── services/              # Threat Infrastructure & Abused Services (9 categories, 147 entities)
│   │   ├── oast/              # 17 live-DNS public & commercial OAST platforms
│   │   ├── tunnels/           # 33 reverse-tunneling, proxy & mesh-VPN clients
│   │   ├── rmm/               # 36 legitimate BYO-RMM tools with domains + host process names
│   │   ├── temp_drops/        # 28 anonymous paste, ephemeral drops & ransomware exfil cloud hosts
│   │   ├── exfil_webhooks/    # 9 supply-chain / stealer exfiltration webhook & catcher services
│   │   ├── proxyware/         # 4 residential-proxy bandwidth-sharing networks
│   │   ├── free_ddns/         # 12 PSL/official-verified abused free-subdomain & free-DDNS registrars
│   │   ├── wildcard_dns/      # 5 IP-encoding / loopback wildcard DNS services
│   │   └── risky_tlds/        # 3 IANA/Spamhaus-verified high-abuse TLD sets (25 TLDs, hunting)
│   ├── techniques/            # Behavioral Post-Compromise Techniques (6 categories, 23 entities with embedded Sigma rules)
│   │   ├── ad_attacks/        # 8 Windows Active Directory attack profiles (DCSync, NTDS/LSASS, Kerberoast/AS-REP, RBCD/ShadowCred, ADCS ESC1/ESC4, PtH/Lateral, Tier-0/GPO/AdminSDHolder/DCShadow, EventLog Clear)
│   │   ├── reverse_shells/    # 4 Linux reverse shell & TTY upgrade technique profiles
│   │   ├── privesc/           # 3 Linux PrivEsc enumeration, GTFOBins sudo & tampering profiles
│   │   ├── container_escape/  # 2 Linux container escape profiles (runtime/socket/cgroup/nsenter + host disk mount/chroot)
│   │   ├── cmd_obfuscation/   # 3 Linux command-line obfuscation & in-memory encoded execution profiles (Python/Perl/PHP/Ruby/Node, base64/hex/rev pipes, IFS/glob/hex/brace)
│   │   └── agentic_behavior/  # 3 LLM/Agentic behavioral profiles (WebShell recon, heredoc/tmp scripts, LLM API egress)
│   ├── excluded_tools.csv     # Audit log of excluded tool indicator types
│   └── excluded_domains.csv   # Audit log of audited dead/parked/hijacked/high-FP domains
├── src/                       # Validation, live fingerprinting & compilation engine (zero heavy dependencies)
│   ├── allowlists/            # 14,323 benign UAs + 49,913 Tranco domains + 2,002 OS binaries + 61 cmdlines + 114 Sigma enterprise benign events
│   ├── collectors/            # Live-verified dynamic collectors (oast_selfhosted.py via SOA/HTTP fingerprinting)
│   ├── models.py              # Unified 15-column schema (direction + alert/hunting) & zero-regex wildcard matchers
│   ├── validator.py           # Quality, PSL/TLD, OS-platform, zero-FP & strict primary-provenance gates
│   ├── sigma_validator.py     # Gate 5 & 5B: validates kb/ sigma_rules across 7 buckets + TP/FP replay + global benign enterprise corpus
│   ├── sigma_compiler.py      # Auto-compiles category-merged tool & service Sigma rules directly from kb/
│   ├── build.py               # Validates kb/ and compiles ALL feeds/ (CSV + Sigma) and docs/data.js
│   ├── doh.py                 # Zero-dependency DNS-over-HTTPS (DoH) resolver (zero plaintext UDP/53 queries)
│   ├── verify_dns.py          # DoH-only domain health & parking auditor with multi-day strike cooldown
│   └── eval_coverage.py       # Attacker-perspective kill-chain replay, DFIR blind tests & rename-fragility audit
├── tests/scenarios/           # Real-world end-to-end attack chains & 2025 DFIR Report blind-test benchmarks
├── docs/                      # Minimal 2-tab static portal (KB tree + Indicators tree, GitHub Pages ready)
│   ├── index.html             # Clean light-first KB & Indicators tree explorer
│   ├── data.js                # Auto-compiled deterministic data bundle (cache-busted by src/build.py)
│   └── .nojekyll              # Serves static files directly without Jekyll processing
└── feeds/                   # Auto-compiled standard UTF-8 CSV outputs (do not edit manually)
    ├── all.csv              # MASTER ROLLUP across all 6 CSV indicator types (1,164 indicators, severity-sorted)
    ├── manifest.csv         # Feed index, row counts, update mode, SHA256
    ├── useragent/           # scanners.csv, exploits.csv, offensive_ai_agents.csv, tunnel_tools.csv, all.csv (67)
    ├── domain/              # oast.csv, oast_selfhosted.csv (446), tunnels.csv, rmm.csv, temp_drops.csv, proxyware.csv, free_ddns.csv, risky_tlds.csv, exfil_webhooks.csv, wildcard_dns.csv, offensive_ai_agents.csv, all.csv (662)
    ├── url/                 # scanners.csv, oast.csv, temp_drops.csv, exfil_webhooks.csv, offensive_ai_agents.csv, all.csv (36)
    ├── process/             # scanners.csv, exploits.csv, credentials.csv, lateral.csv, c2.csv, cloud_tools.csv, exfil_tools.csv, rmm.csv, tunnels.csv, proxyware.csv, offensive_ai_agents.csv, all.csv (295)
    ├── cmdline/             # credentials.csv, lateral.csv, scanners.csv, exploits.csv, exfil_tools.csv, cloud_tools.csv, tunnels.csv, webshells.csv, offensive_ai_agents.csv, all.csv (90)
    ├── driver/              # byovd.csv, all.csv (14 Windows .sys BYOVD EDR-killer drivers)
    └── sigma/               # Pure standard Sigma YAML feeds across 7 buckets (incl. Windows Security/System EventLog & PE OriginalFileName) + index.csv (86 rules: 36 behavioral + 50 KB-compiled)
```

## Unified CSV Schema (15 Columns — Orthogonal Direction & Policy)

```csv
indicator,indicator_type,direction,category,entity,platform,severity,confidence,dc_action,office_action,description,evidence_type,source,first_seen,last_verified
```

- **`indicator_type`**: `useragent` | `domain` | `url` | `process_name` | `cmdline` | `driver_name`.
- **`direction`**: `outbound` (internal → external DNS/Proxy/FW) | `all` (bidirectional HTTP: inbound & internal/outbound) | `host` (local endpoint EDR/Sysmon/Auditd) | `inbound` (external → internal only).
  - *SOC Triage Tip*: For `direction = all` HTTP indicators (e.g. scanner/exploit/AI-agent User-Agents), downgrade external inbound traffic to `hunting` to suppress Internet scan noise and escalate internal-sourced traffic (`internal` / `outbound`) to `alert`.
- **`platform`**: `any` (network indicators) or pipe-delimited OS scope (`windows`, `linux`, `macos`, `linux|macos`, `windows|linux|macos`).
- **`severity`**: `critical` | `high` | `medium` | `low` | `info` (`all.csv` sorted `critical → info`).
- **`dc_action` / `office_action`**: `alert` | `hunting` (recommended defaults for production DC vs. corporate office environments).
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
