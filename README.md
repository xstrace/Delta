# Delta — Open Context & Threat Infrastructure Intelligence

> **High-signal, primary-source-verified, zero-noise security context intelligence** compiled from entity YAML profiles (`kb/`) and live-fingerprinted collectors (`src/collectors/`) into flat, ready-to-consume CSV feeds (`feeds/`).
>
> **Core Rule — Strict Primary Provenance**: Every curated indicator MUST be backed by verifiable primary evidence enforced by `src/validator.py` — exact code file + line number (`#Lxx`) + verbatim quote for open-source tools, or exact official documentation / live platform API / primary analyst article for closed-source services. Secondary blocklists (`coreruleset`, `SigmaHQ`, `awesome-lists`) are rejected at build time; live collectors independently verify protocol fingerprints (DNS SOA / HTTP banner).

## Repository Layout

```text
Delta/
├── kb/                      # Single Source of Truth: 1 entity (tool/service) = 1 YAML profile (163 entities)
│   ├── attack_tools/        # 29 primary-verified security scanners & exploit tools (34 UA + 3 URL + 26 Process + 5 Cmdline)
│   ├── hacktools/           # 23 primary-verified post-exploit / cred / AD / PrivEsc / C2 tools (64 Process + 38 Cmdline)
│   ├── offensive_ai_agents/ # 14 primary-verified offensive AI pentest agents (25 UA indicators)
│   ├── oast/                # 17 live-DNS & primary-verified public/commercial OAST platforms (28 Domain + 8 URL)
│   ├── tunnels/             # 17 primary-verified reverse-tunneling services & clients (29 Domain + 3 UA + 14 Process)
│   ├── wildcard_dns/        # 5 live-DNS IP-encoding / loopback wildcard DNS services (5 Domain, tag_only)
│   ├── temp_drops/          # 19 live-verified anonymous paste & ephemeral file-drop platforms (24 Domain + 18 URL)
│   ├── rmm/                 # 15 live-verified legitimate RMM / remote-control tools (23 Domain; global + APAC)
│   ├── exfil_webhooks/      # 9 supply-chain / stealer exfiltration webhook & catcher services (8 Domain + 5 URL)
│   ├── free_ddns/           # 12 PSL/official-verified abused free-subdomain & free-DDNS registrars (29 Domain)
│   ├── risky_tlds/          # 3 IANA/Spamhaus-verified high-abuse TLD sets (25 TLD, tag_only; excludes .top/.xyz/.icu)
│   ├── excluded_tools.csv   # Audit log of 26 excluded tool indicators (by indicator_type: UA/process_name)
│   └── excluded_domains.csv # Audit log of 46 audited domains excluded (hijacked/parked/dead/high-FP/non-OAST)
├── src/                     # Validation, live fingerprinting & compilation engine (zero heavy dependencies)
│   ├── allowlists/          # 14,323 benign UAs + 49,935 Tranco domains + 2,003 OS binaries + 60 admin/dev cmdlines
│   ├── collectors/          # Live-verified dynamic collectors (e.g. oast_selfhosted.py via SOA/HTTP fingerprinting)
│   ├── models.py            # Unified 14-column tiered schema & zero-regex wildcard matchers
│   ├── validator.py         # Quality, PSL/TLD, OS-platform, zero-FP & strict primary-provenance gates
│   ├── build.py             # Validates kb/ and compiles deterministic CSVs into feeds/ + master feeds/all.csv
│   └── verify_dns.py        # Live DNS NS/A/wildcard/IANA-TLD & domain-parking liveness verifier
└── feeds/                   # Auto-compiled standard UTF-8 CSV outputs (do not edit manually)
    ├── all.csv              # MASTER ROLLUP across all 5 indicator types (860 indicators, severity-sorted)
    ├── manifest.csv         # Feed index, row counts, update mode, SHA256
    ├── useragent/
    │   ├── attack_tools.csv        # Security & attack tool UAs (34 indicators, 0 leading wildcards)
    │   ├── offensive_ai_agents.csv # Autonomous offensive AI pentest agents (25 indicators)
    │   ├── tunnel_tools.csv        # Reverse-tunneling client UAs (3 indicators)
    │   └── all.csv                 # Rollup of all User-Agent feeds (62 indicators)
    ├── domain/
    │   ├── oast.csv                # Curated public & commercial OAST platforms (28 indicators)
    │   ├── oast_selfhosted.csv     # Live SOA/HTTP-fingerprinted self-hosted Interactsh & Burp fleet (446 indicators)
    │   ├── tunnels.csv             # Public reverse-tunneling / intranet penetration services (29 indicators)
    │   ├── wildcard_dns.csv        # IP-encoding / loopback wildcard DNS (5 indicators)
    │   ├── temp_drops.csv          # Anonymous paste & ephemeral file-drop payload staging hosts (24 indicators)
    │   ├── rmm.csv                 # Legitimate RMM / remote-access tools (23 indicators)
    │   ├── exfil_webhooks.csv      # HTTP webhook / request catcher exfiltration domains (8 indicators)
    │   ├── free_ddns.csv           # Abused free subdomain & free DDNS registrars (29 indicators)
    │   ├── risky_tlds.csv          # High-abuse / low-enterprise-legitimacy IANA TLDs (25 indicators)
    │   └── all.csv                 # Rollup of all Domain feeds (617 indicators)
    ├── url/
    │   ├── attack_tools.csv        # Hardcoded scanner probe URIs (3 indicators)
    │   ├── exfil_webhooks.csv      # Surgical IM/Bot webhook exfil URLs (5 indicators)
    │   ├── oast.csv                # OAST platform API & payload-staging endpoints (8 indicators)
    │   ├── temp_drops.csv          # Surgical raw-payload & CLI-upload URLs (18 indicators)
    │   └── all.csv                 # Rollup of all URL feeds (34 indicators)
    ├── process/
    │   ├── hacktools.csv           # Post-exploit / cred / AD / PrivEsc / C2 executable basenames (64 indicators)
    │   ├── attack_tools.csv        # Scanner / brute / exploit executable basenames (26 indicators)
    │   ├── tunnels.csv             # Reverse-tunneling client/server binaries: chisel, frpc/frps, ngrok, cloudflared, bore, cpolar (14 indicators)
    │   └── all.csv                 # Rollup of all Process Name feeds (104 indicators; 97 exact, 7 prefix*)
    └── cmdline/
        ├── hacktools.csv           # Single-token high-signal command lines: Mimikatz, Rubeus, SharpHound, fscan, Impacket, NanoDump... (38 indicators)
        ├── attack_tools.csv        # Single-token high-signal scanner flags: sqlmap & commix (5 indicators)
        └── all.csv                 # Rollup of all single-token Cmdline feeds (43 indicators, zero regex)
```

## Unified CSV Schema (14 Columns — Multi-Type, OS-Aware, Self-Describing)

```csv
indicator,indicator_type,category,entity,platform,severity,confidence,dc_action,office_action,description,evidence_type,source,first_seen,last_verified
```

- **`indicator`**: Wildcard pattern directly encoded with `*` (Splunk `WILDCARD(indicator)` ready, zero regex):
  - **`useragent`**: `foo*` (prefix), `foo` (exact) — **0 leading wildcards**.
  - **`domain`**: `*.base.tld` (strict DNS dot-boundary subdomain match), `base.tld` (exact FQDN), or `*.<tld>` (`risky_tld`).
  - **`url`**: Scheme-agnostic `host/path*` or `*/probe-path*`.
  - **`process_name`**: Exact lowercase executable basename (`mimikatz.exe`, `fscan`, `nmap`, `frpc`) or safe trailing prefix (`linpeas*`, `godpotato*`).
  - **`cmdline`**: Single high-signal token wildcard (`*sekurlsa::*`, `*asreproast*`, `*-nopoc*`, `*--os-shell*`) — strictly zero regex, zero multi-arg combo syntax.
- **`indicator_type`**: `useragent` | `domain` | `url` | `process_name` | `cmdline`.
- **`platform`**: OS applicability using pipe-delimited CSV-safe tokens:
  - `any` — platform-independent network indicators (`useragent`, `domain`, `url`)
  - `windows` | `linux` | `macos` | `linux|macos` | `windows|linux|macos` — explicit OS scope for host indicators (`process_name`, `cmdline`).
- **`severity`**: `critical` | `high` | `medium` | `low` | `info` (`feeds/all.csv` and all `*/all.csv` are sorted `critical → info`).
- **`dc_action` / `office_action`**: `block_candidate` | `alert_inbound` | `alert_outbound` | `alert_host` | `hunt` | `tag_only`.
- **`description`**: Concise single-line SOC alert summary explaining what the tool/infrastructure is and its potential security impact (compiled from entity `summary` + optional indicator-level `description` override / impact context).
- **`evidence_type`**: `source_code` | `official_docs` | `research_article` (enforced by validator).

### Default Severity & Action Matrix

| Category | Severity | `dc_action` (Prod / DC) | `office_action` (Corp / Dev) | Typical Indicator Types |
| --- | --- | --- | --- | --- |
| `oast` / `oast_selfhosted` | `critical` | `alert_outbound` | `alert_outbound` | `domain`, `url` |
| `hacktool` | `critical` / `high` | `alert_host` | `alert_host` / `hunt` | `process_name`, `cmdline` |
| `offensive_ai_agent` | `critical` | `block_candidate` | `block_candidate` | `useragent` |
| `attack_tool` | `critical` / `high` | `block_candidate` / `alert_host` | `block_candidate` / `hunt` | `useragent`, `url`, `process_name`, `cmdline` |
| `tunnel` | `high` | `alert_outbound` / `alert_host` | `hunt` | `domain`, `useragent`, `process_name` |
| `exfil_webhook` | `high` | `alert_outbound` | `hunt` | `domain`, `url` |
| `temp_drop` | `high` | `alert_outbound` | `hunt` / `tag_only` | `domain`, `url` |
| `rmm` | `high` | `alert_outbound` | `tag_only` | `domain` |
| `free_ddns` | `medium` | `alert_outbound` | `tag_only` | `domain` |
| `wildcard_dns` / `risky_tld` | `low` | `tag_only` | `tag_only` | `domain` |

## Usage & Standardized Update Workflow

See **[WORKFLOW.md](WORKFLOW.md)** for the full SOP (adding KB entities, weekly collector refresh, monthly DNS health audit, FP triage, and YAML templates).

```bash
make build        # Run all quality, provenance & zero-FP gates and rebuild feeds/ + feeds/all.csv
make check        # CI verification mode: fail if any gate fails or feeds/ drifts from kb/
make verify-dns   # Live DNS NS/A/wildcard/IANA-TLD & domain-parking audit
make collect-oast # Refresh live-fingerprinted self-hosted OAST fleet and recompile
make stats        # Print feeds/manifest.csv summary
```

Ready-to-enable GitHub Actions templates live in `docs/workflows/ci.yml` (PR/push drift & gate check) and `docs/workflows/scheduled-refresh.yml` (weekly Monday 03:00 UTC refresh); copy them into `.github/workflows/` with a token that has `workflow` scope to activate.

---

*Previous v1 Sigma/Transpiler work is permanently archived on branch `archive/v1-sigma-transpiler` (tag `v1-archive`).*
