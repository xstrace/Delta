# Delta — Open Context & Threat Infrastructure Intelligence

> **High-signal, primary-source-verified, zero-noise security context intelligence** compiled from entity YAML profiles (`kb/`) and live-fingerprinted collectors (`src/collectors/`) into flat, ready-to-consume CSV feeds (`feeds/`).
>
> **Core Rule — Strict Primary Provenance**: Every curated indicator MUST be backed by verifiable primary evidence enforced by `src/validator.py` — exact code file + line number (`#Lxx`) + verbatim quote for open-source tools, or exact official documentation / live platform API / primary analyst article for closed-source services. Secondary blocklists (`coreruleset`, `SigmaHQ`, `awesome-lists`) are rejected at build time; live collectors independently verify protocol fingerprints (DNS SOA / HTTP banner).

## Repository Layout

```text
Delta/
├── kb/                      # Single Source of Truth: 1 entity (tool/service) = 1 YAML profile (138 entities)
│   ├── attack_tools/        # 29 primary-verified security tool profiles (34 UA + 3 URL probe indicators)
│   ├── offensive_ai_agents/ # 14 primary-verified offensive AI pentest agents (25 UA indicators)
│   ├── oast/                # 17 live-DNS & primary-verified public/commercial OAST platforms (28 Domain + 8 URL indicators)
│   ├── tunnels/             # 15 live-DNS & primary-verified reverse-tunneling services & clients (29 Domain + 3 UA indicators)
│   ├── wildcard_dns/        # 5 live-DNS IP-encoding / loopback wildcard DNS services (5 Domain indicators, tag_only)
│   ├── temp_drops/          # 19 live-verified anonymous paste & ephemeral file-drop platforms (24 Domain + 18 URL indicators)
│   ├── rmm/                 # 15 live-verified legitimate RMM / remote-control tools (23 Domain indicators; global + APAC)
│   ├── exfil_webhooks/      # 9 supply-chain / stealer exfiltration webhook & catcher services (8 Domain + 5 URL indicators)
│   ├── free_ddns/           # 12 PSL/official-verified abused free-subdomain & free-DDNS registrars (29 Domain indicators)
│   ├── risky_tlds/          # 3 IANA/Spamhaus-verified high-abuse TLD sets (25 TLD indicators, tag_only; excludes .top/.xyz/.icu)
│   ├── excluded_tools.csv   # Audit log of 25 checked tools (incl. chisel/frp/ligolo-ng/suo5/neo-regeorg protocol notes)
│   └── excluded_domains.csv # Audit log of 46 audited domains excluded (hijacked/parked/dead/high-FP/non-OAST)
├── src/                     # Validation, live fingerprinting & compilation engine (zero heavy dependencies)
│   ├── allowlists/          # 14,323 real benign UAs (uap-core) + 49,935 Tranco Top benign domains + OWASP CRS v4 ref
│   ├── collectors/          # Live-verified dynamic collectors (e.g. oast_selfhosted.py via SOA/HTTP fingerprinting)
│   ├── models.py            # Unified 11-column tiered schema & zero-regex wildcard UA/Domain/URL matchers
│   ├── validator.py         # Automated quality, PSL/TLD safety, URL hygiene, zero-FP & strict primary-provenance gates
│   ├── build.py             # Validates kb/ and compiles severity-sorted deterministic CSVs into feeds/
│   └── verify_dns.py        # Live DNS NS/A/wildcard/IANA-TLD & domain-parking liveness verifier for domain feeds
└── feeds/                   # Auto-compiled standard UTF-8 CSV outputs (do not edit manually)
    ├── manifest.csv         # Feed index, row counts, update mode, SHA256
    ├── useragent/
    │   ├── attack_tools.csv        # Security & attack tool UAs (34 indicators, 0 leading wildcards)
    │   ├── offensive_ai_agents.csv # Autonomous offensive AI pentest agents (25 indicators, 0 leading wildcards)
    │   ├── tunnel_tools.csv        # Reverse-tunneling client UAs (cloudflared/*, Dev-Tunnels-Service-*-SDK/*)
    │   └── all.csv                 # Severity-sorted rollup of all User-Agent feeds (62 indicators, 0 leading wildcards)
    ├── domain/
    │   ├── oast.csv                # Curated public & commercial OAST platforms (28 live-verified indicators)
    │   ├── oast_selfhosted.csv     # Live SOA/HTTP-fingerprinted self-hosted Interactsh & Burp Collaborator fleet (446 indicators)
    │   ├── tunnels.csv             # Public reverse-tunneling / intranet penetration services (29 live-verified indicators)
    │   ├── wildcard_dns.csv        # IP-encoding / loopback wildcard DNS (sslip.io, nip.io, traefik.me, lvh.me, localtest.me)
    │   ├── temp_drops.csv          # Anonymous paste & ephemeral file-drop payload staging hosts (24 indicators)
    │   ├── rmm.csv                 # Legitimate RMM / remote-access tools (AnyDesk, TeamViewer, ScreenConnect, RustDesk, Sunlogin, ToDesk...) (23 indicators)
    │   ├── exfil_webhooks.csv      # HTTP webhook / request catcher exfiltration domains (webhook.site, m.pipedream.net, beeceptor, smee.io...) (8 indicators)
    │   ├── free_ddns.csv           # Abused free subdomain & free DDNS registrars (it.com, us.kg, dpdns.org, qzz.io, duckdns.org, No-IP, 3322...) (29 indicators)
    │   ├── risky_tlds.csv          # High-abuse / low-enterprise-legitimacy IANA TLDs (gq, cf, ml, ga, tk, zip, mov, cfd, sbs, click...) (25 indicators)
    │   └── all.csv                 # Severity-sorted rollup of all Domain feeds (617 indicators)
    └── url/
        ├── attack_tools.csv        # Hardcoded scanner probe URIs (Nikto /nikto-test-*.html, Skipfish /sfi9876*, *9876sfi*)
        ├── exfil_webhooks.csv      # Surgical IM/Bot webhook exfil URLs (discord.com/api/webhooks/*, api.telegram.org/bot*/send*, hooks.slack.com/services/*) (5 indicators)
        ├── oast.csv                # OAST platform API & payload-staging endpoints (AlphaLog /sh4ll/*, CEYE, DNSLog, dig.pm)
        ├── temp_drops.csv          # Surgical raw-payload & CLI-upload URLs (pastebin.com/raw/*, rentry.co/*/raw, 0x0.st/s/*, pasteme, catbox...)
        └── all.csv                 # Severity-sorted rollup of all URL feeds (34 scheme-agnostic indicators)
```

## Unified CSV Schema (11 Columns — Tiered Severity & DC/Office Split)

```csv
indicator,category,entity,severity,confidence,dc_action,office_action,evidence_type,source,first_seen,last_verified
```

- **`indicator`**: Wildcard pattern directly encoded with `*` (Splunk `WILDCARD(indicator)` ready, zero regex):
  - **User-Agent**: `foo*` (prefix), `foo` (exact) — **0 leading wildcards** across all 62 UA indicators.
  - **Domain**: `*.base.tld` (strict DNS dot-boundary subdomain match), `base.tld` (exact FQDN match), or `*.<tld>` (for `risky_tld`).
  - **URL**: Scheme-agnostic `host/path*` (e.g. `pastebin.com/raw/*`, `files.catbox.moe/*`) or `*/probe-path*` (e.g. `*/nikto-test-*.html`, `*/sfi9876*`).
- **`severity`**: `critical` | `high` | `medium` | `low` | `info` (all `all.csv` rollups are sorted `critical → info`).
- **`dc_action` / `office_action`**: `block_candidate` | `alert_inbound` | `alert_outbound` | `hunt` | `tag_only` — allows a single unified feed to enforce strict outbound alerting in production/DC networks (`dc_action != "tag_only"`) while keeping corporate office networks low-noise (`office_action != "tag_only"`).
- **`evidence_type`**: `source_code` | `official_docs` | `research_article` (enforced by validator).

### Default Severity & Action Matrix

| Category | Severity | `dc_action` (Prod / DC) | `office_action` (Corp / Dev) | Notes |
| --- | --- | --- | --- | --- |
| `oast` / `oast_selfhosted` | `critical` | `alert_outbound` | `alert_outbound` | Blind RCE / SSRF / XXE / Log4Shell callback |
| `offensive_ai_agent` | `high` | `alert_inbound` | `alert_inbound` | Autonomous AI pentest / exploit scanners |
| `attack_tool` | `high` | `alert_inbound` | `alert_inbound` | Explicit scanner / exploit tool UA & probes |
| `tunnel` | `high` | `alert_outbound` | `hunt` | Reverse tunnel / intranet penetration (dev FPs in office) |
| `exfil_webhook` | `high` | `alert_outbound` | `hunt` | Stealer / supply-chain exfil webhooks (Discord/TG/Webhook.site) |
| `temp_drop` | `high` | `alert_outbound` | `tag_only` | Ephemeral paste & file-drop payload staging |
| `rmm` | `medium` | `alert_outbound` | `hunt` | Legitimate RMM / BYO-RMM abuse (whitelist approved IT tools) |
| `free_ddns` | `medium` | `alert_outbound` | `tag_only` | Abused free subdomain / DDNS (`*.it.com`, `*.us.kg`, `*.duckdns.org`, `*.f3322.net`...) |
| `wildcard_dns` | `low` | `tag_only` | `tag_only` | IP-encoding DNS (`*.sslip.io`, `*.nip.io`) — DNS rebinding / SSRF context |
| `risky_tld` | `low` | `tag_only` | `tag_only` | High-abuse IANA TLDs — risk scoring / correlation only |

## Usage

```bash
# 1. Refresh live-fingerprinted self-hosted Interactsh & Burp Collaborator OAST fleet
python3 src/collectors/oast_selfhosted.py

# 2. Run all quality & provenance gates and rebuild feeds/
python3 src/build.py

# 3. Verify live DNS status of all curated domain indicators in kb/
python3 src/verify_dns.py
```

---

*Previous v1 Sigma/Transpiler work is permanently archived on branch `archive/v1-sigma-transpiler` (tag `v1-archive`).*
