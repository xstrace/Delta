# Delta — Open Context & Threat Infrastructure Intelligence

> **High-signal, primary-source-verified, zero-noise security context intelligence** compiled from entity YAML profiles (`kb/`) and live-fingerprinted collectors (`src/collectors/`) into flat, ready-to-consume CSV feeds (`feeds/`).
>
> **Core Rule — Strict Primary Provenance**: Every curated indicator MUST be backed by verifiable primary evidence enforced by `src/validator.py` — exact code file + line number (`#Lxx`) + verbatim quote for open-source tools, or exact official documentation / live platform API / primary analyst article for closed-source services. Secondary blocklists (`coreruleset`, `SigmaHQ`, `awesome-lists`) are rejected at build time; live collectors independently verify protocol fingerprints (DNS SOA / HTTP banner).

## Repository Layout

```text
Delta/
├── kb/                      # Single Source of Truth: 1 entity (tool/service) = 1 YAML profile
│   ├── attack_tools/        # 29 primary-verified security tool profiles (34 UA + 3 URL probe indicators)
│   ├── offensive_ai_agents/ # 14 primary-verified offensive AI pentest agents (25 UA indicators)
│   ├── oast/                # 17 live-DNS & primary-verified public/commercial OAST platforms (28 Domain + 8 URL indicators)
│   ├── tunnels/             # 15 live-DNS & primary-verified reverse-tunneling services & clients (29 Domain + 3 UA indicators)
│   ├── wildcard_dns/        # 5 live-DNS IP-encoding / loopback wildcard DNS services (5 Domain indicators, tag_only)
│   ├── temp_drops/          # 19 live-verified anonymous paste & ephemeral file-drop platforms (24 Domain + 18 URL indicators)
│   ├── rmm/                 # 15 live-verified legitimate RMM / remote-control tools (23 Domain indicators; global + APAC)
│   ├── exfil_webhooks/      # 9 supply-chain / stealer exfiltration webhook & catcher services (8 Domain + 5 URL indicators)
│   ├── excluded_tools.csv   # Audit log of 25 checked tools (incl. chisel/frp/ligolo-ng/suo5/neo-regeorg protocol notes)
│   └── excluded_domains.csv # Audit log of 46 audited domains excluded (hijacked/parked/dead/high-FP/non-OAST)
├── src/                     # Validation, live fingerprinting & compilation engine (zero heavy dependencies)
│   ├── allowlists/          # 14,323 real benign UAs (uap-core) + 49,975 Tranco Top benign domains + OWASP CRS v4 ref
│   ├── collectors/          # Live-verified dynamic collectors (e.g. oast_selfhosted.py via SOA/HTTP fingerprinting)
│   ├── models.py            # Unified 9-column schema & zero-regex wildcard UA/Domain/URL matchers
│   ├── validator.py         # Automated quality, PSL safety, URL hygiene, zero-FP & strict primary-provenance gates
│   ├── build.py             # Validates kb/ and compiles deterministic CSVs into feeds/
│   └── verify_dns.py        # Live DNS NS/A/wildcard & domain-parking liveness verifier for domain feeds
└── feeds/                   # Auto-compiled standard UTF-8 CSV outputs (do not edit manually)
    ├── manifest.csv         # Feed index, row counts, update mode, SHA256
    ├── useragent/
    │   ├── attack_tools.csv        # Security & attack tool UAs (34 indicators, 0 leading wildcards)
    │   ├── offensive_ai_agents.csv # Autonomous offensive AI pentest agents (25 indicators, 0 leading wildcards)
    │   ├── tunnel_tools.csv        # Reverse-tunneling client UAs (cloudflared/*, Dev-Tunnels-Service-*-SDK/*)
    │   └── all.csv                 # Rollup of all User-Agent feeds (62 indicators, 0 leading wildcards)
    ├── domain/
    │   ├── oast.csv                # Curated public & commercial OAST platforms (28 live-verified indicators)
    │   ├── oast_selfhosted.csv     # Live SOA/HTTP-fingerprinted self-hosted Interactsh & Burp Collaborator fleet (446 indicators)
    │   ├── tunnels.csv             # Public reverse-tunneling / intranet penetration services (29 live-verified indicators)
    │   ├── wildcard_dns.csv        # IP-encoding / loopback wildcard DNS (sslip.io, nip.io, traefik.me, lvh.me, localtest.me)
    │   ├── temp_drops.csv          # Anonymous paste & ephemeral file-drop payload staging hosts (24 indicators)
    │   ├── rmm.csv                 # Legitimate RMM / remote-access tools (AnyDesk, TeamViewer, ScreenConnect, RustDesk, Sunlogin, ToDesk...) (23 indicators)
    │   ├── exfil_webhooks.csv      # HTTP webhook / request catcher exfiltration domains (webhook.site, m.pipedream.net, beeceptor, smee.io...) (8 indicators)
    │   └── all.csv                 # Rollup of all Domain feeds (563 indicators)
    └── url/
        ├── attack_tools.csv        # Hardcoded scanner probe URIs (Nikto /nikto-test-*.html, Skipfish /sfi9876*, *9876sfi*)
        ├── exfil_webhooks.csv      # Surgical IM/Bot webhook exfil URLs (discord.com/api/webhooks/*, api.telegram.org/bot*/send*, hooks.slack.com/services/*) (5 indicators)
        ├── oast.csv                # OAST platform API & payload-staging endpoints (AlphaLog /sh4ll/*, CEYE, DNSLog, dig.pm)
        ├── temp_drops.csv          # Surgical raw-payload & CLI-upload URLs (pastebin.com/raw/*, rentry.co/*/raw, 0x0.st/s/*, pasteme, catbox...)
        └── all.csv                 # Rollup of all URL feeds (34 scheme-agnostic indicators)
```

## Unified CSV Schema (9 Columns)

```csv
indicator,category,entity,confidence,action,evidence_type,source,first_seen,last_verified
```

- **`indicator`**: Wildcard pattern directly encoded with `*` (Splunk `WILDCARD(indicator)` ready, zero regex):
  - **User-Agent**: `foo*` (prefix), `foo` (exact) — **0 leading wildcards** across all 62 UA indicators.
  - **Domain**: `*.base.tld` (strict DNS dot-boundary subdomain match) or `base.tld` (exact FQDN match).
  - **URL**: Scheme-agnostic `host/path*` (e.g. `pastebin.com/raw/*`, `files.catbox.moe/*`) or `*/probe-path*` (e.g. `*/nikto-test-*.html`, `*/sfi9876*`).
- **`evidence_type`**: `source_code` | `official_docs` | `research_article` (enforced by validator).
- **`action`**: `block_candidate` | `alert_inbound` | `alert_outbound` | `tag_only`.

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
