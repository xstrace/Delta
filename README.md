# Delta — Open Context & Threat Infrastructure Intelligence

> **High-signal, primary-source-verified, zero-noise security context intelligence** compiled from entity YAML profiles (`kb/`) and live-fingerprinted collectors (`src/collectors/`) into flat, ready-to-consume CSV feeds (`feeds/`).
>
> **Core Rule — Strict Primary Provenance**: Every curated indicator MUST be backed by verifiable primary evidence enforced by `src/validator.py` — exact code file + line number (`#Lxx`) + verbatim quote for open-source tools, or exact official documentation / live platform API / primary analyst article for closed-source services. Secondary blocklists (`coreruleset`, `SigmaHQ`, `awesome-lists`) are rejected at build time; live collectors independently verify protocol fingerprints (DNS SOA / HTTP banner) rather than trusting seed lists blindly.

## Repository Layout

```text
Delta/
├── kb/                      # Single Source of Truth: 1 entity (tool/service) = 1 YAML profile
│   ├── attack_tools/        # 29 primary-verified security tool profiles (34 UA indicators)
│   ├── offensive_ai_agents/ # 14 primary-verified offensive AI pentest agents (25 UA indicators)
│   ├── oast/                # 17 live-DNS & primary-verified public/commercial OAST platforms (28 domain indicators)
│   ├── tunnels/             # 15 live-DNS & primary-verified reverse-tunneling services & clients (29 domain + 3 UA indicators)
│   ├── excluded_tools.csv   # Audit log of 25 checked tools (incl. chisel/frp/ligolo-ng/suo5/neo-regeorg protocol notes)
│   └── excluded_domains.csv # Audit log of 33 audited domains excluded (hijacked/parked/dead/high-FP/non-OAST)
├── src/                     # Validation, live fingerprinting & compilation engine (zero heavy dependencies)
│   ├── allowlists/          # 14,323 real benign UAs (uap-core) + 49,986 Tranco Top benign domains + OWASP CRS v4 ref
│   ├── collectors/          # Live-verified dynamic collectors (e.g. oast_selfhosted.py via SOA/HTTP fingerprinting)
│   ├── models.py            # Unified 9-column schema & zero-regex wildcard UA/Domain matchers
│   ├── validator.py         # Automated quality, PSL safety, zero-FP & strict primary-provenance gates
│   ├── build.py             # Validates kb/ and compiles deterministic CSVs into feeds/
│   └── verify_dns.py        # Live DNS NS/A/wildcard & domain-parking liveness verifier for domain feeds
└── feeds/                   # Auto-compiled standard UTF-8 CSV outputs (do not edit manually)
    ├── manifest.csv         # Feed index, row counts, update mode, SHA256
    ├── useragent/
    │   ├── attack_tools.csv        # Security & attack tool UAs (34 indicators, 0 leading wildcards)
    │   ├── offensive_ai_agents.csv # Autonomous offensive AI pentest agents (25 indicators, 0 leading wildcards)
    │   ├── tunnel_tools.csv        # Reverse-tunneling client UAs (cloudflared/*, Dev-Tunnels-Service-*-SDK/*)
    │   └── all.csv                 # Rollup of all User-Agent feeds (62 indicators, 0 leading wildcards)
    └── domain/
        ├── oast.csv                # Curated public & commercial OAST platforms (28 live-verified indicators)
        ├── oast_selfhosted.csv     # Live SOA/HTTP-fingerprinted self-hosted Interactsh & Burp Collaborator fleet (446 indicators)
        ├── tunnels.csv             # Public reverse-tunneling / intranet penetration services (29 live-verified indicators)
        └── all.csv                 # Rollup of all Domain feeds (503 indicators)
```

## Unified CSV Schema (9 Columns)

```csv
indicator,category,entity,confidence,action,evidence_type,source,first_seen,last_verified
```

- **`indicator`**: Wildcard pattern directly encoded with `*` (Splunk `WILDCARD(indicator)` ready, zero regex):
  - **User-Agent**: `foo*` (prefix), `foo` (exact) — **0 leading wildcards** across all 62 UA indicators.
  - **Domain**: `*.base.tld` (strict DNS dot-boundary subdomain match, e.g. `*.oast.pro`, `*.trycloudflare.com`), or `base.tld` (exact FQDN match, e.g. `bxss.me`, `bore.pub`, `localhost.run`).
- **`evidence_type`**: `source_code` | `official_docs` | `research_article` (enforced by validator).
- **`source`**: Direct clickable primary proof — exact GitHub file + `#L<line>` anchor (for `source_code`) or exact vendor doc / live API / analyst write-up URL.
- **`action`**:
  - `block_candidate`: Pure offensive / exploitation / fuzzing tools.
  - `alert_inbound`: Commercial / authorized enterprise vulnerability & secret scanners.
  - `alert_outbound`: OAST / OOB callback infrastructure & ephemeral reverse-tunneling platforms.
  - `tag_only`: Context & noise tagging (e.g. Tailscale `*.ts.net` widely used legitimately in enterprises).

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
