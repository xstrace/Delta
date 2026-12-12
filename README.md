# Delta — Open Context & Threat Infrastructure Intelligence

> **High-signal, primary-source-verified, zero-noise security context intelligence** compiled from entity YAML profiles (`kb/`) into flat, ready-to-consume CSV feeds (`feeds/`).
>
> **Core Rule — Strict Primary Provenance**: Every indicator MUST be backed by verifiable primary evidence enforced by `src/validator.py` — exact code file + line number (`#Lxx`) + verbatim quote for open-source tools, or exact official documentation / live platform API / primary analyst article for closed-source services. Secondary blocklists (`coreruleset`, `SigmaHQ`, `awesome-lists`) and unverified guesses are rejected at build time.

## Repository Layout

```text
Delta/
├── kb/                      # Single Source of Truth: 1 entity (tool/service) = 1 YAML profile
│   ├── attack_tools/        # 100% primary-verified security tool profiles (29 entities, 34 UA indicators)
│   ├── offensive_ai_agents/ # 100% primary-verified offensive AI pentest agents (14 entities, 23 UA indicators)
│   ├── oast/                # 100% live-DNS & primary-verified pure OAST platforms (16 entities, 27 domain indicators)
│   ├── excluded_tools.csv   # Audit log of 19 checked tools intentionally excluded (no distinctive UA)
│   └── excluded_domains.csv # Audit log of 33 audited domains excluded (hijacked/parked/dead/high-FP/non-OAST)
├── src/                     # Validation & compilation engine (zero heavy dependencies)
│   ├── allowlists/          # 14,323 real benign UAs (uap-core) + 49,995 Tranco Top benign domains + OWASP CRS v4 ref
│   ├── models.py            # Unified 9-column schema & zero-regex wildcard UA/Domain matchers
│   ├── validator.py         # Automated quality, PSL safety, zero-FP & strict primary-provenance gates
│   ├── build.py             # Validates kb/ and compiles deterministic CSVs into feeds/
│   └── verify_dns.py        # Live DNS NS/A/wildcard & domain-parking liveness verifier for domain feeds
└── feeds/                   # Auto-compiled standard UTF-8 CSV outputs (do not edit manually)
    ├── manifest.csv         # Feed index, row counts, update mode, SHA256
    ├── useragent/
    │   ├── attack_tools.csv        # Security & attack tool UAs (34 indicators, 0 leading wildcards)
    │   ├── offensive_ai_agents.csv # Autonomous offensive AI pentest agents (23 indicators, 0 leading wildcards)
    │   └── all.csv                 # Rollup of all User-Agent feeds (57 indicators, 0 leading wildcards)
    └── domain/
        ├── oast.csv                # Pure Out-of-Band / OAST callback domains (27 live-verified indicators)
        └── all.csv                 # Rollup of all Domain feeds (27 indicators)
```

## Unified CSV Schema (9 Columns)

```csv
indicator,category,entity,confidence,action,evidence_type,source,first_seen,last_verified
```

- **`indicator`**: Wildcard pattern directly encoded with `*` (Splunk `WILDCARD(indicator)` ready, zero regex):
  - **User-Agent**: `foo*` (prefix), `foo` (exact), `*foo*` (contains — currently 0 leading wildcards across all 57 UA indicators)
  - **Domain**: `*.base.tld` (strict DNS dot-boundary subdomain match, e.g. `*.oast.pro`, `*.burpcollaborator.net`), or `base.tld` (exact FQDN match, e.g. `bxss.me`, `xss.report`)
- **`evidence_type`**: `source_code` | `official_docs` | `research_article` (enforced by validator).
- **`source`**: Direct clickable primary proof — exact GitHub file + `#L<line>` anchor (for `source_code`) or exact vendor doc / live API / analyst write-up URL (never a bare repo root or secondary aggregator list).
- **`action`**:
  - `block_candidate`: Pure offensive / exploitation / fuzzing tools.
  - `alert_inbound`: Commercial / authorized enterprise vulnerability & secret scanners — correlate with authorized scan windows.
  - `alert_outbound`: Pure OAST / OOB callback infrastructure — outbound DNS/HTTP/LDAP/RMI queries from internal servers indicate blind vulnerability exploitation or active scanning.
  - `tag_only`: Context & noise tagging.

## Enforced Quality & Provenance Gates (`python3 src/build.py`)

1. **Gate 1A — Pattern & Domain Hygiene**: Enforces required fields, rejects short bare substrings, hardcoded patch versions, duplicate/shadowed rules, invalid DNS labels, and **hard-blocks public suffixes / shared hosting roots** (e.g. `*.com`, `*.eu.org`, `*.pp.ua`, `*.ru.net`, `*.amazonaws.com`).
2. **Gate 1B — Strict Primary Provenance (Hard Gate)**:
   - `evidence_type: source_code` **MUST** include `#L<num>` in `source`, `<file>:L<num>` in `evidence_ref`, and the verbatim code line in `evidence_quote`.
   - `evidence_type: official_docs` / `research_article` **MUST** cite a specific documentation page, live API endpoint, or article URL (never a bare homepage) plus verbatim excerpt.
   - **Hard-banned secondary sources**: `coreruleset/coreruleset`, `SigmaHQ/sigma`, `mthcht/awesome-lists`, `firehol/blocklist-ipsets`, and bare `github.com/org/repo` links fail the build.
3. **Gate 2 — Dual Benign Zero-FP Collision Tests**:
   - UA indicators tested against **14,323 real benign browser/mobile/bot UAs** (`uap-core`) → **0 collisions**.
   - Domain indicators tested against **49,995 Tranco Top legitimate domains** → **0 collisions**.
4. **Gate 3 — Positive/Negative Fixture & Disjointness Tests**: Every YAML carries positive and negative boundary samples verified for 100% recall, 0% negative hits, and zero cross-entity overlap.
5. **Live DNS Liveness Check (`python3 src/verify_dns.py`)**: Independently verifies authoritative NS/A/wildcard DNS records and flags NXDOMAIN or domain-parking nameservers.

## Usage

```bash
# Run all quality & provenance gates and rebuild feeds/
python3 src/build.py

# Verify live DNS status of all domain indicators in kb/
python3 src/verify_dns.py
```

---

*Previous v1 Sigma/Transpiler work is permanently archived on branch `archive/v1-sigma-transpiler` (tag `v1-archive`).*
