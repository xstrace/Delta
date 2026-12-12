# Delta — Open Context & Threat Infrastructure Intelligence

> **High-signal, primary-source-verified, zero-noise security context intelligence** compiled from entity YAML profiles (`kb/`) into flat, ready-to-consume CSV feeds (`feeds/`).
>
> **Core Rule — Strict Primary Provenance**: Every indicator MUST be backed by verifiable primary evidence enforced by `src/validator.py` — exact code file + line number (`#Lxx`) + verbatim quote for open-source tools, or exact official documentation / primary analyst article for closed-source tools. Secondary blocklists and unverified guesses are rejected at build time.

## Repository Layout

```text
Delta/
├── kb/                      # Single Source of Truth: 1 entity (tool/service) = 1 YAML profile
│   ├── attack_tools/        # 100% primary-verified security tool profiles (29 entities, 34 indicators)
│   ├── offensive_ai_agents/ # 100% primary-verified offensive AI pentest agents (14 entities, 23 indicators)
│   └── excluded_tools.csv   # Audit log of 19 checked tools intentionally excluded (no distinctive UA)
├── src/                     # Validation & compilation engine (zero heavy dependencies)
│   ├── allowlists/          # 14,323 real benign browser/app UAs (uap-core) + OWASP CRS v4 reference
│   ├── models.py            # Unified 9-column schema & wildcard matching helpers
│   ├── validator.py         # Automated quality & strict primary-provenance gates
│   └── build.py             # Validates kb/ and compiles deterministic CSVs into feeds/
└── feeds/                   # Auto-compiled standard UTF-8 CSV outputs (do not edit manually)
    ├── manifest.csv         # Feed index, row counts, update mode, SHA256
    └── useragent/
        ├── attack_tools.csv        # Security & attack tool UAs (100% exact/prefix*, 0 leading wildcards)
        ├── offensive_ai_agents.csv # Autonomous offensive AI pentest agents (ARTEX, HexStrike, Decepticon, RAPTOR...)
        └── all.csv                 # Rollup of all User-Agent feeds (57 indicators, 0 leading wildcards)
```

## Unified CSV Schema (9 Columns)

```csv
indicator,category,entity,confidence,action,evidence_type,source,first_seen,last_verified
```

- **`indicator`**: Wildcard pattern directly encoded with `*` (Splunk `WILDCARD(indicator)` ready, zero regex):
  - `*foo*` = contains (e.g. `*sqlmap/*`, `*Fuzz Faster U Fool*`)
  - `foo*` = prefix (e.g. `BFAC *`, `TInjA *`, `cadaver/*`)
  - `*foo` = suffix (e.g. `*.oast.pro`)
  - `foo` = exact match
- **`evidence_type`**: `source_code` | `official_docs` | `research_article` (enforced by validator).
- **`source`**: Direct clickable primary proof — exact GitHub file + `#L<line>` anchor (for `source_code`) or exact vendor doc / analyst write-up URL (never a bare repo root or secondary aggregator list).
- **`action`**:
  - `block_candidate`: Pure offensive / exploitation / fuzzing tools (e.g. `sqlmap/`, `Fuzz Faster U Fool`, `Nikto/`, `Mozilla/4.0 (Hydra)`).
  - `alert_inbound`: Commercial / authorized enterprise vulnerability & secret scanners (e.g. `OpenVAS-VT `, `TsunamiSecurityScanner`, `TruffleHog`, `Nmap Scripting Engine`, `Detectify`) — correlate with authorized scan windows instead of blindly blocking internal teams.
  - `tag_only`: Context & noise tagging (e.g. Internet-wide scanners, CLI HTTP libraries).

## Enforced Quality & Provenance Gates (`python3 src/build.py`)

1. **Gate 1A — Pattern Hygiene**: Enforces required fields, rejects bare short substrings (`< 4` chars without delimiter), rejects hardcoded patch versions, and prevents duplicates.
2. **Gate 1B — Strict Primary Provenance (Hard Gate)**:
   - `evidence_type: source_code` **MUST** include a `#L<num>` line anchor in `source`, `<file>:L<num>` in `evidence_ref`, and the verbatim code line in `evidence_quote`.
   - `evidence_type: official_docs` / `research_article` **MUST** cite a specific documentation page or article URL (not a bare homepage) plus section/title ref and verbatim excerpt.
   - **Hard-banned secondary sources**: `coreruleset/coreruleset`, `mthcht/awesome-lists`, `firehol/blocklist-ipsets`, and bare `github.com/org/repo` links immediately fail the build.
3. **Gate 2 — Benign UA Zero-FP Collision Test**: Tests every `attack_tool` / `scanner_crawler` indicator against **14,325 real-world benign browser, mobile app, and legitimate bot User-Agents**. Must achieve **0 false positives**.
4. **Gate 3 — Positive/Negative Fixture & Disjointness Tests**: Every YAML carries real `positive_ua` & `negative_ua` test cases verified for 100% recall, 0% negative hits, and zero cross-entity overlap.

## Usage

```bash
# Run all quality & provenance gates and rebuild feeds/
python3 src/build.py
```

---

*Previous v1 Sigma/Transpiler work is permanently archived on branch `archive/v1-sigma-transpiler` (tag `v1-archive`).*
