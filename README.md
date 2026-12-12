# Delta — Open Context & Threat Infrastructure Intelligence

> **High-signal, source-verified, zero-noise security context intelligence** compiled from entity YAML profiles (`kb/`) into flat, ready-to-consume CSV feeds (`feeds/`).
>
> Designed for both **enterprise SOC / SIEM operations** (Splunk Lookup, ClickHouse, WAF) and **individual developers** (Nginx, API anti-abuse, self-hosted server defense).

## Repository Layout

```text
Delta/
├── kb/                      # Single Source of Truth: 1 entity (tool/service) = 1 YAML profile
│   └── attack_tools/        # Source-verified offensive & security scanning tools (49 profiles)
├── src/                     # Validation & compilation engine (zero heavy dependencies)
│   ├── allowlists/          # 14,325 real benign browser/app UAs (uap-core) + OWASP CRS v4 baseline
│   ├── models.py            # Unified 9-column schema & deterministic matching helpers
│   ├── validator.py         # 4 automated quality gates
│   └── build.py             # Validates kb/ and compiles deterministic CSVs into feeds/
└── feeds/                   # Auto-compiled standard UTF-8 CSV outputs (do not edit manually)
    ├── manifest.csv         # Feed index, row counts, update mode, SHA256
    └── useragent/
        ├── attack_tools.csv # Security & attack tool User-Agents
        └── all.csv          # Rollup of all User-Agent feeds
```

## Unified CSV Schema

Every CSV under `feeds/` follows the exact same 9-column header:

```csv
indicator,match_type,category,entity,confidence,action,source,first_seen,last_verified
```

- **`match_type`**: `exact` | `prefix` | `substring` (explicit matching semantics, zero regex).
- **`confidence`**: `official` (verified directly in upstream source/vendor docs) | `high` | `medium`.
- **`action`**:
  - `block_candidate`: Pure offensive / exploitation / fuzzing tools (e.g. `sqlmap/`, `Fuzz Faster U Fool`, `Nikto/`, `Mozilla/4.0 (Hydra)`).
  - `alert_inbound`: Commercial / authorized enterprise vulnerability & secret scanners (e.g. `Nessus`, `QualysGuard`, `TruffleHog`, `Nmap Scripting Engine`) — alert & correlate with authorized scan windows instead of blindly blocking your own security team.
  - `tag_only`: Context & noise tagging (e.g. Internet-wide scanners, CLI HTTP libraries).

## 4 Automated Quality Gates (`python3 src/build.py`)

1. **Gate 1 — Schema & Pattern Hygiene**: Enforces required fields, valid `http(s)` primary source URLs, rejects bare short substrings (`< 4` chars without delimiter), rejects hardcoded patch versions, and prevents duplicates.
2. **Gate 2 — Benign UA Zero-FP Collision Test**: Tests every `attack_tool` / `scanner_crawler` indicator against **14,325 real-world benign browser, mobile app, and legitimate bot User-Agents** (sourced from `ua-parser/uap-core` + modern desktop/mobile/cloud probes). **Must achieve 0 false positives.**
3. **Gate 3 — Positive/Negative Fixture & Disjointness Tests**: Every YAML carries real `positive_ua` & `negative_ua` test cases verified for 100% recall, 0% negative hits, and zero cross-entity overlap.
4. **Gate 4 — OWASP CRS v4 Reference Benchmark**: Tracks coverage against OWASP CRS v4 (`regex-assembly/913100.ra`, 82 entries) and intentionally excludes noisy/colliding patterns (e.g., `Mozilla/6.0` collided with 18 real legacy browser UAs; bare `BFAC` collided with hex GUIDs and was tightened to `BFAC ` prefix per `bfac` source code).

## Usage

```bash
# Run all 4 quality gates and rebuild feeds/
python3 src/build.py
```

## Roadmap

- [x] `feeds/useragent/attack_tools.csv` (49 verified security tool profiles, 53 indicators)
- [ ] `feeds/useragent/scanners_crawlers.csv` & `script_clients.csv`
- [ ] `feeds/ip/` (automated collectors: Tor exits, public commercial VPNs, known scanners)
- [ ] `feeds/domain/` (curated & verified: OAST callbacks, public tunnels, temp file drop, RMM, mining pools)

---

*Previous v1 Sigma/Transpiler work is permanently archived on branch `archive/v1-sigma-transpiler` (tag `v1-archive`).*
