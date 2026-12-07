# Delta

Original Sigma detection rules repository with a SigmaHQ-compatible directory layout, backed by an automated multi-source tool catalog and persistent detection research notes.

## Directory Structure

```text
Delta/
├── rules/
│   └── linux/
│       └── process_creation/        # Linux process creation rules (proc_creation_lnx_*.yml)
├── research/
│   ├── sources.md                   # Authoritative tool & technique data sources
│   ├── reference_projects.md        # High-value detection, telemetry & validation projects
│   ├── methodology.md               # Repeatable catalog -> source analysis -> Sigma workflow
│   ├── playbooks/                   # Practical domain-level detection research playbooks
│   │   └── linux_core_domains.md    # Core 4 domains: App RCE, Reverse Shell, PrivEsc, Exfil
│   ├── techniques/                  # Structured technique catalogs for the 4 core domains
│   │   ├── app_exploitation_techniques.csv
│   │   ├── reverse_shell_techniques.csv
│   │   ├── privilege_escalation_techniques.csv
│   │   ├── data_exfiltration_techniques.csv
│   │   └── gtfobins_linux_index.csv # Auto-extracted GTFOBins binary capability index
│   ├── notes/                       # Per-tool CLI parser & evasion research notes
│   │   └── chisel.md
│   ├── linux_hacktools_catalog.csv  # Full deduplicated catalog (2,504 tools)
│   └── linux_hacktools_priority.csv # P0/P1 priority queue (359 high-signal tools)
├── scripts/
│   ├── collect_catalog.py           # Automated 6-source hacktools collector & deduplicator
│   └── collect_gtfobins.py          # Automated GTFOBins binary capability extractor
└── README.md
```

## Workflow

1. **Automated Collection**: Run `python3 scripts/collect_catalog.py` to pull and deduplicate Linux hacktools from 6 raw authoritative sources (see [research/sources.md](research/sources.md)).
2. **Priority Triage**: Work down [research/linux_hacktools_priority.csv](research/linux_hacktools_priority.csv) (`P0` → `P1`), scored by multi-source consensus.
3. **Source & CLI Analysis**: Inspect each tool's upstream CLI parser and archive findings in `research/notes/<tool>.md` (see [research/methodology.md](research/methodology.md)).
4. **Rule Authoring**: Place Sigma rules under `rules/<os>/<category>/` following SigmaHQ conventions (`proc_creation_lnx_<desc>.yml`) and sync `rule_status` / `rule_path`.
