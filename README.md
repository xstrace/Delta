# Delta

Original Sigma detection rules repository with a SigmaHQ-compatible directory layout, backed by structured research catalogs and false-positive-balanced rule engineering.

## Directory Structure

```text
Delta/
├── rules/
│   └── linux/
│       └── process_creation/    # Linux process creation Sigma rules (proc_creation_lnx_*.yml)
├── research/                    # Research hub (see research/README.md)
│   ├── docs/                    # Methodology, data sources, reference projects & playbooks
│   ├── catalogs/                # Tracking CSVs (hacktools/ and techniques/)
│   └── notes/                   # Per-domain and per-tool engineering & FP notes
├── scripts/                     # Automated collectors & validation utilities
│   ├── collect_catalog.py       # 6-source Linux hacktools collector
│   └── collect_gtfobins.py      # GTFOBins binary capability extractor
└── README.md
```

## Workflow

1. **Catalog & Prioritize**: Track tools and techniques in [research/catalogs/](research/README.md).
2. **Research & FP Analysis**: Document CLI parsers, parent-child boundaries, and noise filters under `research/notes/`.
3. **Author & Validate Rules**: Write Sigma rules under `rules/<os>/<category>/`, verify syntax and positive/negative cases, and update `rule_status` / `rule_path` in the corresponding catalog CSV.
