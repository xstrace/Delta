# Delta Research Hub

Structured workspace for long-term intrusion detection research, authoritative catalog tracking, and rule-engineering notes.

```text
research/
├── README.md                              # This index
├── docs/                                  # Knowledge base & methodology
│   ├── rule_architecture.md               # Two-layer architecture & canonical child baselines
│   ├── methodology.md                     # Catalog -> source/CLI analysis -> Sigma workflow
│   ├── sources.md                         # Integrated & backlog authoritative data sources
│   ├── reference_projects.md              # Benchmark rulebases & telemetry projects
│   └── playbooks/
│       └── linux_core_domains.md          # Core 4 Linux domains (App RCE, RevShell, PrivEsc, Exfil)
├── catalogs/                              # All structured tracking CSVs
│   ├── hacktools/
│   │   ├── linux_hacktools_full.csv       # Full 2,504-tool deduplicated catalog
│   │   └── linux_hacktools_priority.csv   # 359 P0/P1 high-signal work queue
│   └── techniques/
│       ├── app_exploitation.csv           # 38 App RCE techniques
│       ├── reverse_shell.csv              # 30 Reverse shell & PTY techniques
│       ├── privilege_escalation.csv       # 38 Privilege escalation & container escape techniques
│       ├── data_exfiltration.csv          # 27 Data staging & exfiltration techniques
│       └── gtfobins_index.csv             # 458 GTFOBins Unix binary capability mappings
└── notes/                                 # Deep-dive engineering & FP tuning notes
    ├── domains/
    │   └── app_exploitation.md
    └── tools/
        └── chisel.md
```

## Refreshing Automated Catalogs

```bash
python3 scripts/collect_catalog.py   # Refreshes catalogs/hacktools/*.csv (preserves rule_status)
python3 scripts/collect_gtfobins.py  # Refreshes catalogs/techniques/gtfobins_index.csv
```
