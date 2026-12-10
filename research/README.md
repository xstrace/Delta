# Delta Research Hub

Structured workspace for long-term intrusion detection research, authoritative catalog tracking, and rule-engineering notes.

```text
research/
├── README.md                              # This index
├── docs/                                  # Knowledge base & methodology
│   ├── rule_architecture.md               # Two-layer architecture & canonical child baselines
│   ├── elastic_conversion_feasibility.md  # Elastic Linux -> Sigma / Splunk SPL feasibility report
│   ├── elastic_sigma_splunk_overlap.md    # 3-way Linux overlap benchmark (Elastic vs SigmaHQ vs Splunk)
│   ├── methodology.md                     # Catalog -> source/CLI analysis -> Sigma workflow
│   ├── sources.md                         # Integrated & backlog authoritative data sources
│   ├── reference_projects.md              # Benchmark rulebases & telemetry projects
│   └── playbooks/
│       ├── linux_core_domains.md          # 7 Linux Host domains (RCE, RevShell, PrivEsc, Exfil, Persist, Evasion, Mining/Impact)
│       └── network_detection_plan.md      # Network rules strategy (DNS, URL, 4-tuple Flow)
├── catalogs/                              # All structured tracking CSVs
│   ├── rules_inventory.csv                # Master inventory of all 44 Sigma rules (Host + Network)
│   ├── elastic_linux_feasibility.csv      # Per-rule conversion analysis of 377 Elastic Linux rules
│   ├── hacktools/                         # Archived reference catalogs
│   │   ├── linux_hacktools_full.csv       # Full 2,504-tool deduplicated catalog
│   │   └── linux_hacktools_priority.csv   # 359 P0/P1 high-signal work queue
│   └── techniques/                        # Core domain technique tracking tables
│       ├── app_exploitation.csv           # 38 App RCE techniques
│       ├── reverse_shell.csv              # 30 Reverse shell & PTY techniques
│       ├── privilege_escalation.csv       # 38 Privilege escalation & container escape techniques
│       ├── data_exfiltration.csv          # 27 Data staging & exfiltration techniques
│       └── gtfobins_index.csv             # 458 GTFOBins Unix binary capability mappings
└── notes/                                 # Deep-dive engineering & FP tuning notes
    └── domains/
        └── app_exploitation.md
```

## Refreshing Automated Catalogs

```bash
python3 scripts/collect_catalog.py   # Refreshes catalogs/hacktools/*.csv (preserves rule_status)
python3 scripts/collect_gtfobins.py  # Refreshes catalogs/techniques/gtfobins_index.csv
```
