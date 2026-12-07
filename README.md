# Delta

Original Sigma detection rules repository with a SigmaHQ-compatible directory layout, focused on high-signal behavioral and command-line signature detection.

## Directory Structure

```text
Delta/
├── rules/
│   └── linux/
│       └── process_creation/        # Linux process creation rules (proc_creation_lnx_*.yml)
├── research/
│   ├── sources.md                   # Authoritative data sources & methodology
│   ├── linux_hacktools_catalog.csv  # Full deduplicated catalog (2,500+ tools)
│   └── linux_hacktools_priority.csv # P0/P1 priority queue (~350+ high-signal tools)
├── scripts/
│   └── collect_catalog.py           # Automated multi-source collector & deduplicator
└── README.md
```

## Workflow

1. **Automated Collection**: Run `python3 scripts/collect_catalog.py` to pull and deduplicate Linux hacktools from 6 raw authoritative sources (MITRE ATT&CK STIX, BlackArch, Kali `kali-meta`, Awesome-Redteam, Red-Teaming-Toolkit, Awesome-Pentest).
2. **Priority Triage**: Work down `research/linux_hacktools_priority.csv` (`P0` → `P1`), scored by multi-source consensus.
3. **Source & CLI Analysis**: Inspect each tool's official source code / CLI parser to extract rename-resistant command-line flag signatures.
4. **Rule Authoring**: Place Sigma rules under `rules/<os>/<category>/` following SigmaHQ conventions (`proc_creation_lnx_<desc>.yml`) and update `rule_status` / `rule_path`.
