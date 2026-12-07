# Delta

Original Sigma detection rules repository with a SigmaHQ-compatible directory layout, focused on high-signal behavioral and command-line signature detection.

## Directory Structure

```text
Delta/
├── rules/
│   └── linux/
│       └── process_creation/    # Linux process creation rules (proc_creation_lnx_*.yml)
├── research/
│   ├── sources.md               # Authoritative tool catalogs & intelligence sources
│   └── linux_hacktools_catalog.csv  # Structured tracking table of Linux hacktools
└── README.md
```

## Workflow

1. **Catalog Collection**: Track real-world Linux post-exploitation tools from authoritative sources in `research/linux_hacktools_catalog.csv`.
2. **CLI & Source Research**: Inspect each tool's official documentation and source code to extract rename-resistant command-line flag signatures rather than relying solely on binary names.
3. **Rule Authoring**: Place validated Sigma rules under `rules/<os>/<category>/` following SigmaHQ naming conventions (`proc_creation_lnx_<desc>.yml`).
