# Research & Rule-Authoring Methodology

A repeatable workflow for turning raw tool catalogs into high-signal, rename-resistant Linux Sigma rules.

## 1. Prioritization Criteria

Work from [linux_hacktools_priority.csv](linux_hacktools_priority.csv) (`P0` → `P1`), prioritizing tools that meet these criteria:
1. **Executes on compromised Linux hosts** (pivoting, tunneling, post-exploitation, credential access, scanning from a jump box, container escape).
2. **Distinctive CLI surface**: relies on recognizable subcommands, flag combinations, or argument formats even when the binary is renamed (e.g., `/tmp/a`).
3. **High operational prevalence**: appears across multiple authoritative sources (`source_count >= 2`) or real-world intrusion reporting.

## 2. Per-Tool Source & CLI Analysis

Before writing any rule, record findings in `research/notes/<tool>.md`:
- **Inspect CLI parser code** in the upstream repository (Go `flag`/`cobra`/`pflag`, Python `argparse`/`click`, C `getopt`, Shell `getopts`) rather than guessing flags from memory.
- **Identify rename-resistant anchors**:
  - Unique subcommand + flag pairs (e.g., `client` + `R:socks`).
  - Specific argument syntax regexes (e.g., `R:<port>:<host>:<port>`).
  - Tool-specific long flags (`--fingerprint`, `--max-retry-interval`, `-vkey=`).
- **Separate low-signal vs. high-signal clauses**: pair generic short flags (`-p`, `-c`, `-l`) with stronger anchors so benign admin tools do not trigger alerts.

## 3. Rule Structure & Quality Checklist

- File path: `rules/linux/process_creation/proc_creation_lnx_<category>_<tool>_<focus>.yml`
- Valid UUID v4, `logsource: { category: process_creation, product: linux }`, concise `description`, and 1–3 high-level ATT&CK tactic tags.
- Include both a fallback binary-name selection (paired with subcommands) and rename-resistant CLI-flag selections.
- Validate YAML syntax and regex patterns (positive + negative test strings) before committing.
- Update `rule_status` (`done`) and `rule_path` in `research/linux_hacktools_catalog.csv` (and re-run `scripts/collect_catalog.py` when refreshing).
