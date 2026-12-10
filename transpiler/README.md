# Delta Elastic -> Unified IR -> Splunk SPL / Sigma Transpiler (MVP)

Zero-dependency Python prototype implementing the **Hybrid Compiler + AI Semantic Rewrite** pipeline for converting Elastic Detection Rules (`rules/linux/*.toml`) for **internal defensive use** (retaining `Elastic License 2.0` attribution notices).

## Architecture

```text
Elastic TOML (EQL / KQL / threshold / new_terms)
   │  transpiler/parser.py  (Zero-dep recursive-descent EQL + KQL parser)
   ▼
Unified Detection IR  (transpiler/ir.py -> *.ir.json)
   │  + Automatic Semantic Diagnostics (unmapped fields, short-flag FP risks, array->string)
   ├──▶ transpiler/emit_splunk.py  -> Splunk SPL (*.spl) [single, threshold+cardinality, sequence->stats, new_terms->lookup]
   └──▶ transpiler/emit_sigma.py   -> Sigma YAML (*.sigma.yml) [single-event, zero-regex]
```

## Full-Corpus Benchmark (`external/elastic-detection-rules/rules/linux/`, 377 rules)

- **AST Parse Rate (EQL + KQL)**: **361 / 365 (98.9%)** *(12 ES|QL rules skipped; 3 `sample by` + 1 unquoted colon KQL edge case)*
- **Parsed IR Breakdown**: `single=248`, `sequence=63`, `new_terms=47`, `threshold=3`
- **Splunk (`splunk_linux_5field`)**: **67** direct-clean + **294** compiled with explicit AI-rewrite diagnostic tags
- **Splunk (`splunk_cim`)**: **85** direct-clean + **276** compiled with explicit AI-rewrite diagnostic tags
- **Sigma (`sigma_linux_5field`)**: **232** single-event rules emitted (17 clean, 215 flagged for AI/manual adaptation)

## Usage

```bash
# Run full 377-rule AST parse & emitter benchmark
python3 transpiler/cli.py --benchmark --profile splunk_linux_5field

# Generate IR + Splunk SPL + Sigma YAML for the 5 representative demo rules
python3 transpiler/cli.py --demo --profile splunk_linux_5field
```

Outputs are saved in `transpiler/demo_output/` (`.ir.json`, `.spl`, `.sigma.yml`).

## Side-by-Side Example: Why Hybrid (Compiler + AI) Beats Either Alone

For `privilege_escalation_docker_escape_via_nsenter.toml`:

1. **Deterministic IR -> SPL output** (100% lossless AST + automatic risk flags):
   ```spl
   index=linux_execve UNMAPPED_process_entry_leader_entry_meta_type="container" cmdline="*nsenter*" (cmdline="*-t*" OR cmdline="*--target*") UNMAPPED_process_args_count>=4 NOT (UNMAPPED_process_parent_args="/opt/teleport/system/bin/teleport")
   ```
   *Diagnostics automatically raised*: `SHORT_FLAG_SUBSTRING_FP_RISK: '-t'`, `UNMAPPED_FIELDS: process.args_count, process.entry_leader.entry_meta.type, process.parent.args`.

2. **After targeted AI semantic rewrite** (using only the 5-field Linux schema):
   ```spl
   index=linux_execve exe="*/nsenter" (cmdline="*-t 1*" OR cmdline="*-t1*" OR cmdline="*--target 1*" OR cmdline="*--target=1*") NOT parent_exe="*/teleport"
   | eval argc=mvcount(split(cmdline, " "))
   | where argc >= 4
   ```
