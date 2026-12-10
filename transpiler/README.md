# Delta Elastic -> Unified IR -> Splunk SPL / Sigma Transpiler

Zero-dependency Python compiler implementing the **Hybrid Deterministic Compiler + Targeted AI Semantic Rewrite** pipeline for converting Elastic Detection Rules (`network`, `linux`, `windows`) into **Splunk SPL** and **Sigma YAML** for **internal defensive use** (retaining `Elastic License 2.0` attribution notices).

## Architecture

```text
Elastic TOML (EQL / KQL / threshold / new_terms)
   │  transpiler/parser.py  (Zero-dep recursive-descent EQL + KQL parser)
   ▼
Unified Detection IR  (transpiler/ir.py -> *.ir.json)
   │  + Automatic Semantic Diagnostics:
   │    - UNMAPPED_FIELDS (telemetry gap)
   │    - ARGS_ARRAY_TO_STRING_RISK / SHORT_FLAG_SUBSTRING_FP_RISK
   │    - SINGLE_CHAR_WILDCARD_QMARK_RISK (?decode, ?:\ProgramData\*)
   │    - SEQUENCE_COMPILED_TO_STATS_CORRELATION / NEW_TERMS_REQUIRES_BASELINE_LOOKUP
   ├──▶ transpiler/emit_splunk.py -> Splunk SPL (*.spl)
   │      [single, threshold+cardinality, sequence->stats, new_terms->lookup, CIDR->cidrmatch]
   └──▶ transpiler/emit_sigma.py  -> Sigma YAML (*.sigma.yml)
          [single-event, zero-regex, multi-platform logsource, |cidr]
```

## Full-Corpus Benchmark (`external/elastic-detection-rules/rules/{network,linux,windows}/`, 946 rules)

| Domain | Total Rules | Non-ES\|QL (EQL/KQL) | AST Parsed OK | ES\|QL Skipped | Splunk Profile | Splunk Clean / Needs Review | Sigma Emitted (Clean / Review) |
| :--- | :---: | :---: | :---: | :---: | :--- | :---: | :---: |
| **Network** | 68 | 46 | **46 / 46 (100.0%)** | 22 | `splunk_network_6field` | 0 / 46 | 16 (0 / 16) |
| **Linux** | 377 | 365 | **365 / 365 (100.0%)** | 12 | `splunk_linux_5field` | 39 / 326 | 232 (17 / 215) |
| **Windows** | 501 | 462 | **462 / 462 (100.0%)** | 39 | `splunk_windows_sysmon` | 101 / 361 | 338 (45 / 293) |
| **Total** | **946** | **873** | **873 / 873 (100.0%)** | **73** | — | **140 / 733** | **586 (62 / 524)** |

> Why are Network `0 clean` on `splunk_network_6field`? Because Elastic network rules embed vendor-integration selectors (`panw.panos.type`, `network.application`, `network.transport`, `http.request.method`, `user_agent.original`) outside the 6-field schema (`src_ip, src_port, dst_ip, dst_port, url, dns_query_domain`). The compiler preserves them explicitly as `UNMAPPED_*` so a targeted AI/human pass can strip Elastic-specific vendor predicates without silent logic loss.

## Usage

```bash
# Run full 946-rule AST parse & emitter benchmark across network, linux, windows
python3 transpiler/cli.py --benchmark

# Run the 15-rule multi-platform demo (5 network + 5 linux + 5 windows)
python3 transpiler/cli.py --demo
```

Demo outputs (`.ir.json`, `.spl`, `.sigma.yml`, and `demo_summary.json`) are saved under `transpiler/demo_output/{network,linux,windows}/`.
