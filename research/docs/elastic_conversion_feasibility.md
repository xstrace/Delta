# Elastic Detection Rules (Linux) -> Sigma / Splunk SPL Conversion Feasibility Report

Quantitative assessment based on programmatic parsing of all **377 Linux rules** in `external/elastic-detection-rules/rules/linux/` via [scripts/analyze_elastic_linux.py](../../scripts/analyze_elastic_linux.py). Per-rule breakdown is saved in [elastic_linux_feasibility.csv](../catalogs/elastic_linux_feasibility.csv).

---

## 1. Corpus Breakdown (377 Linux TOML Rules)

| Dimension | Breakdown |
| :--- | :--- |
| **Rule Type** | `eql`: **297 (78.8%)** (234 single-event + 63 `sequence`) · `new_terms`: **48 (12.7%)** · `query` (KQL): **17 (4.5%)** · `esql`: **12 (3.2%)** · `threshold`: **3 (0.8%)** |
| **Telemetry Domains** *(non-exclusive)* | `process`: 357 (94.7%) · `auditd`: 100 (26.5%) · `file`: 86 (22.8%) · `network`: 42 (11.1%) · `auth`: 14 (3.7%) |
| **Structural Blockers** | `process.parent.args/command_line`: **80 (21.2%)** · Elastic proprietary `Ext`/`entity_id`: **68 (18.0%)** · EQL `sequence`: **63 (16.7%)** · `new_terms`: **48 (12.7%)** · `regex`: **12 (3.2%)** |
| **Array vs String CLI** | `process.args` (tokenized array): **190 (50.4%)** vs `process.command_line` (flat string): **63 (16.7%)** |

---

## 2. Conversion Feasibility Matrix

| Target Format | Direct | Adaptable / Correlated | Hard / Blocked | Practical Ceiling |
| :--- | :---: | :---: | :---: | :---: |
| **Generic Sigma YAML** *(all Linux log sources)* | **218 (57.8%)** | 36 (9.5%) | 123 (32.6%) | **~67%** *(stateless rules only)* |
| **Delta 5-Field Process Sigma** *(`ParentImage`/`CurrentDirectory`/`Image`/`CommandLine`/`User`, zero regex)* | **92 (24.4%)** | 76 (20.2%) | 209 (55.4%) | **~44.6% (168 rules)** |
| **Splunk SPL** *(search + stats/transaction + lookups)* | **232 (61.5%)** | 77 (20.4%) | 68 (18.0%) | **~81.9% (309 rules)** *(if file/net/auditd telemetry exists)* |

---

## 3. Core Technical Hurdles (Why Blind Auto-Conversion Fails)

1. **`process.args` Array -> Flat `CommandLine` Semantic Trap (Affects 50.4% of rules)**
   - Elastic checks exact array elements (`process.args == "-i"`). Blindly translating that to Sigma `CommandLine|contains: '-i'` causes severe false positives (`-ignore`, `--input`). Conversion requires token-aware rewriting or Splunk multi-value `split()`.
2. **Multi-Event Statefulness (`sequence` 16.7% + `new_terms` 12.7% = ~30%)**
   - Standard single-event Sigma cannot express `sequence by host.id, process.entity_id with maxspan=3s` or `new_terms` historical novelty.
   - **Splunk SPL handles both much better**: `sequence` maps to `stats`/`transaction`/`streamstats` (with performance tuning), and `new_terms` maps cleanly to scheduled lookup/KVStore baselines.
3. **Telemetry & Proprietary Field Gaps (`ParentCommandLine` 21.2% + Elastic `Ext` 18.0%)**
   - 80 rules rely on `process.parent.args`/`process.parent.command_line` (absent in basic Linux `auditd` `execve` logs).
   - 68 rules depend on Elastic Defend-specific enrichments (`process.entity_id`, `file.Ext.original.extension`, `file.Ext.header_bytes`, `file.Ext.entropy`, `user.Ext.real.id`) which neither Sigma nor Splunk can evaluate unless the endpoint agent produces equivalent fields.
4. **Wildcards & Regex**
   - 280/377 rules use EQL `like` / KQL wildcards (`*`), which map cleanly to Sigma `contains`/`startswith`/`endswith` without regex; only 12 rules (3.2%) actually use regex.

---

## 4. Licensing Note (`Elastic License 2.0`)

`elastic/detection-rules` is licensed under **Elastic License 2.0 (ELv2)** (not Apache-2.0/MIT). It is suitable for internal research, benchmarking, and private defensive use, but **cannot be redistributed or repackaged as a hosted/managed detection product**. Treat the submodule as a research reference and author independent detection logic for distributable rules.

---

## 5. Strategic Recommendation

- **If targeting Sigma (5-field Linux process telemetry)**: Do **NOT** build a blind full-repo converter. Instead, filter `elastic_linux_feasibility.csv` to the **168 `Direct`/`Adaptable` process rules**, use a semi-automated EQL-to-Sigma helper to inspect logic and FP exclusions, and manually rewrite `process.args` checks cleanly.
- **If targeting Splunk SPL**: Feasibility is significantly higher (**~82%**), especially for `eql` single-event, `threshold`, `esql` (pipe syntax mirrors SPL), and `new_terms` (KVStore lookups)—**provided** Splunk ingests Linux `file`, `network`, and `auditd` logs mapped to Splunk CIM (`Endpoint.Processes`, `Endpoint.Filesystem`, `Network_Traffic`).
