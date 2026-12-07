# Delta

Original, high-signal Sigma detection rules repository aligned with SigmaHQ directory conventions—engineered for **zero regexes (`|re` forbidden)**, **strict telemetry field allowlists**, and **false-positive balance**.

## Directory Structure

```text
Delta/
├── rules/
│   ├── linux/
│   │   └── process_creation/        # 33 Linux host rules across 7 core intrusion domains
│   ├── network/
│   │   ├── dns/                     # 5 DNS query rules (OAST, tunnels, pools, paste, DDNS)
│   │   └── firewall/                # 2 4-tuple flow rules (mgmt ports, outbound mining/IMDS)
│   └── web/
│       └── webserver_generic/       # 4 URL/URI exploitation & webshell rules
├── research/                        # Structured research hub (see research/README.md)
│   ├── docs/                        # Architecture, methodology, data sources & playbooks
│   ├── catalogs/                    # Master 44-rule inventory + technique/tool tracking CSVs
│   └── notes/                       # Domain FP engineering notes
├── scripts/
│   ├── validate_rules.py            # Multi-logsource linter, field/no-regex enforcer & TP/FP tests
│   ├── collect_catalog.py           # Automated 6-source hacktools collector (archived ref)
│   └── collect_gtfobins.py          # Automated GTFOBins binary capability extractor
└── README.md
```

## Engineering Invariants (Enforced by `scripts/validate_rules.py`)

- **Strict Field Allowlists**:
  - `process_creation` (Linux): `ParentImage`, `CurrentDirectory`, `Image`, `CommandLine`, `User` (no `ParentCommandLine`).
  - `dns`: `query`.
  - `webserver`: `cs-uri`, `c-ip`.
  - `firewall`: `src_ip`, `src_port`, `dst_ip`, `dst_port`.
- **Zero Regexes**: Only fast string/CIDR matchers (`exact`, `contains`, `contains|all`, `startswith`, `endswith`, `cidr`).
- **Canonical Baselines & Disjoint Parents**: Layer-1 RCE parent daemons (56 daemons) are strictly disjoint and share identical child-process baselines.

## Quick Validation

```bash
python3 scripts/validate_rules.py
```
