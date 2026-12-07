# High-Value Reference Projects for Long-Term Research

Curated open-source detection, telemetry, and adversary-tooling repositories worth tracking continuously for rule design patterns, blind-spot analysis, and Linux telemetry benchmarks.

## 1. Detection Rule Benchmarks (Gap & Quality Comparison)

| Project | URL | Real-World Linux Coverage & Research Value |
| :--- | :--- | :--- |
| **SigmaHQ / sigma** | https://github.com/SigmaHQ/sigma | Official Sigma schema & naming; `rules/linux/process_creation` (~123 rules) plus `rules-emerging-threats` (~36 high-value Linux CVE/supply-chain rules: Confluence, Spark, SAP NetWeaver, Next.js/Node, `sshd`, npm/pip supply chain). |
| **Elastic Detection Rules** | https://github.com/elastic/detection-rules | Strongest open-source Linux host/container behavioral rulebase (~379 Linux rules); rich coverage of PrivEsc, container escapes, sudo/SUID, and web/app child-process chains. |
| **Splunk Security Content** | https://github.com/splunk/security_content | Very strong Linux auditd/endpoint + web/app detections (~437 Linux/web/app rules); uniquely covers web working-directory shell exec, `aa-exec`, `doas`, Ghostscript/PHP inline RCE, and emerging AI/MCP server exec. |
| **Falco Rules** | https://github.com/falcosecurity/rules | Best cloud-native & container runtime Linux rules (~96 rules across core/incubating/sandbox): IMDS metadata theft, `kubectl cp` exfil, container drift, DB/web child spawning, npm install network hooks. |
| **Microsoft Azure Sentinel** | https://github.com/Azure/Azure-Sentinel | Massive catalog (~4,300+ rules/hunting queries), primarily Windows/Azure/M365-centric; Linux-specific process rules are sparser, but high-value cross-platform concepts exist (renamed `rclone`, password-protected archive staging, PHP shell spawn, webshell drop/enrichment, code repo exfil). |
| **Panther Analysis** | https://github.com/panther-labs/panther-analysis | Clean Python-based detection-as-code (`osquery_rules` + cloud/Linux); useful reference for Osquery process telemetry logic. |
| **Wazuh Ruleset** | https://github.com/wazuh/wazuh | Auditd and Linux host-based detection patterns across common server workloads. |

## 2. Linux Telemetry & Schema Tooling

| Project | URL | Research Value |
| :--- | :--- | :--- |
| **pySigma** | https://github.com/SigmaHQ/pySigma | Official Sigma validation, linting, and backend conversion engine (useful for CI checks). |
| **Sysmon for Linux** | https://github.com/Sysinternals/SysmonForLinux | Primary Linux `process_creation` log producer aligned with Sigma field mappings (`Image`, `CommandLine`, `ParentImage`, `User`). |
| **Linux Auditd / Laurel** | https://github.com/threathunters-io/laurel | Structured `execve` audit logging that reconstructs full command lines cleanly for SIEM/Sigma ingestion. |
| **Tetragon (Cilium)** | https://github.com/cilium/tetragon | eBPF-based Linux process execution and network/file runtime observability. |

## 3. Adversary Emulation & Validation

| Project | URL | Research Value |
| :--- | :--- | :--- |
| **Atomic Red Team** | https://github.com/redcanaryco/atomic-red-team | Standardized Linux test cases to verify rule triggers and telemetry fields safely in lab environments. |
| **GTFOBins** | https://gtfobins.github.io/ | Reference for native Linux binary abuse patterns (helps separate benign admin usage from malicious flags). |
| **HackTricks (Linux)** | https://book.hacktricks.wiki/ | Real-world operator command cheat sheets showing exact CLI flag combinations used in practice. |
