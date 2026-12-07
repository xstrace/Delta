# High-Value Reference Projects for Long-Term Research

Curated open-source detection, telemetry, and adversary-tooling repositories worth tracking continuously for rule design patterns, blind-spot analysis, and Linux telemetry benchmarks.

## 1. Detection Rule Benchmarks (Gap & Quality Comparison)

| Project | URL | Research Value |
| :--- | :--- | :--- |
| **SigmaHQ / sigma** | https://github.com/SigmaHQ/sigma | Official Sigma schema, directory conventions, naming rules, and baseline Linux `process_creation` rules for gap comparison. |
| **Elastic Detection Rules** | https://github.com/elastic/detection-rules | High-fidelity Linux EQL/KQL behavioral rules; strong reference for reducing false positives and modeling parent-child execution chains. |
| **Falco Rules** | https://github.com/falcosecurity/rules | Runtime syscall/process detection for Linux & containers; great reference for container escape and post-exploitation signals. |
| **Wazuh Ruleset** | https://github.com/wazuh/wazuh | Auditd and Linux host-based detection patterns across common server workloads. |
| **Splunk Security Content** | https://github.com/splunk/security_content | Well-documented analytic stories with attack datasets and validation notes. |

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
