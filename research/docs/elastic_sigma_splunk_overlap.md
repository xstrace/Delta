# Linux Detection Rules Overlap Benchmark: Elastic vs. SigmaHQ vs. Splunk Security Content

Empirical comparison measured directly across live Linux rule corpora:
- **Elastic Detection Rules** (`rules/linux/`): **377 rules**
- **SigmaHQ** (`rules/linux/` + `rules-threat-hunting/linux/` + Linux `rules-emerging-threats/`): **251 rules**
- **Splunk Security Content** (Linux endpoint & auditd detections): **213 rules** *(188 unique rule stems after deduplicating `linux_auditd_*` / Sysmon pairs)*

---

## 1. Quantitative Overlap Summary

| Metric | Elastic | SigmaHQ | Splunk | All 3 Overlap | E ∩ S | E ∩ P | S ∩ P |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Linux Rules Count** | 377 | 251 | 213 | — | — | — | — |
| **Fine-Grained Framework Coverage** *(Union = 234)* | 192 (82.1%) | 106 (45.3%) | 81 (34.6%) | **41 (17.5%)** | 75 *(Jaccard 0.34)* | 64 *(Jaccard 0.31)* | 47 *(Jaccard 0.34)* |
| **High-Level Technique Coverage** *(Union = 123)* | 103 (83.7%) | 80 (65.0%) | 60 (48.8%) | **38 (30.9%)** | 64 *(Jaccard 0.54)* | 51 *(Jaccard 0.46)* | 43 *(Jaccard 0.44)* |
| **50 Core Linux Attack Behaviors** | **50/50 (100%)** | **42/50 (84%)** | **38/50 (76%)** | **33/50 (66%)** | 42 *(Jaccard 0.84)* | 38 *(Jaccard 0.76)* | 33 *(Jaccard 0.70)* |

### Unique Coverage Share (Fine-Grained Union = 234)
- **Unique to Elastic**: **94 (40.2%)**
- **Unique to SigmaHQ**: **25 (10.7%)**
- **Unique to Splunk**: **11 (4.7%)**
- **Asymmetric Inclusion**: Elastic covers **70.8%** of SigmaHQ's fine-grained coverage (**80.0%** high-level) and **79.0%** of Splunk's fine-grained coverage (**85.0%** high-level).

---

## 2. Where They Overlap vs. Where Each Is Irreplaceable

### High-Overlap Commodity Core (All 3 Cover ~66% of Behaviors)
Classic Linux host signals are heavily duplicated across all three repos: `sudo` abuse, `cron`/`systemd` persistence, `curl`/`wget` staging, `base64` decode, basic reverse shells, `chmod +s` SUID, kernel modules (`insmod`/`modprobe`), log clearing, and web server spawning shells.

### Each Ecosystem's Distinct Strengths

| Ecosystem | Unique Strengths / Blind Spots Filled | Primary Weakness |
| :--- | :--- | :--- |
| **Elastic Detection Rules** | **Container escape** (17 vs 0/0), **K8s/runtime abuse** (20 vs 0/0), **fileless `/memfd` & `/dev/shm`** (64 vs 3/5), **DB dump & cloud/rclone exfil** (31 vs 9/0), **proxy/tunneling** (23 vs 6/2), **Polkit** (16 vs 1/5), multi-event `sequence` & `new_terms`. | Heavy reliance on Elastic Defend fields (`process.args` array, `file.Ext.*`, `entity_id`) and ELv2 license. |
| **SigmaHQ** | Fastest **emerging threats & supply-chain CVEs** (npm/pip compromises, Node/Next.js, SAP NetWeaver, Confluence, Spark), richest **GTFOBins** shell-escape catalog, strong **firewall-disable** & **Ransomware/ESXi** rules, vendor-neutral YAML. | Virtually zero container-escape/K8s depth; single-event stateless only. |
| **Splunk Security Content** | Best out-of-the-box **`auditd` + `Sysmon for Linux` dual-telemetry pairs**, unique Linux auditd ideas (`CurrentDirectory` web-root shell, `aa-exec`, `doas`, Ghostscript), native `tstats` CIM performance & RBA scoring. | Narrowest breadth on Linux (zero container/K8s/cloud-exfil/cryptominer rules in Linux endpoint pack). |

---

## 3. Practical Takeaway for Building an Internal Detection Stack

- **Never pick just one expecting full coverage**, and **never blindly merge all three** (massive duplication on the 33 core behaviors).
- **Optimal Combination**: Use **Elastic** as the primary behavioral backbone (especially container escape, K8s, fileless/memfd, tunneling, exfiltration), supplement with **SigmaHQ** for **emerging CVEs / supply-chain / GTFOBins / DNS OAST**, and borrow **Splunk's** `auditd`-native ideas (`CurrentDirectory`, `aa-exec`, `doas`) where `ParentImage` is weak.
