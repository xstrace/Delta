# Delta Linux Detection Rule Architecture

To avoid rule drift, copy-paste inconsistencies, and duplicate alerts across domains, all Linux `process_creation` rules follow a **Two-Layer Orthogonal Architecture**.

## 1. Strict Linux Telemetry Field Allowlist (Enforced by `scripts/validate_rules.py`)

To stay 100% compatible with standard Linux `auditd`, eBPF, and Sysmon for Linux telemetry, rules may ONLY use these 5 fields (`ParentCommandLine` is explicitly forbidden):
- `ParentImage` (parent executable path)
- `CurrentDirectory` (process working directory / `cwd`)
- `Image` (process executable path)
- `CommandLine` (process command line / `argv`)
- `User` (username / UID)

**Allowed Modifiers (No Regex)**: For detection-engine performance, only fast string matchers (`exact`, `contains`, `contains|all`, `startswith`, `endswith`) are permitted. `|re` regex modifiers are explicitly forbidden and rejected by `scripts/validate_rules.py`.

## 2. Two-Layer Separation of Concerns

| Layer | Responsibility | Design Principle |
| :--- | :--- | :--- |
| **Layer 1: Execution Context & Boundary Violations** | Detects *who should not spawn what* (App RCE, webshells, supply-chain hooks). | Parent daemons are **strictly mutually exclusive** across trust tiers and share **identical canonical child baselines**. Never embeds reverse-shell or obfuscation strings. |
| **Layer 2: Parent-Agnostic Attack Mechanics** | Detects *inherently malicious command patterns* regardless of parent process (pipe-to-shell, obfuscation, memfd, reverse shells, privilege escalation, data exfiltration). | Written once, tuned once. Co-firing with Layer 1 forms a clean attack chain (Entry + Action) instead of duplicate alerts. |

## 2. Canonical Child Process Baselines (Enforced by `scripts/validate_rules.py`)

Every Layer-1 parent-child rule must use these exact canonical lists without ad-hoc omissions:

- **`SHELLS`** (8): `/sh`, `/bash`, `/dash`, `/zsh`, `/ksh`, `/ash`, `/rbash`, `/busybox`
- **`NET_TOOLS`** (10): `/curl`, `/wget`, `/fetch`, `/lwp-download`, `/tftp`, `/ftp`, `/nc`, `/ncat`, `/netcat`, `/socat`
- **`RECON_TOOLS`** (8): `/whoami`, `/id`, `/uname`, `/hostname`, `/ifconfig`, `/ip`, `/ss`, `/netstat`
- **`INTERPRETERS`** (7): `/python`, `/python2`, `/python3`, `/perl`, `/ruby`, `/php`, `/lua`
- **`INLINE_FLAGS`** (3): ` -c `, ` -e `, ` -r `

## 3. Layer-1 Parent Trust Tiers (Mutually Exclusive)

| Tier | Rule | Parent Scope | Child Baseline Applied |
| :--- | :--- | :--- | :--- |
| **Zero-Tolerance (`critical`)** | `proc_creation_lnx_rce_zero_tolerance_daemon_child.yml` | Databases, caches, mail, print, SMB/DNS/proxy, media/doc parsers, SAP ERP (`disp+work`/`sapstartsrv`) | `SHELLS + NET_TOOLS + RECON_TOOLS + INTERPRETERS` |
| **Web Servers (`high`)** | `proc_creation_lnx_rce_webserver_susp_child.yml` | Nginx, Apache/HTTPD, PHP-FPM/CGI, Caddy, OpenResty, Lighttpd, LiteSpeed | `SHELLS + NET_TOOLS + RECON_TOOLS + INTERPRETERS(inline)` |
| **JVM & App Workers (`high`)** | `proc_creation_lnx_rce_app_jvm_runtime_child.yml` | Java/JVM & Node/WSGI/ASGI/Ruby/.NET/Broker workers (CI/build excluded via `User` + `CurrentDirectory`) | All runtimes: `NET_TOOLS + RECON_TOOLS + INTERPRETERS(inline)`; JVM servers (`User`/`CurrentDirectory` match): also `SHELLS` |
| **Decoupled Web Context (`high`)** | `proc_creation_lnx_rce_web_cwd_and_service_user.yml` | Fallback when `ParentImage` is absent (`CurrentDirectory` in web root or web service `User`) | `SHELLS(-c/-i in web CWD) + NET_TOOLS + RECON_TOOLS + INTERPRETERS(inline)` |
| **App & Supply-Chain Mechanics (`high`)** | `proc_creation_lnx_rce_supply_chain_and_app_abuse.yml` | `npm`/`pip`/`bun` hooks, `git` config injection, PHP ini injection, service-spawned OS pkgmgr/cron/DNS stagers, AI/MCP servers | Domain-specific high-signal invocations |

## 4. Layer-2 Generic RCE Execution & Staging Rules (3 Rules)

- `proc_creation_lnx_exec_remote_download_pipe_shell.yml` — Remote HTTP(S) download piped directly into shells/interpreters.
- `proc_creation_lnx_exec_encoded_obfuscated_payload.yml` — Base64/hex decode-to-shell, inline interpreter decode+exec, `$IFS` and `rev | sh` obfuscation.
- `proc_creation_lnx_exec_memfd_temp_and_staging_http.yml` — Fileless `/memfd:` / `(deleted)` execution, service staging in `/tmp` & `/dev/shm`, and ad-hoc HTTP staging servers.
