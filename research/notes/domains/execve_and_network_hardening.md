# Engineering Audit Note: Linux `execve` Reality, POSIX Flags & Network Source Hardening

Lessons applied proactively across all host and network rules after red-teaming our initial drafts.

## 1. Linux `execve` / `argv` Realities (Host Rules)

| Trap in Shallow Sigma Rules | Real Linux Kernel / `auditd` Behavior | Hardening Fix Applied |
| :--- | :--- | :--- |
| Matching `Image: /mysqldump` + `CommandLine: > /tmp/...` | Shell eats `>` before `execve`; `mysqldump`'s `argv` never contains `>`. | Split into **direct CLI flags** (`-r`, `--result-file`, `-f`, `-o`, `--rdb`) AND **shell-wrapper redirection** (`Image` is `/sh`/`/bash` with `mysqldump` + `>` + dest). |
| Requiring `mount /dev/sd` AND `chroot` in one `CommandLine` | Interactive container escapes execute `mount` and `chroot` as **two separate `execve` calls**. | Separated `mount` of host block device to `/mnt`/`/tmp`/`/host` and `chroot` into `/mnt`/`/host`/`/tmp` as independent selections. |
| Matching `LD_PRELOAD=/tmp/x.so` generically in `CommandLine` | `LD_PRELOAD=... ./bin` enters `envp`, not `argv`; only appears in `argv` via `sudo`/`env`/`sh -c`. | Explicitly scoped to `sudo`/`env`/shell wrappers. |
| Space-delimited short flags (`' -e /'`, `' -T '`, `' -c '`, `' -R '`) | POSIX `getopt` permits attached/combined short options (`-e/bin/sh`, `-T/etc/shadow`, `-c"..."`, `-R/tmp/x`, `nsenter -t1 -muinp`). | Added attached-flag patterns and standalone interactive `mkfifo /tmp/...` detection. |

## 2. Source-Verified Network DNS Hardening

Applied the same multi-source methodology from OAST across all remaining DNS rules:
- **Tunnels (`net_dns_public_tunnel_and_reverse_proxy.yml`)**: Verified against Maltrail `port_proxy.txt`, SigmaHQ (`cloudflared`, `devtunnels`, `vscode_tunnel`), plus domestic FRP services (`natfrp.cloud`, `sakurafrp`, `cpolar`, `natapp`, `openfrp`, `chmlfrp`, `oray`).
- **Mining Pools (`net_dns_cryptomining_pool_domains.yml`)**: Expanded to 46+ active root pool domains verified against Maltrail `crypto_mining.txt` and SigmaHQ Monero pools.
- **File Drop & Paste (`net_dns_temp_file_drop_and_bot_apis.yml`)**: Verified against SigmaHQ (`mega.nz`, `ufile.io`, `anonfiles`), OpenRASP, and common CLI exfil drops (`transfer.sh`, `0x0.st`, `tmpfiles.org`, `catbox.moe`, `gofile.io`, `pixeldrain.com`, `dpaste`, `rentry`, `paste.rs`).
- **DDNS (`net_dns_free_dynamic_dns_providers.yml`)**: Expanded across full No-IP, DuckDNS, Dynu, FreeDNS/Afraid, Dynv6/deSEC, ClouDNS, and 3322 families.
- **Web URI Visibility Boundary (`web_jndi_expression_and_rce_uri_probes.yml`)**: Added nested obfuscated lookup patterns (`${${lower:j}`, `${${::-j}`, URL-encoded `jndi%3a`), while noting that header/body-only attacks require WAF or host-side Layer-1 RCE coverage.
