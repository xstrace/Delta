# Tool Research Note: Chisel

- **Upstream**: https://github.com/jpillora/chisel
- **Category**: Tunneling & Proxy (`P1`, 2 authoritative sources: BlackArch, Red-Teaming-Toolkit; widely observed in Linux intrusions)
- **Language / Binary**: Go static ELF binary (frequently uploaded and renamed on compromised Linux hosts)
- **Rule**: [proc_creation_lnx_pua_chisel_cli_flags.yml](../../rules/linux/process_creation/proc_creation_lnx_pua_chisel_cli_flags.yml)

## CLI Parser & Rename-Resistant Signatures

Chisel splits execution into two positional subcommands: `client` and `server`.

| Mode | Distinctive Flags / Syntax | Rename-Resistant Signal |
| :--- | :--- | :--- |
| `client` | `R:socks`, `R:udpsocks` | Very high — unique Chisel reverse SOCKS remote notation. |
| `client` | `R:(?:[\d\.]+:)?\d+:\S+:\d+` | High — Chisel reverse port-forwarding target format. |
| `client` | `--fingerprint`, `--max-retry-interval`, `--max-retry-count` | High — Chisel-specific SSH pinning and reconnect flags. |
| `server` | `--reverse` combined with `-p`/`--port`/`--socks5`/`--auth`/`--keygen`/`--keyfile`/`--tls-` | High — uncommon combination on standard Linux daemons. |

## False Positives & Evasion Notes

- **False positives**: Authorized developer/DevOps use of Chisel for jump-host tunneling.
- **Known evasion**: Attackers can compile custom builds with hardcoded connection parameters (zero CLI flags) or rename flags in a fork; those require network/binary-level detection rather than process CLI rules.
