# Domain Research Note: OAST, DNSLog, DNS Rebinding & Webhook Callbacks

## 1. Source Provenance (7 Offensive & Defensive Sources Cross-Checked)

| Source | Key Contributions |
| :--- | :--- |
| **ProjectDiscovery Interactsh** (`pkg/client/client.go`) | Verified default public servers (`oast.pro/live/site/online/fun/me`, `interact.sh`, `interactsh.com`). |
| **SigmaHQ** (`net_dns_external_service_interaction_domains.yml`) | Actual backend callback domains behind `dig.pm` (`.ddns.1443.eu.org`, `.ddns.bypass.eu.org`, `.ddns.xn--gg8h.eu.org`), `dnslog.org` (`.log.dnslog.pp.ua`, `.log.dnslog.qzz.io`, `.log.dnslogs.dpdns.org`, `.log.nat.cloudns.ph`), `dnslog.ink` (`.digimg.store`), `javaweb.org` (`.dns.su18.org`, `.p8.lol`), `dnshook.site`, `gobygo.net`, `instances.httpworkbench.com`. |
| **Baidu OpenRASP** (`plugins/official/plugin.js`) | Production domestic DNSLog & RASP blocklist (`.vuleye.pw`, `.exeye.io`, `.tu4.org`, `.2xss.cc`, `.godns.vip`, `.0kee.360.cn`, `.xn--9tr.com`, `.r87.me`, `.bxss.me`, wildcard-IP SSRF bypass domains). |
| **WGPSEC (`AboutSecurity`)** | Domestic red-team OOB dictionary (`tu4.org`, `eyes.sh`, `gobygo.net`, `ceye.io`, `dnslog.cn`, `hookbin.com`, `sslip.io`, `nip.io`). |
| **Fastly / Signal Sciences** (`xcelerate-threat-hunt`) | Commercial DAST & Blind-XSS OAST domains (Invicti `r87.me`, Acunetix `bxss.me`, AppCheck `ptst.io`, `bxss.in`, `xss.ht`, `xss.report`). |
| **PostHog SSRF Defense** (`oob_domains.json`) | DNS-rebinding attack domains (`rbndr.us`, `1u.ms`). |
| **Zeek Agentic Detections** (`out-of-band-lookups.zeek`) | Critical bypass insight: exclude only **exact** `polling.oastify.com` / `polling.burpcollaborator.net` rather than substring `contains`, preventing attackers from bypassing detection by prepending `polling.` to a payload subdomain. |

## 2. Why Split Into Two Rules Instead of One?

1. **[net_dns_oast_blind_rce_callback_domains.yml](../../../rules/network/dns/net_dns_oast_blind_rce_callback_domains.yml) (`high`, 51 pure OAST domains)**:
   - Pure vulnerability-testing callback infrastructure (Interactsh, Burp, commercial DAST, Blind XSS, domestic DNSLog). Essentially zero legitimate business traffic on production Linux servers.
2. **[net_dns_ssrf_rebinding_and_webhook_inspectors.yml](../../../rules/network/dns/net_dns_ssrf_rebinding_and_webhook_inspectors.yml) (`medium`, 24 rebinding/wildcard-IP/webhook domains)**:
   - Different attack mechanics (`rbndr.us` / `1u.ms` defeat TOCTOU SSRF checks; `nip.io` / `sslip.io` bypass IP-literal SSRF filters) and different FP profile (dev/K8s clusters and developers legitimately use `nip.io`, `webhook.site`, `pipedream.net`).

## 3. Known Blind Spots & Attacker Evasion Boundaries

- **Self-hosted OAST**: Attackers running private `interactsh-server`, `godnslog`, `RevSuit`, or `yaklang` on their own custom domains will **never** match static public OAST domain lists.
- **Mitigation**: Pair public OAST DNS rules with host-side RCE process rules (Layer 1) and SIEM-level DNS anomaly detection (newly registered domains, high-entropy/long subdomain labels, NXDOMAIN spikes from servers).
- **Tenable/Nessus OAST**: Excluded bare `.nessus.org` from the pure OAST rule because legitimate Nessus agents resolve `plugins.nessus.org` and `downloads.nessus.org`.
