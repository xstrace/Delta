# Network Detection Playbook (6-Field Telemetry Schema)

Practical detection design constrained to the exact network telemetry fields available in production—using fast, non-regex string matching and avoiding noisy stateless rules where aggregation or threat-intel feeds belong.

## Available Telemetry Schema

- **Flow / Firewall**: `SourceIp`, `SourcePort`, `DestinationIp`, `DestinationPort`
- **HTTP / Proxy / Web**: `cs-uri` / `url` (request URI/path + query string)
- **DNS**: `query` / `QueryName` (queried domain name)

---

## 1. DNS Query Rules (`rules/network/dns/`) — Highest ROI

DNS queries provide the highest signal-to-noise ratio for static, non-regex Sigma rules:

| Rule Theme | Concrete String Signals (`query\|endswith` / `contains`) | Why It Works |
| :--- | :--- | :--- |
| **OAST / Blind RCE & SSRF Callback Platforms** | `.dnslog.cn`, `.ceye.io`, `.interact.sh`, `.oast.pro`, `.oast.live`, `.oast.site`, `.oast.online`, `.oast.fun`, `.oast.me`, `.burpcollaborator.net`, `.canarytokens.com`, `.webhook.site`, `.requestbin.net`, `.eyes.sh` | Virtually zero legitimate use on production servers; catches blind RCE/SSRF/Log4j probes immediately. |
| **Public Tunneling & Reverse Proxy Services** | `.ngrok.io`, `.ngrok-free.app`, `.trycloudflare.com`, `.serveo.net`, `.localtunnel.me`, `.localhost.run`, `.natappfree.cc`, `.cpolar.cn`, `.cpolar.top`, `.pinggy.link`, `.bore.pub` | Rename-resistant detection of attacker egress tunnels regardless of binary name. |
| **Cryptomining Pool Domains** | `.nanopool.org`, `.supportxmr.com`, `.minexmr.com`, `.hashvault.pro`, `.herominers.com`, `.2miners.com`, `.f2pool.com`, `.nicehash.com`, `.c3pool.com`, `.moneroocean.stream`, `xmrpool.` | Near-zero false positives on enterprise/production Linux servers. |
| **Public Paste / Temp File Hosting & Bot APIs** | `transfer.sh`, `file.io`, `0x0.st`, `bashupload.com`, `temp.sh`, `pastebin.com`, `paste.ee`, `gofile.io`, `catbox.moe`, `api.telegram.org`, `discord.com` | Detects staging downloads and lightweight exfiltration/C2 on servers without chat-bot workloads. |
| **Free Dynamic DNS (DDNS) Providers** | `.duckdns.org`, `.no-ip.org`, `.ddns.net`, `.hopto.org`, `.zapto.org`, `.dynu.net`, `.f3322.net` | Medium-high signal for C2/callback infrastructure on production servers. |

---

## 2. URL / Web Access Rules (`rules/web/`) — Fast String Signatures

Focusing strictly on high-confidence URI patterns without slow regexes:

| Rule Theme | Concrete URI Signals (`cs-uri\|contains`) | FP Notes |
| :--- | :--- | :--- |
| **Path Traversal & Sensitive File Reads** | `../../`, `%2e%2e%2f`, `%252e%252e`, `/etc/passwd`, `/etc/shadow`, `/.env`, `/.git/config`, `/proc/self/environ`, `WEB-INF/web.xml` | Pair traversal markers with sensitive filenames or repeated traversal sequences. |
| **JNDI / Expression / Command Injection Probes** | `${jndi:ldap://`, `${jndi:rmi://`, `${jndi:dns://`, `Runtime.getRuntime`, `ProcessBuilder`, `class.module.classLoader`, `auto_prepend_file`, `allow_url_include`, `php://input`, `php://filter`, `/cgi-bin/.%2e/` | Extremely distinctive exploit strings; safe for pure `contains` matching. |
| **High-Risk Exposed Management & Actuator Endpoints** | `/actuator/env`, `/actuator/heapdump`, `/actuator/jolokia`, `/actuator/gateway/routes`, `/druid/index.html`, `/invoker/JMXInvokerServlet`, `/console/css/` | High signal when accessed from external/untrusted `SourceIp` ranges. |
| **Webshell Static-Dir Execution & Command Params** | Static upload dirs (`/uploads/`, `/images/`, `/static/`, `/avatars/`) ending in `.php`/`.jsp`/`.jspx`, or query strings containing `?cmd=`, `&cmd=`, `whoami`, `cat%20/etc/` | Tune against legacy CMS admin routes if needed. |
| **Outbound Cloud IMDS or Script Staging URLs** | Outbound HTTP requests to `169.254.169.254/latest/meta-data/iam/`, `100.100.100.200/latest/meta-data/ram/`, or raw IP URLs ending in `.sh` / `.elf` | Applicable when proxy/egress HTTP logs capture outbound requests. |

---

## 3. Flow / Firewall Rules (`rules/network/firewall/`) — Strict Scope Discipline

With only 4-tuple (`SourceIp`, `SourcePort`, `DestinationIp`, `DestinationPort`), keep static Sigma rules strictly to **high-signal, non-noisy cases**:

- **Suitable for Stateless Sigma**:
  1. **Outbound connections to cloud IMDS IPs** (`169.254.169.254`, `100.100.100.200`) from container/app subnets.
  2. **External/untrusted `SourceIp` reaching sensitive internal service ports** (`2375` Docker API, `10250` Kubelet, `6379` Redis, `9200` Elasticsearch, `27017` MongoDB, `11211` Memcached, `5005` JDWP).
  3. **Production servers initiating outbound connections to notorious mining/reverse-shell ports** (`3333`, `4444`, `5555`, `14444`, `31337`, `45700`) toward non-RFC1918 public IPs.
- **Not Suitable for Stateless Sigma** (better handled by SIEM correlation/aggregation or TI feeds):
  - Port scanning, brute-force volume, C2 beaconing periodicity, large byte-volume exfiltration, and dynamic IOC IP/domain blocklists.
