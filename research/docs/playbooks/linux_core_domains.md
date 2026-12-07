# Linux Real-World Intrusion Detection Playbook (Core 4 Domains)

Practical, field-driven detection design for Linux `process_creation` telemetry—prioritizing high-frequency intrusion chains over academic framework coverage.

---

## Domain 1: Application Vulnerability Exploitation (RCE)

**Core Idea**: Application exploits rarely succeed silently at the process layer—almost all web/middleware RCE chains cross a **process boundary** from a long-running service daemon into a shell, scripting interpreter, recon utility, or downloader.

### Primary Detection Angles (`process_creation`)
1. **Service-to-Shell / Interpreter Spawning (`ParentImage` + `Image`)**
   - Web/app parents: `java`, `nginx`, `httpd`/`apache2`, `php-fpm`, `php`, `node`, `python*`, `ruby`, `uwsgi`, `gunicorn`, `dotnet`, `caddy`, `envoy`.
   - Data/middleware parents: `mysqld`, `postgres`, `redis-server`, `mongod`, `beam.smp` (RabbitMQ/Erlang), `memcached`, `elasticsearch`.
   - Suspicious children: interactive shells (`sh`, `bash`, `dash`, `zsh`), network fetchers (`curl`, `wget`, `fetch`), raw sockets (`nc`, `ncat`, `socat`), inline script execution (`python -c`, `perl -e`, `php -r`).
2. **Post-RCE Triage Burst & Staging**
   - Web/app user (`www-data`, `nginx`, `apache`, `tomcat`, `nobody`) executing recon (`id`, `whoami`, `uname`, `ip`, `ss`, `cat /etc/passwd`) or writing/executing from volatile paths (`/tmp/`, `/dev/shm/`, `/var/tmp/`).
3. **Obfuscated / Encoded One-Liner Chains**
   - Encoded payload piping (`base64 -d`, `xxd -r`, `printf`/`echo` piped into `sh`/`bash`) spawned by service parents.
4. **Memory / Fileless Execution Markers**
   - Execution paths under `/proc/self/fd/`, `/memfd:`, or deleted binaries (`(deleted)`).

### False Positive Control
- Whitelist legitimate CI/CD runners (Jenkins/GitLab Runner), monitoring agents, and known cron/deployment scripts by `User`, `CurrentDirectory`, or exact `CommandLine` patterns (no `ParentCommandLine`).
- Separate **high-severity** (DB/cache spawning any shell) from **medium-severity** (app server spawning shell with recon/network flags).

---

## Domain 2: Reverse Shells

**Core Idea**: Regardless of how an attacker enters, establishing an interactive shell leaves distinctive **socket/FD redirection**, **pipe-relay**, or **PTY upgrade** signatures in `CommandLine`.

### Primary Detection Angles (`process_creation`)
1. **Shell Network Device Redirection**
   - `/dev/tcp/` or `/dev/udp/` combined with interactive/redirection flags (`-i`, `>&`, `0>&1`, `exec`).
2. **Named-Pipe (`mkfifo`) Relay Chains**
   - Creating a FIFO in `/tmp` or `/dev/shm` paired with `nc`/`ncat`/`telnet`/`openssl` and a shell.
3. **Netcat / Socat / OpenSSL Interactive Bridging**
   - `nc`/`ncat` with execution flags (`-e`, `-c`, `--sh-exec`, `--lua-exec`) targeting shells.
   - `socat` combining network transports (`TCP`, `OPENSSL`, `UDP`) with `EXEC:`/`SYSTEM:` and `pty`/`stderr`.
   - `openssl s_client` combined with shell piping.
4. **Scripting Interpreter Inline Socket Shells**
   - `python`/`perl`/`php`/`ruby`/`lua`/`awk` invoked inline (`-c`/`-e`/`-r`) referencing socket/connection primitives alongside `dup2`/shell spawning or `pty.spawn`.
5. **PTY Upgrade Patterns**
   - Non-interactive service/web parent spawning `python* -c ... pty.spawn`, `script -qc`, or `stty raw -echo`.

### False Positive Control
- Exclude local health-check scripts (`127.0.0.1`, `localhost`) for `/dev/tcp/` port checks that do not invoke interactive shell redirection.
- Weight severity higher when `ParentImage` is a service/web daemon or `User` is a non-login service account.

---

## Domain 3: Privilege Escalation

**Core Idea**: Linux privilege escalation concentrates around **credential/sudo misconfigurations**, **SUID/capabilities abuse**, **kernel/namespace exploits**, **container escapes**, and **automated privesc recon**.

### Primary Detection Angles (`process_creation`)
1. **Automated Enumeration & Snooping Tools**
   - CLI-flag rules for `linpeas`, `linux-smart-enumeration`, `linenum`, `pspy`, `linux-exploit-suggester`, `traitor` (from our hacktools catalog).
   - Manual SUID/capability sweeps (`find / -perm -4000`, `getcap -r /`) from non-admin users.
2. **Sudo & Polkit Abuse**
   - Unusual `sudo` patterns (`sudo -l` from service accounts, `LD_PRELOAD=` environment injection, `sudo` launching GTFOBins editors/interpreters with inline shell escape flags).
   - `pkexec` executed with unexpected arguments or empty-argv anomalies.
3. **SUID / Capability / Permission Tampering**
   - `chmod` setting SUID/SGID (`+s`, `u+s`, `4755`) on shells, interpreters, or binaries in `/tmp` / `/dev/shm`.
   - `setcap` granting `cap_setuid` or `cap_sys_admin` to non-standard binaries.
4. **Local Exploit Compilation & Execution**
   - Compilers (`gcc`, `cc`, `clang`) invoked by non-developer/service accounts outputting to `/tmp`, `/dev/shm`, or `/var/tmp`.
   - User-namespace manipulation (`unshare -r`, `unshare -U`) combined with shell or mount operations from unprivileged users.
5. **Container Escape Signals**
   - `nsenter` targeting PID 1 (`-t 1` / `--target 1`) with mount/pid/net namespace flags.
   - Mounting host block devices or cgroupfs (`mount ... cgroup`, `release_agent`) inside container workloads.
   - Direct interaction with `/var/run/docker.sock` or `containerd.sock` via `curl --unix-socket`, `docker`, or `crictl` from application containers.

### False Positive Control
- Distinguish root/package-manager maintenance (`apt`, `dpkg`, `rpm`, `yum`, `dnf`, `ansible`) from unprivileged or web/service-account execution.
- Scope compiler and `nsenter` alerts to production/non-build hosts or anomalous `ParentImage` / `User` contexts.

---

## Domain 4: Data Exfiltration

**Core Idea**: Data theft on Linux typically follows a two-step pattern—**Collection/Staging** (dumping DBs, harvesting configs/keys, compressing into temp dirs) followed by **Outbound Transfer** (HTTP upload, cloud sync, SSH/rsync, or covert encoding).

### Primary Detection Angles (`process_creation`)
1. **Database & Secret Staging**
   - `mysqldump`, `pg_dump`, `mongodump`, `sqlite3 .dump`, or `redis-cli --rdb` writing output into `/tmp/`, `/dev/shm/`, or web-accessible directories (`/var/www/`, `html/`, `public/`).
   - Bulk copying or archiving (`tar`, `zip`, `7z`, `gzip`) of sensitive paths (`/etc/shadow`, `/home/*/.ssh`, `.aws/`, `.kube/`, `.env`, app configs) especially with password encryption flags or output in `/tmp` / webroot.
   - Secret-scanning tools (`trufflehog`, `gitleaks`) executed on production hosts.
2. **HTTP / CLI Outbound Upload**
   - `curl` using upload flags (`-T`, `--upload-file`, `-F`, `--data-binary`, `-d @`) sending archives or sensitive files to external IPs/domains.
   - `wget --post-file` or `--post-data` targeting external endpoints.
3. **Cloud & P2P Transfer Utilities**
   - Dual-use transfer tools (`rclone copy/sync`, `aws s3 cp`, `gsutil cp`, `ossutil`, `coscli`, `croc send`, `magic-wormhole`) running outside backup schedules or using temporary `--config` files.
4. **Encrypted / Covert Staging & Exfil**
   - Piping `tar`/`cat`/DB dumps directly into `openssl enc`, `gpg`, `base64`, `xxd`, or `split` followed by `ssh`/`nc`/`curl`/`dig`/`nslookup` (DNS chunking).
   - `scp` or `rsync` invoked by service accounts or pushing archives out of `/tmp`/`/dev/shm`.

### False Positive Control
- Exclude scheduled backup accounts/cron paths (`ParentImage` / `User` / known backup destination buckets).
- Focus high-severity rules on **sensitive source paths** (`.ssh`, `/etc/shadow`, DB dumps, `.env`) or **staging in webroot/tmp** combined with outbound transfer flags.

---

## Domain 5: Persistence (Planned)

**Core Idea**: Attackers establish durable footholds after compromise via predictable Linux configuration and startup surfaces.
- **SSH Persistence**: Appending keys to `~/.ssh/authorized_keys`, modifying `/etc/ssh/sshd_config` (`PermitRootLogin`, `PasswordAuthentication`), or generating rogue host/user keys.
- **Scheduled Jobs & Services**: `crontab`/`/etc/cron*`, `at`, creating/enabling `systemd` services or timers (`systemctl enable`, `/etc/systemd/system/`), `/etc/rc.local`, `/etc/init.d/`.
- **Shell Hooks, Accounts & Auth**: Modifying `~/.bashrc`/`/etc/profile`/`/etc/profile.d/`, adding UID 0 / privileged accounts (`useradd`/`usermod`/`chpasswd`), tampering with `/etc/pam.d/` or `/etc/ld.so.preload`.

---

## Domain 6: Defense Evasion & Anti-Forensics (Planned)

**Core Idea**: Covering tracks or disabling security controls produces high-signal, low-FP process anomalies on production servers.
- **Log & History Tampering**: Clearing/truncating `/var/log/` (`auth.log`, `secure`, `wtmp`, `btmp`, `lastlog`, `audit.log`) via `truncate -s 0`, `shred`, `rm`, or `> /var/log/...`; disabling shell history (`history -c`, `unset HISTFILE`, `HISTSIZE=0`).
- **Disabling Controls**: Stopping/removing `auditd`, `setenforce 0` (SELinux), flushing firewall rules (`iptables -F`, `ufw disable`, `systemctl stop firewalld`), stopping/uninstalling EDR or cloud security agents.
- **Hiding & Locking**: `chattr +i` locking backdoors, `touch -r`/`-t` timestomping, `mount -o hidepid` hiding processes, masquerading system daemon names via symlinks/copies in `/tmp`.

---

## Domain 7: Cryptomining & Ransomware / Impact (Planned)

**Core Idea**: Highest-volume real-world monetization and destructive attacks on Linux servers, with strong rename-resistant CLI patterns.
- **Cryptomining**: Mining pool protocols and solver flags (`stratum+tcp://`, `stratum+ssl://`, `--donate-level`, `--algo rx/0`, `--coin monero`, `-o pool.`), plus rival-miner killer patterns.
- **Ransomware & Wiper Impact**: Bulk backup/snapshot deletion (`rm -rf` backup paths, LVM/ZFS/Docker volume destruction), ESXi/KVM VM shutdown/snapshot wipe (`esxcli`, `vim-cmd`), bulk file encryption (`openssl enc`, `gpg`) over data directories.

---

## Prioritized Rule Roadmap Across the 7 Linux Host Domains

| Domain | Status | Core Focus |
| :--- | :---: | :--- |
| **1. App Exploitation (RCE)** | Done (8 rules) | 5 Layer-1 boundary rules + 3 Layer-2 generic RCE execution rules (`ParentImage`/`CurrentDirectory`/`Image`/`CommandLine`/`User`, zero regex). |
| **2. Reverse Shell** | Next (5 rules) | `/dev/tcp`, `mkfifo`/`nc`/`socat`/`openssl`, inline interpreter sockets, PTY upgrade, `ssh -R` / tunnel shells. |
| **3. Privilege Escalation** | Planned (6 rules) | Container escapes (`nsenter`, `docker.sock`, mount/cgroup), `sudo`/Polkit/`aa-exec`, SUID/Cap/GTFOBins, `unshare`/compile/LKM, account tampering. |
| **4. Data Exfiltration** | Planned (5 rules) | DB dumps, sensitive archives + IMDS + secret scanners, HTTP/P2P upload, `rclone`/cloud/`kubectl cp`, split/encrypted/DNS/ICMP covert transfer. |
| **5. Persistence** | Planned (3-4 rules) | SSH keys/config, cron/`systemd` service creation, shell RC hooks, privileged account/PAM tampering. |
| **6. Defense Evasion** | Planned (3-4 rules) | Log/history wiping, disabling `auditd`/SELinux/firewall/EDR, `chattr +i`, timestomping, `hidepid`. |
| **7. Cryptomining & Impact** | Planned (2-3 rules) | Rename-resistant mining pool/CLI flags, backup/snapshot destruction, bulk encryption & VM kill commands. |
