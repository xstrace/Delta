# Delta 标准化更新与维护流程 (SOP)

本仓库遵循 **Single Source of Truth（唯一事实源）** 原则：**`feeds/` 下所有产物（CSV 指标表 + 全部 7 类日志源 Sigma 规则，含 Windows Security/System EventLog）均由 `kb/` 唯一编译生成**（`kb/tools/`、`kb/services/`、`kb/techniques/`，行为型 Sigma 规则直接写在对应 KB 档案的 `sigma_rules:` 字段内，不再设独立的 `rules/` 目录）；所有自动化动态情报在 `src/collectors/`，**严禁手工编辑 `feeds/` 下的任何文件**。

---

## 一、四条不可违背的红线（由 `src/validator.py` 强制执行）

1. **严格一手溯源**：每条指标必须具备真实可验证的一手证据：
   - `source_code`：上游源码精确文件链接 + `#L<行号>` 锚点 + `evidence_ref` (`path:Lxx`) + 源码原文 `evidence_quote`
   - `official_docs`：官方具体文档/API 页面（禁用裸首页）+ 章节定位 + 原文摘录
   - `research_article`：原始安全研究/分析文章链接 + 原文摘录
   - **硬禁用二手列表**：`coreruleset`、`SigmaHQ`、`awesome-lists`、`firehol` 等聚合清单会被校验器直接拒收。
2. **零正则、无 `match_type`、单表达式**：
   - 通配符直接写在 `indicator` 上（`*`），不使用正则，不支持 `&&`/`||` 多参数组合；
   - `useragent` 优先前缀（`foo*`）或精确匹配；`domain` 仅允许 `*.base.tld` / `base.tld` / `*.tld` (`risky_tld`)；`process_name` 仅允许小写可执行文件名（禁止路径、禁止前导 `*`，`.exe` 必须 `platform=windows`，`.py/.sh/.pl` 禁止含 `windows`）。
3. **四重零误报白名单门禁**：
   - 任何新增指标不得与以下白名单碰撞：
     - `src/allowlists/benign_user_agents.txt`（14,323 条正常 UA）
     - `src/allowlists/benign_domains.txt`（49,935 个 Tranco 正常域名）
     - `src/allowlists/benign_processes.txt`（2,003 个标准 OS/运维二进制）
     - `src/allowlists/benign_cmdlines.txt`（61 条典型运维/开发命令行）
4. **语义策略一致**：
   - 动作枚举严格收敛为 **`alert` | `hunting`**（不再使用旧的顶层 `action:` 字段）；
   - 网络层指标（`useragent`/`domain`/`url`）必须 `platform: any` 且 `direction` 为 `outbound` / `all` / `inbound`（自动按类型和分类推导，必要时在单条指标上显式覆写）；
   - 主机层指标（`process_name`/`cmdline`/`driver_name`）必须指定明确 OS（如 `windows`、`linux|macos`、`windows|linux|macos`）且 `direction: host`。
5. **CSV Feed 与 Sigma 规则职责边界（严禁重复造轮子与易变字面量）**：
   - **单字段原子特征一律进 `kb/` → CSV Feeds**（`useragent`/`domain`/`url`/`process_name`/`cmdline`/`driver_name`）；**严禁在 Sigma 规则里把已有 `feeds/process/` 扫描器清单、`feeds/useragent/` UA 清单或 `feeds/domain/` 域名清单再抄一遍**；
   - **行为型 Sigma 规则直接写在对应 `kb/` 档案的 `sigma_rules:` 中**（工具专属行为写在 `kb/tools/`，通用攻击手法写在 `kb/techniques/`），严格限定 7 类日志源（`linux/process_creation`、`windows/process_creation`、`windows/security`、`windows/system`、`macos/process_creation`、`network/dns`、`network/http`），仅用于单字段 CSV 表达不了的多字段组合/父子进程谱系/Windows EventLog 审计事件/拓扑上下文检测；**严禁硬编码易变默认端口号（如 `8888`）、单次实战中 LLM 现场随机词，以及硬写版本号枚举（如 `/php-fpm8.1/8.2/8.3`、`tomcat9.exe`，一律用 `/php-fpm`、`\tomcat`、`/python` 前缀包含匹配覆盖全版本）**。

---

## 二、标准更新场景与操作步骤

### 场景 A：新增 / 修改手工 KB 实体（按需 / PR 驱动）

1. **查重与预审**：先检查 `kb/` 是否已有同名实体（1 个工具/服务 = 1 个 YAML，多类型特征合并写在同一文件内），以及 `kb/excluded_tools.csv` / `kb/excluded_domains.csv` 是否曾排查排除。
2. **核验一手证据**：
   - 开源工具：定位上游代码仓库具体行号（如 UA 常量、CLI `flag`/`argparse`、Makefile/csproj 二进制名）；
   - 域名/服务：确认官方文档 + 线上 DNS 存活（未过期、未停放、未被劫持）。
3. **编辑 YAML 档案**：在对应目录 `kb/tools/<category_dir>/<entity_id>.yml`（进攻工具）或 `kb/services/<category_dir>/<entity_id>.yml`（基础设施/被滥用服务）新增或修改（模板见下文），务必填写 `first_seen`、`last_verified`、清晰的 `summary` 以及对应的 `tests.positive_*` 和 `tests.negative_*` 边界样本。
4. **记录排除项（如有）**：若调研发现某工具默认伪装浏览器 UA、某域名已停放/高误报，**不要静默跳过**，必须追加到 `kb/excluded_tools.csv`（标明 `excluded_indicator_type`）或 `kb/excluded_domains.csv`，防止后续重复踩坑。
5. **本地编译与校验**：
   ```bash
   python3 src/build.py        # 运行全部质量门禁并重编 feeds/ 与 feeds/all.csv
   python3 src/verify_dns.py   # 若涉及域名变更，必须验证 100% 线上 DNS/IANA 存活
   python3 src/build.py --check # 验证 feeds/ 与 kb/ 字节级一致
   ```
6. **提交**：确认无报错后，将 `kb/` 与编译后的 `feeds/` 一同 `git commit && git push`。

### 场景 B：动态采集器刷新（按需手动运行）

适用于需要在线指纹探测的大规模动态情报（如 `src/collectors/oast_selfhosted.py`，及未来 `feeds/ip/` 采集器）：

```bash
python3 src/collectors/oast_selfhosted.py  # 1. 在线 SOA / HTTP Banner 指纹复核与白名单过滤
python3 src/build.py                       # 2. 重编 all.csv 与 manifest.csv
python3 src/build.py --check               # 3. 确认校验无误差
```

### 场景 C：存量域名健康巡检与下线（按需低频手动运行，纯 DoH）

```bash
python3 src/verify_dns.py
# 可选指定自定义 DoH 解析器：
# python3 src/verify_dns.py --doh-url https://dns.alidns.com/resolve
```

- **全程走 DNS-over-HTTPS (DoH)**，不发本机明文 UDP 53 查询，避免触发企业内部 DNS/NDR 告警或受 DNS 污染干扰。
- **分级处置原则（严禁单次解析失败直接误删）**：
  - **`PARKED`（明确停放商 NS）**：说明域名已过期易主，存在真实误报风险 → **立即核验并移出 `kb/`**，归档至 `kb/excluded_domains.csv`；
  - **`WARN (1/3)` / `WARN (2/3)`（单次/偶发解析失败）**：可能是上游抖动或临时故障 → **保留不动**，脚本会自动将失败记录存入本地 `.dns_health_state.json`（恢复解析后自动清零）；
  - **`STALE (3/3)`（跨 3 个不同日期连续失败）**：再做人工复核——如果是 RMM/隧道/临时投递/Proxyware 确认已停服则下线并记入 `kb/excluded_domains.csv`；如果是老 EXP 仍硬编码的经典 OAST 域且未被买走，可酌情保留观察。

### 场景 D：线上误报响应（FP Triage — 永不重犯）

当生产 SIEM/EDR 反馈某条指标产生真实误报时：
1. **先加回归样本**：把触发误报的真实合法 UA / 域名 / 进程名 / 命令行加入 `src/allowlists/benign_*.txt`；
2. **复现失败**：运行 `python3 src/build.py`，确认 Gate 2 精确拦截到该碰撞；
3. **收敛或下线**：收窄匹配模式、调低 `office_action`（如改为 `hunting`）或删除该指标并记入 `kb/excluded_*.csv`；
4. **验证归零**：重新运行 `python3 src/build.py && python3 src/build.py --check` 通过后发布。

---

## 三、建议维护节奏（全部手动按需触发）

| 周期 | 任务 | 命令 | 验收标准 |
| --- | --- | --- | --- |
| **每次更新** | Schema、一手溯源、四重零误报、漂移检测 | `python3 src/build.py --check` | 退出码 0 |
| **按需 / 每周** | 自建 OAST 在线指纹刷新 | `python3 src/collectors/oast_selfhosted.py && python3 src/build.py` | 存活指纹更新 + 0 报错 |
| **每月** | 存量手工域名 DNS / 停放巡检 + 退役清理 | `python3 src/verify_dns.py` | `0 dead/parked`，失效域迁移至 `excluded_domains.csv` |
| **每季度** | 刷新 Tranco Top 50k / uap-core / OS 白名单基线 | 更新 `src/allowlists/` + `python3 src/build.py` | 全量指标 0 碰撞 |

---

## 四、标准 KB Entity YAML 模板

```yaml
id: example_tool
name: Example Tool
category: credential          # scanner | exploit | credential | lateral | c2 | webshell | cloud_attack | exfil_tool | offensive_ai_agent | oast | tunnel | rmm | temp_drop | exfil_webhook | proxyware | free_ddns | wildcard_dns | risky_tld
platform: windows|linux|macos # 网络层填 any；主机层填 windows / linux / macos 组合
summary: One-sentence description of what this tool/service is and its security impact.
severity: critical            # critical | high | medium | low | info
confidence: official          # official | high | medium
dc_action: alert              # alert | hunting
office_action: hunting        # alert | hunting
repo: https://github.com/org/example
tags: [credential-access, lateral-movement]
first_seen: '2026-12-12'
last_verified: '2026-12-12'
indicators:
  process_names:
    - value: example.exe
      platform: windows
      evidence_type: source_code
      source: https://github.com/org/example/blob/main/Makefile#L12
      evidence_ref: Makefile:L12
      evidence_quote: 'TARGET = example.exe'
  cmdlines:
    - value: '*--unique-exploit-flag*'
      platform: windows|linux|macos
      evidence_type: source_code
      source: https://github.com/org/example/blob/main/cli.go#L42
      evidence_ref: cli.go:L42
      evidence_quote: 'flag.BoolVar(&exploit, "unique-exploit-flag", false, "...")'
tests:
  positive_process_names:
    - 'C:\Temp\example.exe'
  negative_process_names:
    - 'svchost.exe'
  positive_cmdlines:
    - 'renamed.exe --unique-exploit-flag -t 10.0.0.1'
  negative_cmdlines:
    - 'git status --short'
```
