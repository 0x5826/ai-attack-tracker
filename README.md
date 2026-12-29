# AI Attack Tracker — AI 攻击流量指纹与攻击源追踪看板

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](https://github.com/the-shop/mitnc/blob/main/LICENSE)

轻量、零第三方依赖（纯 Python 3 标准库 + SQLite + 静态 HTML）的**企业 SOC AI 攻击流量指纹**采集、溯源追踪与可视化看板（架构与交互体系对标 `incident-tracker` 与 `vuln-tracker`）。

- **线上实时看板**：[https://ai-attack-tracker.seckv.com/](https://ai-attack-tracker.seckv.com/)
- **订阅索引清单**：[https://ai-attack-tracker.seckv.com/feeds/manifest.json](https://ai-attack-tracker.seckv.com/feeds/manifest.json)
- **WAF 攻击指纹接口**：[https://ai-attack-tracker.seckv.com/feeds/waf_attack_signatures.json](https://ai-attack-tracker.seckv.com/feeds/waf_attack_signatures.json)（[CSV](https://ai-attack-tracker.seckv.com/feeds/waf_attack_signatures.csv)）
- **AI 攻击源 IP 接口**：[https://ai-attack-tracker.seckv.com/feeds/attack_iocs_ip.json](https://ai-attack-tracker.seckv.com/feeds/attack_iocs_ip.json)（[CSV](https://ai-attack-tracker.seckv.com/feeds/attack_iocs_ip.csv)）
- **AI 访问源网段接口**：[https://ai-attack-tracker.seckv.com/feeds/waf_bot_ip_ranges.json](https://ai-attack-tracker.seckv.com/feeds/waf_bot_ip_ranges.json)（[CSV](https://ai-attack-tracker.seckv.com/feeds/waf_bot_ip_ranges.csv)）
- **全量指纹接口**：[https://ai-attack-tracker.seckv.com/feeds/all_fingerprints.json](https://ai-attack-tracker.seckv.com/feeds/all_fingerprints.json)
- **AI 巡检与校对规范**：[`AGENTS.md`](./AGENTS.md)

## 核心定位与边界

- **主定位（纯流量高置信 AI 攻击指纹）**：聚焦网络与流量层面可直接支撑 WAF / NDR / 出口代理 / API 网关检测与阻断的明确恶意 AI 攻击特征（`MALICIOUS`），涵盖：
  - **框架流量指纹**（按协议部位划分：User-Agent / 请求路径 / HTTP 请求头 / 载荷与端口）：覆盖 ARTEX、HexStrike、CyberStrikeAI、CLPZ、Cairn、Hermes、Strix、Gatyusha、PentAGI、Pentest-Swarm-AI、BlitzStrike、RAPTOR 等活跃 AI 攻击框架与明确 AI 设施 RCE 利用路径（如 Langflow CVE-2025-3248、Ray Jobs API）。
  - **AI 攻击源**（按指标类型划分：攻击 IP 与网段 / 攻击域名 / 攻击 URL）：汇聚 FBI PSA、ThreatDefence、CrowdStrike、Cisco Talos、Unit 42、Datadog、ReversingLabs 等权威机构披露的实战 AI 攻击基础设施。
  - **AI 攻击行为 Sigma 规则索引**：聚合 ThreatDefence 与 AgentShield 社区 AI Agent 攻击行为检测规则。
- **辅助定位（AI 访问源列表）**：收录 OpenAI、Anthropic（含 `bots.json` 爬虫网段与 `160.79.104.0/21` 官方出站网段）、Perplexity 官方出口 CIDR 及官方爬虫/阅读器 UA（`NEUTRAL_INFRA`），用于识别合法 AI 访问源及核验伪造官方 UA 绕过 WAF 的恶意流量。
- **看板交互能力**：支持态势大盘（平滑多框架发现趋势图 + 全量开源框架 GitHub 星标对数/线性排行 + 无开源星标标注）、IPv4 CIDR 归属反查、框架中文简介与详情横幅、详情抽屉/弹窗与浏览器前进后退栈（`pushState` / `popstate`），以及 SPL / KQL / Graylog 一键排查查询。
- **严格过滤边界**：默认排除主机/EDR/文件产物特征、文件哈希 IOC（`sha256` / `md5` / `sha1`）、高误报短特征与全部 `DUAL_USE`（攻防两用 / 待核验）数据；纯商业 AI 域名目录（`nullgen` / `v2fly`）与 GitHub 候选工具雷达默认**禁用**。
- **企业 SOC 侧负责**：将导出产物直接接入 WAF / 出口代理 / NDR / API 网关 / SIEM，结合 `log_check_recipes.json`（含 SPL / KQL / Graylog 排查模板）做频度与资产白名单关联。

## 目录结构

```text
ai-attack-tracker/
├── AGENTS.md                  # 定时 Agent 巡检与发布 SOP
├── LICENSE                    # MITNC-1.0 开源协议
├── config/
│   ├── sources.json           # 上游共享数据源矩阵（role / priority / 质量门禁配置）
│   ├── seed_signatures.json   # 人工策展高置信流量基线与 SPL/KQL/Graylog 日志模板
│   └── frameworks.json        # 活跃框架中文简介、属性标签、官方链接与 GitHub 星标缓存
├── docs/
│   └── field_specs.md         # 字段枚举、源角色与 QA 门禁规范
├── data/
│   ├── sigfeed.db             # 唯一事实源 SQLite
│   ├── raw/                   # 原始快照（gitignored）
│   ├── staging/               # 定时任务暂存目录（gitignored）
│   └── evidence/              # 证据缓存（gitignored）
├── dashboard/
│   ├── index.html             # 看板模板（态势大盘 + 指纹检索看板 + 数据接口弹窗）
│   ├── data.js                # 紧凑数据脚本
│   ├── index_standalone.html  # 零服务单文件看板（Cloudflare 入口）
│   └── feeds/                 # 同步自 dist/feeds/ 的同域订阅产物
├── reports/                   # 每日巡检报告 YYYY-MM-DD.md
├── outbox/                    # 待发 Telegram 通知
├── scripts/
│   ├── db.py                  # 存储、确定性 fp_id、多源溯源与变更追踪
│   ├── fetch_sources.py       # 多源增量采集器与统一质量门禁
│   ├── update_framework_stars.py # 开源框架 GitHub 星标与最近更新时间同步
│   ├── export_feeds.py        # 类型隔离导出、代理 Sigma 生成与 SHA-256 清单
│   ├── sigfeed_cli.py         # 查询与 qa 验收 CLI
│   ├── build_dashboard.py     # 打包看板（支持 --publish --push-github）
│   ├── deploy_cloudflare.py   # `cf deploy --prebuilt`（Build Output v1）静态发布
│   ├── publish_daily_data.py  # 白名单 QA 门禁自动推送
│   ├── discover_frameworks.py # 新开源 AI 攻击框架每周发现与源码特征初筛雷达
│   └── send_telegram.sh       # Telegram 通知发送脚本
└── tests/
    └── test_sigfeed.py        # 全临时库单元与回归测试
```

## 快速开始

```bash
# 1. 运行单元测试
python3 -m unittest discover -s tests -v

# 2. 在线拉取全部启用数据源并同步开源框架 GitHub 星标（可选设置 GITHUB_TOKEN）
python3 scripts/fetch_sources.py --strict
python3 scripts/update_framework_stars.py

# 3. 导出按类型严格隔离的订阅产物与 SHA-256 清单，并执行 QA 门禁
python3 scripts/export_feeds.py
python3 scripts/sigfeed_cli.py qa

# 4. 生成本地单文件看板（加 --publish --push-github 用于定时发布，需 cf >= v1.4.0）
python3 scripts/build_dashboard.py

# 5. 按需运行新开源 AI 攻击框架发现雷达（仅生成审核报告，不写生产库）
python3 scripts/discover_frameworks.py --days 30 --max-repos 12

# 6. 查询统计、源健康度与指纹详情
python3 scripts/sigfeed_cli.py summary
python3 scripts/sigfeed_cli.py sources
python3 scripts/sigfeed_cli.py list --feature-type USER_AGENT --limit 20
python3 scripts/sigfeed_cli.py changes --limit 20
```

## 采集源矩阵（`config/sources.json`）

| 源 ID | 角色 | 默认状态 | 内容与质量门禁 |
| :--- | :--- | :--- | :--- |
| `seed-curated-baseline` | `attack_core` | 启用（离线） | 人工策展 AI 设施 RCE 利用路径、源码核实的新兴框架特征、官方爬虫防伪核验 UA、`160.79.104.0/21` 出站基线与 SPL/KQL/Graylog 排查模板 |
| `threatdefence-waf-signatures` | `attack_core` | 启用 | ThreatDefence WAF 入站攻击签名（仅保留 `block` / `challenge`，排除 `log` / `opt-in` 与降级项，自动提取 `as_of` 日期） |
| `threatdefence-agentic-iocs` | `attack_core` | 启用 | ThreatDefence 活跃 AI 攻击框架流量 IOC（`min_confidence=HIGH` + 权威披露出口 IP 白名单，排除哈希/主机产物/`DUAL_USE`） |
| `stop-artex-iocs` | `attack_core` | 启用 | Stop-Artex-Against 攻击框架补充流量 IOC（同上严格流量门禁） |
| `threatdefence-sigma-behaviors` | `attack_rules` | 启用 | ThreatDefence AI Agent 攻击行为 Sigma 规则索引（`MALICIOUS`） |
| `agentshield-sigma-ai` | `attack_rules` | 启用 | AgentShield Sigma-AI 攻击检测规则索引（`MALICIOUS`） |
| `openai-bot-ips` / `anthropic-bot-ips` / `perplexity-bot-ips` | `spoof_verify` | 启用（独立计数） | 官方爬虫出口 CIDR，用于 AI 访问源识别与伪造 UA 核验 |
| `github-ai-pentest-llm` / `github-ai-pentest-mcp` | `candidate_radar` | 默认禁用 | GitHub 渗透工具发现雷达（按需启用，严格隔离为 `REPO_LEAD`） |
| `ai-robots-txt` | `spoof_verify` | 默认禁用 | 社区爬虫 UA 目录（按需开启） |
| `nullgen-ai-vendors` / `v2fly-ai-global` / `v2fly-ai-cn` | `shadow_ai_optional` | 默认禁用 | 商业 AI 消费网站列表（仅在需要影子 AI 盘点时启用） |
| `local-incident-tracker` | `candidate_radar` | 默认禁用 | 本地只读关联事件线索同步 |

## 企业 SOC 订阅产物（`dist/feeds/`）

| 文件 | 适用场景 |
| :--- | :--- |
| `manifest.json` | 产物索引、攻击核心计数、`source_health` 与 SHA-256 校验和 |
| `waf_attack_signatures.csv` / `.json` | WAF 高信噪入站 AI 攻击拦截/告警规则（`MALICIOUS`） |
| `waf_ai_agents.csv` / `.json` | WAF AI 攻击框架及官方爬虫防伪核验 UA 清单（仅 `USER_AGENT`） |
| `waf_bot_ip_ranges.csv` / `.json` | AI 访问源官方爬虫与出站 CIDR（用于访问源识别与伪造 UA 核验） |
| `attack_iocs_ip.csv` / `.json` | 权威实战披露的 AI 攻击源 IP 与网段 |
| `proxy_llm_endpoints.csv` / `.json` | 出口代理 / NDR 攻击域名、载荷 URL、利用路径、请求头与端口 |
| `api_gateway_signatures.csv` / `.json` | API 网关 AI 攻击利用路径与自定义攻击请求头 |
| `sigma_rules_index.csv` / `.json` | 社区 AI 攻击检测 Sigma 规则索引（`SIGMA_REF`） |
| `sigma/proxy_ai_attack_infra.yml` | 静态代理 Sigma 检测规则（精确域名 + `.domain` 子域边界匹配） |
| `log_check_recipes.json` | 流量日志排查模板（支持 Splunk SPL / Elastic KQL / Graylog Lucene） |
| `all_fingerprints.json` | 全量有效记录与多源溯源列表 |
| `changelog_latest.json` | 最新批次跨源聚合变更与字段级 `diff` |
| `edr_ai_tools.*` / `attack_iocs_artifacts.*` / `candidate_leads.*` | 兼容保留文件（纯流量聚焦模式下默认为空表） |

## 开源协议

本项目采用 **MIT + NO CLAUDE License (`MITNC-1.0`)** 协议开源，详见 [`LICENSE`](./LICENSE)。
