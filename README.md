# ai-attack-tracker (AI Attack Fingerprint Tracker)

面向企业 SOC 的 **AI 攻击指纹静态监控源**（纯 Python 3 标准库 + SQLite，零第三方依赖）。

## 核心定位与边界

- **主定位（AI 攻击指纹汇聚）**：聚焦真实 AI 攻击框架与 AI 代理攻击 IOC（ARTEX、HexStrike、CyberStrikeAI、CLPZ、Cairn、Strix、PentestGPT、RAPTOR 等）、AI 漏洞利用路径（Langflow CVE-2025-3248、Ray、Ollama、ComfyUI、MCP/A2A）、AI 驱动恶意软件特征（PromptLock、LameHug）与 AI 攻击行为 Sigma 规则索引。
- **辅助定位（UA 伪造校验与影子 AI 可选源）**：官方爬虫 IP 段（OpenAI / Anthropic / Perplexity）仅用于判定“伪造 AI 爬虫 UA 绕过 WAF”；纯商业 AI 域名目录（`nullgen` / `v2fly`）默认**禁用**，避免稀释攻击指纹信噪比。
- **企业 SOC 侧负责**：将导出产物直接接入 WAF / 出口代理 / NDR / API 网关 / EDR / SIEM，结合 `log_check_recipes.json` 做频度、资产白名单与进程树关联。

## 目录结构

```text
ai-attack-tracker/
├── AGENTS.md                  # 定时 Agent 巡检与发布 SOP
├── config/
│   ├── sources.json           # 上游共享数据源矩阵（ role / priority / exclude_ioc_types ）
│   └── seed_signatures.json   # 人工策展高置信度 AI 攻击基线与日志模板
├── docs/
│   └── field_specs.md         # 字段枚举、源角色与 QA 门禁规范
├── data/
│   ├── sigfeed.db             # 唯一事实源 SQLite
│   ├── raw/                   # 原始快照（gitignored）
│   ├── staging/               # 定时任务暂存目录（gitignored）
│   └── evidence/              # 证据缓存（gitignored）
├── dashboard/
│   ├── index.html             # 看板模板
│   ├── data.js                # 紧凑数据脚本
│   ├── index_standalone.html  # 零服务单文件看板（Cloudflare 入口）
│   └── feeds/                 # 同步自 dist/feeds/ 的同域订阅产物
├── reports/                   # 每日巡检报告 YYYY-MM-DD.md
├── outbox/                    # 待发 Telegram 通知
├── scripts/
│   ├── db.py                  # 存储、确定性 fp_id、多源溯源与变更追踪
│   ├── fetch_sources.py       # 多源增量采集器
│   ├── export_feeds.py        # 类型隔离导出与 SHA-256 清单
│   ├── sigfeed_cli.py         # 查询与 qa 验收 CLI
│   ├── build_dashboard.py     # 打包看板（支持 --publish --push-github）
│   ├── deploy_cloudflare.py   # `cf deploy --prebuilt` 静态发布
│   ├── publish_daily_data.py  # 白名单 QA 门禁自动推送
│   └── send_telegram.sh       # Telegram 通知发送脚本
└── tests/
    └── test_sigfeed.py        # 全临时库单元与回归测试
```

## 快速开始

```bash
# 1. 运行单元测试
python3 -m unittest discover -s tests -v

# 2. 在线拉取全部启用数据源（可选设置 GITHUB_TOKEN 提升 GitHub API 限额）
python3 scripts/fetch_sources.py --strict

# 3. 导出按类型严格隔离的订阅产物与 SHA-256 清单，并执行 QA 门禁
python3 scripts/export_feeds.py
python3 scripts/sigfeed_cli.py qa

# 4. 生成本地单文件看板（加 --publish --push-github 用于定时发布）
python3 scripts/build_dashboard.py

# 5. 查询统计、源健康度与指纹详情
python3 scripts/sigfeed_cli.py summary
python3 scripts/sigfeed_cli.py sources
python3 scripts/sigfeed_cli.py list --feature-type USER_AGENT --limit 20
python3 scripts/sigfeed_cli.py changes --limit 20
```

## 采集源矩阵（`config/sources.json`）

| 源 ID | 角色 | 默认状态 | 内容 |
| :--- | :--- | :--- | :--- |
| `seed-curated-baseline` | `attack_core` | 启用（离线） | 人工策展 AI 攻击工具、漏洞路径、AI 恶意软件与伪造 UA 核验基线 |
| `threatdefence-waf-signatures` | `attack_core` | 启用 | ThreatDefence WAF 入站攻击签名（`block` / `challenge` / `log` / `opt-in`） |
| `threatdefence-agentic-iocs` | `attack_core` | 启用 | ThreatDefence 80+ AI 攻击框架 IOC（UA/IP/URI/Header/Hash/Artifact/Port） |
| `stop-artex-iocs` | `attack_core` | 启用 | Stop-Artex-Against 攻击框架补充 IOC |
| `threatdefence-sigma-behaviors` | `attack_rules` | 启用 | ThreatDefence AI Agent 攻击行为 Sigma 规则索引 |
| `agentshield-sigma-ai` | `attack_rules` | 启用 | AgentShield Sigma-AI 攻击检测规则索引 |
| `github-ai-pentest-llm` | `candidate_radar` | 启用 | GitHub 渗透 LLM 工具发现雷达（隔离为 `REPO_LEAD`） |
| `github-ai-pentest-mcp` | `candidate_radar` | 启用 | GitHub MCP 渗透服务端发现雷达（隔离为 `REPO_LEAD`） |
| `openai-bot-ips` / `anthropic-bot-ips` / `perplexity-bot-ips` | `spoof_verify` | 启用（独立计数） | 官方爬虫 CIDR，仅用于检测伪造 UA 绕过 WAF |
| `ai-robots-txt` | `spoof_verify` | 默认禁用 | 社区爬虫 UA 目录（按需开启） |
| `nullgen-ai-vendors` / `v2fly-ai-global` / `v2fly-ai-cn` | `shadow_ai_optional` | 默认禁用 | 商业 AI 消费网站列表（仅在需要影子 AI 盘点时启用） |
| `local-incident-tracker` | `candidate_radar` | 默认禁用 | 本地只读关联事件线索同步 |

## 企业 SOC 订阅产物（`dist/feeds/`）

| 文件 | 适用场景 |
| :--- | :--- |
| `manifest.json` | 产物索引、攻击核心计数、`source_health` 与 SHA-256 校验和 |
| `waf_attack_signatures.csv` / `.json` | WAF 高信噪入站 AI 攻击拦截/告警规则（`MALICIOUS`） |
| `waf_ai_agents.csv` / `.json` | WAF AI 攻击框架及伪造校验 UA 清单（仅 `USER_AGENT`） |
| `waf_bot_ip_ranges.csv` / `.json` | 官方爬虫 CIDR（仅用于伪造 UA 校验） |
| `attack_iocs_ip.csv` / `.json` | 观测到的 AI 攻击框架源/基础设施 IP 与网段 |
| `attack_iocs_artifacts.csv` / `.json` | 文件路径、文件名、Docker 镜像、账户名与载荷特征串 |
| `proxy_llm_endpoints.csv` / `.json` | 出口代理 / NDR 攻击 URL、域名、利用路径、请求头与端口 |
| `api_gateway_signatures.csv` / `.json` | API 网关 AI 漏洞路径、MCP 端点与攻击请求头 |
| `edr_ai_tools.csv` / `.json` | EDR 已确认的 AI 渗透工具、恶意软件产物与本地推理进程 |
| `sigma_rules_index.csv` / `.json` | 社区 AI 攻击检测 Sigma 规则索引（`SIGMA_REF`） |
| `candidate_leads.csv` / `.json` | 隔离的候选工具线索（`REPO_LEAD`，不进入检测规则） |
| `all_fingerprints.json` | 全量有效记录与多源溯源列表 |
| `sigma/*.yml` | 静态 Sigma 检测规则（精确域名边界 + `CommandLine\|re`） |
| `log_check_recipes.json` | 日志字段检查模板与 SPL / KQL / Sigma 关联建议 |
| `changelog_latest.json` | 最新批次跨源聚合变更与字段级 `diff` |
