# AGENTS.md — AI Attack Tracker 每日流量指纹巡检与发布规范

本仓库为**零第三方依赖（纯 Python 3 标准库 + SQLite + 纯静态 HTML 看板）**的 AI 攻击流量指纹静态监控库，对齐 `incident-tracker` 与 `vuln-tracker` 的目录结构、QA 门禁与定时发布工作模式。

## 五条硬红线（任何子代理必守）

1. **聚焦流量侧高置信 AI 攻击指纹**：默认仅采集网络与流量层面的高置信 AI 攻击特征——涵盖**框架流量指纹**（User-Agent / 请求路径 / HTTP 请求头 / 载荷与端口）、**AI 攻击源**（权威披露的攻击 IP 与网段 / 攻击域名 / 攻击 URL）、**AI 攻击行为 Sigma 规则索引**，以及**AI 访问源列表**（官方爬虫出口 CIDR 与 UA 基线）；严禁默认开启纯商业 AI 消费域名列表（`nullgen` / `v2fly`）稀释信噪比。
2. **彻底过滤主机取证、文件哈希与双刃噪声**：面向 WAF / NDR / 代理 / API 网关流量检测场景，硬排除 `sha256` / `md5` / `sha1` 文件哈希、`file_path` / `file_name` / `docker_image` / `account_name` / `string` / `favicon_mmh3` / `port` 等主机或弱特征，以及全部 `DUAL_USE`（攻防两用 / 待核验）记录与高误报降级项（通过 `config/sources.json` 的 `exclude_ioc_types`、`exclude_tiers`、`exclude_intent_tiers`、`min_confidence` 与 `drop_downgraded` 强约束）。
3. **规则与线索严格隔离**：GitHub 搜索雷达产出的 `REPO_LEAD` / `CANDIDATE` 默认禁用；即便按需启用也仅写入 `candidate_leads.*`，严禁混入 WAF / PROXY / API 网关检测规则或 Sigma YAML。
4. **多源溯源与截断熔断**：禁止绕过 `db.py` 直接并发写 `data/sigfeed.db`；低优先级源不得覆盖高优先级策展记录；全量快照触发 `min_keep_ratio=0.5` 熔断时须人工复核后再决定是否使用 `--force-deprecate`。
5. **真实可溯源与口径对齐**：每条指纹须保留真实 `source_id`、一手 `source_url` 与上游发布/上报日期（如 WAF 规则提取 `as_of` 写入 `extra.reported`），严禁编造 IOC 或攻击框架归因；确保首页平滑趋势图与活跃框架排行严格一致，且所有活跃框架均在 `config/frameworks.json` 维护客观简短中文简介与一手链接。

> 完整枚举、特征映射、`frameworks.json` 结构与 QA 门禁规范按需读取 [docs/field_specs.md](docs/field_specs.md)。

## 核心脚本与产物

- `config/sources.json`：采集源矩阵、优先级、`full_snapshot` 策略、`exclude_ioc_types`、`exclude_tiers`、`exclude_intent_tiers`、`min_confidence`、`allow_medium_ip_reporters` 与启用开关。
- `config/seed_signatures.json`：人工策展高置信流量基线（明确 AI 设施 RCE 利用路径、源码核实的新兴框架特征、官方爬虫防伪核验 UA 与 `160.79.104.0/21` 出站基线）及 `log_recipes` 排查模板（SPL / KQL / Graylog）。
- `config/frameworks.json`：活跃攻击框架元信息表（`origin` / `summary` / `url` / `stars` / `pushed_at` / `stars_updated_at`），驱动看板中文简介、框架详情横幅与首页全量开源星标排行。
- `scripts/db.py`：SQLite 存储、确定性 `fp_id`、`fingerprint_sources` 多源溯源表与字段级变更追踪。
- `scripts/fetch_sources.py`：多源增量采集（支持 `--offline` / `--dry-run` / `--strict` / `--source` / `--force-deprecate`），统一在 `ingest_source()` 入口执行 `_passes_source_quality()` 质量门禁，原始快照缓存至 `data/raw/`。
- `scripts/update_framework_stars.py`：例行同步 `config/frameworks.json` 内 GitHub 开源框架星标数与 `pushed_at`（12h TTL 缓存、403/429 限流熔断、原子写回，404/非 GitHub 源自动保留原状态不中断）。
- `scripts/export_feeds.py`：按特征类型严格隔离导出订阅产物至 `dist/feeds/`（含 `manifest.json`、`source_health`、纯恶意代理 Sigma 规则 `sigma/proxy_ai_attack_infra.yml`、跨源聚合 `changelog_latest.json` 与 SHA-256），导出 Sigma 前自动清理旧 `.yml`。
- `scripts/sigfeed_cli.py`：渐进式 CLI（`summary` / `sources` / `list` / `show` / `changes` / `recipes` / `qa`）。
- `scripts/build_dashboard.py`：同步 `dist/feeds/` 至 `dashboard/feeds/`，连同 `config/frameworks.json` 打包生成 `dashboard/data.js` 与零服务单文件 `dashboard/index_standalone.html`；支持 `--publish` 与 `--push-github`。
- `scripts/deploy_cloudflare.py`：生成 `.cloudflare/output/v1` 构建产物（适配 `cf >= v1.4.0`），通过 `cf deploy --prebuilt` 发布 `dashboard/index_standalone.html` 与 `dashboard/feeds/` 至 Cloudflare（默认域名 `ai-attack-tracker.seckv.com`）。
- `scripts/publish_daily_data.py`：白名单 QA 门禁与每日数据自动提交推送（强校验 `HASH_IOC=0`、`DUAL_USE_LEAK=0`、`HOST_EDR_LEAK=0`、`WAF_NON_UA=0` 与 `config/frameworks.json` JSON 结构；配置目录中仅放行 `config/frameworks.json`，其余源码/配置及 `.gitignore` 文件一律拦截）。
- `scripts/discover_frameworks.py`：新开源 AI 攻击框架低噪声发现与源码特征初筛雷达（只读查重，仅输出可审核报告至 `reports/discovery_YYYY-MM-DD.md`，绝不直写生产库）。
- `scripts/send_telegram.sh`：发送 `outbox/telegram_msg.txt` 巡检摘要（读取 `$TELEGRAM_TOKEN` 与 `$TELEGRAM_CHAT_ID`）。

## 每日 5 步 SOP（推荐东八区 07:30 执行）

### Step 1：增量采集与开源框架星标同步（严格模式）
```bash
~/.gemini/config/venv/bin/python3 scripts/fetch_sources.py --strict
~/.gemini/config/venv/bin/python3 scripts/update_framework_stars.py
```
- 若需排查单个失败源，可单独执行 `--source <id> --dry-run`；GitHub API 限额时可注入 `GITHUB_TOKEN`。
- `update_framework_stars.py` 对非 GitHub 披露源（如 `cairn`、`hermes`）与已失效仓库（如 `cyberstrikeai` 原仓 404）自动跳过保留现状，并在首页图例右侧标注为「无开源星标信息」。

### Step 1.5：每日主动兜底搜索（新开源框架 + 在野披露补盲）
```bash
~/.gemini/config/venv/bin/python3 scripts/discover_frameworks.py --days 14 --max-repos 10 --out data/staging/discovery_YYYY-MM-DD.md
```
- **开源雷达初筛**：每日自动检索近 14 天新增/活跃且尚未入库的开源 AI 渗透框架仓库（覆盖中英双语与 MCP 渗透工具），浅克隆至临时目录提取硬编码非浏览器 `User-Agent` 与专属 `X-*` HTTP 请求头；定时任务中输出至 gitignored 的 `data/staging/`，防止未审核文件阻断白名单推送。
- **全网在野补盲**：结合互联网检索（`search_web`）排查近 24–72h 权威安全披露（Google GTIG、Wiz、Unit 42、Cisco Talos、Datadog 及国内安全社区）中的新自主 AI 攻击框架与 IOC。
- **人工审核与入库隔离**：无人值守巡检仅将核实带精确源码行号或一手披露 URL 的候选框架与特征写入当日 `reports/YYYY-MM-DD.md` 待复核，**严禁**自动修改 `config/seed_signatures.json`；人工确认无误后再执行：
  1. 将高置信流量特征写入 `config/seed_signatures.json`（附 `source_url`、`extra.framework` 与 `extra.reported`）；
  2. 在 `config/frameworks.json` 补齐该框架的 `origin`、`summary`（20–35 字克制中文简介）与官方 `url`；
  3. 重跑 `fetch_sources.py --source seed-curated-baseline` 与 `update_framework_stars.py`；严禁编造或纳入泛化/双刃特征。

### Step 2：L0 态势与 AI 验收核查
```bash
~/.gemini/config/venv/bin/python3 scripts/sigfeed_cli.py summary
~/.gemini/config/venv/bin/python3 scripts/sigfeed_cli.py sources
~/.gemini/config/venv/bin/python3 scripts/sigfeed_cli.py changes --limit 30
```
AI 逐项验收：是否出现 `status=ERROR`、`deprecate_skipped` 熔断或异常大幅波动；当日新增/变更特征是否存在短串误报、双刃噪声或错误框架归因；核验 `intent_tier` 分布仅包含 `MALICIOUS` 与 `NEUTRAL_INFRA`（`DUAL_USE = 0`）。

### Step 3：重新导出类型隔离订阅产物、框架覆盖核查与全库 QA
```bash
~/.gemini/config/venv/bin/python3 scripts/export_feeds.py
~/.gemini/config/venv/bin/python3 scripts/sigfeed_cli.py qa
```
验收须确认：
- **9 项硬检查全为 `0`**：`HASH_IOC=0`、`DUAL_USE_LEAK=0`、`HOST_EDR_LEAK=0`、`EMPTY_PAT=0`、`EMPTY_NAME=0`、`BAD_ENUM=0`、`WAF_NON_UA=0`、`CANDIDATE_LEAK=0`、`SIGMA_BAD_DOMAIN=0`。
- **3 项风险告警全为 `0`**：`SHORT_BLOCK_RISK=0`、`OPT_IN_BLOCK=0`、`DOWNGRADED_COUNT=0`。
- **新增框架补齐检查**：若本轮 `changes` 出现新框架 ID，同步补全 `config/frameworks.json` 的中文简介、`origin` 与 `url`，并运行 `update_framework_stars.py` 拉取星标。

### Step 4：重建看板并发布 Cloudflare 与白名单推送
```bash
~/.gemini/config/venv/bin/python3 scripts/build_dashboard.py --publish --push-github
```
> 本机 `cf` CLI 须为 `v1.4.0+`（Build Output `v1`）；首次上线或升级 `cf` 后先执行 `~/.gemini/config/venv/bin/python3 scripts/deploy_cloudflare.py --dry-run` 验证兼容性。

### Step 5：生成日报与通知（推荐必出日报）
- 巡检简报写入 `reports/YYYY-MM-DD.md`（按「框架流量指纹 / AI 攻击源 / AI 访问源列表 / Sigma 规则索引」、当日新增/变更与 AI 验收结论、新增框架或星标显著跃升项，以及 Step 1.5 兜底搜索发现的待复核候选框架与特征清单汇总）；
- 如需推送提醒，写入 `outbox/telegram_msg.txt` 后执行 `bash scripts/send_telegram.sh`。
