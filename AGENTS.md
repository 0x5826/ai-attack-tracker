# AGENTS.md — AI Attack Tracker 每日攻击指纹巡检与发布规范

本仓库为**零第三方依赖（纯 Python 3 标准库 + SQLite + 纯静态 HTML 看板）**的 AI 攻击指纹静态监控库，对齐 `incident-tracker` 与 `vuln-tracker` 的目录结构、QA 门禁与定时发布工作模式。

## 五条硬红线（任何子代理必守）

1. **聚焦 AI 攻击指纹**：默认源仅采集 AI 攻击框架 IOC、AI 基础设施漏洞利用特征、AI 恶意软件行为特征、AI 攻击 Sigma 规则索引与伪造 UA 核验网段；严禁默认开启纯商业 AI 消费域名列表（如 `nullgen` / `v2fly`）稀释信噪比。
2. **过滤无用哈希**：面向流量检测场景，默认排除 `sha256` / `md5` / `sha1` 等文件哈希 IOC（通过 `config/sources.json` 的 `exclude_ioc_types` 强约束）。
3. **规则与线索严格隔离**：GitHub 搜索雷达产出的 `REPO_LEAD` / `CANDIDATE` 仅写入 `candidate_leads.*`，严禁混入 WAF / PROXY / EDR 检测规则或 Sigma YAML。
4. **多源溯源与截断熔断**：禁止绕过 `db.py` 直接并发写 `data/sigfeed.db`；低优先级源不得覆盖高优先级策展记录；全量快照触发 `min_keep_ratio=0.5` 熔断时须人工复核后再决定是否使用 `--force-deprecate`。
5. **真实可溯源**：每条指纹须保留真实 `source_id` 与一手 `source_url`，严禁编造 IOC 或攻击框架归因。

> 完整枚举、特征映射与配置规范按需读取 [docs/field_specs.md](docs/field_specs.md)。

## 核心脚本与产物

- `config/sources.json`：采集源矩阵、优先级、`full_snapshot` 策略、`exclude_ioc_types` 与启用开关。
- `config/seed_signatures.json`：人工策展高置信 AI 攻击基线与 `log_recipes` 查询模板。
- `scripts/db.py`：SQLite 存储、确定性 `fp_id`、`fingerprint_sources` 多源溯源表与字段级变更追踪。
- `scripts/fetch_sources.py`：多源增量采集（支持 `--offline` / `--dry-run` / `--strict` / `--source` / `--force-deprecate`），原始快照缓存至 `data/raw/`。
- `scripts/export_feeds.py`：按特征类型严格隔离导出订阅产物至 `dist/feeds/`（含 `manifest.json`、`source_health`、跨源聚合 `changelog_latest.json` 与 SHA-256）。
- `scripts/sigfeed_cli.py`：渐进式 CLI（`summary` / `sources` / `list` / `show` / `changes` / `recipes` / `qa`）。
- `scripts/build_dashboard.py`：同步 `dist/feeds/` 至 `dashboard/feeds/`，生成 `dashboard/data.js` 与零服务单文件 `dashboard/index_standalone.html`；支持 `--publish` 与 `--push-github`。
- `scripts/deploy_cloudflare.py`：通过 `cf deploy --prebuilt` 发布 `dashboard/index_standalone.html` 与 `dashboard/feeds/` 至 Cloudflare（默认域名 `ai-attack-tracker.seckv.com`）。
- `scripts/publish_daily_data.py`：白名单 QA 门禁与每日数据自动提交推送（自动拦截源码/配置及 `.gitignore` 文件）。
- `scripts/send_telegram.sh`：发送 `outbox/telegram_msg.txt` 巡检摘要（读取 `$TELEGRAM_TOKEN` 与 `$TELEGRAM_CHAT_ID`）。

## 每日 5 步 SOP（推荐东八区 07:30 执行）

### Step 1：增量采集（严格模式）
```bash
~/.gemini/config/venv/bin/python3 scripts/fetch_sources.py --strict
```
若需排查单个失败源，可单独执行 `--source <id> --dry-run`；GitHub API 限额时可注入 `GITHUB_TOKEN`。

### Step 2：L0 态势与源健康度核查
```bash
~/.gemini/config/venv/bin/python3 scripts/sigfeed_cli.py summary
~/.gemini/config/venv/bin/python3 scripts/sigfeed_cli.py sources
~/.gemini/config/venv/bin/python3 scripts/sigfeed_cli.py changes --limit 30
```
检查是否出现 `status=ERROR`、`deprecate_skipped` 熔断或异常激增的 `candidate_leads`。

### Step 3：重新导出类型隔离订阅产物与全库 QA
```bash
~/.gemini/config/venv/bin/python3 scripts/export_feeds.py
~/.gemini/config/venv/bin/python3 scripts/sigfeed_cli.py qa
```
验收须确认 `HASH_IOC=0`、`EMPTY_PAT=0`、`EMPTY_NAME=0`、`BAD_ENUM=0`、`WAF_NON_UA=0`、`CANDIDATE_LEAK=0`、`SIGMA_BAD_DOMAIN=0`。

### Step 4：重建看板并发布 Cloudflare 与白名单推送
```bash
~/.gemini/config/venv/bin/python3 scripts/build_dashboard.py --publish --push-github
```
> 首次上线前先执行 `python3 scripts/deploy_cloudflare.py --dry-run` 确认构建输出无误。

### Step 5：生成日报与通知（可选）
- 巡检简报写入 `reports/YYYY-MM-DD.md`；
- 如需推送提醒，写入 `outbox/telegram_msg.txt` 后执行 `bash scripts/send_telegram.sh`。
