# 字段与采集源规范（按需加载）

本文件用于维护 `config/sources.json`、`config/seed_signatures.json` 以及核对 QA 门禁与订阅产物契约。

## 1. 核心枚举值

- `category`：
  - `AI_PENTEST_TOOL`：AI 攻击/渗透框架流量特征（User-Agent、请求路径、HTTP 请求头、载荷与端口）与社区攻击行为 Sigma 规则索引
  - `AI_ATTACK_INFRA`：已观测 AI 攻击源基础设施（IP、CIDR、攻击域名、攻击 URL）
  - `LOCAL_INFERENCE_SVC`：明确 AI 设施 RCE 利用路径与暴露特征（如 Langflow CVE-2025-3248、Ray Jobs API）
  - `AI_BOT_AGENT`：官方 AI 访问源爬虫 UA 与出口 CIDR（用于访问源识别与伪造 UA 绕过 WAF 核验）
  - `AI_MALWARE` / `LLM_API_INFRA` / `AI_SDK_CLIENT` / `AI_ATTACK_CANDIDATE`：schema 兼容保留枚举（默认纯流量生产源不产出主机/双刃/候选噪声）
- `feature_type`：
  - **活跃流量特征**：`USER_AGENT` / `API_PATH` / `HTTP_HEADER` / `IP_ADDR` / `IP_CIDR` / `DOMAIN_SNI` / `URL` / `PORT_BANNER` / `PAYLOAD_STRING` / `SIGMA_REF`
  - **默认硬排除类型**：`FILE_HASH`（哈希）、`CLI_PATTERN` / `PROCESS_NAME` / `FILE_ARTIFACT`（主机/EDR 产物）、`REPO_LEAD`（候选线索，默认源禁用）、`JA4`（预留）
- `match_mode`：`exact` / `prefix` / `contains` / `regex` / `ip_cidr` / `port_path` / `reference`
- `log_sources`：`WAF_ACCESS` / `PROXY_DNS` / `NDR_HTTP` / `API_GATEWAY` / `SIEM_RULE`（`EDR_PROCESS` 仅保留 schema 兼容）
- `intent_tier`：
  - 生产活跃仅保留 `MALICIOUS`（明确恶意攻击）与 `NEUTRAL_INFRA`（官方访问源基线）
  - `DUAL_USE` 由 `exclude_intent_tiers: ["DUAL_USE"]` 在入库前硬过滤，QA 强制 `DUAL_USE_LEAK = 0`
  - `CANDIDATE` 仅限手动启用候选雷达源时隔离写入 `candidate_leads.*`
- `confidence`：`HIGH` / `MEDIUM` / `LOW`（默认核心源强约束 `min_confidence = HIGH`，仅权威机构披露的出口 IP 允许 `MEDIUM`）
- `fp_risk`：`LOW` / `MEDIUM` / `HIGH`
- `soc_action`：`BLOCK_CANDIDATE` / `ALERT` / `HUNT` / `ENRICH`
- `status`：`ACTIVE` / `DEPRECATED`

## 2. 源角色、质量门禁与优先级规则

| 角色 (`role`) | 说明 | 默认策略 |
| :--- | :--- | :--- |
| `attack_core` | 攻击框架流量 IOC、WAF 签名、人工策展基线 | 默认启用，高优先级（88–100）；启用 `min_confidence=HIGH`、`drop_downgraded=true`、`exclude_intent_tiers=["DUAL_USE"]`、`exclude_ioc_types` |
| `attack_rules` | 社区 AI 攻击行为 Sigma 规则索引 | 默认启用，写入 `sigma_rules_index.*`（80–85），统一标记 `MALICIOUS` |
| `spoof_verify` | 官方 AI 访问源爬虫 IP 段 | 默认启用，独立计数并写入 `waf_bot_ip_ranges.*`（60–70） |
| `candidate_radar` | GitHub 攻击工具雷达与本地事件线索 | 默认禁用（40–65），按需启用时严格隔离至 `candidate_leads.*` |
| `shadow_ai_optional` | 商业 AI 消费域名清单 | 默认禁用（50–55） |

- 当多个源产出同一 `fp_id`（按 `category|feature_type|norm_pat` 哈希）时，`fingerprint_sources` 记录全部活跃来源，低优先级源不覆盖高优先级策展字段。
- 全量快照源在单次拉取前已有 `>= 10` 条活跃链接、且本次命中低于 `prev_active * min_keep_ratio` 时，自动跳过废弃并记录 `deprecate_skipped` 备注。
- `threatdefence-waf-signatures` 自动解析 YAML 顶层 `as_of` 日期写入 `extra.reported`，保证趋势图与框架排行口径一致。

## 3. QA 门禁项（`sigfeed_cli.py qa` 与 `publish_daily_data.py`）

**硬阻断检查（全部必须为 `0`）**：
- `ACTIVE > 0`
- `HASH_IOC = 0`（排除 `FILE_HASH`）
- `DUAL_USE_LEAK = 0`（禁止 `DUAL_USE` 流入生产库）
- `HOST_EDR_LEAK = 0`（禁止 `CLI_PATTERN` / `PROCESS_NAME` / `FILE_ARTIFACT` 流入生产库）
- `EMPTY_PAT = 0` / `EMPTY_NAME = 0`
- `BAD_ENUM = 0`（枚举字段须在白名单内）
- `WAF_NON_UA = 0`（`waf_ai_agents.csv` 仅含 `USER_AGENT`）
- `CANDIDATE_LEAK = 0`（`REPO_LEAD` / `SIGMA_REF` / `CANDIDATE` 不得进入检测 CSV）
- `SIGMA_BAD_DOMAIN = 0`（遍历 `sigma/*.yml`，所有 `c-dns|endswith` 子域匹配项必须含前导点）

**高误报风险告警（常规巡检应保持为 `0`）**：
- `SHORT_BLOCK_RISK = 0`（长度 `<= 6` 的短串不得为 `BLOCK_CANDIDATE`）
- `OPT_IN_BLOCK = 0`（WAF `opt-in` 规则不得为 `BLOCK_CANDIDATE`）
- `DOWNGRADED_COUNT = 0`（高误报降级项在入库前已被 `drop_downgraded=true` 过滤）
