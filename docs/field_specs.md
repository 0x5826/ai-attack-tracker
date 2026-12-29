# 字段与采集源规范（按需加载）

本文件用于维护 `config/sources.json`、`config/seed_signatures.json` 以及核对 QA 门禁与订阅产物契约。

## 1. 核心枚举值

- `category`：
  - `AI_PENTEST_TOOL`：AI 攻击/渗透框架与自动化红队工具（UA、URI、HTTP 头、CLI、进程、产物、端口）
  - `AI_ATTACK_INFRA`：已观测 AI 攻击框架源/基础设施（IP、CIDR、域名、URL）
  - `AI_MALWARE`：AI 驱动恶意软件家族及运行时特征
  - `LOCAL_INFERENCE_SVC`：本地推理/编排服务漏洞利用与暴露特征（Langflow、Ray、Ollama、ComfyUI 等）
  - `LLM_API_INFRA`：LLM API 滥用/中转向量（仅保留高相关滥用向量）
  - `AI_SDK_CLIENT`：AI SDK/代理特征客户端标识
  - `AI_BOT_AGENT`：官方爬虫 UA 与 CIDR（仅用于伪造 UA 绕过 WAF 校验）
  - `AI_ATTACK_CANDIDATE`：未验证工具/事件候选线索（严格隔离）
- `feature_type`：`USER_AGENT` / `HTTP_HEADER` / `API_PATH` / `DOMAIN_SNI` / `IP_ADDR` / `IP_CIDR` / `URL` / `PORT_BANNER` / `CLI_PATTERN` / `PROCESS_NAME` / `FILE_HASH`（默认排除）/ `FILE_ARTIFACT` / `PAYLOAD_STRING` / `JA4` / `SIGMA_REF` / `REPO_LEAD`
- `match_mode`：`exact` / `prefix` / `contains` / `regex` / `ip_cidr` / `port_path` / `reference`
- `log_sources`：`WAF_ACCESS` / `PROXY_DNS` / `NDR_HTTP` / `EDR_PROCESS` / `API_GATEWAY` / `SIEM_RULE`
- `intent_tier`：`MALICIOUS` / `DUAL_USE` / `NEUTRAL_INFRA` / `CANDIDATE`
- `confidence`：`HIGH` / `MEDIUM` / `LOW`
- `fp_risk`：`LOW` / `MEDIUM` / `HIGH`
- `soc_action`：`BLOCK_CANDIDATE` / `ALERT` / `HUNT` / `ENRICH`
- `status`：`ACTIVE` / `DEPRECATED`

## 2. 源角色与优先级规则

| 角色 (`role`) | 说明 | 默认策略 |
| :--- | :--- | :--- |
| `attack_core` | 攻击框架 IOC、WAF 签名、人工策展基线 | 默认启用，高优先级（88–100） |
| `attack_rules` | 社区 AI 攻击行为 Sigma 规则索引 | 默认启用，写入 `sigma_rules_index.*`（80–85） |
| `candidate_radar` | GitHub 攻击工具雷达与事件线索 | 默认启用，严格隔离至 `candidate_leads.*`（40–65） |
| `spoof_verify` | 官方爬虫 IP 段 | 默认启用，仅用于 WAF 伪造 UA 校验并独立计数（60–70） |
| `shadow_ai_optional` | 商业 AI 消费域名清单 | 默认禁用（50–55） |

- 当多个源产出同一 `fp_id`（按 `category|feature_type|norm_pat` 哈希）时，`fingerprint_sources` 记录全部活跃来源，低优先级源不覆盖高优先级策展字段。
- 全量快照源在单次拉取前已有 `>= 10` 条活跃链接、且本次命中低于 `prev_active * min_keep_ratio` 时，自动跳过废弃并记录 `deprecate_skipped` 备注。

## 3. QA 门禁项（`sigfeed_cli.py qa`）

- `ACTIVE > 0`
- `HASH_IOC = 0`（流量检测默认排除 `FILE_HASH`）
- `EMPTY_PAT = 0` / `EMPTY_NAME = 0`
- `BAD_ENUM = 0`（枚举字段须在白名单内）
- `WAF_NON_UA = 0`（`waf_ai_agents.csv` 仅含 `USER_AGENT`）
- `CANDIDATE_LEAK = 0`（`REPO_LEAD` / `CANDIDATE` 不得进入 WAF/PROXY/API 网关/EDR 检测文件）
- `SIGMA_BAD_DOMAIN = 0`（代理 Sigma 规则域名子域匹配必须含前导点）
