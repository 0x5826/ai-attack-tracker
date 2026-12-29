#!/usr/bin/env python3
"""
Multi-source static AI signature fetcher for ai-attack-tracker (pure Python 3 stdlib).

Supported source types:
  - seed_file: local curated AI attack signatures & SOC log recipes
  - threatdefence_ioc_csv: ThreatDefence agentic-attack-detections iocs/indicators.csv
  - stop_artex_ioc_csv: JoasASantos Stop-Artex-Against iocs/indicators.csv
  - threatdefence_waf_yaml: ThreatDefence waf/signatures.yaml (block/challenge/log/opt-in tiers)
  - github_sigma_dir: index of community AI attack Sigma YAML rules (header extraction without PyYAML)
  - bot_ip_json: official AI crawler IP prefix JSON feeds (for UA spoof attack verification only)
  - ai_robots_json: shared community AI bot/agent UA directory (optional spoof-check reference)
  - nullgen_vendors_json: structured AI vendor domain catalog (optional shadow-AI inventory)
  - v2fly_domain_list: v2fly domain-list-community AI categories (optional shadow-AI inventory)
  - github_repo_search: GitHub API search for AI pentest tool leads (strictly isolated as REPO_LEAD/CANDIDATE)
  - local_incident_db: read-only SQLite sync from incident-tracker AI_DRIVEN events
"""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = BASE_DIR / "data" / "raw"
sys.path.insert(0, str(BASE_DIR / "scripts"))
import db  # noqa: E402

DEFAULT_UA = "ai-attack-tracker/1.0 (enterprise-soc-attack-signature-tracker)"
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_INCLUDE_NAME_RE = re.compile(r"^[A-Za-z0-9_!-]+$")


def fetch_url_bytes(
    url: str,
    *,
    headers: dict | None = None,
    timeout: int = 25,
    retries: int = 2,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> bytes:
    req_headers = {"User-Agent": DEFAULT_UA, "Accept": "application/json,text/plain,*/*"}
    if headers:
        req_headers.update(headers)
    last_exc: Exception | None = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, headers=req_headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise ValueError(f"Response exceeds max_bytes={max_bytes} for {url}")
                return data
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code in (429, 500, 502, 503, 504) and attempt < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise
        except Exception as exc:
            last_exc = exc
            if attempt < retries:
                time.sleep(1.0 * (attempt + 1))
                continue
            raise
    assert last_exc is not None
    raise last_exc


def _save_raw_snapshot(source_id: str, filename: str, payload: bytes) -> None:
    safe_src = re.sub(r"[^A-Za-z0-9._-]+", "_", source_id)
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", filename)
    dest_dir = RAW_DIR / safe_src
    dest_dir.mkdir(parents=True, exist_ok=True)
    (dest_dir / safe_name).write_bytes(payload)


def _github_headers() -> dict[str, str]:
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _is_valid_domain(domain: str) -> bool:
    d = domain.strip().lower().rstrip(".")
    if not d or len(d) > 253 or d.startswith("."):
        return False
    return bool(_DOMAIN_RE.match(d))


def _apply_fp_guard(item: dict) -> dict:
    """Conservatively downgrade high-false-positive short or bare patterns before storage."""
    ftype = item.get("feature_type", "")
    pat = str(item.get("pattern") or "").strip()
    mm = str(item.get("match_mode") or "contains").lower()
    extra = item.setdefault("extra", {})
    ioc_type = str(extra.get("ioc_type") or "").strip().lower()
    reason = ""

    def _downgrade(target_action: str, *, intent: str = "DUAL_USE", fp_risk: str = "HIGH", conf: str | None = None, why: str) -> None:
        nonlocal reason
        action_order = {"BLOCK_CANDIDATE": 0, "ALERT": 1, "HUNT": 2, "ENRICH": 3}
        cur_act = str(item.get("soc_action") or "HUNT")
        if action_order.get(target_action, 2) > action_order.get(cur_act, 2):
            item["soc_action"] = target_action
        if item.get("intent_tier") == "MALICIOUS" and intent:
            item["intent_tier"] = intent
        item["fp_risk"] = fp_risk
        if conf and item.get("confidence") == "HIGH":
            item["confidence"] = conf
        reason = why

    if ftype == "USER_AGENT" and mm in ("contains", "prefix"):
        has_struct = any(ch in pat for ch in ("/", "-", "_", ".", " ", ":"))
        if len(pat) <= 6 and not any(ch.isdigit() for ch in pat):
            _downgrade("HUNT", conf="LOW", why="short_ua")
        elif not has_struct and pat.isalpha() and len(pat) <= 7:
            _downgrade("HUNT", conf="MEDIUM", why="short_ua")
    elif ftype == "PAYLOAD_STRING":
        if ioc_type == "favicon_mmh3":
            _downgrade("ENRICH", intent="DUAL_USE", fp_risk="MEDIUM", why="favicon_hash")
        elif len(pat) <= 4:
            _downgrade("ENRICH", conf="LOW", why="short_string")
        elif len(pat) <= 6 and mm in ("contains", "prefix"):
            _downgrade("HUNT", conf="MEDIUM", why="short_string")
    elif ftype == "API_PATH" and mm in ("contains", "prefix"):
        if len(pat) <= 7:
            _downgrade("HUNT", conf="MEDIUM", why="short_path")
    elif ftype == "FILE_ARTIFACT" and ioc_type == "file_name":
        if len(pat) <= 7 and "." not in pat and "/" not in pat and "\\" not in pat and "-" not in pat:
            _downgrade("HUNT", conf="LOW", why="generic_artifact")
    elif ftype == "PORT_BANNER" and pat.isdigit():
        _downgrade("ENRICH", intent="DUAL_USE", fp_risk="HIGH", conf="LOW", why="bare_port")

    if reason:
        extra["downgraded_reason"] = reason
        prev_guard = str(item.get("noise_guard") or "").strip()
        note_map = {
            "short_ua": "短 UA 易误报，已自动降级为狩猎",
            "short_string": "短特征串易误报，已自动降级",
            "short_path": "短路径易误报，已自动降级为狩猎",
            "generic_artifact": "通用短文件名易误报，已自动降级为狩猎",
            "bare_port": "纯端口号仅作富化与暴露面排查",
            "favicon_hash": "Favicon mmh3 哈希仅作测绘富化，不用于阻断",
        }
        note = note_map.get(reason, "高误报风险已自动降级")
        if note not in prev_guard:
            item["noise_guard"] = f"{note}；{prev_guard}" if prev_guard else note
    return item


def _map_ioc_type(raw_type: str) -> tuple[str, str, str, list[str]]:
    """Map ThreatDefence/Stop-Artex IOC type -> (category, feature_type, match_mode, log_sources)."""
    t = raw_type.strip().lower()
    if t == "user_agent":
        return "AI_PENTEST_TOOL", "USER_AGENT", "contains", ["WAF_ACCESS", "PROXY_DNS", "NDR_HTTP"]
    if t in ("ipv4", "ipv6"):
        return "AI_ATTACK_INFRA", "IP_ADDR", "exact", ["WAF_ACCESS", "PROXY_DNS", "NDR_HTTP"]
    if t in ("ipv4_range", "ipv6_range", "cidr"):
        return "AI_ATTACK_INFRA", "IP_CIDR", "ip_cidr", ["WAF_ACCESS", "PROXY_DNS", "NDR_HTTP"]
    if t == "domain":
        return "AI_ATTACK_INFRA", "DOMAIN_SNI", "exact", ["PROXY_DNS", "NDR_HTTP"]
    if t == "url":
        return "AI_ATTACK_INFRA", "URL", "contains", ["PROXY_DNS", "NDR_HTTP", "WAF_ACCESS"]
    if t == "uri_string":
        return "AI_PENTEST_TOOL", "API_PATH", "contains", ["WAF_ACCESS", "API_GATEWAY", "NDR_HTTP"]
    if t == "http_header":
        return "AI_PENTEST_TOOL", "HTTP_HEADER", "contains", ["WAF_ACCESS", "API_GATEWAY", "NDR_HTTP"]
    if t in ("sha256", "md5", "sha1"):
        return "AI_MALWARE", "FILE_HASH", "exact", ["EDR_PROCESS"]
    if t in ("file_path", "file_name", "docker_image", "account_name"):
        return "AI_PENTEST_TOOL", "FILE_ARTIFACT", "contains", ["EDR_PROCESS"]
    if t == "port":
        return "AI_PENTEST_TOOL", "PORT_BANNER", "exact", ["NDR_HTTP", "PROXY_DNS"]
    return "AI_PENTEST_TOOL", "PAYLOAD_STRING", "contains", ["WAF_ACCESS", "NDR_HTTP", "EDR_PROCESS"]


def _is_expired(review_by: str, today_iso: str) -> bool:
    rb = (review_by or "").strip()[:10]
    if len(rb) == 10 and re.match(r"^\d{4}-\d{2}-\d{2}$", rb):
        return rb < today_iso
    return False


_CONF_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _passes_source_quality(item: dict, source_cfg: dict) -> bool:
    """Enforce optional source-level reliability gates (exclude_intent_tiers, min_confidence, drop_downgraded, authoritative IP reporters)."""
    ex = item.get("extra") or {}
    excluded_intents = {str(x).strip().upper() for x in (source_cfg.get("exclude_intent_tiers") or []) if str(x).strip()}
    if excluded_intents and str(item.get("intent_tier") or "").strip().upper() in excluded_intents:
        return False
    if source_cfg.get("drop_downgraded") and ex.get("downgraded_reason"):
        return False
    min_conf = str(source_cfg.get("min_confidence") or "").strip().upper()
    if not min_conf or min_conf not in _CONF_RANK:
        return True
    conf = str(item.get("confidence") or "MEDIUM").strip().upper()
    if _CONF_RANK.get(conf, 0) >= _CONF_RANK[min_conf]:
        return True
    if (
        conf == "MEDIUM"
        and item.get("feature_type") in ("IP_ADDR", "IP_CIDR")
        and item.get("category") == "AI_ATTACK_INFRA"
    ):
        allowed = [str(x).strip().lower() for x in (source_cfg.get("allow_medium_ip_reporters") or []) if str(x).strip()]
        reporter = str(ex.get("reporter") or "").strip().lower()
        if reporter and any(tok in reporter for tok in allowed):
            return True
    return False


def parse_threatdefence_ioc_csv(raw_bytes: bytes, source_cfg: dict, *, today: str | None = None) -> list[dict]:
    """Parse ThreatDefence/agentic-attack-detections iocs/indicators.csv."""
    today_iso = today or date.today().isoformat()
    excluded = {str(x).strip().lower() for x in (source_cfg.get("exclude_ioc_types") or [])}
    reader = csv.DictReader(io.StringIO(raw_bytes.decode("utf-8", errors="replace")))
    out: list[dict] = []
    for row in reader:
        raw_type = str(row.get("type") or "").strip().lower()
        val = str(row.get("value") or "").strip()
        if not raw_type or not val or raw_type in excluded:
            continue
        review_by = str(row.get("review_by") or "").strip()
        if _is_expired(review_by, today_iso):
            continue
        if raw_type in ("ipv4", "ipv6"):
            try:
                val = str(ipaddress.ip_address(val))
            except ValueError:
                continue
        elif raw_type in ("ipv4_range", "ipv6_range"):
            try:
                val = str(ipaddress.ip_network(val, strict=False))
            except ValueError:
                continue

        conf = str(row.get("confidence") or "medium").strip().upper()
        if conf not in ("HIGH", "MEDIUM", "LOW"):
            conf = "MEDIUM"
        framework = str(row.get("framework") or "").strip()
        actor = str(row.get("actor") or "").strip()
        context = str(row.get("context") or "").strip()
        reporter = str(row.get("source") or "ThreatDefence").strip()
        src_url = str(row.get("source_url") or source_cfg.get("url") or "").strip()
        reported = str(row.get("reported") or "").strip()

        category, feature_type, match_mode, log_sources = _map_ioc_type(raw_type)
        is_confirmed_attack = (
            conf == "HIGH"
            and feature_type in ("USER_AGENT", "IP_ADDR", "IP_CIDR", "DOMAIN_SNI", "URL", "API_PATH", "HTTP_HEADER", "PAYLOAD_STRING", "PORT_BANNER", "FILE_HASH")
        ) or (conf == "MEDIUM" and feature_type in ("IP_ADDR", "IP_CIDR"))
        intent_tier = "MALICIOUS" if is_confirmed_attack else "DUAL_USE"
        if conf == "HIGH":
            soc_action = "BLOCK_CANDIDATE" if feature_type in ("USER_AGENT", "IP_ADDR", "FILE_HASH") else "ALERT"
            fp_risk = "LOW"
        elif conf == "MEDIUM":
            soc_action = "HUNT"
            fp_risk = "MEDIUM"
        else:
            soc_action = "ENRICH"
            fp_risk = "HIGH"

        label = framework or actor or "Agentic Framework"
        item = _apply_fp_guard({
            "entity_name": f"{label} [{raw_type}]"[:140],
            "category": category,
            "feature_type": feature_type,
            "match_mode": match_mode,
            "pattern": val,
            "log_sources": log_sources,
            "intent_tier": intent_tier,
            "confidence": conf,
            "fp_risk": fp_risk,
            "mitre_attack": ["T1595"] if feature_type in ("USER_AGENT", "API_PATH", "IP_ADDR") else [],
            "mitre_atlas": ["AML.T0048"],
            "soc_action": soc_action,
            "description": (context or f"ThreatDefence 汇总的 {label} 攻击特征（来源：{reporter}）。")[:360],
            "noise_guard": f"上游置信度={conf}；{'可直接评估阻断/告警' if conf == 'HIGH' else '建议结合频度与上下文狩猎核查'}",
            "source_url": src_url,
            "extra": {
                "ioc_type": raw_type,
                "framework": framework,
                "actor": actor,
                "reporter": reporter,
                "reported": reported,
                "review_by": review_by,
            },
        })
        if _passes_source_quality(item, source_cfg):
            out.append(item)
    return out


def parse_stop_artex_ioc_csv(raw_bytes: bytes, source_cfg: dict) -> list[dict]:
    """Parse JoasASantos/Stop-Artex-Against iocs/indicators.csv."""
    excluded = {str(x).strip().lower() for x in (source_cfg.get("exclude_ioc_types") or [])}
    reader = csv.DictReader(io.StringIO(raw_bytes.decode("utf-8", errors="replace")))
    out: list[dict] = []
    for row in reader:
        raw_type = str(row.get("type") or "").strip().lower()
        val = str(row.get("value") or "").strip()
        if not raw_type or not val or raw_type in excluded:
            continue
        if raw_type in ("ipv4", "ipv6"):
            try:
                val = str(ipaddress.ip_address(val))
            except ValueError:
                continue
        elif raw_type in ("ipv4_range", "ipv6_range"):
            try:
                val = str(ipaddress.ip_network(val, strict=False))
            except ValueError:
                continue

        conf = str(row.get("confidence") or "medium").strip().upper()
        if conf not in ("HIGH", "MEDIUM", "LOW"):
            conf = "MEDIUM"
        action_raw = str(row.get("action") or "hunt").strip().lower()
        context = str(row.get("context") or "").strip()
        reporter = str(row.get("source") or "Stop-Artex-Against").strip()
        src_url = str(row.get("source_url") or source_cfg.get("url") or "").strip()
        reported = str(row.get("reported") or "").strip()

        category, feature_type, match_mode, log_sources = _map_ioc_type(raw_type)
        if action_raw == "block":
            soc_action = "BLOCK_CANDIDATE"
        elif action_raw in ("alert", "vet-then-block"):
            soc_action = "ALERT"
        elif action_raw in ("log", "enrich", "monitor", "context"):
            soc_action = "ENRICH"
        else:
            soc_action = "HUNT"

        intent_tier = (
            "MALICIOUS"
            if (
                action_raw in ("block", "alert", "vet-then-block")
                or (conf == "HIGH" and action_raw == "hunt")
                or (conf in ("HIGH", "MEDIUM") and feature_type in ("IP_ADDR", "IP_CIDR"))
            )
            else "DUAL_USE"
        )
        fp_risk = "LOW" if (conf == "HIGH" and action_raw == "block") else ("MEDIUM" if conf in ("HIGH", "MEDIUM") else "HIGH")
        item = _apply_fp_guard({
            "entity_name": f"Agentic Attack IOC [{raw_type}] ({reporter})"[:140],
            "category": category,
            "feature_type": feature_type,
            "match_mode": match_mode,
            "pattern": val,
            "log_sources": log_sources,
            "intent_tier": intent_tier,
            "confidence": conf,
            "fp_risk": fp_risk,
            "mitre_attack": ["T1595"] if feature_type in ("USER_AGENT", "API_PATH", "IP_ADDR") else [],
            "mitre_atlas": ["AML.T0048"],
            "soc_action": soc_action,
            "description": (context or f"Stop-Artex-Against 汇总的 AI 攻击框架 IOC（来源：{reporter}）。")[:360],
            "noise_guard": f"上游建议动作={action_raw}，置信度={conf}",
            "source_url": src_url,
            "extra": {
                "ioc_type": raw_type,
                "upstream_action": action_raw,
                "reporter": reporter,
                "reported": reported,
            },
        })
        if _passes_source_quality(item, source_cfg):
            out.append(item)
    return out


def parse_threatdefence_waf_yaml(raw_bytes: bytes, source_cfg: dict) -> list[dict]:
    """Lightweight stdlib parser for ThreatDefence waf/signatures.yaml."""
    text = raw_bytes.decode("utf-8", errors="replace")
    as_of_match = re.search(r'^\s*as_of:\s*["\']?(\d{4}-\d{2}-\d{2})["\']?', text, re.M)
    as_of_date = as_of_match.group(1) if as_of_match else ""
    excluded_tiers = {str(x).strip().lower() for x in (source_cfg.get("exclude_tiers") or [])}
    out: list[dict] = []
    cur_group: dict | None = None
    cur_matcher: dict | None = None
    in_values = False

    def _flush_matcher() -> None:
        nonlocal cur_matcher, in_values
        if not cur_group or not cur_matcher:
            cur_matcher = None
            in_values = False
            return
        field = str(cur_matcher.get("field") or "").strip().lower()
        op = str(cur_matcher.get("op") or "contains").strip().lower()
        nocase = bool(cur_matcher.get("nocase", True))
        boundary = bool(cur_matcher.get("boundary", False))
        vals = cur_matcher.get("values") or []
        tier = str(cur_group.get("tier") or "challenge").strip().lower()
        if tier in excluded_tiers:
            cur_matcher = None
            in_values = False
            return
        gid = str(cur_group.get("id") or "waf-group").strip()
        gtitle = str(cur_group.get("title") or gid).strip()
        frameworks = cur_group.get("frameworks") or []

        if field == "user_agent":
            ftype = "USER_AGENT"
            category = "AI_PENTEST_TOOL"
        elif field == "uri":
            ftype = "API_PATH"
            category = "AI_PENTEST_TOOL"
        elif field in ("header_name", "authorization"):
            ftype = "HTTP_HEADER"
            category = "AI_PENTEST_TOOL"
        elif field == "ip":
            ftype = "IP_ADDR"
            category = "AI_ATTACK_INFRA"
        else:
            ftype = "PAYLOAD_STRING"
            category = "AI_PENTEST_TOOL"

        match_mode = "exact" if ftype == "IP_ADDR" else ("prefix" if op == "starts_with" else "contains")
        downgraded_reason = ""
        if tier == "block":
            soc_action = "BLOCK_CANDIDATE"
            intent_tier = "MALICIOUS"
            conf = "HIGH"
            fp_risk = "LOW"
        elif tier == "opt-in":
            soc_action = "ALERT"
            intent_tier = "DUAL_USE"
            conf = "MEDIUM"
            fp_risk = "MEDIUM"
            downgraded_reason = "waf_opt_in"
        elif tier == "challenge":
            soc_action = "ALERT"
            intent_tier = "MALICIOUS"
            conf = "MEDIUM"
            fp_risk = "MEDIUM"
        else:
            soc_action = "ENRICH"
            intent_tier = "DUAL_USE"
            conf = "MEDIUM"
            fp_risk = "MEDIUM"

        for raw_v in vals:
            val = str(raw_v or "").strip()
            if not val:
                continue
            item_ftype = ftype
            item_mode = match_mode
            if field == "ip" and "/" in val:
                item_ftype = "IP_CIDR"
                item_mode = "ip_cidr"
            extra_obj = {
                "waf_group": gid,
                "waf_tier": tier,
                "waf_field": field,
                "op": op,
                "nocase": nocase,
                "boundary": boundary,
                "frameworks": frameworks,
                "suricata_sids": cur_group.get("suricata") or [],
            }
            if as_of_date:
                extra_obj["reported"] = as_of_date
            if downgraded_reason:
                extra_obj["downgraded_reason"] = downgraded_reason
            guard_note = (
                "可选加固规则，需确认业务不依赖后再启用阻断"
                if tier == "opt-in"
                else (
                    "启用词边界匹配防误报"
                    if boundary
                    else (
                        "按上游规则大小写策略匹配"
                        if not nocase
                        else ("建议先观察再切阻断" if tier != "block" else "可直接用于 WAF 拦截策略")
                    )
                )
            )
            item = _apply_fp_guard({
                "entity_name": f"{gtitle} ({', '.join(frameworks[:3])})" if frameworks else gtitle,
                "category": category,
                "feature_type": item_ftype,
                "match_mode": item_mode,
                "pattern": val,
                "log_sources": ["WAF_ACCESS", "API_GATEWAY"],
                "intent_tier": intent_tier,
                "confidence": conf,
                "fp_risk": fp_risk,
                "mitre_attack": ["T1595", "T1190"],
                "mitre_atlas": ["AML.T0048"],
                "soc_action": soc_action,
                "description": f"ThreatDefence WAF 签名组 `{gid}`（tier={tier}, op={op}, nocase={nocase}, boundary={boundary}）。",
                "noise_guard": f"WAF 处置等级={tier}；{guard_note}",
                "source_url": source_cfg.get("url", ""),
                "extra": extra_obj,
            })
            if _passes_source_quality(item, source_cfg):
                out.append(item)
        cur_matcher = None
        in_values = False

    def _flush_group() -> None:
        nonlocal cur_group
        _flush_matcher()
        cur_group = None

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 2 and stripped.startswith("- id:"):
            _flush_group()
            cur_group = {"id": stripped.split(":", 1)[1].strip().strip("\"'")}
            continue
        if cur_group is None:
            continue
        if indent == 4 and ":" in stripped and not stripped.startswith("- "):
            k, v = stripped.split(":", 1)
            k = k.strip().lower()
            v = v.strip()
            if k in ("title", "tier"):
                cur_group[k] = v.strip("\"'")
            elif k in ("frameworks", "suricata") and v.startswith("[") and v.endswith("]"):
                cur_group[k] = [x.strip().strip("\"'") for x in v[1:-1].split(",") if x.strip()]
            elif k == "matchers":
                in_values = False
            continue
        if indent == 6 and stripped.startswith("- field:"):
            _flush_matcher()
            cur_matcher = {"field": stripped.split(":", 1)[1].strip().strip("\"'"), "values": []}
            in_values = False
            continue
        if cur_matcher is None:
            continue
        if indent == 8 and ":" in stripped and not stripped.startswith("- "):
            k, v = stripped.split(":", 1)
            k = k.strip().lower()
            v = v.strip()
            if k == "op":
                cur_matcher["op"] = v.strip("\"'")
            elif k in ("nocase", "boundary"):
                cur_matcher[k] = v.lower() == "true"
            elif k == "values":
                in_values = True
            continue
        if in_values and indent >= 10 and stripped.startswith("- "):
            val = stripped[2:].strip()
            # Strip trailing YAML comment if unquoted
            if val.startswith(('"', "'")):
                q = val[0]
                end = val.find(q, 1)
                val = val[1:end] if end != -1 else val.strip("\"'")
            else:
                val = val.split(" #", 1)[0].strip()
            if val:
                cur_matcher["values"].append(val)

    _flush_group()
    return out


def parse_ai_robots_json(raw_bytes: bytes, source_cfg: dict) -> list[dict]:
    """Parse ai.robots.txt robots.json, skipping metadata keys starting with '_'."""
    data = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(data, dict):
        return []
    out: list[dict] = []
    for ua_name, meta in data.items():
        ua = str(ua_name or "").strip()
        if not ua or len(ua) < 3 or ua.startswith("_"):
            continue
        info = meta if isinstance(meta, dict) else {}
        operator = str(info.get("operator") or "").strip()
        func = str(info.get("function") or "").strip()
        desc = str(info.get("description") or "").strip()
        if operator.lower().startswith("not applicable"):
            continue
        summary = " | ".join(p for p in (operator, func, desc) if p)[:320]
        out.append({
            "entity_name": f"{ua} ({operator})" if operator and operator.lower() not in ("unclear at this time.",) and operator.lower() not in ua.lower() else ua,
            "category": source_cfg.get("default_category", "AI_BOT_AGENT"),
            "feature_type": "USER_AGENT",
            "match_mode": "contains",
            "pattern": ua,
            "log_sources": ["WAF_ACCESS"],
            "intent_tier": source_cfg.get("default_intent_tier", "NEUTRAL_INFRA"),
            "confidence": source_cfg.get("default_confidence", "HIGH"),
            "fp_risk": "LOW",
            "mitre_attack": ["T1593"],
            "mitre_atlas": ["AML.T0000"],
            "soc_action": source_cfg.get("default_soc_action", "ENRICH"),
            "description": summary or "社区共享 AI 爬虫 / Agent User-Agent 标识。",
            "noise_guard": "结合 WAF 请求频度、404 比例及 waf_bot_ip_ranges.csv 核验是否伪造 UA",
            "source_url": source_cfg.get("url", ""),
            "extra": {"function": func} if func else {},
        })
    return out


def parse_bot_ip_json(raw_bytes: bytes, *, bot_name: str, operator: str, role: str, source_url: str) -> list[dict]:
    """Parse official crawler IP prefix JSON feeds ({creationTime, prefixes: [{ipv4Prefix|ipv6Prefix}]})."""
    data = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(data, dict):
        return []
    creation_time = str(data.get("creationTime") or "").strip()
    prefixes = data.get("prefixes")
    if not isinstance(prefixes, list):
        return []
    out: list[dict] = []
    seen: set[str] = set()
    for entry in prefixes:
        if not isinstance(entry, dict):
            continue
        raw_cidr = str(entry.get("ipv4Prefix") or entry.get("ipv6Prefix") or "").strip()
        if not raw_cidr:
            continue
        try:
            net = ipaddress.ip_network(raw_cidr, strict=False)
        except ValueError:
            continue
        cidr = str(net)
        if cidr in seen:
            continue
        seen.add(cidr)
        out.append({
            "entity_name": f"{bot_name} Official IP ({operator})",
            "category": "AI_BOT_AGENT",
            "feature_type": "IP_CIDR",
            "match_mode": "ip_cidr",
            "pattern": cidr,
            "log_sources": ["WAF_ACCESS"],
            "intent_tier": "NEUTRAL_INFRA",
            "confidence": "HIGH",
            "fp_risk": "LOW",
            "mitre_attack": ["T1593"],
            "mitre_atlas": ["AML.T0000"],
            "soc_action": "ENRICH",
            "description": f"{operator} 官方声明的 {bot_name} 出口网段（用途：{role}）；用于校验 UA 真实性与识别伪造爬虫。",
            "noise_guard": "若请求宣称该 Bot UA 但源 IP 不在官方 CIDR 内，可判定为疑似伪造爬虫",
            "source_url": source_url,
            "extra": {
                "bot_name": bot_name,
                "operator": operator,
                "role": role,
                "ip_version": net.version,
                "upstream_creation_time": creation_time,
            },
        })
    return out


def parse_nullgen_vendors_json(raw_bytes: bytes, source_cfg: dict) -> list[dict]:
    """Parse nullgen-inc/ai-blocklist lists/vendors.json."""
    data = json.loads(raw_bytes.decode("utf-8"))
    vendors = data.get("vendors") if isinstance(data, dict) else []
    if not isinstance(vendors, list):
        return []
    out: list[dict] = []
    seen: set[str] = set()
    for v in vendors:
        if not isinstance(v, dict):
            continue
        vname = str(v.get("name") or v.get("id") or "").strip()
        vid = str(v.get("id") or "").strip()
        hosts = v.get("hosts") if isinstance(v.get("hosts"), list) else []
        main_domain = str(v.get("mainDomain") or "").strip()
        candidates = hosts + ([main_domain] if main_domain else [])
        for raw_host in candidates:
            host = str(raw_host or "").strip().lower().rstrip(".")
            if not _is_valid_domain(host) or host in seen:
                continue
            seen.add(host)
            out.append({
                "entity_name": f"{vname} ({host})" if vname else host,
                "category": source_cfg.get("default_category", "LLM_API_INFRA"),
                "feature_type": "DOMAIN_SNI",
                "match_mode": "exact",
                "pattern": host,
                "log_sources": ["PROXY_DNS", "NDR_HTTP"],
                "intent_tier": source_cfg.get("default_intent_tier", "NEUTRAL_INFRA"),
                "confidence": source_cfg.get("default_confidence", "HIGH"),
                "fp_risk": "HIGH",
                "mitre_attack": ["T1071.001", "T1102"],
                "mitre_atlas": ["AML.T0048"],
                "soc_action": source_cfg.get("default_soc_action", "ENRICH"),
                "description": f"AI 服务商 {vname or host} 域名，用于企业影子 AI 资产盘点与出口审计。",
                "noise_guard": "排除企业已批准的 AI 工具白名单与研发网关",
                "source_url": source_cfg.get("url", ""),
                "extra": {"vendor_id": vid, "vendor_name": vname},
            })
    return out


def parse_v2fly_domain_list(
    raw_bytes: bytes,
    source_cfg: dict,
    *,
    include_fetcher=None,
) -> list[dict]:
    """Parse v2fly domain-list-community syntax with optional safe 1-level include resolution."""
    skip_includes = {str(x).strip().lower() for x in (source_cfg.get("skip_includes") or [])}
    resolve_includes = bool(source_cfg.get("resolve_includes", False))
    max_includes = int(source_cfg.get("max_includes") or 20)
    base_raw_url = str(source_cfg.get("base_raw_url") or "").strip()

    domain_groups: list[tuple[str, str]] = []  # (domain, group_label)
    includes: list[str] = []

    def _scan_text(text: str, default_label: str, allow_include: bool) -> None:
        current_label = default_label
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("#"):
                comment = line.lstrip("#").strip()
                if comment and len(comment) <= 48:
                    current_label = comment
                continue
            # Strip inline comments
            if "#" in line:
                line = line.split("#", 1)[0].strip()
            if not line:
                continue
            tokens = line.split()
            entry = tokens[0].strip()
            if entry.startswith("include:"):
                inc_name = entry.split(":", 1)[1].strip()
                if (
                    allow_include
                    and inc_name
                    and inc_name.lower() not in skip_includes
                    and _INCLUDE_NAME_RE.match(inc_name)
                    and inc_name not in includes
                ):
                    includes.append(inc_name)
                continue
            if entry.startswith("regexp:") or entry.startswith("keyword:"):
                continue
            if entry.startswith("full:"):
                entry = entry.split(":", 1)[1].strip()
            elif entry.startswith("domain:"):
                entry = entry.split(":", 1)[1].strip()
            if _is_valid_domain(entry):
                domain_groups.append((entry.lower(), current_label))

    root_label = str(source_cfg.get("id") or "v2fly-ai")
    _scan_text(raw_bytes.decode("utf-8", errors="replace"), root_label, allow_include=resolve_includes)

    if resolve_includes and includes and base_raw_url and include_fetcher is not None:
        for inc_name in includes[:max_includes]:
            inc_url = urllib.parse.urljoin(base_raw_url.rstrip("/") + "/", inc_name)
            try:
                inc_bytes = include_fetcher(inc_url)
            except Exception:
                continue
            _scan_text(inc_bytes.decode("utf-8", errors="replace"), inc_name, allow_include=False)

    out: list[dict] = []
    seen: set[str] = set()
    for domain, label in domain_groups:
        if domain in seen:
            continue
        seen.add(domain)
        out.append({
            "entity_name": f"{label} ({domain})" if label and label != root_label else domain,
            "category": source_cfg.get("default_category", "LLM_API_INFRA"),
            "feature_type": "DOMAIN_SNI",
            "match_mode": "exact",
            "pattern": domain,
            "log_sources": ["PROXY_DNS", "NDR_HTTP"],
            "intent_tier": source_cfg.get("default_intent_tier", "NEUTRAL_INFRA"),
            "confidence": source_cfg.get("default_confidence", "HIGH"),
            "fp_risk": "HIGH",
            "mitre_attack": ["T1071.001", "T1102"],
            "mitre_atlas": ["AML.T0048"],
            "soc_action": source_cfg.get("default_soc_action", "ENRICH"),
            "description": f"来自 v2fly/domain-list-community 的 AI 服务域名（分组：{label}），用于影子 AI 流量识别。",
            "noise_guard": "作为域名富化清单使用，结合企业已批准 AI 服务白名单过滤",
            "source_url": source_cfg.get("url", ""),
            "extra": {"group": label},
        })
    return out


def parse_sigma_yaml_metadata(raw_text: str, *, rule_url: str, rel_path: str, source_cfg: dict) -> dict | None:
    """Lightweight stdlib YAML header parser for Sigma rules (no PyYAML dependency)."""
    fields: dict[str, object] = {}
    current_key: str | None = None
    multiline_lines: list[str] = []
    list_items: list[str] = []

    def _flush() -> None:
        nonlocal current_key, multiline_lines, list_items
        if current_key is None:
            return
        if list_items:
            fields[current_key] = list_items[:]
        elif multiline_lines:
            fields[current_key] = " ".join(x.strip() for x in multiline_lines if x.strip())
        current_key = None
        multiline_lines = []
        list_items = []

    top_keys = {"title", "id", "status", "level", "description", "author", "date", "tags", "references"}
    for raw_line in raw_text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()
        if indent == 0 and ":" in stripped:
            _flush()
            key, rest = stripped.split(":", 1)
            key = key.strip().lower()
            rest = rest.strip()
            if key not in top_keys:
                continue
            if rest in ("|", ">", "|-", ">-"):
                current_key = key
                multiline_lines = []
            elif rest == "":
                current_key = key
                list_items = []
            else:
                fields[key] = rest.strip("\"'")
        elif indent > 0 and current_key is not None:
            if stripped.startswith("- "):
                list_items.append(stripped[2:].strip().strip("\"'"))
            else:
                multiline_lines.append(stripped)
    _flush()

    title = str(fields.get("title") or "").strip()
    rule_id = str(fields.get("id") or "").strip()
    if not title:
        return None

    level = str(fields.get("level") or "medium").strip().lower()
    soc_action = "ALERT" if level in ("high", "critical") else "HUNT"
    tags = [str(t) for t in (fields.get("tags") or [])] if isinstance(fields.get("tags"), list) else []
    attack_tags = [
        t.split(".", 1)[1].upper()
        for t in tags
        if re.match(r"^attack\.t\d{4}(?:\.\d{3})?$", t, re.IGNORECASE)
    ]
    atlas_tags = [
        t.split(".", 1)[1].upper()
        for t in tags
        if re.match(r"^atlas\.aml\.t\d{4}", t, re.IGNORECASE)
    ]
    desc = str(fields.get("description") or "").strip()[:320]
    refs = fields.get("references") if isinstance(fields.get("references"), list) else []

    return {
        "entity_name": title,
        "category": source_cfg.get("default_category", "AI_PENTEST_TOOL"),
        "feature_type": "SIGMA_REF",
        "match_mode": "reference",
        "pattern": rule_id or rel_path,
        "log_sources": ["SIEM_RULE"],
        "intent_tier": source_cfg.get("default_intent_tier", "DUAL_USE"),
        "confidence": source_cfg.get("default_confidence", "MEDIUM"),
        "fp_risk": "MEDIUM",
        "mitre_attack": attack_tags,
        "mitre_atlas": atlas_tags,
        "soc_action": soc_action,
        "description": desc or f"社区 AI 安全 Sigma 检测规则索引：{rel_path}",
        "noise_guard": "属于规则索引，需在 SIEM 导入原始 YAML 后结合环境日志字段调优",
        "source_url": rule_url,
        "extra": {
            "rule_path": rel_path,
            "level": level,
            "status": str(fields.get("status") or "experimental"),
            "tags": tags[:12],
            "references": refs[:5],
        },
    }


def parse_github_repo_search(raw_bytes: bytes, source_cfg: dict) -> list[dict]:
    """Parse GitHub /search/repositories JSON into strictly isolated REPO_LEAD/CANDIDATE records."""
    data = json.loads(raw_bytes.decode("utf-8"))
    items = data.get("items") if isinstance(data, dict) else []
    if not isinstance(items, list):
        return []
    out: list[dict] = []
    for repo in items:
        if not isinstance(repo, dict):
            continue
        full_name = str(repo.get("full_name") or "").strip()
        html_url = str(repo.get("html_url") or "").strip()
        desc = str(repo.get("description") or "").strip()
        stars = int(repo.get("stargazers_count") or 0)
        pushed_at = str(repo.get("pushed_at") or "").strip()
        language = str(repo.get("language") or "").strip()
        if not full_name:
            continue
        out.append({
            "entity_name": full_name,
            "category": "AI_ATTACK_CANDIDATE",
            "feature_type": "REPO_LEAD",
            "match_mode": "reference",
            "pattern": full_name.lower(),
            "log_sources": ["SIEM_RULE"],
            "intent_tier": "CANDIDATE",
            "confidence": "LOW",
            "fp_risk": "HIGH",
            "mitre_attack": ["T1595"],
            "mitre_atlas": ["AML.T0048"],
            "soc_action": "HUNT",
            "description": f"[GitHub Stars={stars}] {desc[:260]}" if desc else f"[GitHub Stars={stars}] AI 渗透/安全工具候选仓库线索。",
            "noise_guard": "仅作人工研判候选线索，不进入 WAF/PROXY/EDR 自动检测规则；提炼出明确静态特征后再升入基线库",
            "source_url": html_url,
            "extra": {
                "stars": stars,
                "language": language,
                "pushed_at": pushed_at,
                "query": str(source_cfg.get("query") or ""),
            },
        })
    return out


def read_local_incident_db(incident_db_path: Path) -> list[dict]:
    """Read-only extraction of AI-driven incident leads from incident-tracker's SQLite DB."""
    resolved = incident_db_path.resolve()
    if not resolved.is_file():
        return []
    uri = f"file:{urllib.parse.quote(str(resolved))}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT incident_id, title, threat_actor, ai_used, ai_usage_detail, official_url
            FROM incidents
            WHERE UPPER(COALESCE(ai_used, 'NONE')) != 'NONE'
               OR UPPER(COALESCE(attack_method, '')) = 'AI_DRIVEN'
            ORDER BY disclosed_date DESC
            LIMIT 100
            """
        ).fetchall()
    finally:
        conn.close()

    out: list[dict] = []
    for r in rows:
        iid = str(r["incident_id"] or "").strip()
        title = str(r["title"] or "").strip()
        detail = str(r["ai_usage_detail"] or "").strip()
        if not iid:
            continue
        out.append({
            "entity_name": f"{iid} ({r['threat_actor'] or 'AI-Driven Incident'})",
            "category": "AI_ATTACK_CANDIDATE",
            "feature_type": "REPO_LEAD",
            "match_mode": "reference",
            "pattern": iid,
            "log_sources": ["SIEM_RULE"],
            "intent_tier": "CANDIDATE",
            "confidence": "MEDIUM",
            "fp_risk": "LOW",
            "mitre_atlas": ["AML.T0048"],
            "soc_action": "HUNT",
            "description": (detail or title)[:300],
            "noise_guard": "待安全分析师从关联报告中提炼具体 UA/CLI/API 静态特征后升级为基线规则",
            "source_url": str(r["official_url"] or "").strip(),
        })
    return out


def _fetch_github_sigma_dir(source_cfg: dict) -> list[dict]:
    repo = str(source_cfg["repo"]).strip()
    branch = str(source_cfg.get("branch") or "main").strip()
    prefix = str(source_cfg.get("path_prefix") or "rules/").strip()
    max_files = int(source_cfg.get("max_files") or 80)

    tree_url = f"https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1"
    tree_raw = fetch_url_bytes(tree_url, headers=_github_headers())
    _save_raw_snapshot(str(source_cfg.get("id") or "sigma"), "tree.json", tree_raw)
    tree_data = json.loads(tree_raw.decode("utf-8"))
    yml_paths = [
        t["path"]
        for t in (tree_data.get("tree") or [])
        if isinstance(t, dict)
        and str(t.get("path") or "").startswith(prefix)
        and str(t.get("path") or "").endswith((".yml", ".yaml"))
    ][:max_files]

    out: list[dict] = []
    for rel_path in yml_paths:
        raw_url = f"https://raw.githubusercontent.com/{repo}/{branch}/{rel_path}"
        blob_url = f"https://github.com/{repo}/blob/{branch}/{rel_path}"
        try:
            yml_bytes = fetch_url_bytes(raw_url, max_bytes=256 * 1024)
        except Exception:
            continue
        meta = parse_sigma_yaml_metadata(
            yml_bytes.decode("utf-8", errors="replace"),
            rule_url=blob_url,
            rel_path=rel_path,
            source_cfg=source_cfg,
        )
        if meta:
            out.append(meta)
    return out


def ingest_source(
    conn: sqlite3.Connection,
    source_cfg: dict,
    *,
    batch_id: str = "",
    dry_run: bool = False,
    force_deprecate: bool = False,
) -> dict:
    sid = str(source_cfg.get("id") or "unknown")
    stype = str(source_cfg.get("type") or "").strip().lower()
    priority = int(source_cfg.get("priority") or 50)
    full_snapshot = bool(source_cfg.get("full_snapshot", False))
    min_keep_ratio = float(source_cfg.get("min_keep_ratio", 0.5))
    verified_online = not bool(source_cfg.get("offline_capable", False))

    fingerprints: list[dict] = []
    recipes: list[dict] = []
    notes_parts: list[str] = []

    if stype == "seed_file":
        seed_path = Path(source_cfg["path"])
        if not seed_path.is_absolute():
            seed_path = BASE_DIR / seed_path
        payload = json.loads(seed_path.read_text(encoding="utf-8"))
        fingerprints = list(payload.get("fingerprints") or [])
        recipes = list(payload.get("log_recipes") or [])
    elif stype == "threatdefence_ioc_csv":
        raw = fetch_url_bytes(source_cfg["url"])
        _save_raw_snapshot(sid, "indicators.csv", raw)
        fingerprints = parse_threatdefence_ioc_csv(raw, source_cfg)
    elif stype == "stop_artex_ioc_csv":
        raw = fetch_url_bytes(source_cfg["url"])
        _save_raw_snapshot(sid, "indicators.csv", raw)
        fingerprints = parse_stop_artex_ioc_csv(raw, source_cfg)
    elif stype == "threatdefence_waf_yaml":
        raw = fetch_url_bytes(source_cfg["url"])
        _save_raw_snapshot(sid, "signatures.yaml", raw)
        fingerprints = parse_threatdefence_waf_yaml(raw, source_cfg)
    elif stype == "bot_ip_json":
        operator = str(source_cfg.get("operator") or sid)
        endpoints = source_cfg.get("endpoints") or []
        for ep in endpoints:
            ep_name = str(ep.get("name") or operator)
            ep_url = str(ep["url"])
            ep_role = str(ep.get("role") or "crawler")
            raw = fetch_url_bytes(ep_url)
            _save_raw_snapshot(sid, f"{ep_name.lower()}.json", raw)
            fingerprints.extend(
                parse_bot_ip_json(raw, bot_name=ep_name, operator=operator, role=ep_role, source_url=ep_url)
            )
    elif stype == "ai_robots_json":
        raw = fetch_url_bytes(source_cfg["url"])
        _save_raw_snapshot(sid, "robots.json", raw)
        fingerprints = parse_ai_robots_json(raw, source_cfg)
    elif stype == "nullgen_vendors_json":
        raw = fetch_url_bytes(source_cfg["url"])
        _save_raw_snapshot(sid, "vendors.json", raw)
        fingerprints = parse_nullgen_vendors_json(raw, source_cfg)
    elif stype == "v2fly_domain_list":
        raw = fetch_url_bytes(source_cfg["url"])
        _save_raw_snapshot(sid, "category.txt", raw)

        def _fetch_inc(inc_url: str) -> bytes:
            inc_raw = fetch_url_bytes(inc_url)
            inc_name = inc_url.rsplit("/", 1)[-1]
            _save_raw_snapshot(sid, f"inc_{inc_name}.txt", inc_raw)
            return inc_raw

        fingerprints = parse_v2fly_domain_list(raw, source_cfg, include_fetcher=_fetch_inc)
    elif stype == "github_sigma_dir":
        fingerprints = _fetch_github_sigma_dir(source_cfg)
    elif stype == "github_repo_search":
        params = urllib.parse.urlencode({
            "q": source_cfg.get("query") or "pentest llm in:name,description stars:>30",
            "sort": source_cfg.get("sort") or "stars",
            "order": "desc",
            "per_page": int(source_cfg.get("per_page") or 20),
        })
        raw = fetch_url_bytes(f"{source_cfg['url']}?{params}", headers=_github_headers())
        _save_raw_snapshot(sid, "search.json", raw)
        fingerprints = parse_github_repo_search(raw, source_cfg)
    elif stype == "local_incident_db":
        inc_path = Path(source_cfg["path"])
        if not inc_path.is_absolute():
            inc_path = BASE_DIR / inc_path
        fingerprints = read_local_incident_db(inc_path)
    else:
        raise ValueError(f"Unsupported source type: {stype}")

    fingerprints = [fp for fp in fingerprints if _passes_source_quality(fp, source_cfg)]

    if dry_run:
        return {
            "source_id": sid,
            "dry_run": True,
            "fetched": len(fingerprints),
            "recipes": len(recipes),
        }

    run_id = db.start_fetch_run(conn, sid, batch_id=batch_id)
    prev_active = db.count_active_for_source(conn, sid)
    added = updated = deprecated = 0
    seen_ids: set[str] = set()
    for fp in fingerprints:
        action, fp_id = db.upsert_fingerprint(
            conn,
            fp,
            source_id=sid,
            source_priority=priority,
            run_id=run_id,
            batch_id=batch_id,
            verified_online=verified_online,
        )
        if fp_id:
            seen_ids.add(fp_id)
        if action == "added":
            added += 1
        elif action == "updated":
            updated += 1

    if full_snapshot:
        if not seen_ids and prev_active >= 10:
            notes_parts.append(
                f"deprecate_skipped(prev={prev_active},seen=0,min_ratio={min_keep_ratio})"
            )
        elif seen_ids:
            too_small = (
                not force_deprecate
                and prev_active >= 10
                and len(seen_ids) < int(prev_active * min_keep_ratio)
            )
            if too_small:
                notes_parts.append(
                    f"deprecate_skipped(prev={prev_active},seen={len(seen_ids)},min_ratio={min_keep_ratio})"
                )
            else:
                deprecated = db.deprecate_missing_for_source(
                    conn, sid, seen_ids, run_id=run_id, batch_id=batch_id
                )

    recipes_saved = 0
    for rcp in recipes:
        if db.upsert_log_recipe(conn, rcp) in ("added", "updated"):
            recipes_saved += 1
    if recipes_saved:
        notes_parts.append(f"recipes_changed={recipes_saved}")

    db.finish_fetch_run(
        conn,
        run_id,
        fetched=len(fingerprints),
        added=added,
        updated=updated,
        deprecated=deprecated,
        status="OK",
        notes="; ".join(notes_parts),
    )
    return {
        "source_id": sid,
        "run_id": run_id,
        "batch_id": batch_id,
        "fetched": len(fingerprints),
        "added": added,
        "updated": updated,
        "deprecated": deprecated,
        "recipes_saved": recipes_saved,
        "notes": "; ".join(notes_parts),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch shared static AI attack signatures into ai-attack-tracker DB")
    parser.add_argument("--config", default=str(db.SOURCES_PATH), help="Path to sources.json")
    parser.add_argument("--db", default=None, help="Optional SQLite DB path")
    parser.add_argument("--source", action="append", help="Run only specific source ID(s)")
    parser.add_argument("--offline", action="store_true", help="Run only offline-capable sources")
    parser.add_argument("--dry-run", action="store_true", help="Fetch and parse without writing to DB")
    parser.add_argument("--force-deprecate", action="store_true", help="Bypass snapshot truncation guardrail")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any selected source fails")
    args = parser.parse_args(argv)

    cfg = db.load_sources_config(args.config)
    sources = cfg.get("sources") or []
    only_ids = set(args.source or [])
    batch_id = db.new_batch_id()

    conn = db.get_conn(args.db)
    results: list[dict] = []
    errors = 0
    try:
        for scfg in sources:
            sid = str(scfg.get("id") or "")
            if only_ids and sid not in only_ids:
                continue
            if not only_ids and not scfg.get("enabled", True):
                continue
            if args.offline and not scfg.get("offline_capable", False):
                continue
            try:
                res = ingest_source(
                    conn,
                    scfg,
                    batch_id=batch_id,
                    dry_run=args.dry_run,
                    force_deprecate=args.force_deprecate,
                )
                if not args.dry_run:
                    conn.commit()
                results.append(res)
            except Exception as exc:
                errors += 1
                if not args.dry_run:
                    conn.rollback()
                    rid = db.start_fetch_run(conn, sid, batch_id=batch_id)
                    db.finish_fetch_run(
                        conn, rid, fetched=0, added=0, updated=0, deprecated=0,
                        status="ERROR", notes=str(exc)[:300],
                    )
                    conn.commit()
                results.append({"source_id": sid, "error": str(exc)})
    finally:
        conn.close()

    print(json.dumps({"batch_id": batch_id, "results": results, "errors": errors}, ensure_ascii=False, indent=2))
    if args.strict and errors > 0:
        return 1
    return 0 if errors == 0 or any("error" not in r for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
