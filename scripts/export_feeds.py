#!/usr/bin/env python3
"""
Export enterprise SOC-consumable feeds (CSV/JSON lookups, Sigma YAML rules,
log-check recipes, batch-aggregated changelog, source health, and SHA-256 manifest)
from ai-attack-tracker SQLite DB. Pure Python 3 stdlib.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_OUT_DIR = BASE_DIR / "dist" / "feeds"
sys.path.insert(0, str(BASE_DIR / "scripts"))
import db  # noqa: E402

CSV_COLUMNS = [
    "fp_id",
    "entity_name",
    "category",
    "feature_type",
    "match_mode",
    "pattern",
    "intent_tier",
    "confidence",
    "fp_risk",
    "soc_action",
    "mitre_attack",
    "mitre_atlas",
    "noise_guard",
    "source_id",
    "sources",
    "last_verified",
    "ioc_subtype",
    "waf_tier",
    "boundary",
    "nocase",
    "downgraded_reason",
    "reported",
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _row_to_fp(row, sources_map: dict[str, list[dict]]) -> dict:
    fp_id = row["fp_id"]
    prov = sources_map.get(fp_id, [])
    return {
        "fp_id": fp_id,
        "entity_name": row["entity_name"],
        "category": row["category"],
        "feature_type": row["feature_type"],
        "match_mode": row["match_mode"],
        "pattern": row["pattern"],
        "log_sources": json.loads(row["log_sources"] or "[]"),
        "intent_tier": row["intent_tier"],
        "confidence": row["confidence"],
        "fp_risk": row["fp_risk"],
        "mitre_attack": json.loads(row["mitre_attack"] or "[]"),
        "mitre_atlas": json.loads(row["mitre_atlas"] or "[]"),
        "soc_action": row["soc_action"],
        "description": row["description"],
        "noise_guard": row["noise_guard"],
        "source_id": row["source_id"],
        "source_url": row["source_url"],
        "sources": [p["source_id"] for p in prov] if prov else [row["source_id"]],
        "extra": json.loads(row["extra_json"] or "{}"),
        "status": row["status"],
        "first_seen": row["first_seen"],
        "last_verified": row["last_verified"],
        "updated_at": row["updated_at"],
    }


def _write_csv(path: Path, items: list[dict]) -> None:
    with open(path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS, lineterminator="\n")
        writer.writeheader()
        for it in items:
            ex = it.get("extra") or {}
            writer.writerow({
                "fp_id": it["fp_id"],
                "entity_name": it["entity_name"],
                "category": it["category"],
                "feature_type": it["feature_type"],
                "match_mode": it["match_mode"],
                "pattern": it["pattern"],
                "intent_tier": it["intent_tier"],
                "confidence": it["confidence"],
                "fp_risk": it["fp_risk"],
                "soc_action": it["soc_action"],
                "mitre_attack": ";".join(it["mitre_attack"]),
                "mitre_atlas": ";".join(it["mitre_atlas"]),
                "noise_guard": it["noise_guard"],
                "source_id": it["source_id"],
                "sources": ";".join(it.get("sources") or [it["source_id"]]),
                "last_verified": it["last_verified"],
                "ioc_subtype": ex.get("ioc_type") or ex.get("waf_field") or "",
                "waf_tier": ex.get("waf_tier") or "",
                "boundary": "true" if ex.get("boundary") is True else "",
                "nocase": "false" if ex.get("nocase") is False else ("true" if ex.get("nocase") is True else ""),
                "downgraded_reason": ex.get("downgraded_reason") or "",
                "reported": ex.get("reported") or "",
            })


def _write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _yaml_quote(s: str) -> str:
    escaped = s.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "\\r").replace("\n", "\\n")
    return f'"{escaped}"'


def _is_actionable(it: dict) -> bool:
    return (
        it["intent_tier"] != "CANDIDATE"
        and it["feature_type"] not in ("REPO_LEAD", "SIGMA_REF")
    )


def _build_sigma_rules(items: list[dict], generated_at: str) -> dict[str, str]:
    """Compile clean, static Sigma YAML templates from confirmed active fingerprints."""
    rules: dict[str, str] = {}
    day = generated_at[:10]
    actionable = [it for it in items if _is_actionable(it)]

    # Use core curated LLM API domains (avoid bloating single Sigma rule with hundreds of consumer sites)
    llm_domains = sorted({
        it["pattern"].lower().lstrip(".")
        for it in actionable
        if it["feature_type"] == "DOMAIN_SNI"
        and it["category"] == "LLM_API_INFRA"
        and it["source_id"] == "seed-curated-baseline"
    })
    llm_paths = sorted({
        it["pattern"]
        for it in actionable
        if it["feature_type"] == "API_PATH" and it["category"] == "LLM_API_INFRA"
    })
    if llm_domains or llm_paths:
        lines = [
            "title: Unmanaged Outbound LLM Inference API Activity (ai-attack-tracker)",
            "id: 9b4e6f10-3a2c-4d5e-8f11-000000000001",
            "status: experimental",
            "description: Detects outbound proxy/HTTP connections to curated commercial or aggregator LLM inference APIs for baseline deviation and shadow-AI hunting.",
            "author: ai-attack-tracker",
            f"date: {day}",
            "logsource:",
            "  category: proxy",
            "detection:",
        ]
        cond_parts: list[str] = []
        if llm_domains:
            lines.append("  selection_domains_exact:")
            lines.append("    c-dns:")
            for d in llm_domains:
                lines.append(f"      - {_yaml_quote(d)}")
            lines.append("  selection_domains_sub:")
            lines.append("    c-dns|endswith:")
            for d in llm_domains:
                lines.append(f"      - {_yaml_quote('.' + d)}")
            cond_parts.append("selection_domains_exact")
            cond_parts.append("selection_domains_sub")
        if llm_paths:
            lines.append("  selection_paths:")
            lines.append("    cs-uri|contains:")
            for p in llm_paths:
                lines.append(f"      - {_yaml_quote(p)}")
            cond_parts.append("selection_paths")
        lines.append(f"  condition: {' or '.join(cond_parts)}")
        lines.extend([
            "falsepositives:",
            "  - Approved enterprise AI gateways and authorized developer workstations (filter by asset tag)",
            "level: medium",
            "tags:",
            "  - attack.command_and_control",
            "  - attack.t1071.001",
            "",
        ])
        rules["proxy_unmanaged_llm_api.yml"] = "\n".join(lines)

    edr_procs = sorted({
        it["pattern"]
        for it in actionable
        if it["feature_type"] == "PROCESS_NAME" and "EDR_PROCESS" in it["log_sources"]
    })
    edr_clis_plain = sorted({
        it["pattern"]
        for it in actionable
        if it["feature_type"] == "CLI_PATTERN"
        and "EDR_PROCESS" in it["log_sources"]
        and it["match_mode"] in ("contains", "exact", "prefix")
    })
    edr_clis_regex = sorted({
        it["pattern"]
        for it in actionable
        if it["feature_type"] == "CLI_PATTERN"
        and "EDR_PROCESS" in it["log_sources"]
        and it["match_mode"] == "regex"
    })
    if edr_procs or edr_clis_plain or edr_clis_regex:
        lines = [
            "title: AI Pentest Tooling or Local Inference Server Execution (ai-attack-tracker)",
            "id: 9b4e6f10-3a2c-4d5e-8f11-000000000002",
            "status: experimental",
            "description: Detects execution of confirmed AI-assisted pentest tools or unmanaged local LLM inference servers on endpoints.",
            "author: ai-attack-tracker",
            f"date: {day}",
            "logsource:",
            "  category: process_creation",
            "detection:",
        ]
        cond_parts = []
        if edr_procs:
            lines.append("  selection_image:")
            lines.append("    Image|endswith:")
            for p in edr_procs:
                lines.append(f"      - {_yaml_quote('/' + p)}")
                lines.append(f"      - {_yaml_quote('\\' + p + '.exe')}")
            cond_parts.append("selection_image")
        if edr_clis_plain:
            lines.append("  selection_cli_contains:")
            lines.append("    CommandLine|contains:")
            for tok in edr_clis_plain:
                lines.append(f"      - {_yaml_quote(tok)}")
            cond_parts.append("selection_cli_contains")
        if edr_clis_regex:
            lines.append("  selection_cli_re:")
            lines.append("    CommandLine|re:")
            for rx in edr_clis_regex:
                lines.append(f"      - {_yaml_quote(rx)}")
            cond_parts.append("selection_cli_re")
        lines.append(f"  condition: {' or '.join(cond_parts)}")
        lines.extend([
            "falsepositives:",
            "  - Authorized red-team exercises or local AI developer environments",
            "level: medium",
            "tags:",
            "  - attack.execution",
            "  - attack.t1059",
            "",
        ])
        rules["edr_ai_tools_and_local_llm.yml"] = "\n".join(lines)

    return rules


def _load_source_health(conn) -> list[dict]:
    rows = conn.execute(
        """
        SELECT r.*
        FROM fetch_runs r
        INNER JOIN (
            SELECT source_id, MAX(id) AS max_id
            FROM fetch_runs
            GROUP BY source_id
        ) latest ON r.id = latest.max_id
        ORDER BY r.source_id ASC
        """
    ).fetchall()
    active_counts = {
        r["source_id"]: r["cnt"]
        for r in conn.execute(
            "SELECT source_id, COUNT(*) AS cnt FROM fingerprint_sources WHERE status = 'ACTIVE' GROUP BY source_id"
        ).fetchall()
    }
    return [
        {
            "source_id": r["source_id"],
            "last_run_at": r["run_at"],
            "batch_id": r["batch_id"],
            "status": r["status"],
            "fetched_count": r["fetched_count"],
            "added_count": r["added_count"],
            "updated_count": r["updated_count"],
            "deprecated_count": r["deprecated_count"],
            "active_links": int(active_counts.get(r["source_id"], 0)),
            "notes": r["notes"],
        }
        for r in rows
    ]


def export_all(db_path: Path | str | None = None, out_dir: Path | str | None = None) -> dict:
    out_root = Path(out_dir) if out_dir else DEFAULT_OUT_DIR
    sigma_dir = out_root / "sigma"
    out_root.mkdir(parents=True, exist_ok=True)
    sigma_dir.mkdir(parents=True, exist_ok=True)

    conn = db.get_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT * FROM fingerprints WHERE status = 'ACTIVE' ORDER BY category ASC, feature_type ASC, fp_id ASC"
        ).fetchall()
        deprecated_cnt = int(
            conn.execute("SELECT COUNT(*) FROM fingerprints WHERE status = 'DEPRECATED'").fetchone()[0]
        )
        sources_map = db.get_sources_map(conn)
        recipe_rows = conn.execute("SELECT * FROM log_recipes ORDER BY recipe_id ASC").fetchall()

        # Prefer the latest multi-source batch so a single-source rerun does not hide the full patrol changelog.
        multi_batch = conn.execute(
            """
            SELECT batch_id
            FROM fetch_runs
            WHERE batch_id != ''
            GROUP BY batch_id
            HAVING COUNT(DISTINCT source_id) >= 2
            ORDER BY MAX(id) DESC
            LIMIT 1
            """
        ).fetchone()
        latest_run = conn.execute("SELECT * FROM fetch_runs ORDER BY id DESC LIMIT 1").fetchone()
        latest_batch_id = (
            multi_batch["batch_id"]
            if multi_batch is not None
            else (latest_run["batch_id"] if (latest_run is not None and latest_run["batch_id"]) else "")
        )
        if latest_batch_id:
            batch_runs = conn.execute(
                "SELECT * FROM fetch_runs WHERE batch_id = ? ORDER BY id ASC",
                (latest_batch_id,),
            ).fetchall()
            changes_rows = conn.execute(
                "SELECT * FROM fingerprint_changes WHERE batch_id = ? ORDER BY id ASC",
                (latest_batch_id,),
            ).fetchall()
        elif latest_run is not None:
            batch_runs = [latest_run]
            changes_rows = conn.execute(
                "SELECT * FROM fingerprint_changes WHERE run_id = ? ORDER BY id ASC",
                (latest_run["id"],),
            ).fetchall()
        else:
            batch_runs = []
            changes_rows = []
        recent_change_rows = conn.execute(
            "SELECT * FROM fingerprint_changes ORDER BY id DESC LIMIT 250"
        ).fetchall()
        source_health = _load_source_health(conn)
    finally:
        conn.close()

    generated_at = db.now_iso()
    active_fps = [_row_to_fp(r, sources_map) for r in rows]

    # Strict type-safe partitioning for SOC lookups (attack-first)
    waf_ua_fps = [
        it for it in active_fps
        if _is_actionable(it) and it["feature_type"] == "USER_AGENT" and "WAF_ACCESS" in it["log_sources"]
    ]
    waf_attack_fps = [
        it for it in active_fps
        if _is_actionable(it)
        and it["intent_tier"] == "MALICIOUS"
        and it["feature_type"] in ("USER_AGENT", "API_PATH", "HTTP_HEADER", "PAYLOAD_STRING")
        and "WAF_ACCESS" in it["log_sources"]
    ]
    waf_ip_fps = [
        it for it in active_fps
        if _is_actionable(it) and it["feature_type"] == "IP_CIDR" and it["category"] == "AI_BOT_AGENT"
    ]
    attack_ip_fps = [
        it for it in active_fps
        if _is_actionable(it) and it["feature_type"] in ("IP_ADDR", "IP_CIDR") and it["category"] == "AI_ATTACK_INFRA"
    ]
    attack_hash_fps = [
        it for it in active_fps
        if _is_actionable(it) and it["feature_type"] == "FILE_HASH"
    ]
    attack_artifact_fps = [
        it for it in active_fps
        if _is_actionable(it) and it["feature_type"] in ("FILE_ARTIFACT", "PAYLOAD_STRING")
    ]
    proxy_fps = [
        it for it in active_fps
        if _is_actionable(it)
        and it["feature_type"] in ("DOMAIN_SNI", "URL", "API_PATH", "HTTP_HEADER", "PORT_BANNER", "USER_AGENT", "JA4")
        and ("PROXY_DNS" in it["log_sources"] or "NDR_HTTP" in it["log_sources"])
    ]
    apigw_fps = [
        it for it in active_fps
        if _is_actionable(it) and "API_GATEWAY" in it["log_sources"]
    ]
    edr_fps = [
        it for it in active_fps
        if _is_actionable(it)
        and it["feature_type"] in ("PROCESS_NAME", "CLI_PATTERN", "FILE_ARTIFACT")
        and "EDR_PROCESS" in it["log_sources"]
    ]
    sigma_idx_fps = [it for it in active_fps if it["feature_type"] == "SIGMA_REF"]
    candidate_fps = [
        it for it in active_fps
        if it["feature_type"] == "REPO_LEAD" or it["intent_tier"] == "CANDIDATE"
    ]

    artifacts: list[tuple[str, int]] = []

    def _emit_pair(stem: str, subset: list[dict], desc: str) -> None:
        csv_p = out_root / f"{stem}.csv"
        json_p = out_root / f"{stem}.json"
        _write_csv(csv_p, subset)
        _write_json(json_p, {
            "schema_version": "3.0",
            "feed": stem,
            "description": desc,
            "generated_at": generated_at,
            "count": len(subset),
            "items": subset,
        })
        artifacts.append((csv_p.name, len(subset)))
        artifacts.append((json_p.name, len(subset)))

    _emit_pair("waf_attack_signatures", waf_attack_fps, "High-signal inbound AI attack WAF signatures (MALICIOUS tier)")
    _emit_pair("waf_ai_agents", waf_ua_fps, "WAF AI attack framework & bot spoof-check User-Agent fingerprints only")
    _emit_pair("attack_iocs_ip", attack_ip_fps, "Observed AI attack framework source/infrastructure IP addresses & CIDRs")
    if attack_hash_fps:
        _emit_pair("attack_iocs_hash", attack_hash_fps, "Observed AI attack tooling & malware SHA256/MD5 hashes")
    _emit_pair("attack_iocs_artifacts", attack_artifact_fps, "AI attack file paths, filenames, docker images, accounts & payload strings")
    _emit_pair("proxy_llm_endpoints", proxy_fps, "Proxy / DNS / NDR AI attack URLs, domains, exploit paths, headers & ports")
    _emit_pair("api_gateway_signatures", apigw_fps, "API Gateway AI exploit paths, MCP endpoints & attack headers")
    _emit_pair("edr_ai_tools", edr_fps, "Confirmed EDR AI offensive tools, malware artifacts & local inference processes")
    _emit_pair("sigma_rules_index", sigma_idx_fps, "Community AI attack & agent Sigma detection rule index")
    _emit_pair("candidate_leads", candidate_fps, "Isolated AI offensive/incident candidate leads pending analyst triage")
    _emit_pair("waf_bot_ip_ranges", waf_ip_fps, "Official crawler CIDR ranges strictly for UA spoofing attack verification")

    all_path = out_root / "all_fingerprints.json"
    _write_json(all_path, {
        "schema_version": "2.0",
        "feed": "all_fingerprints",
        "generated_at": generated_at,
        "count": len(active_fps),
        "items": active_fps,
    })
    artifacts.append((all_path.name, len(active_fps)))

    recipes = [
        {
            "recipe_id": r["recipe_id"],
            "title": r["title"],
            "target_categories": json.loads(r["target_categories"] or "[]"),
            "log_source": r["log_source"],
            "static_fields": json.loads(r["static_fields"] or "[]"),
            "behavior_hint": r["behavior_hint"],
            "spl_template": r["spl_template"],
            "kql_template": r["kql_template"],
            "graylog_template": r["graylog_template"],
            "sigma_hint": r["sigma_hint"],
            "updated_at": r["updated_at"],
        }
        for r in recipe_rows
    ]
    recipes_path = out_root / "log_check_recipes.json"
    _write_json(recipes_path, {
        "schema_version": "2.0",
        "generated_at": generated_at,
        "count": len(recipes),
        "recipes": recipes,
    })
    artifacts.append((recipes_path.name, len(recipes)))

    def _chg_dict(c) -> dict:
        return {
            "id": c["id"],
            "run_id": c["run_id"],
            "batch_id": c["batch_id"],
            "fp_id": c["fp_id"],
            "change_type": c["change_type"],
            "entity_name": c["entity_name"],
            "category": c["category"],
            "feature_type": c["feature_type"],
            "pattern": c["pattern"],
            "diff": json.loads(c["diff_json"] or "{}"),
            "changed_at": c["changed_at"],
        }

    changelog_payload = {
        "schema_version": "2.1",
        "generated_at": generated_at,
        "batch_id": latest_batch_id,
        "runs": [dict(r) for r in batch_runs],
        "added": [_chg_dict(c) for c in changes_rows if c["change_type"] == "added"],
        "updated": [_chg_dict(c) for c in changes_rows if c["change_type"] == "updated"],
        "deprecated": [_chg_dict(c) for c in changes_rows if c["change_type"] == "deprecated"],
        "recent_changes": [_chg_dict(c) for c in recent_change_rows],
    }
    changelog_path = out_root / "changelog_latest.json"
    _write_json(changelog_path, changelog_payload)
    artifacts.append((changelog_path.name, len(changes_rows)))

    for old_yml in sigma_dir.glob("*.yml"):
        old_yml.unlink()
    sigma_rules = _build_sigma_rules(active_fps, generated_at)
    for fname, content in sigma_rules.items():
        sp = sigma_dir / fname
        sp.write_text(content, encoding="utf-8")
        artifacts.append((f"sigma/{fname}", 1))

    by_category: dict[str, int] = {}
    by_feature_type: dict[str, int] = {}
    by_intent_tier: dict[str, int] = {}
    for it in active_fps:
        by_category[it["category"]] = by_category.get(it["category"], 0) + 1
        by_feature_type[it["feature_type"]] = by_feature_type.get(it["feature_type"], 0) + 1
        by_intent_tier[it["intent_tier"]] = by_intent_tier.get(it["intent_tier"], 0) + 1

    attack_core_cnt = sum(
        1 for it in active_fps
        if it["category"] in ("AI_PENTEST_TOOL", "AI_ATTACK_INFRA", "AI_MALWARE", "LOCAL_INFERENCE_SVC")
        and it["feature_type"] not in ("REPO_LEAD", "SIGMA_REF")
    )
    block_candidate_cnt = sum(
        1 for it in active_fps
        if _is_actionable(it)
        and it["soc_action"] == "BLOCK_CANDIDATE"
        and not (it.get("extra") or {}).get("downgraded_reason")
    )
    downgraded_cnt = sum(
        1 for it in active_fps
        if (it.get("extra") or {}).get("downgraded_reason")
    )
    cutoff_30d = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%d")
    recent_30d_cnt = sum(
        1 for it in active_fps
        if _is_actionable(it)
        and it["category"] != "AI_BOT_AGENT"
        and bool(re.match(r"^\d{4}-\d{2}-\d{2}$", str((it.get("extra") or {}).get("reported") or "")[:10]))
        and str((it.get("extra") or {}).get("reported") or "")[:10] >= cutoff_30d
    )

    manifest_files = []
    for rel_name, rec_cnt in artifacts:
        fpath = out_root / rel_name
        manifest_files.append({
            "file": rel_name,
            "records": rec_cnt,
            "bytes": fpath.stat().st_size,
            "sha256": _sha256_file(fpath),
        })

    manifest = {
        "schema_version": "3.1",
        "project": "ai-attack-tracker",
        "generated_at": generated_at,
        "attack_fingerprints": attack_core_cnt,
        "block_candidates": block_candidate_cnt,
        "attack_ip_count": len(attack_ip_fps),
        "recent_30d_reported": recent_30d_cnt,
        "downgraded_count": downgraded_cnt,
        "sigma_rules_indexed": len(sigma_idx_fps),
        "candidate_leads": len(candidate_fps),
        "spoof_verify_cidrs": len(waf_ip_fps),
        "active_fingerprints": len(active_fps),
        "deprecated_fingerprints": deprecated_cnt,
        "log_recipes": len(recipes),
        "by_category": by_category,
        "by_feature_type": by_feature_type,
        "by_intent_tier": by_intent_tier,
        "source_health": source_health,
        "files": manifest_files,
    }
    _write_json(out_root / "manifest.json", manifest)
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export SOC-ready static AI signature feeds")
    parser.add_argument("--db", default=None, help="Optional SQLite DB path")
    parser.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR), help="Output directory for exported feeds")
    args = parser.parse_args(argv)

    manifest = export_all(db_path=args.db, out_dir=args.out_dir)
    print(json.dumps({
        "out_dir": args.out_dir,
        "active_fingerprints": manifest["active_fingerprints"],
        "deprecated_fingerprints": manifest["deprecated_fingerprints"],
        "log_recipes": manifest["log_recipes"],
        "exported_files": len(manifest["files"]),
        "by_feature_type": manifest["by_feature_type"],
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
