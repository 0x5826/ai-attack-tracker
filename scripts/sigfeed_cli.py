#!/usr/bin/env python3
"""Lightweight CLI for inspecting and managing ai-attack-tracker SQLite database."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
FEEDS_DIR = BASE_DIR / "dist" / "feeds"
sys.path.insert(0, str(BASE_DIR / "scripts"))
import db  # noqa: E402


def cmd_summary(args: argparse.Namespace) -> int:
    conn = db.get_conn(args.db)
    try:
        rows = conn.execute("SELECT category, feature_type, intent_tier, status FROM fingerprints").fetchall()
        recipe_cnt = conn.execute("SELECT COUNT(*) FROM log_recipes").fetchone()[0]
        last_run = conn.execute(
            "SELECT source_id, batch_id, run_at, status, added_count, updated_count, deprecated_count FROM fetch_runs ORDER BY id DESC LIMIT 1"
        ).fetchone()
    finally:
        conn.close()

    by_cat: dict[str, int] = {}
    by_ftype: dict[str, int] = {}
    by_tier: dict[str, int] = {}
    active = 0
    deprecated = 0
    for r in rows:
        if r["status"] == "ACTIVE":
            active += 1
            by_cat[r["category"]] = by_cat.get(r["category"], 0) + 1
            by_ftype[r["feature_type"]] = by_ftype.get(r["feature_type"], 0) + 1
            by_tier[r["intent_tier"]] = by_tier.get(r["intent_tier"], 0) + 1
        else:
            deprecated += 1

    out = {
        "active": active,
        "deprecated": deprecated,
        "log_recipes": recipe_cnt,
        "by_category": by_cat,
        "by_feature_type": by_ftype,
        "by_intent_tier": by_tier,
        "last_run": dict(last_run) if last_run else None,
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    conn = db.get_conn(args.db)
    clauses: list[str] = []
    params: list = []
    if not args.include_deprecated:
        clauses.append("status = 'ACTIVE'")
    if args.category:
        clauses.append("category = ?")
        params.append(args.category.strip().upper())
    if args.feature_type:
        clauses.append("feature_type = ?")
        params.append(args.feature_type.strip().upper())
    if args.source:
        clauses.append("fp_id IN (SELECT fp_id FROM fingerprint_sources WHERE source_id = ? AND status = 'ACTIVE')")
        params.append(args.source.strip())
    if args.q:
        like = f"%{args.q.strip()}%"
        clauses.append("(fp_id LIKE ? OR entity_name LIKE ? OR pattern LIKE ? OR description LIKE ?)")
        params.extend([like] * 4)

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    try:
        rows = conn.execute(
            f"SELECT fp_id, category, feature_type, match_mode, pattern, intent_tier, soc_action, entity_name "
            f"FROM fingerprints {where} ORDER BY category ASC, fp_id ASC LIMIT ?",
            params + [max(1, args.limit)],
        ).fetchall()
    finally:
        conn.close()

    print(f"# SHOWN={len(rows)}")
    for r in rows:
        print(
            f"{r['fp_id']} | {r['category']} | {r['feature_type']}({r['match_mode']}) | "
            f"{r['intent_tier']} | {r['soc_action']} | {r['pattern']} | {r['entity_name']}"
        )
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    conn = db.get_conn(args.db)
    try:
        row = conn.execute("SELECT * FROM fingerprints WHERE fp_id = ?", (args.fp_id.strip().upper(),)).fetchone()
        if row is None:
            print(f"Not found: {args.fp_id}", file=sys.stderr)
            return 1
        prov = conn.execute(
            "SELECT source_id, source_url, source_priority, status, first_seen, last_seen FROM fingerprint_sources WHERE fp_id = ? ORDER BY source_priority DESC",
            (row["fp_id"],),
        ).fetchall()
    finally:
        conn.close()

    out = dict(row)
    for k in ("log_sources", "mitre_attack", "mitre_atlas"):
        out[k] = json.loads(out[k] or "[]")
    out["extra"] = json.loads(out.pop("extra_json") or "{}")
    out["provenance"] = [dict(p) for p in prov]
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_sources(args: argparse.Namespace) -> int:
    conn = db.get_conn(args.db)
    try:
        rows = conn.execute(
            """
            SELECT r.*
            FROM fetch_runs r
            INNER JOIN (SELECT source_id, MAX(id) AS max_id FROM fetch_runs GROUP BY source_id) latest
              ON r.id = latest.max_id
            ORDER BY r.source_id ASC
            """
        ).fetchall()
        counts = {
            r["source_id"]: r["cnt"]
            for r in conn.execute(
                "SELECT source_id, COUNT(*) AS cnt FROM fingerprint_sources WHERE status = 'ACTIVE' GROUP BY source_id"
            ).fetchall()
        }
    finally:
        conn.close()

    for r in rows:
        print(
            f"{r['source_id']} | {r['status']} | active={counts.get(r['source_id'], 0)} | "
            f"fetched={r['fetched_count']} +{r['added_count']} ~{r['updated_count']} -{r['deprecated_count']} | "
            f"{r['run_at']}{' | ' + r['notes'] if r['notes'] else ''}"
        )
    return 0


def cmd_changes(args: argparse.Namespace) -> int:
    conn = db.get_conn(args.db)
    try:
        if args.batch:
            rows = conn.execute(
                "SELECT * FROM fingerprint_changes WHERE batch_id = ? ORDER BY id DESC LIMIT ?",
                (args.batch.strip(), max(1, args.limit)),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM fingerprint_changes ORDER BY id DESC LIMIT ?",
                (max(1, args.limit),),
            ).fetchall()
    finally:
        conn.close()

    print(f"# SHOWN={len(rows)}")
    for r in rows:
        print(f"{r['changed_at']} | {r['change_type'].upper():10s} | {r['fp_id']} | {r['feature_type']} | {r['pattern']} | {r['entity_name']}")
    return 0


def cmd_recipes(args: argparse.Namespace) -> int:
    conn = db.get_conn(args.db)
    try:
        rows = conn.execute("SELECT recipe_id, log_source, title, static_fields, behavior_hint FROM log_recipes ORDER BY recipe_id ASC").fetchall()
    finally:
        conn.close()
    for r in rows:
        fields = ",".join(json.loads(r["static_fields"] or "[]"))
        print(f"{r['recipe_id']} | {r['log_source']} | {r['title']} | fields=[{fields}]")
        if args.verbose:
            print(f"  behavior_hint: {r['behavior_hint']}")
    return 0


def cmd_qa(args: argparse.Namespace) -> int:
    conn = db.get_conn(args.db)
    try:
        rows = conn.execute("SELECT * FROM fingerprints WHERE status = 'ACTIVE'").fetchall()
    finally:
        conn.close()

    issues = {
        "EMPTY_PAT": 0,
        "EMPTY_NAME": 0,
        "BAD_ENUM": 0,
        "HASH_IOC": 0,
        "DUAL_USE_LEAK": 0,
        "HOST_EDR_LEAK": 0,
        "WAF_NON_UA": 0,
        "CANDIDATE_LEAK": 0,
        "SIGMA_BAD_DOMAIN": 0,
    }
    details: dict[str, list[str]] = {k: [] for k in issues}

    warnings = {
        "SHORT_BLOCK_RISK": 0,
        "OPT_IN_BLOCK": 0,
        "DOWNGRADED_COUNT": 0,
    }
    warn_samples: dict[str, list[str]] = {k: [] for k in warnings}

    for r in rows:
        fid = r["fp_id"]
        pat = (r["pattern"] or "").strip()
        ex = json.loads(r["extra_json"] or "{}")
        if ex.get("downgraded_reason"):
            warnings["DOWNGRADED_COUNT"] += 1
        if r["soc_action"] == "BLOCK_CANDIDATE":
            if ex.get("waf_tier") == "opt-in":
                warnings["OPT_IN_BLOCK"] += 1
                warn_samples["OPT_IN_BLOCK"].append(f"{fid}:{pat}")
            if r["feature_type"] in ("USER_AGENT", "PAYLOAD_STRING", "API_PATH") and len(pat) <= 6:
                warnings["SHORT_BLOCK_RISK"] += 1
                warn_samples["SHORT_BLOCK_RISK"].append(f"{fid}:{pat}")
        if not pat:
            issues["EMPTY_PAT"] += 1
            details["EMPTY_PAT"].append(fid)
        if not (r["entity_name"] or "").strip():
            issues["EMPTY_NAME"] += 1
            details["EMPTY_NAME"].append(fid)
        if (
            r["category"] not in db.VALID_CATEGORIES
            or r["feature_type"] not in db.VALID_FEATURE_TYPES
            or r["match_mode"] not in db.VALID_MATCH_MODES
            or r["intent_tier"] not in db.VALID_INTENT_TIERS
            or r["confidence"] not in db.VALID_CONFIDENCE
            or r["fp_risk"] not in db.VALID_FP_RISK
            or r["soc_action"] not in db.VALID_SOC_ACTIONS
        ):
            issues["BAD_ENUM"] += 1
            details["BAD_ENUM"].append(fid)
        if r["feature_type"] == "FILE_HASH":
            issues["HASH_IOC"] += 1
            details["HASH_IOC"].append(fid)
        if r["intent_tier"] == "DUAL_USE":
            issues["DUAL_USE_LEAK"] += 1
            details["DUAL_USE_LEAK"].append(fid)
        if r["feature_type"] in ("CLI_PATTERN", "PROCESS_NAME", "FILE_ARTIFACT"):
            issues["HOST_EDR_LEAK"] += 1
            details["HOST_EDR_LEAK"].append(fid)

    feeds_dir = Path(args.feeds_dir) if args.feeds_dir else FEEDS_DIR
    waf_csv = feeds_dir / "waf_ai_agents.csv"
    if waf_csv.is_file():
        with open(waf_csv, "r", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                if row.get("feature_type") != "USER_AGENT":
                    issues["WAF_NON_UA"] += 1
                    details["WAF_NON_UA"].append(row.get("fp_id", ""))

    for fname in (
        "waf_attack_signatures.csv",
        "waf_ai_agents.csv",
        "attack_iocs_ip.csv",
        "attack_iocs_artifacts.csv",
        "proxy_llm_endpoints.csv",
        "api_gateway_signatures.csv",
        "edr_ai_tools.csv",
    ):
        fpath = feeds_dir / fname
        if fpath.is_file():
            with open(fpath, "r", encoding="utf-8") as fh:
                for row in csv.DictReader(fh):
                    if row.get("feature_type") in ("REPO_LEAD", "SIGMA_REF") or row.get("intent_tier") == "CANDIDATE":
                        issues["CANDIDATE_LEAK"] += 1
                        details["CANDIDATE_LEAK"].append(f"{fname}:{row.get('fp_id', '')}")

    sigma_dir = feeds_dir / "sigma"
    if sigma_dir.is_dir():
        for sigma_proxy in sorted(sigma_dir.glob("*.yml")):
            in_sub = False
            for line in sigma_proxy.read_text(encoding="utf-8").splitlines():
                s = line.strip()
                if s == "c-dns|endswith:":
                    in_sub = True
                    continue
                if in_sub:
                    if s.startswith('- "'):
                        val = s[3:].rstrip('"')
                        if not val.startswith("."):
                            issues["SIGMA_BAD_DOMAIN"] += 1
                            details["SIGMA_BAD_DOMAIN"].append(f"{sigma_proxy.name}:{val}")
                    elif not s.startswith("- "):
                        in_sub = False

    failed = {k: v for k, v in issues.items() if v > 0}
    report = {
        "active": len(rows),
        "checks": issues,
        "warnings": warnings,
        "status": "OK" if (len(rows) > 0 and not failed) else "FAIL",
        "samples": {k: details[k][:5] for k in failed},
        "warning_samples": {k: warn_samples[k][:5] for k in warnings if warn_samples[k]},
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["status"] == "OK" else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect and query ai-attack-tracker database")
    parser.add_argument("--db", default=None, help="Optional SQLite DB path")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_sum = sub.add_parser("summary", help="Show fingerprint and recipe counts")
    p_sum.set_defaults(func=cmd_summary)

    p_lst = sub.add_parser("list", help="List or search static fingerprints")
    p_lst.add_argument("--category", help="Filter by category")
    p_lst.add_argument("--feature-type", help="Filter by feature_type")
    p_lst.add_argument("--source", help="Filter by active source_id")
    p_lst.add_argument("--q", help="Search keyword across id/entity/pattern/description")
    p_lst.add_argument("--include-deprecated", action="store_true")
    p_lst.add_argument("--limit", type=int, default=50)
    p_lst.set_defaults(func=cmd_list)

    p_show = sub.add_parser("show", help="Show full fingerprint detail with provenance")
    p_show.add_argument("fp_id", help="Fingerprint ID (e.g. AISIG-DOM-CC2AD6A5)")
    p_show.set_defaults(func=cmd_show)

    p_src = sub.add_parser("sources", help="Show latest status per collection source")
    p_src.set_defaults(func=cmd_sources)

    p_chg = sub.add_parser("changes", help="Show recent fingerprint changes")
    p_chg.add_argument("--batch", help="Filter by batch_id")
    p_chg.add_argument("--limit", type=int, default=30)
    p_chg.set_defaults(func=cmd_changes)

    p_rcp = sub.add_parser("recipes", help="List SOC log-check recipes")
    p_rcp.add_argument("--verbose", action="store_true")
    p_rcp.set_defaults(func=cmd_recipes)

    p_qa = sub.add_parser("qa", help="Run zero-exception QA checks on DB and exported feeds")
    p_qa.add_argument("--feeds-dir", default=None, help="Optional feeds directory (defaults to dist/feeds)")
    p_qa.set_defaults(func=cmd_qa)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
