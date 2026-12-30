#!/usr/bin/env python3
"""Safely validates, commits, and pushes daily signature data/dashboard artifacts using a strict path whitelist."""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sqlite3
import subprocess
import urllib.parse
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "sigfeed.db"

DEFAULT_REMOTE = os.environ.get("AI_ATTACK_TRACKER_GIT_REMOTE", "origin")
DEFAULT_BRANCH = os.environ.get("AI_ATTACK_TRACKER_GIT_BRANCH", "main")

EXACT_ALLOWED_PATHS = frozenset({
    "data/sigfeed.db",
    "config/frameworks.json",
    "dashboard/data.js",
    "dashboard/index_standalone.html",
})

ALLOWED_PATH_PATTERNS = (
    re.compile(r"^dashboard/feeds/(?:[A-Za-z0-9._-]+|sigma/[A-Za-z0-9._-]+\.yml)$"),
    re.compile(r"^reports/\d{4}-\d{2}-\d{2}\.md$"),
)

REQUIRED_FEED_FILES = (
    "dashboard/feeds/manifest.json",
    "dashboard/feeds/all_fingerprints.json",
    "dashboard/feeds/waf_attack_signatures.csv",
    "dashboard/feeds/waf_ai_agents.csv",
    "dashboard/feeds/waf_bot_ip_ranges.csv",
    "dashboard/feeds/attack_iocs_ip.csv",
    "dashboard/feeds/proxy_llm_endpoints.csv",
    "dashboard/feeds/api_gateway_signatures.csv",
    "dashboard/feeds/sigma_rules_index.csv",
    "dashboard/feeds/log_check_recipes.json",
)

REQUIRED_HTML_FILES = (
    "dashboard/index_standalone.html",
)


def is_allowed_data_path(rel_path: str) -> bool:
    """Return True only when rel_path matches the strict daily-data whitelist."""
    norm = str(rel_path or "").replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    if not norm or norm.startswith("/") or ".." in norm.split("/"):
        return False
    if norm in EXACT_ALLOWED_PATHS:
        return True
    return any(pat.match(norm) for pat in ALLOWED_PATH_PATTERNS)


def validate_release_artifacts(base_dir: Path = BASE_DIR) -> dict:
    """Enforce zero-exception DB QA and exported feed/HTML integrity before auto-push."""
    db_file = base_dir / "data" / "sigfeed.db"
    if not db_file.is_file() or db_file.stat().st_size == 0:
        raise RuntimeError(f"Missing or empty database: {db_file}")

    ro_uri = f"file:{urllib.parse.quote(str(db_file.resolve()))}?mode=ro"
    conn = sqlite3.connect(ro_uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT fp_id, entity_name, pattern, feature_type, intent_tier FROM fingerprints WHERE status = 'ACTIVE'"
        ).fetchall()
    finally:
        conn.close()

    if not rows:
        raise RuntimeError("Database contains zero active fingerprints; aborting push.")

    hash_iocs = [r["fp_id"] for r in rows if r["feature_type"] == "FILE_HASH"]
    dual_use = [r["fp_id"] for r in rows if r["intent_tier"] == "DUAL_USE"]
    host_edr = [r["fp_id"] for r in rows if r["feature_type"] in ("CLI_PATTERN", "PROCESS_NAME", "FILE_ARTIFACT")]
    empty_fields = [r["fp_id"] for r in rows if not (r["pattern"] or "").strip() or not (r["entity_name"] or "").strip()]
    if hash_iocs or dual_use or host_edr or empty_fields:
        raise RuntimeError(
            f"QA gate failed: HASH_IOC={len(hash_iocs)}, DUAL_USE_LEAK={len(dual_use)}, "
            f"HOST_EDR_LEAK={len(host_edr)}, EMPTY={len(empty_fields)}"
        )

    frameworks_file = base_dir / "config" / "frameworks.json"
    if frameworks_file.is_file():
        fw_doc = json.loads(frameworks_file.read_text(encoding="utf-8"))
        if not isinstance(fw_doc, dict) or not isinstance(fw_doc.get("frameworks"), dict):
            raise RuntimeError("Invalid config/frameworks.json: expected top-level object with 'frameworks' dict.")

    for rel in REQUIRED_FEED_FILES:
        path = base_dir / rel
        if not path.is_file() or path.stat().st_size == 0:
            raise RuntimeError(f"Missing or empty feed artifact: {rel}")

    manifest = json.loads((base_dir / "dashboard/feeds/manifest.json").read_text(encoding="utf-8"))
    if not manifest.get("generated_at") or not manifest.get("attack_fingerprints"):
        raise RuntimeError("Invalid manifest.json metadata.")

    waf_csv = base_dir / "dashboard/feeds/waf_ai_agents.csv"
    with open(waf_csv, "r", encoding="utf-8") as fh:
        bad_waf = [r.get("fp_id") for r in csv.DictReader(fh) if r.get("feature_type") != "USER_AGENT"]
    if bad_waf:
        raise RuntimeError(f"QA gate failed: WAF_NON_UA={len(bad_waf)} ({bad_waf[:5]})")

    for rel in REQUIRED_HTML_FILES:
        path = base_dir / rel
        if not path.is_file() or path.stat().st_size == 0:
            raise RuntimeError(f"Missing or empty HTML artifact: {rel}")

    return {
        "active_fingerprints": len(rows),
        "attack_fingerprints": manifest.get("attack_fingerprints"),
        "generated_at": manifest.get("generated_at"),
    }


def _run_git(args: list[str], cwd: Path = BASE_DIR, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        text=True,
        capture_output=True,
        check=check,
    )


def _list_dirty_paths(cwd: Path = BASE_DIR) -> list[str]:
    proc = _run_git(["status", "--porcelain=v1", "-z", "-uall"], cwd=cwd)
    entries = proc.stdout.split("\0")
    paths: list[str] = []
    i = 0
    while i < len(entries):
        entry = entries[i]
        i += 1
        if len(entry) < 4:
            continue
        status = entry[:2]
        path = entry[3:]
        if "R" in status or "C" in status:
            if i < len(entries) and entries[i]:
                paths.append(entries[i])
                i += 1
        paths.append(path)
    return sorted(set(p for p in paths if p))


def _checkpoint_wal(db_file: Path) -> None:
    if not db_file.is_file():
        return
    conn = sqlite3.connect(db_file)
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        conn.close()


def publish_daily_data(
    *,
    remote: str = DEFAULT_REMOTE,
    branch: str = DEFAULT_BRANCH,
    date_tag: str | None = None,
    dry_run: bool = False,
    base_dir: Path = BASE_DIR,
) -> dict:
    _checkpoint_wal(base_dir / "data" / "sigfeed.db")
    summary = validate_release_artifacts(base_dir=base_dir)
    if not (base_dir / ".git").exists():
        raise RuntimeError(f"Not a git repository: {base_dir}")

    dirty_paths = _list_dirty_paths(cwd=base_dir)
    allowed = [p for p in dirty_paths if is_allowed_data_path(p)]
    blocked = [p for p in dirty_paths if not is_allowed_data_path(p)]
    if blocked:
        raise RuntimeError(f"Blocked non-data dirty paths: {blocked}")

    if not allowed:
        return {"status": "no_changes", "qa": summary, "committed": False}

    tag = date_tag or datetime.now().strftime("%Y-%m-%d")
    commit_msg = f"[Daily data] Update ai-attack-tracker signatures {tag}"
    if dry_run:
        return {
            "status": "dry_run",
            "qa": summary,
            "would_commit": allowed,
            "commit_msg": commit_msg,
            "remote": remote,
            "branch": branch,
        }

    _run_git(["add", "--", *allowed], cwd=base_dir)
    _run_git(["commit", "-m", commit_msg], cwd=base_dir)
    _run_git(["push", remote, f"HEAD:{branch}"], cwd=base_dir)
    return {"status": "pushed", "qa": summary, "files": allowed, "commit_msg": commit_msg}


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate and push daily ai-attack-tracker data artifacts")
    parser.add_argument("--remote", default=DEFAULT_REMOTE)
    parser.add_argument("--branch", default=DEFAULT_BRANCH)
    parser.add_argument("--date", dest="date_tag", default=None)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    res = publish_daily_data(
        remote=args.remote,
        branch=args.branch,
        date_tag=args.date_tag,
        dry_run=args.dry_run,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
