#!/usr/bin/env python3
"""Syncs dist/feeds/ -> dashboard/feeds/, builds dashboard/data.js & zero-server index_standalone.html, and optionally deploys/pushes."""

from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

from deploy_cloudflare import DEFAULT_DOMAIN, DEFAULT_PROJECT_NAME, deploy_standalone_dashboard
from publish_daily_data import publish_daily_data

BASE_DIR = Path(__file__).resolve().parent.parent
FEEDS_DIR = BASE_DIR / "dist" / "feeds"
DASHBOARD_DIR = BASE_DIR / "dashboard"
FRAMEWORKS_PATH = BASE_DIR / "config" / "frameworks.json"
DATA_SCRIPT_TAG = '<script src="./data.js"></script>'
MAX_CHANGES_PREVIEW = 200


_PROMOTED_EXTRA_KEYS = frozenset({
    "ioc_type",
    "waf_field",
    "framework",
    "frameworks",
    "reporter",
    "reported",
    "review_by",
    "waf_tier",
    "upstream_action",
    "boundary",
    "nocase",
    "downgraded_reason",
})


def _extract_frameworks(ex: dict) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    fw_str = str(ex.get("framework") or "").strip()
    if fw_str:
        for tok in fw_str.split():
            k = tok.strip().lower()
            if k and k not in seen:
                seen.add(k)
                out.append(k)
    fw_list = ex.get("frameworks")
    if isinstance(fw_list, list):
        for tok in fw_list:
            k = str(tok or "").strip().lower()
            if k and k not in seen:
                seen.add(k)
                out.append(k)
    return out


def _compact_fp(it: dict) -> dict:
    ex_raw = it.get("extra") or {}
    ex_rest = {k: v for k, v in ex_raw.items() if k not in _PROMOTED_EXTRA_KEYS and v not in ("", None, [], {})}
    row = {
        "id": it["fp_id"],
        "name": it["entity_name"],
        "cat": it["category"],
        "ft": it["feature_type"],
        "mm": it["match_mode"],
        "pat": it["pattern"],
        "ls": it.get("log_sources") or [],
        "it": it["intent_tier"],
        "conf": it["confidence"],
        "fp": it["fp_risk"],
        "act": it["soc_action"],
        "ma": it.get("mitre_attack") or [],
        "ml": it.get("mitre_atlas") or [],
        "desc": it.get("description") or "",
        "guard": it.get("noise_guard") or "",
        "src": it["source_id"],
        "srcs": it.get("sources") or [it["source_id"]],
        "url": it.get("source_url") or "",
        "lv": it.get("last_verified") or "",
    }
    sub = str(ex_raw.get("ioc_type") or ex_raw.get("waf_field") or "").strip().lower()
    if sub:
        row["sub"] = sub
    fws = _extract_frameworks(ex_raw)
    if fws:
        row["fw"] = fws
    if ex_raw.get("reporter"):
        row["rep"] = str(ex_raw["reporter"]).strip()
    if ex_raw.get("reported"):
        row["rd"] = str(ex_raw["reported"]).strip()[:10]
    if ex_raw.get("review_by"):
        row["rb"] = str(ex_raw["review_by"]).strip()[:10]
    if ex_raw.get("waf_tier"):
        row["wt"] = str(ex_raw["waf_tier"]).strip().lower()
    if ex_raw.get("upstream_action"):
        row["ua"] = str(ex_raw["upstream_action"]).strip().lower()
    if ex_raw.get("boundary") is True:
        row["bd"] = 1
    if ex_raw.get("nocase") is False:
        row["nc"] = 0
    if ex_raw.get("downgraded_reason"):
        row["dg"] = str(ex_raw["downgraded_reason"]).strip()
    if ex_rest:
        row["ex"] = ex_rest
    return row


def _safe_js_json(obj: object) -> str:
    """Serialize compact JSON safe for inline <script> injection."""
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return raw.replace("</", "<\\/").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def _sync_feeds_dir(src_dir: Path, dst_dir: Path) -> None:
    if dst_dir.exists():
        shutil.rmtree(dst_dir)
    shutil.copytree(src_dir, dst_dir)


def build_dashboard(
    feeds_dir: Path | str | None = None,
    dashboard_dir: Path | str | None = None,
    *,
    sync_feeds: bool = True,
) -> dict:
    fdir = Path(feeds_dir) if feeds_dir else FEEDS_DIR
    ddir = Path(dashboard_dir) if dashboard_dir else DASHBOARD_DIR
    ddir.mkdir(parents=True, exist_ok=True)

    manifest_path = fdir / "manifest.json"
    all_path = fdir / "all_fingerprints.json"
    recipes_path = fdir / "log_check_recipes.json"
    changelog_path = fdir / "changelog_latest.json"

    if not manifest_path.is_file() or not all_path.is_file():
        raise FileNotFoundError(
            f"Exported feeds not found under {fdir}. Run scripts/export_feeds.py first."
        )

    synced_feeds_dir = ddir / "feeds"
    if sync_feeds:
        _sync_feeds_dir(fdir, synced_feeds_dir)

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    all_fps_raw = json.loads(all_path.read_text(encoding="utf-8")).get("items") or []
    recipes = (
        json.loads(recipes_path.read_text(encoding="utf-8")).get("recipes") or []
        if recipes_path.is_file()
        else []
    )
    changelog = (
        json.loads(changelog_path.read_text(encoding="utf-8"))
        if changelog_path.is_file()
        else {}
    )

    sigma_files = []
    sigma_dir = fdir / "sigma"
    if sigma_dir.is_dir():
        for sp in sorted(sigma_dir.glob("*.yml")):
            sigma_files.append({
                "name": sp.name,
                "content": sp.read_text(encoding="utf-8"),
            })

    all_changes = (
        list(changelog.get("deprecated") or [])
        + list(changelog.get("updated") or [])
        + list(changelog.get("added") or [])
    )
    recent_changes = list(changelog.get("recent_changes") or [])

    tier_rank = {"MALICIOUS": 0, "DUAL_USE": 1, "CANDIDATE": 2, "NEUTRAL_INFRA": 3}
    act_rank = {"BLOCK_CANDIDATE": 0, "ALERT": 1, "HUNT": 2, "ENRICH": 3}
    conf_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    compact_fps = [_compact_fp(x) for x in all_fps_raw]
    compact_fps.sort(
        key=lambda x: (
            tier_rank.get(x["it"], 9),
            act_rank.get(x["act"], 9),
            conf_rank.get(x["conf"], 9),
            x["cat"],
            x["id"],
        )
    )

    frameworks_meta = (
        json.loads(FRAMEWORKS_PATH.read_text(encoding="utf-8")).get("frameworks") or {}
        if FRAMEWORKS_PATH.is_file()
        else {}
    )

    payload = {
        "manifest": manifest,
        "fingerprints": compact_fps,
        "frameworks": frameworks_meta,
        "recipes": recipes,
        "sigma_files": sigma_files,
        "batch_id": changelog.get("batch_id") or "",
        "changes_total": len(all_changes),
        "changes": all_changes[:MAX_CHANGES_PREVIEW],
        "recent_changes": recent_changes[:MAX_CHANGES_PREVIEW],
    }

    js_body = f"window.__SIGFEED_DATA__ = {_safe_js_json(payload)};\n"
    data_js_out = ddir / "data.js"
    data_js_out.write_text(js_body, encoding="utf-8")

    index_path = ddir / "index.html"
    standalone_out = ddir / "index_standalone.html"
    if index_path.is_file():
        html = index_path.read_text(encoding="utf-8")
        if DATA_SCRIPT_TAG not in html:
            raise ValueError(f"Expected placeholder {DATA_SCRIPT_TAG!r} in {index_path}")
        inline_tag = f"<script>\n{js_body}</script>"
        standalone_out.write_text(html.replace(DATA_SCRIPT_TAG, inline_tag, 1), encoding="utf-8")

    return {
        "data_js": str(data_js_out),
        "data_js_bytes": data_js_out.stat().st_size,
        "standalone_html": str(standalone_out) if standalone_out.is_file() else "",
        "standalone_bytes": standalone_out.stat().st_size if standalone_out.is_file() else 0,
        "feeds_dir": str(synced_feeds_dir) if sync_feeds else "",
        "fingerprints": len(compact_fps),
        "recipes": len(recipes),
        "sigma_files": len(sigma_files),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build ai-attack-tracker dashboard and optionally publish/push")
    parser.add_argument("--publish", action="store_true", help="Deploy dashboard and feeds/ to Cloudflare via `cf deploy --prebuilt`")
    parser.add_argument("--push-github", action="store_true", help="Validate, commit, and push daily data artifacts via whitelist")
    parser.add_argument("--name", default=DEFAULT_PROJECT_NAME, help="Cloudflare project name")
    parser.add_argument("--domain", default=DEFAULT_DOMAIN, help="Cloudflare custom domain")
    parser.add_argument("--dry-run", action="store_true", help="Dry-run publish/push without uploading")
    args = parser.parse_args()

    result = build_dashboard()
    if args.publish:
        deploy_standalone_dashboard(
            html_path=DASHBOARD_DIR / "index_standalone.html",
            feeds_dir=DASHBOARD_DIR / "feeds",
            project_name=args.name,
            domain=args.domain,
            dry_run=args.dry_run,
        )
        result["published_domain"] = args.domain if not args.dry_run else f"dry-run:{args.domain}"
    if args.push_github:
        result["git_publish"] = publish_daily_data(dry_run=args.dry_run)

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
