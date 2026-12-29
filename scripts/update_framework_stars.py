#!/usr/bin/env python3
"""Refresh GitHub star counts and pushed_at dates in config/frameworks.json (zero third-party deps)."""

from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
FRAMEWORKS_PATH = BASE_DIR / "config" / "frameworks.json"
TZ_CN = timezone(timedelta(hours=8))


def extract_github_repo(url: str) -> str | None:
    """Return 'owner/repo' if url points to a GitHub repository, else None."""
    s = str(url or "").strip()
    if not s:
        return None
    parsed = urllib.parse.urlparse(s)
    if parsed.scheme != "https" or parsed.netloc.lower() != "github.com":
        return None
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) < 2:
        return None
    owner, repo = parts[0], parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not owner or not repo:
        return None
    return f"{owner}/{repo}"


def _is_fresh(iso_ts: str, ttl_hours: float, now: datetime) -> bool:
    if ttl_hours <= 0 or not iso_ts:
        return False
    try:
        dt = datetime.fromisoformat(iso_ts)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=TZ_CN)
        return (now - dt) < timedelta(hours=ttl_hours)
    except ValueError:
        return False


def _fetch_repo_meta(full_name: str, *, timeout: int = 15) -> tuple[dict | None, int]:
    api_url = f"https://api.github.com/repos/{full_name}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "ai-attack-tracker-stars/1.0",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(api_url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return {
                "stars": int(data.get("stargazers_count") or 0),
                "pushed_at": str(data.get("pushed_at") or "")[:10],
            }, int(getattr(resp, "status", 200))
    except urllib.error.HTTPError as exc:
        return None, int(exc.code)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return None, 0


def update_framework_stars(
    frameworks_path: Path = FRAMEWORKS_PATH,
    *,
    ttl_hours: float = 12.0,
    force: bool = False,
    dry_run: bool = False,
) -> dict:
    if not frameworks_path.is_file():
        raise FileNotFoundError(f"Missing frameworks config: {frameworks_path}")

    doc = json.loads(frameworks_path.read_text(encoding="utf-8"))
    fws: dict[str, dict] = doc.get("frameworks") or {}
    now = datetime.now(TZ_CN)
    now_iso = now.isoformat(timespec="seconds")

    updated = skipped_fresh = skipped_non_gh = errors = 0
    rate_limited = False
    repo_cache: dict[str, tuple[dict | None, int]] = {}

    for fw_key, meta in fws.items():
        if not isinstance(meta, dict):
            continue
        repo = extract_github_repo(meta.get("url", ""))
        if not repo:
            skipped_non_gh += 1
            continue
        if not force and _is_fresh(str(meta.get("stars_updated_at") or ""), ttl_hours, now):
            skipped_fresh += 1
            continue
        if rate_limited:
            errors += 1
            continue

        if repo in repo_cache:
            res, code = repo_cache[repo]
        else:
            res, code = _fetch_repo_meta(repo)
            repo_cache[repo] = (res, code)

        if res is not None:
            meta["stars"] = res["stars"]
            if res["pushed_at"]:
                meta["pushed_at"] = res["pushed_at"]
            meta["stars_updated_at"] = now_iso
            updated += 1
        else:
            errors += 1
            if code in (403, 429):
                rate_limited = True

    if updated > 0 and not dry_run:
        tmp_path = frameworks_path.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        tmp_path.replace(frameworks_path)

    ranked = sorted(
        [(k, int(v["stars"])) for k, v in fws.items() if isinstance(v, dict) and isinstance(v.get("stars"), int)],
        key=lambda x: (-x[1], x[0]),
    )
    return {
        "updated": updated,
        "skipped_fresh": skipped_fresh,
        "skipped_non_github": skipped_non_gh,
        "errors": errors,
        "rate_limited": rate_limited,
        "with_stars": len(ranked),
        "top_stars": ranked[:10],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Refresh GitHub star counts in config/frameworks.json")
    parser.add_argument("--path", type=Path, default=FRAMEWORKS_PATH)
    parser.add_argument("--ttl-hours", type=float, default=12.0, help="Skip entries refreshed within N hours")
    parser.add_argument("--force", action="store_true", help="Ignore TTL cache and refresh all GitHub repos")
    parser.add_argument("--dry-run", action="store_true", help="Fetch without writing config/frameworks.json")
    args = parser.parse_args(argv)

    res = update_framework_stars(
        args.path,
        ttl_hours=args.ttl_hours,
        force=args.force,
        dry_run=args.dry_run,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
