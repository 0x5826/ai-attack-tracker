#!/usr/bin/env python3
"""Low-noise weekly radar for discovering new open-source AI attack/pentest frameworks.

Strictly read-only toward data/sigfeed.db: queries GitHub for recently active AI pentest
repositories not yet covered in the database, optionally shallow-clones top candidates into
a temporary directory, extracts real hard-coded non-browser User-Agent and framework-specific
X-* HTTP headers, and writes a reviewable Markdown report to reports/discovery_YYYY-MM-DD.md.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "sigfeed.db"
REPORTS_DIR = BASE_DIR / "reports"
TZ_CN = timezone(timedelta(hours=8))

SOURCE_EXTS = frozenset({
    ".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".go", ".rs", ".java", ".rb", ".php", ".sh",
})

SKIP_DIRS = frozenset({
    ".git", "node_modules", "vendor", "dist", "build", "target", "__pycache__",
    ".venv", "venv", "testdata", "fixtures", "knowledge-base", "docs", "benchmark",
})

SKIP_REPO_TOKENS = (
    "awesome-", "benchmark", "dataset", "writeup", "cheatsheet", "curated-list",
    "agentic-attack-detections", "stop-artex-against", "sigma-ai", "ai-attack-tracker",
)

GENERIC_UA_SUBSTRS = (
    "mozilla/", "chrome/", "safari/", "applewebkit", "gecko/", "firefox/", "edg/",
    "curl/", "wget/", "python-requests", "python-urllib", "httpx", "aiohttp", "axios",
    "go-http-client", "node-fetch", "undici", "okhttp", "libwww", "postman",
    "example", "localhost", "my-app", "myapp", "differentbrowser",
    "custom-agent", "your-app", "gptbot", "claudebot", "perplexitybot",
)

STANDARD_X_HEADERS = frozenset({
    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port",
    "x-real-ip", "x-client-ip", "x-originating-ip", "x-remote-ip", "x-remote-addr",
    "x-api-key", "x-auth-token", "x-access-token", "x-session-id", "x-csrf-token",
    "x-xsrf-token", "x-requested-with", "x-content-type-options", "x-frame-options",
    "x-xss-protection", "x-powered-by", "x-aspnet-version", "x-ratelimit-limit",
    "x-ratelimit-remaining", "x-ratelimit-reset", "x-request-id", "x-correlation-id",
    "x-trace-id", "x-b3-traceid", "x-b3-spanid", "x-custom", "x-custom-header",
    "x-signature", "x-timestamp", "x-hub-signature", "x-hub-signature-256",
    "x-github-event", "x-github-delivery", "x-github-api-version", "x-subscription-token",
    "x-openai-api-key", "x-anthropic-version", "x-amz-date", "x-amz-security-token",
    "x-goog-api-key", "x-www-form-urlencoded", "x-http-method-override", "x-cache",
    "x-runtime", "x-robots-tag", "x-download-options", "x-dns-prefetch-control",
    "x-permitted-cross-domain-policies", "x-package-name", "x-app-version", "x-device-id",
    "x-mobile", "x-platform", "x-target-url", "x-proxy-url", "x-webhook-signature",
})

OFFENSIVE_HEADER_HINTS = (
    "pentest", "redteam", "offensive", "exploit", "scan", "crlf", "ssrf", "sqli", "xss", "implant",
    "agent", "swarm", "capture", "mcp", "fuzz", "probe", "audit", "securitytest", "attack",
)

UA_ASSIGN_RE = re.compile(
    r"""(?:["']user[-_]agent["']\s*[:=,]\s*|Set\(\s*["']User-Agent["']\s*,\s*)["']([^"'\r\n]{6,96})["']""",
    re.IGNORECASE,
)

X_HEADER_RE = re.compile(r"""["'](X-[A-Za-z0-9][A-Za-z0-9_-]{3,48})["']""", re.IGNORECASE)


def _norm_token(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (s or "").lower())


def load_existing_inventory(db_path: Path = DB_PATH) -> tuple[set[str], set[str]]:
    """Read tracked framework names and active patterns from SQLite (read-only)."""
    frameworks: set[str] = set()
    patterns: set[str] = set()
    if not db_path.is_file():
        return frameworks, patterns
    uri = f"file:{urllib.parse.quote(str(db_path.resolve()))}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        for r in conn.execute("SELECT pattern, extra_json FROM fingerprints WHERE status = 'ACTIVE'"):
            pat = str(r["pattern"] or "").strip().lower()
            if pat:
                patterns.add(pat)
            ex = json.loads(r["extra_json"] or "{}")
            fw_single = str(ex.get("framework") or "").strip()
            if fw_single:
                for tok in re.split(r"[\s,;/]+", fw_single):
                    nt = _norm_token(tok)
                    if nt:
                        frameworks.add(nt)
            for fw in (ex.get("frameworks") or []):
                nt = _norm_token(str(fw))
                if nt:
                    frameworks.add(nt)
    finally:
        conn.close()
    return frameworks, patterns


def is_valid_candidate_ua(val: str, existing_patterns: set[str]) -> bool:
    """Return True if val looks like a real, non-generic hard-coded framework User-Agent."""
    s = (val or "").strip()
    if len(s) < 6 or len(s) > 96:
        return False
    if any(ch in s for ch in ("{", "}", "$", "%s", "%d", "<", ">", "\\n", "\\r", "  ")):
        return False
    low = s.lower()
    if low in existing_patterns:
        return False
    if any(g in low for g in GENERIC_UA_SUBSTRS):
        return False
    # Must contain structural separator (/, -, _, .) or digits to avoid plain prose words
    if not any(ch in s for ch in ("/", "-", "_", ".")):
        return False
    if s.startswith(("http://", "https://", "/")):
        return False
    return True


def is_valid_candidate_x_header(val: str, repo_name: str, existing_patterns: set[str]) -> bool:
    """Return True if val looks like a framework-specific custom X-* HTTP header."""
    s = (val or "").strip()
    low = s.lower()
    if not low.startswith("x-") or len(low) < 6 or len(low) > 52:
        return False
    if low in STANDARD_X_HEADERS or low in existing_patterns:
        return False
    if any(ch in s for ch in ("{", "}", "$", "%", " ", ":", "/", "\\")):
        return False
    # Require either repo-name token match or offensive/agentic keyword in header name
    repo_tok = _norm_token(repo_name)
    hdr_tok = _norm_token(s[2:])
    if repo_tok and len(repo_tok) >= 4 and repo_tok in hdr_tok:
        return True
    return any(hint in low for hint in OFFENSIVE_HEADER_HINTS)


def scan_repo_for_traffic_signals(
    repo_dir: Path,
    *,
    repo_name: str,
    existing_patterns: set[str] | None = None,
    max_file_bytes: int = 256_000,
) -> list[dict]:
    """Scan a local repository directory for hard-coded User-Agent and custom X-* HTTP headers."""
    existing = existing_patterns or set()
    hits: dict[tuple[str, str], dict] = {}

    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS and not d.startswith(".")]
        for fname in files:
            low_name = fname.lower()
            if ".test." in low_name or "_test." in low_name or low_name.startswith("test_"):
                continue
            fpath = Path(root) / fname
            if fpath.suffix.lower() not in SOURCE_EXTS:
                continue
            try:
                if fpath.stat().st_size > max_file_bytes:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            rel_path = fpath.relative_to(repo_dir).as_posix()
            for lineno, line in enumerate(text.splitlines(), start=1):
                if len(line) > 500:
                    continue
                for m in UA_ASSIGN_RE.finditer(line):
                    val = m.group(1).strip()
                    if is_valid_candidate_ua(val, existing):
                        key = ("USER_AGENT", val.lower())
                        if key not in hits:
                            hits[key] = {
                                "feature_type": "USER_AGENT",
                                "pattern": val,
                                "rel_path": rel_path,
                                "line": lineno,
                                "snippet": line.strip()[:160],
                            }
                for m in X_HEADER_RE.finditer(line):
                    val = m.group(1).strip()
                    if is_valid_candidate_x_header(val, repo_name, existing):
                        key = ("HTTP_HEADER", val.lower())
                        if key not in hits:
                            hits[key] = {
                                "feature_type": "HTTP_HEADER",
                                "pattern": val,
                                "rel_path": rel_path,
                                "line": lineno,
                                "snippet": line.strip()[:160],
                            }

    return sorted(hits.values(), key=lambda x: (x["feature_type"], x["pattern"].lower()))


def _github_search_repos(query: str, *, per_page: int = 15, timeout: int = 20) -> list[dict]:
    url = "https://api.github.com/search/repositories?" + urllib.parse.urlencode({
        "q": query,
        "sort": "stars",
        "order": "desc",
        "per_page": str(per_page),
    })
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "ai-attack-tracker-discovery/1.0",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
            return payload.get("items") or []
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        print(f"[warn] GitHub search failed for query={query!r}: {exc}")
        return []


def discover_candidates(
    *,
    days: int = 30,
    min_stars: int = 20,
    max_repos: int = 12,
    skip_clone: bool = False,
    db_path: Path = DB_PATH,
) -> dict:
    existing_fws, existing_pats = load_existing_inventory(db_path)
    cutoff = (date.today() - timedelta(days=days)).isoformat()
    queries = [
        f"pentest agentic pushed:>{cutoff} stars:>={min_stars}",
        f"pentest autonomous llm pushed:>{cutoff} stars:>={min_stars}",
        f"pentest mcp pushed:>{cutoff} stars:>={min_stars}",
        f"AI 渗透 pushed:>{cutoff} stars:>=10",
    ]

    by_full_name: dict[str, dict] = {}
    for q in queries:
        for item in _github_search_repos(q, per_page=15):
            full_name = str(item.get("full_name") or "").strip()
            repo_name = str(item.get("name") or "").strip()
            if not full_name or not repo_name:
                continue
            low_full = full_name.lower()
            if any(tok in low_full for tok in SKIP_REPO_TOKENS):
                continue
            if _norm_token(repo_name) in existing_fws:
                continue
            if full_name not in by_full_name:
                by_full_name[full_name] = {
                    "full_name": full_name,
                    "name": repo_name,
                    "html_url": str(item.get("html_url") or ""),
                    "clone_url": str(item.get("clone_url") or ""),
                    "default_branch": str(item.get("default_branch") or "main"),
                    "stars": int(item.get("stargazers_count") or 0),
                    "language": str(item.get("language") or ""),
                    "pushed_at": str(item.get("pushed_at") or "")[:10],
                    "description": str(item.get("description") or "")[:200],
                    "signals": [],
                }

    candidates = sorted(by_full_name.values(), key=lambda x: (-x["stars"], x["full_name"]))[:max_repos]

    if not skip_clone and shutil.which("git"):
        clone_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        with tempfile.TemporaryDirectory(prefix="ai-fw-discover-") as td:
            for cand in candidates:
                clone_url = str(cand.get("clone_url") or "").strip()
                parsed = urllib.parse.urlparse(clone_url)
                if (
                    not clone_url
                    or clone_url.startswith("-")
                    or parsed.scheme != "https"
                    or parsed.netloc.lower() != "github.com"
                ):
                    continue
                dest = Path(td) / (_norm_token(cand["full_name"]) or "repo")
                try:
                    proc = subprocess.run(
                        ["git", "clone", "--depth", "1", "--quiet", "--", clone_url, str(dest)],
                        capture_output=True,
                        text=True,
                        timeout=45,
                        env=clone_env,
                        check=False,
                    )
                    if proc.returncode != 0 or not dest.is_dir():
                        continue
                    raw_hits = scan_repo_for_traffic_signals(
                        dest,
                        repo_name=cand["name"],
                        existing_patterns=existing_pats,
                    )
                    for h in raw_hits:
                        h["source_url"] = (
                            f"{cand['html_url']}/blob/{cand['default_branch']}/{h['rel_path']}#L{h['line']}"
                        )
                    cand["signals"] = raw_hits
                except subprocess.TimeoutExpired:
                    continue
                finally:
                    if dest.exists():
                        shutil.rmtree(dest, ignore_errors=True)

    with_signals = [c for c in candidates if c["signals"]]
    return {
        "generated_at": datetime.now(TZ_CN).isoformat(timespec="seconds"),
        "cutoff": cutoff,
        "existing_frameworks": len(existing_fws),
        "scanned_repos": len(candidates),
        "repos_with_signals": len(with_signals),
        "total_signals": sum(len(c["signals"]) for c in with_signals),
        "candidates": candidates,
    }


def render_markdown_report(result: dict) -> str:
    lines = [
        f"# 新开源 AI 攻击框架发现报告（{result['generated_at'][:10]}）",
        "",
        f"- 检索窗口：`pushed:>{result['cutoff']}`",
        f"- 库内已覆盖框架数：`{result['existing_frameworks']}`",
        f"- 本次初筛新仓库数：`{result['scanned_repos']}`",
        f"- 命中硬编码流量特征仓库数：`{result['repos_with_signals']}`（共 `{result['total_signals']}` 条候选特征）",
        "",
    ]

    with_signals = [c for c in result["candidates"] if c["signals"]]
    if with_signals:
        lines.append("## 一、命中硬编码流量特征的候选框架（建议复核入库）")
        lines.append("")
        for c in with_signals:
            lines.append(f"### [{c['full_name']}]({c['html_url']})（Stars: {c['stars']} / {c['language'] or '-'} / 更新: {c['pushed_at']}）")
            if c["description"]:
                lines.append(f"> {c['description']}")
            lines.append("")
            lines.append("| 特征部位 | 特征值 | 源码位置 |")
            lines.append("| :--- | :--- | :--- |")
            for sig in c["signals"]:
                pat_safe = sig["pattern"].replace("|", "\\|").replace("`", "'").replace("\n", " ")
                lines.append(f"| `{sig['feature_type']}` | `{pat_safe}` | [{sig['rel_path']}#L{sig['line']}]({sig['source_url']}) |")
            lines.append("")
    else:
        lines.append("## 一、命中硬编码流量特征的候选框架")
        lines.append("")
        lines.append("本次扫描未在新候选仓库中发现硬编码的非浏览器 User-Agent 或专属 HTTP 请求头。")
        lines.append("")

    without_signals = [c for c in result["candidates"] if not c["signals"]]
    if without_signals:
        lines.append("## 二、其余近期活跃候选仓库（未命中硬编码流量特征，仅供观察）")
        lines.append("")
        lines.append("| 仓库 | Stars | 语言 | 最近更新 | 简介 |")
        lines.append("| :--- | ---: | :--- | :--- | :--- |")
        for c in without_signals:
            desc = " ".join(c["description"].splitlines()).replace("|", "\\|")
            lines.append(f"| [{c['full_name']}]({c['html_url']}) | {c['stars']} | {c['language'] or '-'} | {c['pushed_at']} | {desc} |")
        lines.append("")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Discover new open-source AI attack frameworks and extract traffic signals")
    parser.add_argument("--days", type=int, default=30, help="Lookback window in days for pushed repositories")
    parser.add_argument("--min-stars", type=int, default=20, help="Minimum GitHub stars for English queries")
    parser.add_argument("--max-repos", type=int, default=12, help="Maximum candidate repos to clone and scan")
    parser.add_argument("--skip-clone", action="store_true", help="Only list candidate repos without cloning source")
    parser.add_argument("--db", type=Path, default=DB_PATH)
    parser.add_argument("--out", type=Path, default=None, help="Output Markdown report path")
    args = parser.parse_args(argv)

    res = discover_candidates(
        days=args.days,
        min_stars=args.min_stars,
        max_repos=args.max_repos,
        skip_clone=args.skip_clone,
        db_path=args.db,
    )
    out_path = args.out or (REPORTS_DIR / f"discovery_{res['generated_at'][:10]}.md")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_markdown_report(res), encoding="utf-8")

    summary = {k: v for k, v in res.items() if k != "candidates"}
    summary["report_path"] = str(out_path)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
