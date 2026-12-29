#!/usr/bin/env python3
"""SQLite storage, deterministic fingerprint IDs, source provenance, and change tracking for ai-attack-tracker."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "sigfeed.db"
SOURCES_PATH = BASE_DIR / "config" / "sources.json"

VALID_CATEGORIES = frozenset({
    "AI_PENTEST_TOOL",
    "AI_ATTACK_INFRA",
    "AI_MALWARE",
    "LOCAL_INFERENCE_SVC",
    "AI_BOT_AGENT",
    "LLM_API_INFRA",
    "AI_SDK_CLIENT",
    "AI_ATTACK_CANDIDATE",
})

VALID_FEATURE_TYPES = frozenset({
    "USER_AGENT",
    "HTTP_HEADER",
    "API_PATH",
    "DOMAIN_SNI",
    "IP_ADDR",
    "IP_CIDR",
    "URL",
    "PORT_BANNER",
    "CLI_PATTERN",
    "PROCESS_NAME",
    "FILE_HASH",
    "FILE_ARTIFACT",
    "PAYLOAD_STRING",
    "JA4",
    "SIGMA_REF",
    "REPO_LEAD",
})

VALID_MATCH_MODES = frozenset({
    "exact",
    "prefix",
    "contains",
    "regex",
    "ip_cidr",
    "port_path",
    "reference",
})

VALID_LOG_SOURCES = frozenset({
    "WAF_ACCESS",
    "PROXY_DNS",
    "NDR_HTTP",
    "EDR_PROCESS",
    "API_GATEWAY",
    "SIEM_RULE",
})

VALID_INTENT_TIERS = frozenset({"MALICIOUS", "DUAL_USE", "NEUTRAL_INFRA", "CANDIDATE"})
VALID_CONFIDENCE = frozenset({"HIGH", "MEDIUM", "LOW"})
VALID_FP_RISK = frozenset({"LOW", "MEDIUM", "HIGH"})
VALID_SOC_ACTIONS = frozenset({"ALERT", "HUNT", "ENRICH", "BLOCK_CANDIDATE"})
VALID_STATUSES = frozenset({"ACTIVE", "DEPRECATED"})

_FEATURE_PREFIX_MAP = {
    "USER_AGENT": "UA",
    "HTTP_HEADER": "HDR",
    "API_PATH": "PATH",
    "DOMAIN_SNI": "DOM",
    "IP_ADDR": "IP",
    "IP_CIDR": "CIDR",
    "URL": "URL",
    "PORT_BANNER": "PORT",
    "CLI_PATTERN": "CLI",
    "PROCESS_NAME": "PROC",
    "FILE_HASH": "HASH",
    "FILE_ARTIFACT": "ART",
    "PAYLOAD_STRING": "STR",
    "JA4": "JA4",
    "SIGMA_REF": "SIG",
    "REPO_LEAD": "LEAD",
}

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS fingerprints (
    fp_id TEXT PRIMARY KEY,
    entity_name TEXT NOT NULL,
    category TEXT NOT NULL,
    feature_type TEXT NOT NULL,
    match_mode TEXT NOT NULL,
    pattern TEXT NOT NULL,
    log_sources TEXT NOT NULL DEFAULT '[]',
    intent_tier TEXT NOT NULL DEFAULT 'NEUTRAL_INFRA',
    confidence TEXT NOT NULL DEFAULT 'MEDIUM',
    fp_risk TEXT NOT NULL DEFAULT 'MEDIUM',
    mitre_attack TEXT NOT NULL DEFAULT '[]',
    mitre_atlas TEXT NOT NULL DEFAULT '[]',
    soc_action TEXT NOT NULL DEFAULT 'HUNT',
    description TEXT NOT NULL DEFAULT '',
    noise_guard TEXT NOT NULL DEFAULT '',
    source_id TEXT NOT NULL,
    source_url TEXT NOT NULL DEFAULT '',
    source_priority INTEGER NOT NULL DEFAULT 50,
    extra_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    first_seen TEXT NOT NULL,
    last_verified TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fingerprint_sources (
    fp_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    source_url TEXT NOT NULL DEFAULT '',
    source_priority INTEGER NOT NULL DEFAULT 50,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    PRIMARY KEY (fp_id, source_id),
    FOREIGN KEY (fp_id) REFERENCES fingerprints(fp_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS log_recipes (
    recipe_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    target_categories TEXT NOT NULL DEFAULT '[]',
    log_source TEXT NOT NULL,
    static_fields TEXT NOT NULL DEFAULT '[]',
    behavior_hint TEXT NOT NULL,
    spl_template TEXT NOT NULL DEFAULT '',
    kql_template TEXT NOT NULL DEFAULT '',
    graylog_template TEXT NOT NULL DEFAULT '',
    sigma_hint TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fetch_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id TEXT NOT NULL DEFAULT '',
    run_at TEXT NOT NULL,
    source_id TEXT NOT NULL,
    fetched_count INTEGER NOT NULL DEFAULT 0,
    added_count INTEGER NOT NULL DEFAULT 0,
    updated_count INTEGER NOT NULL DEFAULT 0,
    deprecated_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'OK',
    notes TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS fingerprint_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    batch_id TEXT NOT NULL DEFAULT '',
    fp_id TEXT NOT NULL,
    change_type TEXT NOT NULL,
    entity_name TEXT NOT NULL,
    category TEXT NOT NULL,
    feature_type TEXT NOT NULL,
    pattern TEXT NOT NULL,
    diff_json TEXT NOT NULL DEFAULT '{}',
    changed_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES fetch_runs(id)
);
"""

INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_fp_category_status ON fingerprints(category, status);
CREATE INDEX IF NOT EXISTS idx_fp_feature_status ON fingerprints(feature_type, status);
CREATE INDEX IF NOT EXISTS idx_fp_source_status ON fingerprints(source_id, status);
CREATE INDEX IF NOT EXISTS idx_fp_sources_src_status ON fingerprint_sources(source_id, status);
CREATE INDEX IF NOT EXISTS idx_changes_run_id ON fingerprint_changes(run_id);
CREATE INDEX IF NOT EXISTS idx_changes_batch_id ON fingerprint_changes(batch_id);
CREATE INDEX IF NOT EXISTS idx_fetch_runs_batch_id ON fetch_runs(batch_id);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def new_batch_id() -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    short = hashlib.sha1(f"{ts}|{id(object())}".encode("utf-8")).hexdigest()[:6]
    return f"batch-{ts}-{short}"


def _ensure_migrations(conn: sqlite3.Connection) -> None:
    """Safely upgrade existing pre-provenance SQLite databases in place."""
    fp_cols = {r["name"] for r in conn.execute("PRAGMA table_info(fingerprints)").fetchall()}
    if "source_priority" not in fp_cols:
        conn.execute("ALTER TABLE fingerprints ADD COLUMN source_priority INTEGER NOT NULL DEFAULT 50")
    if "extra_json" not in fp_cols:
        conn.execute("ALTER TABLE fingerprints ADD COLUMN extra_json TEXT NOT NULL DEFAULT '{}'")

    run_cols = {r["name"] for r in conn.execute("PRAGMA table_info(fetch_runs)").fetchall()}
    if "batch_id" not in run_cols:
        conn.execute("ALTER TABLE fetch_runs ADD COLUMN batch_id TEXT NOT NULL DEFAULT ''")

    chg_cols = {r["name"] for r in conn.execute("PRAGMA table_info(fingerprint_changes)").fetchall()}
    if "batch_id" not in chg_cols:
        conn.execute("ALTER TABLE fingerprint_changes ADD COLUMN batch_id TEXT NOT NULL DEFAULT ''")
    if "diff_json" not in chg_cols:
        conn.execute("ALTER TABLE fingerprint_changes ADD COLUMN diff_json TEXT NOT NULL DEFAULT '{}'")

    rcp_cols = {r["name"] for r in conn.execute("PRAGMA table_info(log_recipes)").fetchall()}
    if "graylog_template" not in rcp_cols:
        conn.execute("ALTER TABLE log_recipes ADD COLUMN graylog_template TEXT NOT NULL DEFAULT ''")

    # Backfill fingerprint_sources for legacy rows that predate the mapping table
    conn.execute(
        """
        INSERT OR IGNORE INTO fingerprint_sources (
            fp_id, source_id, source_url, source_priority, status, first_seen, last_seen
        )
        SELECT fp_id, source_id, source_url, source_priority, status, first_seen, last_verified
        FROM fingerprints
        """
    )


def get_conn(db_path: Path | str | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path else DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.executescript(SCHEMA_SQL)
    _ensure_migrations(conn)
    conn.executescript(INDEX_SQL)
    return conn


def _norm_enum(val: str | None, valid: frozenset[str], default: str) -> str:
    s = str(val or "").strip().upper()
    return s if s in valid else default


def _norm_match_mode(val: str | None) -> str:
    s = str(val or "").strip().lower()
    return s if s in VALID_MATCH_MODES else "contains"


def _norm_list(val, *, upper: bool = False, allowed: frozenset[str] | None = None) -> list[str]:
    if not val:
        return []
    raw = val if isinstance(val, list) else [val]
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        s = str(item or "").strip()
        if not s:
            continue
        if upper:
            s = s.upper()
        if allowed is not None and s not in allowed:
            continue
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def make_fp_id(category: str, feature_type: str, pattern: str) -> str:
    cat = _norm_enum(category, VALID_CATEGORIES, "AI_ATTACK_CANDIDATE")
    ftype = _norm_enum(feature_type, VALID_FEATURE_TYPES, "REPO_LEAD")
    norm_pat = " ".join(str(pattern or "").strip().lower().split())
    prefix = _FEATURE_PREFIX_MAP.get(ftype, "FP")
    digest = hashlib.sha1(f"{cat}|{ftype}|{norm_pat}".encode("utf-8")).hexdigest()[:8].upper()
    return f"AISIG-{prefix}-{digest}"


def _compute_diff(old: dict, new: dict, keys: tuple[str, ...]) -> dict:
    diff: dict[str, dict] = {}
    for k in keys:
        if old.get(k) != new.get(k):
            diff[k] = {"old": old.get(k), "new": new.get(k)}
    return diff


def upsert_fingerprint(
    conn: sqlite3.Connection,
    item: dict,
    *,
    source_id: str,
    source_priority: int = 50,
    run_id: int | None = None,
    batch_id: str = "",
    verified_online: bool = False,
) -> tuple[str, str]:
    """Insert or update a static fingerprint with multi-source provenance.

    Returns (action, fp_id) where action is added|updated|unchanged|skipped.
    Lower-priority sources attach provenance without clobbering curated fields.
    """
    pattern = str(item.get("pattern") or "").strip()
    entity_name = str(item.get("entity_name") or "").strip()
    if not pattern or not entity_name:
        return "skipped", ""

    category = _norm_enum(item.get("category"), VALID_CATEGORIES, "AI_ATTACK_CANDIDATE")
    feature_type = _norm_enum(item.get("feature_type"), VALID_FEATURE_TYPES, "REPO_LEAD")
    match_mode = _norm_match_mode(item.get("match_mode"))
    fp_id = str(item.get("fp_id") or "").strip().upper() or make_fp_id(category, feature_type, pattern)

    log_sources = _norm_list(item.get("log_sources"), upper=True, allowed=VALID_LOG_SOURCES)
    intent_tier = _norm_enum(item.get("intent_tier"), VALID_INTENT_TIERS, "NEUTRAL_INFRA")
    confidence = _norm_enum(item.get("confidence"), VALID_CONFIDENCE, "MEDIUM")
    fp_risk = _norm_enum(item.get("fp_risk"), VALID_FP_RISK, "MEDIUM")
    mitre_attack = _norm_list(item.get("mitre_attack"), upper=True)
    mitre_atlas = _norm_list(item.get("mitre_atlas"), upper=True)
    soc_action = _norm_enum(item.get("soc_action"), VALID_SOC_ACTIONS, "HUNT")
    description = str(item.get("description") or "").strip()
    noise_guard = str(item.get("noise_guard") or "").strip()
    source_url = str(item.get("source_url") or "").strip()
    status = _norm_enum(item.get("status"), VALID_STATUSES, "ACTIVE")
    extra_raw = item.get("extra") if isinstance(item.get("extra"), dict) else {}
    extra_json = json.dumps(extra_raw, ensure_ascii=False, sort_keys=True)
    ts = now_iso()

    existing = conn.execute("SELECT * FROM fingerprints WHERE fp_id = ?", (fp_id,)).fetchone()
    if existing is None:
        conn.execute(
            """
            INSERT INTO fingerprints (
                fp_id, entity_name, category, feature_type, match_mode, pattern,
                log_sources, intent_tier, confidence, fp_risk,
                mitre_attack, mitre_atlas, soc_action, description, noise_guard,
                source_id, source_url, source_priority, extra_json, status,
                first_seen, last_verified, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                fp_id, entity_name, category, feature_type, match_mode, pattern,
                json.dumps(log_sources, ensure_ascii=False), intent_tier, confidence, fp_risk,
                json.dumps(mitre_attack, ensure_ascii=False), json.dumps(mitre_atlas, ensure_ascii=False),
                soc_action, description, noise_guard, source_id, source_url, int(source_priority),
                extra_json, status, ts, ts, ts,
            ),
        )
        conn.execute(
            """
            INSERT INTO fingerprint_sources (
                fp_id, source_id, source_url, source_priority, status, first_seen, last_seen
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(fp_id, source_id) DO UPDATE SET
                source_url = excluded.source_url,
                source_priority = excluded.source_priority,
                status = excluded.status,
                last_seen = excluded.last_seen
            """,
            (fp_id, source_id, source_url, int(source_priority), status, ts, ts),
        )
        if run_id is not None:
            _record_change(conn, run_id, batch_id, fp_id, "added", entity_name, category, feature_type, pattern, {}, ts)
        return "added", fp_id

    # Update provenance link first
    conn.execute(
        """
        INSERT INTO fingerprint_sources (
            fp_id, source_id, source_url, source_priority, status, first_seen, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(fp_id, source_id) DO UPDATE SET
            source_url = CASE WHEN excluded.source_url != '' THEN excluded.source_url ELSE fingerprint_sources.source_url END,
            source_priority = excluded.source_priority,
            status = excluded.status,
            last_seen = excluded.last_seen
        """,
        (fp_id, source_id, source_url, int(source_priority), status, ts, ts),
    )

    old_log_sources = json.loads(existing["log_sources"] or "[]")
    old_attack = json.loads(existing["mitre_attack"] or "[]")
    old_atlas = json.loads(existing["mitre_atlas"] or "[]")
    old_extra = json.loads(existing["extra_json"] or "{}")

    merged_log_sources = list(dict.fromkeys(old_log_sources + log_sources))
    merged_attack = list(dict.fromkeys(old_attack + mitre_attack))
    merged_atlas = list(dict.fromkeys(old_atlas + mitre_atlas))

    existing_prio = int(existing["source_priority"] or 0)
    is_same_source = existing["source_id"] == source_id
    can_override = is_same_source or int(source_priority) > existing_prio

    if can_override:
        new_entity = entity_name
        new_match_mode = match_mode
        new_intent = intent_tier
        new_conf = confidence
        new_fp_risk = fp_risk
        new_soc = soc_action
        new_desc = description or existing["description"]
        new_guard = noise_guard or existing["noise_guard"]
        new_url = source_url or existing["source_url"]
        new_src_id = source_id
        new_src_prio = int(source_priority)
        new_extra = {**old_extra, **extra_raw} if extra_raw else old_extra
    else:
        # Preserve higher-priority curated metadata while still merging additive enrichments
        new_entity = existing["entity_name"]
        new_match_mode = existing["match_mode"]
        new_intent = existing["intent_tier"]
        new_conf = existing["confidence"]
        new_fp_risk = existing["fp_risk"]
        new_soc = existing["soc_action"]
        new_desc = existing["description"] or description
        new_guard = existing["noise_guard"] or noise_guard
        new_url = existing["source_url"] or source_url
        new_src_id = existing["source_id"]
        new_src_prio = existing_prio
        new_extra = {**extra_raw, **old_extra} if extra_raw else old_extra

    # Reactivate if previously deprecated and now reported ACTIVE by any source
    new_status = "ACTIVE" if (status == "ACTIVE" and existing["status"] == "DEPRECATED") else (
        status if can_override else existing["status"]
    )

    old_snap = {
        "entity_name": existing["entity_name"],
        "match_mode": existing["match_mode"],
        "log_sources": old_log_sources,
        "intent_tier": existing["intent_tier"],
        "confidence": existing["confidence"],
        "fp_risk": existing["fp_risk"],
        "mitre_attack": old_attack,
        "mitre_atlas": old_atlas,
        "soc_action": existing["soc_action"],
        "description": existing["description"],
        "noise_guard": existing["noise_guard"],
        "source_id": existing["source_id"],
        "source_url": existing["source_url"],
        "status": existing["status"],
        "extra": old_extra,
    }
    new_snap = {
        "entity_name": new_entity,
        "match_mode": new_match_mode,
        "log_sources": merged_log_sources,
        "intent_tier": new_intent,
        "confidence": new_conf,
        "fp_risk": new_fp_risk,
        "mitre_attack": merged_attack,
        "mitre_atlas": merged_atlas,
        "soc_action": new_soc,
        "description": new_desc,
        "noise_guard": new_guard,
        "source_id": new_src_id,
        "source_url": new_url,
        "status": new_status,
        "extra": new_extra,
    }
    diff = _compute_diff(old_snap, new_snap, tuple(old_snap.keys()))

    if diff:
        conn.execute(
            """
            UPDATE fingerprints SET
                entity_name = ?, match_mode = ?, log_sources = ?, intent_tier = ?,
                confidence = ?, fp_risk = ?, mitre_attack = ?, mitre_atlas = ?,
                soc_action = ?, description = ?, noise_guard = ?, source_id = ?,
                source_url = ?, source_priority = ?, extra_json = ?, status = ?,
                last_verified = ?, updated_at = ?
            WHERE fp_id = ?
            """,
            (
                new_entity, new_match_mode, json.dumps(merged_log_sources, ensure_ascii=False),
                new_intent, new_conf, new_fp_risk,
                json.dumps(merged_attack, ensure_ascii=False), json.dumps(merged_atlas, ensure_ascii=False),
                new_soc, new_desc, new_guard, new_src_id, new_url, new_src_prio,
                json.dumps(new_extra, ensure_ascii=False, sort_keys=True),
                new_status, ts, ts, fp_id,
            ),
        )
        if run_id is not None:
            _record_change(conn, run_id, batch_id, fp_id, "updated", new_entity, category, feature_type, pattern, diff, ts)
        return "updated", fp_id

    if verified_online:
        conn.execute("UPDATE fingerprints SET last_verified = ? WHERE fp_id = ?", (ts, fp_id))
    return "unchanged", fp_id


def count_active_for_source(conn: sqlite3.Connection, source_id: str) -> int:
    row = conn.execute(
        "SELECT COUNT(*) AS cnt FROM fingerprint_sources WHERE source_id = ? AND status = 'ACTIVE'",
        (source_id,),
    ).fetchone()
    return int(row["cnt"] if row else 0)


def deprecate_missing_for_source(
    conn: sqlite3.Connection,
    source_id: str,
    seen_fp_ids: set[str],
    *,
    run_id: int | None = None,
    batch_id: str = "",
) -> int:
    """Mark absent links from a full-snapshot source as DEPRECATED.

    A fingerprint is only globally DEPRECATED when zero active sources still reference it.
    """
    rows = conn.execute(
        """
        SELECT fs.fp_id, f.entity_name, f.category, f.feature_type, f.pattern, f.source_id AS primary_source_id, f.status AS fp_status
        FROM fingerprint_sources fs
        JOIN fingerprints f ON f.fp_id = fs.fp_id
        WHERE fs.source_id = ? AND fs.status = 'ACTIVE'
        """,
        (source_id,),
    ).fetchall()
    ts = now_iso()
    deprecated_fps = 0
    for r in rows:
        if r["fp_id"] in seen_fp_ids:
            continue
        conn.execute(
            "UPDATE fingerprint_sources SET status = 'DEPRECATED' WHERE fp_id = ? AND source_id = ?",
            (r["fp_id"], source_id),
        )
        remaining = conn.execute(
            """
            SELECT source_id, source_url, source_priority
            FROM fingerprint_sources
            WHERE fp_id = ? AND status = 'ACTIVE'
            ORDER BY source_priority DESC, source_id ASC
            LIMIT 1
            """,
            (r["fp_id"],),
        ).fetchone()
        if remaining is None:
            if r["fp_status"] == "ACTIVE":
                conn.execute(
                    "UPDATE fingerprints SET status = 'DEPRECATED', updated_at = ? WHERE fp_id = ?",
                    (ts, r["fp_id"]),
                )
                if run_id is not None:
                    _record_change(
                        conn, run_id, batch_id, r["fp_id"], "deprecated",
                        r["entity_name"], r["category"], r["feature_type"], r["pattern"],
                        {"status": {"old": "ACTIVE", "new": "DEPRECATED"}, "removed_source": source_id},
                        ts,
                    )
                deprecated_fps += 1
        elif r["primary_source_id"] == source_id:
            # Transfer primary ownership to next highest-priority active source
            conn.execute(
                "UPDATE fingerprints SET source_id = ?, source_url = ?, source_priority = ?, updated_at = ? WHERE fp_id = ?",
                (remaining["source_id"], remaining["source_url"], remaining["source_priority"], ts, r["fp_id"]),
            )
    return deprecated_fps


def get_sources_map(conn: sqlite3.Connection) -> dict[str, list[dict]]:
    """Return active provenance sources keyed by fp_id."""
    out: dict[str, list[dict]] = {}
    rows = conn.execute(
        """
        SELECT fp_id, source_id, source_url, source_priority, last_seen
        FROM fingerprint_sources
        WHERE status = 'ACTIVE'
        ORDER BY source_priority DESC, source_id ASC
        """
    ).fetchall()
    for r in rows:
        out.setdefault(r["fp_id"], []).append({
            "source_id": r["source_id"],
            "source_url": r["source_url"],
            "priority": r["source_priority"],
            "last_seen": r["last_seen"],
        })
    return out


def upsert_log_recipe(conn: sqlite3.Connection, recipe: dict) -> str:
    recipe_id = str(recipe.get("recipe_id") or "").strip().upper()
    title = str(recipe.get("title") or "").strip()
    log_source = _norm_enum(recipe.get("log_source"), VALID_LOG_SOURCES, "PROXY_DNS")
    behavior_hint = str(recipe.get("behavior_hint") or "").strip()
    if not recipe_id or not title or not behavior_hint:
        return "skipped"

    target_categories = _norm_list(recipe.get("target_categories"), upper=True, allowed=VALID_CATEGORIES)
    static_fields = _norm_list(recipe.get("static_fields"))
    spl_template = str(recipe.get("spl_template") or "").strip()
    kql_template = str(recipe.get("kql_template") or "").strip()
    graylog_template = str(recipe.get("graylog_template") or "").strip()
    sigma_hint = str(recipe.get("sigma_hint") or "").strip()
    tc_json = json.dumps(target_categories, ensure_ascii=False)
    sf_json = json.dumps(static_fields, ensure_ascii=False)
    ts = now_iso()

    existing = conn.execute("SELECT * FROM log_recipes WHERE recipe_id = ?", (recipe_id,)).fetchone()
    if existing is None:
        conn.execute(
            """
            INSERT INTO log_recipes (
                recipe_id, title, target_categories, log_source, static_fields,
                behavior_hint, spl_template, kql_template, graylog_template, sigma_hint, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (recipe_id, title, tc_json, log_source, sf_json, behavior_hint, spl_template, kql_template, graylog_template, sigma_hint, ts),
        )
        return "added"

    old_tuple = (
        existing["title"], existing["target_categories"], existing["log_source"],
        existing["static_fields"], existing["behavior_hint"],
        existing["spl_template"], existing["kql_template"], existing["graylog_template"], existing["sigma_hint"],
    )
    new_tuple = (title, tc_json, log_source, sf_json, behavior_hint, spl_template, kql_template, graylog_template, sigma_hint)
    if old_tuple == new_tuple:
        return "unchanged"

    conn.execute(
        """
        UPDATE log_recipes SET
            title = ?, target_categories = ?, log_source = ?, static_fields = ?,
            behavior_hint = ?, spl_template = ?, kql_template = ?, graylog_template = ?, sigma_hint = ?, updated_at = ?
        WHERE recipe_id = ?
        """,
        (title, tc_json, log_source, sf_json, behavior_hint, spl_template, kql_template, graylog_template, sigma_hint, ts, recipe_id),
    )
    return "updated"


def start_fetch_run(conn: sqlite3.Connection, source_id: str, *, batch_id: str = "") -> int:
    cur = conn.execute(
        "INSERT INTO fetch_runs (batch_id, run_at, source_id, status) VALUES (?, ?, ?, 'RUNNING')",
        (batch_id, now_iso(), source_id),
    )
    return int(cur.lastrowid)


def finish_fetch_run(
    conn: sqlite3.Connection,
    run_id: int,
    *,
    fetched: int,
    added: int,
    updated: int,
    deprecated: int,
    status: str = "OK",
    notes: str = "",
) -> None:
    conn.execute(
        """
        UPDATE fetch_runs SET
            fetched_count = ?, added_count = ?, updated_count = ?,
            deprecated_count = ?, status = ?, notes = ?
        WHERE id = ?
        """,
        (fetched, added, updated, deprecated, status, notes, run_id),
    )


def _record_change(
    conn: sqlite3.Connection,
    run_id: int,
    batch_id: str,
    fp_id: str,
    change_type: str,
    entity_name: str,
    category: str,
    feature_type: str,
    pattern: str,
    diff: dict,
    changed_at: str,
) -> None:
    conn.execute(
        """
        INSERT INTO fingerprint_changes (
            run_id, batch_id, fp_id, change_type, entity_name, category, feature_type, pattern, diff_json, changed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (run_id, batch_id, fp_id, change_type, entity_name, category, feature_type, pattern, json.dumps(diff, ensure_ascii=False), changed_at),
    )


def load_sources_config(path: Path | str | None = None) -> dict:
    cfg_path = Path(path) if path else SOURCES_PATH
    with open(cfg_path, "r", encoding="utf-8") as fh:
        return json.load(fh)


if __name__ == "__main__":
    c = get_conn()
    c.close()
    print(f"Initialized ai-attack-tracker database at {DB_PATH}")
