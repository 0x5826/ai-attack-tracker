#!/usr/bin/env python3
"""Unit and integration tests for ai-attack-tracker (pure Python 3 stdlib, temp DB only)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import db  # noqa: E402
import deploy_cloudflare  # noqa: E402
import discover_frameworks  # noqa: E402
import export_feeds  # noqa: E402
import fetch_sources  # noqa: E402
import publish_daily_data  # noqa: E402
import sigfeed_cli  # noqa: E402
import update_framework_stars  # noqa: E402


class TestSigfeedCore(unittest.TestCase):
    def test_cross_source_priority_and_provenance_deprecation(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "sigfeed.db"
            conn = db.get_conn(db_path)

            run1 = db.start_fetch_run(conn, "seed-curated-baseline", batch_id="b1")
            act1, id1 = db.upsert_fingerprint(
                conn,
                {
                    "entity_name": "GPTBot",
                    "category": "AI_BOT_AGENT",
                    "feature_type": "USER_AGENT",
                    "match_mode": "contains",
                    "pattern": "GPTBot",
                    "log_sources": ["WAF_ACCESS"],
                    "intent_tier": "NEUTRAL_INFRA",
                    "confidence": "HIGH",
                    "soc_action": "ENRICH",
                    "description": "Curated GPTBot description",
                },
                source_id="seed-curated-baseline",
                source_priority=100,
                run_id=run1,
                batch_id="b1",
            )
            self.assertEqual(act1, "added")

            # Lower-priority community source reports same pattern -> must NOT clobber curated metadata
            run2 = db.start_fetch_run(conn, "ai-robots-txt", batch_id="b1")
            act2, id2 = db.upsert_fingerprint(
                conn,
                {
                    "entity_name": "GPTBot (OpenAI)",
                    "category": "AI_BOT_AGENT",
                    "feature_type": "USER_AGENT",
                    "match_mode": "contains",
                    "pattern": "GPTBot",
                    "log_sources": ["WAF_ACCESS"],
                    "intent_tier": "DUAL_USE",
                    "confidence": "LOW",
                    "soc_action": "HUNT",
                    "description": "Community description should not override curated",
                },
                source_id="ai-robots-txt",
                source_priority=80,
                run_id=run2,
                batch_id="b1",
            )
            self.assertEqual(id1, id2)
            self.assertEqual(act2, "unchanged")
            row = conn.execute("SELECT entity_name, description, source_id FROM fingerprints WHERE fp_id = ?", (id1,)).fetchone()
            self.assertEqual(row["entity_name"], "GPTBot")
            self.assertEqual(row["description"], "Curated GPTBot description")
            self.assertEqual(row["source_id"], "seed-curated-baseline")

            # Deprecating primary source transfers ownership to remaining active source instead of global DEPRECATED
            run3 = db.start_fetch_run(conn, "seed-curated-baseline", batch_id="b2")
            dep1 = db.deprecate_missing_for_source(conn, "seed-curated-baseline", set(), run_id=run3, batch_id="b2")
            self.assertEqual(dep1, 0)
            row_after = conn.execute("SELECT status, source_id FROM fingerprints WHERE fp_id = ?", (id1,)).fetchone()
            self.assertEqual(row_after["status"], "ACTIVE")
            self.assertEqual(row_after["source_id"], "ai-robots-txt")

            # Deprecating last active source globally deprecates the fingerprint
            run4 = db.start_fetch_run(conn, "ai-robots-txt", batch_id="b3")
            dep2 = db.deprecate_missing_for_source(conn, "ai-robots-txt", set(), run_id=run4, batch_id="b3")
            conn.commit()
            conn.close()
            self.assertEqual(dep2, 1)

    def test_deprecate_circuit_breaker_guards_truncated_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "sigfeed.db"
            conn = db.get_conn(db_path)

            seed_file = Path(td) / "seed.json"
            fps = [
                {
                    "entity_name": f"Bot{i}",
                    "category": "AI_BOT_AGENT",
                    "feature_type": "USER_AGENT",
                    "match_mode": "contains",
                    "pattern": f"TestBot{i}",
                    "log_sources": ["WAF_ACCESS"],
                }
                for i in range(12)
            ]
            seed_file.write_text(json.dumps({"fingerprints": fps}), encoding="utf-8")
            scfg = {"id": "snap-src", "type": "seed_file", "path": str(seed_file), "priority": 80, "full_snapshot": True, "min_keep_ratio": 0.5}
            fetch_sources.ingest_source(conn, scfg, batch_id="b1")
            conn.commit()

            # Simulate truncated upstream returning only 1 entry
            seed_file.write_text(json.dumps({"fingerprints": fps[:1]}), encoding="utf-8")
            res = fetch_sources.ingest_source(conn, scfg, batch_id="b2")
            conn.commit()
            self.assertEqual(res["deprecated"], 0)
            self.assertIn("deprecate_skipped", res["notes"])
            active_cnt = conn.execute("SELECT COUNT(*) FROM fingerprints WHERE status = 'ACTIVE'").fetchone()[0]
            conn.close()
            self.assertEqual(active_cnt, 12)

    def test_all_new_parsers(self):
        # ai.robots.txt skips metadata keys starting with "_"
        robots_payload = json.dumps({
            "__usage_ai-training": {"operator": "Not applicable.", "function": "meta"},
            "GPTBot": {"operator": "OpenAI", "function": "AI Data Scraper", "description": "Training crawler."},
            "PerplexityBot": {"operator": "Perplexity", "function": "AI Search Crawler"},
            "ab": {"operator": "TooShort"},
        }).encode("utf-8")
        parsed_bots = fetch_sources.parse_ai_robots_json(robots_payload, {"url": "https://example.test/robots.json"})
        self.assertEqual({b["pattern"] for b in parsed_bots}, {"GPTBot", "PerplexityBot"})

        # bot_ip_json
        ip_payload = json.dumps({
            "creationTime": "2026-12-01T00:00:00Z",
            "prefixes": [
                {"ipv4Prefix": "132.196.86.0/24"},
                {"ipv6Prefix": "2001:db8::/32"},
                {"ipv4Prefix": "invalid-cidr"},
            ],
        }).encode("utf-8")
        parsed_ips = fetch_sources.parse_bot_ip_json(
            ip_payload, bot_name="GPTBot", operator="OpenAI", role="training_crawler", source_url="https://example.test/gptbot.json"
        )
        self.assertEqual(len(parsed_ips), 2)
        self.assertTrue(all(x["feature_type"] == "IP_CIDR" for x in parsed_ips))

        # nullgen_vendors_json
        ng_payload = json.dumps({
            "vendors": [
                {"id": "openai", "name": "OpenAI", "mainDomain": "openai.com", "hosts": ["api.openai.com", "chatgpt.com"]},
            ]
        }).encode("utf-8")
        parsed_ng = fetch_sources.parse_nullgen_vendors_json(ng_payload, {"url": "https://example.test/vendors.json"})
        self.assertEqual({x["pattern"] for x in parsed_ng}, {"api.openai.com", "chatgpt.com", "openai.com"})

        # v2fly_domain_list with 1-level include resolution
        v2_root = b"include:openai\ninclude:envato\n# Cohere\ncohere.ai\nregexp:.*\\.bad$\n"
        v2_inc = b"api.openai.com\nfull:chat.openai.com\n"
        parsed_v2 = fetch_sources.parse_v2fly_domain_list(
            v2_root,
            {
                "id": "v2fly-ai-global",
                "base_raw_url": "https://example.test/data/",
                "resolve_includes": True,
                "skip_includes": ["envato"],
            },
            include_fetcher=lambda url: v2_inc if url.endswith("/openai") else b"",
        )
        self.assertEqual({x["pattern"] for x in parsed_v2}, {"cohere.ai", "api.openai.com", "chat.openai.com"})

        # sigma YAML metadata parser
        yml = """
title: Agent API Endpoint Redirection
id: 9e338173-4519-5c00-9fb6-d72b3cb0fd6f
status: experimental
level: high
description: |
  Detects agent runtime configuration redirecting model API traffic.
references:
  - https://example.test/advisory
tags:
  - attack.exfiltration
  - attack.t1041
"""
        meta = fetch_sources.parse_sigma_yaml_metadata(
            yml, rule_url="https://example.test/rule.yml", rel_path="rules/ai_agent/test.yml", source_cfg={}
        )
        self.assertIsNotNone(meta)
        self.assertEqual(meta["feature_type"], "SIGMA_REF")
        self.assertEqual(meta["soc_action"], "ALERT")
        self.assertEqual(meta["mitre_attack"], ["T1041"])

        # ThreatDefence IOC CSV parser (with expired review_by filtering)
        td_csv = (
            "type,value,confidence,context,actor,source,source_url,reported,review_by,framework\n"
            "user_agent,artex-pentest/1.0,high,Datadog intrusion UA,ARTEX,Datadog,https://example.test/dd,2026-11-09,,artex\n"
            "ipv4,203.0.113.10,high,Active scanner IP,ARTEX,GTIG,https://example.test/g,2026-11-09,2027-01-01,artex\n"
            "ipv4,203.0.113.99,high,Expired IP,ARTEX,GTIG,https://example.test/g,2026-01-01,2026-02-01,artex\n"
            "sha256,aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,high,Malware hash,Test,Lab,https://example.test/h,2026-11-09,,clpz\n"
        ).encode("utf-8")
        td_items = fetch_sources.parse_threatdefence_ioc_csv(td_csv, {"url": "https://example.test/td"}, today="2026-12-29")
        self.assertEqual(len(td_items), 3)
        self.assertEqual({x["feature_type"] for x in td_items}, {"USER_AGENT", "IP_ADDR", "FILE_HASH"})

        # Verify exclude_ioc_types drops hash IOCs for traffic-detection feeds
        td_no_hash = fetch_sources.parse_threatdefence_ioc_csv(
            td_csv,
            {"url": "https://example.test/td", "exclude_ioc_types": ["sha256", "md5", "sha1"]},
            today="2026-12-29",
        )
        self.assertEqual(len(td_no_hash), 2)
        self.assertNotIn("FILE_HASH", {x["feature_type"] for x in td_no_hash})

        # Stop-Artex-Against IOC CSV parser (including vet-then-block / monitor / short-pattern guard)
        sa_csv = (
            "type,value,confidence,action,context,source,source_url,reported\n"
            "user_agent,ARTEX-worker/1.0,high,block,Worker UA,GTIG,https://example.test/sa,2026-10-31\n"
            "ipv4,198.51.100.10,medium,vet-then-block,Review before block,Unit42,https://example.test/u42,2026-11-02\n"
            "domain,watch.example.test,low,monitor,Monitor only,Unit42,https://example.test/u42,2026-11-02\n"
        ).encode("utf-8")
        sa_items = fetch_sources.parse_stop_artex_ioc_csv(sa_csv, {"url": "https://example.test/sa"})
        self.assertEqual(sa_items[0]["soc_action"], "BLOCK_CANDIDATE")
        self.assertEqual(sa_items[0]["intent_tier"], "MALICIOUS")
        self.assertEqual(sa_items[1]["soc_action"], "ALERT")
        self.assertEqual(sa_items[2]["soc_action"], "ENRICH")

        # High-FP short patterns & favicon hashes must be downgraded conservatively
        fp_csv = (
            "type,value,confidence,context,actor,source,source_url,reported,review_by,framework\n"
            "user_agent,cyber,high,Short UA,X,Lab,https://example.test/x,2026-11-09,,cyber-harness\n"
            "string,ZQ,high,Very short string,X,Lab,https://example.test/x,2026-11-09,,hermes\n"
            "favicon_mmh3,-576220750,high,Favicon hash,X,Lab,https://example.test/x,2026-11-09,,artex\n"
            "port,8787,high,Bare port,X,Lab,https://example.test/x,2026-11-09,,artex\n"
        ).encode("utf-8")
        fp_items = {x["pattern"]: x for x in fetch_sources.parse_threatdefence_ioc_csv(fp_csv, {"url": "https://example.test/fp"}, today="2026-12-29")}
        self.assertEqual(fp_items["cyber"]["soc_action"], "HUNT")
        self.assertEqual(fp_items["cyber"]["extra"]["downgraded_reason"], "short_ua")
        self.assertEqual(fp_items["ZQ"]["soc_action"], "ENRICH")
        self.assertEqual(fp_items["ZQ"]["extra"]["downgraded_reason"], "short_string")
        self.assertEqual(fp_items["-576220750"]["soc_action"], "ENRICH")
        self.assertEqual(fp_items["-576220750"]["extra"]["downgraded_reason"], "favicon_hash")
        self.assertEqual(fp_items["8787"]["soc_action"], "ENRICH")
        self.assertEqual(fp_items["8787"]["extra"]["downgraded_reason"], "bare_port")

        # ThreatDefence WAF signatures YAML parser (opt-in must NOT become BLOCK_CANDIDATE)
        waf_yml = (
            "as_of: \"2026-11-23\"\n"
            "groups:\n"
            "  - id: framework-user-agents\n"
            "    title: Agentic framework user agents\n"
            "    tier: block\n"
            "    frameworks: [artex, hexstrike]\n"
            "    suricata: [3800001]\n"
            "    matchers:\n"
            "      - field: user_agent\n"
            "        op: contains\n"
            "        nocase: true\n"
            "        boundary: true\n"
            "        values:\n"
            "          - artex-readonly/\n"
            "          - hexstrike-http-framework/\n"
            "  - id: wsus-from-internet\n"
            "    title: WSUS exposed\n"
            "    tier: opt-in\n"
            "    matchers:\n"
            "      - field: uri\n"
            "        op: contains\n"
            "        nocase: true\n"
            "        values:\n"
            "          - /apiremoting30/webservice.asmx\n"
        ).encode("utf-8")
        waf_items = fetch_sources.parse_threatdefence_waf_yaml(waf_yml, {"url": "https://example.test/waf.yaml"})
        self.assertEqual(len(waf_items), 3)
        by_pat = {x["pattern"]: x for x in waf_items}
        self.assertEqual(by_pat["artex-readonly/"]["soc_action"], "BLOCK_CANDIDATE")
        self.assertTrue(by_pat["artex-readonly/"]["extra"]["boundary"])
        self.assertEqual(by_pat["/apiremoting30/webservice.asmx"]["soc_action"], "ALERT")
        self.assertEqual(by_pat["/apiremoting30/webservice.asmx"]["extra"]["downgraded_reason"], "waf_opt_in")

        # Source-level strict quality gates (min_confidence, allow_medium_ip_reporters, drop_downgraded, exclude_tiers)
        strict_waf = fetch_sources.parse_threatdefence_waf_yaml(
            waf_yml,
            {"url": "https://example.test/waf.yaml", "exclude_tiers": ["log", "opt-in"], "drop_downgraded": True},
        )
        self.assertEqual(len(strict_waf), 2)
        self.assertNotIn("/apiremoting30/webservice.asmx", {x["pattern"] for x in strict_waf})

        strict_ioc_csv = (
            "type,value,confidence,context,actor,source,source_url,reported,review_by,framework\n"
            "user_agent,artex-pentest/1.0,high,High UA,ARTEX,Datadog,https://example.test/1,2026-11-09,,artex\n"
            "user_agent,cyber,high,Short UA downgraded,X,Lab,https://example.test/2,2026-11-09,,cyber-harness\n"
            "user_agent,noisy-med-ua/1.0,medium,Medium UA dropped,X,Lab,https://example.test/3,2026-11-09,,artex\n"
            "ipv4,203.0.113.11,medium,FBI reported exit IP,ARTEX,FBI PSA I-120526-PSA,https://example.test/4,2026-11-09,,artex\n"
            "ipv4,203.0.113.12,medium,Unvetted medium IP,ARTEX,RandomBlog,https://example.test/5,2026-11-09,,artex\n"
        ).encode("utf-8")
        strict_iocs = fetch_sources.parse_threatdefence_ioc_csv(
            strict_ioc_csv,
            {
                "url": "https://example.test/td",
                "min_confidence": "HIGH",
                "exclude_intent_tiers": ["DUAL_USE"],
                "drop_downgraded": True,
                "allow_medium_ip_reporters": ["FBI PSA"],
            },
            today="2026-12-29",
        )
        self.assertEqual({x["pattern"] for x in strict_iocs}, {"artex-pentest/1.0", "203.0.113.11"})
        self.assertTrue(all(x["intent_tier"] == "MALICIOUS" for x in strict_iocs))
        self.assertFalse(
            fetch_sources._passes_source_quality(
                {"intent_tier": "DUAL_USE", "confidence": "HIGH", "extra": {}},
                {"exclude_intent_tiers": ["DUAL_USE"]},
            )
        )

        # github_repo_search isolated as REPO_LEAD / CANDIDATE
        gh_payload = json.dumps({
            "items": [
                {
                    "full_name": "0x4m4/hexstrike-ai",
                    "name": "hexstrike-ai",
                    "html_url": "https://example.test/0x4m4/hexstrike-ai",
                    "description": "MCP pentest server",
                    "stargazers_count": 1000,
                }
            ]
        }).encode("utf-8")
        leads = fetch_sources.parse_github_repo_search(gh_payload, {"query": "pentest mcp"})
        self.assertEqual(leads[0]["feature_type"], "REPO_LEAD")
        self.assertEqual(leads[0]["intent_tier"], "CANDIDATE")

    def test_offline_fetch_strict_export_sigma_and_batch_changelog(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            db_path = tmp / "sigfeed.db"
            out_dir = tmp / "dist_feeds"

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = fetch_sources.main(["--offline", "--strict", "--db", str(db_path)])
            self.assertEqual(rc, 0)
            fetch_out = json.loads(buf.getvalue())
            self.assertEqual(fetch_out["errors"], 0)
            batch_id = fetch_out["batch_id"]

            # Add a second source record in the same batch_id to verify changelog aggregation
            conn = db.get_conn(db_path)
            r_id = db.start_fetch_run(conn, "github-ai-pentest-llm", batch_id=batch_id)
            db.upsert_fingerprint(
                conn,
                {
                    "entity_name": "sec/demo-agent",
                    "category": "AI_ATTACK_CANDIDATE",
                    "feature_type": "REPO_LEAD",
                    "match_mode": "reference",
                    "pattern": "sec/demo-agent",
                    "log_sources": ["SIEM_RULE"],
                    "intent_tier": "CANDIDATE",
                },
                source_id="github-ai-pentest-llm",
                source_priority=40,
                run_id=r_id,
                batch_id=batch_id,
            )
            db.finish_fetch_run(conn, r_id, fetched=1, added=1, updated=0, deprecated=0, status="OK")
            conn.commit()
            conn.close()

            manifest = export_feeds.export_all(db_path=db_path, out_dir=out_dir)
            self.assertGreaterEqual(manifest["active_fingerprints"], 5)
            self.assertGreaterEqual(manifest["attack_fingerprints"], 2)
            self.assertGreaterEqual(manifest["log_recipes"], 3)
            self.assertTrue(manifest["source_health"])
            exported_recipes = json.loads((out_dir / "log_check_recipes.json").read_text(encoding="utf-8"))["recipes"]
            self.assertTrue(all(r.get("graylog_template") for r in exported_recipes))

            # Verify manifest checksums
            for fmeta in manifest["files"]:
                fpath = out_dir / fmeta["file"]
                self.assertTrue(fpath.is_file(), f"Missing exported file: {fmeta['file']}")
                actual_sha = hashlib.sha256(fpath.read_bytes()).hexdigest()
                self.assertEqual(actual_sha, fmeta["sha256"])

            # Verify CSV uses LF line endings and strict partitioning
            waf_raw = (out_dir / "waf_ai_agents.csv").read_bytes()
            self.assertNotIn(b"\r\n", waf_raw)
            waf_rows = list(csv.DictReader(io.StringIO(waf_raw.decode("utf-8"))))
            self.assertTrue(waf_rows)
            self.assertTrue(all(r["feature_type"] == "USER_AGENT" for r in waf_rows))

            edr_rows = list(csv.DictReader((out_dir / "edr_ai_tools.csv").read_text(encoding="utf-8").splitlines()))
            self.assertTrue(all(r["feature_type"] in ("PROCESS_NAME", "CLI_PATTERN", "FILE_ARTIFACT") for r in edr_rows))
            self.assertFalse(any(r["pattern"] == "sec/demo-agent" for r in edr_rows))

            lead_rows = list(csv.DictReader((out_dir / "candidate_leads.csv").read_text(encoding="utf-8").splitlines()))
            self.assertTrue(any(r["pattern"] == "sec/demo-agent" for r in lead_rows))

            # Verify no stale host/dual-use Sigma files remain in offline seed export
            self.assertFalse((out_dir / "sigma" / "edr_ai_tools_and_local_llm.yml").exists())
            self.assertFalse((out_dir / "sigma" / "proxy_unmanaged_llm_api.yml").exists())

            # Verify changelog still selects latest multi-source batch even after a later single-source rerun
            conn = db.get_conn(db_path)
            r_solo = db.start_fetch_run(conn, "seed-curated-baseline", batch_id="solo-later")
            db.finish_fetch_run(conn, r_solo, fetched=1, added=0, updated=0, deprecated=0, status="OK")
            conn.commit()
            conn.close()
            export_feeds.export_all(db_path=db_path, out_dir=out_dir)

            changelog = json.loads((out_dir / "changelog_latest.json").read_text(encoding="utf-8"))
            self.assertEqual(changelog["batch_id"], batch_id)
            self.assertEqual(len(changelog["runs"]), 2)
            self.assertTrue(changelog.get("recent_changes"))
            self.assertTrue(any(x["pattern"] == "sec/demo-agent" for x in changelog["added"]))
            self.assertTrue(any(x["pattern"] == "/api/v1/validate/code" for x in changelog["added"]))

            # Verify new CLI subcommands
            buf_src = io.StringIO()
            with redirect_stdout(buf_src):
                self.assertEqual(sigfeed_cli.main(["--db", str(db_path), "sources"]), 0)
            self.assertIn("seed-curated-baseline", buf_src.getvalue())

            buf_chg = io.StringIO()
            with redirect_stdout(buf_chg):
                self.assertEqual(sigfeed_cli.main(["--db", str(db_path), "changes", "--limit", "5"]), 0)
            self.assertIn("ADDED", buf_chg.getvalue())

            buf_qa = io.StringIO()
            with redirect_stdout(buf_qa):
                self.assertEqual(sigfeed_cli.main(["--db", str(db_path), "qa", "--feeds-dir", str(out_dir)]), 0)
            qa_out = json.loads(buf_qa.getvalue())
            self.assertEqual(qa_out["status"], "OK")

    def test_publish_whitelist_and_cloudflare_staging(self):
        self.assertTrue(publish_daily_data.is_allowed_data_path("data/sigfeed.db"))
        self.assertTrue(publish_daily_data.is_allowed_data_path("dashboard/index_standalone.html"))
        self.assertTrue(publish_daily_data.is_allowed_data_path("dashboard/feeds/manifest.json"))
        self.assertTrue(publish_daily_data.is_allowed_data_path("dashboard/feeds/sigma/edr_ai_tools_and_local_llm.yml"))
        self.assertTrue(publish_daily_data.is_allowed_data_path("reports/2026-12-29.md"))
        self.assertFalse(publish_daily_data.is_allowed_data_path("outbox/telegram_msg.txt"))

        # Must block code/config/secrets/traversal
        self.assertFalse(publish_daily_data.is_allowed_data_path("scripts/fetch_sources.py"))
        self.assertFalse(publish_daily_data.is_allowed_data_path("config/sources.json"))
        self.assertFalse(publish_daily_data.is_allowed_data_path(".env"))
        self.assertFalse(publish_daily_data.is_allowed_data_path("../data/sigfeed.db"))

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            html_file = tmp / "index_standalone.html"
            html_file.write_text("<html>ok</html>", encoding="utf-8")
            feeds_dir = tmp / "feeds"
            feeds_dir.mkdir()
            (feeds_dir / "manifest.json").write_text('{"ok":true}', encoding="utf-8")

            stage = tmp / "stage"
            deploy_cloudflare.stage_prebuilt_output(
                stage,
                html_path=html_file,
                feeds_dir=feeds_dir,
                project_name="ai-attack-tracker",
                domain="ai-attack-tracker.seckv.com",
                compatibility_date="2026-12-15",
            )
            assets = stage / ".cloudflare" / "output" / "v0" / "workers" / "default" / "assets"
            self.assertTrue((assets / "index.html").is_file())
            self.assertTrue((assets / "feeds" / "manifest.json").is_file())
            self.assertTrue((assets / "_headers").is_file())
            wcfg = json.loads((stage / ".cloudflare" / "output" / "v0" / "workers" / "default" / "worker.config.json").read_text())
            self.assertEqual(wcfg["name"], "ai-attack-tracker")
            self.assertEqual(wcfg["domains"], ["ai-attack-tracker.seckv.com"])

    def test_discover_frameworks_source_scanner(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "demo-pentest"
            (repo / "src").mkdir(parents=True)
            (repo / "src" / "client.py").write_text(
                'HEADERS = {"User-Agent": "DemoPentest-Agent/1.0", "X-DemoPentest-Trace": "1", "X-Forwarded-For": "1.1.1.1"}\n'
                'BROWSER = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0)"}\n',
                encoding="utf-8",
            )
            (repo / "src" / "client_test.py").write_text(
                'HEADERS = {"User-Agent": "IgnoredTestAgent/1.0"}\n',
                encoding="utf-8",
            )
            hits = discover_frameworks.scan_repo_for_traffic_signals(
                repo, repo_name="demo-pentest", existing_patterns=set()
            )
            pats = {(h["feature_type"], h["pattern"]) for h in hits}
            self.assertEqual(
                pats,
                {
                    ("USER_AGENT", "DemoPentest-Agent/1.0"),
                    ("HTTP_HEADER", "X-DemoPentest-Trace"),
                },
            )

    def test_update_framework_stars_helpers(self):
        self.assertEqual(
            update_framework_stars.extract_github_repo("https://github.com/usestrix/strix"),
            "usestrix/strix",
        )
        self.assertEqual(
            update_framework_stars.extract_github_repo("https://github.com/owner/repo.git"),
            "owner/repo",
        )
        self.assertEqual(
            update_framework_stars.extract_github_repo("https://github.com/owner/repo/blob/main/foo.py#L1"),
            "owner/repo",
        )
        self.assertIsNone(update_framework_stars.extract_github_repo("https://gambit.security/blog/x"))
        self.assertIsNone(update_framework_stars.extract_github_repo("http://github.com/owner/repo"))

        now = update_framework_stars.datetime.now(update_framework_stars.TZ_CN)
        recent_iso = (now - update_framework_stars.timedelta(hours=2)).isoformat(timespec="seconds")
        old_iso = (now - update_framework_stars.timedelta(hours=24)).isoformat(timespec="seconds")
        self.assertTrue(update_framework_stars._is_fresh(recent_iso, 12.0, now))
        self.assertFalse(update_framework_stars._is_fresh(old_iso, 12.0, now))

        self.assertTrue(publish_daily_data.is_allowed_data_path("config/frameworks.json"))


if __name__ == "__main__":
    unittest.main()
