"""Tests for wclib.controls, map_controls.py and compliance_checklist.py (M7)."""

import json
import re
import unittest

from helpers import PLUGIN_ROOT, TempRepo
from test_owasp import REAL_CLONES, MiniClone
from wclib import asvs
from wclib.controls import (EVIDENCE, GATED, NOT_APPLICABLE, REQUIREMENT_EVIDENCE, SIGNALS, map_controls,
                            requirements_for_finding, rules_for_requirement)
from wclib.owasp import build_catalog, parse_asvs_index, parse_top10_index
from wclib.rules import RuleBook


def tiny_catalog():
    sheet = lambda t: {"title": t, "status": "published", "url": f"https://x/{t}.html", "sections": []}  # noqa: E731
    return {
        "source": {"commit": "abc1234"},
        "sheets": {s: sheet(s) for s in ("File_Upload", "Webhook_Security", "Authentication", "Nextjs_Security")},
        "mappings": {
            "asvs5": {
                "V1": {"title": "Encoding", "sections": {"V1.2": {"title": "Injection", "sheets": []},
                                                         "V1.4": {"title": "Memory", "sheets": []}}},
                "V5": {"title": "Files", "sections": {"V5.2": {"title": "Upload", "sheets": ["File_Upload"]}}},
                "V6": {"title": "Authentication", "sections": {"V6.2": {"title": "Passwords", "sheets": ["Authentication"]}}},
                "V17": {"title": "WebRTC", "sections": {"V17.1": {"title": "TURN", "sheets": []}}},
            },
            "top10_2021": {"A04": {"title": "Insecure Design", "sheets": ["File_Upload"]},
                           "A07": {"title": "Auth Failures", "sheets": ["Authentication"]}},
        },
    }


class ParserQuirkTests(unittest.TestCase):
    def test_asvs_section_written_as_h2_stays_in_chapter(self):
        a = parse_asvs_index("## V17: WebRTC\n\n### V17.1 TURN Server\n\n## V17.2 Media\n\n## V17.3 Signaling\n")
        self.assertEqual(list(a), ["V17"])
        self.assertEqual(list(a["V17"]["sections"]), ["V17.1", "V17.2", "V17.3"])

    def test_top10_drops_next_steps(self):
        t = parse_top10_index("## [A10:2021 – SSRF](u)\n\n## [A11:2021 – Next Steps](u)\n")
        self.assertEqual(list(t), ["A10"])


class MapControlsTests(TempRepo):
    def test_signals_gate_sections_sheets_and_top10(self):
        self.write("package.json", json.dumps({"dependencies": {"next": "16.0.0", "react": "19.0.0"}}))
        self.write("src/app/upload/page.tsx", 'export default function P(){return <input type="file" name="f"/>}\n')
        self.write("src/app/api/webhooks/sanity/route.ts", "export async function POST(){}\n")
        cm = map_controls(self.dir, tiny_catalog())
        self.assertIn("web", cm.signals)
        self.assertIn("uploads", cm.signals)
        self.assertIn("webhooks", cm.signals)
        self.assertNotIn("auth", cm.signals)
        scope = {a["code"]: a["applies"] for a in cm.asvs}
        self.assertEqual(scope, {"V1.2": True, "V1.4": False, "V5.2": True, "V6.2": False, "V17.1": False})
        ids = [s["id"] for s in cm.sheets]
        self.assertIn("File_Upload", ids)
        self.assertIn("Webhook_Security", ids)
        self.assertEqual([t["code"] for t in cm.top10], ["A04"])
        self.assertIsNone(cm.container_root)

    def test_auth_and_docker(self):
        self.write("package.json", json.dumps({"dependencies": {"next": "16.0.0", "better-auth": "1.0.0"}}))
        self.write("Dockerfile", "FROM node:22-alpine\n")
        cm = map_controls(self.dir, tiny_catalog())
        self.assertIn("auth", cm.signals)
        self.assertIn("docker", cm.signals)
        self.assertTrue(next(a for a in cm.asvs if a["code"] == "V6.2")["applies"])
        self.assertTrue(cm.container_root)


class ChecklistTests(MiniClone):
    def test_status_from_evidence(self):
        self.write("app/package.json", json.dumps({"dependencies": {"next": "16.0.0"}}))
        report = {"tool": "web-standards review", "root": "app", "meta": {"domains": ["sec"]}, "findings": [
            {"rule": "sec.06", "severity": "error", "confidence": "high", "message": "cookie lacks Secure",
             "file": "src/lib/auth.ts", "line": 4},
            {"rule": "sec.19", "severity": "warn", "confidence": "medium", "message": "No HSTS", "file": "next.config.ts"},
        ]}
        ev = self.write("evidence.json", json.dumps(report))
        res = self.run_script("compliance_checklist.py", "--root", str(self.dir / "app"), "--no-run",
                              "--evidence", str(ev), "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        rows = {r["code"]: r for r in data["sections"]}
        self.assertEqual(rows["V3.3"]["status"], "not met")
        self.assertEqual(rows["V3.4"]["status"], "partial")
        self.assertIn("sec.03", rows["V3.4"]["clean_checks"])  # sec ran, sec.03 maps to V3.4, no finding
        self.assertEqual(rows["V15.1"]["status"], "not assessed")
        self.assertEqual(data["level"], 1)  # no auth signal
        md = self.run_script("compliance_checklist.py", "--root", str(self.dir / "app"), "--no-run", "--evidence", str(ev))
        self.assertIn("not an audit, certification", md.stdout)
        self.assertNotIn("| met |", md.stdout)

    def test_map_controls_script(self):
        self.write("app/package.json", json.dumps({"dependencies": {"next": "16.0.0"}}))
        res = self.run_script("map_controls.py", "--root", str(self.dir / "app"))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("## ASVS 5.0 sections", res.stdout)
        self.assertIn("V3.3", res.stdout)


DATA_ASVS_INDEX = """# ASVS Index

## V11: Cryptography

### V11.4 Hashing and Hash-based Functions

[Password Storage Cheat Sheet](cheatsheets/Password_Storage_Cheat_Sheet.md)

## V13: Configuration

### V13.2 Backend Communication Configuration

[Database Security Cheat Sheet](cheatsheets/Database_Security_Cheat_Sheet.md)
"""


class DataStandardsEvidenceTests(MiniClone):
    def setUp(self):
        super().setUp()
        self.write("clone/IndexASVS.md", DATA_ASVS_INDEX)
        self.write("clone/cheatsheets/Password_Storage_Cheat_Sheet.md", "# Password Storage Cheat Sheet\n\n## Introduction\n")
        self.write("clone/cheatsheets/Database_Security_Cheat_Sheet.md", "# Database Security Cheat Sheet\n\n## Introduction\n")
        self.write("app/package.json", json.dumps({"dependencies": {"next": "16.0.0", "drizzle-orm": "0.45.0"}}))
        self.write("app/src/db/schema.ts", "import { pgTable, integer, text } from 'drizzle-orm/pg-core';\n"
                                           "export const users = pgTable('users', { id: integer().primaryKey(), password: text('password') });\n")
        self.write("app/compose.yaml", "services:\n  app:\n    image: app:1\n    environment:\n"
                                       "      DATABASE_URL: postgres://postgres:${PW}@db:5432/app\n")

    def test_data_audit_runs_and_maps_to_asvs(self):
        res = self.run_script("compliance_checklist.py", "--root", str(self.dir / "app"), "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertIn("data-standards (static)", data["evidence"])
        rows = {r["code"]: r for r in data["sections"]}
        self.assertEqual(rows["V11.4"]["status"], "partial")                   # dbs.06 (warn)
        self.assertIn("dbs.06", [f["rule"] for f in rows["V11.4"]["findings"]])
        self.assertIn("dbo.04", [f["rule"] for f in rows["V13.2"]["findings"]])  # info: listed, status unchanged


COOLIFY_ASVS_INDEX = """# ASVS Index

## V13: Configuration

### V13.3 Secret Management

[Session Management Cheat Sheet](cheatsheets/Session_Management_Cheat_Sheet.md)

## V16: Security Logging and Error Handling

### V16.2 General Logging

[Session Management Cheat Sheet](cheatsheets/Session_Management_Cheat_Sheet.md)
"""


class CoolifyEvidenceTests(MiniClone):
    def test_coolify_snapshot_feeds_the_checklist(self):
        self.write("clone/IndexASVS.md", COOLIFY_ASVS_INDEX)
        self.write("app/package.json", json.dumps({"dependencies": {"next": "16.0.0"}}))
        self.write("app/.gitignore", ".env*\n")
        snap = {"snapshot_version": 1, "projects": ["Shop"], "read_sensitive": False, "servers": [], "services": [], "databases": [],
                "applications": [{"name": "web", "project": "Shop", "build_pack": "dockerfile", "health_check_enabled": True,
                                  "limits_memory": "512m", "limits_cpus": "1",
                                  "env_keys": [{"key": "STRIPE_SECRET_KEY", "is_buildtime": True}]}]}
        path = self.write("snap.json", json.dumps(snap))
        res = self.run_script("compliance_checklist.py", "--root", str(self.dir / "app"), "--coolify-snapshot", str(path),
                              "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertIn("container-standards build (static) + Coolify snapshot (live)", data["evidence"])
        rows = {r["code"]: r for r in data["sections"]}
        self.assertEqual(rows["V13.3"]["status"], "partial")                    # cool.06 (warn)
        self.assertIn("cool.06", [f["rule"] for f in rows["V13.3"]["findings"]])
        self.assertIn("cool.10", rows["V16.2"]["clean_checks"])                  # live rule ran, nothing fired
        self.assertEqual(requirements_for_finding("cool.06", "x"), {"V13.3.1"})
        self.assertEqual(requirements_for_finding("cool.02", "Database `pg` is publicly available without TLS on port 5432"),
                         {"V12.3.1"})


class DataIntegrityTests(unittest.TestCase):
    """Every sheet, ASVS section, requirement and rule named in controls.py must exist."""

    def test_rules_exist(self):
        books = [RuleBook(PLUGIN_ROOT / "skills" / s) for s in ("web-standards", "container-standards", "data-standards")]
        known = {f"{p}.{nn}" for rb in books for p, rules in rb.rules.items() for nn in rules}
        self.assertEqual(sorted(set(EVIDENCE) - known), [])
        self.assertEqual(sorted({r for r, _, _ in REQUIREMENT_EVIDENCE} - known), [])

    def test_requirement_map_patterns_match_real_messages(self):
        # A reworded message would silently stop matching: each pattern must match a source line with its rule.
        src = [line for p in sorted(PLUGIN_ROOT.glob("skills/*/scripts/*.py"))
               for line in p.read_text(encoding="utf-8").splitlines()]
        for rule, pat, reqs in REQUIREMENT_EVIDENCE:
            lines = [ln for ln in src if f'"{rule}"' in ln]
            self.assertTrue(lines, rule)
            if pat:
                self.assertTrue(any(re.search(pat, ln) for ln in lines), f"{rule} pattern {pat!r} matches no message")
            for r in reqs:
                self.assertRegex(r, r"^V\d+\.\d+\.\d+$")
        self.assertEqual(requirements_for_finding("sec.19", "No X-Content-Type-Options: nosniff header"), {"V3.4.4"})
        self.assertEqual(requirements_for_finding("sec.06", "cookie 'sid' set without Secure, HttpOnly"),
                         {"V3.3.1", "V3.3.4"})
        self.assertEqual(requirements_for_finding("sec.07", "token in localStorage"), set())
        self.assertEqual(rules_for_requirement("V3.4.1"), ["sec.13", "sec.19"])

    def test_requirement_map_ids_exist_in_real_asvs(self):
        data, why = asvs.try_load()
        if not data:
            self.skipTest(f"ASVS file not installed ({why[:60]})")
        ids = {r for _, _, reqs in REQUIREMENT_EVIDENCE for r in reqs}
        self.assertEqual(sorted(ids - set(data["requirements"])), [])
        # The requirement's section must also be one of the rule's section-level mappings.
        for rule, _, reqs in REQUIREMENT_EVIDENCE:
            for r in reqs:
                self.assertIn(data["requirements"][r]["section_id"], EVIDENCE.get(rule, ()), f"{rule} -> {r}")

    def test_sheets_and_sections_exist_in_real_clone(self):
        clone = next((c for c in REAL_CLONES if (c / "cheatsheets").is_dir()), None)
        if not clone:
            self.skipTest("real OWASP clone not available")
        cat = build_catalog(clone)
        sheets = {s for sig in SIGNALS.values() for s in sig[4]}
        self.assertEqual(sorted(sheets - set(cat["sheets"])), [])
        asvs = cat["mappings"]["asvs5"]
        codes = set(asvs) | {s for ch in asvs.values() for s in ch["sections"]}
        named = set(GATED) | set(NOT_APPLICABLE) | {s for secs in EVIDENCE.values() for s in secs}
        self.assertEqual(sorted(named - codes), [])
        self.assertEqual(list(cat["mappings"]["top10_2021"]), [f"A{n:02d}" for n in range(1, 11)])


if __name__ == "__main__":
    unittest.main()
