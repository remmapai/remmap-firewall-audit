"""Comprehensive tests for enterprise parsers, reachability queries, conflicts, unused objects, baselines, and SARIF fixes."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIX = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(ROOT / "src"))

from remmap_firewall_audit.cli import main  # noqa: E402
from remmap_firewall_audit.engine import audit_text, query_text  # noqa: E402
from remmap_firewall_audit.mcp_server import handle_rpc_message  # noqa: E402
from remmap_firewall_audit.parsers_linux import detect_format  # noqa: E402
from remmap_firewall_audit.reachability import parse_query_string  # noqa: E402
from remmap_firewall_audit.report import format_sarif  # noqa: E402


def ids(findings):
    return [f.rule_id for f in findings]


def audit_fixture(name, fmt="auto"):
    return audit_text((FIX / name).read_text(), name, fmt)


class TestEnterpriseDetection(unittest.TestCase):
    EXPECTED = {
        "palo-alto-set-vulnerable.pan": "palo-alto",
        "palo-alto-xml-vulnerable.xml": "palo-alto",
        "palo-alto-hardened.pan": "palo-alto",
        "fortigate-vulnerable.fgt": "fortigate",
        "fortigate-hardened.fgt": "fortigate",
        "cisco-asa-vulnerable.asa": "cisco-asa",
        "cisco-asa-hardened.asa": "cisco-asa",
        "juniper-srx-vulnerable.srx": "juniper-srx",
        "juniper-srx-hardened.srx": "juniper-srx",
    }

    def test_detect_all_enterprise_formats(self):
        for name, expected in self.EXPECTED.items():
            with self.subTest(name=name):
                self.assertEqual(detect_format((FIX / name).read_text(), name), expected)

    def test_invalid_panos_xml_returns_fw022(self):
        fmt, findings = audit_text("<config><rulebase><unclosed>", "broken.xml", "palo-alto")
        self.assertIn("FW022", ids(findings))


class TestPaloAlto(unittest.TestCase):
    def test_set_vulnerable(self):
        fmt, f = audit_fixture("palo-alto-set-vulnerable.pan")
        self.assertEqual(fmt, "palo-alto")
        got = set(ids(f))
        self.assertIn("FW001", got)  # SSH from any
        self.assertIn("FW005", got)  # PostgreSQL 5432 via service-group db-svcs
        self.assertIn("FW024", got)  # Cross-zone conflict: allow-db-world (from any) vs deny-bad-db (from untrust)
        self.assertIn("FW025", got)  # Unused objects: unused-legacy-host, unused-empty-grp, svc-unused
        unused_msgs = [x.message for x in f if x.rule_id == "FW025"]
        self.assertTrue(any("unused-legacy-host" in m for m in unused_msgs))
        self.assertTrue(any("unused-empty-grp" in m for m in unused_msgs))
        self.assertTrue(any("svc-unused" in m for m in unused_msgs))
        # Transitively used objects (db-server via prod-targets, svc-pg via db-svcs) must NOT be flagged unused
        self.assertFalse(any("'db-server'" in m for m in unused_msgs))
        self.assertFalse(any("'svc-pg'" in m for m in unused_msgs))

    def test_xml_vulnerable(self):
        fmt, f = audit_fixture("palo-alto-xml-vulnerable.xml")
        self.assertEqual(fmt, "palo-alto")
        got = set(ids(f))
        self.assertIn("FW003", got)  # RDP 3389 from any
        self.assertIn("FW024", got)  # allow-rdp-any shadows/contradicts deny-rdp-blocklist
        self.assertIn("FW025", got)  # stale-obj, unused-svc
        # allow-bastion-ssh is restricted to bastion (198.51.100.10/32) so FW001 must NOT fire
        self.assertNotIn("FW001", got)
        # Line numbers resolved for XML entries
        rdp = [x for x in f if x.rule_id == "FW003"][0]
        self.assertIsNotNone(rdp.line)
        self.assertGreater(rdp.line, 1)

    def test_hardened_clean(self):
        fmt, f = audit_fixture("palo-alto-hardened.pan")
        self.assertEqual(fmt, "palo-alto")
        self.assertEqual(f, [])


class TestFortiGate(unittest.TestCase):
    def test_vulnerable(self):
        fmt, f = audit_fixture("fortigate-vulnerable.fgt")
        self.assertEqual(fmt, "fortigate")
        got = set(ids(f))
        self.assertIn("FW002", got)  # Telnet from all
        self.assertIn("FW006", got)  # Redis 6379 from all
        self.assertIn("FW024", got)  # allow-redis-wan vs deny-bad-redis
        self.assertIn("FW025", got)  # orphan-addr, UNUSED-SVC
        unused_msgs = [x.message for x in f if x.rule_id == "FW025"]
        self.assertTrue(any("orphan-addr" in m for m in unused_msgs))
        self.assertTrue(any("UNUSED-SVC" in m for m in unused_msgs))
        # redis-host is referenced via prod-group -> must NOT be flagged unused
        self.assertFalse(any("'redis-host'" in m for m in unused_msgs))

    def test_hardened_clean(self):
        fmt, f = audit_fixture("fortigate-hardened.fgt")
        self.assertEqual(fmt, "fortigate")
        self.assertEqual(f, [])


class TestCiscoAsa(unittest.TestCase):
    def test_vulnerable(self):
        fmt, f = audit_fixture("cisco-asa-vulnerable.asa")
        self.assertEqual(fmt, "cisco-asa")
        got = set(ids(f))
        self.assertIn("FW001", got)  # SSH from any
        self.assertIn("FW005", got)  # MySQL 3306 via object-group DB_PORTS
        self.assertIn("FW024", got)  # permit tcp any PROD_SERVERS DB_PORTS contradicts deny 203.0.113.0/24 DB_HOST 3306
        self.assertIn("FW025", got)  # UNUSED_NET, UNUSED_PORTS
        unused_msgs = [x.message for x in f if x.rule_id == "FW025"]
        self.assertTrue(any("UNUSED_NET" in m for m in unused_msgs))
        self.assertTrue(any("UNUSED_PORTS" in m for m in unused_msgs))
        self.assertFalse(any("'DB_HOST'" in m for m in unused_msgs))

    def test_hardened_clean(self):
        fmt, f = audit_fixture("cisco-asa-hardened.asa")
        self.assertEqual(fmt, "cisco-asa")
        self.assertEqual(f, [])


class TestJuniperSrx(unittest.TestCase):
    def test_vulnerable(self):
        fmt, f = audit_fixture("juniper-srx-vulnerable.srx")
        self.assertEqual(fmt, "juniper-srx")
        got = set(ids(f))
        self.assertIn("FW005", got)  # MongoDB 27017 via custom-mongo
        self.assertIn("FW020", got)  # disabled-rdp deactivated
        self.assertIn("FW024", got)  # allow-mongo-any contradicts deny-mongo-attacker
        self.assertIn("FW025", got)  # stale-host, unused-app
        # disabled-rdp is deactivated so must NOT trigger FW003
        self.assertNotIn("FW003", got)
        # allow-admin-ssh is restricted to admin-vpn -> must NOT trigger FW001
        self.assertNotIn("FW001", got)

    def test_hardened_clean(self):
        fmt, f = audit_fixture("juniper-srx-hardened.srx")
        self.assertEqual(fmt, "juniper-srx")
        self.assertEqual(f, [])


class TestReachability(unittest.TestCase):
    def test_panos_allow_with_shadowed_deny(self):
        text = (FIX / "palo-alto-set-vulnerable.pan").read_text()
        res = query_text(
            text,
            "src=203.0.113.42 dst=10.10.2.50 port=tcp/5432 src-zone=untrust dst-zone=trust",
            "palo-alto-set-vulnerable.pan",
        )
        self.assertEqual(res.verdict, "allow")
        self.assertIsNotNone(res.matched_rule)
        self.assertEqual(res.matched_rule.name, "allow-db-world")
        # Both deny-bad-db and deny-all match later and are shadowed!
        shadow_names = [s.name for s in res.shadowed_rules]
        self.assertIn("deny-bad-db", shadow_names)
        self.assertIn("deny-all", shadow_names)

    def test_panos_implicit_deny_and_explicit_deny(self):
        text = (FIX / "palo-alto-hardened.pan").read_text()
        # Unauthorized IP to SSH hits deny-all
        res_deny = query_text(text, "src=192.0.2.5 dst=10.10.1.10 port=tcp/22 src-zone=untrust dst-zone=dmz")
        self.assertEqual(res_deny.verdict, "deny")
        self.assertEqual(res_deny.matched_rule.name, "deny-all")
        # Authorized VPN IP to SSH hits allow-mgmt-ssh and shadows deny-all
        res_allow = query_text(text, "src=198.51.100.20 dst=10.10.1.10 port=tcp/22 src-zone=untrust dst-zone=dmz")
        self.assertEqual(res_allow.verdict, "allow")
        self.assertEqual(res_allow.matched_rule.name, "allow-mgmt-ssh")
        self.assertTrue(any(s.name == "deny-all" for s in res_allow.shadowed_rules))

    def test_implicit_deny_when_no_catchall_rule(self):
        text = (FIX / "juniper-srx-hardened.srx").read_text()
        res = query_text(text, "src=192.0.2.1 dst=10.50.1.10 port=tcp/3306 src-zone=untrust dst-zone=dmz")
        self.assertEqual(res.verdict, "implicit-deny")
        self.assertIsNone(res.matched_rule)

    def test_fortigate_object_group_expansion_in_query(self):
        text = (FIX / "fortigate-vulnerable.fgt").read_text()
        res = query_text(text, "src=203.0.113.5 dst=10.30.2.15 port=tcp/6379 src-zone=wan1 dst-zone=internal")
        self.assertEqual(res.verdict, "allow")
        self.assertEqual(res.matched_rule.name, "allow-redis-wan")
        self.assertTrue(any(s.name == "deny-bad-redis" for s in res.shadowed_rules))

    def test_cisco_asa_query(self):
        text = (FIX / "cisco-asa-vulnerable.asa").read_text()
        res = query_text(text, "src=203.0.113.7 dst=10.40.2.10 port=tcp/3306 src-zone=outside")
        self.assertEqual(res.verdict, "allow")
        self.assertTrue(any(s.action == "deny" for s in res.shadowed_rules))

    def test_invalid_query_raises(self):
        with self.assertRaises(ValueError):
            parse_query_string("src=not-an-ip dst=10.0.0.1 port=tcp/22")
        with self.assertRaises(ValueError):
            parse_query_string("dst=10.0.0.1 port=tcp/22")
        with self.assertRaises(ValueError):
            parse_query_string("src=10.0.0.1 dst=10.0.0.2 port=tcp/99999")

    def test_cli_query_text_and_json(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main([
                "audit",
                str(FIX / "palo-alto-set-vulnerable.pan"),
                "--query",
                "src=203.0.113.42 dst=10.10.2.50 port=tcp/5432 src-zone=untrust dst-zone=trust",
                "--format",
                "json",
            ])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["results"][0]["verdict"], "allow")
        self.assertEqual(data["results"][0]["matched_rule"]["name"], "allow-db-world")

    def test_mcp_query_reachability(self):
        res = handle_rpc_message({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "query_reachability",
                "arguments": {
                    "path": str(FIX / "palo-alto-hardened.pan"),
                    "query": "src=198.51.100.5 dst=10.10.1.5 port=tcp/22 src-zone=untrust dst-zone=dmz",
                },
            },
        })
        payload = json.loads(res["result"]["content"][0]["text"])
        self.assertEqual(payload["verdict"], "allow")
        self.assertEqual(payload["matched_rule"]["name"], "allow-mgmt-ssh")


class TestConflictNegativeCases(unittest.TestCase):
    def test_deny_before_allow_is_not_conflict(self):
        text = """set address bad-actor ip-netmask 203.0.113.0/24
set address web ip-netmask 10.10.1.0/24
set rulebase security rules block-bad from [ untrust ]
set rulebase security rules block-bad to [ dmz ]
set rulebase security rules block-bad source [ bad-actor ]
set rulebase security rules block-bad destination [ web ]
set rulebase security rules block-bad service [ service-https ]
set rulebase security rules block-bad action deny
set rulebase security rules allow-https from [ untrust ]
set rulebase security rules allow-https to [ dmz ]
set rulebase security rules allow-https source [ any ]
set rulebase security rules allow-https destination [ web ]
set rulebase security rules allow-https service [ service-https ]
set rulebase security rules allow-https action allow
"""
        _, f = audit_text(text, "good-order.pan")
        self.assertEqual(f, [])


class TestBaselinesIgnoresDiffAndSarifFixes(unittest.TestCase):
    def run_cli(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(list(args))
        return rc, buf.getvalue()

    def test_write_and_apply_baseline(self):
        with tempfile.TemporaryDirectory() as td:
            bl = Path(td) / "baseline.json"
            rc1, _ = self.run_cli("audit", str(FIX / "palo-alto-set-vulnerable.pan"), "--write-baseline", str(bl), "--fail-on", "none")
            self.assertEqual(rc1, 0)
            self.assertTrue(bl.is_file())
            # Applying the same baseline suppresses all existing findings -> exit 0!
            rc2, out2 = self.run_cli("audit", str(FIX / "palo-alto-set-vulnerable.pan"), "--baseline", str(bl), "--format", "json")
            self.assertEqual(rc2, 0)
            data = json.loads(out2)
            self.assertEqual(data["summary"]["total"], 0)
            self.assertGreater(data["baseline_suppressed"], 0)

    def test_ignore_file_text_and_json(self):
        with tempfile.TemporaryDirectory() as td:
            ig_txt = Path(td) / "ignores.txt"
            ig_txt.write_text("# suppress unused objects and ssh\nFW025\nFW001:palo-alto-set-vulnerable.pan\n", encoding="utf-8")
            rc, out = self.run_cli("audit", str(FIX / "palo-alto-set-vulnerable.pan"), "--ignore-file", str(ig_txt), "--format", "json", "--fail-on", "none")
            self.assertEqual(rc, 0)
            rids = {f["rule_id"] for f in json.loads(out)["findings"]}
            self.assertNotIn("FW025", rids)
            self.assertNotIn("FW001", rids)
            self.assertIn("FW005", rids)

            ig_json = Path(td) / "ignores.json"
            ig_json.write_text(json.dumps({"ignore": ["FW005", "FW024"]}), encoding="utf-8")
            rc2, out2 = self.run_cli("audit", str(FIX / "palo-alto-set-vulnerable.pan"), "--ignore-file", str(ig_json), "--format", "json", "--fail-on", "none")
            self.assertEqual(rc2, 0)
            rids2 = {f["rule_id"] for f in json.loads(out2)["findings"]}
            self.assertNotIn("FW005", rids2)
            self.assertNotIn("FW024", rids2)

    def test_changed_since_git_ref(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
            f1 = repo / "clean.pan"
            f2 = repo / "vuln.pan"
            f1.write_text((FIX / "palo-alto-hardened.pan").read_text(), encoding="utf-8")
            f2.write_text((FIX / "palo-alto-set-vulnerable.pan").read_text(), encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
            # Modify only clean.pan -> auditing repo with --changed-since HEAD should only audit clean.pan and pass!
            f1.write_text(f1.read_text() + "\n# touched\n", encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-m", "remmap_firewall_audit", "audit", str(repo), "--changed-since", "HEAD", "--format", "json"],
                cwd=repo,
                env={"PYTHONPATH": str(ROOT / "src")},
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(len(data["files"]), 1)
            self.assertTrue(data["files"][0]["path"].endswith("clean.pan"))

    def test_sarif_includes_fixes_metadata(self):
        _, findings = audit_fixture("palo-alto-set-vulnerable.pan")
        sarif = json.loads(format_sarif(findings))
        results = sarif["runs"][0]["results"]
        self.assertTrue(results)
        for r in results:
            self.assertIn("fixes", r)
            self.assertTrue(r["fixes"])
            fix0 = r["fixes"][0]
            self.assertTrue(fix0["description"]["text"])
            self.assertTrue(fix0["artifactChanges"])
            self.assertTrue(fix0["artifactChanges"][0]["replacements"])


if __name__ == "__main__":
    unittest.main()
