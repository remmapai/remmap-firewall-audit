"""Unit tests for remmap-firewall-audit."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIX = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(ROOT / "src"))

from remmap_firewall_audit import __version__  # noqa: E402
from remmap_firewall_audit.cli import main  # noqa: E402
from remmap_firewall_audit.engine import audit_text  # noqa: E402
from remmap_firewall_audit.mcp_server import handle_rpc_message  # noqa: E402
from remmap_firewall_audit.model import classify_sources  # noqa: E402
from remmap_firewall_audit.parsers_linux import ParseError, detect_format  # noqa: E402
from remmap_firewall_audit.report import format_sarif  # noqa: E402
from remmap_firewall_audit.rules import RULES  # noqa: E402


def ids(findings):
    return [f.rule_id for f in findings]


def audit_fixture(name, fmt="auto"):
    return audit_text((FIX / name).read_text(), name, fmt)


class TestCatalog(unittest.TestCase):
    def test_catalog_has_at_least_20_rules(self):
        self.assertGreaterEqual(len([r for r in RULES if r != "FW022"]), 20)
        for rid, r in RULES.items():
            self.assertEqual(rid, r.id)
            self.assertIn(r.severity, ("error", "warning", "info"))
            self.assertTrue(r.title and r.remediation)

    def test_version(self):
        self.assertEqual(__version__, "0.2.0")


class TestDetection(unittest.TestCase):
    EXPECTED = {
        "iptables-vulnerable.rules": "iptables",
        "ip6tables-vulnerable.rules": "iptables",
        "nftables-vulnerable.nft": "nftables",
        "ufw-vulnerable.txt": "ufw",
        "pf-vulnerable.conf": "pf",
        "aws-sg-vulnerable.json": "aws-sg",
        "azure-nsg-vulnerable.json": "azure-nsg",
        "gcp-firewall-vulnerable.json": "gcp-firewall",
        "terraform-aws-vulnerable.tf": "terraform-aws",
    }

    def test_detect_every_format(self):
        for name, fmt in self.EXPECTED.items():
            with self.subTest(name=name):
                self.assertEqual(detect_format((FIX / name).read_text(), name), fmt)

    def test_unknown_format(self):
        fmt, findings = audit_text("hello world\nthis is not a firewall\n", "x.txt")
        self.assertEqual(fmt, "unknown")
        self.assertEqual(ids(findings), ["FW022"])

    def test_invalid_json(self):
        fmt, findings = audit_text('{"SecurityGroups": [', "x.json")
        self.assertIn("FW022", ids(findings))


class TestSources(unittest.TestCase):
    def test_split_default_route_is_any(self):
        c = classify_sources(["0.0.0.0/1", "128.0.0.0/1"])
        self.assertTrue(c["src_any"])
        self.assertTrue(c["noncanon"])

    def test_canonical_any(self):
        c = classify_sources(["0.0.0.0/0"])
        self.assertTrue(c["src_any"])
        self.assertFalse(c["noncanon"])
        self.assertEqual(c["families"], {4})

    def test_specific(self):
        c = classify_sources(["192.0.2.0/24"])
        self.assertFalse(c["src_any"])
        self.assertEqual(c["nets"], ["192.0.2.0/24"])


class TestIptables(unittest.TestCase):
    def test_vulnerable(self):
        fmt, f = audit_fixture("iptables-vulnerable.rules")
        got = ids(f)
        for rid in ("FW001", "FW003", "FW006", "FW007", "FW008", "FW009", "FW013", "FW015", "FW016", "FW023"):
            self.assertIn(rid, got, rid)
        self.assertEqual(sum(1 for x in got if x == "FW013"), 2)
        es = [x for x in f if x.rule_id == "FW006" and "Elasticsearch" in x.message][0]
        self.assertIn("every source except 192.0.2.0/24", es.message)

    def test_hardened_clean(self):
        fmt, f = audit_fixture("iptables-hardened.rules")
        self.assertEqual(f, [])

    def test_ip6tables(self):
        fmt, f = audit_fixture("ip6tables-vulnerable.rules")
        self.assertIn("FW001", ids(f))
        self.assertIn("FW005", ids(f))
        self.assertTrue(all("[IPv6]" in x.message for x in f))

    def test_user_chain_jump_is_followed(self):
        text = """*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
-A INPUT -j TCP-IN
-A TCP-IN -p tcp --dport 3306 -j ACCEPT
COMMIT
"""
        fmt, f = audit_text(text, "j.rules")
        self.assertIn("FW005", ids(f))

    def test_established_only_not_exposure(self):
        text = """*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
-A INPUT -m state --state ESTABLISHED,RELATED -p tcp --dport 22 -j ACCEPT
COMMIT
"""
        fmt, f = audit_text(text, "e.rules")
        self.assertEqual(f, [])

    def test_shadowed_deny(self):
        text = """*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
-A INPUT -p tcp --dport 443 -j ACCEPT
-A INPUT -p tcp --dport 443 -s 192.0.2.0/24 -j DROP
COMMIT
"""
        fmt, f = audit_text(text, "s.rules")
        sh = [x for x in f if x.rule_id == "FW015"]
        self.assertEqual(len(sh), 1)
        self.assertIn("shadowed", sh[0].message)


class TestNftables(unittest.TestCase):
    def test_vulnerable(self):
        fmt, f = audit_fixture("nftables-vulnerable.nft")
        got = ids(f)
        for rid in ("FW001", "FW005", "FW006", "FW007", "FW011", "FW013"):
            self.assertIn(rid, got, rid)
        kube = [x for x in f if "6443" in x.message][0]
        self.assertIn("[IPv6]", kube.message)

    def test_hardened_clean(self):
        self.assertEqual(audit_fixture("nftables-hardened.nft")[1], [])

    def test_drop_before_accept_shadows(self):
        text = """table ip filter {
	chain input {
		type filter hook input priority filter; policy drop;
		tcp dport 6379 drop
		tcp dport 6379 accept
	}
}
"""
        fmt, f = audit_text(text, "n.nft")
        self.assertIn("FW015", ids(f))
        self.assertNotIn("FW006", ids(f))


class TestUfw(unittest.TestCase):
    def test_vulnerable(self):
        fmt, f = audit_fixture("ufw-vulnerable.txt")
        got = ids(f)
        for rid in ("FW001", "FW003", "FW005", "FW011", "FW013"):
            self.assertIn(rid, got, rid)

    def test_numbered_hardened_clean(self):
        self.assertEqual(audit_fixture("ufw-hardened.txt")[1], [])

    def test_inactive(self):
        self.assertIn("FW020", ids(audit_fixture("ufw-inactive.txt")[1]))


class TestPf(unittest.TestCase):
    def test_vulnerable(self):
        fmt, f = audit_fixture("pf-vulnerable.conf")
        got = ids(f)
        for rid in ("FW001", "FW003", "FW006", "FW014", "FW016", "FW017"):
            self.assertIn(rid, got, rid)

    def test_hardened_clean(self):
        self.assertEqual(audit_fixture("pf-hardened.conf")[1], [])

    def test_block_return_counts_as_default_deny(self):
        text = "block return in all\npass in proto tcp from 192.0.2.0/24 to any port 22\n"
        self.assertNotIn("FW014", ids(audit_text(text, "p.conf")[1]))


class TestCloud(unittest.TestCase):
    def test_aws_vulnerable(self):
        fmt, f = audit_fixture("aws-sg-vulnerable.json")
        got = set(ids(f))
        for rid in ("FW001", "FW005", "FW009", "FW010", "FW011", "FW012", "FW016", "FW018", "FW019", "FW021"):
            self.assertIn(rid, got, rid)
        self.assertNotIn("FW015", got)

    def test_aws_hardened_clean(self):
        self.assertEqual(audit_fixture("aws-sg-hardened.json")[1], [])

    def test_azure(self):
        fmt, f = audit_fixture("azure-nsg-vulnerable.json")
        got = ids(f)
        for rid in ("FW001", "FW003", "FW005", "FW007", "FW015"):
            self.assertIn(rid, got, rid)
        self.assertFalse(any("VirtualNetwork" in x.message for x in f))

    def test_gcp(self):
        fmt, f = audit_fixture("gcp-firewall-vulnerable.json")
        got = ids(f)
        for rid in ("FW005", "FW007", "FW009", "FW012", "FW020"):
            self.assertIn(rid, got, rid)
        self.assertFalse(any("disabled-ssh" in x.message and x.rule_id == "FW001" for x in f))

    def test_terraform_vulnerable(self):
        fmt, f = audit_fixture("terraform-aws-vulnerable.tf")
        self.assertEqual(fmt, "terraform-aws")
        got = ids(f)
        for rid in ("FW001", "FW003", "FW006", "FW007", "FW012"):
            self.assertIn(rid, got, rid)

    def test_terraform_attribute_syntax_hardened_clean(self):
        self.assertEqual(audit_fixture("terraform-aws-hardened.tf")[1], [])

    def test_sensitive_port_lists(self):
        cases = {
            23: "FW002", 445: "FW004", 5985: "FW004", 27017: "FW005", 11211: "FW006",
            2379: "FW006", 10250: "FW007", 2375: "FW007", 21: "FW008", 9090: "FW008",
        }
        for port, rid in cases.items():
            sg = {"SecurityGroups": [{"GroupId": "sg-0", "IpPermissions": [
                {"IpProtocol": "tcp", "FromPort": port, "ToPort": port,
                 "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "x"}]}]}]}
            if port in (11211,):
                pass
            with self.subTest(port=port):
                self.assertIn(rid, ids(audit_text(json.dumps(sg), "sg.json")[1]))

    def test_udp_snmp(self):
        sg = {"SecurityGroups": [{"GroupId": "sg-0", "IpPermissions": [
            {"IpProtocol": "udp", "FromPort": 161, "ToPort": 161, "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "x"}]}]}]}
        self.assertIn("FW008", ids(audit_text(json.dumps(sg), "sg.json")[1]))

    def test_tcp_rule_does_not_match_udp_only_service(self):
        sg = {"SecurityGroups": [{"GroupId": "sg-0", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 161, "ToPort": 161, "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "x"}]}]}]}
        self.assertNotIn("FW008", ids(audit_text(json.dumps(sg), "sg.json")[1]))


class TestCli(unittest.TestCase):
    def run_cli(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(list(args))
        return rc, buf.getvalue()

    def test_exit_codes(self):
        rc, _ = self.run_cli("audit", str(FIX / "iptables-hardened.rules"))
        self.assertEqual(rc, 0)
        rc, _ = self.run_cli("audit", str(FIX / "iptables-vulnerable.rules"))
        self.assertEqual(rc, 2)
        rc, _ = self.run_cli("audit", str(FIX / "does-not-exist.rules"))
        self.assertEqual(rc, 1)

    def test_directory_and_json(self):
        rc, out = self.run_cli("audit", str(FIX), "--format", "json", "--fail-on", "none")
        data = json.loads(out)
        self.assertEqual(len(data["files"]), len(list(FIX.iterdir())))
        self.assertGreater(data["summary"]["error"], 0)

    def test_ignore(self):
        rc, out = self.run_cli("audit", str(FIX / "ufw-inactive.txt"), "--ignore", "FW020")
        self.assertEqual(rc, 0)
        self.assertIn("findings=0", out)

    def test_sarif(self):
        rc, out = self.run_cli("audit", str(FIX / "aws-sg-vulnerable.json"), "--format", "sarif", "--fail-on", "none")
        doc = json.loads(out)
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "remmap-firewall-audit")
        self.assertTrue(run["results"])
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        for res in run["results"]:
            self.assertIn(res["ruleId"], rule_ids)
            self.assertIn(res["level"], ("error", "warning", "note"))

    def test_list_rules(self):
        rc, out = self.run_cli("list-rules", "--format", "json")
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(out)), len(RULES))

    def test_module_entrypoint(self):
        proc = subprocess.run(
            [sys.executable, "-m", "remmap_firewall_audit", "--version"],
            cwd=ROOT, env={"PYTHONPATH": str(ROOT / "src")}, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("0.2.0", proc.stdout)

    def test_stdin(self):
        proc = subprocess.run(
            [sys.executable, "-m", "remmap_firewall_audit", "audit", "-", "--format", "json"],
            cwd=ROOT, env={"PYTHONPATH": str(ROOT / "src")}, capture_output=True, text=True,
            input=(FIX / "pf-vulnerable.conf").read_text(),
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stdout)["files"][0]["format"], "pf")


class TestMcp(unittest.TestCase):
    def test_initialize_list_call(self):
        init = handle_rpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "remmap-firewall-audit")
        self.assertIsNone(handle_rpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        tools = handle_rpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual({t["name"] for t in tools["result"]["tools"]}, {"audit_firewall_config", "audit_firewall_file", "query_reachability", "list_rules"})
        res = handle_rpc_message({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "audit_firewall_config", "arguments": {"config": (FIX / "nftables-vulnerable.nft").read_text()}}})
        payload = json.loads(res["result"]["content"][0]["text"])
        self.assertEqual(payload["format"], "nftables")
        self.assertIn("FW001", [f["rule_id"] for f in payload["findings"]])

    def test_file_tool_and_unknown(self):
        res = handle_rpc_message({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
            "name": "audit_firewall_file", "arguments": {"path": str(FIX / "pf-hardened.conf")}}})
        self.assertEqual(json.loads(res["result"]["content"][0]["text"])["findings"], [])
        bad = handle_rpc_message({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "nope", "arguments": {}}})
        self.assertTrue(bad["result"]["isError"])
        missing = handle_rpc_message({"jsonrpc": "2.0", "id": 6, "method": "no/such"})
        self.assertEqual(missing["error"]["code"], -32601)

    def test_stdio_roundtrip(self):
        msgs = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_rules", "arguments": {}}}),
        ]) + "\n"
        proc = subprocess.run(
            [sys.executable, "-m", "remmap_firewall_audit", "mcp-server"],
            cwd=ROOT, env={"PYTHONPATH": str(ROOT / "src")}, input=msgs, capture_output=True, text=True,
        )
        lines = [json.loads(x) for x in proc.stdout.splitlines() if x.strip()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(len(json.loads(lines[1]["result"]["content"][0]["text"])["rules"]), len(RULES))


if __name__ == "__main__":
    unittest.main()
