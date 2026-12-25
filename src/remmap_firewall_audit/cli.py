"""Command-line interface for remmap-firewall-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .engine import FORMATS_HELP, audit_file, audit_text, collect_files
from .mcp_server import serve_stdio
from .report import format_json, format_sarif, format_text
from .rules import RULES, Finding, severity_meets

FORMAT_CHOICES = ("auto",) + FORMATS_HELP


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="remmap-firewall-audit",
        description="Offline, zero-dependency auditor for host firewall rulesets and cloud security groups.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("audit", help="Audit firewall ruleset files, directories, or '-' for stdin.")
    a.add_argument("paths", nargs="+", help="Files or directories to audit, or '-' to read stdin.")
    a.add_argument("--input-format", choices=FORMAT_CHOICES, default="auto", help="Input format (default: auto-detect).")
    a.add_argument("--format", dest="fmt", choices=("text", "json", "sarif"), default="text", help="Output format.")
    a.add_argument(
        "--fail-on",
        choices=("error", "warning", "info", "none"),
        default="error",
        help="Exit 2 if any finding is at or above this severity (default: error).",
    )
    a.add_argument("--output", "-o", help="Write the report to a file instead of stdout.")
    a.add_argument("--ignore", action="append", default=[], metavar="RULE", help="Suppress a rule id (repeatable).")

    lr = sub.add_parser("list-rules", help="List all built-in rules.")
    lr.add_argument("--format", dest="fmt", choices=("text", "json"), default="text")

    sub.add_parser("mcp-server", help="Start the offline read-only stdio MCP server.")
    return p


def _render(findings: list[Finding], files: list[dict], fmt: str) -> str:
    if fmt == "json":
        return format_json(findings, files=files)
    if fmt == "sarif":
        return format_sarif(findings)
    return format_text(findings, files=files)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "list-rules":
        if args.fmt == "json":
            sys.stdout.write(
                json.dumps(
                    {
                        rid: {
                            "severity": r.severity,
                            "category": r.category,
                            "title": r.title,
                            "description": r.description,
                            "remediation": r.remediation,
                        }
                        for rid, r in RULES.items()
                    },
                    indent=2,
                )
                + "\n"
            )
        else:
            for rid, r in RULES.items():
                sys.stdout.write(f"{rid:<6s} {r.severity.upper():<7s} [{r.category:<8s}] {r.title}\n")
        return 0

    if args.command == "mcp-server":
        return serve_stdio()

    if args.command == "audit":
        findings: list[Finding] = []
        files: list[dict] = []
        ignored = {x.upper() for x in args.ignore}
        try:
            if args.paths == ["-"]:
                fmt, fs = audit_text(sys.stdin.read(), "<stdin>", args.input_format)
                fs = [f for f in fs if f.rule_id not in ignored]
                findings.extend(fs)
                files.append({"path": "<stdin>", "format": fmt, "findings": len(fs)})
            else:
                real = [p for p in args.paths if p != "-"]
                for path in collect_files(real):
                    fmt, fs = audit_file(path, args.input_format)
                    fs = [f for f in fs if f.rule_id not in ignored]
                    findings.extend(fs)
                    files.append({"path": str(path), "format": fmt, "findings": len(fs)})
                if "-" in args.paths:
                    fmt, fs = audit_text(sys.stdin.read(), "<stdin>", args.input_format)
                    fs = [f for f in fs if f.rule_id not in ignored]
                    findings.extend(fs)
                    files.append({"path": "<stdin>", "format": fmt, "findings": len(fs)})
        except FileNotFoundError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 1
        out = _render(findings, files, args.fmt)
        if args.output:
            Path(args.output).write_text(out, encoding="utf-8")
        else:
            sys.stdout.write(out)
        if any(severity_meets(f.severity, args.fail_on) for f in findings):
            return 2
        return 0

    parser.print_help()
    return 1
