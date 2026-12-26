"""Command-line interface for remmap-firewall-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .baseline import (
    apply_ignore_rules,
    filter_baseline,
    git_changed_files,
    load_baseline,
    load_ignore_file,
    write_baseline,
)
from .engine import FORMATS_HELP, audit_file, audit_text, collect_files, query_file, query_text
from .mcp_server import serve_stdio
from .parsers_linux import ParseError
from .report import (
    format_json,
    format_reachability_json,
    format_reachability_text,
    format_sarif,
    format_text,
)
from .rules import RULES, Finding, severity_meets

FORMAT_CHOICES = ("auto",) + FORMATS_HELP


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="remmap-firewall-audit",
        description="Offline, zero-dependency auditor for host, cloud, and enterprise firewall configurations.",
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
    a.add_argument("--ignore-file", metavar="FILE", help="Load rule/path ignore directives from a text or JSON file.")
    a.add_argument("--baseline", metavar="FILE", help="Suppress findings present in a previously written baseline JSON file.")
    a.add_argument("--write-baseline", metavar="FILE", help="Write current findings to a baseline JSON file.")
    a.add_argument("--changed-since", metavar="GIT_REF", help="Only audit files modified or added since the given git ref.")
    a.add_argument(
        "--query",
        metavar="SPEC",
        help="Evaluate an offline reachability query: 'src=<ip/cidr> dst=<ip/cidr> port=<proto/port> [src-zone=...] [dst-zone=...]'.",
    )

    lr = sub.add_parser("list-rules", help="List all built-in rules.")
    lr.add_argument("--format", dest="fmt", choices=("text", "json"), default="text")

    sub.add_parser("mcp-server", help="Start the offline read-only stdio MCP server.")
    return p


def _render(findings: list[Finding], files: list[dict], fmt: str, baseline_suppressed: int = 0) -> str:
    if fmt == "json":
        return format_json(findings, files=files, baseline_suppressed=baseline_suppressed)
    if fmt == "sarif":
        return format_sarif(findings)
    return format_text(findings, files=files, baseline_suppressed=baseline_suppressed)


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
        # Offline reachability query mode
        if args.query:
            q_results = []
            try:
                if args.paths == ["-"]:
                    q_results.append(query_text(sys.stdin.read(), args.query, "<stdin>", args.input_format))
                else:
                    real = [p for p in args.paths if p != "-"]
                    for path in collect_files(real):
                        q_results.append(query_file(path, args.query, args.input_format))
                    if "-" in args.paths:
                        q_results.append(query_text(sys.stdin.read(), args.query, "<stdin>", args.input_format))
            except (FileNotFoundError, ValueError, ParseError) as exc:
                sys.stderr.write(f"error: {exc}\n")
                return 1
            out = format_reachability_json(q_results) if args.fmt == "json" else format_reachability_text(q_results)
            if args.output:
                Path(args.output).write_text(out, encoding="utf-8")
            else:
                sys.stdout.write(out)
            return 0

        findings: list[Finding] = []
        files: list[dict] = []
        ignored = {x.upper() for x in args.ignore}
        ignore_rules: list[dict] = []
        baseline_fps: set[str] | None = None
        changed_set: set[Path] | None = None

        try:
            if args.ignore_file:
                ignore_rules = load_ignore_file(Path(args.ignore_file))
            if args.baseline:
                baseline_fps = load_baseline(Path(args.baseline))
            if args.changed_since:
                changed_set = git_changed_files(args.changed_since)
        except (OSError, ValueError, RuntimeError) as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 1

        try:
            if args.paths == ["-"]:
                fmt, fs = audit_text(sys.stdin.read(), "<stdin>", args.input_format)
                fs = [f for f in fs if f.rule_id not in ignored]
                fs = apply_ignore_rules(fs, ignore_rules)
                findings.extend(fs)
                files.append({"path": "<stdin>", "format": fmt, "findings": len(fs)})
            else:
                real = [p for p in args.paths if p != "-"]
                collected = collect_files(real)
                if changed_set is not None:
                    collected = [p for p in collected if p.resolve() in changed_set]
                for path in collected:
                    fmt, fs = audit_file(path, args.input_format)
                    fs = [f for f in fs if f.rule_id not in ignored]
                    fs = apply_ignore_rules(fs, ignore_rules)
                    findings.extend(fs)
                    files.append({"path": str(path), "format": fmt, "findings": len(fs)})
                if "-" in args.paths:
                    fmt, fs = audit_text(sys.stdin.read(), "<stdin>", args.input_format)
                    fs = [f for f in fs if f.rule_id not in ignored]
                    fs = apply_ignore_rules(fs, ignore_rules)
                    findings.extend(fs)
                    files.append({"path": "<stdin>", "format": fmt, "findings": len(fs)})
        except FileNotFoundError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 1

        if args.write_baseline:
            try:
                write_baseline(Path(args.write_baseline), findings)
            except OSError as exc:
                sys.stderr.write(f"error: {exc}\n")
                return 1

        baseline_suppressed = 0
        if baseline_fps is not None:
            findings, baseline_suppressed = filter_baseline(findings, baseline_fps)

        out = _render(findings, files, args.fmt, baseline_suppressed=baseline_suppressed)
        if args.output:
            Path(args.output).write_text(out, encoding="utf-8")
        else:
            sys.stdout.write(out)
        if any(severity_meets(f.severity, args.fail_on) for f in findings):
            return 2
        return 0

    parser.print_help()
    return 1
