"""Text, JSON, SARIF 2.1.0, and reachability report formatters."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .reachability import ReachabilityResult
from .rules import RULES, Finding

TOOL = "remmap-firewall-audit"
SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}


def summarize(findings: list[Finding]) -> dict[str, int]:
    counts = {"total": len(findings), "error": 0, "warning": 0, "info": 0}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1
    return counts


def format_text(
    findings: list[Finding],
    *,
    files: list[dict[str, Any]] | None = None,
    baseline_suppressed: int = 0,
) -> str:
    c = summarize(findings)
    header = (
        f"{TOOL} {__version__}: files={len(files or [])}, findings={c['total']}, "
        f"error={c['error']}, warning={c['warning']}, info={c['info']}"
    )
    if baseline_suppressed:
        header += f", baseline_suppressed={baseline_suppressed}"
    lines = [header]
    for fmeta in files or []:
        lines.append(f"  {fmeta['path']}: format={fmeta['format']}, findings={fmeta['findings']}")
    for f in findings:
        loc = f"{f.target}:{f.line}" if f.line is not None else f.target
        lines.append(f"{loc}: {f.severity.upper():7s} {f.rule_id} {f.message}")
    if not findings:
        lines.append("  No findings.")
    return "\n".join(lines) + "\n"


def format_json(
    findings: list[Finding],
    *,
    files: list[dict[str, Any]] | None = None,
    baseline_suppressed: int = 0,
) -> str:
    payload: dict[str, Any] = {
        "tool": TOOL,
        "version": __version__,
        "summary": summarize(findings),
        "files": files or [],
        "findings": [f.to_dict() for f in findings],
    }
    if baseline_suppressed:
        payload["baseline_suppressed"] = baseline_suppressed
    return json.dumps(payload, indent=2) + "\n"


def format_sarif(findings: list[Finding]) -> str:
    used = sorted({f.rule_id for f in findings})
    sarif_rules = []
    for rid in used:
        rule = RULES.get(rid)
        if not rule:
            continue
        entry: dict[str, Any] = {
            "id": rule.id,
            "name": rule.id,
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "help": {"text": rule.remediation},
            "defaultConfiguration": {"level": SARIF_LEVEL.get(rule.severity, "warning")},
            "properties": {"category": rule.category, "tags": ["security", rule.category]},
        }
        if rule.cwe:
            entry["properties"]["cwe"] = rule.cwe
        sarif_rules.append(entry)
    results = []
    for f in findings:
        uri = f.target.replace("\\", "/")
        start_line = f.line if f.line is not None else 1
        res_entry: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": start_line},
                    }
                }
            ],
        }
        rule = RULES.get(f.rule_id)
        if rule and rule.remediation:
            res_entry["fixes"] = [
                {
                    "description": {"text": rule.remediation},
                    "artifactChanges": [
                        {
                            "artifactLocation": {"uri": uri},
                            "replacements": [
                                {
                                    "deletedRegion": {
                                        "startLine": start_line,
                                        "startColumn": 1,
                                        "endLine": start_line,
                                        "endColumn": 1,
                                    }
                                }
                            ],
                        }
                    ],
                }
            ]
        results.append(res_entry)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL,
                        "version": __version__,
                        "informationUri": "https://github.com/remmapai/remmap-firewall-audit",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def format_reachability_text(results: list[ReachabilityResult]) -> str:
    lines = [f"{TOOL} {__version__}: reachability query ({len(results)} target(s))"]
    for r in results:
        q = r.query
        port_s = f"{q.proto}/{q.port}" if q.port is not None else q.proto
        zone_s = ""
        if q.src_zone or q.dst_zone:
            zone_s = f" [{q.src_zone or '*'} -> {q.dst_zone or '*'}]"
        lines.append(f"  {r.target} ({r.format}): {q.src} -> {q.dst} {port_s}{zone_s}")
        lines.append(f"    verdict: {r.verdict.upper()}")
        if r.matched_rule:
            loc = f"line {r.matched_rule.line}" if r.matched_rule.line is not None else "n/a"
            lines.append(f"    matched: {r.matched_rule.name} (scope={r.matched_rule.scope}, {loc})")
        lines.append(f"    reason:  {r.reason}")
        if r.shadowed_rules:
            lines.append(f"    shadowed ({len(r.shadowed_rules)}):")
            for s in r.shadowed_rules:
                sloc = f"line {s.line}" if s.line is not None else "n/a"
                lines.append(f"      - {s.name} ({s.action}, scope={s.scope}, {sloc})")
    return "\n".join(lines) + "\n"


def format_reachability_json(results: list[ReachabilityResult]) -> str:
    payload = {
        "tool": TOOL,
        "version": __version__,
        "results": [r.to_dict() for r in results],
    }
    return json.dumps(payload, indent=2) + "\n"
