"""Text, JSON, and SARIF 2.1.0 report formatters."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .rules import RULES, Finding

TOOL = "remmap-firewall-audit"
SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}


def summarize(findings: list[Finding]) -> dict[str, int]:
    counts = {"total": len(findings), "error": 0, "warning": 0, "info": 0}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1
    return counts


def format_text(findings: list[Finding], *, files: list[dict[str, Any]] | None = None) -> str:
    c = summarize(findings)
    lines = [
        f"{TOOL} {__version__}: files={len(files or [])}, findings={c['total']}, "
        f"error={c['error']}, warning={c['warning']}, info={c['info']}"
    ]
    for fmeta in files or []:
        lines.append(f"  {fmeta['path']}: format={fmeta['format']}, findings={fmeta['findings']}")
    for f in findings:
        loc = f"{f.target}:{f.line}" if f.line is not None else f.target
        lines.append(f"{loc}: {f.severity.upper():7s} {f.rule_id} {f.message}")
    if not findings:
        lines.append("  No findings.")
    return "\n".join(lines) + "\n"


def format_json(findings: list[Finding], *, files: list[dict[str, Any]] | None = None) -> str:
    payload = {
        "tool": TOOL,
        "version": __version__,
        "summary": summarize(findings),
        "files": files or [],
        "findings": [f.to_dict() for f in findings],
    }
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
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.target.replace("\\", "/")},
                            "region": {"startLine": f.line if f.line is not None else 1},
                        }
                    }
                ],
            }
        )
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
