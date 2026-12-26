"""Offline stdio MCP server (JSON-RPC 2.0, newline-delimited) for remmap-firewall-audit."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .engine import FORMATS_HELP, audit_file, audit_text, query_file, query_text
from .rules import RULES

_FORMAT_ENUM = ["auto", *FORMATS_HELP]

TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_firewall_config",
        "description": (
            "Audit firewall ruleset text offline: iptables-save, nft list ruleset, ufw status, pf.conf, "
            "AWS/Azure/GCP security groups, Terraform AWS, Palo Alto PAN-OS (set/XML), FortiGate, Cisco ASA, or Juniper SRX."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "config": {"type": "string", "description": "Firewall ruleset or cloud security group export text"},
                "format": {"type": "string", "enum": _FORMAT_ENUM, "default": "auto"},
            },
            "required": ["config"],
        },
    },
    {
        "name": "audit_firewall_file",
        "description": "Audit a local firewall ruleset file or cloud security group export by path, offline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to a local file"},
                "format": {"type": "string", "enum": _FORMAT_ENUM, "default": "auto"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "query_reachability",
        "description": (
            "Evaluate an offline reachability query (e.g. 'src=1.2.3.4 dst=10.0.1.5 port=tcp/22 src-zone=untrust dst-zone=trust') "
            "against firewall configuration text or a local file, returning verdict, matching rule, reason, and shadowed rules."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Reachability query string: src=<ip/cidr> dst=<ip/cidr> port=<proto/port> [src-zone=...] [dst-zone=...]"},
                "config": {"type": "string", "description": "Firewall configuration text (provide either config or path)"},
                "path": {"type": "string", "description": "Path to a local firewall configuration file (provide either config or path)"},
                "format": {"type": "string", "enum": _FORMAT_ENUM, "default": "auto"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "list_rules",
        "description": "List the remmap-firewall-audit rule catalog.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    fmt = args.get("format", "auto") or "auto"
    if name == "audit_firewall_config":
        detected, findings = audit_text(str(args.get("config", "")), "<config>", fmt)
        return {"format": detected, "findings": [f.to_dict() for f in findings]}
    if name == "audit_firewall_file":
        p = Path(str(args.get("path", "")))
        if not p.is_file():
            raise ValueError(f"file not found: {p}")
        detected, findings = audit_file(p, fmt)
        return {"format": detected, "findings": [f.to_dict() for f in findings]}
    if name == "query_reachability":
        qstr = str(args.get("query", ""))
        if args.get("path"):
            p = Path(str(args["path"]))
            if not p.is_file():
                raise ValueError(f"file not found: {p}")
            res = query_file(p, qstr, fmt)
        elif "config" in args:
            res = query_text(str(args.get("config", "")), qstr, "<config>", fmt)
        else:
            raise ValueError("query_reachability requires either 'config' or 'path'")
        return res.to_dict()
    if name == "list_rules":
        return {
            "rules": [
                {"id": r.id, "severity": r.severity, "category": r.category, "title": r.title, "remediation": r.remediation}
                for r in RULES.values()
            ]
        }
    raise ValueError(f"unknown tool: {name}")


def handle_rpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    req_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}
    if method.startswith("notifications/"):
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": params.get("protocolVersion") or "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "remmap-firewall-audit", "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        try:
            out = _call(params.get("name", ""), params.get("arguments") or {})
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}}
        except Exception as exc:  # report tool errors as MCP tool errors
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": str(exc)}], "isError": True},
            }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_stdio() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + "\n")
            sys.stdout.flush()
            continue
        if not isinstance(msg, dict):
            continue
        resp = handle_rpc_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0
