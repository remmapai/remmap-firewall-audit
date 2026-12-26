"""Offline reachability query engine over normalized firewall policies."""

from __future__ import annotations

import ipaddress
import shlex
from dataclasses import dataclass, field
from typing import Any

from .model import FwRule
from .parsers_linux import Parsed


@dataclass
class ReachabilityQuery:
    src: str  # normalized CIDR or "any"
    dst: str  # normalized CIDR or "any"
    proto: str  # "tcp" | "udp" | "icmp" | "any" | ...
    port: int | None = None
    src_zone: str | None = None
    dst_zone: str | None = None
    raw: str = ""


@dataclass
class MatchedRuleInfo:
    name: str
    scope: str
    action: str
    line: int | None
    order: int
    text: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "scope": self.scope,
            "action": self.action,
            "line": self.line,
            "order": self.order,
            "text": self.text,
        }


@dataclass
class ReachabilityResult:
    target: str
    format: str
    query: ReachabilityQuery
    verdict: str  # "allow" | "deny" | "implicit-deny"
    reason: str
    matched_rule: MatchedRuleInfo | None = None
    shadowed_rules: list[MatchedRuleInfo] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "format": self.format,
            "query": {
                "src": self.query.src,
                "dst": self.query.dst,
                "proto": self.query.proto,
                "port": self.query.port,
                "src_zone": self.query.src_zone,
                "dst_zone": self.query.dst_zone,
            },
            "verdict": self.verdict,
            "reason": self.reason,
            "matched_rule": self.matched_rule.to_dict() if self.matched_rule else None,
            "shadowed_rules": [r.to_dict() for r in self.shadowed_rules],
        }


def _normalize_addr(raw: str) -> str:
    s = raw.strip()
    if s.lower() in ("any", "*"):
        return "any"
    try:
        net = ipaddress.ip_network(s, strict=False)
        return str(net)
    except ValueError as exc:
        raise ValueError(f"invalid IP/CIDR '{raw}': {exc}") from exc


def _parse_port_spec(raw: str) -> tuple[str, int | None]:
    """Parse 'tcp/22', '22/tcp', 'udp/53', '443', 'icmp', or 'any'."""
    s = raw.strip().lower()
    if s in ("any", "*"):
        return "any", None
    if s in ("icmp", "icmpv6", "ipv6-icmp"):
        return s, None
    if "/" in s:
        a, b = s.split("/", 1)
        if a.isdigit():
            return b, int(a)
        if b.isdigit():
            return a, int(b)
        raise ValueError(f"invalid port specification '{raw}'")
    if s.isdigit():
        return "tcp", int(s)
    raise ValueError(f"invalid port specification '{raw}'")


def parse_query_string(query_str: str) -> ReachabilityQuery:
    """Parse '--query "src=1.2.3.4 dst=10.0.1.5 port=tcp/22 [src-zone=untrust] [dst-zone=trust]"'."""
    if not query_str or not query_str.strip():
        raise ValueError("reachability query cannot be empty")
    try:
        tokens = shlex.split(query_str)
    except ValueError as exc:
        raise ValueError(f"invalid query syntax: {exc}") from exc

    kv: dict[str, str] = {}
    for tok in tokens:
        if "=" not in tok:
            raise ValueError(f"expected key=value token, got '{tok}'")
        k, v = tok.split("=", 1)
        kv[k.strip().lower().replace("_", "-")] = v.strip()

    if "src" not in kv:
        raise ValueError("query requires 'src=<ip/cidr>'")
    if "dst" not in kv:
        raise ValueError("query requires 'dst=<ip/cidr>'")

    src = _normalize_addr(kv["src"])
    dst = _normalize_addr(kv["dst"])

    proto = "any"
    port: int | None = None
    if "port" in kv:
        proto, port = _parse_port_spec(kv["port"])
    if "proto" in kv:
        proto = kv["proto"].lower()
    if port is not None and not (0 <= port <= 65535):
        raise ValueError(f"port out of range: {port}")

    src_zone = kv.get("src-zone") or kv.get("from-zone")
    dst_zone = kv.get("dst-zone") or kv.get("to-zone")

    return ReachabilityQuery(
        src=src,
        dst=dst,
        proto=proto,
        port=port,
        src_zone=src_zone,
        dst_zone=dst_zone,
        raw=query_str,
    )


def _addr_matches(query_cidr: str, rule_nets: list[str], rule_any: bool, rule_negated: bool) -> bool:
    if query_cidr == "any":
        return True
    qnet = ipaddress.ip_network(query_cidr, strict=False)
    if rule_any and not rule_negated:
        return True
    matched = False
    for rstr in rule_nets:
        try:
            rnet = ipaddress.ip_network(rstr, strict=False)
        except ValueError:
            continue
        if rnet.version == qnet.version and rnet.overlaps(qnet):
            matched = True
            break
    if rule_negated:
        return not matched
    return matched


def _zone_matches(query_zone: str | None, rule_zones: list[str]) -> bool:
    if not query_zone or query_zone.lower() == "any":
        return True
    if not rule_zones:
        return True
    rz = {z.lower() for z in rule_zones if z}
    if "any" in rz:
        return True
    return query_zone.lower() in rz


def _rule_matches(rule: FwRule, query: ReachabilityQuery) -> bool:
    if rule.disabled or rule.action not in ("allow", "deny") or rule.established_only:
        return False
    if not _zone_matches(query.src_zone, rule.src_zones):
        return False
    if not _zone_matches(query.dst_zone, rule.dst_zones):
        return False
    if query.proto != "any" and not rule.proto_matches(query.proto):
        return False
    if query.port is not None and not rule.covers_port(query.port):
        return False
    if not _addr_matches(query.src, rule.src_nets, rule.src_any, rule.src_negated):
        return False
    if not _addr_matches(query.dst, rule.dst_nets, rule.dst_any, rule.dst_negated):
        return False
    return True


def _to_info(r: FwRule) -> MatchedRuleInfo:
    return MatchedRuleInfo(
        name=r.rule_name or r.text or r.scope,
        scope=r.scope,
        action=r.action,
        line=r.line,
        order=r.order,
        text=r.text,
    )


def evaluate_reachability(parsed: Parsed, query: ReachabilityQuery, target: str = "<input>") -> ReachabilityResult:
    """Evaluate normalized policies in rule order and report verdict + shadowed later matches."""
    ordered = sorted(parsed.rules, key=lambda r: r.order)
    matches: list[FwRule] = [r for r in ordered if _rule_matches(r, query)]

    if matches:
        first = matches[0]
        first_info = _to_info(first)
        # Deduplicate shadowed rules by (name, line, action) in case multi-protocol split produced siblings
        seen_keys = {(first_info.name, first_info.line, first_info.action)}
        shadowed: list[MatchedRuleInfo] = []
        for later in matches[1:]:
            info = _to_info(later)
            key = (info.name, info.line, info.action)
            if key not in seen_keys:
                seen_keys.add(key)
                shadowed.append(info)
        line_str = f" at line {first.line}" if first.line is not None else ""
        reason = f"Matched rule '{first_info.name}' in {first.scope}{line_str} ({first.action})."
        if shadowed:
            reason += f" Shadows {len(shadowed)} later matching rule(s)."
        return ReachabilityResult(
            target=target,
            format=parsed.fmt,
            query=query,
            verdict=first.action,
            reason=reason,
            matched_rule=first_info,
            shadowed_rules=shadowed,
        )

    # No explicit rule matched: check default chain/firewall policies
    for pol in parsed.policies:
        if pol.direction in ("in", "forward") and pol.action == "allow":
            return ReachabilityResult(
                target=target,
                format=parsed.fmt,
                query=query,
                verdict="allow",
                reason=f"No explicit rule matched; default policy on {pol.scope} is allow.",
                matched_rule=None,
                shadowed_rules=[],
            )

    return ReachabilityResult(
        target=target,
        format=parsed.fmt,
        query=query,
        verdict="implicit-deny",
        reason="No explicit rule matched; traffic falls through to implicit deny.",
        matched_rule=None,
        shadowed_rules=[],
    )
