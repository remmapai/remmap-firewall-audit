"""Parsers that turn supported firewall formats into normalized FwRule objects."""

from __future__ import annotations

import ipaddress
import json
import re
import shlex
from dataclasses import dataclass, field

from .model import ALL_PORTS, DefinedObject, FwRule, classify_sources, parse_port_token

FORMATS = (
    "iptables",
    "nftables",
    "ufw",
    "pf",
    "aws-sg",
    "azure-nsg",
    "gcp-firewall",
    "terraform-aws",
    "palo-alto",
    "fortigate",
    "cisco-asa",
    "juniper-srx",
)


class ParseError(ValueError):
    pass


@dataclass
class Policy:
    scope: str
    direction: str
    action: str  # "allow" | "deny"
    line: int | None
    family: int | None = None


@dataclass
class Parsed:
    fmt: str
    rules: list[FwRule] = field(default_factory=list)
    policies: list[Policy] = field(default_factory=list)
    notes: list[tuple[str, str, int | None]] = field(default_factory=list)  # (rule_id, message, line)
    objects: list[DefinedObject] = field(default_factory=list)
    inactive: bool = False


# ---------------------------------------------------------------- detection

def detect_format(text: str, path: str = "") -> str:
    s = text.lstrip()
    low = text.lower()
    if s.startswith("{") or s.startswith("["):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParseError(f"invalid JSON: {exc}") from exc
        return _detect_json(data)
    if (s.startswith("<?xml") or s.startswith("<config") or s.startswith("<devices") or s.startswith("<vsys")) and (
        "<rulebase" in text or "<pre-rulebase" in text or "<security>" in text or "<address>" in text
    ):
        return "palo-alto"
    if re.search(r"(?m)^\s*set\s+security\s+(policies\s+from-zone|address-book|zones\s+security-zone)\b", text):
        return "juniper-srx"
    if re.search(r"(?m)^\s*set\s+(?:(?:shared|vsys\s+\S+|device-group\s+\S+)\s+)?(?:(?:pre-|post-)?rulebase\s+security\s+rules|address\s+\S+\s+ip-(?:netmask|range))\b", text):
        return "palo-alto"
    if re.search(r"(?mi)^\s*config\s+firewall\s+(policy|address|addrgrp|service)\b", text):
        return "fortigate"
    if re.search(r"(?mi)^\s*(?:access-list\s+\S+\s+extended\s+(?:permit|deny)|access-group\s+\S+\s+(?:in|out)\s+interface|object-group\s+(?:network|service)\s+\S+)", text):
        return "cisco-asa"
    if re.search(r'(?m)^\s*resource\s+"aws_(security_group|vpc_security_group_(ingress|egress)_rule|security_group_rule)"', text):
        return "terraform-aws"
    if re.search(r"(?m)^\s*\*(filter|nat|mangle|raw|security)\s*$", text) or re.search(r"(?m)^\s*-P (INPUT|FORWARD|OUTPUT)\b", text):
        return "iptables"
    if re.search(r"(?m)^\s*table\s+(ip|ip6|inet|arp|bridge|netdev)\s+\S+", text) or "nft list ruleset" in low:
        return "nftables"
    if re.search(r"(?mi)^\s*status:\s+(active|inactive)", text) or re.search(r"(?m)^Default:\s+\w+\s+\(incoming\)", text):
        return "ufw"
    if re.search(r"(?m)^\s*(pass|block)\b(\s+(in|out)\b|\s+all\b|\s*$)", text) or re.search(
        r"(?m)^\s*(set skip on|antispoof|scrub|table <)", text
    ):
        return "pf"
    if re.search(r"(?m)^\s*(-A|-I)\s+(INPUT|FORWARD|OUTPUT)\b", text):
        return "iptables"
    raise ParseError("unrecognized firewall format")


def _detect_json(data) -> str:
    items = []
    if isinstance(data, dict):
        if "SecurityGroups" in data:
            return "aws-sg"
        if "securityRules" in data or "defaultSecurityRules" in data:
            return "azure-nsg"
        if "value" in data and isinstance(data["value"], list):
            items = data["value"]
        elif "items" in data and isinstance(data["items"], list):
            items = data["items"]
        else:
            items = [data]
    elif isinstance(data, list):
        items = data
    for it in items:
        if not isinstance(it, dict):
            continue
        if "IpPermissions" in it or "IpPermissionsEgress" in it:
            return "aws-sg"
        props = it.get("properties") if isinstance(it.get("properties"), dict) else {}
        if "securityRules" in props or ("access" in props and "direction" in props) or (
            "access" in it and "direction" in it and "priority" in it
        ):
            return "azure-nsg"
        if "allowed" in it or "denied" in it or "sourceRanges" in it or (
            "direction" in it and str(it.get("direction")).upper() in ("INGRESS", "EGRESS")
        ):
            return "gcp-firewall"
    if isinstance(data, dict) and "networkSecurityGroup" in json.dumps(list(data.keys())):
        return "azure-nsg"
    raise ParseError("JSON does not match AWS security group, Azure NSG, or GCP firewall exports")


# ---------------------------------------------------------------- iptables

_IPT_ACTIONS_ALLOW = {"ACCEPT"}
_IPT_ACTIONS_DENY = {"DROP", "REJECT"}
_IPT_BUILTIN = {"INPUT", "FORWARD", "OUTPUT"}


def _ipt_direction(chain: str) -> str:
    if chain == "OUTPUT":
        return "out"
    if chain == "FORWARD":
        return "forward"
    return "in"


def parse_iptables(text: str, target: str) -> Parsed:
    out = Parsed("iptables")
    v6 = "ip6tables" in text or bool(re.search(r"(?m)^\s*-A\s+\S+.*[0-9a-fA-F]*:[0-9a-fA-F]*:", text))
    table = "filter"
    chains: dict[str, list[FwRule]] = {}
    order = 0
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("*"):
            table = line[1:].strip()
            continue
        if line == "COMMIT":
            continue
        m = re.match(r"^:(\S+)\s+(\S+)", line)
        if m:
            if table == "filter" and m.group(1) in ("INPUT", "FORWARD"):
                pol = m.group(2)
                out.policies.append(
                    Policy(m.group(1), _ipt_direction(m.group(1)), "allow" if pol == "ACCEPT" else "deny", n)
                )
            continue
        try:
            toks = shlex.split(line, comments=True)
        except ValueError:
            toks = line.split()
        if toks and toks[0] in ("iptables", "ip6tables", "iptables-save"):
            toks = toks[1:]
        if not toks or toks[0] not in ("-A", "--append", "-I", "--insert", "-P", "--policy"):
            continue
        if toks[0] in ("-P", "--policy"):
            if len(toks) >= 3 and toks[1] in ("INPUT", "FORWARD"):
                out.policies.append(Policy(toks[1], _ipt_direction(toks[1]), "allow" if toks[2] == "ACCEPT" else "deny", n))
            continue
        if len(toks) < 2:
            continue
        chain = toks[1]
        r = FwRule("iptables", target, n, chain, _ipt_direction(chain), "other", text=line)
        src_tokens: list[str] = []
        i = 2
        ports: list = []
        proto_set = False
        while i < len(toks):
            t = toks[i]
            nxt = toks[i + 1] if i + 1 < len(toks) else ""
            neg = False
            if t == "!":
                neg = True
                i += 1
                if i >= len(toks):
                    break
                t = toks[i]
                nxt = toks[i + 1] if i + 1 < len(toks) else ""
            if t in ("-p", "--protocol"):
                p = nxt.lower()
                if neg or p in ("all", "0"):
                    r.protos = {"any"}
                else:
                    r.protos = {p}
                proto_set = True
                i += 2
                continue
            if t in ("-s", "--source", "--src"):
                if neg:
                    r.src_negated = True
                src_tokens.append(nxt)
                i += 2
                continue
            if t in ("-d", "--destination", "--dst"):
                if nxt.split("/")[0] in ("127.0.0.1", "::1"):
                    r.loopback_only = True
                i += 2
                continue
            if t in ("--dport", "--destination-port", "--dports", "--destination-ports"):
                for part in nxt.split(","):
                    pr = parse_port_token(part)
                    if pr:
                        ports.append(pr)
                i += 2
                continue
            if t in ("-i", "--in-interface"):
                if nxt.rstrip("+") == "lo":
                    r.loopback_only = True
                i += 2
                continue
            if t in ("--ctstate", "--state"):
                states = {s.upper() for s in nxt.split(",")}
                if states and "NEW" not in states and states <= {"ESTABLISHED", "RELATED", "UNTRACKED"}:
                    r.established_only = True
                i += 2
                continue
            if t in ("--match-set",):
                if i + 2 < len(toks) and toks[i + 2] in ("src", "src,src", "dst,src"):
                    if neg:
                        r.src_negated = True
                    else:
                        r.src_unresolved = nxt
                i += 3
                continue
            if t in ("-j", "--jump", "-g", "--goto"):
                tgt = nxt
                if tgt in _IPT_ACTIONS_ALLOW:
                    r.action = "allow"
                elif tgt in _IPT_ACTIONS_DENY:
                    r.action = "deny"
                elif tgt == "RETURN":
                    r.action = "other"
                elif tgt in ("LOG", "NFLOG", "MARK", "CONNMARK", "TRACE", "TCPMSS", "MASQUERADE", "SNAT", "DNAT"):
                    r.action = "other"
                    r.terminal = False
                else:
                    r.action = "jump"
                    r.jump_target = tgt
                i += 2
                continue
            if t in ("-m", "--match", "-o", "--out-interface", "--sport", "--source-port", "--sports", "--comment",
                     "--to-destination", "--to-source", "--reject-with", "--log-prefix", "--icmp-type", "--icmpv6-type",
                     "--limit", "--uid-owner", "--gid-owner", "--dports"):
                i += 2
                continue
            i += 1
        if ports:
            r.ports = ports
        if src_tokens:
            cls = classify_sources(src_tokens)
            if r.src_negated:
                # Negated source: matches everything outside the listed networks.
                r.src_any = False
                r.src_nets = cls["nets"]
            else:
                r.src_any = cls["src_any"]
                r.src_nets = cls["nets"]
                r.non_canonical_any = cls["noncanon"]
                if cls["unresolved"] and not cls["nets"]:
                    r.src_unresolved = cls["unresolved"]
                    r.src_any = False
            if cls["families"]:
                r.families = set(cls["families"])
        if not proto_set:
            r.protos = {"any"}
        if not src_tokens:
            r.families = {6} if v6 else {4}
        order += 1
        r.order = order
        chains.setdefault(chain, []).append(r)
    # Resolve jumps from built-in chains (depth-limited) so rules in user chains are evaluated.
    resolved: list[FwRule] = []

    def walk(chain: str, base: str, depth: int, seen: tuple[str, ...]) -> None:
        for r in chains.get(chain, []):
            if r.action == "jump" and r.jump_target and depth < 4 and r.jump_target not in seen:
                walk(r.jump_target, base, depth + 1, seen + (r.jump_target,))
                continue
            if chain != base:
                import copy

                c = copy.copy(r)
                c.scope = base
                c.direction = _ipt_direction(base)
                resolved.append(c)
            else:
                resolved.append(r)

    for base in ("INPUT", "FORWARD", "OUTPUT"):
        walk(base, base, 0, (base,))
    known = {"INPUT", "FORWARD", "OUTPUT"}
    for ch, rs in chains.items():
        if ch not in known and not any(r.jump_target == ch for lst in chains.values() for r in lst):
            resolved.extend(rs)
    out.rules = resolved
    return out


# ---------------------------------------------------------------- nftables

def _nft_ports(expr: str) -> list | None:
    ports = []
    for part in expr.split(","):
        pr = parse_port_token(part.strip())
        if pr:
            ports.append(pr)
    return ports or None


def parse_nftables(text: str, target: str) -> Parsed:
    out = Parsed("nftables")
    # Join continuation lines and strip comments.
    lines: list[tuple[int, str]] = []
    for n, raw in enumerate(text.splitlines(), 1):
        s = re.sub(r"#.*$", "", raw).strip()
        if s:
            lines.append((n, s))
    family = "inet"
    chain = None
    hook = None
    order = 0
    depth_chain = False
    for n, s in lines:
        m = re.match(r"^table\s+(ip|ip6|inet|arp|bridge|netdev)\s+(\S+)", s)
        if m:
            family = m.group(1)
            continue
        m = re.match(r"^chain\s+(\S+)\s*\{", s)
        if m:
            chain = m.group(1)
            hook = None
            depth_chain = True
            continue
        if s.startswith("}"):
            if depth_chain:
                depth_chain = False
                chain = None
            continue
        if chain is None:
            continue
        m = re.search(r"\bhook\s+(input|forward|output|prerouting|postrouting)\b", s)
        if m:
            hook = m.group(1)
            pm = re.search(r"\bpolicy\s+(accept|drop)\b", s)
            pol = pm.group(1) if pm else "accept"
            if hook in ("input", "forward"):
                direction = "forward" if hook == "forward" else "in"
                fam = 4 if family == "ip" else 6 if family == "ip6" else None
                out.policies.append(Policy(f"{family} {chain}", direction, "allow" if pol == "accept" else "deny", n, fam))
            continue
        if hook is None and not re.search(r"\b(accept|drop|reject|jump|goto)\b", s):
            continue
        direction = {"output": "out", "forward": "forward"}.get(hook or "", "in")
        r = FwRule("nftables", target, n, f"{family} {chain}", direction, "other", text=s)
        if family == "ip":
            r.families = {4}
        elif family == "ip6":
            r.families = {6}
        vm = re.search(r"\bverdict\b", s)
        if re.search(r"\baccept\b", s):
            r.action = "allow"
        elif re.search(r"\b(drop|reject)\b", s):
            r.action = "deny"
        jm = re.search(r"\b(jump|goto)\s+(\S+)", s)
        if jm:
            r.action = "jump"
            r.jump_target = jm.group(2)
        if re.search(r"\b(counter|log|limit|meta|ct)\b", s) and r.action == "other" and not jm:
            r.terminal = False
        protos = set()
        if re.search(r"\btcp\b", s):
            protos.add("tcp")
        if re.search(r"\budp\b", s):
            protos.add("udp")
        pm = re.search(r"\b(?:meta l4proto|ip protocol|ip6 nexthdr)\s+(?:\{\s*)?([a-z0-9,\s-]+?)\s*\}?(?=\s|$)", s)
        if pm and not protos:
            for p in pm.group(1).split(","):
                p = p.strip()
                if p:
                    protos.add(p)
        if protos:
            r.protos = protos
        dm = re.search(r"(?:\b(?:tcp|udp|th)\s+dport|\bdport)\s+(\{[^}]*\}|\S+)", s)
        if dm:
            expr = dm.group(1).strip("{} ")
            # ranges written as "8000-8100"
            r.ports = _nft_ports(expr)
        sm = re.search(r"\b(ip6?|ip6)\s+saddr\s+(!)?\s*(\{[^}]*\}|\S+)", s)
        if not sm:
            sm = re.search(r"\bsaddr\s+(!)?\s*(\{[^}]*\}|\S+)", s)
            neg = sm.group(1) if sm else None
            expr = sm.group(2) if sm else None
            fam_tok = None
        else:
            fam_tok = sm.group(1)
            neg = sm.group(2)
            expr = sm.group(3)
        if expr:
            toks = [t for t in expr.strip("{} ").split(",") if t.strip()]
            if any(t.strip().startswith("@") for t in toks):
                r.src_unresolved = toks[0].strip()
                r.src_any = False
            else:
                cls = classify_sources(toks)
                r.src_nets = cls["nets"]
                r.src_any = cls["src_any"]
                r.non_canonical_any = cls["noncanon"]
                if cls["families"] and family == "inet":
                    r.families = set(cls["families"])
            if neg:
                r.src_negated = True
                r.src_any = False
            if fam_tok == "ip6":
                r.families = {6}
            elif fam_tok == "ip":
                r.families = {4}
        ctm = re.search(r"\bct state\s+(\{[^}]*\}|\S+)", s)
        if ctm:
            states = {x.strip().lower() for x in ctm.group(1).strip("{} ").split(",")}
            if states and "new" not in states and states <= {"established", "related", "untracked"}:
                r.established_only = True
        if re.search(r'\biif(name)?\s+"?lo"?\b', s) or re.search(r"\b(ip|ip6) daddr (127\.0\.0\.1|::1)\b", s):
            r.loopback_only = True
        order += 1
        r.order = order
        out.rules.append(r)
    # Resolve jumps into regular chains.
    by_chain: dict[str, list[FwRule]] = {}
    for r in out.rules:
        by_chain.setdefault(r.scope, []).append(r)
    final: list[FwRule] = []
    jumped = {r.jump_target for r in out.rules if r.jump_target}
    for r in out.rules:
        if r.action == "jump" and r.jump_target:
            key = r.scope.split(" ")[0] + " " + r.jump_target
            for c in by_chain.get(key, []):
                import copy

                cc = copy.copy(c)
                cc.scope = r.scope
                cc.direction = r.direction
                if not cc.src_any or c.src_nets:
                    pass
                elif not r.src_any:
                    cc.src_any = r.src_any
                    cc.src_nets = list(r.src_nets)
                if cc.ports is None and r.ports is not None:
                    cc.ports = list(r.ports)
                if "any" in cc.protos and "any" not in r.protos:
                    cc.protos = set(r.protos)
                final.append(cc)
            continue
        final.append(r)
    out.rules = final
    return out
