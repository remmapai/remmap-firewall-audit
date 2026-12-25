"""Parsers for AWS security groups, Azure NSGs, GCP VPC firewalls, and Terraform AWS security groups."""

from __future__ import annotations

import json
import re
from typing import Any

from .model import FwRule, classify_sources, parse_port_token
from .parsers_linux import Parsed, ParseError

_PROTO_NUM = {"6": "tcp", "17": "udp", "1": "icmp", "58": "ipv6-icmp", "-1": "any", "all": "any"}


def _norm_proto(p: Any) -> set[str]:
    if p is None:
        return {"any"}
    s = str(p).strip().lower()
    s = _PROTO_NUM.get(s, s)
    if s in ("*", "all", "any", ""):
        return {"any"}
    return {s}


def _ports_from(frm: Any, to: Any) -> list | None:
    if frm is None and to is None:
        return None
    try:
        lo = int(frm) if frm is not None else 0
        hi = int(to) if to is not None else 65535
    except (TypeError, ValueError):
        return None
    if lo < 0 or (lo <= 1 and hi == 65535) or (lo == 0 and hi == 0):
        # AWS uses 0/0 (or -1/-1) for "all ports" when the protocol is -1.
        return None
    return [(lo, hi)]


def _apply_sources(r: FwRule, tokens: list[str], unresolved: str | None = None) -> None:
    cls = classify_sources(tokens)
    r.src_any = cls["src_any"]
    r.src_nets = cls["nets"]
    r.non_canonical_any = cls["noncanon"]
    if unresolved and not tokens:
        r.src_unresolved = unresolved
        r.src_any = False
    elif cls["unresolved"] and not cls["nets"] and not cls["src_any"]:
        r.src_unresolved = cls["unresolved"]
        r.src_any = False
    if tokens and cls["families"]:
        r.families = set(cls["families"])


# ---------------------------------------------------------------- AWS

def parse_aws(text: str, target: str) -> Parsed:
    out = Parsed("aws-sg")
    data = json.loads(text)
    groups = data.get("SecurityGroups", []) if isinstance(data, dict) else data
    order = 0
    for g in groups:
        if not isinstance(g, dict):
            continue
        gid = g.get("GroupId") or g.get("GroupName") or "security-group"
        name = g.get("GroupName")
        scope = f"{gid}" + (f" ({name})" if name and name != gid else "")
        for key, direction in (("IpPermissions", "in"), ("IpPermissionsEgress", "out")):
            for perm in g.get(key, []) or []:
                order += 1
                r = FwRule("aws-sg", target, None, scope, direction, "allow", cloud=True, order=order)
                r.protos = _norm_proto(perm.get("IpProtocol"))
                r.ports = _ports_from(perm.get("FromPort"), perm.get("ToPort"))
                if "any" in r.protos:
                    r.ports = None if r.ports is None else r.ports
                tokens: list[str] = []
                descs: list[str] = []
                fams: set[int] = set()
                for rng in perm.get("IpRanges", []) or []:
                    if rng.get("CidrIp"):
                        tokens.append(rng["CidrIp"])
                        fams.add(4)
                    if rng.get("Description"):
                        descs.append(rng["Description"])
                for rng in perm.get("Ipv6Ranges", []) or []:
                    if rng.get("CidrIpv6"):
                        tokens.append(rng["CidrIpv6"])
                        fams.add(6)
                    if rng.get("Description"):
                        descs.append(rng["Description"])
                refs = [p.get("GroupId") for p in perm.get("UserIdGroupPairs", []) or [] if p.get("GroupId")]
                pls = [p.get("PrefixListId") for p in perm.get("PrefixListIds", []) or [] if p.get("PrefixListId")]
                if direction == "in":
                    _apply_sources(r, tokens, unresolved=(refs + pls)[0] if (refs or pls) else None)
                if fams:
                    r.families = fams
                r.description = "; ".join(descs) if descs else None
                r.text = f"{scope} {direction} {','.join(sorted(r.protos))} {r.ports or 'all'} {','.join(tokens) or (refs + pls)}"
                out.rules.append(r)
    return out


# ---------------------------------------------------------------- Azure

_AZ_ANY = {"*", "any", "internet", "0.0.0.0/0", "::/0"}


def _az_list(props: dict, single: str, multi: str) -> list[str]:
    vals = []
    if props.get(single) not in (None, ""):
        vals.append(str(props[single]))
    for v in props.get(multi, []) or []:
        vals.append(str(v))
    return vals


def _az_ports(specs: list[str]) -> list | None:
    if not specs:
        return None
    ranges = []
    for s in specs:
        pr = parse_port_token(s)
        if pr:
            ranges.append(pr)
    if not ranges or (0, 65535) in ranges:
        return None
    return ranges


def _azure_rule(props: dict, name: str, scope: str, target: str, order: int, default: bool) -> FwRule:
    direction = "in" if str(props.get("direction", "Inbound")).lower() == "inbound" else "out"
    access = str(props.get("access", "Allow")).lower()
    r = FwRule("azure-nsg", target, None, scope, direction, "allow" if access == "allow" else "deny", cloud=True, order=order)
    r.protos = _norm_proto(props.get("protocol"))
    r.ports = _az_ports(_az_list(props, "destinationPortRange", "destinationPortRanges"))
    srcs = _az_list(props, "sourceAddressPrefix", "sourceAddressPrefixes")
    asgs = props.get("sourceApplicationSecurityGroups") or []
    if direction == "in":
        if asgs and not srcs:
            r.src_unresolved = "application-security-group"
            r.src_any = False
        else:
            _apply_sources(r, srcs)
    r.description = props.get("description") or None
    try:
        r.order = int(props.get("priority", order))
    except (TypeError, ValueError):
        pass
    r.text = f"{scope}/{name}"
    if default:
        r.description = r.description or "default rule"
    return r


def parse_azure(text: str, target: str) -> Parsed:
    out = Parsed("azure-nsg")
    data = json.loads(text)
    if isinstance(data, dict) and "value" in data:
        nsgs = data["value"]
    elif isinstance(data, list):
        nsgs = data
    else:
        nsgs = [data]
    order = 0
    for nsg in nsgs:
        if not isinstance(nsg, dict):
            continue
        props = nsg.get("properties") if isinstance(nsg.get("properties"), dict) else nsg
        scope = nsg.get("name") or "nsg"
        if "access" in props and "direction" in props:
            order += 1
            out.rules.append(_azure_rule(props, scope, "nsg", target, order, False))
            continue
        # Platform default rules (AllowVNetInBound, DenyAllInBound, ...) are not user configuration.
        for key, default in (("securityRules", False),):
            for rule in props.get(key, []) or []:
                rp = rule.get("properties") if isinstance(rule.get("properties"), dict) else rule
                order += 1
                fr = _azure_rule(rp, rule.get("name", "rule"), scope, target, order, default)
                out.rules.append(fr)
    # Azure evaluates by ascending priority; stable sort within each NSG.
    out.rules.sort(key=lambda r: (r.scope, r.direction, r.order))
    return out


# ---------------------------------------------------------------- GCP

def parse_gcp(text: str, target: str) -> Parsed:
    out = Parsed("gcp-firewall")
    data = json.loads(text)
    if isinstance(data, dict) and "items" in data:
        items = data["items"]
    elif isinstance(data, list):
        items = data
    else:
        items = [data]
    collected: list[FwRule] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        name = it.get("name", "firewall-rule")
        direction = "out" if str(it.get("direction", "INGRESS")).upper() == "EGRESS" else "in"
        try:
            prio = int(it.get("priority", 1000))
        except (TypeError, ValueError):
            prio = 1000
        for key, action in (("allowed", "allow"), ("denied", "deny")):
            for spec in it.get(key, []) or []:
                r = FwRule("gcp-firewall", target, None, it.get("network", "network").split("/")[-1], direction, action,
                           cloud=True, order=prio)
                r.protos = _norm_proto(spec.get("IPProtocol"))
                ports = []
                for p in spec.get("ports", []) or []:
                    pr = parse_port_token(str(p))
                    if pr:
                        ports.append(pr)
                r.ports = None if not ports or (0, 65535) in ports else ports
                if direction == "in":
                    srcs = list(it.get("sourceRanges", []) or [])
                    tags = it.get("sourceTags") or it.get("sourceServiceAccounts")
                    if not srcs and tags:
                        r.src_unresolved = "sourceTags/sourceServiceAccounts"
                        r.src_any = False
                    else:
                        _apply_sources(r, srcs)
                else:
                    pass
                r.disabled = bool(it.get("disabled", False))
                r.description = it.get("description") or None
                r.text = name
                collected.append(r)
    collected.sort(key=lambda r: (r.scope, r.direction, r.order))
    out.rules = collected
    return out


# ---------------------------------------------------------------- Terraform HCL (subset)

def _strip_hcl_comments(text: str) -> str:
    res = []
    for line in text.splitlines():
        s = re.sub(r"\s#.*$", "", line)
        s = re.sub(r"^\s*#.*$", "", s)
        s = re.sub(r"\s//.*$", "", s)
        res.append(s)
    text = "\n".join(res)
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def _blocks(text: str, header_re: str) -> list[tuple[int, str, str]]:
    """Find blocks whose header matches header_re; return (line, header, body)."""
    found = []
    for m in re.finditer(header_re, text):
        start = text.find("{", m.end() - 1)
        if start == -1:
            continue
        depth = 0
        i = start
        in_str = False
        while i < len(text):
            c = text[i]
            if c == '"':
                in_str = not in_str
            elif not in_str:
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        break
            i += 1
        line = text.count("\n", 0, m.start()) + 1
        found.append((line, m.group(0), text[start + 1 : i]))
    return found


def _hcl_attr(body: str, name: str) -> str | None:
    m = re.search(r"(?m)^\s*" + re.escape(name) + r"\s*=\s*(.+?)\s*$", body)
    if not m:
        return None
    return m.group(1).strip()


def _hcl_str(v: str | None) -> str | None:
    if v is None:
        return None
    v = v.strip()
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        return v[1:-1]
    return v


def _hcl_list(v: str | None) -> list[str] | None:
    if v is None:
        return None
    v = v.strip()
    if v.startswith("["):
        inner = v[1 : v.rfind("]")] if "]" in v else v[1:]
        items = []
        for part in re.findall(r'"([^"]*)"|([^,\s]+)', inner):
            items.append(part[0] if part[0] else part[1])
        return items
    return None


def _hcl_int(v: str | None) -> int | None:
    if v is None:
        return None
    try:
        return int(v.strip().strip('"'))
    except ValueError:
        return None


def _tf_sources(body: str) -> tuple[list[str], str | None]:
    toks: list[str] = []
    unresolved = None
    for attr in ("cidr_blocks", "ipv6_cidr_blocks"):
        lst = _hcl_list(_hcl_attr(body, attr))
        if lst:
            toks.extend(lst)
    for attr in ("cidr_ipv4", "cidr_ipv6"):
        v = _hcl_str(_hcl_attr(body, attr))
        if v:
            toks.append(v)
    for attr in ("security_groups", "source_security_group_id", "referenced_security_group_id", "prefix_list_ids"):
        v = _hcl_attr(body, attr)
        if v and not toks:
            unresolved = f"{attr} = {v}"
    if _hcl_attr(body, "self") in ("true",) and not toks:
        unresolved = "self"
    return toks, unresolved


def _remove_nested(body: str) -> str:
    """Remove nested ingress/egress blocks from a security group body so top-level attributes are read correctly."""
    out = body
    for _, _, _ in []:
        pass
    res = []
    i = 0
    for m in re.finditer(r"(?m)^\s*(ingress|egress)\s*\{", body):
        pass
    depth = 0
    buf = []
    skip_depth = None
    j = 0
    lines = body.split("\n")
    skipping = False
    d = 0
    for ln in lines:
        if not skipping and re.match(r"^\s*(ingress|egress)\s*(\{|=)", ln):
            skipping = True
            d = ln.count("{") - ln.count("}") + (ln.count("[") - ln.count("]"))
            if d <= 0:
                skipping = False
            continue
        if skipping:
            d += ln.count("{") - ln.count("}") + ln.count("[") - ln.count("]")
            if d <= 0:
                skipping = False
            continue
        buf.append(ln)
    return "\n".join(buf)


def parse_terraform(text: str, target: str) -> Parsed:
    out = Parsed("terraform-aws")
    text = _strip_hcl_comments(text)
    order = 0

    def add(body: str, line: int, scope: str, direction: str) -> None:
        nonlocal order
        order += 1
        r = FwRule("terraform-aws", target, line, scope, direction, "allow", cloud=True, order=order)
        proto = _hcl_str(_hcl_attr(body, "protocol")) or _hcl_str(_hcl_attr(body, "ip_protocol"))
        r.protos = _norm_proto(proto)
        r.ports = _ports_from(_hcl_int(_hcl_attr(body, "from_port")), _hcl_int(_hcl_attr(body, "to_port")))
        toks, unresolved = _tf_sources(body)
        if direction == "in":
            if not toks and unresolved is None and _hcl_attr(body, "cidr_blocks") is None:
                # dynamic or variable reference
                if re.search(r"cidr_blocks\s*=\s*(var\.|local\.|[a-z_]+\.)", body):
                    unresolved = "variable reference"
            _apply_sources(r, toks, unresolved)
        r.description = _hcl_str(_hcl_attr(body, "description"))
        r.text = scope
        out.rules.append(r)

    for line, header, body in _blocks(text, r'(?m)^\s*resource\s+"aws_security_group"\s+"[^"]+"'):
        scope = re.search(r'"aws_security_group"\s+"([^"]+)"', header).group(1)
        for bl, _, bbody in _blocks(body, r"(?m)^\s*ingress\s*"):
            add(bbody, line + bl, f"aws_security_group.{scope}", "in")
        for bl, _, bbody in _blocks(body, r"(?m)^\s*egress\s*"):
            add(bbody, line + bl, f"aws_security_group.{scope}", "out")
        top = _remove_nested(body)
        for attr, direction in (("ingress", "in"), ("egress", "out")):
            # ingress = [ { ... }, ... ] attribute syntax
            m = re.search(r"(?m)^\s*" + attr + r"\s*=\s*\[", top)
            if m:
                for _, _, bbody in _blocks(top[m.start():], r"\{"):
                    add(bbody, line, f"aws_security_group.{scope}", direction)
    for rtype, direction in (
        ("aws_vpc_security_group_ingress_rule", "in"),
        ("aws_vpc_security_group_egress_rule", "out"),
    ):
        for line, header, body in _blocks(text, r'(?m)^\s*resource\s+"' + rtype + r'"\s+"[^"]+"'):
            scope = re.search(r'"' + rtype + r'"\s+"([^"]+)"', header).group(1)
            add(body, line, f"{rtype}.{scope}", direction)
    for line, header, body in _blocks(text, r'(?m)^\s*resource\s+"aws_security_group_rule"\s+"[^"]+"'):
        scope = re.search(r'"aws_security_group_rule"\s+"([^"]+)"', header).group(1)
        typ = (_hcl_str(_hcl_attr(body, "type")) or "ingress").lower()
        add(body, line, f"aws_security_group_rule.{scope}", "out" if typ == "egress" else "in")
    return out
