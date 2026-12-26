"""Enterprise firewall parsers: Palo Alto PAN-OS (set & XML), FortiGate, Cisco ASA, Juniper SRX."""

from __future__ import annotations

import ipaddress
import re
import shlex
import xml.etree.ElementTree as ET
from typing import Any

from .model import (
    DefinedObject,
    FwRule,
    PortRange,
    classify_sources,
    ip_range_to_cidrs,
    merge_ranges,
    parse_port_token,
)
from .parsers_linux import ParseError, Parsed

# Zone classification heuristics for enterprise zone-based firewalls
_EXTERNAL_ZONES = {"untrust", "untrusted", "outside", "external", "ext", "wan", "internet", "public", "inet", "wan1", "wan2"}
_INTERNAL_ZONES = {"trust", "trusted", "inside", "internal", "int", "lan", "corp", "private", "priv", "mgmt", "management", "app", "db"}


def _infer_zone_direction(src_zones: list[str], dst_zones: list[str]) -> str:
    """Infer 'out' when traffic flows strictly from internal to external zones; else 'forward'."""
    sz = {z.lower() for z in src_zones if z}
    dz = {z.lower() for z in dst_zones if z}
    if sz and dz and "any" not in sz and "any" not in dz:
        if sz <= _INTERNAL_ZONES and dz <= _EXTERNAL_ZONES:
            return "out"
        if sz & _EXTERNAL_ZONES:
            return "in"
    if sz & _EXTERNAL_ZONES:
        return "in"
    return "forward"


def _netmask_to_cidr(ip: str, mask: str) -> str | None:
    """Convert '10.0.0.0 255.255.255.0' into '10.0.0.0/24'."""
    try:
        net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
        return str(net)
    except ValueError:
        return None


def _parse_port_list(spec: str) -> list[PortRange]:
    """Parse comma-separated port specs like '80,443,8000-8080'."""
    out: list[PortRange] = []
    for part in re.split(r"[,\s]+", spec.strip()):
        if not part:
            continue
        # FortiGate port ranges may include ':srcport' suffix
        dst_part = part.split(":", 1)[0]
        pr = parse_port_token(dst_part)
        if pr is not None:
            out.append(pr)
    return merge_ranges(out)


def _expand_addresses(
    names: list[str],
    addr_defs: dict[str, list[str]],
    grp_defs: dict[str, list[str]],
    used_addrs: set[str],
    used_grps: set[str],
) -> list[str]:
    """Recursively expand address objects and address groups into raw CIDR/token strings."""
    result: list[str] = []
    visited: set[str] = set()

    def _walk(item: str) -> None:
        tok = item.strip().strip('"').strip("'")
        if not tok:
            return
        low = tok.lower()
        if low in ("any", "all", "anywhere", "0.0.0.0/0", "::/0", "any4", "any6"):
            result.append(tok)
            return
        if tok in grp_defs:
            used_grps.add(tok)
            if tok in visited:
                return
            visited.add(tok)
            for member in grp_defs[tok]:
                _walk(member)
            return
        if tok in addr_defs:
            used_addrs.add(tok)
            result.extend(addr_defs[tok])
            return
        # Direct IP/CIDR or unresolved symbol
        result.append(tok)

    for n in names:
        _walk(n)
    return result


# Service expansion returns list of (proto, port_ranges_or_None)
ServiceSpec = tuple[str, list[PortRange] | None]


def _expand_services(
    names: list[str],
    svc_defs: dict[str, list[ServiceSpec]],
    grp_defs: dict[str, list[str]],
    builtins: dict[str, list[ServiceSpec]],
    used_svcs: set[str],
    used_grps: set[str],
) -> list[ServiceSpec]:
    """Recursively expand service objects and service groups."""
    result: list[ServiceSpec] = []
    visited: set[str] = set()

    def _walk(item: str) -> None:
        tok = item.strip().strip('"').strip("'")
        if not tok:
            return
        low = tok.lower()
        if low in ("any", "all", "ip"):
            result.append(("any", None))
            return
        if tok in grp_defs:
            used_grps.add(tok)
            if tok in visited:
                return
            visited.add(tok)
            for m in grp_defs[tok]:
                _walk(m)
            return
        if tok in svc_defs:
            used_svcs.add(tok)
            result.extend(svc_defs[tok])
            return
        if low in builtins:
            result.extend(builtins[low])
            return
        if tok in builtins:
            result.extend(builtins[tok])
            return
        # Unknown service: conservatively treat as any/unresolved? No, skip or unknown proto
        result.append(("any", None))

    for n in names:
        _walk(n)
    return result


def _group_service_specs(specs: list[ServiceSpec]) -> list[tuple[set[str], list[PortRange] | None]]:
    """Collapse service specs by protocol so multi-protocol rules stay accurate."""
    if not specs:
        return [({"any"}, None)]
    by_proto: dict[str, list[PortRange] | None] = {}
    for proto, ports in specs:
        p = proto.lower()
        if p == "any" and ports is None:
            return [({"any"}, None)]
        if p not in by_proto:
            by_proto[p] = None if ports is None else list(ports)
        else:
            existing = by_proto[p]
            if existing is None or ports is None:
                by_proto[p] = None
            else:
                by_proto[p] = merge_ranges(existing + ports)
    out: list[tuple[set[str], list[PortRange] | None]] = []
    for p, ports in by_proto.items():
        if ports is not None:
            ports = merge_ranges(ports)
            if len(ports) == 1 and ports[0][0] == 0 and ports[0][1] == 65535:
                ports = None
        out.append(({p}, ports))
    return out


# =========================================================================
# 1. Palo Alto PAN-OS (set format AND XML running-config.xml)
# =========================================================================

_PANOS_BUILTIN_SERVICES: dict[str, list[ServiceSpec]] = {
    "service-http": [("tcp", [(80, 80)])],
    "service-https": [("tcp", [(443, 443)])],
}

_PANOS_APP_DEFAULT_PORTS: dict[str, list[ServiceSpec]] = {
    "ssh": [("tcp", [(22, 22)])],
    "telnet": [("tcp", [(23, 23)])],
    "ms-rdp": [("tcp", [(3389, 3389)])],
    "vnc": [("tcp", [(5900, 5909)])],
    "ms-ds-smb": [("tcp", [(445, 445)])],
    "smb": [("tcp", [(445, 445)])],
    "netbios-ns": [("udp", [(137, 137)])],
    "netbios-dg": [("udp", [(138, 138)])],
    "netbios-ss": [("tcp", [(139, 139)])],
    "mysql": [("tcp", [(3306, 3306)])],
    "postgresql": [("tcp", [(5432, 5432)])],
    "mssql-db": [("tcp", [(1433, 1433)])],
    "oracle": [("tcp", [(1521, 1521)])],
    "mongodb": [("tcp", [(27017, 27017)])],
    "redis": [("tcp", [(6379, 6379)])],
    "ftp": [("tcp", [(21, 21)])],
    "snmp": [("udp", [(161, 162)])],
    "ldap": [("tcp", [(389, 389)])],
    "ldaps": [("tcp", [(636, 636)])],
    "web-browsing": [("tcp", [(80, 80)])],
    "ssl": [("tcp", [(443, 443)])],
    "dns": [("udp", [(53, 53)]), ("tcp", [(53, 53)])],
    "smtp": [("tcp", [(25, 25)])],
    "ntp": [("udp", [(123, 123)])],
    "ping": [("icmp", None)],
    "icmp": [("icmp", None)],
}


def _panos_action(raw: str) -> str:
    low = raw.strip().lower()
    if low == "allow":
        return "allow"
    if low in ("deny", "drop", "reset-client", "reset-server", "reset-both"):
        return "deny"
    return "other"


def _parse_panos_list(tokens: list[str]) -> list[str]:
    """Extract members from PAN-OS '[ a b c ]' or single token."""
    cleaned = [t for t in tokens if t not in ("[", "]")]
    return cleaned


def parse_palo_alto(text: str, target: str) -> Parsed:
    s = text.lstrip()
    if s.startswith("<?xml") or s.startswith("<config") or s.startswith("<devices") or s.startswith("<vsys"):
        return _parse_panos_xml(text, target)
    return _parse_panos_set(text, target)


def _build_panos_parsed(
    target: str,
    addr_defs: dict[str, list[str]],
    addr_lines: dict[str, int | None],
    addrgrp_defs: dict[str, list[str]],
    addrgrp_lines: dict[str, int | None],
    svc_defs: dict[str, list[ServiceSpec]],
    svc_lines: dict[str, int | None],
    svcgrp_defs: dict[str, list[str]],
    svcgrp_lines: dict[str, int | None],
    raw_rules: list[dict[str, Any]],
) -> Parsed:
    parsed = Parsed(fmt="palo-alto")
    used_addrs: set[str] = set()
    used_addrgrps: set[str] = set()
    used_svcs: set[str] = set()
    used_svcgrps: set[str] = set()

    order = 0
    for r in raw_rules:
        name = r["name"]
        scope = r.get("scope") or "security-rules"
        line = r.get("line")
        src_zones = r.get("from") or ["any"]
        dst_zones = r.get("to") or ["any"]
        src_raw = r.get("source") or ["any"]
        dst_raw = r.get("destination") or ["any"]
        svc_raw = r.get("service") or ["any"]
        app_raw = r.get("application") or ["any"]
        action = _panos_action(r.get("action", "allow"))
        disabled = bool(r.get("disabled", False))
        desc = r.get("description") or None
        neg_src = bool(r.get("negate_source", False))
        neg_dst = bool(r.get("negate_destination", False))

        src_tokens = _expand_addresses(src_raw, addr_defs, addrgrp_defs, used_addrs, used_addrgrps)
        dst_tokens = _expand_addresses(dst_raw, addr_defs, addrgrp_defs, used_addrs, used_addrgrps)
        src_cls = classify_sources(src_tokens)
        dst_cls = classify_sources(dst_tokens)

        # Resolve services (handle application-default via application list)
        specs: list[ServiceSpec] = []
        for sv in svc_raw:
            if sv.lower() == "application-default":
                if any(a.lower() == "any" for a in app_raw):
                    specs.append(("any", None))
                else:
                    matched_app = False
                    for app in app_raw:
                        alow = app.lower()
                        if alow in _PANOS_APP_DEFAULT_PORTS:
                            specs.extend(_PANOS_APP_DEFAULT_PORTS[alow])
                            matched_app = True
                    if not matched_app:
                        specs.append(("any", None))
            else:
                specs.extend(
                    _expand_services([sv], svc_defs, svcgrp_defs, _PANOS_BUILTIN_SERVICES, used_svcs, used_svcgrps)
                )

        grouped = _group_service_specs(specs)
        direction = _infer_zone_direction(src_zones, dst_zones)
        families = src_cls["families"] or {4, 6}

        for protos, ports in grouped:
            order += 1
            parsed.rules.append(
                FwRule(
                    fmt="palo-alto",
                    target=target,
                    line=line,
                    scope=scope,
                    direction=direction,
                    action=action,
                    protos=protos,
                    ports=ports,
                    src_nets=src_cls["nets"],
                    src_any=src_cls["src_any"],
                    src_negated=neg_src,
                    src_unresolved=src_cls["unresolved"],
                    non_canonical_any=src_cls["noncanon"],
                    families=families,
                    description=desc,
                    disabled=disabled,
                    order=order,
                    text=name,
                    dst_nets=dst_cls["nets"],
                    dst_any=dst_cls["src_any"],
                    dst_negated=neg_dst,
                    dst_unresolved=dst_cls["unresolved"],
                    src_zones=[z for z in src_zones if z],
                    dst_zones=[z for z in dst_zones if z],
                    rule_name=name,
                )
            )

    # Record defined objects for unused-object detection
    for name in addr_defs:
        parsed.objects.append(DefinedObject(name=name, kind="address", line=addr_lines.get(name), referenced=name in used_addrs))
    for name in addrgrp_defs:
        parsed.objects.append(DefinedObject(name=name, kind="address-group", line=addrgrp_lines.get(name), referenced=name in used_addrgrps))
    for name in svc_defs:
        parsed.objects.append(DefinedObject(name=name, kind="service", line=svc_lines.get(name), referenced=name in used_svcs))
    for name in svcgrp_defs:
        parsed.objects.append(DefinedObject(name=name, kind="service-group", line=svcgrp_lines.get(name), referenced=name in used_svcgrps))

    return parsed


def _parse_panos_set(text: str, target: str) -> Parsed:
    addr_defs: dict[str, list[str]] = {}
    addr_lines: dict[str, int | None] = {}
    addrgrp_defs: dict[str, list[str]] = {}
    addrgrp_lines: dict[str, int | None] = {}
    svc_defs: dict[str, list[ServiceSpec]] = {}
    svc_lines: dict[str, int | None] = {}
    svcgrp_defs: dict[str, list[str]] = {}
    svcgrp_lines: dict[str, int | None] = {}
    rules_map: dict[tuple[str, str], dict[str, Any]] = {}
    rules_order: list[tuple[str, str]] = []

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#") or not line.startswith("set "):
            continue
        try:
            toks = shlex.split(line)
        except ValueError:
            toks = line.split()
        if len(toks) < 3:
            continue
        # Strip leading 'set' and optional context prefix ('shared', 'vsys vsys1', 'device-group dg1')
        idx = 1
        scope_prefix = "security-rules"
        if idx < len(toks) and toks[idx] == "shared":
            idx += 1
        elif idx + 1 < len(toks) and toks[idx] in ("vsys", "device-group"):
            scope_prefix = toks[idx + 1]
            idx += 2
        if idx >= len(toks):
            continue
        rest = toks[idx:]

        # set address <name> ip-netmask|ip-range|fqdn <val>
        if rest[0] == "address" and len(rest) >= 4:
            name, kind, val = rest[1], rest[2], rest[3]
            addr_lines.setdefault(name, lineno)
            if kind == "ip-netmask":
                addr_defs.setdefault(name, []).append(val)
            elif kind == "ip-range" and "-" in val:
                a, b = val.split("-", 1)
                cidrs = ip_range_to_cidrs(a, b)
                addr_defs.setdefault(name, []).extend(cidrs if cidrs else [val])
            else:
                addr_defs.setdefault(name, []).append(val)
            continue

        # set address-group <name> static [ ... ]
        if rest[0] == "address-group" and len(rest) >= 4 and rest[2] == "static":
            name = rest[1]
            addrgrp_lines.setdefault(name, lineno)
            members = _parse_panos_list(rest[3:])
            addrgrp_defs.setdefault(name, []).extend(members)
            continue

        # set service <name> protocol <tcp|udp> port <spec>
        if rest[0] == "service" and len(rest) >= 6 and rest[2] == "protocol":
            name, proto = rest[1], rest[3].lower()
            svc_lines.setdefault(name, lineno)
            if "port" in rest[4:]:
                pidx = rest.index("port", 4)
                if pidx + 1 < len(rest):
                    ports = _parse_port_list(rest[pidx + 1])
                    svc_defs.setdefault(name, []).append((proto, ports if ports else None))
            continue

        # set service-group <name> members [ ... ]
        if rest[0] == "service-group" and len(rest) >= 4 and rest[2] == "members":
            name = rest[1]
            svcgrp_lines.setdefault(name, lineno)
            members = _parse_panos_list(rest[3:])
            svcgrp_defs.setdefault(name, []).extend(members)
            continue

        # set [pre-rulebase|post-rulebase|rulebase] security rules <name> <field> <values...>
        if rest[0] in ("rulebase", "pre-rulebase", "post-rulebase") and len(rest) >= 6:
            if rest[1] == "security" and rest[2] == "rules":
                rb_scope = f"{scope_prefix}/{rest[0]}" if scope_prefix != "security-rules" else rest[0]
                rname = rest[3]
                field = rest[4]
                vals = _parse_panos_list(rest[5:])
                key = (rb_scope, rname)
                if key not in rules_map:
                    rules_map[key] = {"name": rname, "scope": rb_scope, "line": lineno}
                    rules_order.append(key)
                entry = rules_map[key]
                if field in ("from", "to", "source", "destination", "service", "application"):
                    entry.setdefault(field, []).extend(vals)
                elif field == "action" and vals:
                    entry["action"] = vals[0]
                elif field == "disabled" and vals:
                    entry["disabled"] = vals[0].lower() in ("yes", "true", "1")
                elif field == "description" and vals:
                    entry["description"] = " ".join(vals)
                elif field == "negate-source" and vals:
                    entry["negate_source"] = vals[0].lower() in ("yes", "true", "1")
                elif field == "negate-destination" and vals:
                    entry["negate_destination"] = vals[0].lower() in ("yes", "true", "1")

    raw_rules = [rules_map[k] for k in rules_order]
    return _build_panos_parsed(
        target, addr_defs, addr_lines, addrgrp_defs, addrgrp_lines, svc_defs, svc_lines, svcgrp_defs, svcgrp_lines, raw_rules
    )


def _find_xml_entry_lines(text: str) -> dict[str, int]:
    """Map entry name="..." to its first 1-based line number in XML text."""
    out: dict[str, int] = {}
    pat = re.compile(r'<entry\s+name="([^"]+)"')
    for lineno, line in enumerate(text.splitlines(), 1):
        for m in pat.finditer(line):
            out.setdefault(m.group(1), lineno)
    return out


def _xml_members(parent: ET.Element | None, tag: str) -> list[str]:
    if parent is None:
        return []
    node = parent.find(tag)
    if node is None:
        return []
    return [m.text.strip() for m in node.findall("member") if m.text and m.text.strip()]


def _parse_panos_xml(text: str, target: str) -> Parsed:
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ParseError(f"invalid PAN-OS XML: {exc}") from exc

    line_map = _find_xml_entry_lines(text)
    addr_defs: dict[str, list[str]] = {}
    addr_lines: dict[str, int | None] = {}
    addrgrp_defs: dict[str, list[str]] = {}
    addrgrp_lines: dict[str, int | None] = {}
    svc_defs: dict[str, list[ServiceSpec]] = {}
    svc_lines: dict[str, int | None] = {}
    svcgrp_defs: dict[str, list[str]] = {}
    svcgrp_lines: dict[str, int | None] = {}
    raw_rules: list[dict[str, Any]] = []

    def _collect_objects(container: ET.Element) -> None:
        addr_node = container.find("address")
        if addr_node is not None:
            for e in addr_node.findall("entry"):
                name = e.attrib.get("name", "")
                if not name:
                    continue
                addr_lines.setdefault(name, line_map.get(name))
                nm = e.findtext("ip-netmask")
                rng = e.findtext("ip-range")
                fqdn = e.findtext("fqdn")
                if nm:
                    addr_defs.setdefault(name, []).append(nm.strip())
                elif rng and "-" in rng:
                    a, b = rng.strip().split("-", 1)
                    cidrs = ip_range_to_cidrs(a, b)
                    addr_defs.setdefault(name, []).extend(cidrs if cidrs else [rng.strip()])
                elif fqdn:
                    addr_defs.setdefault(name, []).append(fqdn.strip())

        ag_node = container.find("address-group")
        if ag_node is not None:
            for e in ag_node.findall("entry"):
                name = e.attrib.get("name", "")
                if not name:
                    continue
                addrgrp_lines.setdefault(name, line_map.get(name))
                members = _xml_members(e, "static")
                addrgrp_defs.setdefault(name, []).extend(members)

        svc_node = container.find("service")
        if svc_node is not None:
            for e in svc_node.findall("entry"):
                name = e.attrib.get("name", "")
                if not name:
                    continue
                svc_lines.setdefault(name, line_map.get(name))
                proto_node = e.find("protocol")
                if proto_node is not None:
                    for ptag in ("tcp", "udp"):
                        pn = proto_node.find(ptag)
                        if pn is not None:
                            port_txt = pn.findtext("port") or ""
                            ports = _parse_port_list(port_txt)
                            svc_defs.setdefault(name, []).append((ptag, ports if ports else None))

        sg_node = container.find("service-group")
        if sg_node is not None:
            for e in sg_node.findall("entry"):
                name = e.attrib.get("name", "")
                if not name:
                    continue
                svcgrp_lines.setdefault(name, line_map.get(name))
                members = _xml_members(e, "members")
                svcgrp_defs.setdefault(name, []).extend(members)

    def _collect_rulebase(container: ET.Element, scope_label: str) -> None:
        for rb_tag in ("pre-rulebase", "rulebase", "post-rulebase"):
            rb = container.find(rb_tag)
            if rb is None:
                continue
            rules_node = rb.find("security/rules")
            if rules_node is None:
                continue
            for e in rules_node.findall("entry"):
                name = e.attrib.get("name", "")
                if not name:
                    continue
                raw_rules.append(
                    {
                        "name": name,
                        "scope": f"{scope_label}/{rb_tag}" if scope_label else rb_tag,
                        "line": line_map.get(name),
                        "from": _xml_members(e, "from") or ["any"],
                        "to": _xml_members(e, "to") or ["any"],
                        "source": _xml_members(e, "source") or ["any"],
                        "destination": _xml_members(e, "destination") or ["any"],
                        "service": _xml_members(e, "service") or ["any"],
                        "application": _xml_members(e, "application") or ["any"],
                        "action": (e.findtext("action") or "allow").strip(),
                        "disabled": (e.findtext("disabled") or "no").strip().lower() == "yes",
                        "description": (e.findtext("description") or "").strip() or None,
                        "negate_source": (e.findtext("negate-source") or "no").strip().lower() == "yes",
                        "negate_destination": (e.findtext("negate-destination") or "no").strip().lower() == "yes",
                    }
                )

    # Collect from root, shared, vsys entries, and Panorama device-groups
    _collect_objects(root)
    _collect_rulebase(root, "")
    shared = root.find("shared")
    if shared is not None:
        _collect_objects(shared)
        _collect_rulebase(shared, "shared")
    for vsys in root.findall(".//vsys/entry"):
        vname = vsys.attrib.get("name", "vsys1")
        _collect_objects(vsys)
        _collect_rulebase(vsys, vname)
    for dg in root.findall(".//device-group/entry"):
        dgname = dg.attrib.get("name", "device-group")
        _collect_objects(dg)
        _collect_rulebase(dg, dgname)

    return _build_panos_parsed(
        target, addr_defs, addr_lines, addrgrp_defs, addrgrp_lines, svc_defs, svc_lines, svcgrp_defs, svcgrp_lines, raw_rules
    )


# =========================================================================
# 2. FortiGate (FortiOS CLI config)
# =========================================================================

_FORTIGATE_BUILTIN_SERVICES: dict[str, list[ServiceSpec]] = {
    "all": [("any", None)],
    "all_tcp": [("tcp", None)],
    "all_udp": [("udp", None)],
    "all_icmp": [("icmp", None)],
    "ping": [("icmp", None)],
    "ssh": [("tcp", [(22, 22)])],
    "telnet": [("tcp", [(23, 23)])],
    "rdp": [("tcp", [(3389, 3389)])],
    "vnc": [("tcp", [(5900, 5909)])],
    "smb": [("tcp", [(445, 445)])],
    "http": [("tcp", [(80, 80)])],
    "https": [("tcp", [(443, 443)])],
    "dns": [("udp", [(53, 53)]), ("tcp", [(53, 53)])],
    "ftp": [("tcp", [(21, 21)])],
    "snmp": [("udp", [(161, 162)])],
    "ldap": [("tcp", [(389, 389)])],
    "ldaps": [("tcp", [(636, 636)])],
    "mysql": [("tcp", [(3306, 3306)])],
    "postgresql": [("tcp", [(5432, 5432)])],
    "ms-sql": [("tcp", [(1433, 1433)])],
    "mssql": [("tcp", [(1433, 1433)])],
    "smtp": [("tcp", [(25, 25)])],
    "ntp": [("udp", [(123, 123)])],
    "syslog": [("udp", [(514, 514)])],
}


def parse_fortigate(text: str, target: str) -> Parsed:
    parsed = Parsed(fmt="fortigate")
    addr_defs: dict[str, list[str]] = {}
    addr_lines: dict[str, int | None] = {}
    addrgrp_defs: dict[str, list[str]] = {}
    addrgrp_lines: dict[str, int | None] = {}
    svc_defs: dict[str, list[ServiceSpec]] = {}
    svc_lines: dict[str, int | None] = {}
    svcgrp_defs: dict[str, list[str]] = {}
    svcgrp_lines: dict[str, int | None] = {}
    policies: list[dict[str, Any]] = []

    section: str | None = None
    cur: dict[str, Any] | None = None
    cur_name: str = ""
    cur_line: int | None = None

    def _flush_entry() -> None:
        nonlocal cur, cur_name, cur_line
        if cur is None or section is None:
            cur = None
            return
        if section == "address":
            addr_lines.setdefault(cur_name, cur_line)
            if "subnet" in cur and len(cur["subnet"]) >= 2:
                cidr = _netmask_to_cidr(cur["subnet"][0], cur["subnet"][1])
                addr_defs[cur_name] = [cidr] if cidr else [cur["subnet"][0]]
            elif "subnet" in cur and len(cur["subnet"]) == 1:
                addr_defs[cur_name] = [cur["subnet"][0]]
            elif "start-ip" in cur and "end-ip" in cur:
                cidrs = ip_range_to_cidrs(cur["start-ip"][0], cur["end-ip"][0])
                addr_defs[cur_name] = cidrs if cidrs else [cur["start-ip"][0]]
            elif "fqdn" in cur:
                addr_defs[cur_name] = [cur["fqdn"][0]]
            else:
                addr_defs[cur_name] = ["0.0.0.0/0"] if cur_name.lower() == "all" else [cur_name]
        elif section == "addrgrp":
            addrgrp_lines.setdefault(cur_name, cur_line)
            addrgrp_defs[cur_name] = list(cur.get("member", []))
        elif section == "service_custom":
            svc_lines.setdefault(cur_name, cur_line)
            specs: list[ServiceSpec] = []
            if "tcp-portrange" in cur:
                ports = _parse_port_list(" ".join(cur["tcp-portrange"]))
                specs.append(("tcp", ports if ports else None))
            if "udp-portrange" in cur:
                ports = _parse_port_list(" ".join(cur["udp-portrange"]))
                specs.append(("udp", ports if ports else None))
            if not specs:
                proto = (cur.get("protocol", ["any"])[0]).lower()
                if "icmp" in proto:
                    specs.append(("icmp", None))
                else:
                    specs.append(("any", None))
            svc_defs[cur_name] = specs
        elif section == "service_group":
            svcgrp_lines.setdefault(cur_name, cur_line)
            svcgrp_defs[cur_name] = list(cur.get("member", []))
        elif section == "policy":
            cur["_id"] = cur_name
            cur["_line"] = cur_line
            policies.append(cur)
        cur = None

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        low = line.lower()
        if low.startswith("config firewall address"):
            section = "address"
            cur = None
            continue
        if low.startswith("config firewall addrgrp"):
            section = "addrgrp"
            cur = None
            continue
        if low.startswith("config firewall service custom"):
            section = "service_custom"
            cur = None
            continue
        if low.startswith("config firewall service group"):
            section = "service_group"
            cur = None
            continue
        if low.startswith("config firewall policy"):
            section = "policy"
            cur = None
            continue
        if low.startswith("config "):
            _flush_entry()
            section = None
            continue
        if low == "end":
            _flush_entry()
            section = None
            continue
        if section is None:
            continue
        if low == "next":
            _flush_entry()
            continue
        try:
            toks = shlex.split(line)
        except ValueError:
            toks = line.split()
        if not toks:
            continue
        if toks[0].lower() == "edit" and len(toks) >= 2:
            _flush_entry()
            cur_name = toks[1]
            cur_line = lineno
            cur = {}
            continue
        if toks[0].lower() == "set" and len(toks) >= 3 and cur is not None:
            key = toks[1].lower()
            cur[key] = toks[2:]

    _flush_entry()

    used_addrs: set[str] = set()
    used_addrgrps: set[str] = set()
    used_svcs: set[str] = set()
    used_svcgrps: set[str] = set()

    order = 0
    for pol in policies:
        pid = pol["_id"]
        pname = pol.get("name", [f"policy-{pid}"])[0]
        line = pol["_line"]
        src_zones = pol.get("srcintf", ["any"])
        dst_zones = pol.get("dstintf", ["any"])
        src_raw = pol.get("srcaddr", ["all"])
        dst_raw = pol.get("dstaddr", ["all"])
        svc_raw = pol.get("service", ["ALL"])
        raw_action = (pol.get("action", ["deny"])[0]).lower()
        action = "allow" if raw_action == "accept" else "deny" if raw_action == "deny" else "other"
        disabled = (pol.get("status", ["enable"])[0]).lower() == "disable"
        desc = " ".join(pol.get("comments", [])) or None
        neg_src = (pol.get("srcaddr-negate", ["disable"])[0]).lower() == "enable"
        neg_dst = (pol.get("dstaddr-negate", ["disable"])[0]).lower() == "enable"

        src_tokens = _expand_addresses(src_raw, addr_defs, addrgrp_defs, used_addrs, used_addrgrps)
        dst_tokens = _expand_addresses(dst_raw, addr_defs, addrgrp_defs, used_addrs, used_addrgrps)
        src_cls = classify_sources(src_tokens)
        dst_cls = classify_sources(dst_tokens)

        specs = _expand_services(svc_raw, svc_defs, svcgrp_defs, _FORTIGATE_BUILTIN_SERVICES, used_svcs, used_svcgrps)
        grouped = _group_service_specs(specs)
        direction = _infer_zone_direction(src_zones, dst_zones)
        families = src_cls["families"] or {4, 6}

        for protos, ports in grouped:
            order += 1
            parsed.rules.append(
                FwRule(
                    fmt="fortigate",
                    target=target,
                    line=line,
                    scope="firewall-policy",
                    direction=direction,
                    action=action,
                    protos=protos,
                    ports=ports,
                    src_nets=src_cls["nets"],
                    src_any=src_cls["src_any"],
                    src_negated=neg_src,
                    src_unresolved=src_cls["unresolved"],
                    non_canonical_any=src_cls["noncanon"],
                    families=families,
                    description=desc,
                    disabled=disabled,
                    order=order,
                    text=pname,
                    dst_nets=dst_cls["nets"],
                    dst_any=dst_cls["src_any"],
                    dst_negated=neg_dst,
                    dst_unresolved=dst_cls["unresolved"],
                    src_zones=[z for z in src_zones if z],
                    dst_zones=[z for z in dst_zones if z],
                    rule_name=pname,
                )
            )

    for name in addr_defs:
        if name.lower() == "all":
            continue
        parsed.objects.append(DefinedObject(name=name, kind="address", line=addr_lines.get(name), referenced=name in used_addrs))
    for name in addrgrp_defs:
        parsed.objects.append(DefinedObject(name=name, kind="address-group", line=addrgrp_lines.get(name), referenced=name in used_addrgrps))
    for name in svc_defs:
        parsed.objects.append(DefinedObject(name=name, kind="service", line=svc_lines.get(name), referenced=name in used_svcs))
    for name in svcgrp_defs:
        parsed.objects.append(DefinedObject(name=name, kind="service-group", line=svcgrp_lines.get(name), referenced=name in used_svcgrps))

    return parsed


# =========================================================================
# 3. Cisco ASA (access-list, object, object-group, access-group)
# =========================================================================

_ASA_PORT_NAMES: dict[str, int] = {
    "ftp-data": 20, "ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25,
    "domain": 53, "www": 80, "http": 80, "pop3": 110, "ntp": 123,
    "netbios-ns": 137, "netbios-dgm": 138, "netbios-ssn": 139, "imap4": 143,
    "snmp": 161, "snmptrap": 162, "bgp": 179, "ldap": 389, "https": 443,
    "cifs": 445, "smb": 445, "syslog": 514, "ldaps": 636, "sqlnet": 1521,
    "rdp": 3389, "mysql": 3306, "postgresql": 5432, "sip": 5060,
}


def _asa_port_num(tok: str) -> int | None:
    low = tok.lower()
    if low in _ASA_PORT_NAMES:
        return _ASA_PORT_NAMES[low]
    try:
        p = int(low)
        return p if 0 <= p <= 65535 else None
    except ValueError:
        return None


def _asa_parse_port_clause(toks: list[str], idx: int) -> tuple[list[PortRange] | None, int]:
    """Parse eq/range/gt/lt/neq port clause starting at toks[idx]."""
    if idx >= len(toks):
        return None, idx
    op = toks[idx].lower()
    if op == "eq" and idx + 1 < len(toks):
        p = _asa_port_num(toks[idx + 1])
        return ([(p, p)] if p is not None else None), idx + 2
    if op == "range" and idx + 2 < len(toks):
        a = _asa_port_num(toks[idx + 1])
        b = _asa_port_num(toks[idx + 2])
        if a is not None and b is not None:
            return [(min(a, b), max(a, b))], idx + 3
        return None, idx + 3
    if op == "gt" and idx + 1 < len(toks):
        p = _asa_port_num(toks[idx + 1])
        return ([(min(p + 1, 65535), 65535)] if p is not None else None), idx + 2
    if op == "lt" and idx + 1 < len(toks):
        p = _asa_port_num(toks[idx + 1])
        return ([(0, max(p - 1, 0))] if p is not None else None), idx + 2
    return None, idx


def _asa_parse_endpoint(toks: list[str], idx: int) -> tuple[list[str], int]:
    """Parse an ASA ACL source or destination operand."""
    if idx >= len(toks):
        return ["any"], idx
    t = toks[idx].lower()
    if t in ("any", "any4", "any6"):
        return [t], idx + 1
    if t == "host" and idx + 1 < len(toks):
        return [toks[idx + 1]], idx + 2
    if t in ("object", "object-group") and idx + 1 < len(toks):
        return [toks[idx + 1]], idx + 2
    # ip + netmask
    if idx + 1 < len(toks):
        cidr = _netmask_to_cidr(toks[idx], toks[idx + 1])
        if cidr is not None:
            return [cidr], idx + 2
    return [toks[idx]], idx + 1


def parse_cisco_asa(text: str, target: str) -> Parsed:
    parsed = Parsed(fmt="cisco-asa")
    addr_defs: dict[str, list[str]] = {}
    addr_lines: dict[str, int | None] = {}
    addrgrp_defs: dict[str, list[str]] = {}
    addrgrp_lines: dict[str, int | None] = {}
    svc_defs: dict[str, list[ServiceSpec]] = {}
    svc_lines: dict[str, int | None] = {}
    svcgrp_defs: dict[str, list[str]] = {}
    svcgrp_lines: dict[str, int | None] = {}

    # access-group mapping: acl_name -> (direction, interface)
    acl_bindings: dict[str, tuple[str, str]] = {}
    raw_aces: list[tuple[int, str, list[str], str | None]] = []
    pending_remark: dict[str, str] = {}

    block_kind: str | None = None
    block_name: str = ""
    block_proto: str = "any"

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("!"):
            continue
        is_indented = raw_line[:1].isspace()
        toks = stripped.split()
        low0 = toks[0].lower()

        if not is_indented:
            block_kind = None
            if low0 == "object" and len(toks) >= 3:
                sub = toks[1].lower()
                if sub == "network":
                    block_kind = "obj_net"
                    block_name = toks[2]
                    addr_lines.setdefault(block_name, lineno)
                    addr_defs.setdefault(block_name, [])
                elif sub == "service":
                    block_kind = "obj_svc"
                    block_name = toks[2]
                    svc_lines.setdefault(block_name, lineno)
                    svc_defs.setdefault(block_name, [])
                continue
            if low0 == "object-group" and len(toks) >= 3:
                sub = toks[1].lower()
                if sub == "network":
                    block_kind = "grp_net"
                    block_name = toks[2]
                    addrgrp_lines.setdefault(block_name, lineno)
                    addrgrp_defs.setdefault(block_name, [])
                elif sub == "service":
                    block_kind = "grp_svc"
                    block_name = toks[2]
                    block_proto = toks[3].lower() if len(toks) >= 4 else "any"
                    svcgrp_lines.setdefault(block_name, lineno)
                    svcgrp_defs.setdefault(block_name, [])
                    svc_defs.setdefault(block_name, [])
                continue
            if low0 == "access-group" and len(toks) >= 5:
                # access-group <acl> in|out interface <iface>
                acl_name = toks[1]
                direction = "in" if toks[2].lower() == "in" else "out"
                iface = toks[4]
                acl_bindings[acl_name] = (direction, iface)
                continue
            if low0 == "access-list" and len(toks) >= 4:
                acl_name = toks[1]
                if toks[2].lower() == "remark":
                    pending_remark[acl_name] = stripped.split("remark", 1)[1].strip()
                    continue
                if toks[2].lower() == "extended" and len(toks) >= 6:
                    rem = pending_remark.pop(acl_name, None)
                    raw_aces.append((lineno, acl_name, toks[3:], rem))
                continue
        else:
            if block_kind == "obj_net":
                if low0 == "host" and len(toks) >= 2:
                    addr_defs[block_name].append(toks[1])
                elif low0 == "subnet" and len(toks) >= 3:
                    cidr = _netmask_to_cidr(toks[1], toks[2])
                    addr_defs[block_name].append(cidr if cidr else toks[1])
                elif low0 == "range" and len(toks) >= 3:
                    cidrs = ip_range_to_cidrs(toks[1], toks[2])
                    addr_defs[block_name].extend(cidrs if cidrs else [toks[1]])
                elif low0 == "fqdn" and len(toks) >= 2:
                    addr_defs[block_name].append(toks[-1])
            elif block_kind == "obj_svc":
                if low0 == "service" and len(toks) >= 2:
                    proto = toks[1].lower()
                    if proto == "ip":
                        proto = "any"
                    ports = None
                    if "destination" in [x.lower() for x in toks]:
                        didx = [x.lower() for x in toks].index("destination")
                        ports, _ = _asa_parse_port_clause(toks, didx + 1)
                    svc_defs[block_name].append((proto, ports))
            elif block_kind == "grp_net":
                if low0 == "network-object" and len(toks) >= 3:
                    if toks[1].lower() == "host":
                        addrgrp_defs[block_name].append(toks[2])
                    elif toks[1].lower() == "object":
                        addrgrp_defs[block_name].append(toks[2])
                    else:
                        cidr = _netmask_to_cidr(toks[1], toks[2])
                        addrgrp_defs[block_name].append(cidr if cidr else toks[1])
                elif low0 == "group-object" and len(toks) >= 2:
                    addrgrp_defs[block_name].append(toks[1])
            elif block_kind == "grp_svc":
                if low0 == "port-object" and len(toks) >= 3:
                    ports, _ = _asa_parse_port_clause(toks, 1)
                    protos = ["tcp", "udp"] if block_proto == "tcp-udp" else [block_proto]
                    for p in protos:
                        svc_defs[block_name].append((p, ports))
                elif low0 == "service-object" and len(toks) >= 2:
                    if toks[1].lower() == "object" and len(toks) >= 3:
                        svcgrp_defs[block_name].append(toks[2])
                    else:
                        proto = toks[1].lower()
                        if proto == "ip":
                            proto = "any"
                        ports = None
                        lows = [x.lower() for x in toks]
                        if "destination" in lows:
                            ports, _ = _asa_parse_port_clause(toks, lows.index("destination") + 1)
                        elif len(toks) >= 4:
                            ports, _ = _asa_parse_port_clause(toks, 2)
                        protos = ["tcp", "udp"] if proto == "tcp-udp" else [proto]
                        for p in protos:
                            svc_defs[block_name].append((p, ports))
                elif low0 == "group-object" and len(toks) >= 2:
                    svcgrp_defs[block_name].append(toks[1])

    used_addrs: set[str] = set()
    used_addrgrps: set[str] = set()
    used_svcs: set[str] = set()
    used_svcgrps: set[str] = set()

    order = 0
    for lineno, acl_name, ace_toks, remark in raw_aces:
        raw_action = ace_toks[0].lower()
        action = "allow" if raw_action == "permit" else "deny" if raw_action == "deny" else "other"
        disabled = "inactive" in [t.lower() for t in ace_toks]
        idx = 1
        svc_specs: list[ServiceSpec] = []
        if idx < len(ace_toks) and ace_toks[idx].lower() in ("object-group", "object"):
            svc_name = ace_toks[idx + 1] if idx + 1 < len(ace_toks) else ""
            idx += 2
            if svc_name in svcgrp_defs and svcgrp_defs[svc_name]:
                svc_specs.extend(_expand_services([svc_name], svc_defs, svcgrp_defs, {}, used_svcs, used_svcgrps))
            if svc_name in svc_defs and svc_defs[svc_name]:
                used_svcs.add(svc_name)
                used_svcgrps.add(svc_name)
                svc_specs.extend(svc_defs[svc_name])
            if not svc_specs:
                svc_specs.append(("any", None))
        else:
            proto = ace_toks[idx].lower() if idx < len(ace_toks) else "any"
            idx += 1
            if proto in ("ip", "any"):
                proto = "any"
            svc_specs = [(proto, None)]

        src_raw, idx = _asa_parse_endpoint(ace_toks, idx)
        # Skip optional source port clause if followed by another endpoint? Usually dst comes next
        dst_raw, idx = _asa_parse_endpoint(ace_toks, idx)

        # Optional destination port or service object-group at tail
        if idx < len(ace_toks):
            tail_low = ace_toks[idx].lower()
            if tail_low in ("eq", "range", "gt", "lt"):
                ports, idx = _asa_parse_port_clause(ace_toks, idx)
                svc_specs = [(p, ports) for p, _ in svc_specs]
            elif tail_low == "object-group" and idx + 1 < len(ace_toks):
                sg = ace_toks[idx + 1]
                used_svcgrps.add(sg)
                used_svcs.add(sg)
                extra: list[ServiceSpec] = []
                if sg in svc_defs and svc_defs[sg]:
                    extra.extend(svc_defs[sg])
                if sg in svcgrp_defs and svcgrp_defs[sg]:
                    extra.extend(_expand_services([sg], svc_defs, svcgrp_defs, {}, used_svcs, used_svcgrps))
                if extra:
                    svc_specs = extra

        src_tokens = _expand_addresses(src_raw, addr_defs, addrgrp_defs, used_addrs, used_addrgrps)
        dst_tokens = _expand_addresses(dst_raw, addr_defs, addrgrp_defs, used_addrs, used_addrgrps)
        src_cls = classify_sources(src_tokens)
        dst_cls = classify_sources(dst_tokens)

        direction = "in"
        src_zones: list[str] = []
        dst_zones: list[str] = []
        if acl_name in acl_bindings:
            bdir, iface = acl_bindings[acl_name]
            direction = bdir
            if bdir == "in":
                src_zones = [iface]
            else:
                dst_zones = [iface]
            # If inbound on an internal interface (e.g. inside), treat as forward/egress depending on context
            if bdir == "in" and iface.lower() in _INTERNAL_ZONES:
                direction = "out" if dst_cls["src_any"] else "forward"

        grouped = _group_service_specs(svc_specs)
        families = src_cls["families"] or {4}
        ace_label = f"{acl_name} {' '.join(ace_toks[:6])}"

        for protos, ports in grouped:
            order += 1
            parsed.rules.append(
                FwRule(
                    fmt="cisco-asa",
                    target=target,
                    line=lineno,
                    scope=acl_name,
                    direction=direction,
                    action=action,
                    protos=protos,
                    ports=ports,
                    src_nets=src_cls["nets"],
                    src_any=src_cls["src_any"],
                    src_unresolved=src_cls["unresolved"],
                    non_canonical_any=src_cls["noncanon"],
                    families=families,
                    description=remark,
                    disabled=disabled,
                    order=order,
                    text=ace_label,
                    dst_nets=dst_cls["nets"],
                    dst_any=dst_cls["src_any"],
                    dst_unresolved=dst_cls["unresolved"],
                    src_zones=src_zones,
                    dst_zones=dst_zones,
                    rule_name=f"{acl_name}#{order}",
                )
            )

    for name in addr_defs:
        parsed.objects.append(DefinedObject(name=name, kind="address", line=addr_lines.get(name), referenced=name in used_addrs))
    for name in addrgrp_defs:
        parsed.objects.append(DefinedObject(name=name, kind="address-group", line=addrgrp_lines.get(name), referenced=name in used_addrgrps))
    for name in svc_defs:
        if name in svcgrp_lines:
            # object-group service recorded below
            continue
        parsed.objects.append(DefinedObject(name=name, kind="service", line=svc_lines.get(name), referenced=name in used_svcs))
    for name in svcgrp_lines:
        parsed.objects.append(
            DefinedObject(
                name=name,
                kind="service-group",
                line=svcgrp_lines.get(name),
                referenced=(name in used_svcgrps or name in used_svcs),
            )
        )

    return parsed


# =========================================================================
# 4. Juniper SRX (Junos set format)
# =========================================================================

_JUNOS_BUILTIN_APPS: dict[str, list[ServiceSpec]] = {
    "any": [("any", None)],
    "junos-ssh": [("tcp", [(22, 22)])],
    "junos-telnet": [("tcp", [(23, 23)])],
    "junos-http": [("tcp", [(80, 80)])],
    "junos-https": [("tcp", [(443, 443)])],
    "junos-ftp": [("tcp", [(21, 21)])],
    "junos-dns-udp": [("udp", [(53, 53)])],
    "junos-dns-tcp": [("tcp", [(53, 53)])],
    "junos-icmp-all": [("icmp", None)],
    "junos-ping": [("icmp", None)],
    "junos-rdp": [("tcp", [(3389, 3389)])],
    "junos-ms-rdp": [("tcp", [(3389, 3389)])],
    "junos-smb-session": [("tcp", [(445, 445)])],
    "junos-mysql": [("tcp", [(3306, 3306)])],
    "junos-postgresql": [("tcp", [(5432, 5432)])],
    "junos-ms-sql": [("tcp", [(1433, 1433)])],
    "junos-snmp": [("udp", [(161, 162)])],
    "junos-ldap": [("tcp", [(389, 389)])],
    "junos-ldaps": [("tcp", [(636, 636)])],
    "junos-smtp": [("tcp", [(25, 25)])],
    "junos-ntp": [("udp", [(123, 123)])],
    "junos-syslog": [("udp", [(514, 514)])],
}


def parse_juniper_srx(text: str, target: str) -> Parsed:
    parsed = Parsed(fmt="juniper-srx")
    addr_defs: dict[str, list[str]] = {}
    addr_lines: dict[str, int | None] = {}
    addrgrp_defs: dict[str, list[str]] = {}
    addrgrp_lines: dict[str, int | None] = {}
    app_defs_raw: dict[str, dict[str, Any]] = {}
    app_lines: dict[str, int | None] = {}
    appgrp_defs: dict[str, list[str]] = {}
    appgrp_lines: dict[str, int | None] = {}

    # policy key: (from_zone, to_zone, policy_name)
    pol_map: dict[tuple[str, str, str], dict[str, Any]] = {}
    pol_order: list[tuple[str, str, str]] = []
    deactivated: set[tuple[str, str, str]] = set()

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            toks = shlex.split(line)
        except ValueError:
            toks = line.split()
        if len(toks) < 4:
            continue

        if toks[0] == "deactivate" and len(toks) >= 8:
            # deactivate security policies from-zone X to-zone Y policy Z
            if toks[1:4] == ["security", "policies", "from-zone"] and toks[5] == "to-zone" and toks[7] == "policy" and len(toks) >= 9:
                deactivated.add((toks[4], toks[6], toks[8]))
            continue

        if toks[0] != "set":
            continue

        # set security address-book <book> address <name> <cidr>
        if len(toks) >= 7 and toks[1:3] == ["security", "address-book"]:
            kind = toks[4]
            name = toks[5]
            if kind == "address":
                addr_lines.setdefault(name, lineno)
                addr_defs.setdefault(name, []).append(toks[6])
            elif kind == "address-set" and len(toks) >= 8:
                addrgrp_lines.setdefault(name, lineno)
                addrgrp_defs.setdefault(name, []).append(toks[7])
            continue

        # set security zones security-zone <zone> address-book address <name> <cidr>
        if len(toks) >= 9 and toks[1:4] == ["security", "zones", "security-zone"] and toks[5] == "address-book":
            kind = toks[6]
            name = toks[7]
            if kind == "address":
                addr_lines.setdefault(name, lineno)
                addr_defs.setdefault(name, []).append(toks[8])
            elif kind == "address-set" and len(toks) >= 10:
                addrgrp_lines.setdefault(name, lineno)
                addrgrp_defs.setdefault(name, []).append(toks[9])
            continue

        # set applications application <name> protocol|destination-port <val>
        if len(toks) >= 6 and toks[1] == "applications":
            if toks[2] == "application":
                aname = toks[3]
                app_lines.setdefault(aname, lineno)
                entry = app_defs_raw.setdefault(aname, {"proto": "any", "ports": []})
                i = 4
                while i + 1 < len(toks):
                    if toks[i] == "protocol":
                        entry["proto"] = toks[i + 1].lower()
                        i += 2
                    elif toks[i] == "destination-port":
                        entry["ports"].extend(_parse_port_list(toks[i + 1]))
                        i += 2
                    else:
                        i += 1
            elif toks[2] == "application-set" and len(toks) >= 6:
                gname = toks[3]
                appgrp_lines.setdefault(gname, lineno)
                if toks[4] in ("application", "application-set"):
                    appgrp_defs.setdefault(gname, []).append(toks[5])
            continue

        # set security policies from-zone <fz> to-zone <tz> policy <pname> ...
        if len(toks) >= 10 and toks[1:4] == ["security", "policies", "from-zone"] and toks[5] == "to-zone" and toks[7] == "policy":
            fz, tz, pname = toks[4], toks[6], toks[8]
            key = (fz, tz, pname)
            if key not in pol_map:
                pol_map[key] = {
                    "from": fz,
                    "to": tz,
                    "name": pname,
                    "line": lineno,
                    "src": [],
                    "dst": [],
                    "apps": [],
                    "action": "deny",
                    "description": None,
                }
                pol_order.append(key)
            p = pol_map[key]
            rest = toks[9:]
            if rest[0] == "match" and len(rest) >= 3:
                mfield = rest[1]
                mvals = [v for v in rest[2:] if v not in ("[", "]")]
                if mfield == "source-address":
                    p["src"].extend(mvals)
                elif mfield == "destination-address":
                    p["dst"].extend(mvals)
                elif mfield == "application":
                    p["apps"].extend(mvals)
            elif rest[0] == "then" and len(rest) >= 2:
                act = rest[1].lower()
                if act == "permit":
                    p["action"] = "allow"
                elif act in ("deny", "reject"):
                    p["action"] = "deny"
            elif rest[0] == "description" and len(rest) >= 2:
                p["description"] = " ".join(rest[1:])

    # Convert custom applications into ServiceSpec map
    svc_defs: dict[str, list[ServiceSpec]] = {}
    for aname, info in app_defs_raw.items():
        ports = merge_ranges(info["ports"]) if info["ports"] else None
        svc_defs[aname] = [(info["proto"], ports)]

    used_addrs: set[str] = set()
    used_addrgrps: set[str] = set()
    used_svcs: set[str] = set()
    used_svcgrps: set[str] = set()

    order = 0
    for key in pol_order:
        p = pol_map[key]
        fz, tz, pname = key
        src_tokens = _expand_addresses(p["src"] or ["any"], addr_defs, addrgrp_defs, used_addrs, used_addrgrps)
        dst_tokens = _expand_addresses(p["dst"] or ["any"], addr_defs, addrgrp_defs, used_addrs, used_addrgrps)
        src_cls = classify_sources(src_tokens)
        dst_cls = classify_sources(dst_tokens)

        specs = _expand_services(p["apps"] or ["any"], svc_defs, appgrp_defs, _JUNOS_BUILTIN_APPS, used_svcs, used_svcgrps)
        grouped = _group_service_specs(specs)
        direction = _infer_zone_direction([fz], [tz])
        families = src_cls["families"] or {4, 6}
        scope = f"{fz}->{tz}"

        for protos, ports in grouped:
            order += 1
            parsed.rules.append(
                FwRule(
                    fmt="juniper-srx",
                    target=target,
                    line=p["line"],
                    scope=scope,
                    direction=direction,
                    action=p["action"],
                    protos=protos,
                    ports=ports,
                    src_nets=src_cls["nets"],
                    src_any=src_cls["src_any"],
                    src_unresolved=src_cls["unresolved"],
                    non_canonical_any=src_cls["noncanon"],
                    families=families,
                    description=p["description"],
                    disabled=key in deactivated,
                    order=order,
                    text=pname,
                    dst_nets=dst_cls["nets"],
                    dst_any=dst_cls["src_any"],
                    dst_unresolved=dst_cls["unresolved"],
                    src_zones=[fz],
                    dst_zones=[tz],
                    rule_name=pname,
                )
            )

    for name in addr_defs:
        parsed.objects.append(DefinedObject(name=name, kind="address", line=addr_lines.get(name), referenced=name in used_addrs))
    for name in addrgrp_defs:
        parsed.objects.append(DefinedObject(name=name, kind="address-group", line=addrgrp_lines.get(name), referenced=name in used_addrgrps))
    for name in svc_defs:
        parsed.objects.append(DefinedObject(name=name, kind="service", line=app_lines.get(name), referenced=name in used_svcs))
    for name in appgrp_defs:
        parsed.objects.append(DefinedObject(name=name, kind="service-group", line=appgrp_lines.get(name), referenced=name in used_svcgrps))

    return parsed
