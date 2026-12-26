"""Normalized firewall rule model shared by all format parsers."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

PortRange = tuple[int, int]

ALL_PORTS: list[PortRange] = [(0, 65535)]


@dataclass
class DefinedObject:
    """An address, address-group, service, or service-group defined in a firewall config."""

    name: str
    kind: str  # "address" | "address-group" | "service" | "service-group"
    line: int | None = None
    referenced: bool = False
    scope: str = ""


@dataclass
class FwRule:
    fmt: str
    target: str
    line: int | None
    scope: str  # chain / security group / policy name
    direction: str  # "in" | "out" | "forward"
    action: str  # "allow" | "deny" | "jump" | "other"
    protos: set[str] = field(default_factory=lambda: {"any"})
    ports: list[PortRange] | None = None  # destination ports; None = all ports
    src_nets: list[str] = field(default_factory=list)  # normalized CIDRs; empty = any
    src_any: bool = True
    src_negated: bool = False
    src_unresolved: str | None = None  # ipset/table/group reference
    non_canonical_any: bool = False  # covers everything but not written as 0.0.0.0/0 or ::/0
    families: set[int] = field(default_factory=lambda: {4, 6})
    established_only: bool = False
    loopback_only: bool = False
    no_state: bool = False
    jump_target: str | None = None
    description: str | None = None
    disabled: bool = False
    terminal: bool = True  # accept/drop ends evaluation for matched packets
    order: int = 0
    text: str = ""
    cloud: bool = False
    # Enterprise / reachability extensions (backward-compatible defaults)
    dst_nets: list[str] = field(default_factory=list)
    dst_any: bool = True
    dst_negated: bool = False
    dst_unresolved: str | None = None
    src_zones: list[str] = field(default_factory=list)  # empty = any zone
    dst_zones: list[str] = field(default_factory=list)  # empty = any zone
    rule_name: str | None = None

    def covers_port(self, port: int) -> bool:
        if self.ports is None:
            return True
        return any(lo <= port <= hi for lo, hi in self.ports)

    def covers_range(self, lo: int, hi: int) -> bool:
        """True if destination ports fully include [lo, hi]."""
        if self.ports is None:
            return True
        merged = merge_ranges(self.ports)
        return any(a <= lo and hi <= b for a, b in merged)

    def proto_matches(self, proto: str) -> bool:
        return "any" in self.protos or proto in self.protos


def merge_ranges(ranges: list[PortRange]) -> list[PortRange]:
    out: list[PortRange] = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def port_ranges_overlap(a: list[PortRange] | None, b: list[PortRange] | None) -> bool:
    """True if two destination port specifications share at least one port."""
    if a is None or b is None:
        return True
    for alo, ahi in a:
        for blo, bhi in b:
            if alo <= bhi and blo <= ahi:
                return True
    return False


def protos_overlap(a: set[str], b: set[str]) -> bool:
    return "any" in a or "any" in b or bool(a & b)


def nets_overlap(
    a_nets: list[str],
    a_any: bool,
    b_nets: list[str],
    b_any: bool,
    a_negated: bool = False,
    b_negated: bool = False,
) -> bool:
    """True if two CIDR address sets have a non-empty intersection."""
    if a_negated or b_negated:
        return True
    if a_any or b_any:
        return True
    if not a_nets or not b_nets:
        return False
    parsed_a = []
    for n in a_nets:
        try:
            parsed_a.append(ipaddress.ip_network(n, strict=False))
        except ValueError:
            continue
    for nb in b_nets:
        try:
            net_b = ipaddress.ip_network(nb, strict=False)
        except ValueError:
            continue
        for net_a in parsed_a:
            if net_a.version == net_b.version and net_a.overlaps(net_b):
                return True
    return False


def zones_overlap(a_zones: list[str], b_zones: list[str]) -> bool:
    """True if two zone lists overlap (empty or containing 'any' means wildcard)."""
    a_low = {z.lower() for z in a_zones if z}
    b_low = {z.lower() for z in b_zones if z}
    if not a_low or "any" in a_low or not b_low or "any" in b_low:
        return True
    return bool(a_low & b_low)


def parse_network(token: str) -> tuple[str | None, bool]:
    """Return (normalized CIDR, non_canonical_any). None if not an IP network."""
    t = token.strip().strip('"').strip("'")
    if not t:
        return None, False
    try:
        net = ipaddress.ip_network(t, strict=False)
    except ValueError:
        return None, False
    noncanon = net.prefixlen == 0 and "/" in t and t.split("/")[0] not in ("0.0.0.0", "::")
    return str(net), noncanon


def ip_range_to_cidrs(start_ip: str, end_ip: str) -> list[str]:
    """Convert an IPv4/IPv6 start-end range into minimal summarized CIDR strings."""
    try:
        a = ipaddress.ip_address(start_ip.strip())
        b = ipaddress.ip_address(end_ip.strip())
        if a.version != b.version:
            return []
        if int(a) > int(b):
            a, b = b, a
        return [str(n) for n in ipaddress.summarize_address_range(a, b)]
    except ValueError:
        return []


ANY_TOKENS = {"any", "anywhere", "all", "*", "internet", "0.0.0.0/0", "::/0", "any4", "any6"}


def classify_sources(tokens: list[str]) -> dict:
    """Classify a list of source or destination tokens into world/any, networks, unresolved refs."""
    res = {"src_any": False, "nets": [], "noncanon": False, "unresolved": None, "families": set()}
    cleaned = [t.strip().strip('"').strip("'") for t in tokens if t and t.strip()]
    if not cleaned:
        res["src_any"] = True
        res["families"] = {4, 6}
        return res
    nets: list[ipaddress._BaseNetwork] = []
    for t in cleaned:
        low = t.lower()
        if low in ANY_TOKENS or low in ("anywhere (v6)",):
            res["src_any"] = True
            if low in ("any6", "anywhere (v6)", "::/0"):
                res["families"].add(6)
            elif low in ("any4", "0.0.0.0/0"):
                res["families"].add(4)
            else:
                res["families"].update({4, 6})
            if low.endswith("/0") and low not in ("0.0.0.0/0", "::/0"):
                res["noncanon"] = True
            continue
        cidr, noncanon = parse_network(t)
        if cidr is None:
            res["unresolved"] = t
            continue
        net = ipaddress.ip_network(cidr)
        res["families"].add(net.version)
        if net.prefixlen == 0:
            res["src_any"] = True
            if noncanon:
                res["noncanon"] = True
            continue
        nets.append(net)
    # Detect split default routes such as 0.0.0.0/1 + 128.0.0.0/1.
    for version in (4, 6):
        fam = [n for n in nets if n.version == version]
        if fam:
            collapsed = list(ipaddress.collapse_addresses(fam))
            if any(n.prefixlen == 0 for n in collapsed):
                res["src_any"] = True
                res["noncanon"] = True
                nets = [n for n in nets if n.version != version]
    res["nets"] = [str(n) for n in nets]
    if not res["families"]:
        res["families"] = {4, 6}
    if not res["src_any"] and not nets and res["unresolved"] is None:
        res["src_any"] = True
    return res


def parse_port_token(tok: str) -> PortRange | None:
    t = tok.strip().strip('"').strip("'").lower()
    if not t or t in ("*", "any", "all", "0-65535", "1-65535"):
        return (0, 65535) if t else None
    t = t.replace("..", ":").replace("-", ":")
    if ":" in t:
        a, b = t.split(":", 1)
        try:
            lo = int(a) if a else 0
            hi = int(b) if b else 65535
        except ValueError:
            return None
        if lo > hi:
            lo, hi = hi, lo
        return (max(lo, 0), min(hi, 65535))
    try:
        p = int(t)
    except ValueError:
        return None
    return (p, p)
