"""Normalized firewall rule model shared by all format parsers."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

PortRange = tuple[int, int]

ALL_PORTS: list[PortRange] = [(0, 65535)]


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


ANY_TOKENS = {"any", "anywhere", "all", "*", "internet", "0.0.0.0/0", "::/0", "any4", "any6"}


def classify_sources(tokens: list[str]) -> dict:
    """Classify a list of source tokens into world/any, networks, unresolved refs."""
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
