"""Audit engine: format dispatch, rule evaluation, conflict/unused checks, and finding generation."""

from __future__ import annotations

import ipaddress
from pathlib import Path

from .model import (
    FwRule,
    merge_ranges,
    nets_overlap,
    port_ranges_overlap,
    protos_overlap,
    zones_overlap,
)
from .parsers_cloud import parse_aws, parse_azure, parse_gcp, parse_terraform
from .parsers_enterprise import parse_cisco_asa, parse_fortigate, parse_juniper_srx, parse_palo_alto
from .parsers_host import parse_pf, parse_ufw
from .parsers_linux import FORMATS, ParseError, Parsed, detect_format, parse_iptables, parse_nftables
from .reachability import ReachabilityQuery, ReachabilityResult, evaluate_reachability, parse_query_string
from .rules import Finding, make_finding

FORMATS_HELP = FORMATS

# Sensitive service ports -> (rule id, service label, protocols)
SENSITIVE: dict[int, tuple[str, str, set[str]]] = {}


def _reg(rule: str, label: str, ports: list[int], protos: set[str]) -> None:
    for p in ports:
        SENSITIVE[p] = (rule, label, protos)


_reg("FW001", "SSH", [22], {"tcp"})
_reg("FW002", "Telnet", [23], {"tcp"})
_reg("FW003", "RDP", [3389], {"tcp", "udp"})
_reg("FW003", "VNC", list(range(5900, 5910)), {"tcp"})
_reg("FW004", "SMB", [445], {"tcp"})
_reg("FW004", "NetBIOS", [137, 138], {"udp"})
_reg("FW004", "NetBIOS", [139], {"tcp"})
_reg("FW004", "MSRPC", [135], {"tcp"})
_reg("FW004", "WinRM", [5985, 5986], {"tcp"})
_reg("FW005", "MSSQL", [1433], {"tcp"})
_reg("FW005", "Oracle DB", [1521], {"tcp"})
_reg("FW005", "MySQL", [3306], {"tcp"})
_reg("FW005", "PostgreSQL", [5432], {"tcp"})
_reg("FW005", "CouchDB", [5984], {"tcp"})
_reg("FW005", "ClickHouse", [8123, 9000], {"tcp"})
_reg("FW005", "Cassandra", [9042], {"tcp"})
_reg("FW005", "MongoDB", [27017, 27018, 27019], {"tcp"})
_reg("FW006", "ZooKeeper", [2181], {"tcp"})
_reg("FW006", "etcd", [2379, 2380], {"tcp"})
_reg("FW006", "Redis", [6379], {"tcp"})
_reg("FW006", "Kafka", [9092], {"tcp"})
_reg("FW006", "Elasticsearch", [9200, 9300], {"tcp"})
_reg("FW006", "Memcached", [11211], {"tcp", "udp"})
_reg("FW007", "Docker API", [2375, 2376], {"tcp"})
_reg("FW007", "Kubernetes API", [6443], {"tcp"})
_reg("FW007", "kubelet", [10250, 10255], {"tcp"})
_reg("FW007", "Ray dashboard", [8265], {"tcp"})
_reg("FW007", "Ollama", [11434], {"tcp"})
_reg("FW008", "FTP", [21], {"tcp"})
_reg("FW008", "SNMP", [161, 162], {"udp"})
_reg("FW008", "LDAP", [389], {"tcp"})
_reg("FW008", "IPMI", [623], {"udp"})
_reg("FW008", "rsync", [873], {"tcp"})
_reg("FW008", "Kibana", [5601], {"tcp"})
_reg("FW008", "Jupyter", [8888], {"tcp"})
_reg("FW008", "Prometheus", [9090], {"tcp"})

PARSERS = {
    "iptables": parse_iptables,
    "nftables": parse_nftables,
    "ufw": parse_ufw,
    "pf": parse_pf,
    "aws-sg": parse_aws,
    "azure-nsg": parse_azure,
    "gcp-firewall": parse_gcp,
    "terraform-aws": parse_terraform,
    "palo-alto": parse_palo_alto,
    "fortigate": parse_fortigate,
    "cisco-asa": parse_cisco_asa,
    "juniper-srx": parse_juniper_srx,
}

SUPPORTED_EXTENSIONS = {
    ".rules", ".txt", ".conf", ".json", ".tf", ".v4", ".v6", ".nft", ".pf", ".fw", ".save",
    ".xml", ".cfg", ".set", ".asa", ".srx", ".fgt", ".pan",
}


def _fam_label(r: FwRule) -> str:
    if r.families == {4}:
        return "IPv4"
    if r.families == {6}:
        return "IPv6"
    return "IPv4/IPv6"


def _where(r: FwRule) -> str:
    label = r.scope
    if r.cloud and r.text and r.text != r.scope and not r.text.startswith(r.scope):
        label = f"{r.scope}/{r.text}" if r.fmt != "aws-sg" else r.scope
    elif r.rule_name and r.rule_name != r.scope:
        label = f"{r.scope}/{r.rule_name}"
    return label


def _src_desc(r: FwRule) -> str:
    if r.src_negated:
        excluded = ", ".join(r.src_nets) or "the excluded range"
        return f"every source except {excluded}"
    if r.src_any:
        return "any source (" + ("::/0" if r.families == {6} else "0.0.0.0/0" if r.families == {4} else "0.0.0.0/0 or ::/0") + ")"
    return ", ".join(r.src_nets) or (r.src_unresolved or "unknown")


def _is_inbound_allow(r: FwRule) -> bool:
    return (
        r.action == "allow"
        and r.direction in ("in", "forward")
        and not r.established_only
        and not r.loopback_only
        and not r.disabled
    )


def _all_ports(r: FwRule) -> bool:
    if r.ports is None:
        return True
    merged = merge_ranges(r.ports)
    return len(merged) == 1 and merged[0][0] <= 1 and merged[0][1] == 65535


def _proto_covers(earlier: FwRule, later: FwRule) -> bool:
    return "any" in earlier.protos or ("any" not in later.protos and later.protos <= earlier.protos)


def _ports_cover(earlier: FwRule, later: FwRule) -> bool:
    if _all_ports(earlier):
        return True
    if _all_ports(later):
        return False
    em = merge_ranges(earlier.ports or [])
    for lo, hi in later.ports or []:
        if not any(a <= lo and hi <= b for a, b in em):
            return False
    return True


def _nets(cidr_list: list[str]) -> list:
    out = []
    for n in cidr_list:
        try:
            out.append(ipaddress.ip_network(n))
        except ValueError:
            pass
    return out


def _addr_cover(
    e_nets: list[str], e_any: bool, e_neg: bool, e_unres: str | None,
    l_nets: list[str], l_any: bool, l_neg: bool, l_unres: str | None,
) -> bool:
    if e_neg or l_neg:
        return False
    if e_unres or l_unres:
        return bool(e_unres) and e_unres == l_unres and not l_any
    if e_any:
        return True
    if l_any:
        return False
    en = _nets(e_nets)
    for ln in _nets(l_nets):
        if not any(ln.version == e.version and ln.subnet_of(e) for e in en):
            return False
    return bool(l_nets)


def _src_cover(earlier: FwRule, later: FwRule) -> bool:
    return _addr_cover(
        earlier.src_nets, earlier.src_any, earlier.src_negated, earlier.src_unresolved,
        later.src_nets, later.src_any, later.src_negated, later.src_unresolved,
    )


def _dst_cover(earlier: FwRule, later: FwRule) -> bool:
    return _addr_cover(
        earlier.dst_nets, earlier.dst_any, earlier.dst_negated, earlier.dst_unresolved,
        later.dst_nets, later.dst_any, later.dst_negated, later.dst_unresolved,
    )


def _zones_cover(earlier_zones: list[str], later_zones: list[str]) -> bool:
    ez = {z.lower() for z in earlier_zones if z}
    lz = {z.lower() for z in later_zones if z}
    if not ez or "any" in ez:
        return True
    if not lz or "any" in lz:
        return False
    return lz <= ez


def _sensitive_hits(r: FwRule) -> dict[str, list[tuple[int, str]]]:
    hits: dict[str, list[tuple[int, str]]] = {}
    for port, (rid, label, protos) in SENSITIVE.items():
        if not r.covers_port(port):
            continue
        if not any(r.proto_matches(p) for p in protos):
            continue
        hits.setdefault(rid, []).append((port, label))
    return hits


def evaluate(parsed: Parsed, target: str) -> list[Finding]:
    findings: list[Finding] = []
    for rid, msg, line in parsed.notes:
        findings.append(make_finding(rid, msg, target, line))

    for pol in parsed.policies:
        if pol.action == "allow":
            what = "forwarded" if pol.direction == "forward" else "inbound"
            findings.append(
                make_finding(
                    "FW013",
                    f"Default policy for {what} traffic on {pol.scope} is ACCEPT/allow; traffic not explicitly denied is permitted.",
                    target,
                    pol.line,
                    chain=pol.scope,
                )
            )

    shadowed_by_deny = _rules_shadowed_by_deny(parsed)
    for r in parsed.rules:
        if id(r) in shadowed_by_deny:
            continue  # unreachable because an earlier drop/reject already matches every packet
        if r.disabled and r.action == "allow":
            findings.append(make_finding("FW020", f"Firewall rule {r.text or r.scope} is disabled.", target, r.line))
            continue
        if r.direction == "out":
            if r.cloud and r.action == "allow" and "any" in r.protos and _all_ports(r):
                findings.append(
                    make_finding(
                        "FW012",
                        f"Egress rule in {_where(r)} allows all protocols and ports to any destination.",
                        target,
                        r.line,
                    )
                )
            continue
        if not _is_inbound_allow(r):
            continue

        world = r.src_any or r.src_negated
        if r.src_unresolved and not r.src_any:
            findings.append(
                make_finding(
                    "FW021",
                    f"Allow rule in {_where(r)} references source '{r.src_unresolved}' whose members are not visible in this file.",
                    target,
                    r.line,
                )
            )
        if r.no_state:
            findings.append(
                make_finding("FW017", f"pf pass rule explicitly disables state tracking (no state): {r.text}", target, r.line)
            )
        if r.cloud and not r.description:
            findings.append(
                make_finding("FW019", f"Allow rule in {_where(r)} has no description.", target, r.line)
            )
        if not world:
            broad = []
            for n in _nets(r.src_nets):
                limit = 16 if n.version == 4 else 32
                if n.prefixlen < limit:
                    broad.append(str(n))
            if broad:
                hits = _sensitive_hits(r)
                if hits and not _all_ports(r):
                    labels = sorted({f"{lbl}/{p}" for v in hits.values() for p, lbl in v})
                    findings.append(
                        make_finding(
                            "FW016",
                            f"Sensitive port(s) {', '.join(labels)} allowed from broad source range {', '.join(broad)} in {_where(r)}.",
                            target,
                            r.line,
                        )
                    )
            continue

        # Internet-wide source.
        if r.src_negated:
            findings.append(
                make_finding(
                    "FW023",
                    f"Allow rule in {_where(r)} uses a negated source match, which permits every address outside the excluded range: {r.text}".rstrip(": "),
                    target,
                    r.line,
                )
            )
        if r.non_canonical_any:
            findings.append(
                make_finding(
                    "FW018",
                    f"Source in {_where(r)} covers the whole Internet but is not written as 0.0.0.0/0 or ::/0.",
                    target,
                    r.line,
                )
            )
        if r.protos & {"icmp", "ipv6-icmp", "icmpv6"} and not (r.protos & {"tcp", "udp", "sctp", "any"}):
            continue
        if "any" in r.protos and _all_ports(r):
            findings.append(
                make_finding(
                    "FW009",
                    f"Allow rule in {_where(r)} permits all inbound protocols and ports from {_src_desc(r)} [{_fam_label(r)}].",
                    target,
                    r.line,
                )
            )
            continue
        if _all_ports(r):
            findings.append(
                make_finding(
                    "FW010",
                    f"Allow rule in {_where(r)} permits all {'/'.join(sorted(r.protos))} ports from {_src_desc(r)}.",
                    target,
                    r.line,
                )
            )
        else:
            for lo, hi in merge_ranges(r.ports or []):
                if hi - lo + 1 >= 100:
                    findings.append(
                        make_finding(
                            "FW011",
                            f"Allow rule in {_where(r)} opens port range {lo}-{hi} ({hi - lo + 1} ports) from {_src_desc(r)}.",
                            target,
                            r.line,
                        )
                    )
        hits = {} if _all_ports(r) else _sensitive_hits(r)
        for rid in sorted(hits):
            items = sorted(set(hits[rid]))
            labels = ", ".join(f"{lbl} {p}" for p, lbl in items)
            findings.append(
                make_finding(
                    rid,
                    f"{labels} reachable from {_src_desc(r)} [{_fam_label(r)}] via allow rule in {_where(r)}.",
                    target,
                    r.line,
                )
            )

    findings.extend(_shadow_findings(parsed, target))
    findings.extend(_conflict_findings(parsed, target))
    findings.extend(_unused_object_findings(parsed, target))
    return _dedupe(findings)


def _shadow_pairs(parsed: Parsed) -> list[tuple[FwRule, FwRule]]:
    pairs: list[tuple[FwRule, FwRule]] = []
    if parsed.fmt in ("pf", "aws-sg", "terraform-aws"):
        return pairs
    groups: dict[tuple[str, str], list[FwRule]] = {}
    for r in parsed.rules:
        if r.action not in ("allow", "deny") or r.disabled:
            continue
        groups.setdefault((r.scope, r.direction), []).append(r)
    for rules in groups.values():
        rules = sorted(rules, key=lambda x: x.order)
        for idx, later in enumerate(rules):
            if later.established_only:
                continue
            for earlier in rules[:idx]:
                if not earlier.terminal or earlier.established_only:
                    continue
                if earlier.rule_name and later.rule_name and earlier.rule_name == later.rule_name and earlier.line == later.line:
                    continue
                if parsed.fmt == "ufw" and earlier.families != later.families:
                    continue
                if not _proto_covers(earlier, later) or not _ports_cover(earlier, later):
                    continue
                if not _src_cover(earlier, later) or not _dst_cover(earlier, later):
                    continue
                if not _zones_cover(earlier.src_zones, later.src_zones) or not _zones_cover(earlier.dst_zones, later.dst_zones):
                    continue
                if earlier.loopback_only and not later.loopback_only:
                    continue
                pairs.append((later, earlier))
                break
    return pairs


def _rules_shadowed_by_deny(parsed: Parsed) -> set[int]:
    return {id(later) for later, earlier in _shadow_pairs(parsed) if earlier.action == "deny"}


def _shadow_findings(parsed: Parsed, target: str) -> list[Finding]:
    out: list[Finding] = []
    for later, earlier in _shadow_pairs(parsed):
        kind = "redundant with" if earlier.action == later.action else "shadowed by"
        out.append(
            make_finding(
                "FW015",
                f"Rule in {later.scope} ({later.text or later.action}) is {kind} an earlier {earlier.action} rule"
                + (f" at line {earlier.line}" if earlier.line else "")
                + ".",
                target,
                later.line,
            )
        )
    return out


def _conflict_findings(parsed: Parsed, target: str) -> list[Finding]:
    """Detect contradictory allow-before-deny conflicts across overlapping zones, CIDRs, and ports."""
    if parsed.fmt in ("pf", "aws-sg", "terraform-aws"):
        return []
    active = [
        r for r in sorted(parsed.rules, key=lambda x: x.order)
        if r.action in ("allow", "deny") and not r.disabled and not r.established_only
    ]
    shadow_set = {(id(later), id(earlier)) for later, earlier in _shadow_pairs(parsed)}
    out: list[Finding] = []
    for idx, later in enumerate(active):
        if later.action != "deny":
            continue
        # A catch-all deny-any-any at the end of a ruleset is standard default-deny, not a conflict.
        if later.src_any and later.dst_any and "any" in later.protos and _all_ports(later):
            continue
        for earlier in active[:idx]:
            if earlier.action != "allow" or not earlier.terminal or earlier.loopback_only:
                continue
            if earlier.rule_name and later.rule_name and earlier.rule_name == later.rule_name and earlier.line == later.line:
                continue
            # Require compatible directions when zones aren't explicitly defined
            has_zones = bool(earlier.src_zones or earlier.dst_zones or later.src_zones or later.dst_zones)
            if not has_zones and (earlier.scope != later.scope or earlier.direction != later.direction):
                continue
            if has_zones:
                if not zones_overlap(earlier.src_zones, later.src_zones):
                    continue
                if not zones_overlap(earlier.dst_zones, later.dst_zones):
                    continue
            if not protos_overlap(earlier.protos, later.protos):
                continue
            if not port_ranges_overlap(earlier.ports, later.ports):
                continue
            if not nets_overlap(earlier.src_nets, earlier.src_any, later.src_nets, later.src_any, earlier.src_negated, later.src_negated):
                continue
            if not nets_overlap(earlier.dst_nets, earlier.dst_any, later.dst_nets, later.dst_any, earlier.dst_negated, later.dst_negated):
                continue
            # Avoid duplicating pure same-scope full shadow on host firewalls (already FW015);
            # always report cross-zone conflicts and partial allow-before-deny overlaps, plus enterprise allow-before-deny.
            is_cross_zone = has_zones and (
                set(z.lower() for z in earlier.src_zones) != set(z.lower() for z in later.src_zones)
                or set(z.lower() for z in earlier.dst_zones) != set(z.lower() for z in later.dst_zones)
                or earlier.scope != later.scope
            )
            is_enterprise = parsed.fmt in ("palo-alto", "fortigate", "cisco-asa", "juniper-srx")
            if not is_cross_zone and not is_enterprise and (id(later), id(earlier)) in shadow_set:
                continue
            elabel = earlier.rule_name or earlier.text or earlier.scope
            llabel = later.rule_name or later.text or later.scope
            kind = "Cross-zone policy conflict" if is_cross_zone else "Policy conflict"
            out.append(
                make_finding(
                    "FW024",
                    f"{kind}: deny rule '{llabel}' in {later.scope} is contradicted/bypassed by earlier allow rule '{elabel}'"
                    + (f" at line {earlier.line}" if earlier.line else "")
                    + ".",
                    target,
                    later.line,
                )
            )
            break
    return out


def _unused_object_findings(parsed: Parsed, target: str) -> list[Finding]:
    out: list[Finding] = []
    for obj in parsed.objects:
        if not obj.referenced:
            out.append(
                make_finding(
                    "FW025",
                    f"Unused {obj.kind} object '{obj.name}' is defined but never referenced by any policy rule.",
                    target,
                    obj.line,
                )
            )
    return out


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen = set()
    out = []
    for f in findings:
        key = (f.rule_id, f.target, f.line, f.message)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    rank = {"error": 0, "warning": 1, "info": 2}
    out.sort(key=lambda f: (f.target, f.line if f.line is not None else 0, rank.get(f.severity, 3), f.rule_id))
    return out


def parse_text(text: str, target: str = "<input>", fmt: str = "auto") -> tuple[str, Parsed]:
    detected = detect_format(text, target) if fmt == "auto" else fmt
    if detected not in PARSERS:
        raise ParseError(f"unsupported format '{detected}'")
    return detected, PARSERS[detected](text, target)


def parse_file(path: Path, fmt: str = "auto") -> tuple[str, Parsed]:
    text = path.read_text(encoding="utf-8", errors="replace")
    return parse_text(text, str(path), fmt)


def audit_text(text: str, target: str = "<input>", fmt: str = "auto") -> tuple[str, list[Finding]]:
    try:
        detected, parsed = parse_text(text, target, fmt)
    except ParseError as exc:
        return "unknown", [make_finding("FW022", f"Input could not be parsed: {exc}", target)]
    except (ValueError, KeyError, TypeError) as exc:
        return fmt, [make_finding("FW022", f"Input could not be parsed: {exc}", target)]
    return detected, evaluate(parsed, target)


def query_text(text: str, query_str: str, target: str = "<input>", fmt: str = "auto") -> ReachabilityResult:
    query = parse_query_string(query_str)
    _, parsed = parse_text(text, target, fmt)
    return evaluate_reachability(parsed, query, target=target)


def query_file(path: Path, query_str: str, fmt: str = "auto") -> ReachabilityResult:
    text = path.read_text(encoding="utf-8", errors="replace")
    return query_text(text, query_str, target=str(path), fmt=fmt)


def collect_files(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and (
                    child.suffix.lower() in SUPPORTED_EXTENSIONS
                    or child.name in ("pf.conf", "rules.v4", "rules.v6")
                ):
                    files.append(child)
        elif p.is_file():
            files.append(p)
        else:
            raise FileNotFoundError(f"path not found: {raw}")
    return files


def audit_file(path: Path, fmt: str = "auto") -> tuple[str, list[Finding]]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return "unknown", [make_finding("FW022", f"Cannot read file: {exc}", str(path))]
    return audit_text(text, str(path), fmt)
