"""Parsers for ufw status output and BSD/macOS pf.conf."""

from __future__ import annotations

import re

from .model import FwRule, classify_sources, parse_port_token
from .parsers_linux import Parsed, Policy

_UFW_ROW = re.compile(
    r"^\s*(?:\[\s*\d+\]\s*)?(?P<to>.+?)\s{2,}(?P<action>ALLOW|DENY|REJECT|LIMIT)(?:\s+(?P<dir>IN|OUT|FWD))?(?P<log>\s+LOG)?\s{2,}(?P<from>.+?)\s*$"
)


def _ufw_endpoint(tok: str) -> tuple[list | None, set[str], bool, list[str], bool, str | None]:
    """Parse a ufw 'To' or 'From' column. Returns ports, protos, any, nets, noncanon, unresolved."""
    t = tok.strip()
    t = re.sub(r"\s+on\s+\S+", "", t)
    v6 = "(v6)" in t
    t = t.replace("(v6)", "").strip()
    app = None
    m = re.match(r"^(.*?)\s*\(([^)]+)\)$", t)
    if m and m.group(2) not in ("v6",):
        t = m.group(1).strip()
        app = m.group(2)
    low = t.lower()
    if low in ("anywhere", "any", ""):
        return None, {"any"}, True, [], False, None
    # address with optional port: "192.0.2.0/24 22/tcp" or "22/tcp" or "192.0.2.1"
    parts = t.split()
    ports = None
    protos = {"any"}
    addr_parts = []
    for p in parts:
        pm = re.match(r"^([\d:,]+|\d+:\d+)(?:/(tcp|udp))?$", p)
        if pm and not re.match(r"^\d+\.\d+\.\d+\.\d+", p) and ":" in p or (pm and "/" in p) or (pm and p.isdigit() and not addr_parts and len(parts) == 1):
            ports = []
            for piece in pm.group(1).split(","):
                pr = parse_port_token(piece)
                if pr:
                    ports.append(pr)
            if pm.group(2):
                protos = {pm.group(2)}
            continue
        addr_parts.append(p)
    if not addr_parts:
        return ports, protos, True, [], False, None
    addr = addr_parts[0]
    if addr.lower() == "anywhere":
        return ports, protos, True, [], False, None
    cls = classify_sources([addr])
    if cls["unresolved"]:
        return ports, protos, False, [], False, addr
    return ports, protos, cls["src_any"], cls["nets"], cls["noncanon"], None


def parse_ufw(text: str, target: str) -> Parsed:
    out = Parsed("ufw")
    order = 0
    in_table = False
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.rstrip()
        st = s.strip()
        if not st:
            continue
        m = re.match(r"(?i)^status:\s*(\w+)", st)
        if m:
            if m.group(1).lower() == "inactive":
                out.inactive = True
                out.notes.append(("FW020", "ufw reports Status: inactive; rules are not enforced.", n))
            continue
        m = re.match(r"(?i)^default:\s*(.*)$", st)
        if m:
            im = re.search(r"(allow|deny|reject|disabled)\s+\(incoming\)", m.group(1))
            if im:
                out.policies.append(Policy("ufw", "in", "allow" if im.group(1) == "allow" else "deny", n))
            rm = re.search(r"(allow|deny|reject|disabled)\s+\(routed\)", m.group(1))
            if rm and rm.group(1) != "disabled":
                out.policies.append(Policy("ufw", "forward", "allow" if rm.group(1) == "allow" else "deny", n))
            continue
        if re.match(r"^To\s+Action\s+From", st):
            in_table = True
            continue
        if re.match(r"^--", st):
            continue
        if not in_table:
            continue
        m = _UFW_ROW.match(s)
        if not m:
            continue
        action = m.group("action")
        direction = (m.group("dir") or "IN").upper()
        to_ports, to_protos, _to_any, to_nets, _nc, _un = _ufw_endpoint(m.group("to"))
        fr_ports, fr_protos, fr_any, fr_nets, fr_nc, fr_un = _ufw_endpoint(m.group("from"))
        r = FwRule("ufw", target, n, "ufw", {"IN": "in", "OUT": "out", "FWD": "forward"}[direction], 
                   "allow" if action in ("ALLOW", "LIMIT") else "deny", text=st)
        if direction == "OUT":
            # For outbound rules, 'To' is the destination; exposure analysis ignores egress destinations.
            r.ports = to_ports
            r.protos = to_protos if to_protos != {"any"} else fr_protos
        else:
            r.ports = to_ports
            r.protos = to_protos if to_protos != {"any"} else fr_protos
            r.src_any = fr_any
            r.src_nets = fr_nets
            r.non_canonical_any = fr_nc
            r.src_unresolved = fr_un
        if "(v6)" in s:
            r.families = {6}
        else:
            r.families = {4}
        order += 1
        r.order = order
        out.rules.append(r)
    return out


# ---------------------------------------------------------------- pf

_PF_ACTIONS = re.compile(r"^(pass|block)(\s+(in|out))?\b")


def _pf_join(text: str) -> list[tuple[int, str]]:
    lines = []
    buf = ""
    start = 0
    for n, raw in enumerate(text.splitlines(), 1):
        s = re.sub(r"#.*$", "", raw).rstrip()
        if not buf:
            start = n
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        buf += s
        if buf.strip():
            lines.append((start, buf.strip()))
        buf = ""
    if buf.strip():
        lines.append((start, buf.strip()))
    return lines


def parse_pf(text: str, target: str) -> Parsed:
    out = Parsed("pf")
    order = 0
    has_block_in = False
    macros: dict[str, str] = {}
    for n, s in _pf_join(text):
        mm = re.match(r"^(\w+)\s*=\s*(.+)$", s)
        if mm and not s.startswith(("pass", "block", "match")):
            macros[mm.group(1)] = mm.group(2).strip().strip('"')
            continue
        for k, v in macros.items():
            s = re.sub(r"\$" + re.escape(k) + r"\b", v, s)
        if s.startswith("anchor") or s.startswith("table "):
            continue
        m = _PF_ACTIONS.match(s)
        if not m:
            continue
        act = m.group(1)
        d = m.group(3)
        if act == "block" and d in (None, "in") and re.search(r"\ball\b", s) or (
            act == "block" and d in (None, "in") and not re.search(r"\b(proto|from|to|port)\b", s)
        ):
            has_block_in = True
        direction = "out" if d == "out" else "in"
        r = FwRule("pf", target, n, "pf", direction, "allow" if act == "pass" else "deny", text=s)
        if " quick " not in f" {s} ":
            # pf is last-match-wins unless 'quick' is used; mark non-quick rules as non-terminal for shadow analysis.
            r.terminal = False
        if re.search(r"\bon\s+lo0?\b", s):
            r.loopback_only = True
        if re.search(r"\binet6\b", s):
            r.families = {6}
        elif re.search(r"\binet\b", s):
            r.families = {4}
        pm = re.search(r"\bproto\s+(\{[^}]*\}|\S+)", s)
        if pm:
            ps = {p.strip().lower() for p in pm.group(1).strip("{} ").split(",") if p.strip()}
            norm = set()
            for p in ps:
                norm.add({"6": "tcp", "17": "udp", "1": "icmp"}.get(p, p))
            r.protos = norm or {"any"}
        fm = re.search(r"\bfrom\s+(!\s*)?(\{[^}]*\}|<[^>]+>|\S+)", s)
        if fm and direction == "in":
            expr = fm.group(2)
            if expr.startswith("<"):
                r.src_unresolved = expr
                r.src_any = False
            else:
                toks = [t for t in re.split(r"[\s,]+", expr.strip("{} ")) if t and t != "!"]
                cleaned = []
                for t in toks:
                    if t in ("any",):
                        cleaned.append("any")
                    elif t.startswith("(") or ":" == t:
                        continue
                    else:
                        cleaned.append(t.split(":")[0] if t.count(":") == 0 else t)
                cls = classify_sources(cleaned or ["any"])
                r.src_any = cls["src_any"]
                r.src_nets = cls["nets"]
                r.non_canonical_any = cls["noncanon"]
                if cls["unresolved"] and not cls["nets"] and not cls["src_any"]:
                    r.src_unresolved = cls["unresolved"]
                    r.src_any = False
            if fm.group(1):
                r.src_negated = True
                r.src_any = False
        portm = re.search(r"\bto\s+(?:\S+|\{[^}]*\})\s+port\s*(=|!=|<|>|<=|>=)?\s*(\{[^}]*\}|\S+(?::\S+)?)", s)
        if portm and direction == "in":
            op = portm.group(1) or "="
            expr = portm.group(2).strip("{} ")
            ranges = []
            for piece in re.split(r"[\s,]+", expr):
                if not piece:
                    continue
                pr = parse_port_token(piece)
                if pr is None:
                    continue
                if op == "=":
                    ranges.append(pr)
                elif op == ">=":
                    ranges.append((pr[0], 65535))
                elif op == ">":
                    ranges.append((pr[0] + 1, 65535))
                elif op == "<=":
                    ranges.append((0, pr[0]))
                elif op == "<":
                    ranges.append((0, max(pr[0] - 1, 0)))
            if ranges and op != "!=":
                r.ports = ranges
        if re.search(r"\bno state\b", s) and act == "pass":
            r.no_state = True
        order += 1
        r.order = order
        out.rules.append(r)
    if not has_block_in:
        out.notes.append(("FW014", "pf configuration has no 'block in' / 'block all' default-deny statement; pf passes traffic by default.", None))
    return out
