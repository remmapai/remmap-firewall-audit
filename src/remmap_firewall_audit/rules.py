"""Rule catalog and finding model for remmap-firewall-audit."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str  # "error" | "warning" | "info"
    category: str
    title: str
    description: str
    remediation: str
    cwe: str = ""


def _svc(rid: str, sev: str, title: str, what: str, fix: str) -> Rule:
    return Rule(
        id=rid,
        severity=sev,
        category="exposure",
        title=title,
        description=what,
        remediation=fix,
        cwe="CWE-284",
    )


_RULE_LIST: list[Rule] = [
    _svc(
        "FW001", "error", "SSH (22/tcp) reachable from the whole Internet",
        "An inbound allow rule accepts TCP port 22 from 0.0.0.0/0, ::/0, or an equivalent 'any' source.",
        "Restrict SSH to a management network, VPN, or bastion source range, or use an identity-aware access proxy.",
    ),
    _svc(
        "FW002", "error", "Telnet (23/tcp) reachable from the whole Internet",
        "Telnet transmits credentials in clear text and is reachable from any source address.",
        "Disable Telnet and remove the rule; use SSH restricted to management sources.",
    ),
    _svc(
        "FW003", "error", "Remote desktop (RDP 3389 or VNC 5900-5909) reachable from the whole Internet",
        "An inbound allow rule exposes RDP or VNC to any source address.",
        "Place remote desktop behind a VPN or gateway and allow only trusted source ranges.",
    ),
    _svc(
        "FW004", "error", "Windows admin services (SMB 445, NetBIOS 137-139, RPC 135, WinRM 5985/5986) reachable from the whole Internet",
        "An inbound allow rule exposes SMB, NetBIOS, MSRPC endpoint mapper, or WinRM to any source address.",
        "Block SMB and Windows management ports at the perimeter; allow them only from internal management ranges.",
    ),
    _svc(
        "FW005", "error", "Database port reachable from the whole Internet",
        "An inbound allow rule exposes a database listener (MySQL 3306, PostgreSQL 5432, MSSQL 1433, Oracle 1521, "
        "MongoDB 27017-27019, CouchDB 5984, Cassandra 9042, ClickHouse 8123/9000, Neo4j 7474) to any source address.",
        "Allow database ports only from application subnets or private networks.",
    ),
    _svc(
        "FW006", "error", "Cache, search, or coordination service reachable from the whole Internet",
        "An inbound allow rule exposes Redis 6379, Memcached 11211, Elasticsearch/OpenSearch 9200/9300, "
        "CouchDB-style or etcd 2379/2380, ZooKeeper 2181, or Kafka 9092 to any source address.",
        "Bind these services to private interfaces and allow only known client ranges.",
    ),
    _svc(
        "FW007", "error", "Container, orchestrator, or local AI runtime API reachable from the whole Internet",
        "An inbound allow rule exposes the Docker API (2375/2376), Kubernetes API (6443), kubelet (10250/10255), "
        "or a local model runtime (Ollama 11434, Ray dashboard 8265) to any source address.",
        "Keep orchestrator and model-runtime APIs on private networks with authentication; never expose them to 0.0.0.0/0 or ::/0.",
    ),
    _svc(
        "FW008", "error", "Cleartext or infrastructure management service reachable from the whole Internet",
        "An inbound allow rule exposes FTP 21, SNMP 161/162, LDAP 389, rsync 873, IPMI 623, Kibana 5601, "
        "Jupyter 8888, or Prometheus 9090 to any source address.",
        "Restrict management and cleartext services to trusted source ranges or remove the rule.",
    ),
    Rule(
        "FW009", "error", "exposure", "All inbound traffic allowed from the whole Internet",
        "An inbound allow rule permits every protocol and every port from 0.0.0.0/0, ::/0, or any source.",
        "Replace allow-all ingress with explicit rules for the required services and trusted sources.",
        "CWE-284",
    ),
    Rule(
        "FW010", "warning", "exposure", "All ports of a protocol allowed from the whole Internet",
        "An inbound allow rule from any source covers every port of TCP, UDP, or another protocol.",
        "Limit the rule to the specific destination ports that must be reachable.",
        "CWE-284",
    ),
    Rule(
        "FW011", "warning", "exposure", "Wide destination port range open to the whole Internet",
        "An inbound allow rule from any source opens a contiguous range of 100 or more ports.",
        "Open only the individual ports that are required.",
        "CWE-284",
    ),
    Rule(
        "FW012", "warning", "egress", "Unrestricted outbound traffic allowed",
        "An outbound allow rule permits every protocol and port to any destination.",
        "Where the platform supports egress filtering, restrict outbound traffic to required destinations and ports.",
        "CWE-284",
    ),
    Rule(
        "FW013", "error", "policy", "Default policy for inbound or forwarded traffic is not deny",
        "The INPUT or FORWARD chain policy (iptables/nftables) or the ufw default incoming policy accepts traffic, "
        "so anything not explicitly denied is allowed.",
        "Set the default input and forward policy to drop (or ufw default deny incoming) and allow required traffic explicitly.",
        "CWE-1188",
    ),
    Rule(
        "FW014", "warning", "policy", "No default block statement in pf configuration",
        "pf passes traffic by default; without a 'block in' or 'block all' statement the ruleset does not start from default deny.",
        "Start the pf ruleset with 'block in all' (or 'block all') and add pass rules for required traffic.",
        "CWE-1188",
    ),
    Rule(
        "FW015", "warning", "logic", "Shadowed or redundant rule",
        "An earlier rule in the same chain already matches every packet this rule could match, so this rule can never "
        "take effect (shadowed) or has no effect (redundant duplicate).",
        "Remove the unreachable rule or reorder rules so that specific rules precede broader ones.",
        "CWE-561",
    ),
    Rule(
        "FW016", "warning", "exposure", "Sensitive port allowed from an overly broad source range",
        "A sensitive service port is allowed from a source prefix shorter than /16 (IPv4) or /32 (IPv6) that is not the whole Internet.",
        "Narrow the source range to the specific hosts or subnets that need access.",
        "CWE-284",
    ),
    Rule(
        "FW017", "warning", "state", "Inbound pass rule explicitly disables state tracking",
        "A pf pass rule uses 'no state', so replies are not tracked and separate rules must permit return traffic, "
        "which commonly leads to overly broad allowances.",
        "Remove 'no state' unless stateless filtering is required and the return path is explicitly and narrowly allowed.",
        "CWE-284",
    ),
    Rule(
        "FW018", "warning", "exposure", "Source range matches every address but is not the canonical default route",
        "A source such as 0.0.0.0/1 plus 128.0.0.0/1, ::/1 plus 8000::/1, or a /0 with a non-zero host part covers the whole "
        "Internet while not looking like 0.0.0.0/0 or ::/0.",
        "Review the rule as Internet-wide exposure and restrict the source.",
        "CWE-284",
    ),
    Rule(
        "FW019", "info", "hygiene", "Allow rule has no description or comment",
        "Cloud security group or firewall rules without a description are hard to review and tend to become stale.",
        "Add a description stating the purpose and owner of each allow rule.",
        "",
    ),
    Rule(
        "FW020", "warning", "logic", "Firewall is disabled or inactive",
        "ufw reports 'Status: inactive' or a cloud firewall rule is disabled, so the listed protections are not enforced.",
        "Enable the firewall, or remove disabled rules that give a false impression of protection.",
        "CWE-1188",
    ),
    Rule(
        "FW021", "warning", "exposure", "Allow rule references a source that cannot be resolved statically",
        "The rule allows traffic from a named ipset, pf table, address group, or security group reference whose members "
        "are not visible in the audited file, so exposure cannot be verified.",
        "Review the referenced set separately and confirm it does not include Internet-wide ranges.",
        "",
    ),
    Rule(
        "FW022", "error", "input", "Input could not be parsed",
        "The file is not valid JSON/HCL for the detected format, or no supported firewall format was recognized.",
        "Provide iptables-save, nft list ruleset, ufw status, pf.conf, AWS/Azure/GCP firewall JSON, Terraform AWS HCL, Palo Alto PAN-OS (set/XML), FortiGate, Cisco ASA, or Juniper SRX configuration.",
        "",
    ),
    Rule(
        "FW023", "warning", "exposure", "Allow rule has an inverted (negated) source match",
        "A negated source such as '! -s 192.0.2.0/24' or 'from ! 192.0.2.0/24' matches every address outside that range, "
        "which normally includes the Internet.",
        "Replace negated sources with explicit allow-lists of trusted sources.",
        "CWE-284",
    ),
    Rule(
        "FW024", "warning", "logic", "Contradictory allow/deny policy conflict across overlapping traffic",
        "An earlier allow rule overlaps with a later deny rule (same zone or across overlapping zones, CIDRs, and ports), "
        "causing traffic intended to be denied to be permitted before the deny rule is evaluated.",
        "Move the specific deny rule ahead of the broader allow rule, or narrow the allow rule so it does not overlap.",
        "CWE-561",
    ),
    Rule(
        "FW025", "info", "hygiene", "Unused firewall address or service object",
        "An address object, address group, service object, or service group is defined in the configuration but never "
        "referenced by any security policy or active object group.",
        "Remove unreferenced firewall objects to keep the configuration minimal and easier to audit.",
        "",
    ),
]

RULES: dict[str, Rule] = {r.id: r for r in _RULE_LIST}

SEVERITY_ORDER = {"error": 3, "warning": 2, "info": 1, "none": 0}


@dataclass
class Finding:
    rule_id: str
    severity: str
    message: str
    target: str
    line: int | None = None
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "target": self.target,
        }
        if self.line is not None:
            out["line"] = self.line
        if self.evidence:
            out["evidence"] = self.evidence
        return out


def make_finding(rule_id: str, message: str, target: str, line: int | None = None, **evidence: Any) -> Finding:
    return Finding(rule_id, RULES[rule_id].severity, message, target, line, {k: v for k, v in evidence.items() if v is not None})


def severity_meets(severity: str, threshold: str) -> bool:
    if threshold == "none":
        return False
    return SEVERITY_ORDER.get(severity, 0) >= SEVERITY_ORDER.get(threshold, 3)
