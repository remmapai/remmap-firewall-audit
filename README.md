> **Consolidated into flagship RemMap (`v0.11.0+`)**
>
> All rules (`FW001-FW025`) and detection logic from `remmap-firewall-audit` now live in the unified flagship CLI: **[remmapai/remmap](https://github.com/remmapai/remmap)** (`network` module).
>
> Install & run:
> ```bash
> pip install remmap
> remmap firewall <path>
> ```
> This standalone repository is archived for historical reference.

# remmap-firewall-audit

[![CI](https://github.com/remmapai/remmap-firewall-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/remmapai/remmap-firewall-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![RemMap](https://img.shields.io/badge/RemMap-remmap.com%2Ftools-0b7285.svg)](https://remmap.com/tools)

**Offline audit and reachability query engine for host, cloud, and enterprise firewall configurations, as a zero-dependency CLI, library, GitHub Action, and stdio MCP server.**

`remmap-firewall-audit` reads exported firewall configuration and reports Internet-wide exposure of management, database, and infrastructure ports, allow-all rules, missing default-deny policies, shadowed rules, cross-zone policy conflicts, unused address/service objects, and overly broad sources. It also evaluates offline reachability queries (`--query`) with full object-group expansion and shadowed-rule reporting. It never connects to a device, host, or cloud account and makes no network calls.

## Supported inputs

| Format | Typical source | `--input-format` |
| --- | --- | --- |
| iptables / ip6tables | `iptables-save`, `ip6tables-save`, `iptables -S` | `iptables` |
| nftables | `nft list ruleset` | `nftables` |
| ufw | `ufw status verbose`, `ufw status numbered` | `ufw` |
| pf | BSD/macOS `pf.conf` | `pf` |
| AWS security groups | `aws ec2 describe-security-groups` JSON | `aws-sg` |
| Azure network security groups | NSG JSON (`az network nsg show`) | `azure-nsg` |
| GCP VPC firewall rules | `gcloud compute firewall-rules list --format=json` | `gcp-firewall` |
| Terraform | `aws_security_group` (inline blocks and attribute lists), `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule`, `aws_vpc_security_group_egress_rule` | `terraform-aws` |
| Palo Alto PAN-OS | `set` CLI format and XML `running-config.xml` (security rules, address/address-group, service/service-group) | `palo-alto` |
| FortiGate (FortiOS) | `config firewall policy`, `address`, `addrgrp`, `service custom` | `fortigate` |
| Cisco ASA | `access-list`, `object network/service`, `object-group`, `access-group` | `cisco-asa` |
| Juniper SRX | `set security policies from-zone ... to-zone ...`, `set security address-book`, `set applications` | `juniper-srx` |

The format is detected automatically. Rules that jump to user-defined iptables or nftables chains are followed, and enterprise address/service object groups are recursively expanded. Rules that only match established or related connections, loopback traffic, and disabled rules are not treated as new exposure.

## Rules

| Rule | Severity | Category | Title |
| --- | --- | --- | --- |
| `FW001` | error | exposure | SSH (22/tcp) reachable from the whole Internet |
| `FW002` | error | exposure | Telnet (23/tcp) reachable from the whole Internet |
| `FW003` | error | exposure | Remote desktop (RDP 3389 or VNC 5900-5909) reachable from the whole Internet |
| `FW004` | error | exposure | Windows admin services (SMB 445, NetBIOS 137-139, RPC 135, WinRM 5985/5986) reachable from the whole Internet |
| `FW005` | error | exposure | Database port reachable from the whole Internet |
| `FW006` | error | exposure | Cache, search, or coordination service reachable from the whole Internet |
| `FW007` | error | exposure | Container, orchestrator, or local AI runtime API reachable from the whole Internet |
| `FW008` | error | exposure | Cleartext or infrastructure management service reachable from the whole Internet |
| `FW009` | error | exposure | All inbound traffic allowed from the whole Internet |
| `FW010` | warning | exposure | All ports of a protocol allowed from the whole Internet |
| `FW011` | warning | exposure | Wide destination port range open to the whole Internet |
| `FW012` | warning | egress | Unrestricted outbound traffic allowed |
| `FW013` | error | policy | Default policy for inbound or forwarded traffic is not deny |
| `FW014` | warning | policy | No default block statement in pf configuration |
| `FW015` | warning | logic | Shadowed or redundant rule |
| `FW016` | warning | exposure | Sensitive port allowed from an overly broad source range |
| `FW017` | warning | state | Inbound pass rule explicitly disables state tracking |
| `FW018` | warning | exposure | Source range matches every address but is not the canonical default route |
| `FW019` | info | hygiene | Allow rule has no description or comment |
| `FW020` | warning | logic | Firewall is disabled or inactive |
| `FW021` | warning | exposure | Allow rule references a source that cannot be resolved statically |
| `FW022` | error | input | Input could not be parsed |
| `FW023` | warning | exposure | Allow rule has an inverted (negated) source match |
| `FW024` | warning | logic | Contradictory allow/deny policy conflict across overlapping traffic |
| `FW025` | info | hygiene | Unused firewall address or service object |

## Install

```bash
pip install remmap-firewall-audit
```

Or from source:

```bash
pip install git+https://github.com/remmapai/remmap-firewall-audit@v0.2.0
```

Requires Python 3.10 or newer and uses only the standard library.

## Quickstart

```bash
# Audit saved rulesets; exit 2 when an error-level finding exists
iptables-save > rules.v4
remmap-firewall-audit audit rules.v4

# Audit enterprise firewall configs (Palo Alto, FortiGate, Cisco ASA, Juniper SRX)
remmap-firewall-audit audit running-config.xml fortigate.cfg asa.cfg srx.set

# Offline reachability query with shadowed-rule reporting
remmap-firewall-audit audit running-config.xml \
  --query "src=203.0.113.42 dst=10.10.2.50 port=tcp/5432 src-zone=untrust dst-zone=trust"

# Audit a directory of exports and write SARIF 2.1.0 (including remediation fixes metadata)
remmap-firewall-audit audit firewall-exports/ --format sarif --output firewall.sarif

# Baselines, ignore files, and PR diff mode
remmap-firewall-audit audit firewall-exports/ --write-baseline .firewall-baseline.json --fail-on none
remmap-firewall-audit audit firewall-exports/ --baseline .firewall-baseline.json --ignore-file .fwignore
remmap-firewall-audit audit firewall-exports/ --changed-since origin/main

# Rule catalog
remmap-firewall-audit list-rules
```

Exit codes: `0` no finding at or above `--fail-on`, `1` usage or read error, `2` findings at or above the threshold. Use `--ignore FW019` or `--ignore-file` to suppress rules.

## Library

```python
from remmap_firewall_audit import audit_text, query_text

fmt, findings = audit_text(open("running-config.xml").read(), "running-config.xml")
for f in findings:
    print(f.rule_id, f.severity, f.line, f.message)

res = query_text(
    open("running-config.xml").read(),
    "src=203.0.113.5 dst=10.20.0.10 port=tcp/3389 src-zone=untrust dst-zone=trust",
)
print(res.verdict, res.matched_rule, res.shadowed_rules)
```

## GitHub Action

```yaml
- uses: remmapai/remmap-firewall-audit@v0.2.0
  with:
    path: firewall-exports/
    fail-on: error
    sarif-file: firewall.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: firewall.sarif
```

## MCP server

```json
{
  "mcpServers": {
    "remmap-firewall-audit": {
      "command": "remmap-firewall-audit",
      "args": ["mcp-server"]
    }
  }
}
```

Tools: `audit_firewall_config` (ruleset text), `audit_firewall_file` (local path), `query_reachability` (offline reachability query against text or path), `list_rules`. The server is read-only and offline.

## Limitations

- Static analysis of exported configuration only; runtime state, ipset/table contents, and external security groups are not resolved (reported as FW021 when a source cannot be resolved).
- Terraform is parsed as a subset of HCL; values computed from variables or modules are not evaluated.
- pf is last-match-wins unless `quick` is used, so shadow analysis is not applied to pf. AWS security groups are unordered allow-lists, so shadow analysis is not applied to them either.
- Host firewall egress defaults are not flagged; unrestricted egress (FW012) is reported for cloud security groups and firewall rules.

## Links

- RemMap: https://remmap.com
- Tools: https://remmap.com/tools
- Agent skills: https://remmap.com/skills
- License: MIT
