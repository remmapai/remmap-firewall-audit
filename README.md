# remmap-firewall-audit

[![CI](https://github.com/remmapai/remmap-firewall-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/remmapai/remmap-firewall-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![RemMap](https://img.shields.io/badge/RemMap-remmap.com%2Ftools-0b7285.svg)](https://remmap.com/tools)

**Offline audit of host firewall rulesets and cloud security groups, as a zero-dependency CLI, library, GitHub Action, and stdio MCP server.**

`remmap-firewall-audit` reads exported firewall configuration and reports Internet-wide exposure of management, database, and infrastructure ports, allow-all rules, missing default-deny policies, shadowed rules, and overly broad sources. It never connects to a host or cloud account and makes no network calls.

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

The format is detected automatically. Rules that jump to user-defined iptables or nftables chains are followed. Rules that only match established or related connections, loopback traffic, and disabled cloud rules are not treated as new exposure. An allow rule that is fully shadowed by an earlier drop or reject is reported as shadowed and is not also reported as exposure.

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

## Install

```bash
pip install remmap-firewall-audit
```

Or from source:

```bash
pip install git+https://github.com/remmapai/remmap-firewall-audit@v0.1.0
```

Requires Python 3.10 or newer and uses only the standard library.

## Quickstart

```bash
# Audit saved rulesets; exit 2 when an error-level finding exists
iptables-save > rules.v4
remmap-firewall-audit audit rules.v4

# Audit a directory of exports and write SARIF for code scanning
remmap-firewall-audit audit firewall-exports/ --format sarif --output firewall.sarif

# Cloud security groups
aws ec2 describe-security-groups --output json | remmap-firewall-audit audit - --input-format aws-sg

# Terraform
remmap-firewall-audit audit infra/main.tf --fail-on warning

# Rule catalog
remmap-firewall-audit list-rules
```

Exit codes: `0` no finding at or above `--fail-on`, `1` usage or read error, `2` findings at or above the threshold. Use `--ignore FW019` to suppress a rule.

## Library

```python
from remmap_firewall_audit import audit_text

fmt, findings = audit_text(open("rules.v4").read(), "rules.v4")
for f in findings:
    print(f.rule_id, f.severity, f.line, f.message)
```

## GitHub Action

```yaml
- uses: remmapai/remmap-firewall-audit@v0.1.0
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

Tools: `audit_firewall_config` (ruleset text), `audit_firewall_file` (local path), `list_rules`. The server is read-only and offline.

## Limitations

- Static analysis of exported configuration only; runtime state, ipset/table contents, and referenced security groups are not resolved (reported as FW021 when a source cannot be resolved).
- Terraform is parsed as a subset of HCL; values computed from variables or modules are not evaluated.
- pf is last-match-wins unless `quick` is used, so shadow analysis is not applied to pf. AWS security groups are unordered allow-lists, so shadow analysis is not applied to them either.
- Host firewall egress defaults are not flagged; unrestricted egress (FW012) is reported for cloud security groups and firewall rules.

## Links

- RemMap: https://remmap.com
- Tools: https://remmap.com/tools
- Agent skills: https://remmap.com/skills
- License: MIT
