---
name: remmap-firewall-audit
description: Audit exported iptables, nftables, ufw, pf, AWS/Azure/GCP security group, and Terraform AWS security group configuration for Internet exposure and unsafe defaults, offline and with zero dependencies.
---

# remmap-firewall-audit

Use this skill when you need a deterministic review of firewall rules or cloud security groups without contacting hosts or cloud APIs.

## Commands

- Audit files or directories:
  remmap-firewall-audit audit rules.v4 security-groups.json --fail-on error
- Read an export from stdin:
  nft list ruleset | remmap-firewall-audit audit - --format json
- SARIF output for code scanning:
  remmap-firewall-audit audit exports/ --format sarif --output firewall.sarif
- Rule catalog:
  remmap-firewall-audit list-rules
- MCP server (stdio JSON-RPC 2.0):
  remmap-firewall-audit mcp-server

Findings use rule ids FW001-FW023 with error, warning, or info severity and line numbers where the input format has lines.

More tools and agent skills at https://remmap.com/tools and https://remmap.com/skills.
