---
name: remmap-firewall-audit
description: Audit exported host, cloud, and enterprise firewall configurations (iptables, nftables, ufw, pf, AWS/Azure/GCP, Terraform, Palo Alto PAN-OS, FortiGate, Cisco ASA, Juniper SRX) and run offline reachability queries with zero dependencies.
---

# remmap-firewall-audit

Use this skill when you need a deterministic review of firewall rules or offline reachability analysis without contacting devices, hosts, or cloud APIs.

## Commands

- Audit files or directories:
  remmap-firewall-audit audit rules.v4 running-config.xml security-groups.json --fail-on error
- Offline reachability query:
  remmap-firewall-audit audit running-config.xml --query "src=203.0.113.42 dst=10.10.2.50 port=tcp/5432 src-zone=untrust dst-zone=trust"
- Read an export from stdin:
  nft list ruleset | remmap-firewall-audit audit - --format json
- SARIF 2.1.0 output with remediation fixes metadata:
  remmap-firewall-audit audit exports/ --format sarif --output firewall.sarif
- Baselines, ignore files, and PR diff mode:
  remmap-firewall-audit audit exports/ --write-baseline .firewall-baseline.json --fail-on none
  remmap-firewall-audit audit exports/ --baseline .firewall-baseline.json --ignore-file .fwignore --changed-since origin/main
- Rule catalog:
  remmap-firewall-audit list-rules
- MCP server (stdio JSON-RPC 2.0):
  remmap-firewall-audit mcp-server

Findings use rule ids FW001-FW025 with error, warning, or info severity and line numbers where the input format has lines.

More tools and agent skills at https://remmap.com/tools and https://remmap.com/skills.
