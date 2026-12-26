# Changelog

## 0.2.0

- Added enterprise firewall parsers with auto-detection and recursive object/service group expansion:
  - Palo Alto PAN-OS (`set` CLI format and XML `running-config.xml`)
  - FortiGate FortiOS (`config firewall policy`, `address`, `addrgrp`, `service custom`)
  - Cisco ASA (`access-list`, `object network/service`, `object-group`, `access-group`)
  - Juniper SRX (`set security policies`, `address-book`, `applications`, `deactivate`)
- Added offline reachability query engine (`--query "src=... dst=... port=... [src-zone=...] [dst-zone=...]"`) returning verdict (`allow`/`deny`/`implicit-deny`), matching rule, reason, and shadowed later rules, plus MCP `query_reachability` tool.
- Added cross-zone/overlapping allow-before-deny policy conflict detection (`FW024`) and unused address/service object detection (`FW025`).
- Added `--baseline`, `--write-baseline`, `--ignore-file`, `--changed-since <git-ref>`, and SARIF 2.1.0 `fixes` remediation metadata.

## 0.1.0

- Initial release supporting iptables/ip6tables, nftables, ufw, pf, AWS/Azure/GCP security groups, Terraform AWS security groups, SARIF 2.1.0, GitHub Action, and stdio MCP server.
