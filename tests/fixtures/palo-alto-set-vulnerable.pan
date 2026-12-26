set address corp-vpn ip-netmask 198.51.100.0/24
set address db-server ip-netmask 10.10.2.50/32
set address web-servers ip-netmask 10.10.1.0/24
set address unused-legacy-host ip-netmask 10.99.99.10/32
set address-group prod-targets static [ db-server web-servers ]
set address-group unused-empty-grp static [ unused-legacy-host ]
set service svc-ssh protocol tcp port 22
set service svc-pg protocol tcp port 5432
set service svc-unused protocol tcp port 8443
set service-group db-svcs members [ svc-pg ]
set rulebase security rules allow-ssh-world from [ untrust ]
set rulebase security rules allow-ssh-world to [ trust ]
set rulebase security rules allow-ssh-world source [ any ]
set rulebase security rules allow-ssh-world destination [ web-servers ]
set rulebase security rules allow-ssh-world service [ svc-ssh ]
set rulebase security rules allow-ssh-world action allow
set rulebase security rules allow-db-world from [ any ]
set rulebase security rules allow-db-world to [ trust ]
set rulebase security rules allow-db-world source [ 0.0.0.0/0 ]
set rulebase security rules allow-db-world destination [ prod-targets ]
set rulebase security rules allow-db-world service [ db-svcs ]
set rulebase security rules allow-db-world action allow
set rulebase security rules deny-bad-db from [ untrust ]
set rulebase security rules deny-bad-db to [ trust ]
set rulebase security rules deny-bad-db source [ 203.0.113.0/24 ]
set rulebase security rules deny-bad-db destination [ db-server ]
set rulebase security rules deny-bad-db service [ svc-pg ]
set rulebase security rules deny-bad-db action deny
set rulebase security rules allow-vpn-https from [ untrust ]
set rulebase security rules allow-vpn-https to [ trust ]
set rulebase security rules allow-vpn-https source [ corp-vpn ]
set rulebase security rules allow-vpn-https destination [ web-servers ]
set rulebase security rules allow-vpn-https service [ service-https ]
set rulebase security rules allow-vpn-https action allow
set rulebase security rules deny-all from [ any ]
set rulebase security rules deny-all to [ any ]
set rulebase security rules deny-all source [ any ]
set rulebase security rules deny-all destination [ any ]
set rulebase security rules deny-all service [ any ]
set rulebase security rules deny-all action deny
