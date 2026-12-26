set address mgmt-vpn ip-netmask 198.51.100.0/24
set address web-tier ip-netmask 10.10.1.0/24
set service svc-ssh protocol tcp port 22
set rulebase security rules allow-https from [ untrust ]
set rulebase security rules allow-https to [ dmz ]
set rulebase security rules allow-https source [ any ]
set rulebase security rules allow-https destination [ web-tier ]
set rulebase security rules allow-https service [ service-https ]
set rulebase security rules allow-https action allow
set rulebase security rules allow-mgmt-ssh from [ untrust ]
set rulebase security rules allow-mgmt-ssh to [ dmz ]
set rulebase security rules allow-mgmt-ssh source [ mgmt-vpn ]
set rulebase security rules allow-mgmt-ssh destination [ web-tier ]
set rulebase security rules allow-mgmt-ssh service [ svc-ssh ]
set rulebase security rules allow-mgmt-ssh action allow
set rulebase security rules allow-outbound from [ trust ]
set rulebase security rules allow-outbound to [ untrust ]
set rulebase security rules allow-outbound source [ any ]
set rulebase security rules allow-outbound destination [ any ]
set rulebase security rules allow-outbound service [ service-https ]
set rulebase security rules allow-outbound action allow
set rulebase security rules deny-all from [ any ]
set rulebase security rules deny-all to [ any ]
set rulebase security rules deny-all source [ any ]
set rulebase security rules deny-all destination [ any ]
set rulebase security rules deny-all service [ any ]
set rulebase security rules deny-all action deny
