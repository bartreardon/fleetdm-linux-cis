# Ubuntu 26.04 - CIS benchmark (generated from NIST SCP Linux)

Fleet policies for the **CIS Benchmark for Ubuntu 24.04 LTS v1.0.0**, Level 1 (server and workstation), in the layout of Fleet's [CIS benchmarks](https://github.com/fleetdm/fleet/tree/main/ee/cis).

These are generated, not hand-written from the CIS PDF: each check is derived from the [NIST SCP Linux](https://github.com/usnistgov/linux_security) remediation for the rule (or a hand-written override), and CIS numbers come from ComplianceAsCode's mapping. Descriptions are NIST's, not CIS's. Review against the benchmark before treating a pass as CIS compliance.

**Extrapolated:** NIST and ComplianceAsCode have nothing for Ubuntu 26.04 yet. These are the ubuntu2404 rules, numbered after CIS Benchmark for Ubuntu 24.04 LTS v1.0.0, with the Ubuntu 26.04 adjustments in the profile (`profiles/ubuntu2604-cis-l1.yml`). Recheck once a CIS benchmark for Ubuntu 26.04 is published.

## Status

141 of 234 automated Level 1 recommendations have a policy (28 of them only partly, see Notes). 80 automated and 19 manual recommendations are not covered (see Limitations), and 13 belong to a firewall or time service this set doesn't use (see Org-decision policies).

## Sections covered

| Section | Title | Automated recs | With a policy |
|---|---|---|---|
| 1 | Initial Setup | 52 | 30 |
| 2 | Services | 41 | 33 |
| 3 | Network | 13 | 12 |
| 4 | Host Based Firewall | 24 | 6 |
| 5 | Access Control | 66 | 37 |
| 6 | Logging and Auditing | 16 | 7 |
| 7 | System Maintenance | 22 | 16 |

## Limitations

### Manual recommendations

Manual in the benchmark, so not checked here:

- **1.1.1.10** Ensure unused filesystems kernel modules are not available
- **1.2.1.1** Ensure GPG keys are configured
- **1.2.1.2** Ensure package manager repositories are configured
- **1.2.2.1** Ensure updates, patches, and additional security software are installed
- **2.1.22** Ensure only approved services are listening on a network interface
- **3.1.1** Ensure IPv6 status is identified
- **4.2.5** Ensure ufw outbound connections are configured
- **4.3.3** Ensure iptables are flushed with nftables
- **4.3.7** Ensure nftables outbound and established connections are configured
- **4.4.2.3** Ensure iptables outbound and established connections are configured
- **4.4.3.3** Ensure ip6tables outbound and established connections are configured
- **5.3.3.2.3** Ensure password complexity is configured
- **6.1.1.2** Ensure journald log file access is configured
- **6.1.1.3** Ensure journald log file rotation is configured
- **6.1.2.1.2** Ensure systemd-journal-upload authentication is configured
- **6.1.3.5** Ensure rsyslog logging is configured
- **6.1.3.6** Ensure rsyslog is configured to send logs to a remote log host
- **6.1.3.8** Ensure logrotate is configured
- **7.1.13** Ensure SUID and SGID files are reviewed

### Automated recommendations without a policy

- **1.1.2.2.1** Ensure /dev/shm is a separate partition: no NIST rule for it
- **1.1.2.3.3** Ensure nosuid option set on /home partition: no NIST rule for it
- **1.1.2.4.2** Ensure nodev option set on /var partition: no NIST rule for it
- **1.1.2.4.3** Ensure nosuid option set on /var partition: no NIST rule for it
- **1.1.2.6.2** Ensure nodev option set on /var/log partition: no NIST rule for it
- **1.1.2.6.3** Ensure nosuid option set on /var/log partition: no NIST rule for it
- **1.1.2.6.4** Ensure noexec option set on /var/log partition: no NIST rule for it
- **1.1.2.7.2** Ensure nodev option set on /var/log/audit partition: no NIST rule for it
- **1.1.2.7.3** Ensure nosuid option set on /var/log/audit partition: no NIST rule for it
- **1.1.2.7.4** Ensure noexec option set on /var/log/audit partition: no NIST rule for it
- **1.5.2** Ensure ptrace_scope is restricted: no NIST rule for it
- **1.5.5** Ensure Automatic Error Reporting is not enabled: no NIST rule for it
- **1.6.1** Ensure message of the day is configured properly: no NIST rule for it
- **1.6.2** Ensure local login warning banner is configured properly: no NIST rule for it
- **1.6.3** Ensure remote login warning banner is configured properly: no NIST rule for it
- **1.7.2** Ensure GDM login banner is configured: no NIST rule for it
- **1.7.3** Ensure GDM disable-user-list option is enabled: no NIST rule for it
- **1.7.6** Ensure GDM automatic mounting of removable media is disabled: no NIST rule for it
- **1.7.7** Ensure GDM disabling automatic mounting of removable media is not overridden: no NIST rule for it
- **1.7.8** Ensure GDM autorun-never is enabled: no NIST rule for it
- **1.7.9** Ensure GDM autorun-never is not overridden: no NIST rule for it
- **1.7.10** Ensure XDMCP is not enabled: no NIST rule for it
- **2.1.5** Ensure dnsmasq services are not in use: no NIST rule for it
- **2.1.10** Ensure nis server services are not in use: no NIST rule for it
- **2.1.16** Ensure tftp server services are not in use: no NIST rule for it
- **2.2.6** Ensure ftp client is not installed: no NIST rule for it
- **2.3.2.1** Ensure systemd-timesyncd configured with authorized timeserver: no NIST rule for it
- **2.3.2.2** Ensure systemd-timesyncd is enabled and running: no NIST rule for it
- **2.3.3.1** Ensure chrony is configured with authorized timeserver: no NIST rule for it
- **2.3.3.3** Ensure chrony is enabled and running: no NIST rule for it
- **3.1.3** Ensure bluetooth services are not in use: no NIST rule for it
- **4.1.1** Ensure a single firewall configuration utility is in use: no NIST rule for it
- **4.2.6** Ensure ufw firewall rules exist for all open ports: no NIST rule for it
- **4.3.10** Ensure nftables rules are permanent: no NIST rule for it
- **4.4.2.4** Ensure iptables firewall rules exist for all open ports: no NIST rule for it
- **4.4.3.4** Ensure ip6tables firewall rules exist for all open ports: no NIST rule for it
- **5.1.6** Ensure sshd Ciphers are configured: no NIST rule for it
- **5.1.8** Ensure sshd DisableForwarding is enabled: no NIST rule for it
- **5.1.9** Ensure sshd GSSAPIAuthentication is disabled: no NIST rule for it
- **5.1.15** Ensure sshd MACs are configured: no NIST rule for it
- **5.2.5** Ensure re-authentication for privilege escalation is not disabled globally: no NIST rule for it
- **5.2.6** Ensure sudo authentication timeout is configured correctly: no NIST rule for it
- **5.3.1.1** Ensure latest version of pam is installed: no NIST rule for it
- **5.3.1.2** Ensure libpam-modules is installed: no NIST rule for it
- **5.3.2.1** Ensure pam_unix module is enabled: no NIST rule for it
- **5.3.2.2** Ensure pam_faillock module is enabled: no NIST rule for it
- **5.3.2.3** Ensure pam_pwquality module is enabled: no NIST rule for it
- **5.3.2.4** Ensure pam_pwhistory module is enabled: no NIST rule for it
- **5.3.3.1.1** Ensure password failed attempts lockout is configured: no NIST rule for it
- **5.3.3.1.2** Ensure password unlock time is configured: no NIST rule for it
- **5.3.3.2.4** Ensure password same consecutive characters is configured: no NIST rule for it
- **5.3.3.2.5** Ensure password maximum sequential characters is configured: no NIST rule for it
- **5.3.3.2.8** Ensure password quality is enforced for the root user: no NIST rule for it
- **5.3.3.3.2** Ensure password history is enforced for the root user: no NIST rule for it
- **5.3.3.3.3** Ensure pam_pwhistory includes use_authtok: no NIST rule for it
- **5.3.3.4.2** Ensure pam_unix does not include remember: no NIST rule for it
- **5.3.3.4.3** Ensure pam_unix includes a strong password hashing algorithm: no NIST rule for it
- **5.3.3.4.4** Ensure pam_unix includes use_authtok: no NIST rule for it
- **5.4.1.4** Ensure strong password hashing algorithm is configured: no NIST rule for it
- **5.4.2.3** Ensure group root is the only GID 0 group: no NIST rule for it
- **5.4.2.4** Ensure root account access is controlled: no NIST rule for it
- **5.4.2.5** Ensure root path integrity: `os_accounts_root_path_no_write` skipped: root's PATH is a property of its login environment, which osquery can't read
- **5.4.2.6** Ensure root user umask is configured: no NIST rule for it
- **5.4.2.8** Ensure accounts without a valid login shell are locked: no NIST rule for it
- **5.4.3.2** Ensure default user shell timeout is configured: no NIST rule for it
- **6.1.1.1** Ensure journald service is enabled and active: no NIST rule for it
- **6.1.1.4** Ensure only one logging system is in use: no NIST rule for it
- **6.1.2.1.1** Ensure systemd-journal-remote is installed: no NIST rule for it
- **6.1.2.1.3** Ensure systemd-journal-upload is enabled and active: no NIST rule for it
- **6.1.2.1.4** Ensure systemd-journal-remote service is not in use: no NIST rule for it
- **6.1.2.2** Ensure journald ForwardToSyslog is disabled: no NIST rule for it
- **6.1.3.7** Ensure rsyslog is not configured to receive logs from a remote client: no NIST rule for it
- **6.1.4.1** Ensure access to all logfiles has been configured: no NIST rule for it
- **6.3.2** Ensure filesystem integrity is regularly checked: no NIST rule for it
- **7.1.9** Ensure permissions on /etc/shells are configured: no NIST rule for it
- **7.1.10** Ensure permissions on /etc/security/opasswd are configured: no NIST rule for it
- **7.1.11** Ensure world writable files and directories are secured: `os_file_permissions_unauthorized_world_writable` skipped: needs a full filesystem walk, which is too expensive for a recurring osquery policy; run the NIST script or a find(1) audit instead
- **7.1.12** Ensure no files or directories without an owner and a group exist: `os_file_permissions_ungroupowned` skipped: needs a full filesystem walk, which is too expensive for a recurring osquery policy; `os_no_files_unowned_by_user` skipped: needs a full filesystem walk, which is too expensive for a recurring osquery policy
- **7.2.1** Ensure accounts in /etc/passwd use shadowed passwords: no NIST rule for it
- **7.2.2** Ensure /etc/shadow password fields are not empty: no NIST rule for it

## Org-decision policies

CIS lets you pick one firewall and one time-sync service. This set uses:

- **firewall**: ufw (change `choices.firewall` in the profile and regenerate for another option)
- **time_sync**: chrony (change `choices.time_sync` in the profile and regenerate for another option)

Not generated, because they belong to an option not chosen:

- **4.3.1** Ensure nftables is installed
- **4.3.2** Ensure ufw is uninstalled or disabled with nftables
- **4.3.4** Ensure a nftables table exists
- **4.3.5** Ensure nftables base chains exist
- **4.3.6** Ensure nftables loopback traffic is configured
- **4.3.8** Ensure nftables default deny firewall policy
- **4.3.9** Ensure nftables service is enabled
- **4.4.1.1** Ensure iptables packages are installed
- **4.4.1.3** Ensure ufw is not in use with iptables
- **4.4.2.1** Ensure iptables default deny firewall policy
- **4.4.2.2** Ensure iptables loopback traffic is configured
- **4.4.3.1** Ensure ip6tables default deny firewall policy
- **4.4.3.2** Ensure ip6tables loopback traffic is configured

## Optional policies

Level 2 recommendations are not generated; use a profile with `tag: cis_lvl2`.

## Notes

- `(Fleetd Required)` policies read the fleetd tables `file_lines` and `fleetd_sshd_config`.
- Policies aren't scoped to an OS version. Apply this file only to a fleet of hosts running Ubuntu 26.04, or add a label.
- `test/scripts/CIS_<id>.sh` are pass-only: the NIST remediation. There are no fail scripts. Run them only on disposable machines (see tests/run_container_test.sh in the generator repo).
- Where several NIST rules map to one recommendation, the policy requires all of them.

### Partly covered

These have a policy, but ComplianceAsCode checks more for them than the NIST rules cover:

- **1.3.1.1** Ensure AppArmor is installed: not covered: `package_apparmor-utils_installed`
- **1.4.1** Ensure bootloader password is set: not covered: `grub2_uefi_password`
- **1.7.4** Ensure GDM screen locks when the user is idle: not covered: `dconf_gnome_screensaver_idle_delay`, `dconf_gnome_screensaver_lock_delay`
- **1.7.5** Ensure GDM screen locks cannot be overridden: not covered: `dconf_gnome_screensaver_idle_delay`, `dconf_gnome_screensaver_lock_delay`
- **2.1.1** Ensure autofs services are not in use: not covered: `package_autofs_removed`
- **2.1.3** Ensure dhcp server services are not in use: not covered: `service_dhcpd_disabled`, `service_dhcpd6_disabled`
- **2.1.4** Ensure dns server services are not in use: not covered: `service_named_disabled`
- **2.1.6** Ensure ftp server services are not in use: not covered: `service_vsftpd_disabled`
- **2.1.7** Ensure ldap server services are not in use: not covered: `service_slapd_disabled`
- **2.1.8** Ensure message access server services are not in use: not covered: `service_dovecot_disabled`
- **2.1.9** Ensure network file system services are not in use: not covered: `service_nfs_disabled`
- **2.1.12** Ensure rpcbind services are not in use: not covered: `service_rpcbind_disabled`
- **2.1.13** Ensure rsync services are not in use: not covered: `service_rsyncd_disabled`
- **2.1.14** Ensure samba file server services are not in use: not covered: `service_smb_disabled`
- **2.1.15** Ensure snmp services are not in use: not covered: `service_snmpd_disabled`
- **2.1.17** Ensure web proxy server services are not in use: not covered: `service_squid_disabled`
- **2.1.18** Ensure web server services are not in use: not covered: `service_httpd_disabled`, `service_nginx_disabled`
- **2.1.19** Ensure xinetd services are not in use: not covered: `service_xinetd_disabled`
- **2.2.4** Ensure telnet client is not installed: not covered: `package_inetutils-telnet_removed`
- **2.3.1.1** Ensure a single time synchronization daemon is in use: not covered: `service_chronyd_disabled`, `package_timesyncd_installed`, `service_timesyncd_enabled`, `service_timesyncd_disabled`, `ntp_single_service_active`
- **2.4.1.1** Ensure cron daemon is enabled and active: not covered: `package_cron_installed`
- **2.4.1.8** Ensure crontab is restricted to authorized users: not covered: `file_cron_allow_exists`, `file_cron_deny_not_exist`
- **2.4.2.1** Ensure at is restricted to authorized users: not covered: `file_at_allow_exists`, `file_groupowner_at_deny`, `file_owner_at_deny`, `file_permissions_at_deny`
- **3.3.7** Ensure reverse path filtering is enabled: not covered: `sysctl_net_ipv4_conf_default_rp_filter`
- **4.2.3** Ensure ufw service is enabled: not covered: `check_ufw_active`
- **5.1.1** Ensure permissions on /etc/ssh/sshd_config are configured: not covered: `file_groupowner_sshd_drop_in_config`, `file_owner_sshd_drop_in_config`, `file_permissions_sshd_drop_in_config`
- **5.4.1.5** Ensure inactive password lock is configured: not covered: `accounts_set_post_pw_existing`
- **7.2.10** Ensure local interactive user dot files access is configured: not covered: `accounts_user_dot_user_ownership`, `accounts_user_dot_group_ownership`, `file_permission_user_init_files`, `file_permission_user_bash_history`
