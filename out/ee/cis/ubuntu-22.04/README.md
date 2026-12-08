# Ubuntu 22.04 - CIS benchmark (generated from NIST SCP Linux)

Fleet policies for the **CIS Ubuntu Linux 22.04 LTS Benchmark v3.0.0**, Level 1 (server and workstation), in the layout of Fleet's [CIS benchmarks](https://github.com/fleetdm/fleet/tree/main/ee/cis).

Each check is derived from the [NIST SCP Linux](https://github.com/usnistgov/linux_security) remediation for the rule (or a hand-written override), or, for recommendations no NIST rule covers, hand-written from the CIS audit procedure (`checks/cis_ubuntu.yml`). CIS numbers and titles come from the benchmark (`cis/cis_ubuntu2204.yml`, see cis/README.md), linked to the NIST rules through SCAP Security Guide rule ids. Descriptions are NIST's or our own, never CIS's. Review against the benchmark before treating a pass as CIS compliance.

## Status

226 of 235 automated Level 1 recommendations have a policy (25 of them only partly, see Notes). 3 automated and 14 manual recommendations are not covered (see Limitations), and 6 belong to an option this set doesn't use (see Org-decision policies).

## Sections covered

| Section | Title | Automated recs | With a policy |
|---|---|---|---|
| 1 | Initial Setup | 54 | 54 |
| 2 | Services | 42 | 39 |
| 3 | Network | 32 | 32 |
| 4 | Host Based Firewall | 4 | 4 |
| 5 | Access Control | 66 | 65 |
| 6 | Logging and Auditing | 15 | 12 |
| 7 | System Maintenance | 22 | 20 |

## Limitations

### Manual recommendations

Manual in the benchmark, so not checked here:

- **1.1.1.10** Ensure unused filesystems kernel modules are not available
- **1.2.1.1** Ensure GPG keys are configured
- **1.2.1.2** Ensure package manager repositories are configured
- **1.2.2.1** Ensure updates, patches, and additional security software are installed
- **2.1.22** Ensure only approved services are listening on a network interface
- **3.1.1** Ensure IPv6 status is identified
- **5.3.3.2.3** Ensure password complexity is configured
- **6.1.1.1.2** Ensure journald log file access is configured
- **6.1.1.1.3** Ensure journald log file rotation is configured
- **6.1.1.2.2** Ensure systemd-journal-upload authentication is configured
- **6.1.2.5** Ensure rsyslog logging is configured
- **6.1.2.6** Ensure rsyslog is configured to send logs to a remote log host
- **6.1.2.8** Ensure logrotate is configured
- **7.1.13** Ensure SUID and SGID files are reviewed

### Automated recommendations without a policy

- **5.4.2.5** Ensure root path integrity: `os_accounts_root_path_no_write` skipped: root's PATH is a property of its login environment, which osquery can't read; `cis_root_path_integrity` skipped: root's PATH is a property of its login environment, which osquery can't read
- **7.1.11** Ensure world writable files and directories are secured: `os_file_permissions_unauthorized_world_writable` skipped: needs a full filesystem walk, which is too expensive for a recurring osquery policy; run the NIST script or a find(1) audit instead; `cis_world_writable` skipped: needs a full filesystem walk, which is too expensive for a recurring osquery policy
- **7.1.12** Ensure no files or directories without an owner and a group exist: `os_file_permissions_ungroupowned` skipped: needs a full filesystem walk, which is too expensive for a recurring osquery policy; `os_no_files_unowned_by_user` skipped: needs a full filesystem walk, which is too expensive for a recurring osquery policy; `cis_unowned_files` skipped: needs a full filesystem walk, which is too expensive for a recurring osquery policy

## Org-decision policies

CIS lets you pick one time-sync service and, in 22.04, rsyslog or journald for logging (the profile also picks a firewall; CIS itself now covers ufw only). This set uses:

- **firewall**: ufw (change `choices.firewall` in the profile and regenerate for another option)
- **time_sync**: timesyncd (change `choices.time_sync` in the profile and regenerate for another option)
- **logging**: rsyslog (change `choices.logging` in the profile and regenerate for another option)

Not generated, because they belong to an option not chosen:

- **2.3.3.1** Ensure chrony is configured with authorized timeserver
- **2.3.3.2** Ensure chrony is running as user _chrony
- **2.3.3.3** Ensure chrony is enabled and running
- **6.1.1.1.4** Ensure journald ForwardToSyslog is disabled
- **6.1.1.2.1** Ensure systemd-journal-remote is installed
- **6.1.1.2.3** Ensure systemd-journal-upload is enabled and active

## Optional policies

Level 2 recommendations are not generated; use a profile with `tag: cis_lvl2`.

## Notes

- `(Fleetd Required)` policies read the fleetd tables `file_lines` and `fleetd_sshd_config`.
- Policies aren't scoped to an OS version. Apply this file only to a fleet of hosts running Ubuntu 22.04, or add a label.
- `test/scripts/CIS_<id>.sh` are pass-only: the remediation. There are no fail scripts. Run them only on disposable machines (see tests/run_container_test.sh in the generator repo).
- Where several rules map to one recommendation, the policy requires all of them.

### Partly covered

These have a policy, but the SCAP Security Guide rules linked to them check more than the NIST rules cover:

- **1.3.1.1** Ensure the apparmor packages are installed: not covered: `package_apparmor-utils_installed`
- **1.4.1** Ensure bootloader password is set: not covered: `grub2_uefi_password`
- **1.7.4** Ensure GDM screen locks when the user is idle: not covered: `dconf_gnome_screensaver_idle_delay`, `dconf_gnome_screensaver_lock_delay`
- **1.7.5** Ensure GDM screen locks cannot be overridden: not covered: `dconf_gnome_screensaver_idle_delay`, `dconf_gnome_screensaver_lock_delay`
- **2.1.1** Ensure autofs services are not in use: not covered: `package_autofs_removed`
- **2.1.3** Ensure dhcp server services are not in use: not covered: `service_dhcpd_disabled`, `service_dhcpd6_disabled`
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
- **2.3.1.1** Ensure a single time synchronization daemon is in use: not covered: `package_chrony_installed`, `service_chronyd_enabled`, `service_chronyd_disabled`, `package_timesyncd_installed`, `service_timesyncd_disabled`, `ntp_single_service_active`
- **2.4.1.1** Ensure cron daemon is enabled and active: not covered: `package_cron_installed`
- **2.4.1.9** Ensure access to crontab is configured: not covered: `file_cron_allow_exists`, `file_cron_deny_not_exist`
- **2.4.2.1** Ensure access to at is configured: not covered: `file_at_allow_exists`, `file_groupowner_at_deny`, `file_owner_at_deny`, `file_permissions_at_deny`
- **4.1.2** Ensure ufw service is configured: not covered: `check_ufw_active`
- **5.1.1** Ensure access to /etc/ssh/sshd_config is configured: not covered: `file_groupowner_sshd_drop_in_config`, `file_owner_sshd_drop_in_config`, `file_permissions_sshd_drop_in_config`
- **5.4.1.5** Ensure inactive password lock is configured: not covered: `accounts_set_post_pw_existing`
- **7.2.10** Ensure local interactive user dot files access is configured: not covered: `accounts_user_dot_user_ownership`, `accounts_user_dot_group_ownership`, `file_permission_user_init_files`, `file_permission_user_bash_history`
