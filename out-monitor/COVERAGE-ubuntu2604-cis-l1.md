# Coverage: NIST SCP Linux - Ubuntu 26.04 (from 24.04 rules) - CIS Level 1 (server and workstation)

Source: usnistgov/linux_security@671b07e07ec8, tag `cis_lvl1`, ubuntu 2404: **359 rules**.

Built from the NIST ubuntu 2404 rules for ubuntu 2604; NIST has no rules for this release yet.

CIS numbers: CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0 (see cis/README.md).

| Status | Rules | Meaning |
|---|---|---|
| auto | 0 | Policy plus run_script remediation |
| check_only | 319 | Policy only; script (if any) is in the scripts library for manual runs |
| skipped | 10 | No reliable osquery check; not emitted |
| excluded | 30 | Removed by a profile choice or exclude list |

| Rule | Title | CIS | Status | Check | Note |
|---|---|---|---|---|---|
| `cis_aide_regular_check` | Ensure filesystem integrity is regularly checked | 6.3.2 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_apport_disabled` | Ensure Automatic Error Reporting is configured | 1.5.7 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_apt_auth_conf_d` | Ensure access to /etc/apt/auth.conf.d directory is configured | 1.2.1.5 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `cis_apt_auth_conf_d_files` | Ensure access to files in the /etc/apt/auth.conf.d/ directory is configured | 1.2.1.6 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `cis_apt_check_date` | Ensure Acquire::Check-Date is configured | 1.2.1.15 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_apt_gpg_key_files` | Ensure access to gpg key files are configured | 1.2.1.3 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `cis_apt_https_sources_list` | Ensure repositories are set to https in /etc/apt/sources.list | 1.2.1.10 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_apt_https_sources_list_d` | Ensure repositories are set to https in /etc/apt/sources.list.d directory | 1.2.1.11 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_apt_no_downgrade_insecure` | Ensure AllowDowngradeToInsecureRepositories is configured | 1.2.1.14 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_apt_no_insecure_repositories` | Ensure AllowInsecureRepositories is configured | 1.2.1.12 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_apt_no_weak_repositories` | Ensure AllowWeakRepositories is configured | 1.2.1.13 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_apt_sources_list_d` | Ensure access to /etc/apt/sources.list.d directory is configured | 1.2.1.8 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `cis_apt_sources_list_d_files` | Ensure access to files in /etc/apt/sources.list.d are configured | 1.2.1.9 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `cis_apt_trusted_gpg_d` | Ensure access to /etc/apt/trusted.gpg.d directory is configured | 1.2.1.4 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `cis_apt_usr_share_keyrings` | Ensure access to /usr/share/keyrings directory is configured | 1.2.1.7 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `cis_banner_issue` | Ensure /etc/issue is configured | 1.6.2 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_banner_issue_net` | Ensure /etc/issue.net is configured | 1.6.3 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_banner_motd` | Ensure /etc/motd is configured | 1.6.1 | check_only | cis | the message of the day is a site decision |
| `cis_bluetooth_not_in_use` | Ensure bluetooth services are not in use | 3.1.3 | check_only | not_in_use | monitor mode (--monitor): no automatic remediation |
| `cis_chrony_active` | Ensure chrony is enabled and running | 2.3.3.3 | check_only | units_active | monitor mode (--monitor): no automatic remediation |
| `cis_chrony_configured` | Ensure chrony is configured | 2.3.3.1 | check_only | cis | which time servers to use is a site decision |
| `cis_coredump_processsizemax` | Ensure systemd-coredump ProcessSizeMax is configured | 1.5.11 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_coredump_storage` | Ensure systemd-coredump Storage is configured | 1.5.12 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_cron_yearly` | Ensure access to /etc/cron.yearly is configured | 2.4.1.7 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `cis_dnsmasq_not_in_use` | Ensure dnsmasq services are not in use | 2.1.5 | check_only | not_in_use | monitor mode (--monitor): no automatic remediation |
| `cis_etc_shells_access` | Ensure access to /etc/shells is configured | 7.1.9 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `cis_faillock_deny` | Ensure password failed attempts lockout is configured | 5.3.3.1.1 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_faillock_unlock_time` | Ensure password unlock time is configured | 5.3.3.1.2 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_ftp_client_absent` | Ensure ftp client is not installed | 2.2.6 | check_only | packages_absent | monitor mode (--monitor): no automatic remediation |
| `cis_gdm_automount` | Ensure GDM automount is configured | 1.7.4 | check_only | dconf | monitor mode (--monitor): no automatic remediation |
| `cis_gdm_autorun_never` | Ensure GDM autorun-never is configured | 1.7.5 | check_only | dconf | monitor mode (--monitor): no automatic remediation |
| `cis_gdm_banner` | Ensure GDM login banner is configured | 1.7.1 | check_only | dconf | monitor mode (--monitor): no automatic remediation |
| `cis_gdm_disable_user_list` | Ensure GDM disable-user-list is configured | 1.7.2 | check_only | dconf | monitor mode (--monitor): no automatic remediation |
| `cis_gdm_xdmcp` | Ensure XDMCP is not enabled | 1.7.6 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_journal_remote_not_in_use` | Ensure systemd-journal-remote service is not in use | 6.1.1.1.2 | check_only | not_in_use | monitor mode (--monitor): no automatic remediation |
| `cis_journald_active` | Ensure journald service is active | 6.1.1.1.1 | check_only | units_active | monitor mode (--monitor): no automatic remediation |
| `cis_kmod_atm` | Ensure atm kernel module is not available | 3.2.1 | check_only | kernel_module | monitor mode (--monitor): no automatic remediation |
| `cis_kmod_can` | Ensure can kernel module is not available | 3.2.2 | check_only | kernel_module | monitor mode (--monitor): no automatic remediation |
| `cis_kmod_dccp` | Ensure dccp kernel module is not available | 3.2.3 | check_only | kernel_module | monitor mode (--monitor): no automatic remediation |
| `cis_kmod_firewire_core` | Ensure firewire-core kernel module is not available | 1.1.1.9 | check_only | kernel_module | monitor mode (--monitor): no automatic remediation |
| `cis_kmod_rds` | Ensure rds kernel module is not available | 3.2.4 | check_only | kernel_module | monitor mode (--monitor): no automatic remediation |
| `cis_kmod_sctp` | Ensure sctp kernel module is not available | 3.2.5 | check_only | kernel_module | monitor mode (--monitor): no automatic remediation |
| `cis_kmod_tipc` | Ensure tipc kernel module is not available | 3.2.6 | check_only | kernel_module | monitor mode (--monitor): no automatic remediation |
| `cis_logfile_access` | Ensure access to all logfiles has been configured | 6.1.3.1 | check_only | cis | which account owns each log depends on the package that writes it; fix per file |
| `cis_login_defs_encrypt_method` | Ensure strong password hashing algorithm is configured | 5.4.1.4 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_mount_home_nosuid` | Ensure nosuid option set on /home partition | 1.1.2.3.3 | check_only | mount_option | remounting is left to an administrator |
| `cis_mount_var_log_audit_nodev` | Ensure nodev option set on /var/log/audit partition | 1.1.2.7.2 | check_only | mount_option | remounting is left to an administrator |
| `cis_mount_var_log_audit_noexec` | Ensure noexec option set on /var/log/audit partition | 1.1.2.7.4 | check_only | mount_option | remounting is left to an administrator |
| `cis_mount_var_log_audit_nosuid` | Ensure nosuid option set on /var/log/audit partition | 1.1.2.7.3 | check_only | mount_option | remounting is left to an administrator |
| `cis_mount_var_log_nodev` | Ensure nodev option set on /var/log partition | 1.1.2.6.2 | check_only | mount_option | remounting is left to an administrator |
| `cis_mount_var_log_noexec` | Ensure noexec option set on /var/log partition | 1.1.2.6.4 | check_only | mount_option | remounting is left to an administrator |
| `cis_mount_var_log_nosuid` | Ensure nosuid option set on /var/log partition | 1.1.2.6.3 | check_only | mount_option | remounting is left to an administrator |
| `cis_mount_var_nodev` | Ensure nodev option set on /var partition | 1.1.2.4.2 | check_only | mount_option | remounting is left to an administrator |
| `cis_mount_var_nosuid` | Ensure nosuid option set on /var partition | 1.1.2.4.3 | check_only | mount_option | remounting is left to an administrator |
| `cis_nis_server_not_in_use` | Ensure nis server services are not in use | 2.1.10 | check_only | not_in_use | monitor mode (--monitor): no automatic remediation |
| `cis_nologin_accounts_locked` | Ensure accounts without a valid login shell are locked | 5.4.2.8 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_opasswd_access` | Ensure access to /etc/security/opasswd is configured | 7.1.10 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `cis_pam_faillock_enabled` | Ensure pam_faillock module is enabled | 5.3.2.2 | check_only | cis | PAM stack changes can lock everyone out; use pam-auth-update |
| `cis_pam_motd` | Ensure pam_motd is configured | 1.6.4 | check_only | cis | the message of the day is a site decision |
| `cis_pam_motd_file_access` | Ensure access to pam_motd file is configured | 1.6.9 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `cis_pam_pwhistory_enabled` | Ensure pam_pwhistory module is enabled | 5.3.2.4 | check_only | cis | PAM stack changes can lock everyone out; use pam-auth-update |
| `cis_pam_pwquality_enabled` | Ensure pam_pwquality module is enabled | 5.3.2.3 | check_only | cis | PAM stack changes can lock everyone out; use pam-auth-update |
| `cis_pam_unix_enabled` | Ensure pam_unix module is enabled | 5.3.2.1 | check_only | cis | PAM stack changes can lock everyone out; use pam-auth-update |
| `cis_pam_unix_no_remember` | Ensure pam_unix does not include remember | 5.3.3.4.2 | check_only | cis | PAM stack changes can lock everyone out; use pam-auth-update |
| `cis_pam_unix_strong_hash` | Ensure pam_unix includes a strong password hashing algorithm | 5.3.3.4.3 | check_only | cis | PAM stack changes can lock everyone out; use pam-auth-update |
| `cis_pam_unix_use_authtok` | Ensure pam_unix includes use_authtok | 5.3.3.4.4 | check_only | cis | PAM stack changes can lock everyone out; use pam-auth-update |
| `cis_partition_dev_shm` | Ensure /dev/shm is tmpfs or a separate partition | 1.1.2.2.1 | check_only | cis | partitioning is a build-time decision |
| `cis_passwd_shadowed` | Ensure accounts in /etc/passwd use shadowed passwords | 7.2.1 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_pkg_cracklib_runtime` | Ensure latest version of cracklib-runtime is installed | 5.3.1.4 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_pkg_libpam_modules` | Ensure latest version of libpam-modules is installed | 5.3.1.2 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_pkg_libpam_runtime` | Ensure latest version of pam is installed | 5.3.1.1 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_pwhistory_enforce_for_root` | Ensure password history is enforced for the root user | 5.3.3.3.2 | check_only | cis | PAM stack changes can lock everyone out; use pam-auth-update |
| `cis_pwhistory_use_authtok` | Ensure pam_pwhistory includes use_authtok | 5.3.3.3.3 | check_only | cis | PAM stack changes can lock everyone out; use pam-auth-update |
| `cis_pwquality_enforce_for_root` | Ensure password quality is enforced for the root user | 5.3.3.2.8 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_pwquality_maxrepeat` | Ensure password same consecutive characters is configured | 5.3.3.2.4 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_pwquality_maxsequence` | Ensure password maximum sequential characters is configured | 5.3.3.2.5 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_root_access_controlled` | Ensure root account access is controlled | 5.4.2.4 | check_only | cis | whether root gets a password or is locked is a site decision |
| `cis_root_only_gid0_group` | Ensure group root is the only GID 0 group | 5.4.2.3 | check_only | cis | which group changes needs a human decision |
| `cis_root_umask` | Ensure root user umask is configured | 5.4.2.6 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_rsyslog_no_remote_input` | Ensure rsyslog is not configured to receive logs from a remote client | 6.1.2.6 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_shadow_no_empty_password` | Ensure /etc/shadow password fields are not empty | 7.2.2 | check_only | cis | which accounts need a password is a site decision |
| `cis_shell_tmout` | Ensure default user shell timeout is configured | 5.4.3.2 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_sshd_banner_file_access` | Ensure access to sshd warning banner is configured | 1.6.10 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `cis_sshd_ciphers` | Ensure sshd Ciphers are configured | 5.1.7 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `cis_sshd_config_d_access` | Ensure access to /etc/ssh/sshd_config.d/ directory is configured | 5.1.2 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `cis_sshd_disable_forwarding` | Ensure sshd DisableForwarding is enabled | 5.1.9 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `cis_sshd_gssapi_authentication` | Ensure sshd GSSAPIAuthentication is disabled | 5.1.10 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `cis_sshd_macs` | Ensure sshd MACs are configured | 5.1.17 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `cis_sudo_no_authenticate_disabled` | Ensure re-authentication for privilege escalation is not disabled globally | 5.2.5 | check_only | cis | sudoers edits are left to an administrator (visudo) |
| `cis_sudo_timestamp_timeout` | Ensure sudo timestamp_timeout is configured | 5.2.6 | check_only | cis | sudoers edits are left to an administrator (visudo) |
| `cis_sysctl_apparmor_restrict_unprivileged_unconfined` | Ensure kernel.apparmor_restrict_unprivileged_unconfined is enabled | 1.3.1.4 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `cis_sysctl_fs_protected_hardlinks` | Ensure fs.protected_hardlinks is configured | 1.5.1 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `cis_sysctl_ipv4_conf_all_forwarding` | Ensure net.ipv4.conf.all.forwarding is configured | 3.3.1.2 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `cis_sysctl_ipv4_conf_all_route_localnet` | Ensure net.ipv4.conf.all.route_localnet is configured | 3.3.1.19 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `cis_sysctl_ipv4_conf_default_forwarding` | Ensure net.ipv4.conf.default.forwarding is configured | 3.3.1.3 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `cis_sysctl_ipv4_conf_default_rp_filter` | Ensure net.ipv4.conf.default.rp_filter is configured | 3.3.1.13 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `cis_sysctl_ipv6_conf_default_forwarding` | Ensure net.ipv6.conf.default.forwarding is configured | 3.3.2.2 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `cis_sysctl_kernel_dmesg_restrict` | Ensure kernel.dmesg_restrict is configured | 1.5.5 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `cis_sysctl_kernel_kptr_restrict` | Ensure kernel.kptr_restrict is configured | 1.5.8 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `cis_sysctl_kernel_yama_ptrace_scope` | Ensure kernel.yama.ptrace_scope is configured | 1.5.3 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `cis_telnet_server_not_in_use` | Ensure telnet server services are not in use | 2.1.16 | check_only | not_in_use | monitor mode (--monitor): no automatic remediation |
| `cis_tftp_server_not_in_use` | Ensure tftp server services are not in use | 2.1.17 | check_only | not_in_use | monitor mode (--monitor): no automatic remediation |
| `cis_update_notifier_motd_service` | Ensure update-notifier-motd.service is not in use | 1.6.11 | check_only | not_in_use | monitor mode (--monitor): no automatic remediation |
| `cis_update_notifier_motd_timer` | Ensure update-notifier-motd.timer is not in use | 1.6.12 | check_only | not_in_use | monitor mode (--monitor): no automatic remediation |
| `cis_user_dot_dirs_access` | Ensure local interactive user dot directories access is configured | 7.2.11 | check_only | cis | monitor mode (--monitor): no automatic remediation |
| `networking_package_iptables_persistent_removed` | Remove iptables-persistent Package | - | check_only | package | monitor mode (--monitor): no automatic remediation |
| `networking_package_ufw_installed` | Install ufw Package | 4.1.1 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `networking_service_nftables_disabled` | Verify nftables Service is Disabled | - | check_only | systemd | monitor mode (--monitor): no automatic remediation |
| `networking_service_ufw_enabled` | Verify ufw Enabled | 4.1.2 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `networking_set_ufw_default_rule` | Ensure ufw Default Deny Firewall Policy | 4.1.3, 4.1.5 | check_only | override | default-deny needs allow rules for required services first, or hosts become unreachable |
| `networking_set_ufw_loopback_traffic` | Set UFW Loopback Traffic | - | check_only | override | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv4_conf_all_accept_redirects` | Disable Accepting ICMP Redirects for All IPv4 Interfaces | 3.3.1.8 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv4_conf_all_accept_source_route` | Disable Kernel Parameter for Accepting Source-Routed Packets on all IPv4 Interfaces | 3.3.1.14 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv4_conf_all_log_martians` | Enable Kernel Parameter to Log Martian Packets on all IPv4 Interfaces | 3.3.1.16 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv4_conf_all_rp_filter` | Enable Kernel Parameter to Use Reverse Path Filtering on all IPv4 Interfaces | 3.3.1.12 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv4_conf_all_secure_redirects` | Disable Kernel Parameter for Accepting Secure ICMP Redirects on all IPv4 Interfaces | 3.3.1.10 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv4_conf_all_send_redirects` | Disable Kernel Parameter for Sending ICMP Redirects on all IPv4 Interfaces | 3.3.1.4 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv4_conf_default_accept_redirects` | Disable Kernel Parameter for Accepting ICMP Redirects by Default on IPv4 Interfaces | 3.3.1.9 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv4_conf_default_accept_source_route` | Disable Kernel Parameter for Accepting Source-Routed Packets on IPv4 Interfaces by Default | 3.3.1.15 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv4_conf_default_log_martians` | Enable Kernel Paremeter to Log Martian Packets on all IPv4 Interfaces by Default | 3.3.1.17 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv4_conf_default_secure_redirects` | Configure Kernel Parameter for Accepting Secure Redirects By Default | 3.3.1.11 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv4_conf_default_send_redirects` | Disable Kernel Parameter for Sending ICMP Redirects on all IPv4 Interfaces by Default | 3.3.1.5 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv4_icmp_echo_ignore_broadcasts` | Enable Kernel Parameter to Ignore ICMP Broadcast Echo Requests on IPv4 Interfaces | 3.3.1.7 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv4_icmp_ignore_bogus_error_responses` | Enable Kernel Parameter to Ignore Bogus ICMP Error Responses on IPv4 Interfaces | 3.3.1.6 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv4_ip_forward` | Disable Kernel Parameter for IP Forwarding on IPv4 Interfaces | 3.3.1.1 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv4_tcp_syncookies` | Enable Kernel Parameter to Use TCP Syncookies on Network Interfaces | 3.3.1.18 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv6_conf_all_accept_ra` | Configure Accepting Router Advertisements on All IPv6 Interfaces | 3.3.2.7 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv6_conf_all_accept_redirects` | Disable Accepting ICMP Redirects for All IPv6 Interfaces | 3.3.2.3 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv6_conf_all_accept_source_route` | Disable Kernel Parameter for Accepting Source-Routed Packets on all IPv6 Interfaces | 3.3.2.5 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv6_conf_all_forwarding` | Disable Kernel Parameter for IPv6 Forwarding | 3.3.2.1 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv6_conf_default_accept_ra` | Disable Accepting Router Advertisements on all IPv6 Interfaces by Default | 3.3.2.8 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv6_conf_default_accept_redirects` | Disable Kernel Parameter for Accepting ICMP Redirects by Default on IPv6 Interfaces | 3.3.2.4 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_sysctl_net_ipv6_conf_default_accept_source_route` | Disable Kernel Parameter for Accepting Source-Routed Packets on IPv6 Interfaces by Default | 3.3.2.6 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `networking_wireless_disable_interfaces` | Deactivate Wireless Network Interfaces | 3.1.2 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_account_disable_post_pw_expiration` | Set Account Expiration Following Inactivity | 5.4.1.5 | check_only | keyvalue | monitor mode (--monitor): no automatic remediation |
| `os_accounts_etc_umask_bashrc` | Ensure the Default Bash Umask is Set Correctly | 5.4.3.3 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_accounts_etc_umask_logindefs` | Ensure the Default Umask is Set Correctly in login.defs | 5.4.3.3 | check_only | keyvalue | monitor mode (--monitor): no automatic remediation |
| `os_accounts_etc_umask_profile` | Ensure the Default Umask is Set Correctly in /etc/profile | 5.4.3.3 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_accounts_homedirs_group_ownership` | All Interactive User Home Directories Must Be Group-Owned By The Primary Group | 7.2.9 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_accounts_homedirs_permissions` | All Interactive User Home Directories Must Have mode 0750 Or Less Permissive | 7.2.9 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_accounts_homedirs_user_ownership` | All Interactive User Home Directories Must Be Owned By The Primary User | 7.2.9 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_accounts_interactive_home_dir_exists` | All Interactive Users Home Directories Must Exist | 7.2.9 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_accounts_maximum_age_login_defs` | Set Password Maximum Age | 5.4.1.1 | check_only | keyvalue | monitor mode (--monitor): no automatic remediation |
| `os_accounts_no_uid_except_zero` | Verify Only Root Has UID 0 | 5.4.2.1 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_accounts_password_set_max_life_existing` | Set Existing Passwords Maximum Age | 5.4.1.1 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_accounts_pw_last_change_in_past` | Ensure all users last password change date is in the past | 5.4.1.6 | check_only | override | a future change date can indicate tampering; investigate first |
| `os_accounts_pw_no_empty_password` | Prevent Login to Accounts With Empty Password | 5.3.3.4.1 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_accounts_pw_warn_age_login_defs` | Set Password Warning Age | 5.4.1.3 | check_only | keyvalue | monitor mode (--monitor): no automatic remediation |
| `os_accounts_root_gid_zero` | Verify Root Has A Primary GID 0 | 5.4.2.2 | check_only | override | no automated fix (needs a human decision) |
| `os_accounts_unique_ids` | Ensure All Accounts on the System Have Unique User IDs | 7.2.5 | check_only | override | duplicate UIDs need a human to decide which account changes |
| `os_accounts_unique_names` | Ensure All Accounts on the System Have Unique Names | 7.2.7 | check_only | override | duplicate names need a human to decide which account changes |
| `os_aide_build_db` | Build and Test AIDE Database | 6.3.1 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_aide_installed` | Install AIDE | 6.3.1 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `os_all_apparmor_profiles_in_enforce_complain_mode` | All AppArmor Profiles are in enforce or complain mode | - | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_disable_users_coredumps` | Disable Core Dumps for All Users | 1.5.10 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_ensure_groups_unique_ids` | Ensure All Groups on the System Have Unique Group ID | 7.2.6 | check_only | override | duplicate GIDs need a human to decide which group changes |
| `os_ensure_groups_unique_names` | Ensure All Groups on the System Have Unique Group Names | 7.2.8 | check_only | override | duplicate names need a human to decide which group changes |
| `os_ensure_no_shell_for_system_accounts` | Ensure that System Accounts Do Not Run a Shell Upon Login | 5.4.2.7 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_ensure_pam_wheel_empty` | Ensure the Group Used by pam_wheel.so Module Exists on System and is Empty | 5.2.7 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_ensure_shadow_group_empty` | Ensure shadow Group is Empty | 7.2.4 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_ensure_su_uses_pam_wheel` | Enforce Usage of pam_wheel with Group Parameter for su Authentication | 5.2.7 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_etc_issue_group_verify` | Verify Group Ownership of System Login Banner | 1.6.7 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_etc_issue_net_group_verify` | Verify Group Ownership of System Login Banner for Remote Connections | 1.6.8 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_etc_issue_net_owner_verify` | Verify ownership of System Login Banner for Remote Connections | 1.6.8 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_etc_issue_net_permissions_verify` | Verify permissions on System Login Banner for Remote Connections | 1.6.8 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_etc_issue_owner_verify` | Verify ownership of System Login Banner | 1.6.7 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_etc_issue_permissions_verify` | Verify permissions on System Login Banner | 1.6.7 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_etc_motd_group_verify` | Verify Group Ownership of Message of the Day Banner | 1.6.6 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_etc_motd_owner_verify` | Verify ownership of Message of the Day Banner | 1.6.6 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_etc_motd_permissions_verify` | Verify permissions on Message of the Day Banner | 1.6.6 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_extraneous_passwd_gids` | All GIDs referenced in /etc/passwd must be defined in /etc/group | 7.2.3 | check_only | override | no automated fix (needs a human decision) |
| `os_file_groupowner_at_allow` | Verify Group Who Owns /etc/at.allow file | 2.4.2.1 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_groupowner_backup_etc_group` | Verify Group Who Owns Backup group File | 7.1.4 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_groupowner_backup_etc_gshadow` | Verify Group Who Owns Backup gshadow File | 7.1.8 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_groupowner_backup_etc_passwd` | Verify Group Who Owns Backup passwd File | 7.1.2 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_groupowner_backup_etc_shadow` | Verify User Who Owns Backup shadow File | 7.1.6 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_groupowner_cron_allow` | Verify Group Who Owns /etc/cron.allow file | 2.4.1.9 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_groupowner_cron_d` | Verify Group Who Owns cron.d | 2.4.1.8 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_groupowner_cron_daily` | Verify Group Who Owns cron.daily | 2.4.1.4 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_groupowner_cron_hourly` | Verify Group Who Owns cron.hourly | 2.4.1.3 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_groupowner_cron_monthly` | Verify Group Who Owns cron.monthly | 2.4.1.6 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_groupowner_cron_weekly` | Verify Group Who Owns cron.weekly | 2.4.1.5 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_groupowner_crontab` | Verify Group Who Owns Crontab | 2.4.1.2 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_groupowner_etc_group` | Verify Group Who Owns group File | 7.1.3 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_groupowner_etc_gshadow` | Verify Group Who Owns gshadow File | 7.1.7 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_groupowner_etc_passwd` | Verify Group Who Owns passwd File | 7.1.1 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_groupowner_etc_shadow` | Verify Group Who Owns shadow File | 7.1.5 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_owner_at_allow` | Verify User Who Owns /etc/at.allow file | 2.4.2.1 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_owner_backup_etc_group` | Verify User Who Owns Backup group File | 7.1.4 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_owner_backup_etc_gshadow` | Verify User Who Owns Backup gshadow File | 7.1.8 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_owner_backup_etc_passwd` | Verify User Who Owns Backup passwd File | 7.1.2 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_owner_backup_etc_shadow` | Verify Group Who Owns Backup shadow File | 7.1.6 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_owner_cron_allow` | Verify User Who Owns /etc/cron.allow file | 2.4.1.9 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_owner_cron_d` | Verify Owner on cron.d | 2.4.1.8 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_owner_cron_daily` | Verify Owner on cron.daily | 2.4.1.4 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_owner_cron_hourly` | Verify Owner on cron.hourly | 2.4.1.3 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_owner_cron_monthly` | Verify Owner on cron.monthly | 2.4.1.6 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_owner_cron_weekly` | Verify Owner on cron.weekly | 2.4.1.5 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_owner_crontab` | Verify Owner on crontab | 2.4.1.2 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_owner_etc_group` | Verify User Who Owns group File | 7.1.3 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_owner_etc_gshadow` | Verify User Who Owns gshadow File | 7.1.7 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_owner_etc_passwd` | Verify User Who Owns passwd File | 7.1.1 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_owner_etc_shadow` | Verify User Who Owns shadow File | 7.1.5 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_owner_grub2_cfg` | Verify /boot/grub2/grub.cfg User Ownership | 1.4.2 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_permissions_at_allow` | Verify Permissions on /etc/at.allow file | 2.4.2.1 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_permissions_backup_etc_group` | Verify Permissions on Backup group File | 7.1.4 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_permissions_backup_etc_gshadow` | Verify Permissions on Backup gshadow File | 7.1.8 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_permissions_backup_etc_passwd` | Verify Permissions on Backup passwd File | 7.1.2 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_permissions_backup_etc_shadow` | Verify Permissions on Backup shadow File | 7.1.6 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_permissions_cron_allow` | Verify Permissions on /etc/cron.allow file | 2.4.1.9 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_permissions_cron_d` | Verify Permissions on cron.d | 2.4.1.8 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_permissions_cron_daily` | Verify Permissions on cron.daily | 2.4.1.4 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_permissions_cron_hourly` | Verify Permissions on cron.hourly | 2.4.1.3 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_permissions_cron_monthly` | Verify Permissions on cron.monthly | 2.4.1.6 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_permissions_cron_weekly` | Verify Permissions on cron.weekly | 2.4.1.5 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_permissions_crontab` | Verify Permissions on crontab | 2.4.1.2 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_permissions_etc_group` | Verify Permissions on group File | 7.1.3 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_permissions_etc_gshadow` | Verify Permissions on gshadow File | 7.1.7 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_permissions_etc_passwd` | Verify Permissions on passwd File | 7.1.1 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_permissions_etc_shadow` | Verify Permissions on shadow File | 7.1.5 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_file_permissions_grub2_cfg` | Verify /boot/grub2/grub.cfg Permissions | 1.4.2 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `os_gnome_screenlock_enabled` | Enable GNOME3 Screensaver Lock After Idle Period | 1.7.3 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_grub2_enable_apparmor` | Ensure AppArmor is enabled in the bootloader configuration | 1.3.1.2 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_grub2_password` | Set Boot Loader Password in grub2 | 1.4.1 | check_only | override | needs a secret; set it from your build or config management |
| `os_journald_compress` | Ensure journald is configured to compress large log files | 6.1.1.1.7 | check_only | lineinfile | monitor mode (--monitor): no automatic remediation |
| `os_journald_forward_to_syslog` | Ensure journald is configured to send logs to rsyslog | 6.1.1.1.3 | check_only | lineinfile | monitor mode (--monitor): no automatic remediation |
| `os_journald_storage` | Ensure journald is configured to write log files to persistent disk | 6.1.1.1.6 | check_only | lineinfile | monitor mode (--monitor): no automatic remediation |
| `os_kernel_module_cramfs_disabled` | Disable Mounting of cramfs | 1.1.1.1 | check_only | kernel_module | monitor mode (--monitor): no automatic remediation |
| `os_kernel_module_freevxfs_disabled` | Disable Mounting of freevxfs | 1.1.1.2 | check_only | kernel_module | monitor mode (--monitor): no automatic remediation |
| `os_kernel_module_hfs_disabled` | Disable Mounting of hfs | 1.1.1.3 | check_only | kernel_module | monitor mode (--monitor): no automatic remediation |
| `os_kernel_module_hfsplus_disabled` | Disable Mounting of hfsplus | 1.1.1.4 | check_only | kernel_module | monitor mode (--monitor): no automatic remediation |
| `os_kernel_module_jffs2_disabled` | Disable Mounting of jffs2 | 1.1.1.5 | check_only | kernel_module | monitor mode (--monitor): no automatic remediation |
| `os_kernel_module_usb_storage_disabled` | Disable Modprobe Loading of USB Storage Driver | 1.1.1.10 | check_only | kernel_module | monitor mode (--monitor): no automatic remediation |
| `os_mount_option_dev_shm_nodev` | Add nodev Option to /dev/shm | 1.1.2.2.2 | check_only | mount_option | monitor mode (--monitor): no automatic remediation |
| `os_mount_option_dev_shm_noexec` | Add noexec Option to /dev/shm | 1.1.2.2.4 | check_only | mount_option | monitor mode (--monitor): no automatic remediation |
| `os_mount_option_dev_shm_nosuid` | Add nosuid Option to /dev/shm | 1.1.2.2.3 | check_only | mount_option | monitor mode (--monitor): no automatic remediation |
| `os_mount_option_home_nodev` | Add nodev Option to /home | 1.1.2.3.2 | check_only | mount_option | monitor mode (--monitor): no automatic remediation |
| `os_mount_option_tmp_nodev` | Add nodev Option to /tmp | 1.1.2.1.2 | check_only | mount_option | monitor mode (--monitor): no automatic remediation |
| `os_mount_option_tmp_noexec` | Add noexec Option to /tmp | 1.1.2.1.4 | check_only | mount_option | monitor mode (--monitor): no automatic remediation |
| `os_mount_option_tmp_nosuid` | Add nosuid Option to /tmp | 1.1.2.1.3 | check_only | mount_option | monitor mode (--monitor): no automatic remediation |
| `os_mount_option_var_tmp_nodev` | Add nodev Option to /var/tmp | 1.1.2.5.2 | check_only | mount_option | monitor mode (--monitor): no automatic remediation |
| `os_mount_option_var_tmp_noexec` | Add noexec Option to /var/tmp | 1.1.2.5.4 | check_only | mount_option | monitor mode (--monitor): no automatic remediation |
| `os_mount_option_var_tmp_nosuid` | Add nosuid Option to /var/tmp | 1.1.2.5.3 | check_only | mount_option | monitor mode (--monitor): no automatic remediation |
| `os_no_forward_files` | Verify No .forward Files Exist | 7.2.10 | check_only | override | deleting user files is left to an administrator |
| `os_no_netrc_files` | Verify No netrc Files Exist | 7.2.10 | check_only | override | deleting user files is left to an administrator |
| `os_no_rsh_trust_files` | Remove Rsh Trust Files | 7.2.10 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_package_apparmor_installed` | Ensure AppArmor is installed | 1.3.1.1 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `os_partition_tmp_ensure` | Ensure /tmp Located On Separate Partition | 1.1.2.1.1 | check_only | override | partitioning is a build-time decision |
| `os_prelink_disable` | Package "prelink" Must not be Installed | 1.5.6 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `os_service_autofs_disabled` | Disable the Automounter | 2.1.1 | check_only | systemd | monitor mode (--monitor): no automatic remediation |
| `os_service_cron_enabled` | Enable cron Service | 2.4.1.1 | check_only | systemd | monitor mode (--monitor): no automatic remediation |
| `os_sudo_custom_logfile_used` | Ensure Sudo Logfile Exists - sudo logfile | 5.2.3 | check_only | override | sudo logs to syslog by default; there's nothing to change unless someone turned that off |
| `os_sudo_installed` | Install sudo Package | 5.2.1 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_sudo_pty_ensure` | Ensure Only Users Logged In To Real tty Can Execute Sudo - sudo use_pty | 5.2.2 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `os_sysctl_fs_suid_dumpable` | Disable Core Dumps for SUID programs | 1.5.4 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `os_sysctl_kernel_randomize_va_space` | Enable Randomized Layout of Virtual Address Space | 1.5.9 | check_only | sysctl | monitor mode (--monitor): no automatic remediation |
| `pwpolicy_limited_pw_reuse` | Limit Password Reuse | 5.3.3.3.1 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `pwpolicy_pw_dcredit_set` | Ensure PAM Enforces Password Requirements - Minimum Digit Characters | 5.3.3.2.3 | check_only | keyvalue | monitor mode (--monitor): no automatic remediation |
| `pwpolicy_pw_dictionary_words_prevent` | Ensure PAM Enforces Password Requirements - Prevent the Use of Dictionary Words | 5.3.3.2.6 | check_only | keyvalue | monitor mode (--monitor): no automatic remediation |
| `pwpolicy_pw_difok_set` | Ensure PAM Enforces Password Requirements - Minimum Different Characters | 5.3.3.2.1 | check_only | keyvalue | monitor mode (--monitor): no automatic remediation |
| `pwpolicy_pw_lcredit_set` | Ensure PAM Enforces Password Requirements - Minimum Lowercase Characters | 5.3.3.2.3 | check_only | keyvalue | monitor mode (--monitor): no automatic remediation |
| `pwpolicy_pw_minclass_set` | Ensure PAM Enforces Password Requirements - Minimum Different Categories | 5.3.3.2.3 | check_only | keyvalue | monitor mode (--monitor): no automatic remediation |
| `pwpolicy_pw_minlen_set` | Ensure PAM Enforces Password Requirements - Minimum Length | 5.3.3.2.2 | check_only | keyvalue | monitor mode (--monitor): no automatic remediation |
| `pwpolicy_pw_ocredit_set` | Ensure PAM Enforces Password Requirements - Minimum Special Characters | 5.3.3.2.3 | check_only | keyvalue | monitor mode (--monitor): no automatic remediation |
| `pwpolicy_pw_ucredit_set` | Ensure PAM Enforces Password Requirements - Minimum Uppercase Characters | 5.3.3.2.3 | check_only | keyvalue | monitor mode (--monitor): no automatic remediation |
| `pwpolicy_pwquality_enforcing` | Ensure PAM Enforces Password Requirements - Enforcing | 5.3.3.2.7 | check_only | keyvalue | monitor mode (--monitor): no automatic remediation |
| `pwpolicy_pwquality_installed` | Install pam_pwquality Package | 5.3.1.3 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_chronyd_run_as_chrony_user` | Ensure that chronyd is running under chrony user account | 2.3.3.2 | check_only | keyvalue | monitor mode (--monitor): no automatic remediation |
| `services_has_nonlocal_mta` | Ensure Mail Transfer Agent is not Listening on any non-loopback Address | 2.1.22 | check_only | override | no automated fix (needs a human decision) |
| `services_package_avahi_removed` | Uninstall avahi Server Package | 2.1.2 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_bind_removed` | Uninstall bind Package | 2.1.4 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_chrony_installed` | The Chrony package is installed | 2.3.1.1 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_cups_removed` | Uninstall CUPS Package | 2.1.11 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_dhcp_removed` | Uninstall DHCP Server Package | 2.1.3 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_dovecot_removed` | Uninstall dovecot Package | 2.1.8 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_httpd_removed` | Uninstall httpd Package | 2.1.19 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_net_snmp_removed` | Uninstall net-snmp Package | 2.1.15 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_nfs_kernel_server_removed` | Uninstall nfs-kernel-server Package | 2.1.9 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_nginx_removed` | Uninstall nginx Package | 2.1.19 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_nis_removed` | Uninstall the nis package | 2.2.1 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_openldap_clients_removed` | Ensure LDAP client is not installed | 2.2.5 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_openldap_servers_removed` | Uninstall openldap-servers Package | 2.1.7 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_rpcbind_removed` | Uninstall rpcbind Package | 2.1.12 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_rsh_removed` | Uninstall rsh Package | 2.2.2 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_rsync_removed` | Uninstall rsync Package | 2.1.13 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_rsyslog_installed` | Ensure rsyslog is Installed | 6.1.2.1 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_samba_removed` | Uninstall Samba Package | 2.1.14 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_squid_removed` | Uninstall squid Package | 2.1.18 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_talk_removed` | Uninstall talk Package | 2.2.3 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_telnet_removed` | Remove telnet Clients | 2.2.4 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_vsftpd_removed` | Uninstall vsftpd Package | 2.1.6 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_package_xinetd_removed` | Uninstall xinetd Package | 2.1.20 | check_only | package | monitor mode (--monitor): no automatic remediation |
| `services_postfix_network_listening_disabled` | Disable Postfix Network Listening | 2.1.22 | check_only | lineinfile | monitor mode (--monitor): no automatic remediation |
| `services_rsyslog_filecreatemode` | Ensure rsyslog Default File Permissions Configured | 6.1.2.3 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `services_service_avahi_daemon_disabled` | Disable Avahi Server Software | 2.1.2 | check_only | systemd | monitor mode (--monitor): no automatic remediation |
| `services_service_chronyd_enabled` | The Chronyd service is enabled | 2.3.1.1 | check_only | systemd | monitor mode (--monitor): no automatic remediation |
| `services_service_cups_disabled` | Disable the CUPS Service | 2.1.11 | check_only | systemd | monitor mode (--monitor): no automatic remediation |
| `services_service_rsyslog_enabled` | Enable rsyslog Service | 6.1.2.2 | check_only | systemd | monitor mode (--monitor): no automatic remediation |
| `ssh_disable_host_auth` | Disable Host-Based Authentication | 5.1.11 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `ssh_file_groupowner_sshd_config` | Verify Group Who Owns SSH Server config file | 5.1.1 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `ssh_file_owner_sshd_config` | Verify Owner on SSH Server config file | 5.1.1 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `ssh_file_permissions_sshd_config` | Verify Permissions on SSH Server config file | 5.1.1 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `ssh_file_permissions_sshd_private_key` | Verify Permissions on SSH Server Private *_key Key Files | 5.1.3 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `ssh_file_permissions_sshd_pub_key` | Verify Permissions on SSH Server Public *.pub Key Files | 5.1.4 | check_only | file | monitor mode (--monitor): no automatic remediation |
| `ssh_sshd_disable_empty_passwords` | Disable SSH Access via Empty Passwords | 5.1.21 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `ssh_sshd_disable_rhosts` | Disable SSH Support for .rhosts Files | 5.1.12 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `ssh_sshd_disable_root_login` | Disable SSH Root Login | 5.1.22 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `ssh_sshd_do_not_permit_user_env` | Do Not Allow SSH Environment Options | 5.1.23 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `ssh_sshd_enable_pam` | Enable PAM | 5.1.24 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `ssh_sshd_enable_warning_banner_net` | Enable SSH Warning Banner | 1.6.5, 5.1.6 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `ssh_sshd_limit_user_access` | Limit Users' SSH Access | 5.1.5 | check_only | override | which users may log in is an organisational decision |
| `ssh_sshd_set_idle_timeout` | Set SSH Client Alive Interval | 5.1.8 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `ssh_sshd_set_keepalive` | Set SSH Client Alive Count Max | 5.1.8 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `ssh_sshd_set_login_grace_time` | Ensure SSH LoginGraceTime is configured | 5.1.15 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `ssh_sshd_set_loglevel_info` | Set LogLevel to INFO | 5.1.16 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `ssh_sshd_set_max_auth_tries` | Set SSH authentication attempt limit | 5.1.18 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `ssh_sshd_set_max_sessions` | Set SSH MaxSessions limit | 5.1.19 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `ssh_sshd_set_maxstartups` | Ensure SSH MaxStartups is configured | 5.1.20 | check_only | sshd | monitor mode (--monitor): no automatic remediation |
| `ssh_sshd_use_strong_kex` | Use Only Strong Key Exchange algorithms | 5.1.13 | check_only | override | monitor mode (--monitor): no automatic remediation |
| `cis_root_path_integrity` | Ensure root path integrity | 5.4.2.5 | skipped | cis | root's PATH is a property of its login environment, which osquery can't read |
| `cis_unowned_files` | Ensure no files or directories without an owner and a group exist | 7.1.12 | skipped | cis | needs a full filesystem walk, which is too expensive for a recurring osquery policy |
| `cis_world_writable` | Ensure world writable files and directories are secured | 7.1.11 | skipped | cis | needs a full filesystem walk, which is too expensive for a recurring osquery policy |
| `os_accounts_dot_group_ownership` | User Initialization Files Must Be Group-Owned By The Primary Group | 7.2.10 | skipped | override | needs a per-user glob over hidden files in every home directory; osquery's file table can't take a LIKE pattern built from another table's column |
| `os_accounts_dot_user_ownership` | User Initialization Files Must Be Owned By the Primary User | 7.2.10 | skipped | override | needs a per-user glob over hidden files in every home directory; osquery's file table can't take a LIKE pattern built from another table's column |
| `os_accounts_root_path_no_write` | Ensure that Root's Path Does Not Include World or Group-Writable Directories | 5.4.2.5 | skipped | override | root's PATH is a property of its login environment, which osquery can't read |
| `os_file_permissions_unauthorized_world_writable` | Ensure No World-Writable Files Exist | 7.1.11 | skipped | override | needs a full filesystem walk, which is too expensive for a recurring osquery policy; run the NIST script or a find(1) audit instead |
| `os_file_permissions_ungroupowned` | Ensure All Files Are Owned by a Group | 7.1.12 | skipped | override | needs a full filesystem walk, which is too expensive for a recurring osquery policy |
| `os_grub2_uefi_password` | Set the UEFI Boot Loader Password | 1.4.1 | skipped | override | covered by os_grub2_password on Ubuntu (the same /boot/grub/grub.cfg is used on UEFI hosts) |
| `os_no_files_unowned_by_user` | Ensure All Files Are Owned by a User | 7.1.12 | skipped | override | needs a full filesystem walk, which is too expensive for a recurring osquery policy |
| `cis_journald_forward_to_syslog_on` | Ensure journald is configured to send logs to rsyslog | 6.1.1.1.3 | excluded | - | covered by NIST rule os_journald_forward_to_syslog |
| `cis_kmod_freevxfs` | Ensure freevxfs kernel module is not available | 1.1.1.2 | excluded | - | covered by NIST rule os_kernel_module_freevxfs_disabled |
| `cis_kmod_jffs2` | Ensure jffs2 kernel module is not available | 1.1.1.5 | excluded | - | covered by NIST rule os_kernel_module_jffs2_disabled |
| `cis_mount_dev_shm_nodev` | Ensure nodev option set on /dev/shm partition | 1.1.2.2.2 | excluded | - | covered by NIST rule os_mount_option_dev_shm_nodev |
| `cis_mount_dev_shm_noexec` | Ensure noexec option set on /dev/shm partition | 1.1.2.2.4 | excluded | - | covered by NIST rule os_mount_option_dev_shm_noexec |
| `cis_mount_dev_shm_nosuid` | Ensure nosuid option set on /dev/shm partition | 1.1.2.2.3 | excluded | - | covered by NIST rule os_mount_option_dev_shm_nosuid |
| `cis_mount_home_nodev` | Ensure nodev option set on /home partition | 1.1.2.3.2 | excluded | - | covered by NIST rule os_mount_option_home_nodev |
| `cis_mount_tmp_nodev` | Ensure nodev option set on /tmp partition | 1.1.2.1.2 | excluded | - | covered by NIST rule os_mount_option_tmp_nodev |
| `cis_mount_tmp_noexec` | Ensure noexec option set on /tmp partition | 1.1.2.1.4 | excluded | - | covered by NIST rule os_mount_option_tmp_noexec |
| `cis_mount_tmp_nosuid` | Ensure nosuid option set on /tmp partition | 1.1.2.1.3 | excluded | - | covered by NIST rule os_mount_option_tmp_nosuid |
| `cis_mount_var_tmp_nodev` | Ensure nodev option set on /var/tmp partition | 1.1.2.5.2 | excluded | - | covered by NIST rule os_mount_option_var_tmp_nodev |
| `cis_mount_var_tmp_noexec` | Ensure noexec option set on /var/tmp partition | 1.1.2.5.4 | excluded | - | covered by NIST rule os_mount_option_var_tmp_noexec |
| `cis_mount_var_tmp_nosuid` | Ensure nosuid option set on /var/tmp partition | 1.1.2.5.3 | excluded | - | covered by NIST rule os_mount_option_var_tmp_nosuid |
| `cis_pwhistory_remember` | Ensure password history remember is configured | 5.3.3.3.1 | excluded | - | covered by NIST rule pwpolicy_limited_pw_reuse |
| `cis_timesyncd_active` | Ensure systemd-timesyncd is enabled and running | 2.3.2.2 | excluded | - | time_sync = chrony (rule belongs to 'timesyncd') |
| `cis_timesyncd_timeserver` | Ensure systemd-timesyncd configured with authorized timeserver | 2.3.2.1 | excluded | - | time_sync = chrony (rule belongs to 'timesyncd') |
| `networking_nftables_ensure_default_deny_policy` | Ensure nftables Default Deny Firewall Policy | - | excluded | - | firewall = ufw (rule belongs to 'nftables') |
| `networking_package_iptables_installed` | Install iptables Package | - | excluded | - | firewall = ufw (rule belongs to 'iptables') |
| `networking_package_iptables_persistent_installed` | Install iptables-persistent Package | - | excluded | - | firewall = ufw (rule belongs to 'iptables') |
| `networking_package_nftables_installed` | Install nftables Package | - | excluded | - | firewall = ufw (rule belongs to 'nftables') |
| `networking_package_ufw_removed` | Remove ufw Package | - | excluded | - | firewall = ufw (rule belongs to 'iptables') |
| `networking_service_nftables_enabled` | Verify nftables Service is Enabled | - | excluded | - | firewall = ufw (rule belongs to 'nftables') |
| `networking_set_ip6tables_default_rule` | Set Default ip6tables Policy for Incoming Packets | - | excluded | - | firewall = ufw (rule belongs to 'iptables') |
| `networking_set_iptables_default_rule` | Set Default iptables Policy for Incoming Packets | - | excluded | - | firewall = ufw (rule belongs to 'iptables') |
| `networking_set_ipv6_loopback_traffic` | Set configuration for IPv6 loopback traffic | - | excluded | - | firewall = ufw (rule belongs to 'iptables') |
| `networking_set_loopback_traffic` | Set configuration for loopback traffic | - | excluded | - | firewall = ufw (rule belongs to 'iptables') |
| `networking_set_nftables_base_chain` | Ensure Base Chains Exist for Nftables | - | excluded | - | firewall = ufw (rule belongs to 'nftables') |
| `networking_set_nftables_loopback_traffic` | Set nftables Configuration for Loopback Traffic | - | excluded | - | firewall = ufw (rule belongs to 'nftables') |
| `networking_set_nftables_table` | Ensure a Table Exists for Nftables | - | excluded | - | firewall = ufw (rule belongs to 'nftables') |
| `services_service_timesyncd_enabled` | Enable systemd_timesyncd Service | 2.3.1.1 | excluded | - | time_sync = chrony (rule belongs to 'timesyncd') |
