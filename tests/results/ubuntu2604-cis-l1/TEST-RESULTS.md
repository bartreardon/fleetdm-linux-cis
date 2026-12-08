# Test results

| Verdict | Policies |
|---|---|
| STILL FAILING after script | 8 |
| already compliant | 187 |
| failing (no script) | 5 |
| fixed by script | 115 |
| passes | 4 |

| Rule | Status | Check | Before | Script exit | After | Verdict | Note |
|---|---|---|---|---|---|---|---|
| `cis_aide_regular_check` | auto | cis | fail | 0 | pass | fixed by script |  |
| `cis_apport_disabled` | auto | cis | pass | 0 | pass | already compliant |  |
| `cis_apt_auth_conf_d` | auto | file | pass | 0 | pass | already compliant |  |
| `cis_apt_auth_conf_d_files` | auto | file | pass | 0 | pass | already compliant |  |
| `cis_apt_check_date` | auto | cis | fail | 0 | pass | fixed by script |  |
| `cis_apt_gpg_key_files` | auto | file | pass | 0 | pass | already compliant |  |
| `cis_apt_no_downgrade_insecure` | auto | cis | fail | 0 | pass | fixed by script |  |
| `cis_apt_no_insecure_repositories` | auto | cis | fail | 0 | pass | fixed by script |  |
| `cis_apt_no_weak_repositories` | auto | cis | fail | 0 | pass | fixed by script |  |
| `cis_apt_sources_list_d` | auto | file | pass | 0 | pass | already compliant |  |
| `cis_apt_sources_list_d_files` | auto | file | pass | 0 | pass | already compliant |  |
| `cis_apt_trusted_gpg_d` | auto | file | pass | 0 | pass | already compliant |  |
| `cis_apt_usr_share_keyrings` | auto | file | pass | 0 | pass | already compliant |  |
| `cis_chrony_active` | auto | units_active | fail | 0 | fail | STILL FAILING after script | Synchronizing state of chrony.service with SysV service script with /usr/lib/systemd/systemd-sysv-install. Executing: /usr/lib/systemd/systemd-sysv-install enable chrony |
| `cis_coredump_processsizemax` | auto | cis | pass | 0 | pass | already compliant |  |
| `cis_coredump_storage` | auto | cis | pass | 0 | pass | already compliant |  |
| `cis_cron_yearly` | auto | file | pass | 0 | pass | already compliant |  |
| `cis_etc_shells_access` | auto | file | pass | 0 | pass | already compliant |  |
| `cis_faillock_deny` | auto | cis | fail | 0 | pass | fixed by script |  |
| `cis_faillock_unlock_time` | auto | cis | fail | 0 | pass | fixed by script |  |
| `cis_gdm_automount` | auto | dconf | pass | 0 | pass | already compliant |  |
| `cis_gdm_autorun_never` | auto | dconf | pass | 0 | pass | already compliant |  |
| `cis_gdm_banner` | auto | dconf | pass | 0 | pass | already compliant |  |
| `cis_gdm_disable_user_list` | auto | dconf | pass | 0 | pass | already compliant |  |
| `cis_gdm_xdmcp` | auto | cis | pass | 1 | pass | already compliant |  |
| `cis_journal_remote_not_in_use` | auto | not_in_use | pass | 0 | pass | already compliant |  |
| `cis_journald_active` | auto | units_active | pass | 0 | pass | already compliant |  |
| `cis_kmod_atm` | auto | kernel_module | fail | 0 | pass | fixed by script |  |
| `cis_kmod_can` | auto | kernel_module | fail | 0 | pass | fixed by script |  |
| `cis_kmod_dccp` | auto | kernel_module | fail | 0 | pass | fixed by script |  |
| `cis_kmod_firewire_core` | auto | kernel_module | fail | 0 | pass | fixed by script |  |
| `cis_kmod_rds` | auto | kernel_module | fail | 0 | pass | fixed by script |  |
| `cis_kmod_sctp` | auto | kernel_module | fail | 0 | pass | fixed by script |  |
| `cis_kmod_tipc` | auto | kernel_module | fail | 0 | pass | fixed by script |  |
| `cis_login_defs_encrypt_method` | auto | cis | pass | 0 | pass | already compliant |  |
| `cis_opasswd_access` | auto | file | pass | 0 | pass | already compliant |  |
| `cis_pam_motd_file_access` | auto | file | pass | 0 | pass | already compliant |  |
| `cis_pam_pwhistory_enabled` | auto | cis | fail | 0 | pass | fixed by script |  |
| `cis_passwd_shadowed` | auto | cis | pass | 0 | pass | already compliant |  |
| `cis_pkg_cracklib_runtime` | auto | cis | fail | 0 | pass | fixed by script |  |
| `cis_pkg_libpam_modules` | auto | cis | pass | 0 | pass | already compliant |  |
| `cis_pkg_libpam_runtime` | auto | cis | pass | 0 | pass | already compliant |  |
| `cis_pwhistory_enforce_for_root` | auto | cis | fail | 0 | pass | fixed by script |  |
| `cis_pwhistory_use_authtok` | auto | cis | fail | 0 | pass | fixed by script |  |
| `cis_pwquality_enforce_for_root` | auto | cis | fail | 0 | pass | fixed by script |  |
| `cis_pwquality_maxrepeat` | auto | cis | fail | 0 | pass | fixed by script |  |
| `cis_pwquality_maxsequence` | auto | cis | fail | 0 | pass | fixed by script |  |
| `cis_root_umask` | auto | cis | pass | 0 | pass | already compliant |  |
| `cis_shell_tmout` | auto | cis | fail | 0 | pass | fixed by script |  |
| `cis_sshd_banner_file_access` | auto | cis | pass | 0 | pass | already compliant |  |
| `cis_sshd_ciphers` | auto | sshd | pass | 0 | pass | already compliant |  |
| `cis_sshd_config_d_access` | auto | file | fail | 0 | pass | fixed by script |  |
| `cis_sshd_disable_forwarding` | auto | sshd | fail | 0 | pass | fixed by script |  |
| `cis_sshd_gssapi_authentication` | auto | sshd | pass | 0 | pass | already compliant |  |
| `cis_sshd_macs` | auto | sshd | fail | 0 | pass | fixed by script |  |
| `cis_sysctl_apparmor_restrict_unprivileged_unconfined` | auto | sysctl | fail | 0 | fail | STILL FAILING after script |  |
| `cis_sysctl_fs_protected_hardlinks` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `cis_sysctl_ipv4_conf_all_forwarding` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `cis_sysctl_ipv4_conf_all_route_localnet` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `cis_sysctl_ipv4_conf_default_forwarding` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `cis_sysctl_ipv4_conf_default_rp_filter` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `cis_sysctl_ipv6_conf_default_forwarding` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `cis_sysctl_kernel_dmesg_restrict` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `cis_sysctl_kernel_kptr_restrict` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `cis_sysctl_kernel_yama_ptrace_scope` | auto | sysctl | fail | 0 | fail | STILL FAILING after script |  |
| `cis_update_notifier_motd_service` | auto | not_in_use | pass | 0 | pass | already compliant |  |
| `cis_update_notifier_motd_timer` | auto | not_in_use | pass | 0 | pass | already compliant |  |
| `networking_package_iptables_persistent_removed` | auto | package | pass | 0 | pass | already compliant |  |
| `networking_package_ufw_installed` | auto | package | fail | 0 | pass | fixed by script |  |
| `networking_service_nftables_disabled` | auto | systemd | pass | 0 | pass | already compliant |  |
| `networking_set_ufw_loopback_traffic` | auto | override | pass | 0 | pass | already compliant |  |
| `networking_sysctl_net_ipv4_conf_all_accept_redirects` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv4_conf_all_accept_source_route` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv4_conf_all_log_martians` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv4_conf_all_rp_filter` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv4_conf_all_secure_redirects` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv4_conf_all_send_redirects` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv4_conf_default_accept_redirects` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv4_conf_default_accept_source_route` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv4_conf_default_log_martians` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv4_conf_default_secure_redirects` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv4_conf_default_send_redirects` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv4_icmp_echo_ignore_broadcasts` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv4_icmp_ignore_bogus_error_responses` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv4_ip_forward` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv4_tcp_syncookies` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv6_conf_all_accept_ra` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv6_conf_all_accept_redirects` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv6_conf_all_accept_source_route` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv6_conf_all_forwarding` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv6_conf_default_accept_ra` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv6_conf_default_accept_redirects` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `networking_sysctl_net_ipv6_conf_default_accept_source_route` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `os_account_disable_post_pw_expiration` | auto | keyvalue | fail | 0 | pass | fixed by script |  |
| `os_accounts_etc_umask_bashrc` | auto | override | fail | 0 | pass | fixed by script |  |
| `os_accounts_etc_umask_logindefs` | auto | keyvalue | fail | 0 | pass | fixed by script |  |
| `os_accounts_etc_umask_profile` | auto | override | fail | 0 | pass | fixed by script |  |
| `os_accounts_maximum_age_login_defs` | auto | keyvalue | fail | 0 | pass | fixed by script |  |
| `os_accounts_pw_warn_age_login_defs` | auto | keyvalue | pass | 0 | pass | already compliant |  |
| `os_aide_installed` | auto | package | fail | 0 | pass | fixed by script |  |
| `os_disable_users_coredumps` | auto | override | fail | 0 | pass | fixed by script |  |
| `os_ensure_shadow_group_empty` | auto | override | pass | 0 | pass | already compliant |  |
| `os_etc_issue_group_verify` | auto | file | pass | 0 | pass | already compliant |  |
| `os_etc_issue_net_group_verify` | auto | file | pass | 0 | pass | already compliant |  |
| `os_etc_issue_net_owner_verify` | auto | file | pass | 0 | pass | already compliant |  |
| `os_etc_issue_net_permissions_verify` | auto | file | pass | 0 | pass | already compliant |  |
| `os_etc_issue_owner_verify` | auto | file | pass | 0 | pass | already compliant |  |
| `os_etc_issue_permissions_verify` | auto | file | pass | 0 | pass | already compliant |  |
| `os_etc_motd_group_verify` | auto | file | pass | 1 | pass | already compliant |  |
| `os_etc_motd_owner_verify` | auto | file | pass | 1 | pass | already compliant |  |
| `os_etc_motd_permissions_verify` | auto | file | pass | 1 | pass | already compliant |  |
| `os_file_groupowner_at_allow` | auto | file | pass | 1 | pass | already compliant |  |
| `os_file_groupowner_backup_etc_group` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_groupowner_backup_etc_gshadow` | auto | file | fail | 0 | pass | fixed by script |  |
| `os_file_groupowner_backup_etc_passwd` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_groupowner_backup_etc_shadow` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_groupowner_cron_allow` | auto | file | pass | 1 | pass | already compliant |  |
| `os_file_groupowner_cron_d` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_groupowner_cron_daily` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_groupowner_cron_hourly` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_groupowner_cron_monthly` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_groupowner_cron_weekly` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_groupowner_crontab` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_groupowner_etc_group` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_groupowner_etc_gshadow` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_groupowner_etc_passwd` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_groupowner_etc_shadow` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_owner_at_allow` | auto | file | pass | 1 | pass | already compliant |  |
| `os_file_owner_backup_etc_group` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_owner_backup_etc_gshadow` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_owner_backup_etc_passwd` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_owner_backup_etc_shadow` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_owner_cron_allow` | auto | file | pass | 1 | pass | already compliant |  |
| `os_file_owner_cron_d` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_owner_cron_daily` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_owner_cron_hourly` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_owner_cron_monthly` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_owner_cron_weekly` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_owner_crontab` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_owner_etc_group` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_owner_etc_gshadow` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_owner_etc_passwd` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_owner_etc_shadow` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_owner_grub2_cfg` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_permissions_at_allow` | auto | file | pass | 1 | pass | already compliant |  |
| `os_file_permissions_backup_etc_group` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_permissions_backup_etc_gshadow` | auto | file | fail | 0 | pass | fixed by script |  |
| `os_file_permissions_backup_etc_passwd` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_permissions_backup_etc_shadow` | auto | file | fail | 0 | pass | fixed by script |  |
| `os_file_permissions_cron_allow` | auto | file | pass | 1 | pass | already compliant |  |
| `os_file_permissions_cron_d` | auto | file | fail | 0 | pass | fixed by script |  |
| `os_file_permissions_cron_daily` | auto | file | fail | 0 | pass | fixed by script |  |
| `os_file_permissions_cron_hourly` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_permissions_cron_monthly` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_permissions_cron_weekly` | auto | file | fail | 0 | pass | fixed by script |  |
| `os_file_permissions_crontab` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_permissions_etc_group` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_permissions_etc_gshadow` | auto | file | fail | 0 | pass | fixed by script |  |
| `os_file_permissions_etc_passwd` | auto | file | pass | 0 | pass | already compliant |  |
| `os_file_permissions_etc_shadow` | auto | file | fail | 0 | pass | fixed by script |  |
| `os_file_permissions_grub2_cfg` | auto | file | pass | 0 | pass | already compliant |  |
| `os_gnome_screenlock_enabled` | auto | override | pass | 0 | pass | already compliant |  |
| `os_journald_compress` | auto | lineinfile | fail | 0 | pass | fixed by script |  |
| `os_journald_forward_to_syslog` | auto | lineinfile | fail | 0 | pass | fixed by script |  |
| `os_journald_storage` | auto | lineinfile | fail | 0 | pass | fixed by script |  |
| `os_kernel_module_cramfs_disabled` | auto | kernel_module | fail | 0 | pass | fixed by script |  |
| `os_kernel_module_freevxfs_disabled` | auto | kernel_module | fail | 0 | pass | fixed by script |  |
| `os_kernel_module_hfs_disabled` | auto | kernel_module | fail | 0 | pass | fixed by script |  |
| `os_kernel_module_hfsplus_disabled` | auto | kernel_module | fail | 0 | pass | fixed by script |  |
| `os_kernel_module_jffs2_disabled` | auto | kernel_module | fail | 0 | pass | fixed by script |  |
| `os_no_rsh_trust_files` | auto | override | pass | 0 | pass | already compliant |  |
| `os_package_apparmor_installed` | auto | package | fail | 0 | pass | fixed by script |  |
| `os_prelink_disable` | auto | package | pass | 100 | pass | already compliant |  |
| `os_service_autofs_disabled` | auto | systemd | pass | 0 | pass | already compliant |  |
| `os_service_cron_enabled` | auto | systemd | fail | 0 | pass | fixed by script |  |
| `os_sudo_installed` | auto | override | pass | 0 | pass | already compliant |  |
| `os_sudo_pty_ensure` | auto | override | pass | 0 | pass | already compliant |  |
| `os_sysctl_fs_suid_dumpable` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `os_sysctl_kernel_randomize_va_space` | auto | sysctl | fail | 0 | pass | fixed by script |  |
| `pwpolicy_limited_pw_reuse` | auto | override | fail | 0 | pass | fixed by script |  |
| `pwpolicy_pw_dcredit_set` | auto | keyvalue | fail | 0 | pass | fixed by script |  |
| `pwpolicy_pw_dictionary_words_prevent` | auto | keyvalue | fail | 0 | pass | fixed by script |  |
| `pwpolicy_pw_difok_set` | auto | keyvalue | fail | 0 | pass | fixed by script |  |
| `pwpolicy_pw_lcredit_set` | auto | keyvalue | fail | 0 | pass | fixed by script |  |
| `pwpolicy_pw_minclass_set` | auto | keyvalue | fail | 0 | pass | fixed by script |  |
| `pwpolicy_pw_minlen_set` | auto | keyvalue | fail | 0 | pass | fixed by script |  |
| `pwpolicy_pw_ocredit_set` | auto | keyvalue | fail | 0 | pass | fixed by script |  |
| `pwpolicy_pw_ucredit_set` | auto | keyvalue | fail | 0 | pass | fixed by script |  |
| `pwpolicy_pwquality_enforcing` | auto | keyvalue | fail | 0 | pass | fixed by script |  |
| `pwpolicy_pwquality_installed` | auto | package | fail | 0 | pass | fixed by script |  |
| `services_chronyd_run_as_chrony_user` | auto | keyvalue | pass | 0 | pass | already compliant |  |
| `services_package_chrony_installed` | auto | package | fail | 0 | pass | fixed by script |  |
| `services_package_nis_removed` | auto | package | pass | 0 | pass | already compliant |  |
| `services_package_rsh_removed` | auto | package | pass | 0 | pass | already compliant |  |
| `services_package_rsyslog_installed` | auto | package | fail | 0 | pass | fixed by script |  |
| `services_package_talk_removed` | auto | package | pass | 0 | pass | already compliant |  |
| `services_package_telnet_removed` | auto | package | pass | 0 | pass | already compliant |  |
| `services_package_xinetd_removed` | auto | package | pass | 0 | pass | already compliant |  |
| `services_rsyslog_filecreatemode` | auto | override | fail | 0 | pass | fixed by script |  |
| `services_service_chronyd_enabled` | auto | systemd | pass | 0 | fail | STILL FAILING after script | Synchronizing state of chrony.service with SysV service script with /usr/lib/systemd/systemd-sysv-install. Executing: /usr/lib/systemd/systemd-sysv-install enable chrony |
| `services_service_rsyslog_enabled` | auto | systemd | fail | 0 | pass | fixed by script |  |
| `ssh_disable_host_auth` | auto | sshd | pass | 0 | pass | already compliant |  |
| `ssh_file_groupowner_sshd_config` | auto | file | pass | 0 | pass | already compliant |  |
| `ssh_file_owner_sshd_config` | auto | file | pass | 0 | pass | already compliant |  |
| `ssh_file_permissions_sshd_config` | auto | file | fail | 0 | pass | fixed by script |  |
| `ssh_file_permissions_sshd_private_key` | auto | override | pass | 0 | pass | already compliant |  |
| `ssh_file_permissions_sshd_pub_key` | auto | file | pass | 0 | pass | already compliant |  |
| `ssh_sshd_disable_empty_passwords` | auto | sshd | pass | 0 | pass | already compliant |  |
| `ssh_sshd_disable_rhosts` | auto | sshd | pass | 0 | pass | already compliant |  |
| `ssh_sshd_do_not_permit_user_env` | auto | sshd | pass | 0 | pass | already compliant |  |
| `ssh_sshd_enable_pam` | auto | sshd | pass | 0 | pass | already compliant |  |
| `ssh_sshd_enable_warning_banner_net` | auto | sshd | fail | 0 | pass | fixed by script |  |
| `ssh_sshd_set_idle_timeout` | auto | sshd | fail | 0 | pass | fixed by script |  |
| `ssh_sshd_set_keepalive` | auto | sshd | pass | 0 | pass | already compliant |  |
| `ssh_sshd_set_login_grace_time` | auto | sshd | fail | 0 | pass | fixed by script |  |
| `ssh_sshd_set_loglevel_info` | auto | sshd | pass | 0 | pass | already compliant |  |
| `ssh_sshd_set_max_auth_tries` | auto | sshd | fail | 0 | pass | fixed by script |  |
| `ssh_sshd_set_max_sessions` | auto | sshd | pass | 0 | pass | already compliant |  |
| `ssh_sshd_set_maxstartups` | auto | sshd | fail | 0 | pass | fixed by script |  |
| `ssh_sshd_use_strong_kex` | auto | override | pass | 0 | pass | already compliant |  |
| `cis_apt_https_sources_list` | check_only | cis | pass | 0 | pass | already compliant |  |
| `cis_apt_https_sources_list_d` | check_only | cis | fail | 0 | pass | fixed by script |  |
| `cis_banner_issue` | check_only | cis | fail | 0 | pass | fixed by script |  |
| `cis_banner_issue_net` | check_only | cis | fail | 0 | pass | fixed by script |  |
| `cis_banner_motd` | check_only | cis | fail | - | fail | failing (no script) |  |
| `cis_bluetooth_not_in_use` | check_only | not_in_use | pass | 0 | pass | already compliant |  |
| `cis_chrony_configured` | check_only | cis | fail | - | pass | passes |  |
| `cis_dnsmasq_not_in_use` | check_only | not_in_use | pass | 0 | pass | already compliant |  |
| `cis_ftp_client_absent` | check_only | packages_absent | pass | 0 | pass | already compliant |  |
| `cis_logfile_access` | check_only | cis | fail | - | fail | failing (no script) |  |
| `cis_mount_home_nosuid` | check_only | mount_option | pass | - | pass | already compliant |  |
| `cis_mount_var_log_audit_nodev` | check_only | mount_option | pass | - | pass | already compliant |  |
| `cis_mount_var_log_audit_noexec` | check_only | mount_option | pass | - | pass | already compliant |  |
| `cis_mount_var_log_audit_nosuid` | check_only | mount_option | pass | - | pass | already compliant |  |
| `cis_mount_var_log_nodev` | check_only | mount_option | pass | - | pass | already compliant |  |
| `cis_mount_var_log_noexec` | check_only | mount_option | pass | - | pass | already compliant |  |
| `cis_mount_var_log_nosuid` | check_only | mount_option | pass | - | pass | already compliant |  |
| `cis_mount_var_nodev` | check_only | mount_option | pass | - | pass | already compliant |  |
| `cis_mount_var_nosuid` | check_only | mount_option | pass | - | pass | already compliant |  |
| `cis_nis_server_not_in_use` | check_only | not_in_use | pass | 0 | pass | already compliant |  |
| `cis_nologin_accounts_locked` | check_only | cis | pass | 0 | pass | already compliant |  |
| `cis_pam_faillock_enabled` | check_only | cis | fail | - | fail | failing (no script) |  |
| `cis_pam_motd` | check_only | cis | pass | - | pass | already compliant |  |
| `cis_pam_pwquality_enabled` | check_only | cis | fail | - | pass | passes |  |
| `cis_pam_unix_enabled` | check_only | cis | pass | - | pass | already compliant |  |
| `cis_pam_unix_no_remember` | check_only | cis | pass | - | pass | already compliant |  |
| `cis_pam_unix_strong_hash` | check_only | cis | pass | - | pass | already compliant |  |
| `cis_pam_unix_use_authtok` | check_only | cis | fail | - | pass | passes |  |
| `cis_partition_dev_shm` | check_only | cis | pass | - | pass | already compliant |  |
| `cis_root_access_controlled` | check_only | cis | pass | - | pass | already compliant |  |
| `cis_root_only_gid0_group` | check_only | cis | pass | - | pass | already compliant |  |
| `cis_rsyslog_no_remote_input` | check_only | cis | pass | 0 | pass | already compliant |  |
| `cis_shadow_no_empty_password` | check_only | cis | pass | - | pass | already compliant |  |
| `cis_sudo_no_authenticate_disabled` | check_only | cis | pass | - | pass | already compliant |  |
| `cis_sudo_timestamp_timeout` | check_only | cis | pass | - | pass | already compliant |  |
| `cis_telnet_server_not_in_use` | check_only | not_in_use | pass | 0 | pass | already compliant |  |
| `cis_tftp_server_not_in_use` | check_only | not_in_use | pass | 0 | pass | already compliant |  |
| `cis_user_dot_dirs_access` | check_only | cis | fail | 0 | pass | fixed by script |  |
| `networking_service_ufw_enabled` | check_only | override | pass | 0 | fail | STILL FAILING after script | Synchronizing state of ufw.service with SysV service script with /usr/lib/systemd/systemd-sysv-install. Executing: /usr/lib/systemd/systemd-sysv-install enable ufw |
| `networking_set_ufw_default_rule` | check_only | override | fail | - | pass | passes |  |
| `networking_wireless_disable_interfaces` | check_only | override | pass | 0 | pass | already compliant |  |
| `os_accounts_homedirs_group_ownership` | check_only | override | pass | 0 | pass | already compliant |  |
| `os_accounts_homedirs_permissions` | check_only | override | pass | 0 | pass | already compliant |  |
| `os_accounts_homedirs_user_ownership` | check_only | override | pass | 0 | pass | already compliant |  |
| `os_accounts_interactive_home_dir_exists` | check_only | override | pass | 0 | pass | already compliant |  |
| `os_accounts_no_uid_except_zero` | check_only | override | pass | 0 | pass | already compliant |  |
| `os_accounts_password_set_max_life_existing` | check_only | override | pass | 0 | pass | already compliant |  |
| `os_accounts_pw_last_change_in_past` | check_only | override | pass | - | pass | already compliant |  |
| `os_accounts_pw_no_empty_password` | check_only | override | fail | 0 | fail | STILL FAILING after script | PAM configuration ----------------- Incompatible PAM profiles selected. The following PAM profiles cannot be used together: Unix authentication, Unix authentication Please select a different set of modules to enable. |
| `os_accounts_root_gid_zero` | check_only | override | pass | - | pass | already compliant |  |
| `os_accounts_unique_ids` | check_only | override | pass | - | pass | already compliant |  |
| `os_accounts_unique_names` | check_only | override | pass | - | pass | already compliant |  |
| `os_aide_build_db` | check_only | override | fail | 0 | pass | fixed by script |  |
| `os_all_apparmor_profiles_in_enforce_complain_mode` | check_only | override | pass | 0 | fail | STILL FAILING after script | unreachable) Cannot initiate the connection to archive.ubuntu.com:443 (2a06:bc80:0:1000::18). - connect (101: Network is unreachable) E: Unable to fetch some archives, maybe run apt update or try with --fix-missing? Cach |
| `os_ensure_groups_unique_ids` | check_only | override | pass | - | pass | already compliant |  |
| `os_ensure_groups_unique_names` | check_only | override | pass | - | pass | already compliant |  |
| `os_ensure_no_shell_for_system_accounts` | check_only | override | fail | 0 | pass | fixed by script |  |
| `os_ensure_pam_wheel_empty` | check_only | override | fail | 0 | pass | fixed by script |  |
| `os_ensure_su_uses_pam_wheel` | check_only | override | fail | 0 | pass | fixed by script |  |
| `os_extraneous_passwd_gids` | check_only | override | pass | - | pass | already compliant |  |
| `os_grub2_enable_apparmor` | check_only | override | fail | 127 | pass | fixed by script |  |
| `os_grub2_password` | check_only | override | fail | - | fail | failing (no script) |  |
| `os_kernel_module_usb_storage_disabled` | check_only | kernel_module | fail | 0 | pass | fixed by script |  |
| `os_mount_option_dev_shm_nodev` | check_only | mount_option | pass | 0 | pass | already compliant |  |
| `os_mount_option_dev_shm_noexec` | check_only | mount_option | pass | 0 | pass | already compliant |  |
| `os_mount_option_dev_shm_nosuid` | check_only | mount_option | pass | 0 | pass | already compliant |  |
| `os_mount_option_home_nodev` | check_only | mount_option | pass | 0 | pass | already compliant |  |
| `os_mount_option_tmp_nodev` | check_only | mount_option | pass | 1 | pass | already compliant |  |
| `os_mount_option_tmp_noexec` | check_only | mount_option | fail | 1 | fail | STILL FAILING after script | The mount point '/tmp' is not even in /etc/fstab, so we can't set up mount options Not remediating, because there is no record of /tmp in /etc/fstab |
| `os_mount_option_tmp_nosuid` | check_only | mount_option | pass | 1 | pass | already compliant |  |
| `os_mount_option_var_tmp_nodev` | check_only | mount_option | pass | 0 | pass | already compliant |  |
| `os_mount_option_var_tmp_noexec` | check_only | mount_option | pass | 0 | pass | already compliant |  |
| `os_mount_option_var_tmp_nosuid` | check_only | mount_option | pass | 0 | pass | already compliant |  |
| `os_no_forward_files` | check_only | override | pass | - | pass | already compliant |  |
| `os_no_netrc_files` | check_only | override | pass | - | pass | already compliant |  |
| `os_partition_tmp_ensure` | check_only | override | pass | - | pass | already compliant |  |
| `os_sudo_custom_logfile_used` | check_only | override | pass | - | pass | already compliant |  |
| `services_has_nonlocal_mta` | check_only | override | pass | - | pass | already compliant |  |
| `services_package_avahi_removed` | check_only | package | pass | 0 | pass | already compliant |  |
| `services_package_bind_removed` | check_only | package | pass | 0 | pass | already compliant |  |
| `services_package_cups_removed` | check_only | package | pass | 0 | pass | already compliant |  |
| `services_package_dhcp_removed` | check_only | package | pass | 0 | pass | already compliant |  |
| `services_package_dovecot_removed` | check_only | package | pass | 0 | pass | already compliant |  |
| `services_package_httpd_removed` | check_only | package | pass | 0 | pass | already compliant |  |
| `services_package_net_snmp_removed` | check_only | package | pass | 0 | pass | already compliant |  |
| `services_package_nfs_kernel_server_removed` | check_only | package | pass | 0 | pass | already compliant |  |
| `services_package_nginx_removed` | check_only | package | pass | 0 | pass | already compliant |  |
| `services_package_openldap_clients_removed` | check_only | package | pass | 0 | pass | already compliant |  |
| `services_package_openldap_servers_removed` | check_only | package | pass | 0 | pass | already compliant |  |
| `services_package_rpcbind_removed` | check_only | package | pass | 0 | pass | already compliant |  |
| `services_package_rsync_removed` | check_only | package | pass | 0 | pass | already compliant |  |
| `services_package_samba_removed` | check_only | package | pass | 0 | pass | already compliant |  |
| `services_package_squid_removed` | check_only | package | pass | 0 | pass | already compliant |  |
| `services_package_vsftpd_removed` | check_only | package | pass | 0 | pass | already compliant |  |
| `services_postfix_network_listening_disabled` | check_only | lineinfile | pass | 0 | pass | already compliant |  |
| `services_service_avahi_daemon_disabled` | check_only | systemd | pass | 0 | pass | already compliant |  |
| `services_service_cups_disabled` | check_only | systemd | pass | 0 | pass | already compliant |  |
| `ssh_sshd_disable_root_login` | check_only | sshd | fail | 0 | pass | fixed by script |  |
| `ssh_sshd_limit_user_access` | check_only | override | fail | - | fail | failing (no script) |  |
