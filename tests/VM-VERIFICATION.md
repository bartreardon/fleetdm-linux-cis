# What to verify on real VMs

Every end-to-end run so far used Apple `container` machines built from
[Containerfile.ubuntu](Containerfile.ubuntu) (`VARIANT=base`), with plain osquery and
the `file_lines`/`fleetd_sshd_config` shim in [runner.py](runner.py). Results are in
[results/](results/). This file lists what those runs couldn't prove, the fixes that
need confirming on a real install, and the problems still open. Work through it on
Tart (or other) VMs running Ubuntu Server and Ubuntu Desktop, 22.04, 24.04 and 26.04.

## Before you start

- **The `tart` backend has never been run.** Check `TEST_BACKEND=tart
  tests/setup_test_machine.sh <image> <name>` first: guest-agent `tart exec`, the
  virtiofs guard in `require_disposable`, and the osquery install.
- Take a snapshot (or clone) before `tests/run_test.sh`: it runs every remediation,
  including PAM, ufw and sshd changes.
- Keep a way in that doesn't depend on SSH or PAM, such as `tart exec` (guest agent)
  or the console, in case a fix locks out logins.
- Compare against the container results in [results/](results/). Any policy that
  passes before remediation in a container but fails on a VM was a hollow pass (see
  below).

## 1. Things a container machine can't exercise

| Area | Policies | What happened in the container | Check on the VM |
|---|---|---|---|
| AppArmor | `os_all_apparmor_profiles_in_enforce_complain_mode`, `os_grub2_enable_apparmor`, `cis_sysctl_apparmor_restrict_unprivileged_unconfined` (24.04, 26.04), `os_package_apparmor_installed` | No AppArmor in the container kernel. The profiles check passed before remediation (empty table) and failed after | Profiles load in enforce/complain, the sysctl sticks, GRUB has `apparmor=1 security=apparmor` after `update-grub` and a reboot |
| Yama | `cis_sysctl_kernel_yama_ptrace_scope` | Config written, but the kernel has no Yama, so the runtime value never changed | The runtime value after the script and after a reboot |
| Other sysctls and kernel modules | `networking_sysctl_*`, `cis_sysctl_*`, `cis_kmod_*` | Pass, but against the container's kernel | Values survive a reboot (`/etc/sysctl.d/60-nist-hardening.conf`). Blacklisted modules stay unloaded. `cis_kmod_overlay` is check-only because Docker/containerd need overlay |
| Time sync | `cis_timesyncd_active`, `services_service_timesyncd_enabled` (22.04, 24.04); `cis_chrony_active`, `services_service_chronyd_enabled` (26.04) | The unit is enabled but skipped by its start condition (no clock capability in the container) | The service is active after remediation. `cis_timesyncd_timeserver` and `cis_chrony_configured` are check-only (site's servers) |
| Boot / GRUB | `os_grub2_password` (check-only), `os_file_owner_grub2_cfg`, `os_file_permissions_grub2_cfg` | No `/boot/grub`, so file checks had nothing to look at | grub.cfg ownership and mode checks and fixes, and that the host still boots |
| Partitions and mount options | `os_partition_tmp_ensure`, the 19 mount-option policies, `cis_partition_dev_shm` (22.04) | No `/etc/fstab` entries. Most mount-option policies pass hollowly; `os_mount_option_tmp_noexec` fails because there's no `/tmp` line to edit | A server install with separate `/tmp`, `/var`, `/var/tmp`, `/var/log`, `/home` and `/dev/shm`: options are set in fstab and active after a remount or reboot |
| Reboot persistence | everything | Never rebooted | Rerun the policies after a reboot: no regressions |

## 2. Hollow passes from a minimal image

About 90 of the roughly 186 policies passing before remediation pass partly because
the base image lacks things a real install has. Check them on fuller installs:

- **Package-gated (about 46):** the policy passes when the package isn't installed.
  A server install (`ubuntu-server-minimal`, `ubuntu-server`, `ubuntu-standard`)
  brings snapd, cloud-init, apport, unattended-upgrades, cron, logrotate, ufw and
  update-notifier. Check `cis_apport_disabled`, `cis_update_notifier_motd_service`
  and `_timer` (26.04), and the cron permission checks.
- **Desktop / GNOME:** `cis_gdm_*` (dconf banner, user list, automount, autorun,
  XDMCP) have only ever run with no GDM installed. Run them on Ubuntu Desktop, and
  confirm the dconf locks take effect (log in, try to change the setting).
- **Users and home directories (about 24):** the image has no human user. On a VM
  with a real user, check the `os_accounts_homedirs_*` checks, and
  `cis_user_dot_dirs_access` (26.04; its script chowns and chmods dot
  directories; `.ssh` must stay usable for key login).
- **cloud-init sshd drop-in:** server images ship
  `/etc/ssh/sshd_config.d/50-cloud-init.conf` (often `PasswordAuthentication yes`).
  Check the `fleetd_sshd_config` checks see the effective value, the sshd fixes
  override it, and `sshd -t` passes.

## 3. fleetd and Fleet, not plain osquery

The test runner stands in for fleetd's tables. On a host enrolled in Fleet with fleetd:

- `file_lines` with `path LIKE` globs (`/etc/sudoers.d/%`, `/etc/cron.d/%`,
  `/var/spool/cron/crontabs/%`) returns the same rows as the shim, and a missing file
  doesn't error.
- `fleetd_sshd_config` matches `sshd -G`, including when `Match` blocks are present.
- Policies marked `(Fleetd Required)` report results. Others work on plain osquery.
- Scripts run through Fleet's script runner, which has a time limit:
  `os_aide_build_db` (aideinit) can take longer than that on a full disk.
- GitOps apply of `out/` (and `out-monitor/`) succeeds against a real Fleet server
  (only YAML parsing and path cross-checks have been done locally).

## 4. Fixes found by the container runs: confirm on a VM

Each fix went from failing to passing on fresh container machines. Confirm the
real-world effect:

- **22.04 AIDE schedule** (`cis_aide_regular_check_cron`): 22.04 runs the AIDE check
  from `/etc/cron.daily/aide`, not a systemd timer. Confirm cron is active and the
  daily run happens (`/var/log/aide/aide.log` updates).
- **26.04 AIDE config** (26.04 profile override of `os_aide_build_db`): AIDE 0.19
  renamed `database=` to `database_in=`, and NIST's 24.04 fix appended `database=`,
  which broke aide's config (`aide --init` exit 17). Confirm `dailyaidecheck.timer`
  runs cleanly afterwards (`journalctl -u dailyaidecheck`).
- **26.04 sudo log** (26.04 profile override of `os_sudo_custom_logfile_used`):
  sudo-rs has no `Defaults logfile=`, so the check follows CIS 26.04: sudo events
  reach journald or rsyslog. The policy only checks that the services are running and
  syslog isn't turned off. Confirm with `sudo true; journalctl -t sudo -t sudo-rs
  --since -1min`. Also try a 26.04 host switched to classic sudo (`update-alternatives
  --config sudo`).
- **Password history** (`cis_pam_pwhistory_enabled`, `cis_pwhistory_remember`,
  `cis_pwhistory_enforce_for_root`, `cis_pwhistory_use_authtok`): NIST has no 22.04
  fix, so these now run a script that writes the `cac_pwhistory` pam-auth-update
  profile (the same file NIST's 24.04 fix writes) and enables it. Tested in a
  container: password changes work, reuse is refused (also for root), reruns change
  nothing, and on 24.04/26.04 after NIST's fix it's a no-op. On a VM: a normal user
  changes their password with `passwd`, then logs in over SSH and at the console (and
  GDM on desktop). Also check a host that already has its own pam_pwhistory profile.

## 5. Still open

- **NIST empty-password fix fails on every release** (`os_accounts_pw_no_empty_password`).
  It copies `/usr/share/pam-configs/unix` to `cac_unix` with `Conflicts: unix` and runs
  plain `pam-auth-update`. With both profiles enabled, pam-auth-update refuses
  ("Incompatible PAM profiles selected"), so `nullok` stays in `common-auth`. A
  following `pam-auth-update --enable <other>` still works (the pwhistory script ran
  fine after it). To fix: test `pam-auth-update --enable cac_unix --disable unix`, or
  CIS's way (remove `nullok` from the profile and re-enable it) on a VM, then override
  the script.
- **pam_faillock is never added to the PAM stack** (`cis_pam_faillock_enabled` fails on
  every release). NIST and our checks set `deny`/`unlock_time` in
  `/etc/security/faillock.conf`, but nothing enables the module, so those settings do
  nothing. CIS's remediation adds `faillock` and `faillock_notify` pam-auth-update
  profiles. That needs a remediation like pwhistory's, but it touches the auth stack
  and can lock accounts, so build and test it on a VM with console access.
- **ufw** (`networking_service_ufw_enabled`): NIST's script enables the unit, but ufw
  stays inactive until `ufw enable`, which needs allow rules first (SSH). Passes
  hollowly before remediation when ufw isn't installed.
- **Check-only by design** (a human decides): `cis_banner_motd`, `cis_logfile_access`,
  `os_grub2_password`, `os_partition_tmp_ensure`, `ssh_sshd_limit_user_access`,
  `cis_timesyncd_timeserver`, `cis_chrony_configured`, the remaining PAM checks
  (`cis_pam_unix_*`, `cis_pam_pwquality_enabled`) and the sudoers checks. Check their
  resolution text makes sense on a real install.

## 6. NIST source gaps on 22.04

NIST's rules are incomplete for 22.04. Of the CIS Level 1 rules with a 24.04 entry,
four have none for 22.04: `os_journald_forward_to_syslog`,
`os_kernel_module_freevxfs_disabled`, `os_kernel_module_jffs2_disabled` and
`pwpolicy_limited_pw_reuse`. All four are now covered by hand-written checks with
scripts in [../checks/cis_ubuntu.yml](../checks/cis_ubuntu.yml). The 26.04 profile
reads NIST's 24.04 rules, so 24.04 fixes that assume older packages can break on
26.04 (the AIDE `database=` line is one). Watch for others when running 26.04 VMs.
When a NIST rule is missing or broken and the CIS benchmark gives a remediation, add
one rather than leaving the policy check-only.
