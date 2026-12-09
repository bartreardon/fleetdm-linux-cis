# What to verify on real VMs

The first end-to-end runs used Apple `container` machines built from
[Containerfile.ubuntu](Containerfile.ubuntu) (`VARIANT=base`), with plain osquery and
the `file_lines`/`fleetd_sshd_config` shim in [runner.py](runner.py). Results are in
[results/](results/). This file lists what those runs couldn't prove, the fixes that
need confirming on a real install, and the problems still open. Work through it on
Tart (or other) VMs running Ubuntu Server and Ubuntu Desktop, 22.04, 24.04 and 26.04.

## Before you start

- [tart/](tart/) has the scripts used for the runs below: `build_images.sh` builds
  server and desktop images from Ubuntu's cloud images, and `vm_run.sh` runs a
  profile end to end on a fresh clone, then reboots and evaluates again. Settings are
  in [tart/lib.sh](tart/lib.sh).
- The `tart` backend works (first run on 22.04, see below). Make the machine with
  `TEST_BACKEND=tart tests/setup_test_machine.sh <image or local VM> <name>`, then
  stop it and `tart clone` it as a clean base. To reset: `tart delete <name> && tart
  clone <base> <name>`.
- Give each VM plenty of host disk. AIDE's `aideinit` writes a lot, and when the host
  runs out of space under a VM's sparse disk the guest gets I/O errors (`tart exec`
  and sshd stop working).
- Non-container runs write to `results/<profile>-<tag>/` (tag from `TEST_RESULTS_TAG`,
  default the backend name), so the container results stay put. Existing results are
  never overwritten unless `TEST_RESULTS_OVERWRITE=1`.
- Keep a way in that doesn't depend on SSH or PAM, such as `tart exec` (guest agent)
  or the console, in case a fix locks out logins.
- Compare against the container results in [results/](results/). Any policy that
  passes before remediation in a container but fails on a VM was a hollow pass (see
  below).
- After `run_test.sh`, reboot and run only the evaluation
  (`python3 /opt/nisttest/runner.py eval /opt/nisttest/manifest-<profile>.json
  /opt/nisttest/after-reboot.json`) to check persistence.

## Done so far

### 22.04 server (Tart, `ghcr.io/cirruslabs/ubuntu:22.04`)

Results: [results/ubuntu2204-cis-l1-tart/](results/ubuntu2204-cis-l1-tart/TEST-RESULTS.md)
(`after-reboot.json` is the evaluation after a reboot). This is a cloud image: one
root partition (UEFI, `/dev/vda1`), user `admin`, cloud-init sshd drop-ins, no GDM.

- 184 pass before remediation, 277 after, 277 after a reboot. The 9 still failing are
  the check-only and open items in section 5.
- **Hollow passes confirmed** (pass in the container, fail on the VM before
  remediation, fixed by their scripts): `cis_apport_disabled`, `cis_ftp_client_absent`,
  `services_package_rsync_removed`, `services_package_telnet_removed`,
  `networking_set_ufw_loopback_traffic`, `os_accounts_password_set_max_life_existing`,
  `os_file_permissions_crontab`, `_cron_hourly`, `_cron_monthly`,
  `os_mount_option_dev_shm_noexec`, `os_file_permissions_grub2_cfg`.
- **Two bugs found and fixed:**
  - **Sysctls lost at reboot.** Our `cis_sysctl_*` scripts ran plain `sed -i` over
    `/etc/sysctl.d/*.conf`, which turned the `99-sysctl.conf -> ../sysctl.conf` symlink
    into a frozen copy. NIST's fixes then wrote to `/etc/sysctl.conf`, which systemd
    no longer read at boot, so 13 `networking_sysctl_*` policies failed after a reboot.
    Every generated and hand-written `sed -i` now uses `--follow-symlinks`.
  - **grub.cfg on UEFI.** NIST's `os_file_owner_grub2_cfg` and
    `os_file_permissions_grub2_cfg` fixes skip hosts with `/sys/firmware/efi`, but
    Ubuntu uses `/boot/grub/grub.cfg` on UEFI too. They're now overrides in
    [../checks/ubuntu.yml](../checks/ubuntu.yml). `update-grub` rewrites the file in place,
    so the 0600 mode survives it (checked).
- **Confirmed on the VM:** AppArmor (37 profiles in enforce mode; `apparmor=1
  security=apparmor` in the kernel command line after a reboot), Yama ptrace_scope 1
  after a reboot, timesyncd active, cron active, `sshd -t` passes with the cloud-init
  drop-ins (`PasswordAuthentication yes` from `50-cloud-init.conf` stays: CIS L1 doesn't
  require it off), `/home/admin` 750 and `.ssh` 700.
- **22.04 AIDE schedule:** `/etc/cron.daily/aide` runs (through `run-parts`), takes
  about 4 minutes on this image, and writes `/var/log/aide/aide.log`.
- **Password history:** `admin` changed their password with `passwd` over SSH, reuse of
  the old one was refused ("Password has been already used"), and the new password
  works for a new SSH login and for `login` (the PAM `login` stack, as on the console).
  `su` is refused for everyone not in the empty `sugroup` (`os_ensure_su_uses_pam_wheel`),
  which is CIS's intent. Not yet tried: a host with its own pam_pwhistory profile.
- **Still to do on 22.04:** separate partitions (mount options) and sections 3 and 5.

### 22.04, 24.04 and 26.04 server (Tart, images from Ubuntu's cloud images)

Results: [22.04](results/ubuntu2204-cis-l1-tart-ubuntu/TEST-RESULTS.md),
[24.04](results/ubuntu2404-cis-l1-tart/TEST-RESULTS.md),
[26.04](results/ubuntu2604-cis-l1-tart/TEST-RESULTS.md). The images are built from
Ubuntu's arm64 cloud images (22.04.5, 24.04.5, 26.04.1) with the Tart guest agent,
user `admin` with a locked password, and IPv6 turned off in netplan (the kernel keeps
its IPv6 sysctls, so the CIS IPv6 checks still apply).

| Release | Pass before | Pass after | After a reboot | Pass to fail |
|---|---|---|---|---|
| 22.04 | 185 / 286 | 277 | 277 | 0 |
| 24.04 | 185 / 307 | 297 | 297 | 0 |
| 26.04 | 187 / 319 | 310 | 310 | 0 |

- **Shut VMs down from inside the guest** (`sync; systemctl poweroff`) before cloning
  or rebooting them. `tart stop` force-kills a VM after its timeout, and a first 24.04
  run came back with NUL-filled blocks in `pwquality.conf`, `sudoers`,
  `sysctl.conf` and `journald.conf`. With a clean shutdown, no config file had NUL
  bytes after the reboot.
- **22.04** matches the Cirrus Labs run above after remediation and after a reboot.
  `os_accounts_password_set_max_life_existing` passes before remediation here only
  because `admin` has a locked password.
- **Fixed on the VM, not in a container:** Yama `ptrace_scope` and
  `cis_sysctl_apparmor_restrict_unprivileged_unconfined` (24.04, 26.04), timesyncd
  (24.04) and chrony (26.04).
- **Hollow passes confirmed** on 24.04 and 26.04 (pass in the container, fail on the
  VM before remediation): the 22.04 list above (except the grub.cfg and max-life
  rules), plus `cis_cron_yearly`, `networking_service_ufw_enabled` and
  `os_all_apparmor_profiles_in_enforce_complain_mode`, and on 26.04 `cis_update_notifier_motd_timer` and
  `services_chronyd_run_as_chrony_user`. All are fixed by their scripts except ufw
  and AppArmor below.
- **AppArmor profiles rule excluded on 24.04 and 26.04.** Both ship about 90 profiles
  with `flags=(unconfined)` (applications allowed to use unprivileged user
  namespaces), which osquery reports as mode `unconfined`, so
  `os_all_apparmor_profiles_in_enforce_complain_mode` fails on every stock install.
  NIST's fix loads missing profiles in complain mode but leaves existing ones alone.
  NIST tags the rule `cis_lvl1`, but the CIS 24.04 and 26.04 benchmarks have only
  1.3.1.3 (all profiles enforcing), which is Level 2, so the rule is now in the
  profiles' `exclude` list. The runs above predate the exclusion.
- **26.04 `/tmp` is a tmpfs from systemd's `tmp.mount`**, with no `/etc/fstab`
  line. `os_partition_tmp_ensure` passes, but NIST's `os_mount_option_tmp_noexec` fix
  exits 1 ("not even in /etc/fstab"). A `tmp.mount` drop-in would be the fix there.
- **Still failing after remediation on all three:** ufw and the empty-password fix
  (section 5), and the check-only rules.

### 22.04, 24.04 and 26.04 desktop (Tart, server image plus `ubuntu-desktop`)

Results: [22.04](results/ubuntu2204-cis-l1-tart-desktop/TEST-RESULTS.md),
[24.04](results/ubuntu2404-cis-l1-tart-desktop/TEST-RESULTS.md),
[26.04](results/ubuntu2604-cis-l1-tart-desktop/TEST-RESULTS.md). Each is the
release's server image above with the `ubuntu-desktop` metapackage installed.

| Release | Pass before | Pass after | After a reboot | Pass to fail |
|---|---|---|---|---|
| 22.04 | 178 / 286 | 277 | 277 | 0 |
| 24.04 | 179 / 307 | 297 | 297 | 0 |
| 26.04 | 181 / 318 | 310 | 310 | 0 |

- **After remediation each matches its server run exactly** (26.04 without the
  AppArmor profiles rule, which was excluded by then).
- **GNOME rules confirmed:** `cis_gdm_automount`, `cis_gdm_autorun_never`,
  `cis_gdm_banner`, `cis_gdm_disable_user_list` and `os_gnome_screenlock_enabled` pass
  hollowly on a server (no GDM). On the desktops they fail before remediation and their
  dconf scripts fix them.
- **GDM still starts after remediation:** on all three, after the reboot, `gdm` is
  active, the default target is `graphical.target` and the greeter's `gnome-shell` is
  running.
- **The desktop ships cups, avahi and the openldap clients**, so
  `services_package_cups_removed`, `services_package_avahi_removed`,
  `services_package_openldap_clients_removed` and the two service rules fail before
  remediation. They're check-only in the profiles (removing printing or discovery
  from workstations is a site decision), but `run_test.sh` runs every script, so the
  test removed them.
- **pwquality comes with the desktop:** `pwpolicy_pwquality_installed`,
  `cis_pam_pwquality_enabled`, `cis_pam_unix_use_authtok` (and on 24.04 and 26.04
  `cis_pkg_cracklib_runtime`) already pass before remediation.
- **26.04 desktop networking:** `ubuntu-desktop` makes NetworkManager netplan's
  renderer. On 26.04 netplan then writes no networkd file for a cloud-init NIC, and
  systemd-networkd falls back to dracut's catch-all
  `/run/systemd/network/zzzz-dracut-default.network` (`DHCP=yes`, IPv6 on), which
  NetworkManager adopts as an external connection. The test image pins the NIC to
  networkd to keep IPv6 off (see [tart/build_images.sh](tart/build_images.sh)). Not a
  CIS finding, but a surprise on 26.04 hosts converted from server to desktop.
- **24.04 desktop:** `systemd-networkd-wait-online.service` fails at boot, because
  NetworkManager runs the NIC and networkd waits for nothing. It fails the same way
  before remediation, from the image, not the fixes.

## 1. Things a container machine can't exercise

| Area | Policies | What happened in the container | Check on the VM |
|---|---|---|---|
| AppArmor | `os_all_apparmor_profiles_in_enforce_complain_mode` (22.04; excluded on 24.04 and 26.04, see the 24.04 VM results), `os_grub2_enable_apparmor`, `cis_sysctl_apparmor_restrict_unprivileged_unconfined` (24.04, 26.04), `os_package_apparmor_installed` | No AppArmor in the container kernel. The profiles check passed before remediation (empty table) and failed after | Profiles load in enforce/complain, the sysctl sticks, GRUB has `apparmor=1 security=apparmor` after `update-grub` and a reboot |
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
