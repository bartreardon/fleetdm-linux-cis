# NIST SCP Linux → Fleet GitOps

Turns the [NIST Security Compliance Project for Linux](https://github.com/usnistgov/linux_security)
rules into Fleet policies (osquery checks) with remediation scripts, laid out
so they drop into a Fleet GitOps repo.

The NIST rules carry remediation scripts (from the SCAP Security Guide) but
**no check logic**: every `check:` in the repo is a placeholder. So
`nist_to_fleet.py` derives an osquery check from what each fix does (the fix
*is* the desired end state), or uses a hand-written check from
`checks/ubuntu.yml`. Rules that fit neither are listed as skipped in the
coverage report rather than guessed at.

CIS recommendations that no NIST rule covers (the NIST rules predate the current
benchmarks) get hand-written checks from `checks/cis_ubuntu.yml`, written from
each recommendation's audit procedure.

## What you get

For each profile (`profiles/*.yml`), for example `ubuntu2204-cis-l1`:

```
out/
  labels/nist-ubuntu2204-cis-l1.yml                       # "Ubuntu 22.04" dynamic label
  platforms/linux/policies/nist-ubuntu2204-cis-l1/        # one file per rule, by NIST group:
    networking/ os/ pwpolicy/ services/ ssh/              #   e.g. ssh/ssh_sshd_set_max_auth_tries.yml
  platforms/linux/scripts/nist-ubuntu2204-cis-l1/*.sh     # NIST fix per rule
  platforms/linux/reports/nist-linux-evidence.yml         # daily evidence reports
  fleets/example-ubuntu2204-cis-l1.yml                    # how to wire it into a fleet
  COVERAGE-ubuntu2204-cis-l1.md                           # every rule: status, CIS number, reason
  ee/cis/ubuntu-22.04/                                    # same checks in Fleet's own CIS layout (below)
out-monitor/                                              # same as out/, but every policy check-only
```

| Profile | Rules | Auto-remediate | Check-only | Skipped | Excluded by choice |
|---|---|---|---|---|---|
| Ubuntu 22.04 CIS L1 | 231 | 148 | 60 | 7 | 16 |
| Ubuntu 24.04 CIS L1 | 235 | 152 | 60 | 7 | 16 |
| Ubuntu 26.04 CIS L1 (from 24.04 rules) | 235 | 153 | 61 | 7 | 14 |

- **Auto-remediate**: the policy has `run_script`, so Fleet runs the NIST fix when a host fails.
- **Check-only**: the policy reports pass/fail only. If a script exists it's in the
  fleet's script library for a manual run. These are fixes that can disrupt hosts
  (package removals, remounts, PAM/su changes, SSH root login, home-directory
  ownership) or that need a human decision (duplicate UIDs, GRUB password).
- **Skipped**: no reliable osquery check: whole-filesystem walks, root's `PATH`,
  per-user dotfile globs.

## Fleet CIS benchmark layout

Fleet ships CIS benchmarks for macOS and Windows in
[`fleetdm/fleet` `ee/cis/`](https://github.com/fleetdm/fleet/tree/main/ee/cis), but none for Linux.
Each profile also writes `out/ee/cis/<os>/` in that layout:

```
ee/cis/ubuntu-24.04/
  cis-policy-queries.yml     # one `apiVersion: v1 / kind: policy` document per CIS recommendation (cis_id)
  README.md                  # benchmark version, sections covered, limitations, org decisions
  test/scripts/CIS_<id>.sh   # pass-only: the NIST remediation(s) for that recommendation
```

- Policies follow Fleet's conventions: `name: CIS - <recommendation title>`, with
  `(Fleetd Required)` when the query uses a fleetd table; `cis_id`; `platform: linux`;
  `tags: compliance, CIS, CIS_Level1`. Where several NIST rules map to one
  recommendation (e.g. the sshd_config owner, group and mode rules under 5.1.1), the
  policy requires all of them. Where one NIST rule covers several recommendations
  (the ufw default-deny check covers incoming 4.1.3 and routed 4.1.5), `cis_id`
  lists them all.
- **CIS numbers.** The NIST rules don't include them. They come from the current
  benchmarks (CIS Ubuntu 22.04 v3.0.0, 24.04 v2.0.0, 26.04 v1.0.0), via
  `cis/cis_ubuntu<ver>.yml`. See [Sources](#sources) and [cis/README.md](cis/README.md).
- Level 1 automated recommendations with a policy: 226 of 235 for 22.04, 244 of
  250 for 24.04, 255 of 260 for 26.04. The rest belong to a profile choice you
  didn't make (chrony vs timesyncd, journald vs rsyslog), or need a full
  filesystem walk or root's login PATH, which a recurring osquery policy can't
  do. Each `README.md` lists them, and the recommendations only partly covered.
- This is a starting point for a contribution to Fleet, not a drop-in. Fleet's CIS
  policies are written from the CIS PDF, with CIS's descriptions and fail/pass test
  scripts run by `tools/cis/cis-test-runner.py`, which only drives macOS VMs. These
  use NIST's descriptions (or our own, for hand-written checks) and have pass-only scripts.
- Use either this or the GitOps output on a Fleet instance, not both. The checks
  are the same, so you'd get every check twice. `cis-policy-queries.yml` is for
  `fleetctl apply -f`, which doesn't fit a GitOps-managed instance.

## Ubuntu 26.04

NIST has no 26.04 rules yet. `profiles/ubuntu2604-cis-l1.yml` reads the 24.04 rules
(`nist_os_version: "2404"`), numbers them after the CIS Ubuntu 26.04 benchmark
v1.0.0, and adjusts for what changed in 26.04:

| Change in 26.04 | What the profile does |
|---|---|
| chrony replaces systemd-timesyncd as the default | `choices.time_sync: chrony` (3 chrony rules instead of 1 timesyncd rule) |
| OpenSSH 10 offers post-quantum key exchange | `mlkem768x25519-sha256` added to `sshd_strong_kex`, so the KEX fix keeps it |
| systemd no longer reads `/etc/sysctl.conf` at boot (since 24.10) | `sysctl_persist_file: /etc/sysctl.d/60-nist-hardening.conf`: sysctl fixes write there and comment the key out of `/etc/sysctl.conf`; checks don't count `/etc/sysctl.conf` as persisted |
| sudo is sudo-rs | `os_sudo_installed` accepts `sudo`, `sudo-rs` or `sudo.ws`. sudo-rs rejects `Defaults logfile`, so the sudo log rule follows CIS 26.04: pass when sudo events reach journald or rsyslog (or a logfile is set on classic sudo); no script |
| AIDE 0.19 renamed `database=` to `database_in=` | `os_aide_build_db` is overridden: the fix removes the `database=` line NIST's 24.04 fix appends (it breaks aide's config), and the check fails hosts that have it |

Tested only in a container machine, not on a real 26.04 host (see [tests/VM-VERIFICATION.md](tests/VM-VERIFICATION.md)). Still to check there:
- `Defaults use_pty` under sudo-rs.
- Whether rsyslog is still installed by default. If it isn't, the rsyslog policies will install it.
- That the coreutils replacements (Rust) run the file permission fixes the same way.

## Sources

| What | Source | In this repo |
|---|---|---|
| Rules and remediation scripts | [usnistgov/linux_security](https://github.com/usnistgov/linux_security) (NIST SCP Linux; scripts from the SCAP Security Guide). Last upstream commit June 2025 | Cloned next to this repo, not copied (see Quick start) |
| CIS recommendation numbers, titles, levels | The CIS Ubuntu benchmark PDFs: 22.04 v3.0.0, 24.04 v2.0.0, 26.04 v1.0.0 | Numbers, titles and levels only, in `cis/cis_ubuntu<ver>.yml`. No CIS text |
| Links from CIS recommendations to SSG rules | [ComplianceAsCode](https://github.com/ComplianceAsCode/content) control files (CIS 22.04 v2.0.0, 24.04 v1.0.0), plus hand-checked `cis/rule_map.yml` for what changed since | `cis/ComplianceAsCode/` (BSD-3-Clause) |
| Checks for recommendations no NIST rule covers | Written from the audit procedures in the same CIS PDFs | `checks/cis_ubuntu.yml`: our own SQL, scripts and wording. No CIS text |
| Output layout and policy conventions | Fleet's macOS/Windows CIS benchmarks, [`fleetdm/fleet` `ee/cis/`](https://github.com/fleetdm/fleet/tree/main/ee/cis) (`CIS-BENCHMARKS.md`) | - |

The NIST rules are older than these benchmarks. They follow the SSG's mapping of
the earlier CIS versions, so recommendations that are new in the current
benchmarks often have no NIST rule. Each `out/ee/cis/<os>/README.md` lists those.

**CIS benchmark PDFs are not in this repo,** and must not be committed: CIS's
terms don't allow hosting them anywhere else. You only need them to rebuild
`cis/cis_ubuntu<ver>.yml` (for example, for a new benchmark version) or to check
a policy against the benchmark text. Download them yourself from
[cisecurity.org](https://www.cisecurity.org/cis-benchmarks) into `CIS_Benchmarks/`,
which is gitignored. Then follow [cis/README.md](cis/README.md#rebuilding).

## Quick start

```bash
git clone https://github.com/usnistgov/linux_security ../linux_security
python3 -m pip install pyyaml        # Python 3.12 or later
python3 nist_to_fleet.py --nist-repo ../linux_security \
  --profile profiles/ubuntu2204-cis-l1.yml --out out/
```

Then in your GitOps repo:

1. Copy `out/platforms/` and `out/labels/` in.
2. Add the label to `default.yml`. Labels are global, and once `labels:` is present, any
   label missing from it is deleted, so append to your existing list:
   ```yaml
   labels:
     - path: ./labels/nist-ubuntu2204-cis-l1.yml
   ```
3. In the fleet file for your Linux hosts, add the entries from
   `out/fleets/example-*.yml`: one `policies` glob per group folder, the
   `reports` path, and the `controls.scripts` glob. Every `run_script` path must
   also be declared in that fleet's `controls.scripts`, or GitOps rejects it.
   Each policy file's `run_script.path` is relative to that file
   (`../../../scripts/...`), so keep the folder structure as generated.
4. `fleetctl gitops -f default.yml -f fleets/<linux>.yml --dry-run`, then apply.

To generate all three: `--profile profiles/ubuntu2204-cis-l1.yml --profile profiles/ubuntu2404-cis-l1.yml --profile profiles/ubuntu2604-cis-l1.yml`.

### Requirements

- **fleetd** on the hosts. Checks use two fleetd tables: `file_lines` (config
  files) and `fleetd_sshd_config` (the effective sshd configuration from
  `sshd -G`, so drop-ins in `sshd_config.d/` count). Before rolling out, confirm
  that `SELECT * FROM fleetd_sshd_config LIMIT 1;` works on a host as a live query.
- **Scripts enabled** in fleetd (`--enable-scripts`, or the package option).
- **Fleet Premium** for `run_script` automations. On Free, set
  `automatic_remediation: false` and use the policies as checks.

## Rolling out safely

1. **Monitor mode.** Apply `out-monitor/` first. It's generated with `--monitor`:
   every policy is check-only (no `run_script`), whatever the profiles say, and the
   scripts are still in the fleet's script library for a manual run from a host's
   Scripts tab. Policy names are the same as in `out/`, so switching a fleet over
   later keeps each policy's pass/fail history.
   ```bash
   python3 nist_to_fleet.py --nist-repo ../linux_security --monitor \
     --profile profiles/ubuntu2404-cis-l1.yml --out out-monitor/
   ```
   To make one profile permanently check-only instead, set `automatic_remediation: false` in it.
2. Apply `out/` to a pilot fleet of disposable hosts, and watch script results in Fleet.
3. Move rules between `check_only` and auto in the profile as you gain confidence,
   then regenerate.

Only change automations through the files: on a GitOps-managed instance, the next
`fleetctl gitops` run reverts any change made in the Fleet UI.

The SSH scripts are wrapped: they back up `sshd_config` and `sshd_config.d`,
run `sshd -t`, roll back on failure, then reload sshd.

## Tuning a profile

| Key | What it does |
|---|---|
| `tag` | NIST rule tag to select: `cis_lvl1`, `cis_lvl2`, `800-53r4_low`/`moderate`/`high` |
| `choices` / `alternatives` | Pick one firewall (ufw/nftables/iptables), one time service (timesyncd/chrony) and one logging method (rsyslog/journald); rules for the alternatives you didn't pick are excluded. The current CIS benchmarks cover ufw only, so the nftables and iptables rules have no CIS number |
| `params` | Values for variables the upstream fixes leave empty (`var_x=''`); checks use the same values. Without one, that rule's fix isn't emitted, because running it would write an empty value |
| `check_only`, `check_only_methods` | Keep these fixes out of `run_script` |
| `exclude` | Drop rules entirely |
| `automatic_remediation` | `false` makes everything check-only |
| `overrides` | Hand-written checks for this profile only; same format as `checks/ubuntu.yml`, and they win |
| `cis_overrides` | Entries that replace or add to `checks/cis_ubuntu.yml` for this profile (same format) |
| `nist_os_version` | Read the NIST rules for another release (26.04 reads 24.04's) |
| `sysctl_persist_file` | Persist sysctl fixes in this `sysctl.d` file instead of `/etc/sysctl.conf` |
| `cis.controls`, `cis.fleet_dir` | CIS numbering source, and the `out/ee/cis/<fleet_dir>/` output |

New OS version: copy a profile and change `id`, `os_version`, the label and
`policy_prefix`. The NIST repo has Ubuntu 20.04/22.04/24.04 and RHEL 8/9/10.
RHEL needs an `rpm_packages` variant of the package/gate logic, which isn't written yet.

## How checks are derived

| Translator | From the fix | osquery check |
|---|---|---|
| package | `apt-get install/remove -y PKG` | `deb_packages` status |
| sysctl | `sysctl -w KEY=VAL` | `system_controls` runtime value **and** persisted in `sysctl.conf`/`sysctl.d` with no conflicting value |
| sshd | sets `Keyword value` in sshd config | `fleetd_sshd_config` effective value (numeric limits checked as 1..N) |
| kernel_module | `install MOD /bin/false` in modprobe.d | not loaded (`kernel_modules`) + `install`/`blacklist` lines present |
| mount_option | adds an option to `/etc/fstab` | `mounts` flags (passes when the path isn't a separate mount) |
| systemd | enable / mask a unit | `systemd_units` active + unit file state |
| file | `chown`/`chgrp`/`chmod u-…` | `file` uid/gid/mode bits |
| keyvalue, lineinfile | sets `KEY = VALUE` in a config file | `file_lines` value, numeric comparisons where the setting is a limit |
| override | `checks/ubuntu.yml` | hand-written |
| cis | no NIST rule: `checks/cis_ubuntu.yml` | hand-written from the CIS audit; kinds for kernel modules, sysctls, mount options, file access, unused services, sshd settings and GNOME (dconf) settings generate the query and script, or the entry gives SQL |

When a fix only applies if a package is installed (e.g. postfix settings),
the check passes on hosts without that package, matching the upstream SSG check.

Checks mirror the **NIST fix's** end state, which is sometimes stricter than CIS
(e.g. NIST's 24.04 fix sets `/etc/shadow` to `0000`; CIS accepts `0640`). Edit
the override or exclude the rule if you follow CIS literally.

## Testing

`tests/run_test.sh <profile-id> [machine]` runs a profile end to end on a
**disposable** Ubuntu machine with osquery installed:

1. Evaluate every policy.
2. Run every script.
3. Evaluate again.

It writes `tests/results/<profile>/TEST-RESULTS.md` for the container backend and
`tests/results/<profile>-<tag>/TEST-RESULTS.md` for others, where the tag is
`TEST_RESULTS_TAG` or the backend name. It won't overwrite an existing results
directory unless `TEST_RESULTS_OVERWRITE=1`.
Plain osquery lacks fleetd's tables, so the runner creates temp tables with the
same names from the host's real data (`sshd -G`, file contents) and runs the
policy SQL unchanged.

`TEST_BACKEND` picks how the machine is reached (`tests/backend.sh`):

| Backend | Where | Notes |
|---|---|---|
| `container` (default) | macOS | Apple `container` machine; the image needs systemd as PID 1 |
| `tart` | macOS | Tart VM via `tart exec`; the image needs the Tart guest agent and passwordless sudo |
| `docker` | macOS, Linux | Container booting systemd. Unprivileged, so sysctl and kernel-module fixes fail; use a VM for full coverage |
| `local` | Linux | The machine you run it on, e.g. a throwaway VM. Needs `TEST_LOCAL_CONFIRM=change-this-host` |

Some fixes chmod/chown across every mounted filesystem and lock accounts, so the
scripts refuse a machine that can see your home directory (a container machine
with a home mount, a Tart VM with shared directories, a Docker bind mount over or
inside `$HOME`).

```bash
# Apple container (macOS)
tests/setup_test_machine.sh local/ubuntu-machine:latest nist-test
NIST_REPO=../linux_security tests/run_test.sh ubuntu2404-cis-l1 nist-test

# Tart (macOS)
TEST_BACKEND=tart tests/setup_test_machine.sh ghcr.io/cirruslabs/ubuntu:latest nist-test
TEST_BACKEND=tart NIST_REPO=../linux_security tests/run_test.sh ubuntu2404-cis-l1 nist-test

# Docker (macOS or Linux): an Ubuntu image that boots /sbin/init
TEST_BACKEND=docker tests/setup_test_machine.sh <systemd-ubuntu-image> nist-test
TEST_BACKEND=docker NIST_REPO=../linux_security tests/run_test.sh ubuntu2404-cis-l1 nist-test

# On a throwaway Linux VM itself
export TEST_BACKEND=local TEST_LOCAL_CONFIRM=change-this-host
tests/setup_test_machine.sh -
NIST_REPO=../linux_security tests/run_test.sh ubuntu2404-cis-l1
```

Only the `container` backend has been run so far; the others are written but untested.

Last run: CIS L1 on a fresh container machine per release. 22.04 and 26.04 were built
from [tests/Containerfile.ubuntu](tests/Containerfile.ubuntu) (`VARIANT=base`), and
24.04 from an equivalent image. Details are in `tests/results/<profile>/TEST-RESULTS.md`
([22.04](tests/results/ubuntu2204-cis-l1/TEST-RESULTS.md),
[24.04](tests/results/ubuntu2404-cis-l1/TEST-RESULTS.md),
[26.04](tests/results/ubuntu2604-cis-l1/TEST-RESULTS.md)).

| | 22.04 | 24.04 | 26.04 |
|---|---|---|---|
| Policies | 286 | 307 | 319 |
| Passing before remediation | 185 | 186 | 190 |
| Passing after running every script | 273 | 293 | 306 |
| Fixed by their script | 87 | 106 | 115 |
| Query errors | 0 | 0 | 0 |

All 2199 generated scripts (every profile and mode) pass `bash -n`.

Still failing afterwards (13 to 14 per release):
- **Check-only by design (no script, or a human decides):** GRUB password, separate
  `/tmp`, SSH user allow-list, time server choice, Ubuntu name in the login banner,
  world-readable files in `/var/log`. These are real findings on the stock image.
- **PAM faillock in the stack:** nothing enables pam_faillock, so the faillock.conf
  settings have no effect. It's a candidate for a CIS-based remediation, to be tested
  on a VM.
- **ufw enabled:** the NIST script enables the unit, but ufw itself must be switched on
  with `ufw enable` after allow rules exist.
- **Empty-password PAM fix:** NIST's fix adds a `cac_unix` profile that conflicts with
  `unix`, so pam-auth-update refuses to apply it (every release).
- **The test machine, not the checks:** in a container the time-sync service
  (timesyncd, or chrony on 26.04) is skipped by its start condition, and the kernel
  has no AppArmor or Yama. On 26.04 there's also no `/tmp` line in fstab for the
  noexec fix to edit.

These runs found and fixed problems that a single 24.04 machine couldn't show:
- 22.04's aide-common schedules the AIDE check from `/etc/cron.daily/aide`, not a
  systemd timer, so 22.04 gets its own check (`cis_aide_regular_check_cron`) that
  accepts a cron job, as CIS 22.04 does.
- AIDE 0.19 (26.04) renamed `database=` to `database_in=`. The NIST 24.04 fix appends
  `database=`, which made aide reject its whole config; the 26.04 profile overrides
  that fix and fails hosts that carry the old line.
- sudo-rs, the 26.04 default, has no `Defaults logfile=`, so the NIST check could
  never pass. The 26.04 profile follows CIS 26.04 instead: sudo events reaching
  journald or rsyslog pass, as does a logfile on classic sudo.
- NIST has no 22.04 fix for password history. The pam_pwhistory checks now run a
  script that writes the same `cac_pwhistory` pam-auth-update profile as NIST's
  24.04 fix (a no-op where that fix already ran).

What a container can't prove, and the fixes and open problems to check on real VMs,
are listed in [tests/VM-VERIFICATION.md](tests/VM-VERIFICATION.md).

## Caveats

- `os_ensure_no_shell_for_system_accounts` treats **every UID below 1000** as a
  system account and sets its shell to `nologin`. In testing it locked out the
  machine's login user (UID 501). It's check-only for that reason; don't
  automate it where real users have low UIDs.

- The NIST repo is a work in progress (last commit June 2025). Its CIS tags are the
  SCAP Security Guide's mapping, not CIS's benchmark text, so don't present the
  results as an official CIS Benchmark.
- Policy queries check configuration on disk plus runtime state where osquery can
  see it. Settings that need a reboot (GRUB/AppArmor kernel arguments) pass once
  configured, before the reboot.
- `fleetd_sshd_config` returns nothing on hosts without sshd. SSH checks pass
  there; that's intentional.
