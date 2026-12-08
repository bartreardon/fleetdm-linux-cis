# CIS section mapping

The NIST rules carry no CIS section numbers. Fleet's own CIS benchmarks
(`fleetdm/fleet` `ee/cis/`) key every policy on one (`cis_id`), so
`nist_to_fleet.py` maps each NIST rule to the CIS recommendations it covers:

1. NIST rule -> SCAP Security Guide (SSG) rule id: the NIST id minus its group
   prefix (`ssh_sshd_set_max_auth_tries` -> `sshd_set_max_auth_tries`), else the
   SSG rule with the same fix script or title in the SSG guide bundled in the NIST
   repo (`resources/ssg-ubuntu<ver>-guide-cis_level2_server.html`), else
   `aliases.yml`.
2. SSG rule id -> CIS recommendation number, title and level: `cis_ubuntu<ver>.yml`.

## Files

| File | What it is |
|---|---|
| `cis_ubuntu2204.yml` | CIS Ubuntu Linux 22.04 LTS Benchmark **v3.0.0** |
| `cis_ubuntu2404.yml` | CIS Ubuntu Linux 24.04 LTS Benchmark **v2.0.0** |
| `cis_ubuntu2604.yml` | CIS Ubuntu Linux 26.04 LTS Benchmark **v1.0.0** |
| `rule_map.yml` | Hand-checked SSG rule ids for recommendations that are new, split, merged or retitled since the ComplianceAsCode files |
| `build_controls.py` | Builds `cis_ubuntu<ver>.yml` from a benchmark PDF |
| `ComplianceAsCode/` | Unmodified ComplianceAsCode control files (CIS 22.04 v2.0.0, 24.04 v1.0.0), the starting point for the SSG rule ids. BSD-3-Clause, see `ComplianceAsCode/LICENSE` |
| `aliases.yml` | NIST rule id -> SSG rule id, where step 1 can't find it |

Recommendations with no SSG rule that a NIST rule implements get hand-written
checks in `../checks/cis_ubuntu.yml`, matched by title.

The `cis_ubuntu<ver>.yml` files use ComplianceAsCode's control-file format. They
hold each recommendation's number, title, assessment status (Automated/Manual),
profile levels, and SSG rule ids. They contain no CIS benchmark text (descriptions,
rationale, audit or remediation).

## Where the numbers come from

ComplianceAsCode's CIS mappings lag the benchmarks: they stop at 22.04 v2.0.0 and
24.04 v1.0.0, and there is none for 26.04. CIS has since restructured the
benchmarks. Sysctls are now one recommendation per key, the firewall section covers
ufw only, file permission recommendations are retitled "Ensure access to …", and
there are new apt, kernel and journald recommendations. So `build_controls.py`
reads the numbers, titles and levels straight from the benchmark PDF. It links
each recommendation to SSG rule ids:

1. `rule_map.yml`, by recommendation title;
2. else the ComplianceAsCode recommendation with the same title, with
   "permissions on X" treated as "access to X";
3. else the sysctl key or kernel module named in the title, if an SSG rule for
   it exists.

Recommendations with none of these have no SSG rule, so no NIST rule can cover
them. They show up under "Automated recommendations without a policy" in each
`out/ee/cis/<os>/README.md`.

The PDF's Summary Table appendix is the full recommendation list. A
recommendation that is listed there but has no page of its own (24.04 v2.0.0
has no page for 1.5.10) gets its levels from `_levels` in `rule_map.yml`.

## Rebuilding

The PDFs aren't in this repo: CIS's terms don't allow redistributing them.
Download them yourself from [cisecurity.org](https://www.cisecurity.org/cis-benchmarks)
(free registration for the PDFs; SecureSuite members can also use CIS WorkBench) into
`CIS_Benchmarks/`, which is gitignored. You also need `pdftotext` (poppler:
`brew install poppler` or `apt install poppler-utils`).

```bash
B=cis/ComplianceAsCode
python3 cis/build_controls.py --pdf CIS_Benchmarks/CIS_Ubuntu_Linux_22.04_LTS_Benchmark_v3.0.0.pdf \
  --base $B/cis_ubuntu2204.yml --base $B/cis_ubuntu2404.yml --product ubuntu2204 --out cis/cis_ubuntu2204.yml
python3 cis/build_controls.py --pdf CIS_Benchmarks/CIS_Ubuntu_Linux_24.04_LTS_Benchmark_v2.0.0.pdf \
  --base $B/cis_ubuntu2404.yml --base $B/cis_ubuntu2204.yml --product ubuntu2404 --out cis/cis_ubuntu2404.yml
python3 cis/build_controls.py --pdf CIS_Benchmarks/CIS_Ubuntu_Linux_26.04_LTS_Benchmark_v1.0.0.pdf \
  --base $B/cis_ubuntu2404.yml --base $B/cis_ubuntu2204.yml --product ubuntu2604 --out cis/cis_ubuntu2604.yml
```

Add `--report` to list how each recommendation got its rule ids (`map`, `title`,
`guess` or `none`). For a new benchmark version, rebuild, check every `none`
line, and add each one to `rule_map.yml`, with `[]` if no SSG rule fits. Then
regenerate the policies.

To refresh the ComplianceAsCode starting point:

```bash
for v in 2204 2404; do curl -fsSLo cis/ComplianceAsCode/cis_ubuntu$v.yml https://raw.githubusercontent.com/ComplianceAsCode/content/master/controls/cis_ubuntu$v.yml; done
```

The current copies are from `ComplianceAsCode/content` master @ 9fba127e4443 (2026-02-25).
