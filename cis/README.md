# CIS section mapping

The NIST rules carry no CIS section numbers. Fleet's own CIS benchmarks
(`fleetdm/fleet` `ee/cis/`) key every policy on one (`cis_id`), so
`nist_to_fleet.py` maps each NIST rule to the CIS recommendations it covers:

1. NIST rule -> SCAP Security Guide (SSG) rule id: the NIST id minus its group
   prefix (`ssh_sshd_set_max_auth_tries` -> `sshd_set_max_auth_tries`), else the
   SSG rule with the same fix script or title in the SSG guide bundled in the NIST
   repo (`resources/ssg-ubuntu<ver>-guide-cis_level2_server.html`), else
   `aliases.yml`.
2. SSG rule id -> CIS section, number, title and level: `cis_ubuntu<ver>.yml`.

`cis_ubuntu2204.yml` and `cis_ubuntu2404.yml` are unmodified copies of
ComplianceAsCode's control files (BSD-3-Clause, see `LICENSE-ComplianceAsCode`),
taken from `ComplianceAsCode/content` master @ 9fba127e4443 (2026-02-25):
CIS Ubuntu 22.04 LTS v2.0.0 and CIS Ubuntu 24.04 LTS v1.0.0. The titles are CIS's
recommendation titles; the CIS benchmark text itself is not included.

Refresh:

```bash
for v in 2204 2404; do curl -fsSLo cis/cis_ubuntu$v.yml https://raw.githubusercontent.com/ComplianceAsCode/content/master/controls/cis_ubuntu$v.yml; done
```

There is no ComplianceAsCode mapping for Ubuntu 26.04 yet; that profile uses the
24.04 numbering.
