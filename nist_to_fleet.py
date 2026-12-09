#!/usr/bin/env python3
"""Generate Fleet GitOps policies + remediation scripts from the NIST
Security Compliance Project for Linux (usnistgov/linux_security).

The NIST rules carry remediation scripts (from the SCAP Security Guide) but no
check logic, so this tool derives an osquery check for each rule from what its
fix does (the fix *is* the desired end state), or takes a hand-written check
from checks/<os_family>.yml. Rules that fit neither are listed as skipped in
the coverage report rather than guessed at.

Usage:
    python3 nist_to_fleet.py --nist-repo ../linux_security \
        --profile profiles/ubuntu2204-cis-l1.yml --out out/

Add --monitor to make every policy check-only (no automatic remediation).
"""
from __future__ import annotations

import argparse
import glob
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent

# --------------------------------------------------------------------------
# YAML output helpers
# --------------------------------------------------------------------------


class _Literal(str):
    pass


def _literal_repr(dumper, data):
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")


yaml.add_representer(_Literal, _literal_repr, Dumper=yaml.SafeDumper)


def dump_yaml(obj) -> str:
    return yaml.safe_dump(obj, sort_keys=False, allow_unicode=True, width=100)


def q(s: str) -> str:
    """Quote a value as an SQL string literal."""
    return "'" + str(s).replace("'", "''") + "'"


def re_lit(s: str) -> str:
    """Escape text for use inside an ECMAScript regex (osquery regex_match)."""
    return re.sub(r"([.^$*+?()\[\]{}|\\/])", r"\\\1", s)


# --------------------------------------------------------------------------
# Rule model
# --------------------------------------------------------------------------


@dataclass
class Rule:
    id: str
    title: str
    discussion: str
    group: str  # NIST rule directory (audit, os, ssh, ...)
    tags: list
    refs: dict
    severity: str
    fix_raw: str  # as stored in the NIST rule (None/'' if absent)
    fix: str = ""  # cleaned + params filled
    unresolved_vars: list = field(default_factory=list)
    source: str = "nist"  # nist | cis (hand-written check for a CIS recommendation, checks/cis_<os>.yml)


@dataclass
class Result:
    rule: Rule
    status: str  # auto | check_only | skipped | excluded
    query: str = ""
    method: str = ""  # translator or 'override'
    script: str = ""  # script body ('' = no script)
    reason: str = ""
    resolution: str = ""
    cis: list = field(default_factory=list)  # CIS controls (dicts from cis/cis_<os>.yml)


# --------------------------------------------------------------------------
# CIS section mapping (see cis/README.md)
# --------------------------------------------------------------------------


def _norm_fix(s: str) -> str:
    s = re.sub(r"^\[source,bash\]\s*\n---\s*\n?", "", s.strip())
    # drop variable assignment lines (values differ between NIST and the guide),
    # but not commands with an env prefix like `DEBIAN_FRONTEND=x apt-get ...`
    s = re.sub(r"(?m)^\s*[A-Za-z_]\w*=('[^']*'|\"[^\"]*\"|\S*)\s*$", "", s.rstrip("-\n"))
    return re.sub(r"\s+", "", s)


class CisMap:
    """NIST rule -> SSG rule id -> CIS controls."""

    def __init__(self, controls_file: Path, guide_file: Path | None, aliases: dict):
        import html as _html

        doc = yaml.safe_load(open(controls_file))
        self.benchmark = f"{doc.get('title', doc.get('policy'))} v{doc.get('version', '?')}"
        self.controls = doc["controls"]
        for c in self.controls:
            t = " ".join(c["title"].split())
            m = re.search(r"\((Automated|Manual)\)\s*$", t)
            c["assessment"] = m.group(1) if m else "Automated"  # CIS's own assessment status
            c["title"] = re.sub(r"\s*\((Automated|Manual)\)?\s*$", "", t)
        self.ssg2cis: dict[str, list] = {}
        for c in self.controls:
            for r in c.get("rules") or []:
                if "=" not in r:
                    self.ssg2cis.setdefault(r, []).append(c)
        self.aliases = aliases
        self.resolved: dict[str, list] = {}  # NIST rule id -> SSG rule ids
        self.by_fix: dict[str, list] = {}
        self.by_title: dict[str, list] = {}
        self.guide_ids: set = set()
        if guide_file and guide_file.exists():
            h = guide_file.read_text(errors="replace")
            starts = [m for m in re.finditer(r'<tr data-tt-id="xccdf_org\.ssgproject\.content_rule_([^"]+)"', h)]
            for i, m in enumerate(starts):
                seg = h[m.end(): starts[i + 1].start() if i + 1 < len(starts) else len(h)]
                rid = m.group(1)
                self.guide_ids.add(rid)
                t = re.search(r'<span class="label label-default">Rule</span>\s*(.*?)\s*<a ', seg, re.S)
                if t:
                    self.by_title.setdefault(" ".join(_html.unescape(t.group(1)).split()).lower(), []).append(rid)
                sh = re.search(r"Remediation Shell script.*?<pre><code>(.*?)</code></pre>", seg, re.S)
                if sh:
                    self.by_fix.setdefault(_norm_fix(_html.unescape(sh.group(1))), []).append(rid)

    def lookup(self, rule: Rule) -> list:
        base = rule.id.split("_", 1)[1] if "_" in rule.id else rule.id
        if rule.id in self.aliases:
            cands = [self.aliases[rule.id]]
        elif base in self.ssg2cis or base in self.guide_ids:
            cands = [base]
        else:
            cands = (self.by_fix.get(_norm_fix(rule.fix_raw), []) if rule.fix_raw else []) or \
                self.by_title.get(rule.title.lower(), [])
        self.resolved[rule.id] = list(cands)
        seen, out = set(), []
        for s in cands:
            for c in self.ssg2cis.get(s, []):
                if c["id"] not in seen:
                    seen.add(c["id"])
                    out.append(c)
        return sorted(out, key=lambda c: cis_key(c["id"]))


def cis_key(cid: str):
    return [int(p) if p.isdigit() else p for p in str(cid).split(".")]


def load_cis(profile: dict, nist_repo: Path, family: str, nist_version: str) -> CisMap | None:
    cfg = profile.get("cis") or {}
    if not cfg.get("controls"):
        return None
    aliases_file = HERE / "cis" / "aliases.yml"
    aliases = (yaml.safe_load(open(aliases_file)) or {}) if aliases_file.exists() else {}
    guide = nist_repo / "resources" / f"ssg-{family}{nist_version}-guide-cis_level2_server.html"
    return CisMap(HERE / cfg["controls"], guide, aliases)


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------


def load_rules(nist_repo: Path, family: str, version: str, tag: str) -> list[Rule]:
    rules = []
    for f in sorted(glob.glob(str(nist_repo / "rules" / "*" / "*.yaml"))):
        with open(f, encoding="utf-8", errors="replace") as fh:
            r = yaml.safe_load(fh)
        if tag not in (r.get("tags") or []):
            continue
        osd = ((r.get("os_specifics") or {}).get(family) or {})
        v = osd.get(version) or osd.get(int(version)) if version.isdigit() else osd.get(version)
        if not isinstance(v, dict):
            continue
        refs = r.get("references") or {}
        fix = v.get("fix")
        if isinstance(fix, list):
            fix = "\n".join(map(str, fix))
        rules.append(
            Rule(
                id=r["id"],
                title=" ".join(str(r.get("title", r["id"])).split()),
                discussion=" ".join(str(r.get("discussion") or "").split()),
                group=Path(f).parent.name,
                tags=r.get("tags") or [],
                refs=refs,
                severity=str(v.get("severity") or ""),
                fix_raw=str(fix or ""),
            )
        )
    return rules


VAR_ASSIGN_EMPTY = re.compile(r"^(\s*)([A-Za-z_][A-Za-z0-9_]*)=''\s*$", re.M)


def clean_fix(rule: Rule, params: dict) -> None:
    body = rule.fix_raw.strip()
    if not body or body.startswith("N/A") or "N/A" in body[:20]:
        rule.fix = ""
        return
    body = re.sub(r"^\[source,bash\]\s*\n---\s*\n?", "", body)
    body = re.sub(r"\n---\s*$", "", body).strip("\n")

    unresolved = []

    def fill(m):
        name = m.group(2)
        if name in params and params[name] not in (None, ""):
            val = str(params[name]).replace("'", "'\\''")
            return f"{m.group(1)}{name}='{val}'"
        unresolved.append(name)  # an empty value would be written to config
        return m.group(0)

    rule.fix = VAR_ASSIGN_EMPTY.sub(fill, body)
    rule.unresolved_vars = unresolved


# --------------------------------------------------------------------------
# Fix-script analysis
# --------------------------------------------------------------------------

GATE_TAIL = re.compile(r"\n\s*else\s*\n\s*>&2 echo 'Remediation is not applicable, nothing was done'\s*\nfi\s*$")
DPKG_GATE = re.compile(r"dpkg-query --show --showformat='\$\{db:Status-Status\}(?:\\n|\n)' '([^']+)'")
ALWAYS_PRESENT = {"linux-base", "libpam-runtime", "login", "bash", "sudo"}


def split_gate(fix: str):
    """Return (gate_condition_text or '', inner_body)."""
    text = re.sub(r"^# Remediation is applicable only in certain platforms\n", "", fix)
    if GATE_TAIL.search(text) and text.startswith("if "):
        # gate condition runs to the first line ending in 'then'
        m = re.match(r"if (.*?);?\s*then\s*\n", text, re.S)
        if m:
            return m.group(1), GATE_TAIL.sub("", text[m.end():])
    return "", text


def gate_packages(gate: str) -> list[str]:
    """Packages the fix requires to be installed (positive dpkg gates only)."""
    if "! (" in gate or "!(" in gate:
        return []  # negated/compound gates are not translated
    return [p for p in DPKG_GATE.findall(gate) if p not in ALWAYS_PRESENT]


def commands(body: str) -> list[str]:
    out = []
    for line in body.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        out.append(s)
    return out


def resolve_vars(body: str, text: str) -> str:
    """Resolve $var / ${var} references using simple assignments in the script."""
    assigns = dict(re.findall(r"^\s*([A-Za-z_][A-Za-z0-9_]*)=['\"]?([^'\"\n]*)['\"]?\s*$", body, re.M))

    def sub(m):
        return assigns.get(m.group(1) or m.group(2), m.group(0))

    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", sub, text)


# --------------------------------------------------------------------------
# SQL building blocks
# --------------------------------------------------------------------------

INSTALLED = "status = 'install ok installed'"


def pkg_installed(name: str) -> str:
    return f"SELECT 1 FROM deb_packages WHERE name = {q(name)} AND {INSTALLED}"


def not_exists(sub: str) -> str:
    return f"NOT EXISTS ({sub})"


def wrap_gate(query: str, pkgs: list[str]) -> str:
    """Pass when the packages the rule applies to aren't installed (same
    applicability as the upstream SSG check)."""
    if not pkgs:
        return query
    cond = " OR ".join(not_exists(pkg_installed(p)) for p in pkgs)
    inner = query.strip().rstrip(";")
    inner = re.sub(r"^SELECT 1 WHERE ", "", inner) if inner.startswith("SELECT 1 WHERE ") else f"EXISTS ({inner})"
    return f"SELECT 1 WHERE {cond} OR ({inner});"


def lines_matching(path_like: str, regex: str) -> str:
    """Rows from fleetd's file_lines whose line matches an ECMAScript regex.
    file_lines only reads the *last* path constraint and errors on a missing
    file with '=', so always use one LIKE (a literal path is a valid glob)."""
    return (
        f"SELECT 1 FROM file_lines WHERE path LIKE {q(path_like)} "
        f"AND regex_match(line, {q(regex)}, 0) IS NOT NULL"
    )


def captured(path_like: str, regex: str) -> str:
    """Subquery yielding the first capture group of matching lines as `v`."""
    return (
        f"SELECT regex_match(line, {q(regex)}, 1) AS v FROM file_lines "
        f"WHERE path LIKE {q(path_like)} AND regex_match(line, {q(regex)}, 0) IS NOT NULL"
    )


def num_cond(expr: str, op: str, value) -> str:
    v = str(value)
    if op == "between":  # value is "lo..hi"
        lo, hi = v.split("..")
        return f"CAST({expr} AS INTEGER) BETWEEN {int(lo)} AND {int(hi)}"
    if op in ("<=", ">=", "<", ">", "="):
        if re.fullmatch(r"-?\d+", v):
            return f"CAST({expr} AS INTEGER) {op} {int(v)}"
        return f"{expr} {op} {q(v)}"
    if op == "umask":  # at least as restrictive as value (e.g. 027)
        g, o = int(v[-2]), int(v[-1])
        return (
            f"(CAST(substr({expr}, -2, 1) AS INTEGER) & {g}) = {g} AND "
            f"(CAST(substr({expr}, -1, 1) AS INTEGER) & {o}) = {o}"
        )
    if op == "ieq":
        return f"lower({expr}) = lower({q(v)})"
    raise ValueError(op)


def kv_check(path: str, key: str, sep: str, value, op: str = "ieq") -> str:
    """Key/value config file check: the key is set (uncommented) to an
    acceptable value and no uncommented line sets it to anything else."""
    sep_re = r"\s*=\s*" if sep == "=" else r"\s+"
    rx = rf"^\s*{re_lit(key)}{sep_re}(\S+)"
    good = num_cond("v", op, value)
    return (
        f"SELECT 1 WHERE EXISTS (SELECT 1 FROM ({captured(path, rx)}) WHERE {good}) "
        f"AND NOT EXISTS (SELECT 1 FROM ({captured(path, rx)}) WHERE NOT ({good}));"
    )


# --------------------------------------------------------------------------
# Translators: each takes (rule, gate, body, ctx) and returns
#   (query, resolution) or None
# --------------------------------------------------------------------------

APT_RE = re.compile(r'^DEBIAN_FRONTEND=noninteractive apt-get (install|remove) -y "([^"]+)"$')


def t_package(rule, gate, body, ctx):
    cmds = [c for c in commands(body)]
    # prelink: `prelink -ua` before removal is part of the same intent;
    # 24.04 fixes wrap installs in `if [[ "ufw" =~ $var_selector ]]; then ... fi`
    # or `if [ $var_timesync_service == chronyd ]; then ... fi`
    cmds = [
        c for c in cmds
        if not re.match(r"^(if \[\[ -f /usr/sbin/prelink \]\];|then|prelink -ua|fi|if \[\[ .+ =~ .+ \]\]; then|if \[ \$var_\w+ == [\w-]+ \]; then|[a-z_]+='[^']*')$", c)
    ]
    if len(cmds) != 1:
        return None
    m = APT_RE.match(cmds[0])
    if not m:
        return None
    action, pkg = m.groups()
    if action == "install":
        return f"{pkg_installed(pkg)};", f"Install the {pkg} package: apt-get install -y {pkg}"
    return (
        f"SELECT 1 WHERE {not_exists(pkg_installed(pkg))};",
        f"Remove the {pkg} package: apt-get remove -y {pkg}",
    )


SYSCTL_RE = re.compile(r'/sbin/sysctl -q -n -w ([\w.\-/]+)="([^"]*)"')
SYSCTL_DIRS = ["/etc/sysctl.conf", "/etc/sysctl.d/%.conf", "/run/sysctl.d/%.conf", "/usr/local/lib/sysctl.d/%.conf"]


def sysctl_check(key: str, values: list, persist_file: str | None) -> tuple[str, str]:
    """Runtime value and persisted value are one of `values`, and no sysctl
    config file sets the key to anything else."""
    vals = [str(v) for v in values]
    if len(vals) == 1:
        eq, ne = f"= {q(vals[0])}", f"!= {q(vals[0])}"
    else:
        lst = ", ".join(q(v) for v in vals)
        eq, ne = f"IN ({lst})", f"NOT IN ({lst})"
    runtime = f"SELECT 1 FROM system_controls WHERE name = {q(key)} AND current_value {eq}"
    # persisted: set in some sysctl config file, and never set to anything else.
    # With sysctl_persist_file (Ubuntu 24.10+), systemd no longer reads
    # /etc/sysctl.conf at boot, so a value there doesn't count as persisted
    # (a conflicting value there still fails: `sysctl --system` reads it).
    rx = rf"^\s*{re_lit(key)}\s*=\s*(\S+)"
    every = " UNION ALL ".join(captured(p, rx) for p in SYSCTL_DIRS)
    sources = [p for p in SYSCTL_DIRS if p != "/etc/sysctl.conf"] if persist_file else SYSCTL_DIRS
    persisted = " UNION ALL ".join(captured(p, rx) for p in sources)
    conf = (
        f"EXISTS (SELECT 1 FROM ({persisted}) WHERE v {eq}) "
        f"AND NOT EXISTS (SELECT 1 FROM ({every}) WHERE v {ne})"
    )
    if key.startswith("net.ipv6."):
        # hosts with IPv6 disabled don't expose net.ipv6.* — not applicable
        query = (
            f"SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM system_controls WHERE name = {q(key)}) "
            f"OR (EXISTS ({runtime}) AND {conf});"
        )
    else:
        query = f"SELECT 1 WHERE EXISTS ({runtime}) AND {conf};"
    val = " or ".join(vals)
    if persist_file:
        return query, (f"Set {key} = {val} at runtime (sysctl -w) and persist it in {persist_file}; "
                       "remove conflicting values from /etc/sysctl.conf and other /etc/sysctl.d/*.conf files.")
    return query, f"Set {key} = {val} at runtime (sysctl -w) and persist it in /etc/sysctl.conf; remove conflicting values from /etc/sysctl.d/*.conf."


def t_sysctl(rule, gate, body, ctx):
    m = SYSCTL_RE.search(body)
    if not m:
        return None
    key, val = m.group(1), resolve_vars(body, m.group(2))
    if not val or "$" in val:
        return None
    return sysctl_check(key, [val], ctx.get("sysctl_persist_file"))


SYSCTL_LOOP = "for f in /etc/sysctl.d/*.conf /run/sysctl.d/*.conf /usr/local/lib/sysctl.d/*.conf; do"
SYSCTL_SYMLINK_SKIP = 'if [[ "$(readlink -f "$f")" == "/etc/sysctl.conf" ]]; then continue; fi'
SYSCTL_TARGET = 'SYSCONFIG_FILE="/etc/sysctl.conf"'


def sysctl_to_dropin(rule_id: str, body: str, persist_file: str) -> str:
    """Point an SSG sysctl fix at a sysctl.d drop-in instead of /etc/sysctl.conf,
    and comment out the key in /etc/sysctl.conf like any other conflicting file."""
    for s in (SYSCTL_LOOP, SYSCTL_SYMLINK_SKIP, SYSCTL_TARGET):
        if s not in body:
            sys.exit(f"{rule_id}: sysctl fix changed upstream (missing {s!r}); update sysctl_to_dropin()")
    body = body.replace(SYSCTL_LOOP, SYSCTL_LOOP.replace("for f in ", "for f in /etc/sysctl.conf "))
    body = body.replace(SYSCTL_SYMLINK_SKIP,
                        f'if [[ "$f" == "{persist_file}" || ! -f "$f" ]]; then continue; fi  # nist_to_fleet')
    body = body.replace(SYSCTL_TARGET, f'SYSCONFIG_FILE="{persist_file}"  # nist_to_fleet: was /etc/sysctl.conf\n'
                                       'mkdir -p "$(dirname "$SYSCONFIG_FILE")"; touch "$SYSCONFIG_FILE"')
    return body


SSHD_DEL_RE = re.compile(r'sed -i "/\^\\s\*(\w+)\\s\\\+/Id" "/etc/ssh/sshd_config"')
SSHD_SET_RE = re.compile(r"printf '%s\\n' \"(\w+) ([^\"]+)\" >+ \"/etc/ssh/sshd_config\.d/[^\"]+\"")
SSHD_NUMERIC_MAX = {"clientaliveinterval", "clientalivecountmax", "logingracetime", "maxauthtries", "maxsessions"}


def sshd_query(keyword: str, value: str) -> str:
    kw = keyword.lower()
    if kw in SSHD_NUMERIC_MAX and re.fullmatch(r"\d+", value):
        good = f"CAST(value AS INTEGER) BETWEEN 1 AND {int(value)}"
    else:
        good = f"lower(value) = lower({q(value)})"
    # NOT EXISTS: hosts without sshd installed pass (nothing to harden)
    return f"SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM fleetd_sshd_config WHERE keyword = {q(kw)} AND NOT ({good}));"


def t_sshd(rule, gate, body, ctx):
    d = SSHD_DEL_RE.search(body)
    s = SSHD_SET_RE.search(body)
    if not (d and s) or d.group(1).lower() != s.group(1).lower():
        return None
    kw, val = s.group(1), resolve_vars(body, s.group(2))
    if not val or "$" in val:
        return None
    return sshd_query(kw, val), f"Set '{kw} {val}' in the effective sshd configuration (written to /etc/ssh/sshd_config.d/00-complianceascode-hardening.conf), then reload sshd."


MODPROBE_RE = re.compile(r'echo "install ([\w\-]+) /bin/(?:false|true)" >> /etc/modprobe\.d/')


def kmod_check(mod: str, either_sep: bool = False) -> tuple[str, str]:
    """Module not loaded, and modprobe.d has both `install <mod> /bin/false|true`
    and `blacklist <mod>`. either_sep: accept '-' or '_' in the name (modprobe does)."""
    loaded_name = mod.replace("-", "_")
    name = re.sub(r"[-_]", "[-_]", re_lit(mod)) if either_sep else re_lit(mod)
    query = (
        f"SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM kernel_modules WHERE name = {q(loaded_name)}) "
        f"AND EXISTS ({lines_matching('/etc/modprobe.d/%.conf', rf'^\s*install\s+{name}\s+/bin/(false|true)\s*$')}) "
        f"AND EXISTS ({lines_matching('/etc/modprobe.d/%.conf', rf'^\s*blacklist\s+{name}\s*$')});"
    )
    return query, f"Add 'install {mod} /bin/false' and 'blacklist {mod}' to /etc/modprobe.d/{mod}.conf and unload the module (modprobe -r {mod})."


def t_kernel_module(rule, gate, body, ctx):
    m = MODPROBE_RE.search(body)
    if not m:
        return None
    return kmod_check(m.group(1))


MOUNT_OPT_RE = re.compile(r'sed -E "s/\(rw\|defaults\|seclabel\|(\w+)\)')
MOUNT_POINT_RE = re.compile(r'printf "\^\[\[:space:\]\]\*\[\^#\]\.\*\[\[:space:\]\]%s\[\[:space:\]\]" "?([/\w]+)"?\)')


def mount_check(mp: str, opt: str) -> tuple[str, str]:
    # Not a separate mount → not applicable (separate-partition rules cover that)
    query = (
        f"SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM mounts WHERE path = {q(mp)} "
        f"AND (',' || flags || ',') NOT LIKE {q('%,' + opt + ',%')});"
    )
    return query, f"Add the {opt} option to the {mp} entry in /etc/fstab and remount {mp}."


def t_mount_option(rule, gate, body, ctx):
    o = MOUNT_OPT_RE.search(body)
    p = MOUNT_POINT_RE.search(body)
    if not (o and p):
        return None
    return mount_check(p.group(1), o.group(1))


SYSTEMCTL_ENABLE = re.compile(r"\"\$SYSTEMCTL_EXEC\" enable '([\w@\-.]+)'")
SYSTEMCTL_MASK = re.compile(r"\"\$SYSTEMCTL_EXEC\" mask '([\w@\-.]+\.service)'")


def t_systemd(rule, gate, body, ctx):
    e = SYSTEMCTL_ENABLE.search(body)
    if e and not SYSTEMCTL_MASK.search(body):
        unit = e.group(1)
        return (
            f"SELECT 1 FROM systemd_units WHERE id = {q(unit)} AND active_state = 'active' AND unit_file_state = 'enabled';",
            f"Enable and start {unit}: systemctl unmask {unit} && systemctl enable --now {unit}",
        )
    m = SYSTEMCTL_MASK.search(body)
    if m:
        unit = m.group(1)
        sock = unit.replace(".service", ".socket")
        return (
            f"SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM systemd_units WHERE "
            f"(id = {q(unit)} AND (active_state = 'active' OR unit_file_state NOT IN ('masked', 'disabled'))) "
            f"OR (id = {q(sock)} AND active_state = 'active'));",
            f"Stop, disable and mask {unit} (and {sock} if present): systemctl disable --now {unit} && systemctl mask {unit}",
        )
    return None


FILE_CMD_RE = re.compile(
    r"^(?:(chown|chgrp) (?:-L )?([\w\-]+)|chmod ([ugo]-[rwxst]+(?:,[ugo]-[rwxst]+)*)) (/[\w./\-]+)$"
)
FIND_DIR_RE = re.compile(
    r"^find -H (/[\w./\-]+?)/? -maxdepth 1 (?:-perm \S+ )?-type d -exec "
    r"(?:(chown|chgrp) -L ([\w\-]+)|chmod ([ugo]-[rwxst]+(?:,[ugo]-[rwxst]+)*)) \{\} \\;$"
)
FIND_PUB_RE = re.compile(
    r"^find -L (/[\w./\-]+?)/ -maxdepth 1 -perm \S+\s+-type f -regextype posix-extended -regex '\^\.\*\\\.(\w+)\$' "
    r"-exec chmod ([ugo]-[rwxst]+(?:,[ugo]-[rwxst]+)*) \{\} \\;$"
)
PERM_BITS = {"r": 4, "w": 2, "x": 1}
WHO_POS = {"u": 2, "g": 3, "o": 4}
SPECIAL = {("u", "s"): 4, ("g", "s"): 2, ("o", "t"): 1}


def mode_cond(spec: str) -> str:
    """'u-xs,g-xws,o-xwt' -> SQL condition over the 4-char octal file.mode."""
    masks = {1: 0, 2: 0, 3: 0, 4: 0}
    for clause in spec.split(","):
        who, perms = clause.split("-")
        for p in perms:
            if p in PERM_BITS:
                masks[WHO_POS[who]] |= PERM_BITS[p]
            elif (who, p) in SPECIAL:
                masks[1] |= SPECIAL[(who, p)]
    parts = [f"(CAST(substr(mode, {i}, 1) AS INTEGER) & {m}) = 0" for i, m in masks.items() if m]
    return " AND ".join(parts)


def owner_cond(cmd: str, who: str) -> str:
    col = "uid" if cmd == "chown" else "gid"
    if re.fullmatch(r"\d+", who):
        return f"{col} = {who}"
    table, name = ("users", "username") if cmd == "chown" else ("groups", "groupname")
    return f"{col} = (SELECT {col} FROM {table} WHERE {name} = {q(who)})"


def t_file(rule, gate, body, ctx):
    cmds = commands(body)
    if len(cmds) != 1:
        return None
    c = cmds[0]
    m = FILE_CMD_RE.match(c)
    if m:
        cmd, who, spec, path = m.groups()
        where = f"path = {q(path)}"
    else:
        m = FIND_DIR_RE.match(c)
        if m:
            path, cmd, who, spec = m.groups()
            where = f"path = {q(path)}"
        else:
            m = FIND_PUB_RE.match(c)
            if not m:
                return None
            d, ext, spec = m.groups()
            cmd = who = None
            path = f"{d}/*.{ext}"
            where = f"path LIKE {q(d + '/%.' + ext)}"
    cond = owner_cond(cmd, who) if cmd else mode_cond(spec)
    if not cond:
        return None
    # Missing file → nothing to fix → pass (matches upstream behaviour)
    query = f"SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM file WHERE {where} AND NOT ({cond}));"
    what = f"{cmd} {who}" if cmd else f"chmod {spec}"
    return query, f"Run: {what} {path}"


KV_KEY_RE = re.compile(r"stripped_key=\$\(sed 's/\[\\\^=\\\$,;\+\]\*//g' <<< \"\^([\w$]+)\"\)")
KV_FMT_RE = re.compile(r'printf -v formatted_output "%s(\s?=\s?|\s)%s" "\$stripped_key" "([^"]*)"')
KV_FILE_RE = re.compile(r'grep -q -m 1 -i -e "\^[\w$]+\\\\>" "([^"]+)"')
# Comparison semantics for numeric settings (CIS/STIG wording), keyed by setting name.
KV_OPS = {
    "PASS_MAX_DAYS": ("between", "1..{v}"),
    "PASS_MIN_DAYS": (">=", "{v}"),
    "PASS_WARN_AGE": (">=", "{v}"),
    "INACTIVE": ("between", "0..{v}"),
    "UMASK": ("umask", "{v}"),
    "minlen": (">=", "{v}"),
    "minclass": (">=", "{v}"),
    "difok": (">=", "{v}"),
    "dcredit": ("<=", "{v}"),
    "ucredit": ("<=", "{v}"),
    "lcredit": ("<=", "{v}"),
    "ocredit": ("<=", "{v}"),
}


def t_keyvalue(rule, gate, body, ctx):
    k, f, p = KV_KEY_RE.search(body), KV_FMT_RE.search(body), KV_FILE_RE.search(body)
    if not (k and f and p):
        return None
    key = k.group(1)
    sep = "=" if "=" in f.group(1) else " "
    val = resolve_vars(body, f.group(2))
    path = resolve_vars(body, p.group(1))
    if not val or "$" in val or "$" in path or "$" in key:
        return None
    op, tmpl = KV_OPS.get(key, ("ieq", "{v}"))
    query = kv_check(path, key, sep, tmpl.format(v=val), op)
    return query, f"Set '{key}{' = ' if sep == '=' else ' '}{val}' in {path}."


LINE_DEL_RE = re.compile(r'LC_ALL=C sed -i "/\^\\s\*(\w+)(?:\\s\*=\\s\*|\\s\\\+|\\s\\\+=\\s\\\+| = 1)/I?d" "(/[^"]+)"')
LINE_SET_RE = re.compile(r"printf '%s\\n' \"([^\"]+)\" >+ \"(/[^\"]+)\"")


def t_lineinfile(rule, gate, body, ctx):
    d = LINE_DEL_RE.search(body)
    s = LINE_SET_RE.search(body)
    if not (d and s) or d.group(2) != s.group(2) or "/etc/ssh/" in d.group(2):
        return None
    key, path = d.group(1), d.group(2)
    line = resolve_vars(body, s.group(1))
    m = re.fullmatch(rf"{re.escape(key)}\s*(=|\s)\s*(.+)", line)
    if not m or "$" in line:
        return None
    sep = "=" if m.group(1) == "=" else " "
    return kv_check(path, key, sep, m.group(2).strip()), f"Set '{line}' in {path}."


TRANSLATORS = [
    ("package", t_package),
    ("sysctl", t_sysctl),
    ("sshd", t_sshd),
    ("kernel_module", t_kernel_module),
    ("mount_option", t_mount_option),
    ("systemd", t_systemd),
    ("file", t_file),
    ("keyvalue", t_keyvalue),
    ("lineinfile", t_lineinfile),
]

# --------------------------------------------------------------------------
# Script assembly
# --------------------------------------------------------------------------

SSHD_WRAP_PRE = """\
# --- added by nist_to_fleet: back up sshd config so a bad change can be rolled back
_nist_bk=$(mktemp -d)
cp -a /etc/ssh/sshd_config "$_nist_bk/" 2>/dev/null
[ -d /etc/ssh/sshd_config.d ] && cp -a /etc/ssh/sshd_config.d "$_nist_bk/" 2>/dev/null
"""
SSHD_WRAP_POST = """\
# --- added by nist_to_fleet: validate, roll back on error, reload sshd
if command -v sshd >/dev/null 2>&1; then
    mkdir -p /run/sshd
    if ! sshd -t; then
        echo "sshd -t failed after remediation; restoring previous configuration" >&2
        cp -a "$_nist_bk/sshd_config" /etc/ssh/sshd_config
        [ -d "$_nist_bk/sshd_config.d" ] && rm -rf /etc/ssh/sshd_config.d && cp -a "$_nist_bk/sshd_config.d" /etc/ssh/
        rm -rf "$_nist_bk"
        exit 1
    fi
    systemctl reload ssh.service 2>/dev/null || systemctl reload sshd.service 2>/dev/null || true
fi
rm -rf "$_nist_bk"
"""


def build_script(rule: Rule, body: str, meta: dict, method: str = "") -> str:
    if rule.source == "cis":
        src = f"# Source: hand-written for the CIS recommendation in checks/cis_{meta['family']}.yml"
    else:
        src = (f"# Source: usnistgov/linux_security@{meta['nist_sha'][:12]} rules/{rule.group}/{rule.id}.yaml "
               f"({meta['family']} {meta['version']})")
    header = [
        "#!/bin/bash",
        f"# {rule.id}: {rule.title}",
        src,
        "# Generated by nist_to_fleet.py from the profile "
        f"{meta['profile_id']} - edit the profile/overrides and regenerate instead of editing this file.",
        "",
    ]
    if method == "sysctl" and meta.get("sysctl_persist_file"):
        body = sysctl_to_dropin(rule.id, body, meta["sysctl_persist_file"])
    if method == "kernel_module":
        # upstream fixes append to /etc/modprobe.d/<mod>.conf without creating the directory
        body = "mkdir -p /etc/modprobe.d  # added by nist_to_fleet\n" + body
    if rule.group == "ssh" and "/etc/ssh/sshd_config" in body:
        body = SSHD_WRAP_PRE + "\n" + body.rstrip() + "\n\n" + SSHD_WRAP_POST
    return "\n".join(header) + body.rstrip() + "\n"


# --------------------------------------------------------------------------
# Hand-written checks for CIS recommendations no NIST rule covers
# (checks/cis_<os_family>.yml). Each entry is matched to a recommendation by
# title, so one entry serves every release whose benchmark uses that title.
# --------------------------------------------------------------------------

CIS_KINDS = ("query", "kernel_module", "sysctl", "mount_option", "file", "not_in_use",
             "packages_absent", "units_active", "sshd", "dconf")
CIS_SSHD_DROPIN = "/etc/ssh/sshd_config.d/00-cis-hardening.conf"
CIS_SYSCTL_FILE = "/etc/sysctl.d/60-cis-hardening.conf"


def cis_norm(t: str) -> str:
    """Same title normalisation as cis/build_controls.py."""
    t = re.sub(r"\s*\((Automated|Manual)\)?\s*$", "", " ".join(str(t).split())).lower()
    t = re.sub(r"^ensure permissions on (.*) (?:is|are) configured$", r"ensure access to \1 is configured", t)
    return re.sub(r"[^a-z0-9-]", "", t)


def cis_in_scope(c: dict, level: int) -> bool:
    return any(lv.startswith("l1") or (level == 2 and lv.startswith("l2")) for lv in c.get("levels") or [])


def fill(text: str, params: dict) -> str:
    """Replace {param} with profile values; leaves other braces (bash ${x}) alone."""
    return re.sub(r"\{(\w+)\}", lambda m: str(params[m.group(1)]) if m.group(1) in params else m.group(0), str(text))


def as_list(v) -> list:
    return [] if v is None else list(v) if isinstance(v, (list, tuple)) else [v]


def sql_in(values) -> str:
    return ", ".join(q(v) for v in values)


def mode_limits(max_mode: str) -> tuple[str, str]:
    """'0644' -> (SQL condition on file.mode, chmod spec removing everything beyond it)."""
    m = str(max_mode).zfill(4)
    sql, spec = [], {"u": "", "g": "", "o": ""}
    for i, ch in enumerate(m, start=1):
        dis = 7 & ~int(ch)
        if dis:
            sql.append(f"(CAST(substr(mode, {i}, 1) AS INTEGER) & {dis}) = 0")
        if i == 1:
            for bit, who, sym in ((4, "u", "s"), (2, "g", "s"), (1, "o", "t")):
                if dis & bit:
                    spec[who] += sym
        else:
            who = "ugo"[i - 2]
            spec[who] = "".join(sym for bit, sym in ((4, "r"), (2, "w"), (1, "x")) if dis & bit) + spec[who]
    chmod = ",".join(f"{w}-{p}" for w, p in spec.items() if p)
    return " AND ".join(sql) or "1", chmod


def file_check(spec: dict) -> tuple[str, str, str]:
    """Owner, group and maximum mode for files (missing files pass)."""
    paths = as_list(spec["paths"])
    owners = as_list(spec.get("owner", "root"))
    groups = as_list(spec.get("group", "root"))
    mode = str(spec["mode"])
    ftype = spec.get("type")
    where = " OR ".join(f"path LIKE {q(p)}" if "%" in p else f"path = {q(p)}" for p in paths)
    own = "uid = 0" if owners == ["root"] else f"uid IN (SELECT uid FROM users WHERE username IN ({sql_in(owners)}))"
    grp = "gid = 0" if groups == ["root"] else f"gid IN (SELECT gid FROM groups WHERE groupname IN ({sql_in(groups)}))"
    mcond, chmod = mode_limits(mode)
    tcond = f" AND type = {q(ftype)}" if ftype else ""
    query = f"SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM file WHERE ({where}){tcond} AND NOT ({own} AND {grp} AND {mcond}));"
    test = {"regular": "-f", "directory": "-d"}.get(ftype, "-e")
    globs = " ".join(p.replace("%", "*") for p in paths)
    lines = [
        f"for f in {globs}; do",
        f'    [ {test} "$f" ] || continue',
        f'    [ "$(stat -Lc %U "$f")" = {owners[0]} ] || ' + (
            f'case "$(stat -Lc %U "$f")" in {"|".join(owners)}) ;; *) chown {owners[0]} "$f" ;; esac'
            if len(owners) > 1 else f'chown {owners[0]} "$f"'),
        f'    case "$(stat -Lc %G "$f")" in {"|".join(groups)}) ;; *) chgrp {groups[0]} "$f" ;; esac',
    ]
    if chmod:
        lines.append(f'    chmod {chmod} "$f"')
    lines.append("done")
    who = "/".join(owners) + ":" + "/".join(groups)
    res = f"Set {', '.join(p.replace('%', '*') for p in paths)} to {who}, mode {mode} or stricter."
    return query, res, "\n".join(lines) + "\n"


def sysctl_script(key: str, value, persist_file: str | None) -> str:
    target = persist_file or CIS_SYSCTL_FILE
    krx = key.replace(".", r"\.")
    return f'''key="{key}" val="{value}" target="{target}"
mkdir -p "$(dirname "$target")"; touch "$target"
# comment the key out of every other sysctl file, so the value in $target is the only one
for f in /etc/sysctl.conf /etc/sysctl.d/*.conf /run/sysctl.d/*.conf /usr/local/lib/sysctl.d/*.conf; do
    [ -f "$f" ] || continue
    [ "$(readlink -f "$f")" = "$(readlink -f "$target")" ] && continue
    sed -i --follow-symlinks -E 's|^(\\s*{krx}\\s*=.*)$|# \\1  # set in '"$target"' by nist_to_fleet|' "$f"
done
sed -i --follow-symlinks -E '/^\\s*{krx}\\s*=/d' "$target"
printf '%s = %s\\n' "$key" "$val" >> "$target"
if [ -e "/proc/sys/${{key//.//}}" ]; then sysctl -q -w "$key=$val"; fi
'''


def kmod_script(mod: str) -> str:
    rx = re.sub(r"[-_]", "[-_]", mod)
    return f'''mkdir -p /etc/modprobe.d
f=/etc/modprobe.d/{mod}.conf
grep -Eqs '^\\s*install\\s+{rx}\\s+/bin/(false|true)\\s*$' /etc/modprobe.d/*.conf || echo 'install {mod} /bin/false' >> "$f"
grep -Eqs '^\\s*blacklist\\s+{rx}\\s*$' /etc/modprobe.d/*.conf || echo 'blacklist {mod}' >> "$f"
modprobe -r {mod} 2>/dev/null || true
'''


def sshd_script(keyword: str, value: str) -> str:
    return f'''kw="{keyword}" val="{value}" f="{CIS_SSHD_DROPIN}"
mkdir -p /etc/ssh/sshd_config.d
# sshd uses the first value it reads; drop the keyword everywhere, then set it in one drop-in
sed -i --follow-symlinks -E "/^\\s*$kw\\s+/Id" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null
printf '%s %s\\n' "$kw" "$val" >> "$f"
'''


def dconf_check(v: dict) -> tuple[str, str, str]:
    """GNOME settings in a system-wide dconf keyfile (/etc/dconf/db/local.d/) and
    locked (locks/), so users can't override them. Keyfile lines aren't tied to
    their [section] here: osquery reads files line by line."""
    section, name, keys = v["section"].strip("/"), v["file"], v["keys"]
    match = v.get("match") or {}
    conds = []
    for k, val in keys.items():
        good = match.get(k, re_lit(str(val)))
        conds.append(f"EXISTS ({lines_matching('/etc/dconf/db/local.d/%', rf'^\s*{re_lit(k)}\s*=\s*{good}\s*$')})")
        conds.append(
            f"NOT EXISTS (SELECT 1 FROM file_lines WHERE path LIKE '/etc/dconf/db/%.d/%' "
            f"AND regex_match(line, {q(rf'^\s*{re_lit(k)}\s*=')}, 0) IS NOT NULL "
            f"AND regex_match(line, {q(rf'^\s*{re_lit(k)}\s*=\s*{good}\s*$')}, 0) IS NULL)")
        conds.append(f"EXISTS ({lines_matching('/etc/dconf/db/local.d/locks/%', rf'^\s*/{re_lit(section)}/{re_lit(k)}\s*$')})")
    query = "SELECT 1 WHERE " + " AND ".join(conds) + ";"
    settings = ", ".join(f"{k}={val}" for k, val in keys.items())
    res = (f"Set {settings} under [{section}] in /etc/dconf/db/local.d/{name}, lock "
           f"{', '.join('/' + section + '/' + k for k in keys)} in /etc/dconf/db/local.d/locks/{name}, then run dconf update.")
    krx = "|".join(re.escape(k) for k in keys)
    body = "\n".join([f"[{section}]"] + [f"{k}={val}" for k, val in keys.items()])
    locks = "\n".join(f"/{section}/{k}" for k in keys)
    script = rf'''kf=/etc/dconf/db/local.d/{name} lk=/etc/dconf/db/local.d/locks/{name}
mkdir -p /etc/dconf/profile /etc/dconf/db/local.d/locks
grep -Eqs '^\s*user-db:user' /etc/dconf/profile/user || printf 'user-db:user\n' >> /etc/dconf/profile/user
grep -Eqs '^\s*system-db:local' /etc/dconf/profile/user || printf 'system-db:local\n' >> /etc/dconf/profile/user
# comment the keys out of other keyfiles so this one is the only setting
for f in /etc/dconf/db/*.d/*; do
    [ -f "$f" ] && [ "$f" != "$kf" ] || continue
    sed -i --follow-symlinks -E 's/^\s*({krx})\s*=/# &/' "$f"
done
cat > "$kf" <<'NIST_TO_FLEET_EOF'
{body}
NIST_TO_FLEET_EOF
cat > "$lk" <<'NIST_TO_FLEET_EOF'
{locks}
NIST_TO_FLEET_EOF
if command -v dconf >/dev/null; then dconf update; fi
'''
    return query, res, script


def cis_expand(key: str, e: dict, params: dict, persist_file: str | None) -> dict:
    """-> {query, resolution, script, note, check_only, method} for one entry."""
    kinds = [k for k in CIS_KINDS if k in e]
    if len(kinds) != 1:
        sys.exit(f"checks: {key}: needs exactly one of {', '.join(CIS_KINDS)} (has {kinds or 'none'})")
    kind = kinds[0]
    v = e[kind]
    params = {**params, **(e.get("params") or {})}  # entry-level values (shared query/script templates)
    out = {"method": "cis" if kind == "query" else kind, "script": "", "check_only": False, "note": ""}
    if kind == "query":
        out["query"], out["resolution"] = v, e.get("resolution", "")
    elif kind == "kernel_module":
        out["query"], out["resolution"] = kmod_check(v, either_sep=True)
        out["script"] = kmod_script(v)
    elif kind == "sysctl":
        vals = as_list(v.get("values", v.get("value")))
        out["query"], out["resolution"] = sysctl_check(v["key"], [fill(x, params) for x in vals], persist_file)
        out["script"] = sysctl_script(v["key"], fill(vals[0], params), persist_file)
    elif kind == "mount_option":
        out["query"], out["resolution"] = mount_check(v["path"], v["option"])
        out["note"] = "remounting is left to an administrator"
    elif kind == "file":
        out["query"], out["resolution"], out["script"] = file_check(v)
    elif kind == "not_in_use":
        pkgs, units = as_list(v.get("packages")), as_list(v.get("units"))
        out["query"] = (
            f"SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM deb_packages WHERE name IN ({sql_in(pkgs)}) AND {INSTALLED}) "
            f"OR NOT EXISTS (SELECT 1 FROM systemd_units WHERE id IN ({sql_in(units)}) "
            "AND (active_state = 'active' OR unit_file_state = 'enabled'));"
        )
        out["resolution"] = (f"Remove {', '.join(pkgs)} (apt purge {' '.join(pkgs)}), or if another package needs it, "
                             f"stop and mask {', '.join(units)} (systemctl stop ... && systemctl mask ...).")
        out["script"] = "".join(f"systemctl stop {u} 2>/dev/null || true\nsystemctl mask {u}\n" for u in units)
        out["check_only"] = True
        out["note"] = "removing or masking a service can break software that depends on it"
    elif kind == "packages_absent":
        pkgs = as_list(v)
        out["query"] = f"SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM deb_packages WHERE name IN ({sql_in(pkgs)}) AND {INSTALLED});"
        out["resolution"] = f"Remove {', '.join(pkgs)}: apt purge {' '.join(pkgs)}"
        out["script"] = f"DEBIAN_FRONTEND=noninteractive apt-get remove -y {' '.join(pkgs)}\n"
        out["check_only"] = True
        out["note"] = "package removals can break software that depends on them"
    elif kind == "units_active":
        units = as_list(v.get("units"))
        enabled = v.get("enabled", True)
        cond = "active_state = 'active'" + (" AND unit_file_state = 'enabled'" if enabled else "")
        out["query"] = "SELECT 1 WHERE " + " AND ".join(
            f"EXISTS (SELECT 1 FROM systemd_units WHERE id = {q(u)} AND {cond})" for u in units) + ";"
        if v.get("unless_missing"):
            out["query"] = wrap_gate(out["query"], as_list(v["unless_missing"]))
        verb = "Enable and start" if enabled else "Start"
        out["resolution"] = f"{verb} {', '.join(units)}: systemctl unmask ... && systemctl " + (
            "enable --now" if enabled else "start") + f" {' '.join(units)}"
        out["script"] = "".join(f"systemctl unmask {u}\nsystemctl {'enable --now' if enabled else 'start'} {u}\n"
                                for u in units)
    elif kind == "dconf":
        v = {**v, "keys": {k: fill(x, params) for k, x in v["keys"].items()}}
        out["query"], out["resolution"], out["script"] = dconf_check(v)
    elif kind == "sshd":
        val = fill(v["value"], params)
        out["query"] = sshd_query(v["keyword"], val)
        out["resolution"] = f"Set '{v['keyword']} {val}' in the effective sshd configuration ({CIS_SSHD_DROPIN}), then reload sshd."
        out["script"] = sshd_script(v["keyword"], val)
    # entry-level overrides
    if "query_override" in e:
        out["query"] = e["query_override"]
    if "resolution" in e:
        out["resolution"] = e["resolution"]
    if "script" in e:
        out["script"] = "" if e["script"] == "none" else e["script"]
        if e["script"] == "none":
            out["note"] = e.get("script_note", out["note"] or "no automated fix (needs a human decision)")
    if "script_note" in e:
        out["note"] = e["script_note"]
    if "check_only" in e:
        out["check_only"] = bool(e["check_only"])
    if e.get("unless_installed"):  # pass when none of these packages is installed
        out["query"] = wrap_gate(out["query"], as_list(e["unless_installed"]))
    out["query"] = " ".join(fill(out["query"], params).split())
    if not out["query"].endswith(";"):
        out["query"] += ";"
    out["resolution"] = " ".join(fill(out["resolution"], params).split())
    out["script"] = fill(out["script"], params)
    return out


def cis_results(profile: dict, params: dict, results: list, meta: dict, args, *, check_only_ids: set,
                check_only_methods: set, exclude: set, sysctl_persist_file: str | None) -> list:
    family, version = profile["os_family"], str(profile["os_version"])
    path = HERE / "checks" / f"cis_{family}.yml"
    if not path.exists():
        return []
    with open(path) as fh:
        doc = yaml.safe_load(fh) or {}
    defaults = doc.pop("_defaults", {}) or {}
    entries = {**doc, **(profile.get("cis_overrides") or {})}
    params = {**defaults, **params}  # profile values win
    level = 2 if profile["tag"] == "cis_lvl2" else 1
    choices = profile.get("choices") or {}
    covered = {c["id"]: r.rule.id for r in results if r.status in ("auto", "check_only") for c in r.cis}
    by_title: dict[str, list] = {}
    for key, e in entries.items():
        for t in as_list(e.get("titles")):
            by_title.setdefault(cis_norm(t), []).append((key, e))
    # entry key -> controls it matches in this benchmark
    matched: dict[str, tuple[dict, list]] = {}
    for c in meta["cis"].controls:
        if c["assessment"] == "Manual" or not cis_in_scope(c, level):
            continue
        for key, e in by_title.get(cis_norm(c["title"]), []):
            if e.get("only") and version not in [str(x) for x in as_list(e["only"])]:
                continue
            matched.setdefault(key, (e, []))[1].append(c)
            break
    out = []
    for key, (e, ctls) in matched.items():
        rule = Rule(id=key, title=ctls[0]["title"], discussion=" ".join(fill(e.get("description", ""), {**params, **(e.get("params") or {})}).split()),
                    group=e.get("group", "os"), tags=[], refs={}, severity="", fix_raw="", source="cis")
        mk = lambda status, rule=rule, ctls=ctls, **kw: Result(rule, status, cis=list(ctls), **kw)
        nist = [covered[c["id"]] for c in ctls if c["id"] in covered]
        if nist:
            out.append(mk("excluded", reason=f"covered by NIST rule {nist[0]}"))
            continue
        if key in exclude:
            out.append(mk("excluded", reason="excluded in profile"))
            continue
        choice = e.get("choice") or {}
        bad = [(g, o) for g, o in choice.items() if choices.get(g) != o]
        if bad:
            g, o = bad[0]
            out.append(mk("excluded", reason=f"{g} = {choices.get(g)} (rule belongs to '{o}')"))
            continue
        if e.get("skip"):
            out.append(mk("skipped", method="cis", reason=e["skip"]))
            continue
        x = cis_expand(key, e, params, sysctl_persist_file)
        script = build_script(rule, x["script"], meta) if x["script"] else ""
        forced = key in check_only_ids or x["method"] in check_only_methods or x["check_only"]
        status, reason = decide_status(script, x["note"] if not script else "", forced, profile, args)
        if forced and status == "check_only" and x["note"] and reason.startswith("remediation can disrupt"):
            reason = x["note"]
        out.append(mk(status, query=x["query"], method=x["method"], script=script, reason=reason,
                      resolution=x["resolution"]))
    return out


# --------------------------------------------------------------------------
# Main generation
# --------------------------------------------------------------------------


def describe(rule: Rule, method: str) -> str:
    parts = [rule.discussion] if rule.discussion else []
    if rule.source == "cis":
        parts.append(f"Hand-written check from the CIS benchmark audit (check: {method}); no NIST SCP Linux rule "
                     "covers this recommendation.")
        return " ".join(parts)
    nist = (rule.refs.get("nist") or {}).get("800-53r4") or []
    disa = rule.refs.get("disa") or {}
    refs = []
    if nist:
        refs.append("NIST 800-53: " + ", ".join(nist))
    if disa.get("cci"):
        refs.append("CCI: " + ", ".join(disa["cci"]))
    stig = (disa.get("disa_stig") or {})
    stig_ids = [i for v in stig.values() for i in (v or [])]
    if stig_ids:
        refs.append("STIG: " + ", ".join(stig_ids))
    if refs:
        parts.append("References: " + "; ".join(refs) + ".")
    parts.append(f"NIST SCP Linux rule {rule.id} (severity: {rule.severity or 'n/a'}; check: {method}).")
    return " ".join(parts)


def decide_status(script: str, reason: str, forced_check_only: bool, profile: dict, args) -> tuple[str, str]:
    """auto (policy + run_script) or check_only, and why."""
    if not script:
        return "check_only", reason
    if getattr(args, "monitor", False):
        return "check_only", "monitor mode (--monitor): no automatic remediation"
    if not profile.get("automatic_remediation", True):
        return "check_only", "automatic_remediation is off in the profile"
    if forced_check_only:
        return "check_only", reason or "remediation can disrupt hosts; run the script manually after review"
    return "auto", reason


def generate(args) -> int:
    profile = yaml.safe_load(open(args.profile))
    family, version = profile["os_family"], str(profile["os_version"])
    params = dict(profile.get("params") or {})
    choices = profile.get("choices") or {}
    # newer upstream fixes select the firewall / time service through variables
    params.setdefault("var_network_filtering_service", choices.get("firewall", ""))
    params.setdefault(
        "var_timesync_service",
        {"timesyncd": "systemd-timesyncd", "chrony": "chronyd"}.get(choices.get("time_sync"), ""),
    )
    alternatives = profile.get("alternatives") or {}
    exclude = set(profile.get("exclude") or [])
    check_only_ids = set(profile.get("check_only") or [])
    check_only_methods = set(profile.get("check_only_methods") or [])
    overrides_file = HERE / "checks" / f"{family}.yml"
    overrides = yaml.safe_load(open(overrides_file)) if overrides_file.exists() else {}
    overrides = dict(overrides or {})
    overrides.update(profile.get("overrides") or {})  # per-profile checks win
    # which NIST rule set to read; differs from os_version when extrapolating
    # to a release NIST doesn't cover yet (e.g. 26.04 from the 24.04 rules)
    nist_version = str(profile.get("nist_os_version", version))
    sysctl_persist_file = profile.get("sysctl_persist_file")

    nist_repo = Path(args.nist_repo).resolve()
    try:
        sha = subprocess.check_output(["git", "-C", str(nist_repo), "rev-parse", "HEAD"], text=True).strip()
    except Exception:
        sha = "unknown"
    meta = {"nist_sha": sha, "family": family, "version": nist_version, "target_version": version,
            "profile_id": profile["id"], "sysctl_persist_file": sysctl_persist_file}
    cis = load_cis(profile, nist_repo, family, nist_version)
    meta["cis"] = cis

    # rules excluded by choosing one alternative (e.g. firewall: ufw)
    choice_excluded = {}
    for group, opts in alternatives.items():
        chosen = choices.get(group)
        if chosen not in opts:
            sys.exit(f"profile: choices.{group} must be one of {list(opts)}")
        for opt, ids in opts.items():
            if opt != chosen:
                for i in ids or []:
                    choice_excluded[i] = f"{group} = {chosen} (rule belongs to '{opt}')"
        for i in opts[chosen] or []:
            choice_excluded.pop(i, None)

    rules = load_rules(nist_repo, family, nist_version, profile["tag"])
    results: list[Result] = []
    for rule in rules:
        clean_fix(rule, params)
        if rule.id in exclude:
            results.append(Result(rule, "excluded", reason="excluded in profile"))
            continue
        if rule.id in choice_excluded:
            results.append(Result(rule, "excluded", reason=choice_excluded[rule.id]))
            continue

        gate, body = split_gate(rule.fix) if rule.fix else ("", "")
        ov = overrides.get(rule.id)
        query = resolution = method = ""
        if ov:
            if ov.get("skip"):
                results.append(Result(rule, "skipped", method="override", reason=ov["skip"]))
                continue
            query = " ".join(ov["query"].format(**params).split())
            resolution = " ".join(str(ov.get("resolution", "")).format(**params).split())
            method = "override"
        else:
            for name, fn in TRANSLATORS:
                if not rule.fix:
                    break
                out = fn(rule, gate, body, {"params": params, "sysctl_persist_file": sysctl_persist_file})
                if out:
                    query, resolution = out
                    method = name
                    break
        if not query:
            reason = "no fix and no hand-written check" if not rule.fix else "fix pattern not recognised; add a check in " + str(overrides_file.relative_to(HERE))
            results.append(Result(rule, "skipped", reason=reason))
            continue
        if method != "override" or ov.get("gate", True):
            query = wrap_gate(query, gate_packages(gate))
        if not query.endswith(";"):
            query += ";"

        # script
        script_mode = (ov or {}).get("script", "nist")
        script = ""
        reason = ""
        if script_mode == "nist" and rule.fix:
            if rule.unresolved_vars:
                reason = "fix needs a value for " + ", ".join(sorted(set(rule.unresolved_vars))) + " (add to profile params)"
            else:
                script = build_script(rule, rule.fix, meta, method)
        elif script_mode == "nist":
            reason = "no upstream fix"
        elif script_mode == "none":
            reason = (ov or {}).get("script_note", "no automated fix (needs a human decision)")
        else:  # inline custom script
            script = build_script(rule, str(script_mode).format(**params), meta)

        forced = rule.id in check_only_ids or method in check_only_methods or bool((ov or {}).get("check_only"))
        status, reason = decide_status(script, reason, forced, profile, args)
        results.append(Result(rule, status, query=query, method=method, script=script, reason=reason, resolution=resolution))

    if cis:
        for r in results:
            r.cis = cis.lookup(r.rule)
        results += cis_results(profile, params, results, meta, args,
                               check_only_ids=check_only_ids, check_only_methods=check_only_methods,
                               exclude=exclude, sysctl_persist_file=sysctl_persist_file)
    write_output(Path(args.out), profile, results, meta)
    # the ee/cis layout never has run_script, so it's the same in monitor mode
    if cis and profile.get("cis", {}).get("fleet_dir") and not getattr(args, "monitor", False):
        write_fleet_cis(Path(args.out), profile, results, meta)
    if getattr(args, "manifest_dir", None):
        import json
        md = Path(args.manifest_dir)
        md.mkdir(parents=True, exist_ok=True)
        manifest = [
            {"id": r.rule.id, "status": r.status, "method": r.method, "query": r.query,
             "resolution": r.resolution, "script": f"{r.rule.id}.sh" if r.script else ""}
            for r in results if r.status in ("auto", "check_only")
        ]
        (md / f"manifest-{profile['id']}.json").write_text(json.dumps(manifest, indent=1))
    counts = {}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    print(f"{profile['id']}: {len(results)} rules -> " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    return 0


def write_output(out: Path, profile: dict, results: list[Result], meta: dict):
    pid = profile["id"]
    label = profile["label"]
    prefix = profile["policy_prefix"]
    pol_dir = out / "platforms" / "linux" / "policies"
    scr_dir = out / "platforms" / "linux" / "scripts" / f"nist-{pid}"
    lab_dir = out / "labels"
    fleet_dir = out / "fleets"
    for d in (pol_dir, lab_dir, fleet_dir):
        d.mkdir(parents=True, exist_ok=True)
    if scr_dir.exists():
        for f in scr_dir.glob("*.sh"):
            f.unlink()
    scr_dir.mkdir(parents=True, exist_ok=True)

    # one file per rule: policies/nist-<profile>/<nist group>/<rule id>.yml
    pol_root = pol_dir / f"nist-{pid}"
    if pol_root.exists():
        shutil.rmtree(pol_root)
    (pol_dir / f"nist-{pid}.yml").unlink(missing_ok=True)  # old single-file layout
    groups = set()
    names = set()
    for r in results:
        if r.status not in ("auto", "check_only"):
            continue
        name = f"{prefix} - {r.rule.title}"
        if name in names:
            name = f"{name} ({r.rule.id})"
        names.add(name)
        resolution = r.resolution or "See the rule discussion."
        if r.script:
            (scr_dir / f"{r.rule.id}.sh").write_text(r.script)
            resolution += f" Remediation script: {r.rule.id}.sh"
            if r.status == "check_only":
                resolution += " (not run automatically - review, then run it from the host's Scripts tab)."
        description = describe(r.rule, r.method)
        if r.cis:
            description += f" {meta['cis'].benchmark}: " + "; ".join(f"{c['id']} {c['title']}" for c in r.cis) + "."
        p = {
            "name": name,
            "description": description,
            "resolution": resolution,
            "query": r.query,
            "platform": "linux",
            "critical": False,
            "labels_include_any": [label["name"]],
        }
        if r.status == "auto":
            # relative to this policy file: policies/nist-<pid>/<group>/ -> scripts/nist-<pid>/
            p["run_script"] = {"path": f"../../../scripts/nist-{pid}/{r.rule.id}.sh"}
        gdir = pol_root / r.rule.group
        gdir.mkdir(parents=True, exist_ok=True)
        groups.add(r.rule.group)
        src = (f"checks/cis_{meta['family']}.yml" if r.rule.source == "cis"
               else f"usnistgov/linux_security@{meta['nist_sha'][:12]}")
        head = (
            f"# {r.rule.id} ({r.status.replace('_', '-')}) - {profile['name']}\n"
            f"# Generated by nist_to_fleet.py from {src}. "
            "Do not edit; change the profile/checks and regenerate.\n"
        )
        if "fleetd_sshd_config" in r.query:
            head += SSHD_TABLE_NOTE
        (gdir / f"{r.rule.id}.yml").write_text(head + dump_yaml([p]))

    labels = [{
        "name": label["name"],
        "description": label.get("description", f"Hosts running {label['name']}"),
        "query": label["query"],
        "label_membership_type": "dynamic",
        **({"platform": label["platform"]} if label.get("platform") else {}),
    }]
    (lab_dir / f"nist-{pid}.yml").write_text(dump_yaml(labels))

    fleet = {
        "name": profile.get("example_fleet_name", "Linux servers"),
        "policies": [{"paths": f"../platforms/linux/policies/nist-{pid}/{g}/*.yml"} for g in sorted(groups)],
        "reports": [{"path": "../platforms/linux/reports/nist-linux-evidence.yml"}],
        "controls": {"scripts": [{"paths": f"../platforms/linux/scripts/nist-{pid}/*.sh"}]},
    }
    (fleet_dir / f"example-{pid}.yml").write_text(
        "# Example fleet file. Merge the policies/reports/controls.scripts entries into your\n"
        "# real fleet file - applying this file as-is replaces that fleet's other settings.\n"
        "# Policy automations (run_script) need Fleet Premium and only work in fleet files.\n"
        + dump_yaml(fleet)
    )

    rep_src = HERE / "reports" / "nist-linux-evidence.yml"
    if rep_src.exists():
        rep_dir = out / "platforms" / "linux" / "reports"
        rep_dir.mkdir(parents=True, exist_ok=True)
        (rep_dir / rep_src.name).write_text(rep_src.read_text())

    write_coverage(out / f"COVERAGE-{pid}.md", profile, results, meta)


# Top-level sections of the CIS Ubuntu 22.04 (v3), 24.04 (v2) and 26.04 (v1) benchmarks.
CIS_UBUNTU_SECTIONS = {
    "1": "Initial Setup", "2": "Services", "3": "Network", "4": "Host Based Firewall",
    "5": "Access Control", "6": "Logging and Auditing", "7": "System Maintenance",
}
FLEETD_TABLES = ("file_lines", "fleetd_sshd_config")

# fleetd 1.64.0 shipped this table as `sshd_config`; later fleetd renamed it to
# `fleetd_sshd_config` because osquery 5.25.0 added a built-in `sshd_config` (a
# file parser with different columns). Written into every policy that uses it.
SSHD_TABLE_NOTE = (
    "# NOTE: fleetd_sshd_config was named sshd_config in fleetd 1.64.0 (renamed to avoid osquery\n"
    "# 5.25.0's built-in sshd_config). Hosts without fleetd_sshd_config error on this query and\n"
    "# Fleet records no result (neither pass nor fail). Don't switch to sshd_config: on osquery\n"
    "# >= 5.25.0 that's a different table with no `value` column. Upgrade fleetd instead.\n"
)


def write_fleet_cis(out: Path, profile: dict, results: list[Result], meta: dict):
    """Same policies in the layout of Fleet's own CIS benchmarks (fleetdm/fleet
    ee/cis/<os>/): one multi-document cis-policy-queries.yml keyed by cis_id,
    test/scripts/CIS_<id>.sh, README.md with sections covered and limitations."""
    cis: CisMap = meta["cis"]
    cfg = profile["cis"]
    level = 2 if profile["tag"] == "cis_lvl2" else 1
    in_scope = lambda c: any(lv.startswith("l1") or (level == 2 and lv.startswith("l2")) for lv in c.get("levels") or [])
    root = out / "ee" / "cis" / cfg["fleet_dir"]
    if root.exists():
        shutil.rmtree(root)
    (root / "test" / "scripts").mkdir(parents=True)

    # group emitted rules by their first CIS control
    groups: dict[str, list[Result]] = {}
    for r in results:
        if r.status in ("auto", "check_only") and r.cis:
            groups.setdefault(r.cis[0]["id"], []).append(r)
    by_id = {c["id"]: c for c in cis.controls}

    docs = []
    for cid in sorted(groups, key=cis_key):
        rs = groups[cid]
        ctl = by_id[cid]
        ids = sorted({c["id"] for r in rs for c in r.cis}, key=cis_key)
        if len(rs) == 1:
            query = rs[0].query
        else:
            query = "SELECT 1 WHERE " + "\n  AND ".join(f"EXISTS ({r.query.rstrip(';')})" for r in rs) + ";"
        name = f"CIS - {ctl['title']}"
        if any(t in query for t in FLEETD_TABLES):
            name += " (Fleetd Required)"
        texts = list(dict.fromkeys(r.rule.discussion.strip() for r in rs if r.rule.discussion))
        texts = [t for t in texts if not any(t != o and t in o for o in texts)]  # drop near-duplicates
        desc = "\n\n".join(texts)
        nist_rs = [r for r in rs if r.rule.source != "cis"]
        cis_rs = [r for r in rs if r.rule.source == "cis"]
        if nist_rs:
            desc += ("\n\n" if desc else "") + "Generated from NIST SCP Linux rule(s): " + ", ".join(
                f"{r.rule.id} ({r.method})" for r in nist_rs) + "."
        if cis_rs:
            desc += ("\n\n" if desc else "") + "Hand-written from the CIS audit: " + ", ".join(
                f"{r.rule.id} ({r.method})" for r in cis_rs) + f" in checks/cis_{profile['os_family']}.yml."
        resolution = "\n".join(r.resolution or r.rule.title for r in rs)
        scripted = [r for r in rs if r.script]
        if scripted:
            resolution += f"\n\nScript: test/scripts/CIS_{cid}.sh (the remediation)."
            body = [
                "#!/bin/bash",
                f"# CIS {cid} - {ctl['title']}",
                "# Applies the remediation (NIST SCP Linux, or hand-written) so the policy query passes (pass-only).",
                f"# Generated by nist_to_fleet.py ({meta['profile_id']}); do not edit.",
            ]
            for r in scripted:
                inner = r.script.split("\n", 1)[1] if r.script.startswith("#!") else r.script
                body += ["", f"# ---- {r.rule.id}", "(", inner.rstrip(), ")"]
            (root / "test" / "scripts" / f"CIS_{cid}.sh").write_text("\n".join(body) + "\n")
        lv = 1 if any(x.startswith("l1") for x in ctl.get("levels") or []) else 2
        docs.append({"apiVersion": "v1", "kind": "policy", "spec": {
            "name": name,
            "cis_id": ", ".join(ids),
            "platforms": "Linux",
            "platform": "linux",
            "description": _Literal(desc.strip() + "\n"),
            "resolution": _Literal(resolution.strip() + "\n"),
            "query": _Literal(query.strip() + "\n"),
            "purpose": "Informational",
            "tags": f"compliance, CIS, CIS_Level{lv}",
        }})
    head = (
        f"# {cis.benchmark} - Fleet policies generated from NIST SCP Linux "
        f"(usnistgov/linux_security@{meta['nist_sha'][:12]}) by nist_to_fleet.py.\n"
        "# Do not edit; change the profile/checks and regenerate.\n"
    )
    (root / "cis-policy-queries.yml").write_text(
        head + "".join("---\n" + dump_yaml(d) for d in docs))

    # ---- README
    covered = {i for rs in groups.values() for r in rs for i in (c["id"] for c in r.cis)}
    covered_ssg = {s for rs in groups.values() for r in rs for s in cis.resolved.get(r.rule.id, [])}
    # a hand-written check is written from the whole CIS audit, so it covers its recommendation fully
    by_hand = {c["id"] for rs in groups.values() for r in rs if r.rule.source == "cis" for c in r.cis}
    nist_by_cis: dict[str, list[Result]] = {}
    for r in results:
        for c in r.cis:
            nist_by_cis.setdefault(c["id"], []).append(r)
    scope = [c for c in cis.controls if in_scope(c)]
    manual = [c for c in scope if c["assessment"] == "Manual"]
    auto = [c for c in scope if c["assessment"] != "Manual"]
    partial = []
    for c in auto:
        need = [x for x in c.get("rules") or [] if "=" not in x]
        if c["id"] in covered and c["id"] not in by_hand and need and not set(need) <= covered_ssg:
            partial.append((c, [x for x in need if x not in covered_ssg]))
    # recommendations for the firewall / time service you didn't choose
    alt = lambda r: r.status == "excluded" and "rule belongs to" in r.reason
    not_chosen = [c for c in auto if c["id"] not in covered and nist_by_cis.get(c["id"])
                  and all(alt(r) for r in nist_by_cis[c["id"]])]
    missing = [c for c in auto if c["id"] not in covered and c not in not_chosen]

    def why(c):
        rs = nist_by_cis.get(c["id"])
        if not rs:
            return "no NIST rule or hand-written check for it"
        return "; ".join(f"`{r.rule.id}` {r.status}: {r.reason or '-'}" for r in rs)

    target = profile["label"]["name"]
    lines = [
        f"# {target} - CIS benchmark (generated from NIST SCP Linux)", "",
        f"Fleet policies for the **{cis.benchmark}**, Level {level} (server and workstation), in the layout of "
        "Fleet's [CIS benchmarks](https://github.com/fleetdm/fleet/tree/main/ee/cis).", "",
        "Each check is derived from the [NIST SCP Linux](https://github.com/usnistgov/linux_security) "
        "remediation for the rule (or a hand-written override), or, for recommendations no NIST rule covers, "
        f"hand-written from the CIS audit procedure (`checks/cis_{profile['os_family']}.yml`). CIS numbers and titles come from the benchmark (`{cfg['controls']}`, see cis/README.md), "
        "linked to the NIST rules through SCAP Security Guide rule ids. Descriptions are NIST's or our own, never CIS's. "
        "Review against the benchmark before treating a pass as CIS compliance.", "",
    ]
    if meta["version"] != meta["target_version"]:
        lines += [f"**Built from another release's rules:** NIST has no rules for {target} yet. These are the "
                  f"{profile['os_family']}{meta['version']} rules with the {target} adjustments in the profile "
                  f"(`profiles/{profile['id']}.yml`), numbered after {cis.benchmark}. Not verified on {target}.", ""]
    lines += [
        "## Status", "",
        f"{len(covered & {c['id'] for c in auto})} of {len(auto)} automated Level {level} recommendations have a policy "
        f"({len(partial)} of them only partly, see Notes). {len(missing)} automated and {len(manual)} manual "
        f"recommendations are not covered (see Limitations), and {len(not_chosen)} belong to an option "
        "this set doesn't use (see Org-decision policies).", "",
        "## Sections covered", "",
        "| Section | Title | Automated recs | With a policy |", "|---|---|---|---|",
    ]
    for sec, title in CIS_UBUNTU_SECTIONS.items():
        a = [c for c in auto if str(c["id"]).split(".")[0] == sec]
        lines.append(f"| {sec} | {title} | {len(a)} | {sum(1 for c in a if c['id'] in covered)} |")
    lines += ["", "## Limitations", "", "### Manual recommendations", "",
              "Manual in the benchmark, so not checked here:", ""]
    lines += [f"- **{c['id']}** {c['title']}" for c in manual] or ["- none"]
    lines += ["", "### Automated recommendations without a policy", ""]
    lines += [f"- **{c['id']}** {c['title']}: {why(c)}" for c in missing] or ["- none"]
    lines += ["", "## Org-decision policies", "",
              "CIS lets you pick one time-sync service and, in 22.04, rsyslog or journald for logging (the profile "
              "also picks a firewall; CIS itself now covers ufw only). This set uses:", ""]
    for k, v in (profile.get("choices") or {}).items():
        lines.append(f"- **{k}**: {v} (change `choices.{k}` in the profile and regenerate for another option)")
    if not_chosen:
        lines += ["", "Not generated, because they belong to an option not chosen:", ""]
        lines += [f"- **{c['id']}** {c['title']}" for c in not_chosen]
    lines += ["", "## Optional policies", "",
              f"Level {3 - level} recommendations are not generated; use a profile with `tag: cis_lvl{3 - level}`."
              if level == 1 else "None.", "",
              "## Notes", "",
              "- `(Fleetd Required)` policies read the fleetd tables `file_lines` and `fleetd_sshd_config`.",
              "- Policies aren't scoped to an OS version. Apply this file only to a fleet of hosts running "
              f"{target}, or add a label.",
              "- `test/scripts/CIS_<id>.sh` are pass-only: the remediation. There are no fail scripts. "
              "Run them only on disposable machines (see tests/run_test.sh in the generator repo).",
              "- Where several rules map to one recommendation, the policy requires all of them.",
              ]
    if partial:
        lines += ["", "### Partly covered", "",
                  "These have a policy, but the SCAP Security Guide rules linked to them check more than the "
                  "NIST rules cover:", ""]
        lines += [f"- **{c['id']}** {c['title']}: not covered: {', '.join(f'`{x}`' for x in miss)}" for c, miss in partial]
    (root / "README.md").write_text("\n".join(lines) + "\n")


def write_coverage(path: Path, profile: dict, results: list[Result], meta: dict):
    order = {"auto": 0, "check_only": 1, "skipped": 2, "excluded": 3}
    counts = {k: sum(1 for r in results if r.status == k) for k in order}
    lines = [
        f"# Coverage: {profile['name']}",
        "",
        f"Source: usnistgov/linux_security@{meta['nist_sha'][:12]}, tag `{profile['tag']}`, "
        f"{meta['family']} {meta['version']}: **{len(results)} rules**.",
        *([f"", f"Built from the NIST {meta['family']} {meta['version']} rules for {meta['family']} {meta['target_version']}; "
           "NIST has no rules for this release yet."] if meta['version'] != meta['target_version'] else []),
        *([f"", f"CIS numbers: {meta['cis'].benchmark} (see cis/README.md)."] if meta.get('cis') else []),
        "",
        "| Status | Rules | Meaning |",
        "|---|---|---|",
        f"| auto | {counts['auto']} | Policy plus run_script remediation |",
        f"| check_only | {counts['check_only']} | Policy only; script (if any) is in the scripts library for manual runs |",
        f"| skipped | {counts['skipped']} | No reliable osquery check; not emitted |",
        f"| excluded | {counts['excluded']} | Removed by a profile choice or exclude list |",
        "",
        "| Rule | Title | CIS | Status | Check | Note |",
        "|---|---|---|---|---|---|",
    ]
    for r in sorted(results, key=lambda r: (order[r.status], r.rule.id)):
        note = r.reason.replace("|", "\\|")
        cis = ", ".join(c["id"] for c in r.cis) or "-"
        lines.append(f"| `{r.rule.id}` | {r.rule.title} | {cis} | {r.status} | {r.method or '-'} | {note} |")
    path.write_text("\n".join(lines) + "\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--nist-repo", required=True, help="path to a clone of usnistgov/linux_security")
    ap.add_argument("--profile", required=True, action="append", help="profile YAML (repeatable)")
    ap.add_argument("--out", required=True, help="output directory (GitOps repo layout)")
    ap.add_argument("--manifest-dir", help="also write a JSON test manifest per profile here")
    ap.add_argument("--monitor", action="store_true",
                    help="monitor mode: every policy is check-only (no run_script), whatever the profile says. "
                         "Policy names are unchanged, so switching a fleet to the remediating set later keeps "
                         "each policy's history")
    a = ap.parse_args()
    rc = 0
    for p in a.profile:
        ns = argparse.Namespace(nist_repo=a.nist_repo, profile=p, out=a.out, manifest_dir=a.manifest_dir, monitor=a.monitor)
        rc |= generate(ns)
    return rc


if __name__ == "__main__":
    sys.exit(main())
