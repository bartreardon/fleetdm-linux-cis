#!/usr/bin/env python3
"""Build a CIS control file (ComplianceAsCode format) from a CIS benchmark PDF.

Takes the recommendation numbers, titles, assessment status and profiles from
the PDF, and links each recommendation to SCAP Security Guide rule ids:
  1. cis/rule_map.yml entry for the recommendation's title (hand-checked), else
  2. the previous control file's recommendation with the same title, else
  3. a sysctl / kernel module / package named in the title.
Only numbers, titles and levels are written; no CIS benchmark text.

    python3 cis/build_controls.py --pdf CIS_Ubuntu_Linux_24.04_LTS_Benchmark_v2.0.0.pdf \
        --base cis/ComplianceAsCode/cis_ubuntu2404.yml --base cis/ComplianceAsCode/cis_ubuntu2204.yml \
        --product ubuntu2404 --out cis/cis_ubuntu2404.yml

Needs pdftotext (poppler-utils).
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
HEAD_RE = re.compile(r"^(\d+(?:\.\d+)+)\s+(.*)$")


def pdf_text(pdf: Path) -> str:
    return subprocess.check_output(["pdftotext", "-layout", str(pdf), "-"], text=True, errors="replace")


def parse(text: str):
    """-> (benchmark title, version, [ {id, title, assessment, levels} ])"""
    lines = [l.replace("\f", "").replace("Internal Only - General", "") for l in text.split("\n")]
    lines = [l for l in lines if not re.match(r"^\s*Page \d+\s*$", l)]
    head = " ".join(l.strip() for l in lines[:12] if l.strip())
    m = re.search(r"^(CIS .*?Benchmark)\s+v(\d+\.\d+\.\d+)", head)
    if not m:
        sys.exit("can't find the benchmark title and version on the first page")
    title, version = " ".join(m.group(1).split()), m.group(2)
    recs = []
    for k, l in enumerate(lines):
        if l.strip() != "Profile Applicability:":
            continue
        j, block = k - 1, []
        while j >= 0 and not lines[j].strip():
            j -= 1
        while j >= 0 and lines[j].strip() and len(block) < 4:
            block.insert(0, lines[j].strip())
            j -= 1
        hm = HEAD_RE.match(" ".join(block))
        if not hm:
            sys.exit(f"no recommendation heading above line {k}: {block}")
        rid, rtitle = hm.groups()
        am = re.search(r"\((Automated|Manual)\)\s*$", rtitle)
        if not am:
            sys.exit(f"{rid}: no (Automated)/(Manual) in title: {rtitle}")
        levels = []
        for p in lines[k + 1:k + 8]:
            pm = re.match(r"^\s*•\s*Level ([12]) - (Server|Workstation)\s*$", p)
            if pm:
                levels.append(f"l{pm.group(1)}_{pm.group(2).lower()}")
        if not levels:
            sys.exit(f"{rid}: no profile applicability found")
        recs.append({"id": rid, "title": " ".join(rtitle[:am.start()].split()), "assessment": am.group(1),
                     "levels": levels})
    # The Summary Table appendix is the full list; a recommendation can be missing
    # its own page (24.04 v2.0.0 has no page for 1.5.10). Add those with level None.
    body_ids = {r["id"] for r in recs}
    for sid, stitle, sassess in summary(lines):
        if sid not in body_ids:
            recs.append({"id": sid, "title": stitle, "assessment": sassess, "levels": None})
    recs.sort(key=lambda r: [int(x) for x in r["id"].split(".")])
    ids = [r["id"] for r in recs]
    if len(ids) != len(set(ids)):
        sys.exit("duplicate recommendation ids: " + ", ".join(sorted({i for i in ids if ids.count(i) > 1})))
    return title, version, recs


def summary(lines: list) -> list:
    """(id, title, assessment) for every recommendation in 'Appendix: Summary Table'."""
    try:
        start = max(i for i, l in enumerate(lines) if l.strip() == "Appendix: Summary Table")
    except ValueError:
        sys.exit("no 'Appendix: Summary Table' in the PDF")
    out, cur = [], None
    for l in lines[start + 1:]:
        s = re.sub(r"[^\x20-\x7e]", " ", l).strip()  # drop the table's check-box glyphs
        if s.startswith("Appendix:"):
            break
        m = re.match(r"^(\d+(?:\.\d+)*)\s{2,}(.*)$", s)
        if m:
            cur = [m.group(1), m.group(2).strip()]
        elif s and cur:
            cur[1] += " " + s
        elif not s:
            cur = None
            continue
        if cur:
            am = re.search(r"\((Automated|Manual)\)\s*$", cur[1])
            if am:
                out.append((cur[0], " ".join(cur[1][:am.start()].split()), am.group(1)))
                cur = None
    return out


def norm(t: str) -> str:
    t = re.sub(r"\s*\((Automated|Manual)\)?\s*$", "", " ".join(t.split())).lower()
    # newer benchmarks say "Ensure access to X is configured" for v1's "Ensure permissions on X are configured"
    t = re.sub(r"^ensure permissions on (.*) (?:is|are) configured$", r"ensure access to \1 is configured", t)
    return re.sub(r"[^a-z0-9-]", "", t)


def guess(title: str, universe: set) -> list:
    t = title.lower()
    m = re.search(r"\b((?:net|kernel|fs)\.[\w.]+) is configured", t)
    if m:
        rid = "sysctl_" + m.group(1).replace(".", "_")
        return [rid] if rid in universe else []
    m = re.match(r"ensure ([\w-]+) kernel module is not available", t)
    if m:
        rid = f"kernel_module_{m.group(1).replace('-', '_')}_disabled"
        return [rid] if rid in universe else []
    return []


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pdf", required=True)
    ap.add_argument("--base", required=True, action="append",
                    help="previous control file(s) to carry SSG rule ids over from, by title")
    ap.add_argument("--product", required=True, help="e.g. ubuntu2404")
    ap.add_argument("--map", default=str(HERE / "rule_map.yml"))
    ap.add_argument("--out", required=True)
    ap.add_argument("--report", action="store_true", help="list how each recommendation got its rules")
    a = ap.parse_args()

    title, version, recs = parse(pdf_text(Path(a.pdf)))
    mdoc = yaml.safe_load(open(a.map)) or {}
    page_levels = {norm(k): v for k, v in (mdoc.pop("_levels", None) or {}).items()}
    manual = {norm(k): v for k, v in mdoc.items()}
    by_title, universe = {}, set()
    for b in a.base:
        for c in yaml.safe_load(open(b))["controls"]:
            by_title.setdefault(norm(c["title"]), c.get("rules") or [])
            universe.update(r for r in c.get("rules") or [] if "=" not in r)

    controls, how = [], []
    for r in recs:
        if r["levels"] is None:
            r["levels"] = page_levels.get(norm(r["title"]))
            if not r["levels"]:
                sys.exit(f"{r['id']} {r['title']}: in the Summary Table but has no page, so no profile levels; "
                         "add it under _levels in rule_map.yml")
            print(f"note: {r['id']} has no page in the PDF; levels from rule_map.yml _levels", file=sys.stderr)
        if norm(r["title"]) in manual:
            rules, src = list(manual[norm(r["title"])] or []), "map"
        elif norm(r["title"]) in by_title:
            rules, src = list(by_title[norm(r["title"])]), "title"
        else:
            rules = guess(r["title"], universe)
            src = "guess" if rules else "none"
        how.append((r, src, rules))
        c = {"id": r["id"], "title": f"{r['title']} ({r['assessment']})", "levels": r["levels"]}
        if rules:
            c["rules"] = rules
        c["status"] = r["assessment"].lower()
        controls.append(c)

    doc = {
        "policy": title, "title": title, "id": f"cis_{a.product}", "version": version,
        "source": "https://www.cisecurity.org/cis-benchmarks",
        "levels": [{"id": "l1_server"}, {"id": "l2_server", "inherits_from": ["l1_server"]},
                   {"id": "l1_workstation"}, {"id": "l2_workstation", "inherits_from": ["l1_workstation"]}],
        "reference_type": "cis", "product": a.product, "controls": controls,
    }
    hdr = (f"# {title} v{version}: recommendation numbers, titles and levels, built by\n"
           f"# cis/build_controls.py from the benchmark PDF. SSG rule ids: cis/rule_map.yml, or carried\n"
           f"# over by title from {', '.join(a.base)} (ComplianceAsCode, BSD-3-Clause).\n"
           "# Do not edit by hand; change rule_map.yml and rebuild (see cis/README.md).\n---\n")
    Path(a.out).write_text(hdr + yaml.safe_dump(doc, sort_keys=False, width=200))
    counts = {}
    for _, s, _ in how:
        counts[s] = counts.get(s, 0) + 1
    print(f"{a.out}: {title} v{version}, {len(recs)} recommendations; rules from " +
          ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    if a.report:
        for r, s, rules in how:
            print(f"  {s:5} {r['id']:10} {r['assessment'][0]} {','.join(x[:2] + x[-1] for x in r['levels']):14} "
                  f"{r['title'][:70]:70} {' '.join(rules)}")


if __name__ == "__main__":
    main()
