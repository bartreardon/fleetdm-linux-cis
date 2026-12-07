#!/usr/bin/env python3
"""Summarise a before/remediate/after test run into markdown.

  report.py <manifest.json> <before.json> <remediate.json> <after.json> <out.md>
"""
import json
import sys

manifest, before, rem, after, out = sys.argv[1:6]
pol = {p["id"]: p for p in json.load(open(manifest))}
b = {r["id"]: r for r in json.load(open(before))}
a = {r["id"]: r for r in json.load(open(after))}
log = {r["id"]: r for r in json.load(open(rem))}

rows, counts = [], {}
for pid, p in sorted(pol.items(), key=lambda kv: (kv[1]["status"], kv[0])):
    before_r, after_r = b[pid]["result"], a[pid]["result"]
    ex = log.get(pid, {}).get("exit", "-")
    if after_r == "error" or before_r == "error":
        verdict = "QUERY ERROR"
    elif after_r == "pass" and before_r == "fail" and p["script"]:
        verdict = "fixed by script"
    elif after_r == "pass" and before_r == "pass":
        verdict = "already compliant"
    elif after_r == "pass":
        verdict = "passes"
    elif p["script"]:
        verdict = "STILL FAILING after script"
    else:
        verdict = "failing (no script)"
    counts[verdict] = counts.get(verdict, 0) + 1
    note = (a[pid].get("error") or b[pid].get("error") or "")
    if verdict.startswith("STILL") and pid in log:
        note = log[pid]["out"]
    note = " ".join(note.split())[:220].replace("|", "\\|")
    rows.append(f"| `{pid}` | {p['status']} | {p['method']} | {before_r} | {ex} | {after_r} | {verdict} | {note} |")

lines = ["# Test results", "", "| Verdict | Policies |", "|---|---|"]
lines += [f"| {k} | {v} |" for k, v in sorted(counts.items())]
lines += ["", "| Rule | Status | Check | Before | Script exit | After | Verdict | Note |", "|---|---|---|---|---|---|---|---|"]
lines += rows
open(out, "w").write("\n".join(lines) + "\n")
for k, v in sorted(counts.items()):
    print(f"{v:4}  {k}")
