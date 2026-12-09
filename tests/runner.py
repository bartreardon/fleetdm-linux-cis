#!/usr/bin/env python3
"""Runs inside a disposable Linux test host, as root. Stdlib only.

  runner.py eval      <manifest.json> <results.json>
  runner.py remediate <manifest.json> <scripts_dir> <log.json>

`eval` runs every policy query with osqueryi. Plain osquery doesn't have
fleetd's extension tables, so the runner creates temp tables with the same
names and columns from the host's real data before each query:
  file_lines          rows read from the files the queries' LIKE globs match
  fleetd_sshd_config  rows from `sshd -G` (keyword lowercased, like fleetd)
SQLite resolves temp tables first, so the policy SQL runs unmodified.
"""
import concurrent.futures as cf
import glob
import json
import os
import re
import subprocess
import sys

LIKE_RE = re.compile(r"file_lines\s+WHERE\s+path\s+LIKE\s+'([^']+)'", re.I)


def sql_str(s):
    return "'" + s.replace("'", "''") + "'"


def shim_sql(queries):
    patterns = sorted({p for q in queries for p in LIKE_RE.findall(q)})
    files = sorted({f for p in patterns for f in glob.glob(p.replace("%", "*")) if os.path.isfile(f)})
    rows = []
    for f in files:
        try:
            if os.path.getsize(f) > 2_000_000:
                continue
            with open(f, encoding="utf-8", errors="replace") as fh:
                for line in fh.read().splitlines():
                    rows.append(f"({sql_str(f)}, {sql_str(line)})")
        except OSError:
            pass
    out = ["CREATE TEMP TABLE file_lines (path TEXT, line TEXT);"]
    for i in range(0, len(rows), 400):
        out.append("INSERT INTO file_lines VALUES " + ", ".join(rows[i:i + 400]) + ";")

    out.append("CREATE TEMP TABLE fleetd_sshd_config (keyword TEXT, value TEXT, connection_spec TEXT);")
    os.makedirs("/run/sshd", exist_ok=True)
    try:
        g = subprocess.run(["sshd", "-G"], capture_output=True, text=True, timeout=20)
        srows = []
        for line in g.stdout.splitlines():
            if " " in line:
                k, v = line.split(" ", 1)
                srows.append(f"({sql_str(k.lower())}, {sql_str(v)}, '')")
        for i in range(0, len(srows), 400):
            out.append("INSERT INTO fleetd_sshd_config VALUES " + ", ".join(srows[i:i + 400]) + ";")
    except (OSError, subprocess.TimeoutExpired):
        pass  # sshd not installed: table stays empty, like fleetd's
    return "\n".join(out) + "\n"


def run_query(shim, policy):
    q = policy["query"].strip().rstrip(";")
    sql = shim + f"SELECT count(*) AS n FROM ({q});\n"
    p = subprocess.run(["osqueryi", "--json"], input=sql, capture_output=True, text=True, timeout=120)
    err = "\n".join(l for l in p.stderr.splitlines() if l.strip() and "W" not in l[:1])
    try:
        arrays = re.findall(r"\[[^\[\]]*\]", p.stdout, re.S)
        n = int(json.loads(arrays[-1])[0]["n"])
        return {"id": policy["id"], "result": "pass" if n > 0 else "fail"}
    except Exception:
        return {"id": policy["id"], "result": "error", "error": (err or p.stdout)[-600:]}


def cmd_eval(manifest, out):
    policies = json.load(open(manifest))
    shim = shim_sql([p["query"] for p in policies])
    with cf.ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(lambda p: run_query(shim, p), policies))
    json.dump(results, open(out, "w"), indent=1)
    counts = {}
    for r in results:
        counts[r["result"]] = counts.get(r["result"], 0) + 1
    print("eval:", counts)


def cmd_remediate(manifest, scripts_dir, out):
    policies = json.load(open(manifest))
    with_scripts = [p for p in policies if p.get("script")]
    # installs first (later fixes configure what they install), then the rest
    with_scripts.sort(key=lambda p: (0 if p["method"] == "package" and "Install" in p["resolution"] else 1, p["id"]))
    log = []
    for p in with_scripts:
        path = os.path.join(scripts_dir, p["script"])
        try:
            r = subprocess.run(["/bin/bash", path], capture_output=True, text=True, timeout=900)
            log.append({"id": p["id"], "exit": r.returncode, "out": (r.stdout + r.stderr)[-800:]})
        except subprocess.TimeoutExpired:
            log.append({"id": p["id"], "exit": "timeout", "out": ""})
        except OSError as e:  # the script couldn't start (e.g. I/O error): record it, keep going
            log.append({"id": p["id"], "exit": "oserror", "out": str(e)})
        print(f"{p['id']}: exit {log[-1]['exit']}", flush=True)
    json.dump(log, open(out, "w"), indent=1)


if __name__ == "__main__":
    if sys.argv[1] == "eval":
        cmd_eval(sys.argv[2], sys.argv[3])
    elif sys.argv[1] == "remediate":
        cmd_remediate(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        sys.exit(__doc__)
