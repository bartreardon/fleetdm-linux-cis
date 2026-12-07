#!/bin/bash
# End-to-end test of a profile on a DISPOSABLE Apple `container` machine:
# evaluate every policy, run every remediation script, evaluate again.
#
#   tests/run_container_test.sh <profile-id> [machine-name]
#
# The machine needs osquery installed and must NOT mount your home directory
# (some remediations chmod/chown across every mounted filesystem), e.g.:
#   container machine create local/ubuntu-machine:latest -n nist-test --home-mount none
# NIST_REPO points at a clone of usnistgov/linux_security.
set -euo pipefail

PROFILE=${1:?profile id, e.g. ubuntu2404-cis-l1}
MACHINE=${2:-nist-test}
NIST_REPO=${NIST_REPO:?set NIST_REPO to a clone of usnistgov/linux_security}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PY=${PYTHON:-python3}
WORK=$(mktemp -d)
RESULTS="$ROOT/tests/results/$PROFILE"
mkdir -p "$RESULTS"

home_mount=$(container machine inspect "$MACHINE" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)[0]["homeMount"])')
if [ "$home_mount" != "none" ]; then
  echo "refusing to run: machine '$MACHINE' mounts your home directory ($home_mount)" >&2
  exit 1
fi

# --root: remediations can change the login account (e.g. system-account shells)
vm() { container machine run --root -n "$MACHINE" -- "$@"; }
vmin() { container machine run --root -i -n "$MACHINE" -- "$@"; }

"$PY" "$ROOT/nist_to_fleet.py" --nist-repo "$NIST_REPO" --profile "$ROOT/profiles/$PROFILE.yml" \
  --out "$WORK/out" --manifest-dir "$WORK"

vm rm -rf /opt/nisttest
vm mkdir -p /opt/nisttest
tar --no-mac-metadata --no-xattrs -C "$WORK" -czf - "out/platforms/linux/scripts/nist-$PROFILE" "manifest-$PROFILE.json" \
  | vmin tar -xzf - -C /opt/nisttest
vmin tee /opt/nisttest/runner.py < "$ROOT/tests/runner.py" > /dev/null

M=/opt/nisttest/manifest-$PROFILE.json
vm python3 /opt/nisttest/runner.py eval "$M" /opt/nisttest/before.json
vm python3 /opt/nisttest/runner.py remediate "$M" "/opt/nisttest/out/platforms/linux/scripts/nist-$PROFILE" /opt/nisttest/remediate.json > "$RESULTS/remediate.log" 2>&1 || true
vm python3 /opt/nisttest/runner.py eval "$M" /opt/nisttest/after.json

for f in before remediate after; do vm cat "/opt/nisttest/$f.json" > "$RESULTS/$f.json"; done
cp "$WORK/manifest-$PROFILE.json" "$RESULTS/manifest.json"
"$PY" "$ROOT/tests/report.py" "$RESULTS/manifest.json" "$RESULTS/before.json" "$RESULTS/remediate.json" \
  "$RESULTS/after.json" "$RESULTS/TEST-RESULTS.md"
echo "report: $RESULTS/TEST-RESULTS.md"
rm -rf "$WORK"
