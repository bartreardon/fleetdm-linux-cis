#!/bin/bash
# End-to-end test of a profile on a DISPOSABLE Ubuntu machine: evaluate every
# policy, run every remediation script, evaluate again.
#
#   TEST_BACKEND=<backend> tests/run_test.sh <profile-id> [machine-name]
#
# TEST_BACKEND is container (Apple `container`, the default), tart, docker or
# local; see tests/backend.sh. Make the machine with tests/setup_test_machine.sh:
# it needs osquery, and must not see your home directory (some remediations
# chmod/chown across every mounted filesystem).
# NIST_REPO points at a clone of usnistgov/linux_security.
#
# Results go to tests/results/<profile>/ for the container backend and to
# tests/results/<profile>-<tag>/ otherwise. The tag is TEST_RESULTS_TAG, or the
# backend name (e.g. ubuntu2204-cis-l1-tart). Use a tag per kind of machine or
# run (TEST_RESULTS_TAG=tart-desktop, tart-after-reboot). An existing results
# directory is never overwritten unless TEST_RESULTS_OVERWRITE=1.
set -euo pipefail

PROFILE=${1:?profile id, e.g. ubuntu2404-cis-l1}
MACHINE=${2:-nist-test}
NIST_REPO=${NIST_REPO:?set NIST_REPO to a clone of usnistgov/linux_security}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PY=${PYTHON:-python3}
WORK=$(mktemp -d)

# shellcheck source=tests/backend.sh
. "$ROOT/tests/backend.sh"

TAG=${TEST_RESULTS_TAG:-}
if [ -z "$TAG" ] && [ "$BACKEND" != container ]; then TAG=$BACKEND; fi
RESULTS="$ROOT/tests/results/$PROFILE${TAG:+-$TAG}"
if [ -e "$RESULTS" ] && [ "${TEST_RESULTS_OVERWRITE:-}" != 1 ]; then
  echo "refusing to overwrite $RESULTS: set TEST_RESULTS_TAG to write elsewhere, or TEST_RESULTS_OVERWRITE=1" >&2
  exit 1
fi

require_disposable
mkdir -p "$RESULTS"

"$PY" "$ROOT/nist_to_fleet.py" --nist-repo "$NIST_REPO" --profile "$ROOT/profiles/$PROFILE.yml" \
  --out "$WORK/out" --manifest-dir "$WORK"

vm rm -rf /opt/nisttest
vm mkdir -p /opt/nisttest
TAR_FLAGS=()  # keep macOS metadata files out of the archive (bsdtar only)
case "$(tar --version 2>/dev/null)" in *bsdtar*) TAR_FLAGS=(--no-mac-metadata --no-xattrs) ;; esac
tar ${TAR_FLAGS[@]+"${TAR_FLAGS[@]}"} -C "$WORK" -czf - "out/platforms/linux/scripts/nist-$PROFILE" "manifest-$PROFILE.json" \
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
