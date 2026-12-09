#!/bin/bash
# Run one profile end to end on a fresh Tart VM, then reboot and evaluate again:
#   vm_run.sh <image> <profile> <tag>
# <image> is a VM from build_images.sh (ubuntu-24.04, ubuntu-26.04-desktop, ...).
# The first run for a profile and tag makes base-<profile>-<tag> (osquery
# installed, 60 GB disk for aideinit); every run clones test-<profile>-<tag> from it.
# Results go to tests/results/<profile>-<tag>/, with after-reboot.json from the
# evaluation after the reboot. Settings: see lib.sh.
. "$(dirname "$0")/lib.sh"
: "${NIST_REPO:?set NIST_REPO to a checkout of usnistgov/linux_security}"
export NIST_REPO
IMAGE=${1:?image} PROFILE=${2:?profile, e.g. ubuntu2404-cis-l1} TAG=${3:?results tag, e.g. tart}
cd "$(dirname "$0")/../.."
BASE="base-$PROFILE-$TAG" VM="test-$PROFILE-$TAG"
export TEST_RESULTS_TAG=$TAG
RES="tests/results/$PROFILE-$TAG"
start_up() { start "$1"; wait_up "$1"; guard "$1"; }

echo "== $(date) base VM from $IMAGE"
if ! has_vm "$BASE"; then
  # local copy with a disk big enough for aideinit; setup_test_machine.sh clones it
  IMG="img-$PROFILE-$TAG"
  has_vm "$IMG" || { tart clone "$IMAGE" "$IMG"; tart set "$IMG" --disk-size 60; }
  one_vm; CUR=$BASE
  tests/setup_test_machine.sh "$IMG" "$BASE"
  guard "$BASE"
  # the cloud image grows its root filesystem on boot; record it
  tart exec "$BASE" df -h / </dev/null
  halt "$BASE"
fi

echo "== $(date) fresh test VM"
tart stop "$VM" 2>/dev/null || true; tart delete "$VM" 2>/dev/null || true
tart clone "$BASE" "$VM"
start_up "$VM"

echo "== $(date) run_test.sh"
tests/run_test.sh "$PROFILE" "$VM"
guard "$VM"

echo "== $(date) reboot and evaluate"
halt "$VM"; start_up "$VM"
tart exec "$VM" sudo -n python3 /opt/nisttest/runner.py eval "/opt/nisttest/manifest-$PROFILE.json" /opt/nisttest/after-reboot.json </dev/null
tart exec "$VM" sudo -n cat /opt/nisttest/after-reboot.json </dev/null > "$RES/after-reboot.json"
# config files must not have picked up NUL bytes across the reboot
tart exec "$VM" sudo -n sh -c 'grep -rlaP "\x00" /etc --include="*.conf" /etc/sudoers 2>/dev/null' </dev/null && echo "WARNING: NUL bytes in files above" || true
halt "$VM"
echo "== $(date) done: $RES"
