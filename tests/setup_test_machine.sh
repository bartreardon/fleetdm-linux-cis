#!/bin/bash
# Create a DISPOSABLE Ubuntu test machine for tests/run_test.sh: no access to
# your home directory, osquery installed, linux-base installed (the NIST fixes
# only act when it's present, as on a real Ubuntu host).
#
#   TEST_BACKEND=<backend> tests/setup_test_machine.sh <image> [machine-name]
#
# Backends (see tests/backend.sh):
#   container  Apple `container` (macOS). <image> is a container-machine image
#              with systemd as PID 1.
#   tart       Tart (macOS). <image> is a Tart Ubuntu image with the guest
#              agent, e.g. ghcr.io/cirruslabs/ubuntu:latest. Started headless,
#              with no shared directories.
#   docker     Docker (macOS or Linux). <image> must boot systemd (/sbin/init).
#              Runs unprivileged, so sysctl and kernel-module fixes fail in it.
#   local      Linux only: installs osquery on this machine; <image> is ignored
#              (pass -). Needs TEST_LOCAL_CONFIRM=change-this-host.
set -euo pipefail

IMAGE=${1:?image (see the header of this script), or - for TEST_BACKEND=local}
MACHINE=${2:-nist-test}
PY=${PYTHON:-python3}  # used by backend.sh
export PY
OSQUERY_VERSION=5.24.1
# sha256 digests of the release assets on github.com/osquery/osquery
OSQUERY_SHA256_arm64=6a14f55b8be802e1e9b10108295ce7df82437e02161f28030ce71711fbf27a64
OSQUERY_SHA256_amd64=c6a37aec1156712cce0fafeb01a3697a2b73a1863a2b39fc3473b07600aea68d

# shellcheck source=tests/backend.sh
. "$(dirname "$0")/backend.sh"

case "$BACKEND" in
  container)
    container machine create "$IMAGE" -n "$MACHINE" --home-mount none --cpus 4 --memory 4G --progress plain
    ;;
  tart)
    tart clone "$IMAGE" "$MACHINE"
    # optional: TART_MAC gives the clone a fixed MAC address, TART_RUN_ARGS adds
    # tart run options (e.g. --net-bridged=en0)
    [ -z "${TART_MAC:-}" ] || tart set "$MACHINE" --mac "$TART_MAC"
    # shellcheck disable=SC2086  # TART_RUN_ARGS is a list of options
    tart run --no-graphics ${TART_RUN_ARGS:-} "$MACHINE" > /dev/null 2>&1 &
    echo "waiting for the Tart guest agent..."
    for _ in $(seq 60); do vm true 2>/dev/null && break; sleep 5; done
    vm true
    ;;
  docker)
    docker run -d --name "$MACHINE" --cgroupns=host \
      -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock --tmpfs /tmp \
      "$IMAGE" /sbin/init
    for _ in $(seq 30); do vm systemctl is-system-running > /dev/null 2>&1 && break; sleep 2; done
    ;;
  local) ;;
esac
require_disposable

cat <<EOF | vmin tee /root/setup.sh > /dev/null
set -e
export DEBIAN_FRONTEND=noninteractive
arch=\$(dpkg --print-architecture)
case "\$arch" in
  arm64) sha=${OSQUERY_SHA256_arm64} ;;
  amd64) sha=${OSQUERY_SHA256_amd64} ;;
  *) echo "no osquery package for \$arch" >&2; exit 1 ;;
esac
apt-get update -q
apt-get install -y -q curl ca-certificates
deb=osquery_${OSQUERY_VERSION}-1.linux_\$arch.deb
cd /tmp
curl -fsSLO https://github.com/osquery/osquery/releases/download/${OSQUERY_VERSION}/\$deb
echo "\$sha  \$deb" | sha256sum -c -
apt-get install -y -q ./\$deb linux-base python3
osqueryi --version
EOF
vm bash /root/setup.sh
