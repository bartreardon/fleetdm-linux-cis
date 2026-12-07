#!/bin/bash
# Create a DISPOSABLE Apple `container` machine for tests/run_container_test.sh:
# no home-directory mount, osquery installed, linux-base installed (the NIST
# fixes only act when it's present, as on a real Ubuntu host).
#
#   tests/setup_container_machine.sh <ubuntu-image> [machine-name]
#
# The image needs systemd as PID 1 (a "container machine" image), e.g. the one
# your existing Ubuntu container machine was created from.
set -euo pipefail

IMAGE=${1:?ubuntu container-machine image, e.g. local/ubuntu-machine:latest}
MACHINE=${2:-nist-test}
OSQUERY_VERSION=5.24.1
OSQUERY_SHA256_ARM64=6a14f55b8be802e1e9b10108295ce7df82437e02161f28030ce71711fbf27a64

container machine create "$IMAGE" -n "$MACHINE" --home-mount none --cpus 4 --memory 4G --progress plain
vm() { container machine run --root -n "$MACHINE" -- "$@"; }

cat <<EOF | container machine run --root -i -n "$MACHINE" -- tee /root/setup.sh >/dev/null
set -e
export DEBIAN_FRONTEND=noninteractive
cd /tmp
curl -fsSLO https://github.com/osquery/osquery/releases/download/${OSQUERY_VERSION}/osquery_${OSQUERY_VERSION}-1.linux_arm64.deb
echo "${OSQUERY_SHA256_ARM64}  osquery_${OSQUERY_VERSION}-1.linux_arm64.deb" | sha256sum -c -
apt-get update -q
apt-get install -y -q ./osquery_${OSQUERY_VERSION}-1.linux_arm64.deb linux-base
osqueryi --version
EOF
vm bash /root/setup.sh
