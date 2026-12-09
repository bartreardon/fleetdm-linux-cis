# shellcheck shell=bash
# Shared by build_images.sh and vm_run.sh. Settings, from the environment or from
# $TART_WORK/env.sh:
#   TART_WORK      directory for downloads, build files and logs (required)
#   TART_HOME      where Tart keeps its VMs (Tart's own setting; default ~/.tart)
#   NIST_REPO      checkout of usnistgov/linux_security (vm_run.sh)
#   TART_RUN_ARGS  extra `tart run` options, e.g. --net-bridged=en0 (default:
#                  Tart's shared NAT network)
#   TART_MAC       a fixed MAC address for every VM (bridged networks that only
#                  accept known MACs); tests/setup_test_machine.sh reads it too
# One VM runs at a time: starting a second one is refused.
set -euo pipefail
: "${TART_WORK:?set TART_WORK to a directory for downloads, build files and logs}"
if [ -f "$TART_WORK/env.sh" ]; then . "$TART_WORK/env.sh"; fi
LOGS=$TART_WORK/logs; mkdir -p "$LOGS"
export TEST_BACKEND=tart
command -v tart >/dev/null || { echo "tart is not on PATH" >&2; exit 1; }

# capture `tart list` before matching: with pipefail, `tart list | grep -q` can
# fail when grep exits early
has_vm() { local l; l=$(tart list); grep -qE " $1 " <<<"$l"; }
is_running() { local l; l=$(tart list); awk -v n="$1" '$2==n && $NF=="running" {f=1} END {exit !f}' <<<"$l"; }
one_vm() {
  local l; l=$(tart list)
  if awk 'NR>1 && $NF=="running" {f=1} END {exit !f}' <<<"$l"; then
    echo "a VM is already running; one VM at a time" >&2
    awk 'NR==1 || $NF=="running"' <<<"$l" >&2; exit 1
  fi
}
net_prep() {
  one_vm
  if [ -n "${TART_MAC:-}" ]; then tart set "$1" --mac "$TART_MAC"; fi
}
wait_up() {
  for _ in $(seq 1 180); do tart exec "$1" true </dev/null >/dev/null 2>&1 && return 0; sleep 5; done
  echo "VM $1 did not come up" >&2; return 1
}
# start <vm>: boot headless in the background (logs/<vm>.console)
start() {
  CUR=$1; net_prep "$1"
  # shellcheck disable=SC2086  # TART_RUN_ARGS is a list of options
  nohup tart run --no-graphics ${TART_RUN_ARGS:-} "$1" >"$LOGS/$1.console" 2>&1 &
}
# Shut down from inside the guest and wait. `tart stop` force-kills a VM after its
# timeout, and unflushed writes come back as NUL-filled blocks in config files.
halt() {
  tart exec "$1" sudo -n sh -c 'sync; systemctl poweroff' </dev/null >/dev/null 2>&1 || true
  for _ in $(seq 1 60); do is_running "$1" || return 0; sleep 5; done
  echo "VM $1 did not power off; forcing" >&2; tart stop "$1"
}
# Whatever fails, never leave the last VM we started running.
trap '[ -n "${CUR:-}" ] && halt "$CUR"' EXIT
# guard <vm>: stop the VM and the script if the guest has any IPv6 address, or
# admin has a usable password (these images keep it locked; tart exec needs none)
guard() {
  tart exec "$1" sh -c '
    a=$(ip -6 -o addr show scope global; ip -6 -o addr show scope link)
    d=$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6)
    if [ -n "$a" ] || [ "$d" != 1 ]; then echo "IPv6 is on: disable_ipv6=$d"; echo "$a"; exit 1; fi
    sudo -n passwd -S admin | grep -q " L " || { echo "admin has a usable password"; exit 1; }' </dev/null \
    || { echo "stopping $1: IPv6 must be off and admin password-locked" >&2; halt "$1"; exit 1; }
}
