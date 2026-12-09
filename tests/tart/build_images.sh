#!/bin/bash
# Build Ubuntu images for Tart (macOS, Apple silicon), for tests/run_test.sh:
#   build_images.sh server <22.04|24.04|26.04>
#       ubuntu-<release> from Ubuntu's arm64 cloud image, laid out like
#       ghcr.io/cirruslabs/ubuntu: user admin with passwordless sudo and the Tart
#       guest agent. admin's password is locked and SSH password login is off;
#       tart exec needs neither.
#   build_images.sh desktop <release>
#       ubuntu-<release>-desktop: ubuntu-<release> plus the ubuntu-desktop
#       metapackage (the usual way to get a desktop from a server install)
# Settings: see lib.sh. Needs qemu-img (installed with Homebrew if missing).
#
# IPv6 is off in these images, from the first boot. It's turned off in the guest's
# network config (plus a sysctl backstop), so the kernel keeps its IPv6 sysctls and
# the CIS IPv6 sysctl checks still mean something; not with ipv6.disable=1, which
# removes them.
. "$(dirname "$0")/lib.sh"
B="$TART_WORK/build"; mkdir -p "$B"

AGENT_VER=0.15.0
AGENT=tart-guest-agent_${AGENT_VER}_linux_arm64.deb
AGENT_SHA=13e7f91eb327f7e8db126826dafa89269da808f3b5199390980742e2cbff1163

# netplan for the guest's NIC: DHCPv4 only, no IPv6 at all. `dhcp-identifier:
# mac` is cirruslabs' fix so `tart ip` finds the lease.
NIC='ethernets:
  all:
    match:
      name: en*
    dhcp4: true
    dhcp-identifier: mac
    dhcp6: false
    accept-ra: false
    link-local: [ ipv4 ]'

server() {
  local REL=$1 CODE
  case "$REL" in
    22.04) CODE=jammy ;; 24.04) CODE=noble ;; 26.04) CODE=resolute ;;
    *) echo "release must be 22.04, 24.04 or 26.04" >&2; exit 1 ;;
  esac
  local NAME=ubuntu-$REL URL=https://cloud-images.ubuntu.com/$CODE/current
  local IMG=$CODE-server-cloudimg-arm64.img
  cd "$B"
  command -v qemu-img >/dev/null || HOMEBREW_NO_AUTO_UPDATE=1 brew install -q qemu
  curl -fsSLo SHA256SUMS "$URL/SHA256SUMS"
  curl -fsSLo "$IMG" "$URL/$IMG"
  grep " \*$IMG\$" SHA256SUMS | sed 's/ \*/  /' | shasum -a 256 -c -
  qemu-img convert -f qcow2 -O raw "$IMG" disk.raw

  rm -rf seed; mkdir seed
  echo "local-hostname: ubuntu" > seed/meta-data
  # read by cloud-init's local stage, before the network comes up
  { echo "network:"; echo "  version: 2"; echo "$NIC" | sed 's/^/  /'; } > seed/network-config
  cat > seed/user-data <<EOF
#cloud-config
users:
  - name: admin
    primary_group: admin
    sudo: ALL=(ALL) NOPASSWD:ALL
    lock_passwd: true
    shell: /bin/bash
ssh_pwauth: false
write_files:
  # later boots have no seed: cloud-init renders the network from this
  - path: /etc/cloud/cloud.cfg.d/99_cirruslabs.cfg
    content: |
      datasource_list: [ None ]
      ssh_pwauth: false
      network:
        version: 2
$(echo "$NIC" | sed 's/^/        /')
  # backstop, in case anything else brings an interface up with IPv6
  - path: /etc/sysctl.d/10-test-env-no-ipv6.conf
    content: |
      # test image: IPv6 off (see tests/tart/build_images.sh)
      net.ipv6.conf.all.disable_ipv6 = 1
      net.ipv6.conf.default.disable_ipv6 = 1
runcmd:
  - [ sh, -c, "cd /tmp && curl -fsSLO https://github.com/cirruslabs/tart-guest-agent/releases/download/v$AGENT_VER/$AGENT && echo '$AGENT_SHA  $AGENT' | sha256sum -c - && apt-get install -y ./$AGENT" ]
power_state:
  mode: poweroff
  condition: true
EOF
  rm -f seed.iso; hdiutil makehybrid -quiet -iso -joliet -default-volume-name cidata -o seed.iso seed

  tart delete "$NAME" 2>/dev/null || true
  tart create --linux "$NAME"
  mv disk.raw "${TART_HOME:-$HOME/.tart}/vms/$NAME/disk.img"
  tart set "$NAME" --disk-size 20
  echo "first boot (cloud-init), powers off when done"
  net_prep "$NAME"
  # shellcheck disable=SC2086
  tart run --no-graphics ${TART_RUN_ARGS:-} --disk "$B/seed.iso" "$NAME" >"$LOGS/$NAME-firstboot.console" 2>&1
  echo "second boot, without the seed"
  start "$NAME"; wait_up "$NAME"
  tart exec "$NAME" sh -c 'grep PRETTY_NAME /etc/os-release; uname -r; id; sudo -n true && echo sudo-ok; sudo -n passwd -S admin; systemctl is-active tart-guest-agent; df -h /' </dev/null
  guard "$NAME"
  halt "$NAME"
  rm -f "$B/$IMG" "$B/disk.raw"
}

desktop() {
  local BASE=ubuntu-$1 NAME=ubuntu-$1-desktop
  tart delete "$NAME" 2>/dev/null || true
  tart clone "$BASE" "$NAME"
  tart set "$NAME" --disk-size 40
  start "$NAME"; wait_up "$NAME"; guard "$NAME"
  # ubuntu-desktop makes NetworkManager netplan's renderer. On 26.04 netplan then
  # writes no networkd file for the NIC, and networkd falls back to dracut's
  # catch-all zzzz-dracut-default.network (DHCP=yes, IPv6 on); left to
  # NetworkManager, its ipv6.method turns IPv6 back on too. Pin the NIC to
  # networkd, as on the server image, and keep NetworkManager off it.
  tart exec "$NAME" sudo -n sh -c 'mkdir -p /etc/NetworkManager/conf.d && printf "[keyfile]\nunmanaged-devices=interface-name:en*\n" > /etc/NetworkManager/conf.d/90-test-env-unmanaged.conf && umask 077 && printf "%s\n" "network:" "  version: 2" "  ethernets:" "    all:" "      match:" "        name: en*" "      renderer: networkd" > /etc/netplan/90-test-env-networkd.yaml && netplan generate && echo netplan-ok' </dev/null
  tart exec "$NAME" sudo -n sh -c 'export DEBIAN_FRONTEND=noninteractive; apt-get update -q && apt-get install -y -q ubuntu-desktop' </dev/null
  guard "$NAME"
  halt "$NAME"
  # NetworkManager comes with the desktop: check IPv6 is still off after a boot
  start "$NAME"; wait_up "$NAME"
  sleep 30
  tart exec "$NAME" sh -c 'systemctl get-default; systemctl is-active gdm; dpkg -l ubuntu-desktop | tail -1; networkctl status enp0s1 --no-pager | grep "Network File"' </dev/null
  guard "$NAME"
  halt "$NAME"
}

"$@"
