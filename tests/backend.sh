# Machine access for tests/setup_test_machine.sh and tests/run_test.sh.
# Sourced, not run. TEST_BACKEND picks how the test machine is reached:
#
#   container  Apple `container` machine (macOS, default)
#   tart       Tart VM (macOS). Commands go through `tart exec`, so the image
#              needs the Tart guest agent and passwordless sudo
#   docker     Docker container with systemd as PID 1 (macOS or Linux). Not
#              privileged, so sysctl and kernel-module fixes fail inside it
#   local      the machine you run this on (Linux only). The remediations
#              change THIS host: only use it on a throwaway VM
#
# Whatever the backend, the machine must be disposable: some remediations
# chmod/chown across every mounted filesystem and lock accounts.

BACKEND=${TEST_BACKEND:-container}

case "$BACKEND" in
  container)
    vm()   { container machine run --root -n "$MACHINE" -- "$@"; }
    vmin() { container machine run --root -i -n "$MACHINE" -- "$@"; }
    ;;
  tart)
    vm()   { tart exec "$MACHINE" sudo -n "$@" < /dev/null; }
    vmin() { tart exec -i "$MACHINE" sudo -n "$@"; }
    ;;
  docker)
    vm()   { docker exec -u 0 "$MACHINE" "$@"; }
    vmin() { docker exec -i -u 0 "$MACHINE" "$@"; }
    ;;
  local)
    if [ "$(id -u)" -eq 0 ]; then
      vm()   { "$@" < /dev/null; }
      vmin() { "$@"; }
    else
      vm()   { sudo "$@" < /dev/null; }
      vmin() { sudo "$@"; }
    fi
    ;;
  *)
    echo "TEST_BACKEND must be container, tart, docker or local (got '$BACKEND')" >&2
    exit 1
    ;;
esac

# Refuse machines that can reach your files. Call after the machine exists.
require_disposable() {
  case "$BACKEND" in
    container)
      local home_mount
      home_mount=$(container machine inspect "$MACHINE" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)[0]["homeMount"])')
      if [ "$home_mount" != "none" ]; then
        echo "refusing to run: machine '$MACHINE' mounts your home directory ($home_mount)" >&2
        exit 1
      fi
      ;;
    tart)
      # directories shared with `tart run --dir` show up as virtiofs mounts
      if vm grep -q ' virtiofs ' /proc/mounts; then
        echo "refusing to run: VM '$MACHINE' has host directories shared (tart run --dir); start it without --dir" >&2
        exit 1
      fi
      ;;
    docker)
      local src s bad
      while IFS= read -r src; do
        [ -n "$src" ] || continue
        s=${src%/}
        # the mount contains your home directory, or is inside it
        case "$HOME/" in "$s"/*) bad=1 ;; *) bad= ;; esac
        case "$s/" in "${HOME%/}"/*) bad=1 ;; esac
        if [ -n "$bad" ]; then
          echo "refusing to run: container '$MACHINE' bind-mounts $src, which overlaps your home directory" >&2
          exit 1
        fi
      done < <(docker inspect -f '{{range .Mounts}}{{if eq .Type "bind"}}{{println .Source}}{{end}}{{end}}' "$MACHINE")
      ;;
    local)
      if [ "$(uname -s)" != Linux ]; then
        echo "TEST_BACKEND=local only works on Linux" >&2
        exit 1
      fi
      if [ "${TEST_LOCAL_CONFIRM:-}" != "change-this-host" ]; then
        echo "refusing to run: TEST_BACKEND=local runs every remediation on this machine." >&2
        echo "On a throwaway VM, set TEST_LOCAL_CONFIRM=change-this-host to go ahead." >&2
        exit 1
      fi
      ;;
  esac
}
