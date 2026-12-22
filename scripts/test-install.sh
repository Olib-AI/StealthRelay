#!/usr/bin/env bash
# =============================================================================
# Tests for install.sh. Nothing outside a temporary folder is touched: the
# script runs with its system paths moved into that folder, and with stand-ins
# for every command that reaches the network, the service manager or root.
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

FAILED=0
pass() { echo "  ok    $1"; }
fail() { echo "  FAIL  $1"; FAILED=1; }
check() {
    local what="$1"
    shift
    if "$@"; then pass "$what"; else fail "$what"; fi
}

# ── Stand-ins ─────────────────────────────────────────────────────────────────

# A relay binary that only knows its version.
fake_relay() {
    printf '#!/bin/sh\necho "stealth-relay %s (test)"\n' "$1"
}

write_stubs() {
    mkdir -p "$ROOT/bin"

    cat > "$ROOT/bin/curl" << 'STUB'
#!/usr/bin/env bash
out="" url=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        --max-time) shift 2 ;;
        -*) shift ;;
        *)  url="$1"; shift ;;
    esac
done
case "$url" in
    */releases/latest)  echo "\"tag_name\": \"$RELEASE\"," ;;
    */SHA256SUMS.txt)   cp "$ROOT/release/SHA256SUMS.txt" "$out" ;;
    */stealth-relay-*)  echo "download" >> "$ROOT/calls"; cp "$ROOT/release/relay" "$out" ;;
    *)                  echo "unexpected URL: $url" >&2; exit 1 ;;
esac
STUB

    # The service manager remembers which version is running.
    cat > "$ROOT/bin/systemctl" << 'STUB'
#!/usr/bin/env bash
echo "systemctl $*" >> "$ROOT/calls"
case "$1" in
    stop) rm -f "$ROOT/running" ;;
    start|restart) "$ROOT/usr/local/bin/stealth-relay" version > "$ROOT/running" ;;
esac
STUB

    printf '#!/bin/sh\nexec "$@"\n' > "$ROOT/bin/sudo"
    printf '#!/bin/sh\necho 1000\n' > "$ROOT/bin/id"
    cat > "$ROOT/bin/uname" << 'STUB'
#!/bin/sh
[ "$1" = "-m" ] && echo x86_64 || echo Linux
STUB
    chmod +x "$ROOT"/bin/*
}

# ── Harness ───────────────────────────────────────────────────────────────────

# A machine with version $1 installed and running, and a release $2 to update to.
new_machine() {
    ROOT=$(mktemp -d "$WORK/machine.XXXXXX")
    export ROOT RELEASE="v$2"
    export HOME="$ROOT/home"
    mkdir -p "$HOME" "$ROOT/release" "$ROOT/usr/local/bin" "$ROOT/etc/systemd/system"
    mkdir -p "$ROOT/etc/stealth-relay" "$ROOT/var/stealth-relay/keys" "$ROOT/var/log"
    write_stubs

    fake_relay "$1" > "$ROOT/usr/local/bin/stealth-relay"
    chmod 755 "$ROOT/usr/local/bin/stealth-relay"
    touch "$ROOT/etc/systemd/system/stealth-relay.service" "$ROOT/calls"
    "$ROOT/usr/local/bin/stealth-relay" version > "$ROOT/running"
    CONFIG="$ROOT/etc/stealth-relay/config.toml"
    printf '[server]\nmax_connections = 500\n' > "$CONFIG"

    fake_relay "$2" > "$ROOT/release/relay"
    local sum
    sum=$(cd "$ROOT/release" && { sha256sum relay 2>/dev/null || shasum -a 256 relay; } | cut -d' ' -f1)
    echo "$sum  stealth-relay-linux-amd64" > "$ROOT/release/SHA256SUMS.txt"

    local system_path="([\"' ])/(usr/local|var|etc|Library)/"
    sed -E "s#$system_path#\1$ROOT/\2/#g" "$SCRIPT_DIR/install.sh" > "$ROOT/install.sh"
}

installer() {
    PATH="$ROOT/bin:/usr/bin:/bin:/usr/sbin:/sbin" bash "$ROOT/install.sh" "$@" \
        > "$ROOT/output" 2>&1 < /dev/null
}

config_has()  { grep -qxF "$1" "$CONFIG"; }

# ── Message limit ─────────────────────────────────────────────────────────────

echo "An update raises a message limit nobody has touched"
new_machine 0.1.0 0.2.0
printf '[server]\nmax_connections = 40\nmax_message_size = 65536\nidle_timeout = 600\n' > "$CONFIG"
chmod 640 "$CONFIG"
check "the update succeeds"          installer --update
check "the limit is 2 MiB"           config_has "max_message_size = 2097152"
check "the lines around it are kept" config_has "max_connections = 40"
check "the file keeps its mode"      test -n "$(find "$CONFIG" -perm 640)"
check "nothing is left behind"       test ! -e "$CONFIG.new"

for line in "max_message_size = 65535" "max_message_size = 65536 # ours" "# max_message_size = 65536"; do
    echo "An update keeps the line: $line"
    new_machine 0.1.0 0.2.0
    printf '[server]\n%s\n' "$line" > "$CONFIG"
    cp "$CONFIG" "$ROOT/before"
    check "the update succeeds"      installer --update
    check "the config is unchanged"  cmp -s "$ROOT/before" "$CONFIG"
done

echo ""
[ "$FAILED" -eq 0 ] || { echo "install.sh: some tests failed"; exit 1; }
echo "install.sh: all tests passed"
