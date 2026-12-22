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
    */health)           [ -f "$ROOT/running" ] && ! cmp -s "$ROOT/running" "$ROOT/broken" ;;
    *)                  echo "unexpected URL: $url" >&2; exit 1 ;;
esac
STUB

    # The service managers remember which version is running.
    cat > "$ROOT/bin/systemctl" << 'STUB'
#!/usr/bin/env bash
echo "systemctl $*" >> "$ROOT/calls"
case "$1" in
    stop) rm -f "$ROOT/running" ;;
    start|restart) "$ROOT/usr/local/bin/stealth-relay" version > "$ROOT/running" ;;
esac
STUB

    # As the real one, it returns from unload before the relay has ended, and
    # refuses to load it again until then without saying so in its exit code.
    cat > "$ROOT/bin/launchctl" << 'STUB'
#!/usr/bin/env bash
echo "launchctl $*" >> "$ROOT/calls"
case "$*" in
    unload*) [ ! -f "$ROOT/running" ] || mv "$ROOT/running" "$ROOT/ending" ;;
    load*.update.plist) ;;
    load*)   [ -f "$ROOT/ending" ] || "$ROOT/usr/local/bin/stealth-relay" version > "$ROOT/running" ;;
    list*)   rm "$ROOT/ending" 2>/dev/null || [ -f "$ROOT/running" ] ;;
esac
STUB

    # SUDO is "free" (no password), "typed" (remembered for now) or "ask".
    cat > "$ROOT/bin/sudo" << 'STUB'
#!/usr/bin/env bash
while [[ "$1" == -* ]]; do
    [ "$1" = "-k" ] && [ "$SUDO" = typed ] && SUDO=ask
    shift
done
[ "$SUDO" != ask ] || { echo "sudo: a password is required" >&2; exit 1; }
exec "$@"
STUB

    printf '#!/bin/sh\necho 1000\n' > "$ROOT/bin/id"
    cat > "$ROOT/bin/uname" << 'STUB'
#!/bin/sh
[ "$1" = "-m" ] && echo x86_64 || echo "$SYSTEM"
STUB
    local name
    for name in sleep journalctl open xdg-open; do
        printf '#!/bin/sh\n' > "$ROOT/bin/$name"
    done
    chmod +x "$ROOT"/bin/*
}

# ── Harness ───────────────────────────────────────────────────────────────────

# The file the release page offers, with its checksum.
publish() {
    cat > "$ROOT/release/relay"
    local sum
    sum=$( (sha256sum "$ROOT/release/relay" 2>/dev/null || shasum -a 256 "$ROOT/release/relay") \
        | cut -d' ' -f1)
    printf '%s  stealth-relay-%s-amd64\n' "$sum" linux "$sum" darwin > "$ROOT/release/SHA256SUMS.txt"
}

# A machine with version $1 installed and running, and a release $2 to update
# to. $3 is what uname says.
new_machine() {
    ROOT=$(mktemp -d "$WORK/machine.XXXXXX")
    export ROOT RELEASE="v$2" SYSTEM="${3:-Linux}" SUDO=free
    export HOME="$ROOT/home"
    mkdir -p "$ROOT/release" "$ROOT/usr/local/bin" "$ROOT/etc/systemd/system"
    mkdir -p "$ROOT/etc/stealth-relay" "$ROOT/var/stealth-relay/keys" "$ROOT/var/log"
    mkdir -p "$HOME/Library/LaunchAgents"
    write_stubs

    fake_relay "$1" > "$ROOT/usr/local/bin/stealth-relay"
    chmod 755 "$ROOT/usr/local/bin/stealth-relay"
    touch "$ROOT/calls" "$ROOT/etc/systemd/system/stealth-relay.service"
    touch "$HOME/Library/LaunchAgents/ai.olib.stealth-relay.plist"
    "$ROOT/usr/local/bin/stealth-relay" version > "$ROOT/running"
    CONFIG="$ROOT/etc/stealth-relay/config.toml"
    printf '[server]\nmax_connections = 500\n' > "$CONFIG"
    fake_relay "$2" | publish

    local system_path="([\"' ])/(usr/local|var|etc|Library)/"
    sed -E "s#$system_path#\1$ROOT/\2/#g" "$SCRIPT_DIR/install.sh" > "$ROOT/install.sh"
}

# In a session of its own, so without a terminal, like the weekly job.
installer() {
    PATH="$ROOT/bin:/usr/bin:/bin:/usr/sbin:/sbin" \
        perl -MPOSIX -e 'POSIX::setsid(); exec @ARGV' bash "$ROOT/install.sh" "$@" \
        > "$ROOT/output" 2>&1 < /dev/null
}

not()        { ! "$@"; }
running()    { grep -qF "stealth-relay $1 " "$ROOT/running" 2>/dev/null; }
installed()  { "$ROOT/usr/local/bin/stealth-relay" version | grep -F "stealth-relay $1 " > /dev/null; }
only_relay() { [ "$(ls "$ROOT/usr/local/bin")" = "stealth-relay" ]; }
called()     { grep -qE "$1" "$ROOT/calls"; }
untouched()  { ! called "^(systemctl|launchctl) "; }
says()       { grep -qF -- "$1" "$ROOT/output"; }
config_has() { grep -qxF "$1" "$CONFIG"; }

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

# ── The weekly update ─────────────────────────────────────────────────────────

for system in Linux Darwin; do
    echo "$system: without a new release the relay is left alone"
    new_machine 0.2.0 0.2.0 "$system"
    check "the update succeeds"      installer --update
    check "nothing stops or starts"  untouched
    check "nothing is downloaded"    not called download

    echo "$system: a new release"
    new_machine 0.1.0 0.2.0 "$system"
    check "the update succeeds"      installer --update
    check "the new version runs"     running 0.2.0
    check "the old file is gone"     only_relay

    echo "$system: a damaged download changes nothing"
    new_machine 0.1.0 0.2.0 "$system"
    echo "damaged" >> "$ROOT/release/relay"
    check "the update fails"         not installer --update
    check "nothing stops or starts"  untouched
    check "the old version stays"    installed 0.1.0

    echo "$system: a release that does not run here changes nothing"
    new_machine 0.1.0 0.2.0 "$system"
    printf '#!/bin/sh\nexit 126\n' | publish
    check "the update fails"         not installer --update
    check "nothing stops or starts"  untouched
    check "the old version stays"    installed 0.1.0
    check "nothing is left behind"   only_relay

    echo "$system: a release that does not come up is taken back"
    new_machine 0.1.0 0.2.0 "$system"
    sh "$ROOT/release/relay" > "$ROOT/broken"
    check "the update fails"         not installer --update
    check "the old version runs"     running 0.1.0
    check "nothing is left behind"   only_relay
done

echo "Darwin: sudo needs a password and nobody is there to type it"
new_machine 0.1.0 0.2.0 Darwin
SUDO=ask
check "the update fails"             not installer --update
check "the relay keeps running"      running 0.1.0
check "nothing stops or starts"      untouched
check "it says why"                  says "sudo needs a password"

# ── Install ───────────────────────────────────────────────────────────────────

TIMER="stealth-relay-update.timer"
JOB="ai.olib.stealth-relay.update.plist"

fresh_machine() {
    new_machine 0.0.0 0.2.0 "$1"
    rm "$ROOT/usr/local/bin/stealth-relay" "$ROOT/running" "$CONFIG"
    SUDO=typed
}
install_relay() { installer --setup-local --no-browser "$@"; }

echo "Linux: an install says that updates run by themselves"
fresh_machine Linux
check "the install succeeds"         install_relay
check "the relay runs"               running 0.2.0
check "the weekly update is on"      called "systemctl enable --now $TIMER"
check "it says how to turn it off"   says "sudo systemctl disable --now $TIMER"

echo "Linux: --no-auto-update"
fresh_machine Linux
check "the install succeeds"         install_relay --no-auto-update
check "the relay runs"               running 0.2.0
check "there is no weekly update"    not called "$TIMER"
check "it says how to update"        says "with --update"

echo "Darwin: no weekly job that could not do its work"
fresh_machine Darwin
check "the install succeeds"         install_relay
check "the relay runs"               running 0.2.0
check "there is no weekly job"       not called "$JOB"
check "it says how to update"        says "with --update"

echo "Darwin: a weekly job where sudo asks for nothing"
fresh_machine Darwin
SUDO=free
check "the install succeeds"         install_relay
check "the weekly job is on"         called "launchctl load .*$JOB"
check "it says how to turn it off"   says "launchctl unload -w ~/Library/LaunchAgents/$JOB"

echo ""
[ "$FAILED" -eq 0 ] || { echo "install.sh: some tests failed"; exit 1; }
echo "install.sh: all tests passed"
