#!/bin/bash
# Tests deploy/install.sh with stand-ins for systemctl and curl: a healthy deploy keeps the new
# binary, an unhealthy one restores the previous binary and restarts.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin"
fail=0

cat >"$WORK/bin/systemctl" <<'STUB'
#!/bin/bash
echo "$@" >>"$WORK/systemctl.log"
[ "$1" = restart ] && cp "$DEST" "$WORK/running"
exit 0
STUB
cat >"$WORK/bin/curl" <<'STUB'
#!/bin/bash
grep -q '^new$' "$WORK/running" && [ "${NEW_IS_BAD:-0}" = 1 ] && exit 22
echo '{"version":1,"auth":[2],"hosts":["relay.example.org"]}'
STUB
chmod +x "$WORK/bin/systemctl" "$WORK/bin/curl"

run() { # $1 = new binary is bad (0/1), $2 = previous binary exists (0/1)
    : >"$WORK/systemctl.log"
    rm -f "$WORK/running" "$WORK/dest" "$WORK/dest.prev"
    [ "$2" = 1 ] && echo old >"$WORK/dest"
    echo new >"$WORK/staged"
    WORK="$WORK" DEST="$WORK/dest" SUDO= SETTLE=0 NEW_IS_BAD="$1" PATH="$WORK/bin:$PATH" \
        HEALTH_URL=http://stub "$HERE/install.sh" "$WORK/staged" >/dev/null 2>&1
}

check() { [ "$2" = "$3" ] && echo "ok   $1" || { echo "FAIL $1: got '$2', want '$3'"; fail=1; }; }

run 0 1; check "healthy deploy exits 0" $? 0
check "healthy deploy installs the new binary" "$(cat "$WORK/dest")" new
check "healthy deploy keeps the previous beside it" "$(cat "$WORK/dest.prev")" old
check "healthy deploy removes the staged file" "$([ -e "$WORK/staged" ] && echo present || echo gone)" gone

run 1 1; check "unhealthy deploy exits 1" $? 1
check "unhealthy deploy restores the previous binary" "$(cat "$WORK/dest")" old
check "unhealthy deploy restarts twice" "$(grep -c '^restart' "$WORK/systemctl.log")" 2

run 1 0; check "unhealthy first install exits 1" $? 1
check "unhealthy first install restarts once" "$(grep -c '^restart' "$WORK/systemctl.log")" 1

exit $fail
