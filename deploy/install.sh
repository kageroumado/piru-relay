#!/bin/bash
# Runs on the server: install the staged binary at $1 over the running one, restart the service
# and check its health. The previous binary stays beside the new one as piru-relay.prev; if the
# service is not active and healthy after the restart, the previous binary is put back and the
# service restarted. Exit status 0 is a healthy new binary, 1 a failed deploy rolled back (or
# nothing to roll back to), 2 a rollback that did not recover, 3 a server that lacks curl or
# passwordless sudo, where nothing was installed.
#
# The environment names the pieces so a test can stand in for them: DEST, SUDO, HEALTH_URL, SETTLE.
set -uo pipefail

STAGED="${1:?usage: install.sh <staged binary>}"
DEST="${DEST:-/usr/local/bin/piru-relay}"
SUDO="${SUDO-sudo}"
HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:8787/v1/health}"
SETTLE="${SETTLE:-1}"
PREV="$DEST.prev"

healthy() {
    sleep "$SETTLE"
    systemctl is-active --quiet piru-relay && curl -fsS "$HEALTH_URL" >/dev/null
}

# Nothing is touched until the tools the steps below need are known to be there, and the running
# binary stays in place when the new one cannot be put over it.
stop() {
    echo "$1; nothing was installed" >&2
    exit 3
}
command -v curl >/dev/null || stop "curl is not installed"
if [ -n "$SUDO" ]; then
    $SUDO -n true 2>/dev/null || stop "$SUDO needs a password or is not installed"
fi

had_previous=0
if [ -f "$DEST" ]; then
    $SUDO cp -p "$DEST" "$PREV" || stop "could not keep the running binary as $PREV"
    had_previous=1
fi
$SUDO install -m 755 "$STAGED" "$DEST" || stop "could not write $DEST"
rm -f "$STAGED"
$SUDO systemctl restart piru-relay

if healthy; then
    curl -fsS "$HEALTH_URL"
    exit 0
fi

echo "health check failed; the reason is in the service's log: sudo journalctl -u piru-relay -n 20" >&2
if [ "$had_previous" = 0 ]; then
    echo "no previous binary to restore" >&2
    exit 1
fi
$SUDO install -m 755 "$PREV" "$DEST"
$SUDO systemctl restart piru-relay
if healthy; then
    echo "rolled back to the previous binary" >&2
    exit 1
fi
echo "rollback did not recover the service" >&2
exit 2
