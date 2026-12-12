#!/bin/bash
# Build piru-relay and replace the binary running on a Linux server, keeping the previous one
# beside it as piru-relay.prev. The binary is staged in a directory only the ssh user can read
# and write, and deploy/install.sh restores the previous binary if the restarted service is not
# healthy. First-time setup (the unit, the reverse proxy) is in README.md, "Run your own".
#
#   RELAY_SSH=user@host deploy/deploy.sh
#
#   RELAY_SSH     the server, as ssh takes it (required); the user needs sudo there
#   RELAY_GOARCH  the server's architecture (default amd64)
#   HEALTH_URL    the relay's health URL as the server reaches it
#                 (default http://127.0.0.1:8787/v1/health)
#   OUT           where the binary is built (default: a new temporary directory)
#
# Roll back by hand, on the server:
#   sudo install -m 755 /usr/local/bin/piru-relay.prev /usr/local/bin/piru-relay && sudo systemctl restart piru-relay
set -euo pipefail

SERVER="${RELAY_SSH:?set RELAY_SSH to the server, as in RELAY_SSH=user@host}"
GOARCH="${RELAY_GOARCH:-amd64}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"

if [ -n "$(git -C "$REPO" status --porcelain)" ]; then
    echo "refusing to deploy: the working tree has uncommitted changes" >&2
    exit 1
fi

OUT="${OUT:-$(mktemp -d)}"
mkdir -p "$OUT"
BIN="$OUT/piru-relay-linux-$GOARCH"

echo "-> Testing"
(cd "$REPO" && go test -race ./...)

echo "-> Building $(git -C "$REPO" rev-parse --short HEAD) for linux/$GOARCH"
(cd "$REPO" && GOOS=linux GOARCH="$GOARCH" CGO_ENABLED=0 go build -trimpath -o "$BIN" ./cmd/piru-relay)

STAGE_DIR=".piru-relay-deploy" # relative to the ssh user's home

echo "-> Uploading"
ssh "$SERVER" "install -d -m 700 $STAGE_DIR"
scp "$BIN" "$SERVER:$STAGE_DIR/piru-relay"
scp "$REPO/deploy/install.sh" "$SERVER:$STAGE_DIR/install.sh"

echo "-> Installing and restarting (the previous binary is restored if the health check fails)"
ssh "$SERVER" "HEALTH_URL='${HEALTH_URL:-}' bash $STAGE_DIR/install.sh $STAGE_DIR/piru-relay"
