#!/usr/bin/env bash
# End-to-end demo: relay + two independent app processes connect via an OIP invite.
set -euo pipefail
cd "$(dirname "$0")/../../reference"
cargo build -q
BIN=target/debug/oip
OUT=$(mktemp -d)
PORT=${PORT:-8787}
RELAY=http://127.0.0.1:$PORT

$BIN relay --listen 127.0.0.1:$PORT >"$OUT/relay.log" &
RELAY_PID=$!
trap 'kill $RELAY_PID 2>/dev/null || true' EXIT
sleep 0.5

(sleep 2; echo "hello from app1") | $BIN invite --relay $RELAY --name app1 >"$OUT/app1.log" &
APP1_PID=$!
until grep -q '^oip://' "$OUT/app1.log" 2>/dev/null; do sleep 0.2; done
URI=$(grep '^oip://' "$OUT/app1.log")

# The URI is what would travel by QR or SMS.
(sleep 1; echo "hello from app2") | $BIN join "$URI" --name app2 >"$OUT/app2.log"
wait $APP1_PID

echo "--- app1 ---"; grep -v '^[ █▀▄]*$' "$OUT/app1.log"
echo "--- app2 ---"; cat "$OUT/app2.log"

grep -q "peer: hello from app2" "$OUT/app1.log"
grep -q "peer: hello from app1" "$OUT/app2.log"
grep -q "peer .app1. supports" "$OUT/app2.log"
grep -q "peer .app2. supports" "$OUT/app1.log"
[ "$(grep -o 'safety number: [0-9 ]*' "$OUT/app1.log")" = "$(grep -o 'safety number: [0-9 ]*' "$OUT/app2.log")" ]
echo "OK: both apps exchanged E2EE messages and agree on the safety number"
