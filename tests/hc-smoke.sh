#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="${1:-$(pwd)/target/debug}"
HC_TMSG="$BIN_DIR/hc-tmsg"
TMSG="$BIN_DIR/tmsg"
if [[ ! -x "$HC_TMSG" || ! -x "$TMSG" ]]; then
  echo "missing binaries in $BIN_DIR (run cargo build first)" >&2
  exit 1
fi

TMP="$(mktemp -d)"
TERM_A="tmsg-v2-a-$$"
TERM_B="tmsg-v2-b-$$"
cleanup() {
  for pid in "${WAIT_PID:-}" "${LISTEN_PID:-}"; do
    [[ -z "$pid" ]] || kill "$pid" 2>/dev/null || true
  done
  for term in "$TERM_A" "$TERM_B"; do
    hc kill "$term" >/dev/null 2>&1 || true
    hc rm "$term" >/dev/null 2>&1 || true
  done
  rm -rf "$TMP"
}
trap cleanup EXIT

export TMSG_STATE_DIR="$TMP/state" TMSG_PEERS="$TMP/peers.json" TMSG_RELAY=none
unset TMSG_AS
NAME=hc-smoke
"$TMSG" init "$NAME" --register --default > /dev/null

read_json() {
  python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"
}

ready() {
  for _ in $(seq 1 100); do
    if grep -q '^READY ' "$1"; then return; fi
    sleep 0.1
  done
  echo "receiver did not become ready" >&2
  tail "$1" >&2
  return 1
}

echo "=== Launch two terminals on one identity with distinct tags ==="
OUT_A="$("$HC_TMSG" --bg --no-notify --json --name "$TERM_A" -- sleep 60)"
OUT_B="$("$HC_TMSG" --bg --no-notify --json --name "$TERM_B" -- sleep 60)"
ID="$(read_json tmsg_id <<< "$OUT_A")"
TAG_A="$(read_json tmsg_tag <<< "$OUT_A")"
TAG_B="$(read_json tmsg_tag <<< "$OUT_B")"
[[ "$(read_json tmsg_as <<< "$OUT_A")" == "$NAME" ]]
[[ "$(read_json tmsg_as <<< "$OUT_B")" == "$NAME" ]]
[[ "$(read_json tmsg_id <<< "$OUT_B")" == "$ID" ]]
[[ "$TAG_A" =~ ^hc-[0-9a-f]{8}$ && "$TAG_B" =~ ^hc-[0-9a-f]{8}$ && "$TAG_A" != "$TAG_B" ]]
[[ "$("$HC_TMSG" --term "$TERM_A" addr)" == "$NAME $ID $TAG_A" ]]
[[ "$("$HC_TMSG" --term "$TERM_B" --json here | read_json tag)" == "$TAG_B" ]]
keys=("$TMSG_STATE_DIR"/keys/*.key)
[[ "${keys[*]}" == "$TMSG_STATE_DIR/keys/$NAME.key" ]]

echo "=== Route messages by the default tag and explicit tag overrides ==="
"$HC_TMSG" --term "$TERM_B" --json wait --timeout 20 >"$TMP/wait.json" 2>"$TMP/wait.err" &
WAIT_PID=$!
ready "$TMP/wait.err"
"$HC_TMSG" --term "$TERM_A" --json listen --tag build --tag review --max 2 --timeout 20 \
  >"$TMP/listen.json" 2>"$TMP/listen.err" &
LISTEN_PID=$!
ready "$TMP/listen.err"

"$HC_TMSG" --term "$TERM_A" send "$NAME" --tag "$TAG_B" --text "one" --timeout 5 >/dev/null
wait "$WAIT_PID"
WAIT_PID=
"$HC_TMSG" --term "$TERM_B" send "$NAME" --tag build --text "two" --timeout 5 >/dev/null
"$HC_TMSG" --term "$TERM_B" send "$NAME" --tag review --text "three" --timeout 5 >/dev/null
wait "$LISTEN_PID"
LISTEN_PID=

python3 - "$TMP" "$NAME" "$ID" "$TAG_B" <<'PY'
import json, pathlib, sys
root, name, endpoint, tag = sys.argv[1:]
for file, expected in [
    ("wait.json", [("one", tag)]),
    ("listen.json", [("two", "build"), ("three", "review")]),
]:
    messages = [json.loads(line) for line in (pathlib.Path(root) / file).read_text().splitlines()]
    assert [(msg["text"], msg["tag"]) for msg in messages] == expected, messages
    assert all(msg["from_name"] == name and msg["from"] == endpoint for msg in messages), messages
print("HC_SMOKE_OK")
PY
