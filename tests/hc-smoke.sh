#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="${1:-$(pwd)/target/debug}"
HC_TMSG="$BIN_DIR/hc-tmsg"
if [[ ! -x "$HC_TMSG" ]]; then
  echo "missing $HC_TMSG (run cargo build first)" >&2
  exit 1
fi

TMP="$(mktemp -d)"
TERM_A="tmsg-v2-a-$$"
TERM_B="tmsg-v2-b-$$"
cleanup() {
  hc kill "$TERM_A" >/dev/null 2>&1 || true
  hc rm "$TERM_A" >/dev/null 2>&1 || true
  hc kill "$TERM_B" >/dev/null 2>&1 || true
  hc rm "$TERM_B" >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

export TMSG_STATE_DIR="$TMP/state"
export TMSG_RELAY="https://aps1-1.relay.n0.iroh.link./"

echo "=== 1. Launch two HC terminals with distinct Iroh identities ==="
OUT_A="$("$HC_TMSG" --bg --json --name "$TERM_A" -- sh -c 'sleep 60')"
OUT_B="$("$HC_TMSG" --bg --json --name "$TERM_B" -- sh -c 'sleep 60')"
NAME_A="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["tmsg_as"])' "$OUT_A")"
ID_A="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["tmsg_id"])' "$OUT_A")"
NAME_B="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["tmsg_as"])' "$OUT_B")"
ID_B="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["tmsg_id"])' "$OUT_B")"

echo "TERM_A: $NAME_A $ID_A"
echo "TERM_B: $NAME_B $ID_B"
[[ "$NAME_A" != "$NAME_B" ]]
[[ "$ID_A" != "$ID_B" ]]

echo "=== 2. Verify hc-tmsg --term addr ==="
ADDR_A="$("$HC_TMSG" --term "$TERM_A" addr)"
[[ "$ADDR_A" == "$NAME_A $ID_A" ]]

echo "=== 3. Live wait on TERM_B + send from TERM_A ==="
"$HC_TMSG" --term "$TERM_B" --json wait --timeout 20 >"$TMP/recv.json" 2>"$TMP/recv.err" &
WAIT_PID=$!
for _ in $(seq 1 60); do
  if grep -q "^READY " "$TMP/recv.err" 2>/dev/null; then break; fi
  sleep 0.2
done

"$HC_TMSG" --term "$TERM_A" send "$NAME_B" --text "hello from hc terminal A" --timeout 20 >/dev/null
wait "$WAIT_PID"

python3 - "$TMP/recv.json" "$NAME_A" "$ID_A" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["from_name"] == sys.argv[2], d
assert d["from"] == sys.argv[3], d
assert d["text"] == "hello from hc terminal A", d
print("HC_SMOKE_OK", d["id"], d["paths"])
PY

echo "=== 4. Kill terminals and verify hc-tmsg clean ==="
hc kill "$TERM_A" >/dev/null 2>&1 || true
hc rm "$TERM_A" >/dev/null 2>&1 || true
hc kill "$TERM_B" >/dev/null 2>&1 || true
hc rm "$TERM_B" >/dev/null 2>&1 || true
"$HC_TMSG" clean --json
