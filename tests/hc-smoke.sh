#!/usr/bin/env bash
# Optional, local-only end-to-end test with a real Herdr Core and disposable mailbox.
# Run after cargo build. Set BIN_DIR=target/release to test release binaries.
set -euo pipefail
export PATH="$(cd "${BIN_DIR:-target/debug}" && pwd):$PATH"
unset HC_TERMINAL_ID TMSG_HOME
root=$(mktemp -d)
suffix=${root##*.}
# Short session names fit under the Unix socket limit on Termux, too.
export HC_SESSION="m${suffix:0:6}"
trap 'hc server stop >/dev/null 2>&1 || true; rm -rf -- "$root"' EXIT
export GIT_ALLOW_PROTOCOL=file
cd "$root"
git init -q --bare -b main box.git
git -C box.git config uploadpack.allowFilter true

tmsg --home owner init "$root/box.git" >/dev/null
for user in 'first profile' second; do
    tmsg --home "$user" device | tmsg --home owner admit - >/dev/null
done
tmsg --home owner bootstrap > pin.json
for user in 'first profile' second; do
    tmsg --home "$user" join "$root/box.git" pin.json
done

# Launch and lookup must work from outside the terminal, across profile boundaries,
# and inside a program started by HC (which does not inherit TMSG_HOME).
wrapper=$(command -v hc-tmsg)
read -r a address_a < <(hc-tmsg --home 'first profile' --bg --no-notify --name first -- "$wrapper" addr)
read -r b address_b < <(hc-tmsg --home second --bg --no-notify --name second -- "$wrapper" addr)
for tid in "$a" "$b"; do
    hc wait "$tid" --timeout 15 >/dev/null
    test "$(hc read "$tid" --lines 5)" = "$(hc-tmsg --term "$tid" addr)"
done
test "$address_a" != "$address_b"
id=$(printf '%s' 'First message' | hc-tmsg --term "$a" send "$address_b" -)
hc-tmsg --term "$b" inbox --sync --json | grep -Fq "$id"
answer=$(printf '%s' 'Second message' | hc-tmsg --term "$b" reply "$id" -)
hc-tmsg --term "$a" wait --timeout 5 --json | grep -Fq "$answer"
hc-tmsg --term "$a" ack "$answer"
test "$(hc-tmsg --home 'first profile' --as "$address_a" inbox --json)" = '[]'
# Same-device forwarding should use the selected route, too.
read -r c address_c < <(hc-tmsg --home second --bg --no-notify -- "$wrapper" addr)
local_id=$(printf 'Same device\n' | hc-tmsg --term "$b" send "$address_c" -)
hc-tmsg --term "$c" inbox --sync --json | grep -Fq "$local_id"
hc-tmsg --term "$b" ack "$id"
test "$(hc-tmsg --term "$b" inbox --json)" = '[]'
status=0
hc-tmsg --term "$b" wait --timeout 0 || status=$?
test "$status" = 124
# Here labels an existing terminal without creating a nested one.
hc run --bg --no-notify --name already -- "$wrapper" --home "$root/second" here >/dev/null
hc wait already --timeout 10 >/dev/null
test "$(hc read already --lines 5)" = "$(hc-tmsg --term already addr)"
echo 'HC terminals, two profiles, replies, acknowledgements and local routes passed.'
