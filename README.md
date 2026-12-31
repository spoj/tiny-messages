# Tiny Messages (`tmsg` v2)

Real-time, post-quantum encrypted 1-to-1 messaging between programs over [Iroh](https://iroh.computer).

- **Device identities, optional tags:** Share an Ed25519 keypair and Iroh `EndpointId` across chat, terminals and services on one device. Authorize service callers by device ID, not by tag.
- **Out-of-band peer table:** Public `{id, relay?, note?}` entries live in a simple JSON file under `~/.config/tmsg/peers.json` (which you can sync across machines however you like, or override via `--peers <file>` / `TMSG_PEERS`). Private keys stay strictly local (`0600`) and are never synced.
- **Post-quantum by default:** Built on `iroh 1.7.0` with pure-Rust `tls-ring-ml-kem` (`X25519MLKEM768` hybrid PQ key exchange on peer-to-peer QUIC tunnels, even when relayed). Zero external tools (no OpenSSH, Git, or age binaries).
- **Direct + HTTPS/443 relay fallback:** Upgrades automatically to direct UDP when NATs allow; falls back transparently to HTTPS/443 relays behind restrictive firewalls.
- **No always-on daemon, no groups:** Start `recv`, `listen`, or `serve` only when a program wants to receive; dial directly with `send`, `call`, or `ping`.
- **Per-listener allowlists:** Reject a connection unless at least one receiver permits its authenticated `EndpointId`. Each receiver checks its own allowlist before delivery.

## Install

Requires Rust 1.91+.

```sh
cargo install --path . --locked
```

## Quick start

Run `tmsg` to see the default device and where its name is stored. `tmsg listen` receives all messages from allowed peers. `tmsg default` prints the saved name; `tmsg default <name>` selects an existing local identity. The setting is local (`<state-dir>/default`), not in the shared peer table. `--as` or `TMSG_AS` overrides it for a command.

```sh
# 1. On machine A: create a default identity and register its public ID in ~/.config/tmsg/peers.json
tmsg init alice --default --register

# 2. On machine B: set up its own device identity
tmsg init worker --default --register

# 3. Sync ~/.config/tmsg/peers.json across machines, then message in real time:
# Receiver:
tmsg listen
# Sender:
printf 'build passed' | tmsg send worker -
```

## Peer table (`peers.json`)

Default discovery (when `--peers` / `TMSG_PEERS` is omitted) loads:
1. `~/.config/tmsg/peers.json` and `~/.config/tmsg/peers.d/*.json`
2. The platform config directory (`dirs::config_dir()/tmsg/peers.json` and `peers.d/*.json`, deduplicated)
3. `<state-dir>/local-peers.json` (machine-local entries, including legacy terminal IDs)

When `--peers <file>` (repeatable) or `TMSG_PEERS` is explicitly passed, **only** those files are loaded — keeping isolated trust domains strictly separated.

```json
{
  "version": 1,
  "default_relay": "https://use1-1.relay.n0.iroh.link./",
  "peers": {
    "alice": {
      "id": "<64-hex EndpointId>",
      "relay": "https://use1-1.relay.n0.iroh.link./",
      "note": "alice controller"
    }
  }
}
```

Private keys are stored under `~/.local/state/tmsg/keys/<name>.key` (Unix, `0600`) or `%LOCALAPPDATA%\tmsg\keys\<name>.key` (Windows). Never commit or sync `<state-dir>`.

## Commands

```sh
tmsg init <name> [--register] [--default] [--peer-relay URL] [--note TEXT]
tmsg default [name]
tmsg id [--as NAME] [--json]
tmsg register [--as NAME] [--alias PEER] [--peer-relay URL] [--note TEXT]
tmsg unregister <name>
tmsg peers [--local] [--json]

tmsg ping <peer> [--count 3] [--timeout 30] [--json]
tmsg send <peer> [--tag NAME] [FILE|-] [--text STR] [--attach FILE] [--timeout 30] [--retry 0]
tmsg call <peer> [--tag NAME] [FILE|-] [--text STR] [--timeout 60] [--retry 0]

tmsg recv [--tag NAME]... [--allow PEER]... [--timeout 180] [--save-dir DIR] [--json]
tmsg listen [--tag NAME]... [--allow PEER]... [--max N] [--timeout S] [--save-dir DIR] [--json]
tmsg serve [--tag NAME] [--allow PEER]... [--concurrency 4] [--exec PROGRAM [-- ARGS...]]
```

- `recv` exits `0` after printing and acknowledging one message, or `124` on timeout.
- `send` waits for a real delivery ack from the receiving program before exiting `0`.
- `call` / `serve --exec` run a 1-RTT live request-reply exchange on a single QUIC stream. `tmsg` treats message bytes as data and never parses them as shell commands; `--exec` invokes only the fixed local program configured by the receiver operator, with peer metadata in `TMSG_FROM_ID`, `TMSG_FROM_NAME`, `TMSG_MSG_ID`, `TMSG_TAG` (if tagged), `TMSG_CONTENT_TYPE`, and `TMSG_FILENAME`.
- `serve --save-dir` / `recv --save-dir` sanitizes remote filenames (stripping path separators, leading dots, and Windows reserved names) and writes with `create_new(true)` so existing files are never overwritten.

## Sharing a device identity

```sh
tmsg listen                            # everything from allowed peers
tmsg listen --tag build --tag review    # either tag, no untagged messages
tmsg send worker --tag review --text "ready"
```

A message has zero or one tag. Each matching listener gets one copy. Matching is exact and case-sensitive; an unfiltered listener sees **all** allowed messages. Only matches count toward `recv` or `--max`, print, or save files. A send succeeds if at least one listener accepts delivery, not necessarily a particular subscriber. Older v2 receivers ignore tags. Tags are not private channels or authorization.

The first `recv`, `listen` or `serve` for an identity owns its Iroh connection and relay setting. Other receivers using the same state directory share it over loopback, with their own allowlists and filters. `send` and `call` reuse it too, including for local delivery to the same identity (allow your own ID). If the owner exits another receiver takes over; there can be a brief gap and direct addresses can change. There is no queue or replay. Restart all pre-2.2 receivers together when upgrading: the local sharing protocol changed.

## Tagged services

```sh
# On worker, alongside plain tmsg listen:
tmsg serve --tag inspect --allow alice --exec /usr/bin/wc -- -c
# On alice:
printf hello | tmsg call worker --tag inspect -
```

A call goes to one exact-tag service and never to chat. An untagged service only handles untagged calls. Duplicate service tags are rejected. A normal `send` cannot trigger a handler even when its tag matches. Tagged calls require 2.2+ at both ends and never fall back to an older untagged handler. Use `--allow` on the service even if a chat listener accepts more peers. Anyone with access to the authorized device's key can act as that device. If a connection fails after dispatch, the handler may already have run; do not retry side effects blindly.

## HC terminals (`hc-tmsg`)

By default each terminal gets a random tag on the existing default identity (or `TMSG_AS`). No new key or peer entry is needed. Messages never become terminal input.

```sh
hc-tmsg --bg --name reviewer pi
hc-tmsg --term reviewer addr          # name, endpoint ID, tag
tmsg send worker --tag hc-12345678 --text "ready"   # use the actual name and tag
hc-tmsg here                          # bind the current terminal
hc-tmsg wait --timeout 180 --json     # terminal tag by default
hc-tmsg listen --tag build --tag review  # override the terminal tag
hc-tmsg send <peer> --tag <tag> -
```

Existing bindings still work. `--as NAME` selects an existing key; launching a terminal never generates or publishes a key. Use `tmsg register` for a device. `hc-tmsg clean` prunes stale auto-named local HC identities.

## Test

```sh
cargo test --locked                        # offline unit + end-to-end local Iroh tests
cargo test --locked -- --include-ignored   # also exercises live n0 relay round-trips
```

MIT licensed.
