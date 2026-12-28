# Tiny Messages (`tmsg` v2)

Real-time, post-quantum encrypted 1-to-1 messaging between programs over [Iroh](https://iroh.computer).

- **Per-program identities:** Every program/service/terminal gets its own Ed25519 keypair and Iroh `EndpointId` (many independent programs per machine).
- **Out-of-band peer table:** Public `{id, relay?, note?}` entries live in a simple JSON file synced via `~/.dotfiles` (or isolated `--peers <file>` paths). Private keys stay strictly local (`0600`) and are never synced.
- **Post-quantum by default:** Built on `iroh 1.7.0` with pure-Rust `tls-ring-ml-kem` (`X25519MLKEM768` hybrid PQ key exchange on peer-to-peer QUIC tunnels, even when relayed). Zero external tools (no OpenSSH, Git, or age binaries).
- **Direct + HTTPS/443 relay fallback:** Upgrades automatically to direct UDP when NATs allow; falls back transparently to HTTPS/443 relays behind corporate firewalls.
- **No always-on daemon, no groups:** Start `recv`, `listen`, or `serve` only when a program wants to receive; dial directly with `send`, `call`, or `ping`.
- **Strict allowlist:** Inbound connections from any `EndpointId` not in the loaded peer table (or `--allow` filter) are rejected immediately at the QUIC handshake boundary.

## Install

Requires Rust 1.91+.

```sh
cargo install --path . --locked
```

## Quick start

```sh
# 1. On machine A: create a default identity and register its public ID in dotfiles peers.json
tmsg init mathk --default --register \
  --peer-relay https://aps1-1.relay.n0.iroh.link./ \
  --set-default-relay https://aps1-1.relay.n0.iroh.link./

# 2. Create additional per-program identities on the same machine (distinct EndpointIds)
tmsg init work-exec --register --peer-relay https://aps1-1.relay.n0.iroh.link./

# 3. Sync ~/.dotfiles across machines, then message in real time:
# Receiver:
tmsg recv --as work-exec --allow mathk --json
# Sender:
printf 'build passed' | tmsg send work-exec -
```

## Peer table (`peers.json`)

Default discovery (when `--peers` / `TMSG_PEERS` is omitted) loads:
1. `~/.config/tmsg/peers.json` and `~/.config/tmsg/peers.d/*.json`
2. `~/.dotfiles/.config/tmsg/peers.json` and `~/.dotfiles/.config/tmsg/peers.d/*.json`
3. `<state-dir>/local-peers.json` (machine-local ephemeral identities such as `hc-tmsg` terminals)

When `--peers <file>` (repeatable) or `TMSG_PEERS` is explicitly passed, **only** those files are loaded — keeping isolated trust domains (e.g. separate work or VPS peer tables) strictly separated.

```json
{
  "version": 1,
  "default_relay": "https://aps1-1.relay.n0.iroh.link./",
  "peers": {
    "mathk": {
      "id": "<64-hex EndpointId>",
      "relay": "https://aps1-1.relay.n0.iroh.link./",
      "note": "mathk controller"
    }
  }
}
```

Private keys are stored under `~/.local/state/tmsg/keys/<name>.key` (Unix, `0600`) or `%LOCALAPPDATA%\tmsg\keys\<name>.key` (Windows). Never commit or sync `<state-dir>`.

## Commands

```sh
tmsg init <name> [--register] [--default] [--peer-relay URL] [--note TEXT]
tmsg id [--as NAME] [--json]
tmsg register [--as NAME] [--alias PEER] [--peer-relay URL] [--note TEXT]
tmsg unregister <name>
tmsg peers [--local] [--json]

tmsg ping <peer> [--count 3] [--timeout 30] [--json]
tmsg send <peer> [FILE|-] [--text STR] [--attach FILE] [--timeout 30] [--retry 0]
tmsg call <peer> [FILE|-] [--text STR] [--timeout 60] [--retry 0]

tmsg recv [--allow PEER]... [--timeout 180] [--save-dir DIR] [--json]
tmsg listen [--allow PEER]... [--max N] [--timeout S] [--save-dir DIR] [--json]
tmsg serve [--allow PEER]... [--concurrency 4] [--exec PROGRAM [-- ARGS...]]
```

- `recv` exits `0` after printing and acknowledging one message, or `124` on timeout.
- `send` waits for a real delivery ack from the receiving program before exiting `0`.
- `call` / `serve --exec` run a 1-RTT live request-reply exchange on a single QUIC stream. `tmsg` treats message bytes as data and never parses them as shell commands; `--exec` invokes only the fixed local program configured by the receiver operator, with peer metadata in `TMSG_FROM_ID`, `TMSG_FROM_NAME`, `TMSG_MSG_ID`, `TMSG_CONTENT_TYPE`, and `TMSG_FILENAME`.
- `serve --save-dir` / `recv --save-dir` sanitizes remote filenames (stripping path separators, leading dots, and Windows reserved names) and writes with `create_new(true)` so existing files are never overwritten.

## HC terminals (`hc-tmsg`)

Each Herdr Core terminal gets its own real Iroh keypair (`hc-<8hex>` or `--as <name>`) registered in `<state-dir>/local-peers.json` (pass `--register` to also publish into synced dotfiles `peers.json`). Messages never become terminal input.

```sh
hc-tmsg --bg --name reviewer pi    # launch with a dedicated Iroh EndpointId
hc-tmsg here                       # bind current HC terminal
hc-tmsg addr                       # print <name> <endpoint_id>
hc-tmsg wait --timeout 180 --json  # wait for one live message (exit 124 on timeout)
hc-tmsg send <peer> -              # send from this terminal's own keypair
hc-tmsg call <peer> -              # request-reply call
hc-tmsg clean                      # prune stale local hc-* keys for removed terminals
```

## Test

```sh
cargo test --locked                        # offline unit + end-to-end local Iroh tests
cargo test --locked -- --include-ignored   # also exercises live aps1-1 relay round-trip
```

MIT licensed.
