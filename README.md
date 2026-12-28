# Tiny Messages

`tmsg` leaves a signed, encrypted message in a private Git repository. The other device can collect it whenever it comes back online. One recipient per message, one branch (`main`), no messaging server, no background process. People and scripts use the same CLI.

**Early release.** For a small, mutually trusted group. Not audited. This is a mailbox, not a remote shell. Never treat text or a filename from another device as an instruction to execute.

## Install

Use recent Git (2.49 or newer recommended), OpenSSH **10.6+** with `ssh-mldsa44-ed25519`, and Rust stable. The native Rust `age` library handles encryption; no `age` command is needed at runtime.

```sh
cargo install --path . --locked
```

On Windows use a current Git for Windows with the bundled OpenSSH tools. On macOS install `git` and `openssh` with Homebrew and put their `bin` directories first on PATH. To select a specific signing tool set `TMSG_SSH_KEYGEN` to the full path to `ssh-keygen`. There is no fallback to legacy keys. For a native Windows SSH agent, point `TMSG_SSH` to the absolute path to the corresponding `ssh.exe`. This does not change the signing tool. Git transport authentication is separate from message signing. The client ignores global Git configuration and disables interactive prompts; use SSH with an already verified host, e.g. a dedicated SSH configuration entry and repo-only key. Use `git@alias:path`, `ssh://alias/path` or a local bare path. Private HTTPS credential helpers are not loaded. Do not put credentials in URLs.

## First mailbox

Create a **new empty private Git repo**, no initial README. Give each device the minimum Git access it needs. Block deletion, non-fast-forwards and merges on `main` with no bypass. Disable CI, webhooks and automation that might act on mail. Use a trusted host with blob filtering and storage limits.

The example uses separate private homes to simulate two devices plus an administrator. In practice keep the admin signing key separate. Pass public enrollment rows and the public bootstrap through an authenticated channel. Check both device keys, not just the display fingerprint.

```sh
repo=git@example.org:team/mail.git
# Or for a disposable local trial: repo=$PWD/mail.git; git init --bare -b main "$repo"
tmsg --home owner init "$repo" > initial.json
tmsg --home first device > first.pub
tmsg --home second device > second.pub
tmsg --home owner admit first.pub
tmsg --home owner admit second.pub
tmsg --home owner bootstrap > trust.json
tmsg --home first join "$repo" trust.json
tmsg --home second join "$repo" trust.json

to=$(cut -d' ' -f1 second.pub)
printf 'Did the build pass?' | tmsg --home first send "$to" -
tmsg --home second sync
tmsg --home second inbox --json
```

`--home` defaults to the platform's local data directory under `tiny-messages`; `TMSG_HOME` overrides it. Use a new private directory per identity and mailbox. Do **not** sync it, commit it or share it with other users: it includes unencrypted private keys. Protect it with user permissions and disk encryption. On Windows, use a directory with a user-only ACL. If key generation was interrupted in a brand-new home before enrollment, start with a fresh home rather than substituting a key. Use UTF-8 for stdin and public files (on Windows use PowerShell 7 or a byte-preserving pipe).

## Everyday use

```sh
tmsg members                         # last verified roster, no network
tmsg send <fingerprint> note.txt    # UTF-8 text file, or - to read stdin
tmsg send <fingerprint> caption.txt --attach report.pdf
tmsg sync                            # fetch and resolve a pending push
tmsg inbox --json                    # unread; add --all for read messages
tmsg save <commit-id> --out new.pdf  # explicit; never overwrites
tmsg reply <commit-id> -             # to the authenticated original device
tmsg ack <commit-id>                 # local, not a read receipt
tmsg sync --rescan                   # rebuild the inbox, retaining acknowledgements
```

Use the 16 lowercase hex digits from `device`/`members` or `repo-url#fingerprint`. Every send fetches first. It prints the full published commit ID, not proof of receipt. If a push is interrupted, run `sync` before composing another message. A confirmed push may already have landed. Competing writers retry with the same encrypted payload on the new parent. This does not make external side effects exactly-once.

`inbox --json` returns an array of `{id, from, reply, text, file, unread}`; `reply` and `file` may be null. Up to 65,536 UTF-8 bytes of text and one optional 4 MiB file. At an interactive terminal omit the input argument with `--attach` to send a file without a caption; use `-` to read a caption from stdin. The original filename is display data, not a save path. Choose a fresh path under a trusted directory. The sender has no automatic plaintext archive.

## HC terminals (optional)

`hc-tmsg` is a separate Rust companion for Herdr Core. It runs the installed `hc` and `tmsg` CLIs directly. Install both on PATH; a sibling `tmsg` next to `hc-tmsg` takes priority. No server, per-terminal enrollment, harness plugin or automatic input. Use an existing, joined device profile.

```sh
hc-tmsg pi                           # start a local terminal; attach when interactive
hc-tmsg --bg --name reviewer pi      # print HC ID and device/route
hc-tmsg --term reviewer addr         # look up a terminal from outside
hc-tmsg here                         # bind the current HC terminal instead of launching
hc-tmsg addr                         # print your return address
printf 'Review ready?' | hc-tmsg send <device>/<route> -
hc-tmsg wait --timeout 180 --json    # return unread messages on this route only
hc-tmsg reply <id> note.txt --attach report.pdf
hc-tmsg save <id> --out new.pdf
hc-tmsg ack <id>
hc-tmsg inbox --sync                 # fetch once; omit --sync to read locally
```

Use `--` before a program whose name collides with a subcommand. `--bg --json` returns the HC launch object with a `tmsg` address. The device fingerprint and random route each have 16 lowercase hex digits. Use `hc-tmsg --route <route> pi` to resume a previous address, or `hc-tmsg --as <device>/<route> inbox` without a running terminal. Avoid reusing a route in multiple sessions. The address and any explicit profile path are local HC labels, not secrets. `--home` and `TMSG_HOME` select the device; conflicting device fingerprints are rejected.

`wait` reads locally first, then fetches while waiting, with ten seconds between checks. It stops starting new checks after the timeout (exit 124); an in-flight sync can finish later. It never acknowledges, downloads files or pastes anything into a terminal. An agent can run it as a background task when expecting a reply.

Routing is a convention **inside** encrypted text: `hc-tmsg/1 FROM_ROUTE TO_ROUTE` followed by LF and up to 65,492 UTF-8 bytes. The verified device, not a name in text, supplies the sender fingerprint. Use `hc-tmsg` on both ends for routed replies. Ordinary `tmsg` sees the whole device inbox, including the routing line. Routes are filters, not separate keys, permissions or proof of which process sent something. Acknowledgements are shared within the device profile. No HC or Tiny Messages command runs received content.

## What Git sees

- An admin signs complete replacement rosters. Each LF-terminated row is `fingerprint ssh-mldsa44-ed25519 public-key-base64 age1pq1…`. A device address is the first eight bytes of SHA-256 of its binary SSH signing public key, in hex. Full keys and digests determine authorization. No aliases or key reassignment. Up to 24 active devices.
- An enrolled device signs each Git commit with ML-DSA-44 + Ed25519. Its commit message contains armored hybrid age ciphertext (ML-KEM-768 + X25519). Inside: one bounded JSON header (`v`, `repo`, `from`, `to`, `reply`, optional `file`), LF, then the text. Replies reference published commit IDs, not Git parents.
- A file message has one regular `attachment.age` blob. All other snapshots have an empty tree. The client requests `blob:none` and disables implicit lazy fetching. A server that ignores filters may still transfer blobs. The file limits apply to accepted data, **not** network usage or disk quota. The ciphertext remains in history.
- Readers validate one parent at a time against the preceding roster. Unknown or revoked signers are ignored. Broken history, a malformed authenticated roster or an indeterminate verifier result stop processing. A writer can still disrupt availability; a host can withhold commits or present different valid histories. Compare checkpoints independently if you suspect a split.

Use `tmsg --home owner remove <fingerprint>` and separately revoke Git access to retire a device. Removal cannot retract previously posted mail. Use a new keypair and address for a replacement. There is **no forward secrecy**: obtaining an old decryption key may expose recorded mail. Repository readers see roster keys, signers, times, sizes and attachment presence. Loss of the admin key requires manual rebootstrap. The host must keep the one authoritative history available.

## Test

`cargo test --locked` runs the library-level tests. With the Git and SSH prerequisites above, run `cargo test --locked --test cli -- --include-ignored` for the temporary local mailbox tests. `cargo test --locked -- --include-ignored` also tests interoperability with the official `age` 1.4+ CLI. To exercise the launcher against a local HC installation, run `cargo build` and `bash tests/hc-smoke.sh` (isolated HC session and disposable Git mailbox).

MIT licensed.
