# wormhole-rs — design

A from-scratch Rust implementation of [magic-wormhole](https://github.com/magic-wormhole/magic-wormhole),
**byte-for-byte compatible** with the Python reference client, wormhole-william (Go), and
everything else that speaks the same protocol, using the same public servers by default.

Goals, in order: **compatible**, **safe** (no `unsafe`, RustCrypto primitives for the protocol (TLS is rustls with `ring`), every
peer-controlled length and path validated), **small** (one static binary, LTO + strip),
**fast** (async I/O, no extra copies in the record path), **pleasant** (a ratatui TUI when
stdout is a terminal, plain lines when it is not).

> **The wire protocol below is a summary.** The authority is upstream:
> `docs/client-protocol.md`, `docs/server-protocol.md`, `docs/file-transfer-protocol.md`,
> `docs/transit.md`, `docs/dilation-protocol.rst` in magic-wormhole/magic-wormhole, and its
> `src/wormhole/` source. Where this file and upstream disagree, upstream wins: fix this file
> in the same commit. Known-answer test vectors must be generated from the Python code, not
> from this file.

## Architecture

```
            cli.rs ── parses args, picks ui, calls transfer::{send,receive,ssh}
               │
   ui/ ◄── Event ─── transfer/      text | file | directory offers, answers, sha256 ack, ssh
                       │      │
                       │      └──► transit/   hints, direct+relay connect, handshake, records
                       ▼                 ▲
                    core/  ── derive_key("{appid}/transit-key") ──┘
       wordlist · code · SPAKE2 · phase crypto · mailbox (websocket) · Wormhole

    net::Dialer ── every outbound connection of core, transit and dilation (direct, or Tor)
```

```
src/
  lib.rs            constants (APPID, default servers), module map
  main.rs, cli.rs   entry point and clap definitions
  net/
    mod.rs          Dialer (direct or Tor only), Trust, Endpoint, Stream
    socks.rs        SOCKS5 CONNECT client
    address.rs      which peer-offered targets may be handed to Tor
  tor/
    mod.rs          find a running Tor, or start one; --tor-control-port syntax
    control.rs      control-port client (SAFECOOKIE or NULL authentication)
    launch.rs       --launch-tor: a private Tor process (Unix)
  core/
    wordlist.rs     PGP wordlist (even/odd), code generation, tab completion
    crypto.rs       HKDF helpers, phase-key derivation, secretbox seal/open
    mailbox.rs      server-protocol JSON messages + websocket client (bind/allocate/claim/open/add/close)
    wormhole.rs     Wormhole: nameplate → PAKE → version check → numbered app phases
  transit/
    hints.rs        hint JSON (direct-tcp-v1, relay-v1, tor), parsing, local-address discovery
    handshake.rs    relay "please relay" line, sender/receiver handshake, go/nevermind
    records.rs      length-prefixed secretbox records with sequential nonces
    mod.rs          Transit: race connections, pick the winner, yield a RecordPipe
  dilation/
    mod.rs          dilate(), Dilated (open/listen/close/status), DilationConfig, errors
    messages.rs     can-dilate negotiation; L1 please / connection-hints / reconnect(ing)
    noise.rs        dilation key, Noise NNpsk0 handshake, chunked frame seal/open, framing
    record.rs       KCM/PING/PONG/OPEN/DATA/CLOSE/ACK encoding
    connection.rs   one L2 connection: relay line, prologues, Noise, KCM
    connector.rs    one generation's race: listeners, hints, dialling
    manager.rs      the background task: state machine, generations, keepalive, dispatch
    reliable.rs     seqnum queue + replay, inbound high-water mark, send window
    subchannel.rs   Subchannel (AsyncRead + AsyncWrite), SubchannelListener
  transfer/
    messages.rs     offer/answer/error JSON
    send.rs, receive.rs, zipdir.rs (directory zip/unzip with path-safety), ssh.rs
  ui/
    events.rs       Event enum (Connecting, CodeAllocated, KeyEstablished, Offer, Progress, Done, Error)
    tui.rs          ratatui renderer
    plain.rs        line renderer for non-TTY
  update/           `wormhole-rs update` + the update notice (independent of the layers above)
    mod.rs          config, plan (upgrade/reinstall/up-to-date/ahead), download_verified, install
    version.rs      semver ordering, dev-build detection
    release.rs      GitHub release JSON, GoReleaser asset names, checksums.txt
    http.rs         small HTTPS GET client (tokio-rustls + httparse), redirects, size caps
    archive.rs      binary out of .tar.gz / .zip, executable magic check
    install.rs      Homebrew / mise / container detection, atomic replace
    notice.rs       once-a-day throttle, XDG cache record, notice text
  cli/update.rs     the subcommand's wording, the background NoticeCheck, the --version line
tests/              in-process integration tests (local mock mailbox + relay; no network)
interop/            docker harness against the Python and Go implementations
```

## core — rendezvous

### Codes and wordlist
A code is `<nameplate>-<word>-<word>[-...]`, e.g. `7-crossover-clockwork`. The nameplate is a
decimal string allocated by the server. Words come from the PGP wordlist: alternating between
the **odd** (three-syllable) and **even** (two-syllable) lists. Copy the list and the
alternation order from upstream `src/wormhole/_wordlist.py` exactly (tab completion and
`--code-length` must behave like Python's). The **whole code string, NFC-normalised, as UTF-8**,
is the SPAKE2 password.

### Mailbox server protocol (websocket, JSON frames)
Every client→server message carries `"type"` and a random `"id"` (2 random bytes in hex, as
upstream; the server copies it into its `ack`).
Client→server: `bind {appid, side, client_version: ["rust", "<ver>"]}`, `list`, `allocate`,
`claim {nameplate}`, `release {nameplate}`, `open {mailbox}`, `add {phase, body}` (body is hex),
`close {mailbox, mood}`, `ping {ping}`.
Server→client: `welcome {welcome: {motd?, error?, current_cli_version?, your-address?}}`, `ack`,
`nameplates {nameplates: [{id}]}`, `allocated {nameplate}`, `claimed {mailbox}`, `released`,
`message {side, phase, body, id}`, `closed`, `pong`, `error {error, orig}`. Every server message
also carries `server_tx` (and replies `server_rx`); unknown keys and unknown types are ignored.
The upstream doc says frames are binary, but the Python server actually sends **text** frames;
we send text and accept both.
`side` is a random 5-byte hex string per wormhole. **Every message we `add` is echoed back to
us**: ignore messages whose `side` is our own; the first foreign side is "the peer" and any
other side is ignored; each phase is processed at most once (upstream `_mailbox.py`).
A `welcome.error` is fatal; show `motd`. `error` replies (e.g. `crowded` for a third claimant)
are fatal too.
**Hashcash / `permission-required` does not exist upstream** (checked: neither
magic-wormhole nor magic-wormhole-mailbox-server mentions it); the welcome key is parsed and
recorded only, so a future server can be supported without breaking older ones.

**Memory budgets** (review finding 2): counts alone let a hostile server or a code-less
claimant make us hold gigabytes, so every buffer also has a byte budget, checked before the
data is retained or decrypted: the socket→client queue holds at most 64 MiB of frames (the
socket task stops reading beyond that; frames are ≤ 32 MiB), messages parked during a command
≤ 64 MiB, the peer's side and phase strings ≤ 64 bytes, everything received **before the
peer's pake ≤ 1 MiB**, the reorder buffers (application and `dilate-N` together) ≤ 64 MiB of
ciphertext. Transit hints are counted in **routes** (a direct hint is one, a relay hint one per
nested route, finding r2#6): one relay hint keeps ≤ 16 distinct routes while parsing, one
`transit` message ≤ 256 routes, and everything accumulated from the peer's messages ≤ 256
routes, repeats stored once; the excess is dropped, not an error. Exceeding the others is a
protocol error.

Websocket keepalive matters: the Python server pings every 60 s and drops a client that has not
answered for 600 s, and a file transfer can leave the wormhole idle far longer. So the client
runs one background task per connection that owns the socket (answers pings, sends its own every
30 s, like upstream's client); dropping the client ends the task.

### Key exchange and phase encryption
- SPAKE2 **symmetric** mode over Ed25519, identity = APPID bytes, password = code bytes
  (`spake2::Spake2::<Ed25519Group>::start_symmetric`). Like Python's `util.to_bytes`, the code
  and appid are NFC-normalised before they reach SPAKE2 (and so is every `derive_key` purpose),
  so a hand-typed decomposed accent matches a composed one; generated codes are ASCII and
  unaffected. Vectors with both spellings come from Python (`tests/vectors/core_gen_vectors.py`).
- Phase `"pake"`: body = UTF-8 JSON `{"pake_v1": "<hex spake2 message>"}` (then hex for `add`).
- Shared key `K` = SPAKE2 output (32 bytes).
- `derive_key(K, purpose, len)` = HKDF-SHA256(ikm=K, salt=None, info=purpose).
- `derive_phase_key(side, phase)` = `derive_key(K, b"wormhole:phase:" + sha256(side) + sha256(phase), 32)`
  where `side` is the **sender's** side of that message.
- Encrypted body = `nonce(24 random bytes) || XSalsa20-Poly1305(phase_key, nonce, plaintext)`.
- Phase `"version"`: encrypted `{"app_versions": {...}}` (Python adds `can-dilate` and
  `dilation-abilities` only when dilation is enabled; the CLI sends `{"app_versions": {}}`).
  Successful decryption of the peer's version message is key confirmation; failure ⇒
  `WrongCode` ("scary" mood), never a retry. A malformed `pake` body is also `WrongCode`
  (upstream's `got_pake_bad`).
- Verifier = `derive_key(K, b"wormhole:verifier", 32)`; `wormhole --verify` prints its hex as
  `Verifier <hex>.`
- App messages use phases `"0"`, `"1"`, … per side; deliver strictly in order, de-duplicate.

### Lifecycle
Sender: bind → allocate → claim → open → add pake → (show code) … Receiver: bind → (list for
completion) → claim → open → add pake. As soon as the peer's `pake` arrives (upstream releases on
the first peer message), **release the nameplate** (so it can be reused) but keep the mailbox
open until close.

The Rust API is staged so the code can be shown before the wait:
`Wormhole::connect(cfg) → Rendezvous` (`list_nameplates`, `allocate_code(len)`, `use_code(code)`)
`→ PendingWormhole` (`code()`, `welcome()`, `establish()`) `→ Wormhole`. `Wormhole::create` and
`Wormhole::join` are the one-call shortcuts. Waiting for the peer has no built-in deadline (a
human may be slow); callers wrap futures in `tokio::time::timeout`, and every future is
cancel-safe: dropping any stage closes the socket and ends its task. Server replies are bounded
by a 30 s timeout. There is no reconnection: a lost mailbox connection is an `Io` error.

## transit — bulk data

Verified against upstream `transit.py`, `_hints.py`, `ipaddrs.py` and
magic-wormhole-transit-relay `transit_server.py`/`server_state.py`; KATs in
`tests/vectors/transit.json` come from `tests/vectors/transit_vectors.py`.

- `transit_key = wormhole.derive_key("{APPID}/transit-key", 32)`. Every sub-key below is
  `HKDF-SHA256(ikm=transit_key, salt=None, info=<purpose>)`, 32 bytes.
- Both sides send a `"transit"` message: `abilities-v1` = `[{"type": "direct-tcp-v1"}, {"type": "relay-v1"}]`
  and `hints-v1` = direct hints `{"type": "direct-tcp-v1", "priority": 0.0, "hostname", "port"}` plus
  `{"type": "relay-v1", "hints": [<direct-tcp-v1 hints for the relay>]}`. Unknown and malformed
  hints are skipped individually (Python does the same); `tor-tcp-v1` is dialled only over
  Tor (see "Tor").
  The relay command-line syntax is `tcp:host:port[:priority=F]`, IPv6 as `tcp:[addr]:port`.
- **Our direct hints**: upstream scrapes `ip addr`/`ifconfig` output for IPv4 only, drops
  127.0.0.1, falls back to 127.0.0.1 if nothing is left, and listens IPv4-only. In a slim
  container without those tools it silently offers only 127.0.0.1. We read the OS interface
  list (`if-addrs`), never an external command; same IPv4 policy. We listen on **two
  sockets**: an IPv4 `0.0.0.0:0` one for IPv4 hints and, when the host has IPv6, an
  IPv6-only `[::]:0` one for routable IPv6 hints (not loopback, not link-local: a hint
  cannot carry a scope id). **Never one dual-stack socket**: the kernel's ephemeral port
  choice for a dual-stack socket ignores IPv4 bindings, so on macOS it hands out ports that
  another process holds on e.g. `127.0.0.1`, and peers dialling our IPv4 hint reach that
  process (found as an intermittent 30 s interop hang: Python got `HTTP/1.1 400` from a
  local web server). Regression test: `ephemeral_ipv4_ports_avoid_ports_held_on_loopback`.
- **The race** (upstream `_connect`): inbound connections and outbound connections to every
  peer direct hint start at once; relays (ours plus the peer's, de-duplicated) start
  `RELAY_DELAY` = 2 s later if there was any direct hint, else immediately, with a further 2 s
  per lower relay priority tier. Per-connection negotiation timeout 60 s; the whole race gives
  up after 120 s. We cap peer-driven dials (32 direct, 8 relay) and concurrent inbound
  handshakes (16; excess connections are closed on accept, so a flood of silent connections
  cannot exhaust sockets or crowd out our outbound attempts).
- **Relay**: first send `please relay <hex(HKDF(key, "transit_relay_token"))> for side <side>\n`,
  where `side` is **8 random bytes as 16 hex chars** (the relay requires `\w{16}`); expect
  `ok\n` (the relay may instead send `bad handshake\n` or `impatient\n`). The relay pairs
  same token + different side, drops redundant same-side connections, and closes both ends
  when either closes (no half-close). It still accepts the legacy side-less form.
- **Handshake** (each candidate connection): sender writes `transit sender <hex(HKDF(key, "transit_sender"))> ready\n\n`,
  receiver writes `transit receiver <hex(HKDF(key, "transit_receiver"))> ready\n\n`. The
  **sender** writes `go\n` on the first connection to finish (upstream may write
  `nevermind\n` on losers; receivers must not depend on it, and we just close); the receiver
  takes the first connection on which `go\n` arrives. Every expected message is known, so
  reads are byte comparisons that never read past the message and fail at the first wrong byte.
- **Records**: `u32 BE length || nonce(24) || tag(16) || XSalsa20 ciphertext` — i.e. the
  length prefix plus PyNaCl's `SecretBox.encrypt` output (tag first). Keys:
  sender→receiver `HKDF(key, "transit_record_sender_key")`, receiver→sender
  `HKDF(key, "transit_record_receiver_key")`. Nonces are a 24-byte big-endian counter from 0
  per direction; any other nonce is fatal. Python's file sender uses 16 KiB records and
  Python has no receive limit; we refuse frames over 16 MiB (and under 40 bytes) before
  allocating.
- **API**: `Transit::new(role, TransitConfig)` (binds the listener) → `message()` (send it as
  `{"transit": ...}`) → `connect(&TransitKey, &peer_message)` → `RecordPipe`
  (`send_record`, `receive_record`, `into_split`, `close`, `path()` — direct/relay, remote
  address, and Python's description `->tcp:h:p` / `->relay:tcp:h:p` / `<-ip:port`).
  `TransitConfig` can disable direct (relay-only) or relay (direct-only), and holds the
  `Dialer`, which also makes a transfer's mailbox connection.

## Tor

Upstream: `tor_manager.py`, `transit.py` `_build_listener`/`_connect`, `_hints.py`, and
txtorcon for what those call. Neither Python nor we host onion services. **With Tor
requested, every failure is an error, and no connection we make falls back to a direct
one.** (Files on network mounts are out of scope; see "Out of scope: files" below.)

- **One dialer.** `net::Dialer` is direct or a SOCKS proxy; it is passed by value, with no
  global state. `TransitConfig::dialer` is the only place a transfer sets it:
  `TransferConfig::wormhole_config_for` copies it for the mailbox (send, receive, ssh), and
  dilation takes its wormhole's. `clippy.toml` forbids the socket-opening and resolver
  functions elsewhere (tests excepted). The exceptions carry an `#[allow]`: the dialer's
  direct arm, `Endpoint::connect` (reaching Tor itself, always by address or path), and
  `update`'s HTTP client, which has no Tor option and whose background check does not run
  when any Tor option is given (`cli::wants_update_notice`).
- **Names** go to the proxy as names. `wss://` runs TLS inside the Tor stream and checks the
  certificate as before. Connecting to the mailbox may take 120 s rather than 30 s.
- **No listener, no interface lookup, no direct hints of ours**, in transit or dilation.
  Peer hints: public `direct-tcp-v1` and `tor-tcp-v1` ones are dialled (dilation drops the
  latter while parsing); then relays, as usual. Paths read `tor->tcp:h:p`,
  `tor->tor:h:p` and `tor->relay:tcp:h:p` as in Python, and the TUI says `tor → relay` or
  `tor → peer`, in the relay's amber. Tor routes nested in a relay hint are still dropped: no
  client sends them.
- **Trust.** A *peer's* target must be public (`net/address.rs`): not in IANA's
  special-purpose IPv4 blocks; IPv6 only in 2000::/3 without its special blocks, 6to4 and
  Teredo (so no IPv4-mapped or NAT64 address); and not a single-label name, a local one
  (`.local`, `.internal`, ...), an old numeric spelling of IPv4 (`127.1`), or a `.exit` name,
  which would choose the exit relay. `.onion` is allowed. txtorcon checks numeric addresses
  only. Refused targets are removed before the dial limits and the relay delay are worked
  out, and the dialer checks again. The *user's* own mailbox and relay go to Tor as given,
  private or not: the user chose them and may run a private Tor network or address mapping,
  Tor refuses internal addresses by default, and they are still never dialled directly.
- **SOCKS5.** Random credentials per run put our streams on their own circuits
  (`IsolateSOCKSAuth`, on by default); no-auth is offered too. Replies have a bounded size,
  nothing past them is read, and the local steps have 10 s.
- **Finding Tor.** As upstream, but each candidate SOCKS port must answer a SOCKS greeting
  before anything else happens. An explicit control port is final. We ask for the actual
  listeners (`GETINFO net/listeners/socks`) and, unlike txtorcon, never change a running
  Tor's configuration to add one. A control port can only point us to a Unix socket, loopback,
  or its own address, so it cannot route us through a proxy elsewhere. `--tor-control-port`
  takes IP literals and `localhost`, which need no lookup. `--launch-tor` and
  `--tor-control-port` exclude each other and **imply `--tor`**. Upstream ignores both
  without `--tor`, and so connects in the clear, which is the worst way to read such a
  command line.
- **Control port.** Lines, replies and waits are bounded, and its text is escaped and cut to
  200 characters. Authentication is NULL or SAFECOOKIE. Plain COOKIE would hand the contents
  of whatever 32-byte file the port names to whoever is listening; with SAFECOOKIE they must
  first prove that they know them. The file must be a regular file, not a symlink
  (`O_NOFOLLOW` on Unix), of exactly 32 bytes. Passwords are not supported.
- **Paths a control port names** (the cookie, and a Unix SOCKS socket). Any local program can
  listen on 9051 or 9151, and just looking a path up can connect outside Tor, to a host the
  port chooses: with autofs's `-hosts` map, `/net/<host>/control_auth_cookie` contacts
  `<host>`. So the decision is made from the text alone, before any filesystem call, and
  nothing is canonicalized.
  - *Ports we find ourselves*: the path must equal one of `KnownPaths` character for
    character, which also rules out `..` and lookalikes. Otherwise that port fails and the
    search goes on, to the SOCKS ports in the end. Each entry was checked on 2026-11-29:
    `/run/tor/control.authcookie` and `/run/tor/socks` are set by Debian's
    `tor-service-defaults-torrc` (0.4.9.15-0+deb13u1). `$HOME/.tor/control_auth_cookie` is
    Tor's default (`get_data_directory` in `config.c`, and
    `get_controller_cookie_file_name` in `control_auth.c`); Homebrew's service runs plain
    `tor`, so it uses that too. Tor Browser has none: its folder depends on where it is
    installed, and by default it uses a random password. `HOME` comes from the environment,
    as in Tor, since asking the user database could query a directory server. The Windows
    list is empty, so no cookie is read there.
  - *`--tor-control-port`*: the user named the port and trusts it, so any absolute path with
    one of Tor's two cookie names is allowed (on Windows with a drive letter, since opening
    `\\server\share` connects to that server), and so is any absolute Unix socket path. This
    does not protect against that port: it could name a path on a mapped drive, a network
    mount, or behind a linked folder. A failure is still an error.
  - *A Tor we launched*: only our own cookie file, and its own listeners.
- **Out of scope: files.** `--tor` covers the sockets wormhole-rs opens. The OS opens the
  paths the user chooses (what to send and the symlinks in it, the output, SSH keys, and the
  home, cache and temporary folders), and if one is on a network share or mount, the OS
  connects to that server directly. `~/.tor` in a network-mounted home folder is such a
  path. Detecting this reliably would need filesystem checks for each platform, which can
  themselves cause the traffic, so it is documented instead (README, "Tor").
- **`--launch-tor`** runs `tor` from PATH without a shell, with two empty torrc files of ours
  and everything else in a new 0700 directory; the ports are `127.0.0.1:auto` and the
  control port needs the cookie. Progress is polled from `status/bootstrap-phase`, for up to
  180 s. The `LaunchedTor` guard kills and reaps Tor and deletes the directory on success,
  error and the first Ctrl-C; the second Ctrl-C, which exits without running destructors,
  empties the guard's slot first. If we are killed outright, `TAKEOWNERSHIP` (Tor exits when
  our control connection closes) and `__OwningControllerProcess` stop Tor, but the directory
  stays. Tor gets its own process group, so the terminal's Ctrl-C does not cut off our
  goodbye to the mailbox. Windows is refused: we cannot set or check the directory's
  permissions there without `unsafe`.
- **Tests.** `net/` and `tor/` have unit tests against `testing/tor.rs`, a fake SOCKS proxy
  and control port. `tests/tor_transfer.rs` runs transfers whose servers exist only behind
  the fake proxy, under `.invalid` names. `tests/tor_cli.rs` runs the binary, with a shell
  script standing in for `tor`. Nothing in CI uses the real Tor network.

## transfer — application protocol

Verified against upstream `cli/cmd_send.py`, `cmd_receive.py`, `cmd_ssh.py`, `xfer_util.py`
and wormhole-william `wormhole/send.go`, `recv.go`.

- Text: sender sends `{"offer": {"message": "..."}}`; receiver replies
  `{"answer": {"message_ack": "ok"}}`. No transit.
- File: sender sends its `transit` message, then `{"offer": {"file": {"filename", "filesize"}}}`.
  The receiver answers the sender's `transit` with its own as soon as it arrives (Python and
  Go both send theirs before the answer), then `{"answer": {"file_ack": "ok"}}` or
  `{"error": "transfer rejected"}` (also `"unknown mode"` / `"unknown offer type"`).
  Data flows as 16 KiB records (Python's size; Go's is 16 KiB minus the tag; neither
  receiver has a limit). The receiver finally sends one record
  `{"ack": "ok", "sha256": "<hex>"}` of the bytes received; the sender fails on a mismatch
  (or on any `ack` other than `ok`). A missing `sha256` is accepted, as Python does.
- Directory: `{"offer": {"directory": {"mode": "zipfile/deflated", "dirname", "zipsize", "numbytes", "numfiles"}}}`;
  answer `file_ack`; the payload is a zip. `numfiles` counts regular files only and
  `numbytes` sums their sizes (Python and Go agree). We build the zip in a temp file, as Go
  does (Python streams a sized zip); symlinks are followed and empty directories kept, as
  Python's `walk(followlinks=True, preserve_empty=True)` does.
- A peer message may carry several keys; each is decoded independently (`error` first,
  then `transit`, then `offer`/`answer`), and unknown keys are ignored.
- **Receiver safety**: the sender's name is cut to its last component (`/` and `\`), and
  `""`, `.`, `..` are refused, as is a drive prefix (`C:payload`, drive-relative on Windows;
  refused on every platform, unlike Python on Unix) and, on Windows, any `:`, the reserved
  device names (`CON`, `NUL.txt`, `COM1`, ...) and names ending in a dot or space. Files and
  directory offers both go through this check (finding 5). Destination rules are Python's `_decide_destname`: an
  existing path is refused unless `-o` named an existing file (replaced only after the new
  data is complete and verified) or an existing directory (the transfer goes inside it);
  an existing directory is never replaced. Free space (`statvfs` via rustix) is checked
  against `filesize` (or `numbytes + zipsize`). Exactly `filesize` bytes are accepted; more
  is an error. Everything is written under a temporary name in the destination directory
  and renamed into place only after verification, so errors and Ctrl-C leave nothing.
  Publication never clobbers unless overwriting was chosen: the kernel's no-replace rename
  (`renameat2(RENAME_NOREPLACE)` / macOS `renamex_np(RENAME_EXCL)`, via rustix) decides
  atomically; elsewhere files are hard-linked into place (atomic too) and unlinked from the
  temp name. A **directory** with no atomic no-replace rename (a Unix other than Linux/macOS,
  or a filesystem that answers `EINVAL`/`ENOTSUP`, e.g. some network mounts) is refused with
  an unsupported-operation error rather than checked then renamed, which could replace an
  empty directory created in between (finding r2#8); on Windows the rename itself refuses to
  replace anything for a directory.
  Zip entries: absolute paths, drive prefixes and `..` are refused; so are symlinks,
  devices, FIFOs and sockets; duplicates are refused (`create_new`); extraction stops as
  soon as more files than `numfiles` or more decompressed bytes than `numbytes` appear.
  Directories are bounded separately, since `numfiles` legitimately excludes them (finding
  10): at most 100 000 directories (explicit or implied by entry paths) and 128 path
  components per entry, and a central directory with more entries than files + directories
  allow is refused before anything is created.
  **Staging is private from the first instant** (findings 4, 16): the staging directory is
  0700 and every directory/file in it is created 0700/0600 through `transfer/beneath.rs`,
  relative to an open directory handle with `O_NOFOLLOW`, so a symlink swapped into the
  staging tree mid-extraction fails the entry instead of redirecting it. Permission bits are
  restored only after publication, through that same handle (it follows the renamed tree):
  files and directory entries get Python's `mode & 0o755`, directories last and deepest first;
  directories the zip did not describe, and the top-level directory, get a plain `mkdir`'s
  mode (`0777 & !umask`, found with a probe directory since reading the umask means setting
  it; the probe runs in the empty staging directory before any entry is extracted, under a
  random exclusive name, and if it fails the mode stays 0700, never a guessed 0755: finding
  r2#7). Two deliberate differences from Python: a file without Unix mode bits stays 0600
  (Python chmods it to 0000), and nothing ever becomes more permissive than `mode & 0o755`.
  **Limits**: on Windows the handle-relative, no-follow walk falls back to ordinary paths;
  and the staging root itself is created and opened by path, so an adversary who can write
  to the destination's *parent* directory (without the sticky bit) can still swap it.
- `--only-text`: upstream parses it but ignores it; we refuse file/directory offers with
  `transfer rejected`, as its help text promises.
- `wormhole ssh invite|accept` (appid `lothar.com/wormhole/ssh-add`): the inviter allocates
  and receives a text offer holding the key line, appends it to `~/.ssh/authorized_keys`
  (dir 0700, file 0600, `O_APPEND`), and only then answers `message_ack`. **Deviations from
  Python** (findings 13, 14): Python acks first and installs after closing, so an install
  failure still tells the accepter "Key sent."; we install first and send an `error` if it
  fails. And if the file's last line lacks a newline we add one before the key (Python glues
  the key onto that line); the check and the append share one handle under an advisory lock. Unlike upstream we refuse a
  key that is not one printable line starting with an SSH key type and a base64 blob (no
  smuggled second line or `command=` option), telling the accepter with an `error`.
  `-u USER` resolves the home from `/etc/passwd` (only the current user on systems whose
  accounts live elsewhere, e.g. macOS directory services). `-F` accepts a key file as well
  as upstream's directory.
- Cancellation: transfers race every wait against a `CancelToken`. Before the key is
  established, cancelling closes the mailbox with mood `lonely` (via
  `PendingWormhole::establish_until`, which watches the token through PAKE *and* key
  confirmation); after it, `errory`. A second Ctrl-C exits at once. Zipping and unzipping
  run on blocking threads that cannot be dropped, so they poll the token between entries and
  64 KiB chunks (sending: from the first step of the source-tree walk onwards), clean up their temp files, and are awaited; the receiver checks the token
  again before publishing, so Ctrl-C during unpacking never leaves a directory behind.

## CLI contract

Flags mirror the Python client so scripts and muscle memory carry over, and so the interop
harness drives every implementation the same way: global `--relay-url`, `--transit-helper`
(and the `WORMHOLE_RELAY_URL`/`WORMHOLE_TRANSIT_HELPER` env vars), `--appid`, `--plain`;
`send|tx [--code C] [-c/--code-length N] [--text T|-] [--hide-progress] [-v/--verify]
[--no-listen] [-0] [--qr/--no-qr] [WHAT]`; `receive|rx|recv [--accept-file] [-o PATH]
[-t/--only-text] [-a/--allocate] [--hide-progress] [-v] [-0] [-c N] [CODE]`;
`ssh invite [-c N] [-u USER]`; `ssh accept CODE [-F PATH] [-y]`; and on all four
`[--tor] [--launch-tor | --tor-control-port ENDPOINT]`. Like Python, `--qr` is on
by default (`WORMHOLE_QR=0` or `--no-qr` turns it off) and encodes
`wormhole-transfer:<code>`, drawn with Python's half-block layout. `--accept-file` also
reads `WORMHOLE_ACCEPT_FILE`. Differences: `receive --verify` asks for a `yes` to the full
verifier before reading or sending anything after key confirmation (Python only prints it, so
a text or an accept prompt can appear before anyone has compared; no wire change: "no" is an
ordinary `error` message; on either side, a refusal or disconnect by the peer is only noticed
once our own question is answered, because nothing from an unconfirmed peer is acted on); `--no-listen` means relay-only (our transit has
no "dial but don't listen" mode, except over Tor); either of the last two Tor options implies
`--tor` (see "Tor"); received text is printed raw
(Python prints `repr()`), with control characters escaped only when stdout is a terminal.

In plain mode, when stderr is a terminal, every status line has its control characters
(except newline and tab) made visible before it is written: the MOTD, server and peer error
text and a peer-chosen "written to" path cannot drive the terminal (finding 1); piped output
is byte-exact. Nameplates listed by the server are kept only if they are 1–32 ASCII digits,
since they are printed as completion candidates. `tests/cli_transfer.rs` checks the bytes
that actually reach a pty.

In plain (non-TUI) mode every status line matches Python's wording (`ui/plain.rs`), and the
transit path line exactly: `Sending (->relay:tcp:host:port)..` / `Sending (<-ip:port)..` and
`Receiving (...)..`, because the harness asserts on it. Exit codes: 0 success, 1 failure,
2 usage error (clap), 130 cancelled. The receive-code prompt has tab completion (nameplates
fetched from the server on each Tab before the first `-`, then wordlist words) from a
small crossterm line editor in `src/cli/lineedit.rs`. That editor runs in raw mode, where
Ctrl-C is a key, not SIGINT, so it reports Ctrl-C separately from Ctrl-D and the terminal
prompter fires the CLI's cancel handle: exit 130, like Ctrl-C anywhere else (finding 17;
`tests/cli_transfer.rs` checks it on a real pty via `script(1)`).

## ui

`transfer` reports progress through `ui::Event`s sent to an `EventSink` (a channel, or the
plain renderer directly, which keeps prompt and status lines in order); it never prints.
Questions (accept the offer? verifier ok? the code) go through a `transfer::Prompter`, which
the CLI implements on the terminal and tests script. The CLI picks
the TUI with `ui::tui::should_use_tui(plain, hide_progress)`: stdout is a terminal, no
`--plain`/`--hide-progress`, `CI` unset, `TERM` not `dumb`. Otherwise it uses `plain`.
**`NO_COLOR` does not select plain**: it keeps the TUI and drops its colour (styles keep only
bold/dim/reverse, so the code slab is reverse video).

### TUI (`src/ui/tui.rs`, `src/ui/tui/`, `src/ui/theme.rs`) — redesigned 2026-11-28

```rust
// cli.rs make_renderer() — THE UI SWITCH POINT; ssh always uses plain.
let opts = TuiOptions { verify, qr, zero_mode, allocate, ..TuiOptions::new(Role::Send) };
let session = ui::tui::spawn(opts, async move { cancel.cancelled().await }); // started lazily
// session.events(): mpsc::UnboundedSender<Event>, the transfer's EventSink
// session.suspender().suspend().await -> guard: the terminal is the prompt's until dropped
let outcome = session.finish().await?; // Outcome::{Done, Failed(msg), Interrupted, Abandoned}
```

`ui::tui::run(events, opts)` is the standalone form (the demo): it installs its own Ctrl-C
handler. In the CLI the one Ctrl-C handler is the CLI's: it fires the `CancelToken`, which both
cancels the transfer and ends the panel as `Interrupted`. Exit codes are the plain path's:
0, 1, and 130 for `Cancelled` (or any failure after the panel saw Ctrl-C). A second Ctrl-C
calls `tui::restore_terminal()` before `exit(130)`. The TUI starts on the transfer's first
event, so pre-transfer prompts ("Text to send:") and usage errors stay plain lines.

**Prompts suspend the panel** rather than being drawn inside it (`CliPrompter` in
`src/cli/render.rs`): the panel is cleared, the cursor shown at its top row, the existing
terminal prompter asks (line editor with nameplate/word tab completion for the code; `ok?
(Y/n)` under a small boxed card naming the offer (`view::offer_card`, printed to stderr; it
wraps between phrases, and inside a too-long name, so the size and file count always show,
and is never wider than the terminal: unboxed below 20 columns);
`Verifier <hex>. ok? (yes/no)`), and the panel
re-anchors below the answer. Why: one tested line editor instead of a second one inside the
panel, no raw mode for the whole run (the copy keys use cbreak mode, below, which the panel
drops while a prompt has the terminal), and the question and answer stay in scrollback like
Python's. Events arriving meanwhile are folded in; Ctrl-C while asking ends the panel on a
fresh line under the half-answered prompt.

- **Inline viewport, never the alternate screen**, so what it leaves stays in scrollback. The
  look is btop's: rounded panels whose titles are cut into the border, a braille throughput
  graph, a gradient gauge. Every piece is a widget in `src/ui/tui/widgets/` (pure functions of
  their input, unit-tested in `tests/tui_widgets.rs`); `view.rs` composes them into screens.
- **One screen per phase, each its own height** (`view::screen`, `view::live_height`):
  - *Status* (connecting; the receiver waiting for the sender; a text message): the stage line
    and a sentence, plus the offer and the server's MOTD when known. 4–6 rows.
  - *Waiting* (the code is ours to pass on: sending, or `receive --allocate`): the code as a
    three-row slab (spaces as padding, so a triple-click copies just the code), `On the other
    computer:` and the command (Python's wording; broken before the code, or with `<code>`
    standing in, when narrow), `✓ mailbox ── ⠋ waiting for the receiver`, the QR on the right,
    and the copy keys in the bottom border. 11 rows, 18 with the QR.
  - *Transfer* (a file or directory, from the confirmed key to the end): the stage line
    `mailbox ── peer ── ⚡ direct ── transfer ── verify` (transit is named after the path once
    up), the graph panel (title: role and name, current speed on the right; footer: peak and
    average) beside a 42-column link panel (path, peer or relay, code, verifier with `--verify`
    else "key ✓ confirmed", mailbox), and the gauge row (`41%  5.0 MiB / 12.0 MiB · ETA 0:01`,
    or `checking sha256`). Below 80 columns the panels stack and the link panel shrinks to one
    line. Before the first byte the graph says what it waits for. 9 rows throughout.
  - *Done* / *Failed* cards, left in scrollback: green with what, time, average and peak, path
    and short sha256 ✓, the saved-to path (hard-wrapped, never clipped: people copy it) and a
    one-row braille sparkline of the whole run; red with the message rewrapped (no `ERROR:`),
    the stage line stopped at `✗`, and "nothing was transferred" / "stopped at 41% · …" in the
    border. 4–8 rows.
  The event loop resizes the inline viewport before every frame (`event_loop::fit_viewport`):
  ratatui fixes an inline viewport's height when the terminal is built, so a change clears the
  old viewport's rows, puts the cursor on its top row and builds a new `Terminal` there
  (`InlineBackend::reopen`: a new stdout handle, or a copy of the test backend). The rows are
  cleared one by one, not "to end of screen": from the screen's first row that is a
  whole-screen clear, and tmux (`scroll-on-clear`, default on) copies the screen into history,
  so every earlier screen would pile up in scrollback. Width changes take the same path (before
  ratatui's autoresize, which on a horizontal shrink clears the whole screen), clearing from
  the old top to the screen's bottom since a narrower terminal may have rewrapped the old
  frame downwards; so does re-anchoring after a prompt. What tmux itself pushes into history
  when it rewraps on a shrink is outside any program's control.
- **Width**: drawn in at most 100 columns (`MAX_WIDTH`) whatever the terminal: a wider graph
  is prettier but the eye travels further. Long names are shortened in the middle (keeping the
  extension, measured in display columns so CJK names fit too); when even a shortened name
  (12+ columns) and the current speed do not both fit the graph's title, the speed moves to
  the gauge row, where it outranks the ETA. Link-panel values are shortened in the middle too (an IPv6 peer
  keeps its port).
- **Colour depth** (`widgets::ColorDepth::detect`): a non-empty `NO_COLOR` → none (bold, dim
  and reverse only; the shapes carry the meaning); `COLORTERM=truecolor|24bit` → truecolor;
  `TERM=*256color*` → the nearest xterm-256 index; anything else → the 16 named colours, the
  floor every colour terminal renders. The hues are `theme.rs`'s mid-tones, which read on dark
  and light backgrounds; grey text at 16 colours is the DIM modifier (bright black vanishes on
  some dark schemes). Graphs and gauges walk a gradient (`widgets::Ramp`): violet → cyan →
  green for a direct connection, burnt orange → amber → gold through the relay, so the path
  shows at a glance (16 colours: three bands, or yellow for the relay).
- **`⚡` and `↯`** (`widgets::Glyphs`): `⚡` is a wide (emoji-presentation) glyph; a terminal
  that draws it one column wide shifts the rest of the row. `↯` replaces it everywhere it
  appears (stage line, link panel, card) when `TMUX` or `STY` is set or `TERM` starts with
  `screen`/`tmux`, on the Linux console (`TERM=linux`), and at 16 colours or none. An
  environment heuristic rather than a cursor-position probe: no round trip at start, no stdin
  reads on the receiving side.
- **Copying** (sender, and `receive --allocate`): `c` copies the code, `y` the peer command,
  and the bottom border says so while the code waits for the peer. In that phase only, mouse
  reporting is on (`?1000h` + SGR `?1006h`, clicks only: crossterm's `EnableMouseCapture`
  also asks for every motion) and a click on the slab or the command row(s) copies it; capture
  goes off when the peer arrives, before a prompt, and on every exit (including errors, the
  panic hook and `restore_terminal`). The hit regions come from the same layout the renderer
  uses (`view::live_layout`). The copy is OSC 52 (`ESC ] 52 ; c ; base64 BEL`) to the
  terminal, plus, when neither `SSH_CONNECTION` nor `SSH_TTY` is set, the first available of
  `pbcopy` / `wl-copy` (with `WAYLAND_DISPLAY`) / `xclip -selection clipboard`, `xsel -b`
  (with `DISPLAY`) / `clip.exe` (Windows, WSL), run without a shell on a background thread
  and killed after 1 s. "copied ✓" shows beside what was copied for 1.5 s (in the border when
  there is no room). Reading single keys needs **cbreak mode** on stdin: `ICANON` and `ECHO`
  off, but `ISIG` and `OPOST` kept, so Ctrl-C stays SIGINT for the CLI's one cancellation
  handler and `\n` keeps its carriage return; raw mode would break both. Unix only (rustix
  `termios`); on Windows the panel has no keys and shows no hint. The receiving side never
  touches stdin's modes.
- **Finish**: the card replaces the live screen and the cursor is parked on the next row. A
  received text message is printed to stdout *after* teardown, unclipped, with control
  characters escaped (stdout is a terminal whenever the TUI runs, and a hostile sender must not
  drive it; plain mode prints raw when stdout is not a terminal).
- **Speed** is an EWMA with a 2 s time constant weighted by sample spacing
  (`alpha = 1 - e^(-dt/tau)`); after 1 s without progress it decays, so a stall stops claiming
  its last speed. ETA = remaining / speed, unknown below 1 B/s. The graph samples the smoothed
  speed every 250 ms (`HISTORY_STEP`, on progress events and on the loop's 100 ms tick, so a
  stall shows as decay), keeping about 17 minutes. The average leaves out the bytes already
  moved at the first progress event; the reported peak is never below the average (the samples
  are smoothed, the true peak is not).
- **QR** (on by default when sending; `--no-qr` or `WORMHOLE_QR=0` turns it off): Python's
  payload (`wormhole-transfer:<code>`, ECC M, one-module quiet zone) in half-block characters
  against the waiting panel's right edge when a 42-column text column still fits beside it
  (from 79 columns), centred vertically; dropped, never clipped, when it does not fit.
  White-on-black in colour so it scans on light terminals. The QR is 31 module rows for a
  three-word code, so its last character row is `▀`: that row's lower half is drawn on the
  terminal's own background, not the QR's black paper, which would show as a bar under the
  quiet zone. With `NO_COLOR` the QR uses the terminal's colours, which is inverted (and
  harder to scan) on a light terminal. Rendered with `qrcodegen` (Nayuki's encoder: one file,
  no dependencies) — the reason for that dependency.
- **Short terminals**: the viewport is never taller than the screen; the waiting screen drops
  its air rows, then the QR, before clipping content; panels clip at the buffer's edge.
- **Terminal hygiene**: no raw mode and no alternate screen; the state to restore is the hidden
  cursor and its row, plus (sending side) stdin's cbreak mode and mouse reporting. Drop guards
  restore on every return path; a panic hook does it on panic (release
  builds abort on panic, so destructors would not run). Ctrl-C is caught via tokio's signal
  handler and becomes `Outcome::Interrupted` after the card is drawn.
- **Untrusted text** (file names, relay hints, MOTD) has control characters replaced before it
  reaches a cell, so a hostile file name cannot emit escape sequences through the panel.
- **Tests**: `tests/tui_render.rs` renders every stage into a ratatui buffer at 30/40/60/80/120
  columns, each at its screen's own height, and compares with `tests/golden/*.txt`
  (`UPDATE_GOLDEN=1` to regenerate, then review the diff); it also checks that `NO_COLOR`
  yields identical text with no colour, 16 colours only named colours and 256 no truecolor,
  `↯` replacing `⚡` everywhere, the relay's amber gauge, each screen's height, the 100-column
  cap, the offer card, and long values (IPv6 peer, saved-to path). `tests/tui_loop.rs` runs
  the event loop on an inline `TestBackend`, including a prompt borrowing the terminal, Ctrl-C
  mid-prompt, and the viewport shrinking (no stale rows) and growing at the bottom of the
  screen (no copies); `tests/tui_input.rs` drives the loop with a scripted console whose bytes
  go through the real `TermWriter` (OSC 52, mouse modes on only while waiting and off on peer
  arrival, failure, Ctrl-C, a closed channel and around a prompt; click hit-testing; receiver
  inert) and covers the clipboard-command choice and which terminal events count;
  `tests/tui_meter.rs` covers the speed/ETA maths, the history sampling, formatting and the
  TUI-or-plain decision. `cargo run --example tui_demo [send|receive|text|fail] [--qr]
  [--verify]` replays scripted transfers through the real TUI with no network;
  `cargo run --example tui_mockup` is the design's demo with fake data (frames in
  `docs/mockup/`).

## update — self-update and the notice

`wormhole-rs update [--check] [--force]` (`src/cli/update.rs` over `src/update/`):

1. Refuse development builds (`0.0.0-dev`, snapshots): nothing to compare against.
2. `GET https://api.github.com/repos/jclement/wormhole-rs/releases/latest` (User-Agent
   `wormhole-rs/<version>`, nothing else identifying). Drafts, pre-releases and non-version
   tags are refused.
3. Plan by semver: newer → upgrade; equal → up to date, or reinstall with `--force`; older →
   "ahead", nothing to do even with `--force` (**never a downgrade**).
4. Classify the canonical exe path: under `Cellar`/`Caskroom`/`.linuxbrew` → Homebrew (print
   `brew upgrade --cask jclement/tap/wormhole-rs`; the tap ships a cask, see
   `.goreleaser.yaml`); under `…/mise/installs/` or `installs/` of any mise data dir (`$MISE_DATA_DIR`,
   `$XDG_DATA_HOME/mise`, `~/.local/share/mise`), compared after resolving symlinks → mise (print
   `mise upgrade github:jclement/wormhole-rs`, or `mise use -g …@<new>` when pinned);
   `/.dockerenv` or `/run/.containerenv` → container (refuse: pull an image). Only a
   standalone binary is replaced. `--check` reports and stops before any download.
5. Download `checksums.txt` (≤ 64 KiB) then the archive (≤ 64 MiB), each following ≤ 5
   redirects; HTTPS only, and a redirect to `http://` is refused. The archive's SHA-256 must
   equal its single, well-formed line in `checksums.txt` (a malformed or duplicate line fails).
6. Extract exactly one regular file named `wormhole-rs`/`wormhole-rs.exe` (≤ 64 MiB; tar
   header checksums and sizes validated) and check its magic number (ELF/Mach-O/PE).
7. Write it to `.<name>.update-<pid>` beside the binary, `fsync`, copy the old permissions,
   `rename` over the old file, `fsync` the directory. Any failure removes the temp file and
   leaves the old binary byte-for-byte intact. Windows uses `self-replace` for the running exe.

Asset names are GoReleaser's `wormhole-rs_<ver>_<os>_<arch>` (`armv7` for 32-bit ARM),
`.zip` on Windows; `tests/fixtures/update/v0.1.0/` holds the real v0.1.0 asset list and
checksums, and `tests/update_flow.rs` checks every mapped target against it.

**Notice.** Only on TUI runs (stdout a terminal, not `--plain`/`--hide-progress`/CI) and
`--version` on a terminal, only for release builds, never with `WORMHOLE_NO_UPDATE_CHECK` set, and on transfers never
with a Tor option (the check connects directly).
The cache `$XDG_CACHE_HOME/wormhole-rs/update-check.json` (else `~/.cache/…`, Windows
`%LOCALAPPDATA%`) records `checked_at` and the latest tag; a network check runs at most once per
24 h, failures included, in a background task with a 10 s timeout. The attempt is written to
the cache before the request goes out, so a check aborted when the transfer ends counts too. When the transfer's summary
is drawn, the notice line (`v0.1.0 (v0.2.0 available — wormhole-rs update)`) is printed to stderr
under it if the check has finished or the cache already knew; an unfinished check is aborted,
never awaited. `--version` reads the cache only, so it never waits on the network; `update`
refreshes the cache with what it learned.

## dilation — durable multiplexed connections

A library layer (no CLI feature yet) interoperable with Python's `w.dilate()`. Verified
against upstream 0.25.0 `docs/dilation-protocol.rst` and `src/wormhole/_dilation/*`; where
they disagree **the code wins** (it is what Python sends): the record tags start at
KCM = 0 (the doc's "L3" table is off by one), OPEN carries the subprotocol name, the
`please` message is `{"type": "please", "side", "use-version"}` (not `accepted-versions`),
and there is **no control channel** any more (upstream removed it; scid 0 is just reserved).
KATs in `tests/vectors/dilation.json` come from `tests/vectors/dilation_vectors.py`, which
drives Python's real `_Framer`/`_Record` with pinned Noise ephemerals.

**Layers** (upstream's numbering; one background task, `manager.rs`, owns all state and is
driven by one `select!` over handle commands, the mailbox, and the current phase):

- **Versions**: `dilation::enable(&mut WormholeConfig)` adds `"can-dilate": ["ged"]` and
  `"dilation-abilities": [{"type": "direct-tcp-v1"}, {"type": "relay-v1"}]` at the top level
  of the version message, beside `app_versions` (core's `wormhole_versions` hook). `dilate()`
  picks the first of our versions the peer lists, else `PeerCannotDilate`.
- **L1, mailbox**: `dilate-N` phases (core numbers them separately from app phases and
  delivers them in order). Each side first sends `please` with its random 8-byte hex
  dilation `side`; the **higher side leads** (byte-wise string compare, as Python). Then
  `connection-hints` (Python's hint JSON; direct hints for our listeners plus our relays),
  `reconnect` (leader only) and `reconnecting` (follower only). One `connection-hints`
  message contributes at most 64 distinct routes (nested relay routes counted). Unknown types and hints in
  the wrong state are ignored, as upstream ignores them.
- **L2, connections**: per generation a `Connector` binds fresh listeners (transit's
  `Listeners`: IPv4 + IPv6-only sockets) and dials the peer's hints: direct at once, relays
  2 s later if a direct hint was dialled (ours also wait when we listen). Dials are capped
  per generation (32 direct, 8 relay routes) and have their own capacity: inbound handshakes
  are capped separately (32 at once, the excess closed on accept), so a flood of silent
  inbound connections can neither block nor discard the peer's hints (finding r2#4). On each TCP
  stream: relay only — `please relay <hex HKDF(dilation_key, "transit_relay_token")> for
  side <dilation side>\n`, expect `ok\n`; then send `Magic-Wormhole Dilation Handshake v1
  Leader\n\n` (or `Follower`), expect the other; then Noise
  `Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s` with the leader as initiator, psk =
  `dilation_key = HKDF-SHA256(PAKE key, info="dilation-v1", 32)`, no Noise prologue, no
  handshake payloads. Frames are `u32 BE length || body`; after the handshake a body is one
  record encrypted as consecutive Noise messages of ≤ 65535 bytes (65519 plaintext) with no
  inner lengths. We refuse frames over 32 MiB before reading them (the protocol allows
  4 GiB). Python never chunks a subchannel write, so a Python app writing more than ~32 MiB
  in one call (encryption adds 16 bytes per 64 KiB, so exactly 32 MiB is already over) sends
  a record we refuse; that **ends dilation** with `DilationError::RecordTooLarge` (status
  `stopped` says why) instead of reconnecting, since the peer would replay the same record
  on every new connection forever (finding r2#5). Real apps write socket-sized chunks. Handshakes time out after 60 s.
- **Selection**: the follower sends an empty KCM record right after its Noise reply. The
  leader takes the **first** connection whose KCM decrypts (as Python does), sends its own
  KCM on it, and drops the connector (closing every other attempt and listener). The
  follower takes the connection on which the leader's KCM arrives.
- **L3, the selected connection**: a reader task (records → bounded queue → manager) and a
  writer task. The writer's sequenced input (OPEN/DATA/CLOSE, in order) is bounded by the
  replay budget below; PING, PONG and ACK never queue up: they sit in one slot each, filled
  by the manager and coalesced *before* anything is queued (the latest PING/PONG id, the
  highest ACK, since an ACK retires everything up to its number), and the writer sends the
  slots first. So a peer that sends PINGs while never reading makes us hold at most one
  PONG (finding r2#2). Keepalive: the **leader** pings on connect and
  every `ping_interval` (30 s) and drops a connection that has delivered **no record** for
  two intervals; PING is answered with PONG. (Python's leader re-pings on every PONG and
  counts only PONGs; ours is the documented 30/60 s rule. Neither side sends unprovoked
  PONGs: a Python leader prints "Weird: pong for ping that isn't outstanding" for them.)
- **L4, reliability**: OPEN/DATA/CLOSE get per-direction u32 sequence numbers from 0 and
  stay queued until ACKed; every new connection first replays the whole queue in order.
  Every received OPEN/DATA/CLOSE is ACKed (even replays); one at or below the high-water
  mark is not processed again. Sequence numbers do not wrap (2^32 records is an error, as
  in Python).
- **L5, subchannels**: `Dilated::open(name)` (after the first connection) allocates an id
  (leader odd from 1, follower even from 2, step 2) and queues OPEN; the peer's OPEN goes
  to `Dilated::listen(name)`'s `SubchannelListener`, or waits (≤ 256 across names) until a
  listener for that name appears. Beyond that an OPEN is refused: CLOSE straight back, and
  any DATA the peer still sends on it is discarded (no handle could ever read it, so
  buffering it would pause every subchannel; finding r2#3). A `Subchannel` is `AsyncRead + AsyncWrite` with
  upstream's **half-close** semantics: `shutdown()`/drop sends CLOSE and reading continues;
  the peer's CLOSE is EOF and writing may continue; the entry is gone when both CLOSEs have
  crossed. Python's non-half-closeable protocols answer a CLOSE with CLOSE at once. DATA
  for an unknown subchannel is dropped; a duplicate OPEN is ignored.
- **Reconnection** (`manager.rs` header has the diagram): when the selected connection
  dies (EOF, bad frame, write error, keepalive), the leader sends `reconnect` and waits
  (Flushing) for `reconnecting`; the follower waits (Lonely) for `reconnect`, and on it
  drops whatever it has — even a connection it believes alive — sends `reconnecting`, and
  starts the next generation. Generations never overlap: no connection object survives
  into the next generation (the spec's open TODO about stale cross-generation
  connections cannot arise because the follower drops its connector before replying, and
  the leader starts its new connector only after `reconnecting`). Subchannels never
  notice, except as a pause. If the mailbox connection is lost, the current connection
  carries on; the next reconnection then fails dilation.
- **Flow control**: writes reserve room in a shared **send window** (4 MiB of unACKed
  records across all subchannels) and wait when it is full, which also bounds the replay
  queue through a disconnection (Python's queue is unbounded). The window is the **replay
  budget** and counts every queued record at its encoded size plus 64 bytes of overhead
  (finding r2#2): DATA is reserved by its writer; OPEN and CLOSE, which the manager queues
  and cannot make wait, may pass the window by a headroom (a quarter of it, at least
  16 KiB), holding DATA back until ACKs arrive. Running out of headroom means the peer has
  stopped acknowledging: a local `open()` fails (try later), and a CLOSE ends dilation
  (`the peer is not acknowledging our records`). That stops a peer that keeps opening
  subchannels we refuse or close and never ACKs our CLOSEs. Reads drain per-subchannel
  buffers; when any buffer passes `receive_buffer` (1 MiB) the manager stops reading the
  connection until it drains to half — upstream's "pause everything if any subchannel is
  full". Consequence, as in Python: an unaccepted or unread subchannel stalls the others
  (and the leader's keepalive, after two intervals).
  **Receive budget** (finding r2#1): counts alone (64 queued records, 256 pending opens,
  4096 subchannels) let a key-holding peer park gigabytes, so everything it can make us
  hold shares one byte budget, `receive_budget` (64 MiB): records the reader has queued for
  the manager (a frame being read is charged twice its length, since ciphertext and
  plaintext briefly coexist), the names of opens waiting for a listener, and every
  subchannel buffer. The charge is taken before a frame is read and travels with its bytes
  (`budget.rs`), shrinking as the application reads and released when they are dropped;
  when the budget is spent the reader stops reading the socket. A subprotocol name may be
  at most 256 bytes; a longer OPEN is refused.
- **API**: `dilation::enable`, `dilation::dilate(wormhole, DilationConfig) -> Dilated`
  (consumes the wormhole; later app messages are discarded), `Dilated::{when_dilated,
  open, listen, status, close}`, `DilationConfig {relays, listen, advertise_addresses,
  ping_interval, relay_delay, handshake_timeout, send_window, receive_buffer}`.
  wormhole-william does not support dilation.
- **Tests**: unit + proptest per layer, byte-exact Noise/handshake KATs both roles;
  `tests/dilation_exchange.rs` (two Rust peers, mock mailbox, test relay): echo both ways,
  60 concurrent subchannels, 24 MiB with tiny windows, connections killed three times
  mid-stream from either role, relay-only, a frozen relay caught by the keepalive,
  half-close, open-before-listen, close; `tests/dilation_interop_python.rs` (ignored; uvx)
  against Python 0.25.0's `w.dilate()` in both roles, reconnects forced from either side,
  and through Python's transit relay.

## Testing

1. **Unit + property tests** per module (`mise run test`): wordlist round-trips, KATs for
   HKDF/phase keys/record crypto/handshake lines generated from the Python implementation,
   proptest for framing and zip path sanitisation, a malformed-input corpus for every parser.
2. **In-process integration** (`tests/`): a tiny mock mailbox server and transit relay inside
   the test process; full send/receive of text, file, and directory, wrong code, cancellation,
   direct-only and relay-only.
3. **Interop** (`mise run test:interop`, docker; `interop/`): the pinned Python mailbox server
   and transit relay, plus Python, wormhole-william and wormhole-rs client containers. Every
   ordered pair sends text, a 5 MiB file and a nested directory, over a shared LAN (direct
   transit asserted) and across isolated networks (relay asserted), plus a wrong-code case that
   must fail on both ends without leaking. The servers also answer to the public hostnames
   inside the compose networks, so nothing ever reaches the real servers. CI runs it on every
   push. Gotcha: Python finds its direct-hint addresses by running `ip`/`ifconfig`; without
   iproute2 in its image it offers only 127.0.0.1 and silently falls back to the relay.
   Separately, `tests/core_interop_python.rs` (ignored; needs `WORMHOLE_PY_VENV`, see its
   header) checks the core layer alone against a real local Python mailbox server and the Python
   CLI: text both ways, matching verifier, wrong code.
4. **install.sh** (`mise run test:install`; `tests/install/run.sh`): a fake release served
   from a temp dir by python3's http.server, with github.com's `/releases/latest` redirect.
   Latest (via the redirect, and via the API fallback) and pinned installs with curl and with
   wget, a tampered archive, an archive missing from `checksums.txt`, a nonexistent release,
   malformed versions and options, cosign accepting (exact identity checked) and rejecting,
   replacing an existing binary, PATH hints, and an unwritable directory. CI runs it under
   dash, macOS `sh` and busybox ash, then installs the real latest release with the branch's
   script.

## Key decisions

1. **From scratch, not on the `magic-wormhole` crate** (Jeff, 2026-11-27): own every byte on
   the wire, keep the dependency tree small and auditable; interop tests prove compatibility.
2. **Single crate, library + binary**: the library is the test surface; there is no second
   consumer yet to justify a workspace.
3. **tokio + tokio-tungstenite with rustls**: no OpenSSL, static musl builds just work.
4. **GoReleaser with the Rust builder (cargo-zigbuild)**, not cargo-dist: the same release,
   cosign-signing, and Homebrew-tap pipeline as Jeff's Go tools.
5. **Binary named `wormhole-rs`** so it can sit beside an installed Python `wormhole`.
6. **`if-addrs` + `socket2` for transit** (2026-11-27): interface enumeration without shelling
   out (upstream's `ifconfig` scraping fails in slim containers) and without `unsafe` in our
   code; `socket2` was already in the tree via tokio and is needed for an IPv6-only listener
   (`IPV6_V6ONLY`).
7. **`qrcodegen` for `--qr`** (2026-11-27): a single-file, dependency-free QR encoder; the TUI
   draws it itself with half-blocks rather than pulling a terminal-rendering QR crate.
8. **TUI in an inline viewport, `NO_COLOR` keeps the TUI** (2026-11-27): the result must stay in
   scrollback like ordinary output, and `NO_COLOR` is about colour, not about layout.
9. **`snow` for Dilation's Noise** (2026-11-27): `Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s`
   needs a Noise state machine; `snow` is the established pure-Rust implementation and,
   with default features off, pulls in only RustCrypto `chacha20poly1305` and `blake2`
   (curve25519-dalek is already here via spake2). Hand-rolling the handshake would save
   one crate and add a security-critical state machine of our own. Python-generated KATs
   pin the exact bytes.
10. **Self-update verifies checksums over HTTPS, not the cosign signature** (Jeff, 2026-11-28).
   Releases stay cosign-signed and the README shows `cosign verify-blob`, but the binary does
   not verify Sigstore bundles itself: keyless signing binds to the CI workflow, so an attacker
   with enough repo access to tamper with a release can obtain a valid signature anyway;
   Homebrew users (the main channel) never use self-update; pinning Sigstore keys instead of
   TUF would break updates whenever they rotate (the Rekor v2 migration is under way); and it
   would have cost ~1–2k lines of security-critical code and ~300 KiB. What *is* checked: TLS
   to GitHub against the webpki (Mozilla) roots, the archive's SHA-256 against the release's
   `checksums.txt`, one binary of the right executable format, bounded sizes throughout. The
   HTTP client is ~300 lines over `tokio-rustls` + `httparse` + `http::Uri` (all already in the
   tree via tokio-tungstenite) rather than `ureq`/`reqwest`. New direct dependencies: `rustls`
   with the `ring` provider, `tokio-rustls`, `webpki-roots`, `http`, `httparse` (all already in
   Cargo.lock), `flate2` (already in the tree via `zip`, same zlib-rs backend), and
   `self-replace` on Windows only (the one crate new to Cargo.lock). Enabling the `ring`
   provider also fixed `wss://` mailbox URLs, which panicked in v0.1.0 because rustls had no
   crypto provider at all. The tar reader is our own (~60 lines) rather than the `tar` crate.
11. **`install.sh` for curl-to-shell installs** (Jeff, 2026-11-28). For machines with neither
   Homebrew nor mise. POSIX `sh`, wrapped in one `main` called on the last line so a truncated
   download runs nothing. It resolves "latest" from where `github.com/…/releases/latest`
   redirects (curl's `url_effective`; `wget -S --spider` on GNU and busybox), falling back to
   the API's `tag_name`: the API allows 60 unauthenticated requests an hour per IP, and the
   first CI run got 403 from shared runner IPs, as users behind a shared NAT would. It
   verifies the SHA-256 against `checksums.txt` always and the cosign bundle when `cosign` is
   on PATH, with `--certificate-identity` pinned to `ci.yml@refs/tags/v<version>` exactly, so
   a branch build or another tag's signature fails. That is opportunistic, not required:
   requiring cosign would make the script useless on the bare machines it exists for, and the
   SHA-256 check over TLS is the same assurance `wormhole-rs update` gives (decision 10).
   `WORMHOLE_RS_BASE_URL`, `WORMHOLE_RS_LATEST_URL`, `WORMHOLE_RS_API_URL` and
   `WORMHOLE_RS_DOWNLOADER` exist for the
   offline tests (`tests/install/run.sh`), which serve a fake release with stub binaries and
   put a fake `cosign` on PATH to exercise both signature outcomes.
12. **Tor through our own SOCKS5 and control-port clients, not `arti`** (2026-11-29). `arti`
   would add a whole Tor implementation and a very large dependency tree to a 3.5 MiB
   binary, when Python's feature, and what users have, is a running `tor`. We need only SOCKS5
   CONNECT and five control commands, which are small, have no `unsafe`, and are easy to
   bound and test. The one new direct dependency, `hmac`, for SAFECOOKIE, was already in
   Cargo.lock through `hkdf`. The release binary grew by about 100 KB. `clippy.toml` enforces
   the "only the dialer connects" rule because a review cannot be relied on to notice
   one direct dial among many later changes.

## Known limitations

- Tor: no onion services (nor does Python host any), so two `--tor` sides always use the
  relay; `--launch-tor` is Unix-only; killing the process outright (not Ctrl-C) during
  `--launch-tor` leaves its temporary directory behind.
- Dilation is a library only: no CLI feature uses it yet.
- Dilation cannot receive a single record over 32 MiB, which a Python application sends if
  it writes more than ~32 MiB in one `transport.write()`: dilation stops with
  `RecordTooLarge` (finding r2#5). Streaming such records is not implemented. The deprecated control
  channel, per-subchannel flow control and Tor hints are not implemented (upstream has
  the first two only as TODOs).
