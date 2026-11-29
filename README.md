# wormhole-rs

Get things from one computer to another, safely. A small, fast, from-scratch Rust implementation
of [magic-wormhole](https://github.com/magic-wormhole/magic-wormhole), wire-compatible with the
Python `wormhole`, wormhole-william (Go), and the apps built on them. It uses the same public
servers by default, so the person on the other end can use any of them.

```sh
brew install --cask jclement/tap/wormhole-rs                                     # macOS with Homebrew
curl -fsSL https://raw.githubusercontent.com/jclement/wormhole-rs/main/install.sh | sh   # any macOS / Linux
mise use -g github:jclement/wormhole-rs                                          # with mise
```

Windows: grab the zip from [Releases](https://github.com/jclement/wormhole-rs/releases).
More on each, and on checking what you downloaded: [Installing](#installing).

```sh
wormhole-rs send holiday-photos.zip       # prints a code like 7-crossover-clockwork (+ a QR code)
wormhole-rs receive 7-crossover-clockwork # on the other computer: any magic-wormhole client works

wormhole-rs send --text "the wifi password is…"
wormhole-rs send ~/projects/thing/        # directories travel as a zip and unpack on arrival
wormhole-rs receive                       # prompts for the code, with tab completion
wormhole-rs ssh invite                    # / ssh accept <code>: install an SSH key on a friend's box
```

On a terminal you get an inline TUI in the style of btop, at most 100 columns wide. While the
code waits for the receiver, the code and a QR code the mobile apps can scan fill the panel;
once the peer is in, a nine-row screen shows the stages (mailbox → peer → direct ⚡ or relay ↻
→ transfer → verify), a braille graph of the throughput beside the connection details, and a
gradient progress gauge with ETA (amber when the bytes go through the relay). At the end a
small card with the time, speeds, path, verified sha256 and a sparkline of the run stays in
your scrollback. It adapts to 16 colours, 256 colours, `NO_COLOR` and narrow terminals, and
uses `↯` instead of `⚡` inside tmux/screen and on the Linux console. While the code waits,
press `c` to copy the code or `y` to copy the whole `wormhole receive …` command,
or click either one (Shift-drag, or Option-drag in iTerm2, still selects text as usual). The
copy goes through the terminal (OSC 52, so it works over SSH in iTerm2, kitty, WezTerm,
Ghostty, foot, and tmux with `set-clipboard on`) and, on a local session, through `pbcopy`,
`wl-copy`, `xclip`, `xsel` or `clip.exe` as well. Pipes, CI, `--plain` and `--hide-progress`
get plain lines in the Python client's format.

## What it is

- **Compatible.** SPAKE2, NaCl secretbox phases, the transit protocol (direct TCP + relay), and the
  file-transfer protocol, byte-for-byte. Known-answer vectors at every layer are generated from the
  Python implementation. A docker suite sends text, files and directories between every pair of
  wormhole-rs, Python and wormhole-william, both directly and via the relay, on every push.
- **Safe.** No `unsafe`, RustCrypto primitives for the protocol (TLS, for `wss://` servers and
  `update`, is rustls), and every peer- or server-controlled length,
  path and string is bounded or validated: zip-slip, zip bombs, terminal escapes, clobbering. The
  receiver writes to a temp name and only renames once the sha256 is verified.
- **Small and fast.** One static binary of about 3.5 MiB. Transit moves around 120 MiB/s on
  loopback.
- **Dilation** (the durable, multiplexed, reconnecting connection) is implemented as a library
  layer and tested against Python's `dilate()`. It is not yet used by any CLI command.

Python flags work as-is (`--code`, `--code-length`, `--verify`, `--accept-file`, `-o`,
`--only-text`, `--allocate`, `-0`, `--no-listen`, `--qr/--no-qr`, `--tor`, `--launch-tor`,
`--tor-control-port`), so scripts carry over.

One difference ([Tor](#tor) has a few more): `receive --verify` asks you to confirm the full verifier, as `send --verify`
does, before it shows a text, offers a file or sends your addresses (`--accept-file` does not
skip this). Python only prints it. Scripts that use it must answer `yes` on stdin.

## Tor

```sh
wormhole-rs send --tor file.zip       # use a Tor that is already running (tor, or Tor Browser)
wormhole-rs receive --tor             # the other side may use --tor or not
wormhole-rs send --launch-tor file.zip   # start a private Tor just for this transfer (needs `tor`)
wormhole-rs send --tor-control-port=tcp:127.0.0.1:9251 file.zip
```

`send`, `receive` and both `ssh` commands take these options. `--tor` asks the usual control
ports (`/var/run/tor/control`, then 9051 and 9151 on 127.0.0.1) where Tor's SOCKS port is, and
otherwise tries SOCKS on 9050, then 9150. `--launch-tor` runs the `tor` on your PATH with its
own temporary files, ignoring your torrc, and stops it afterwards. Expect it to take up to a
minute to start. It is not available on Windows, where `--tor` works with a running Tor.

**If Tor cannot be used, the command fails: wormhole-rs never falls back to connecting without
Tor.** This covers the connections wormhole-rs makes itself, not files on network drives (see
below). With any of these options:

- The mailbox and all file data go through Tor, and Tor looks up the host names. Nothing
  listens for connections, and your addresses are not sent to the other side.
- Data goes through the relay, or through Tor to the other side's public address if it offers
  one. Private and local addresses it offers are ignored.
- The background check for a new version does not run. (`wormhole-rs update` has no Tor option
  and always connects directly.)
- Each run uses its own Tor circuits, separate from your other applications' (unless your
  Tor's SOCKS port turns off `IsolateSOCKSAuth` or prefers no authentication).

**What Tor hides:** your IP address, from the servers and from the other side; and which
servers you use, from your own network, which sees only that you use Tor.

**What it does not hide:**

- The default mailbox connection is `ws://`, without TLS. The Tor exit relay and the mailbox
  server see that you use magic-wormhole, the nameplate (the number in the code), and when and
  how much you send. They do not see the rest of the code. Texts, file names and files stay
  end-to-end encrypted, and a relay that changes the data makes the transfer fail.
- The other side, and the transit relay, see the size and timing of what you send. The other
  side also sees what it contains, including file names.
- Someone who can watch both ends of the connection may be able to match them by timing.
- If only one side uses Tor, only that side's address is hidden.
- **Files on network drives are not covered.** Your operating system opens the files and
  folders you use: what you send (and anything its symlinks lead to), where you save, SSH keys,
  and your home, cache and temporary folders. If one is on a network share or mount (such as
  `\\server\share`, a mapped drive, NFS or an automounted folder), the OS connects to that
  server directly, not through Tor, and Windows may offer it your credentials. Use local
  files if that matters.

Differences from Python: `--launch-tor` and `--tor-control-port` work without `--tor` (Python
then ignores them and connects without Tor), and a control port is an IP address, `localhost`
or a Unix socket, because looking up any other name would not go through Tor. Control ports
with a password are not supported; those with a cookie or no authentication are. `--tor` by
itself reads a cookie only from `/run/tor/control.authcookie` (Debian) or
`~/.tor/control_auth_cookie` (Tor's default, and Homebrew's), and never on Windows; otherwise it
moves on to the SOCKS ports. With `--tor-control-port` you are trusting that port: it may name a
cookie in any folder (on Windows, on any drive letter), as long as the file has one of those two
names, and a Unix socket at any path. The OS opens those paths too, so only name a port you
trust.

## Configuration

| Flag | Env | Default |
|---|---|---|
| `--relay-url` | `WORMHOLE_RELAY_URL` | `ws://relay.magic-wormhole.io:4000/v1` |
| `--transit-helper` | `WORMHOLE_TRANSIT_HELPER` | `tcp:transit.magic-wormhole.io:4001` |
| `--appid` | | `lothar.com/wormhole/text-or-file-xfer` |
| `--accept-file` | `WORMHOLE_ACCEPT_FILE` | off |
| `--qr` / `--no-qr` | `WORMHOLE_QR` | on (send) |
| `--tor`, `--launch-tor`, `--tor-control-port` | | off (see [Tor](#tor)) |
| `--plain` | | TUI on a terminal (`NO_COLOR` keeps the TUI, uncoloured) |
| | `WORMHOLE_NO_UPDATE_CHECK` | unset: check for a newer release at most once a day (set to `1` to turn off) |

## Installing

`install.sh` picks the archive for your OS and CPU (Linux x86_64/arm64/armv7, macOS
Intel/Apple silicon, native even from a Rosetta shell), refuses it unless its SHA-256 matches
the release's `checksums.txt`, and, if `cosign` is installed, also unless `checksums.txt`
carries a signature from this repository's release workflow for that exact tag. The binary
goes in `~/.local/bin` (`/usr/local/bin` as root) via write-then-rename, and the script tells
you if that directory is not on your PATH or another `wormhole-rs` comes first. It is POSIX
`sh` (dash, busybox ash, bash) and needs `curl` or `wget`, `tar`, and `sha256sum`, `shasum`
or `openssl`.

```sh
curl -fsSL https://raw.githubusercontent.com/jclement/wormhole-rs/main/install.sh | sh -s -- --version 0.2.0 --dir /usr/local/bin
# or download it, read it, then: sh install.sh --help
```

| Option | Env | Default |
|---|---|---|
| `--version X.Y.Z` | `WORMHOLE_RS_VERSION` | latest release |
| `--dir PATH` | `WORMHOLE_RS_INSTALL_DIR` | `~/.local/bin`, or `/usr/local/bin` as root |
| `--no-sudo` | `WORMHOLE_RS_NO_SUDO=1` | uses `sudo` only if the directory is not writable |

A copy installed this way updates itself with `wormhole-rs update`. Each release also carries
the `install.sh` it was published with.

## Updating

```sh
wormhole-rs update          # install the latest release in place
wormhole-rs update --check  # only say whether there is one
wormhole-rs update --force  # reinstall the current release (it never downgrades)
```

`update` asks GitHub for the latest release, downloads your platform's archive and
`checksums.txt` over HTTPS, refuses the archive unless its SHA-256 matches its line in
`checksums.txt`, and swaps the binary atomically (a failed update leaves the old one untouched).
If wormhole-rs came from **Homebrew** (`brew upgrade --cask jclement/tap/wormhole-rs`) or
**mise** (`mise upgrade github:jclement/wormhole-rs`), it prints that command and leaves the
install alone. In a container it refuses: pull a new image instead. Development builds
(`0.0.0-dev`) do not update.

On a terminal, a transfer may also check for a newer release in the background (at most once a
day, cached under `$XDG_CACHE_HOME/wormhole-rs/`, never delaying a transfer). If there is one,
the summary and `--version` show `v0.1.0 (v0.2.0 available — wormhole-rs update)`. It never runs
with `--plain`, in pipes, with any [Tor](#tor) option, or with `WORMHOLE_NO_UPDATE_CHECK=1`; the only thing sent is the
request, with `User-Agent: wormhole-rs/<version>`.

**Verifying a release yourself.** Releases are signed with cosign (keyless, from the release
workflow). `update` does not check that signature (see DESIGN.md decision 10); to check a
download by hand:

```sh
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/jclement/wormhole-rs/\.github/workflows/ci\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum --ignore-missing -c checksums.txt   # macOS: shasum -a 256 --ignore-missing -c checksums.txt
```

## Development

```sh
mise run setup        # toolchain (pinned Rust, zig, goreleaser) + crates
mise run dev -- send README.md
mise run check        # the gate: fmt check, clippy -D warnings, all tests
mise run test:interop # docker: rs <-> python <-> wormhole-william, direct + relay
cargo run --example tui_demo   # see the TUI without a peer
```

| Task | What it does |
|---|---|
| `setup` | Install the pinned toolchain and fetch crates (idempotent) |
| `dev` | `cargo run --` with your arguments |
| `build` | Release build |
| `test` | Unit, property, KAT and in-process integration tests; no network, no docker |
| `test:interop` | Cross-implementation matrix in docker (`interop/run.sh`; see its header for knobs) |
| `test:install` | `install.sh` against a fake local release (python3, no network) |
| `lint` / `fmt` | Read-only checks / format |
| `check` | lint + test |
| `snapshot` | GoReleaser dry run: every platform binary into `dist/` |
| `release` | Interactive tag-and-push; CI builds, signs and publishes |
| `dev:reset` | Remove build output and interop containers |

Tests that talk to a real Python implementation are `#[ignore]`d (they need `uv`); run them with
`cargo test --test <core|transit|dilation>_interop_python -- --ignored` (see each file's header).

Releases: pushing a `vX.Y.Z` tag runs `.github/workflows/ci.yml` → GoReleaser on a macOS runner:
static Linux (x86_64, arm64, armv7), macOS (x86_64, arm64) and Windows (x86_64) binaries,
cosign-signed checksums, `install.sh`, and a cask in `jclement/homebrew-tap`.

Architecture, wire-protocol notes and decisions: [DESIGN.md](DESIGN.md).

## License

MIT, (C) 2026 Jeff Clement
