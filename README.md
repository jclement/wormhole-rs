# wormhole-rs

Get things from one computer to another, safely. A small, fast, from-scratch Rust implementation
of [magic-wormhole](https://github.com/magic-wormhole/magic-wormhole), wire-compatible with the
Python `wormhole`, wormhole-william (Go), and the apps built on them. It uses the same public
servers by default, so the person on the other end can use any of them.

```sh
brew install jclement/tap/wormhole-rs     # once released; or grab a binary from Releases
```

```sh
wormhole-rs send holiday-photos.zip       # prints a code like 7-crossover-clockwork (+ a QR code)
wormhole-rs receive 7-crossover-clockwork # on the other computer: any magic-wormhole client works

wormhole-rs send --text "the wifi password is…"
wormhole-rs send ~/projects/thing/        # directories travel as a zip and unpack on arrival
wormhole-rs receive                       # prompts for the code, with tab completion
wormhole-rs ssh invite                    # / ssh accept <code>: install an SSH key on a friend's box
```

On a terminal you get an inline TUI: the code (and a QR code the mobile apps can scan), a stage
line from mailbox → peer → transit (direct ⚡ or relay ↻) → transfer → verified, a progress gauge
with throughput and ETA, and a summary that stays in your scrollback. While the code waits for
the receiver, press `c` to copy the code or `y` to copy the whole `wormhole receive …` command,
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
- **Safe.** No `unsafe`, RustCrypto primitives only, and every peer- or server-controlled length,
  path and string is bounded or validated: zip-slip, zip bombs, terminal escapes, clobbering. The
  receiver writes to a temp name and only renames once the sha256 is verified.
- **Small and fast.** One static binary of about 2.5 MiB. Transit moves around 120 MiB/s on
  loopback.
- **Dilation** (the durable, multiplexed, reconnecting connection) is implemented as a library
  layer and tested against Python's `dilate()`. It is not yet used by any CLI command.

Python flags work as-is (`--code`, `--code-length`, `--verify`, `--accept-file`, `-o`,
`--only-text`, `--allocate`, `-0`, `--no-listen`, `--qr/--no-qr`), so scripts carry over.

## Configuration

| Flag | Env | Default |
|---|---|---|
| `--relay-url` | `WORMHOLE_RELAY_URL` | `ws://relay.magic-wormhole.io:4000/v1` |
| `--transit-helper` | `WORMHOLE_TRANSIT_HELPER` | `tcp:transit.magic-wormhole.io:4001` |
| `--appid` | | `lothar.com/wormhole/text-or-file-xfer` |
| `--accept-file` | `WORMHOLE_ACCEPT_FILE` | off |
| `--qr` / `--no-qr` | `WORMHOLE_QR` | on (send) |
| `--plain` | | TUI on a terminal (`NO_COLOR` keeps the TUI, uncoloured) |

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
| `lint` / `fmt` | Read-only checks / format |
| `check` | lint + test |
| `snapshot` | GoReleaser dry run: every platform binary into `dist/` |
| `release` | Interactive tag-and-push; CI builds, signs and publishes |
| `dev:reset` | Remove build output and interop containers |

Tests that talk to a real Python implementation are `#[ignore]`d (they need `uv`); run them with
`cargo test --test <core|transit|dilation>_interop_python -- --ignored` (see each file's header).

Releases: pushing a `vX.Y.Z` tag runs `.github/workflows/ci.yml` → GoReleaser on a macOS runner:
static Linux (x86_64, arm64, armv7), macOS (x86_64, arm64) and Windows (x86_64) binaries,
cosign-signed checksums, and a cask in `jclement/homebrew-tap`.

Architecture, wire-protocol notes and decisions: [DESIGN.md](DESIGN.md).

## License

MIT, (C) 2026 Jeff Clement
