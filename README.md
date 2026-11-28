# wormhole-rs

A small, safe, fast [magic-wormhole](https://github.com/magic-wormhole/magic-wormhole) client in
Rust. Wire-compatible with the Python `wormhole`, wormhole-william, and the mobile apps, using the
same public servers by default.

> **Status: under construction.** See DESIGN.md for the plan and what works.

```sh
brew install jclement/tap/wormhole-rs     # once released

wormhole-rs send photo.jpg                # prints a code like 7-crossover-clockwork
wormhole-rs receive 7-crossover-clockwork
wormhole-rs send --text "hello"
wormhole-rs ssh invite / wormhole-rs ssh accept <code>
```

## Development

```sh
mise run setup        # toolchain + deps
mise run dev -- send README.md
mise run check        # the gate: fmt check, clippy, tests
mise run test:interop # docker: rs <-> python <-> wormhole-william
```

| Task | What it does |
|---|---|
| `setup` | Install the pinned toolchain and fetch crates (idempotent) |
| `dev` | `cargo run --` with your arguments |
| `build` | Release build |
| `test` | Unit + in-process integration tests, no network |
| `test:interop` | Cross-implementation tests in docker |
| `lint` / `fmt` | Read-only checks / format |
| `check` | lint + test |
| `snapshot` | GoReleaser dry run for every platform |
| `release` | Interactive tag-and-push; CI builds and publishes |
| `dev:reset` | Remove build output and interop containers |

## Configuration

| Flag | Env | Default |
|---|---|---|
| `--relay-url` | `WORMHOLE_RELAY_URL` | `ws://relay.magic-wormhole.io:4000/v1` |
| `--transit-helper` | `WORMHOLE_TRANSIT_HELPER` | `tcp:transit.magic-wormhole.io:4001` |

## License

MIT, (C) 2026 Jeff Clement
