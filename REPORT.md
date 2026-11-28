# wip/transit — report

Branch `wip/transit`: 4 commits (`44848ca`, `c340807`, `014a0b7`, `e8a9ca8`) plus merge `b830ef6` of `main` at `54ebb63`.
Gate: `heavy mise run check` **passes** (tail at the end).

## What was built

| File | Contents |
|---|---|
| `src/transit/mod.rs` | `TransitRole`, `TransitKey` (Debug output redacted, HKDF sub-keys), `TransitConfig`, `ConnectionPath`/`PathKind`, `TransitError`, re-exports |
| `src/transit/hints.rs` | `TransitMessage` serde (lenient decode, Python-exact encode), `DirectHint`/`RelayHint`/`Hint`, `parse_tcp_hint_string` (`tcp:host:port[:priority=F]`, `[v6]`), `local_addresses` (OS interface list via `if-addrs`) |
| `src/transit/handshake.rs` | relay/sender/receiver handshake builders, `GO`/`NEVERMIND`/`RELAY_OK`, `ExactMatch` + `expect_exact` (byte-exact, never reads past the message, fails at the first wrong byte), `negotiate` |
| `src/transit/records.rs` | `RecordPipe`, `RecordReader`, `RecordWriter`: secretbox records, sequential BE nonces, checks before allocating, in-place encrypt/decrypt, reused write buffer |
| `src/transit/connect.rs` (new file) | `Transit`: dual-stack listener, hint planning, the race (JoinSet-owned tasks), sender go/receiver wait-for-go, timeouts |
| `src/testing/relay.rs` | `TestRelay`: in-process transit relay matching upstream (sided + legacy requests, `bad handshake`/`impatient`, redundant drop, no half-close), `pairs()` counter |
| `tests/transit_connect.rs` | loopback integration tests (10) |
| `tests/transit_records.rs` | tampering via the public API (6) |
| `tests/transit_interop_python.rs` | `#[ignore]`d interop against real Python + real transit relay (4) |
| `tests/vectors/transit_vectors.py` → `transit.json` | KAT generator (magic-wormhole 0.25.0) |
| `tests/vectors/transit_interop.py` | Python driver for the interop test |
| `DESIGN.md` | transit section rewritten from upstream source; key decision 6 (deps) |

Files outside my ownership that I touched: **`Cargo.toml`/`Cargo.lock`** (added `socket2 = "0.6"`, already in the tree via tokio; `if-addrs = "0.15"`, the one new crate), **`DESIGN.md`** (merged cleanly with main's changes). My earlier `src/lib.rs` clippy hand-fix was superseded: the merge conflict was resolved by taking main's `src/lib.rs` verbatim, so it is identical to `main`.

## Public API (what `transfer` calls)

```rust
let transit = Transit::new(TransitRole::Sender, TransitConfig::default()).await?; // binds the listener
send_json({"transit": transit.message()})                           // TransitMessage: Serialize/Deserialize
let peer: TransitMessage = serde_json::from_value(their["transit"].clone())?;
let key = TransitKey::from_slice(&wormhole.derive_key(&format!("{APPID}/transit-key"), 32))?;
let mut pipe = transit.connect(&key, &peer).await?;                 // -> RecordPipe
pipe.path().description   // "->tcp:h:p" | "->relay:tcp:h:p" | "<-ip:port", for "Sending (...).."
pipe.path().kind          // PathKind::Direct | PathKind::Relay;  .remote: Option<SocketAddr>; .inbound
pipe.send_record(&[u8]).await?;  pipe.receive_record().await? -> Vec<u8>
let (reader, writer, path) = pipe.into_split();   // stream file data from one task, read the ack in another
writer.close().await?  /  pipe.close().await?
```

`TransitConfig { relays, allow_direct, allow_relay, advertise_addresses, relay_delay, handshake_timeout, connect_timeout }`;
`.with_relay("tcp:host:port")` for `--transit-helper`. `allow_direct: false` = relay-only (no listener, no addresses advertised).
`MAX_RECORD_LEN` (16 MiB − 40) is the largest record we send or accept. `receive_record` returns `TransitError::Closed` on a clean EOF between records, `Truncated` on EOF inside one.

## Tests

| What | How | Status |
|---|---|---|
| Handshake, relay line, record frames byte-exact vs Python | KATs from `transit_vectors.py` (both directions, 4 records, nonces 0–3) | ✅ |
| `tcp:` relay string parsing vs Python | KATs (10 inputs incl. invalid) + our stricter rejections | ✅ |
| Hint JSON encode = Python `encode_hint`; lenient decode | KAT + malformed corpus (bad types, ports, unknown types, Tor, empty relay) | ✅ |
| Address policy | pure-function test; **real-host test: if a non-loopback IPv4 interface exists, a non-loopback hint is offered** (orchestrator's request) | ✅ |
| Matcher / relay-line parser / hint parser / message decoder never panic | proptest | ✅ |
| Record framing round-trips; garbage never decrypts or panics | proptest over a duplex | ✅ |
| Skipped/replayed/reordered/dropped nonces, flipped ciphertext bit, wrong direction key, bad lengths (huge/tiny/truncated) | unit + `tests/transit_records.rs` | ✅ |
| Test relay: pairing, piping, partner close, same side never pairs, impatient, bad handshake, legacy form, redundant drop | unit tests over TCP | ✅ |
| Direct only / relay only / both (direct wins, relay never paired) / relay takes over when direct hints blackhole (TEST-NET) | `tests/transit_connect.rs` over loopback | ✅ |
| Wrong key on one side | both sides give up within the 2 s test timeout; error says "different transit key"; relay never pairs | ✅ |
| Peer closes mid-stream | clean `Closed` after the last record; sender's writes to a dropped receiver fail within 10 s rather than hanging | ✅ |
| Listener and losing attempts gone after connect | connecting to the old listening port is refused | ✅ |
| 64 MiB transfer, direct and relayed, sha256 compared | in `mise run test` (debug: ~4 MiB/s, ~16 s). **Release: 119.0 MiB/s direct, 118.6 MiB/s relayed** (`cargo test --release --test transit_connect large -- --nocapture`) | ✅ |
| **Interop with Python** | `cargo test --test transit_interop_python -- --ignored --nocapture`: Rust sender↔Python receiver and Rust receiver↔Python sender, direct and through a real `magic-wormhole-transit-relay` (`uvx … twistd -n transitrelay --port=tcp:P:interface=127.0.0.1`); records "hello", empty, 1 MB echoed back reversed, then bye/done | ✅ 4/4 passed (output: `Receiver rs <-127.0.0.1:49522 <-> py "->tcp:127.0.0.1:49521"`, `Sender rs ->relay:tcp:127.0.0.1:49543 <-> py "->relay:tcp:127.0.0.1:49543"`, …) |

**Not tested:** real IPv6 connections between peers (the dual-stack listener is tested to accept IPv4; no v6 end-to-end test); wormhole-william interop (none set up here; that belongs to the docker harness); "no leaked tasks" is ensured by structure (all tasks live in a `JoinSet` dropped on return) and checked only indirectly (listener closed); the accept-error backoff path; a stream truncated mid-record over a *real socket* (covered over in-memory streams only).

## Decisions and why

- **Address discovery via `if-addrs`**, never an external command. This is what the orchestrator asked for, and it fixes the slim-container problem the harness found in Python.
- **Listen dual-stack and advertise routable IPv6.** Upstream is IPv4-only, both in listening and in what it advertises. Python peers dial IPv6 hints fine (`TCP6ClientEndpoint`). We skip link-local v6, because a hint cannot carry a scope id. IPv4 link-local (169.254/16) is kept, as upstream does.
- **Receive cap of 16 MiB per frame.** Python has no limit and sends 16 KiB records. The cap is checked before any allocation.
- **Losers are closed rather than sent `nevermind\n`.** Upstream's docs say receivers must not depend on it. The receiver does treat `nevermind` as failure.
- **No early exit on wrong key; we wait out the timeout, as upstream does.** The wrong-key evidence goes into the timeout error message. Failing fast on one mismatched handshake would let any stray connection to our port kill the transfer.
- **Peer-driven dials are capped** at 32 direct and 8 relay addresses. Peer hostnames must be printable ASCII of at most 253 characters, and ports must be 1–65535 (Python accepts any int).
- **Relay hints from both sides are merged and de-duplicated by host:port.** This matches upstream's set union. Only `direct-tcp-v1` routes inside a `relay-v1` are kept.
- **The TCP connect itself is also bounded by `handshake_timeout`.** In upstream only the overall 120 s bounds it. The effect is that failures surface as `NoConnection` instead of hanging until the end.
- **Record halves are boxed `dyn AsyncRead`/`AsyncWrite`.** That lets one `RecordPipe` type run over TCP and over in-memory test pipes, at the cost of one vtable call per read or write. It made no measurable difference.

## Upstream surprises

- The transit `side` is **8 random bytes / 16 hex characters**; the relay rejects anything else.
- Python's direct hints are **IPv4 only**, scraped from `ifconfig`/`ip addr`; its listener is IPv4 only.
- The relay delay **stacks per relay priority tier**: +2 s per lower tier.
- Both sides dial their *own* relay as well as the peer's.
- The relay's `MAX_WAIT_TIME`, `MAXLENGTH` and `MAXTIME` are all marked "TODO: unused". A lonely relay connection waits forever, so our handshake timeout is what bounds it.
- Records are tag-then-ciphertext (NaCl layout). The length prefix counts nonce+tag+ciphertext.
- `docs/transit.rst` still describes the side-less `please relay %s\n` line; the code sends `for side`.

## Open issues

- `mise run test` takes ~16 s for the two 64 MiB debug-mode transfers. Options: a `[profile.test]` opt-level bump in `Cargo.toml`, or shrinking the in-suite transfer and keeping 64 MiB under `--release`. The orchestrator's call; I didn't touch the profile.
- `Cargo.toml` still warns about unused dependencies (`anyhow`, `clap`, `ratatui`, `spake2`, `tokio-tungstenite`, `zip`); they are pre-existing and will go away as other layers land.
- The transfer layer should choose a record size. Python uses 16 KiB; 256 KiB measured fine against Python here. I don't know wormhole-william's receive limit; check it before going above 16 KiB toward it.
- Tor hints are parsed and ignored (DESIGN "Known limitations" already says so).

## Final `heavy mise run check` (exit 0, after merging main) — tail

```
[test] test result: ok. 48 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.19s
[test] test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 12.78s
[test] test result: ok. 0 passed; 0 failed; 4 ignored; 0 measured; 0 filtered out; finished in 0.00s
[test] test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
[test] test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
[test] 
[test] Finished in 15.22s
Finished in 15.23s
```
(lib 48; transit_connect 10; transit_interop_python 4 ignored; transit_records 6; one more 6-test target arrived with main. Lint is clean apart from the pre-existing unused-dependency warnings.)
