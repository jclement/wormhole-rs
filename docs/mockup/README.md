# btop-style TUI mockup: review dumps

Frames from `examples/tui_mockup` (fake data, no network): the design review for the
send/receive TUI, which now ships it (`src/ui/tui/view.rs`; the real screens differ in detail,
see `tests/golden/`). One frame per scene, at the moment the scene says the most, at 100 and
60 columns.

- `<scene>-<width>.txt`: plain text (no colour), good for diffs.
- `<scene>-<width>.ansi`: truecolor; `cat` it in a terminal to see the colours.
- `heights.txt`: rows each scene needs: the inline viewport's height.

Regenerate after changing the design:

```sh
cargo run --example tui_mockup -- --dump-all docs/mockup
```

See it animated: `cargo run --example tui_mockup` (←/→ or 1–9 switch scenes, `q` quits;
`--depth 16|256|mono` previews the colour fallbacks, as does `NO_COLOR=1`).

| scene | shows | rows @100 | rows @60 | today |
|---|---|---|---|---|
| send-waiting | code slab + QR are the hero; copy hints in the bottom border | 18 | 11 (no QR) | 22 with `--qr`, 15 without |
| connecting | receiver joined; direct hints racing the relay | 9 | 9 | 15 |
| send-transfer | stage line, braille throughput graph, link panel, gradient gauge | 9 | 9 | 15 |
| receive-offer | the offer as an inline card, `y`/`n` | 8 | 8 | panel suspended for a one-line prompt |
| receive-transfer | a folder through the relay | 9 | 9 | 15 |
| done | the card left in scrollback, with a one-row sparkline | 5 | 6 | 3 |
| error | key confirmation failed, red card | 6 | 7 | 4 |
| narrow | send-transfer forced to 60 columns | 9 | 9 | 15 |
| no-color | send-transfer with `NO_COLOR` | 9 | 9 | 15 |
