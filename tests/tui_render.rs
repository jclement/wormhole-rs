//! Golden snapshots of the TUI: every stage of a send and a receive, the cards, and the QR,
//! rendered at 30, 40, 60, 80 and 120 columns (60 is the stacked layout; 120 shows the
//! 100-column cap) into a ratatui buffer at each screen's own height, and compared with the
//! text files under `tests/golden/`.
//!
//! After an intended change to the look, regenerate and review the diff:
//!
//! ```sh
//! UPDATE_GOLDEN=1 cargo test --test tui_render
//! git diff tests/golden
//! ```
//!
//! Goldens hold text only. Colour is covered separately: every scenario is also rendered with
//! `NO_COLOR`'s palette and must produce the same text with no colour in any cell, and at 16
//! and 256 colours with only colours those terminals have.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ratatui::buffer::{Buffer, CellWidth};
use ratatui::layout::Rect;
use ratatui::style::Color;
use ratatui::widgets::Widget;
use wormhole::ui::tui::widgets::{ColorDepth, Glyphs};
use wormhole::ui::tui::{
    COPIED_FLASH, CopyTarget, LiveView, Role, SummaryView, TuiOptions, TuiState, live_height,
    live_layout,
};
use wormhole::ui::{Direction, Event, OfferKind, TransitPath};

const WIDTHS: [u16; 5] = [30, 40, 60, 80, 120];
const CODE: &str = "7-crossover-clockwork";
const VERIFIER: &str = "a3f0c1d2e4b5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f";
const SHA256: &str = "3f2a9c1d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5e4b07a12";
const MIB: u64 = 1024 * 1024;

// ---- Scenario scripts ----

/// A script: options plus events at offsets (milliseconds) from the start of the run. The
/// state is rendered at the offset of the last event plus `render_at_ms`.
struct Scenario {
    name: &'static str,
    opts: TuiOptions,
    events: Vec<(u64, Event)>,
    render_after_ms: u64,
}

fn opts(role: Role) -> TuiOptions {
    TuiOptions {
        depth: ColorDepth::TrueColor,
        glyphs: Glyphs::WIDE,
        ..TuiOptions::new(role)
    }
}

fn mailbox() -> Event {
    Event::ConnectingMailbox {
        url: "ws://relay.magic-wormhole.io:4000/v1".into(),
    }
}

fn key() -> Event {
    Event::KeyEstablished {
        verifier: VERIFIER.into(),
    }
}

fn file_offer(direction: Direction) -> Event {
    Event::Offer {
        direction,
        kind: OfferKind::File {
            name: "report.pdf".into(),
            size: 12 * MIB,
        },
    }
}

fn direct() -> Event {
    let peer: SocketAddr = "192.168.1.20:52144".parse().expect("literal address");
    Event::TransitConnected {
        path: TransitPath::Direct { peer },
        description: "<-192.168.1.20:52144".into(),
    }
}

fn relay() -> Event {
    Event::TransitConnected {
        path: TransitPath::Relay {
            relay: "transit.magic-wormhole.io:4001".into(),
        },
        description: "->relay:tcp:transit.magic-wormhole.io:4001".into(),
    }
}

/// Progress at 1 MiB per 100 ms (10 MiB/s) up to `done`, so the smoothed speed is settled.
fn progress_until(start_ms: u64, done: u64, total: u64) -> Vec<(u64, Event)> {
    (1..=done / MIB)
        .map(|step| {
            (
                start_ms + step * 100,
                Event::Progress {
                    done: step * MIB,
                    total,
                },
            )
        })
        .collect()
}

fn send_prefix() -> Vec<(u64, Event)> {
    vec![(0, mailbox()), (300, Event::Code(CODE.into()))]
}

fn send_transferring(transit: Event) -> Vec<(u64, Event)> {
    let mut events = send_prefix();
    events.extend([
        (4_000, key()),
        (4_100, file_offer(Direction::Sending)),
        (4_600, transit),
    ]);
    events.extend(progress_until(4_600, 5 * MIB, 12 * MIB));
    events
}

fn scenarios() -> Vec<Scenario> {
    let send = opts(Role::Send);
    let receive = opts(Role::Receive);
    let mut all = vec![
        Scenario {
            name: "send_1_connecting",
            opts: send.clone(),
            events: vec![(0, mailbox())],
            render_after_ms: 120,
        },
        Scenario {
            name: "send_2_code",
            opts: send.clone(),
            events: [
                send_prefix(),
                vec![(400, Event::Motd("Welcome! Be nice.".into()))],
            ]
            .concat(),
            render_after_ms: 2_000,
        },
        Scenario {
            name: "send_3_key_verify",
            opts: TuiOptions {
                verify: true,
                ..send.clone()
            },
            events: [send_prefix(), vec![(4_000, key())]].concat(),
            render_after_ms: 100,
        },
        Scenario {
            name: "send_4_awaiting_accept",
            opts: send.clone(),
            events: [
                send_prefix(),
                vec![(4_000, key()), (4_100, file_offer(Direction::Sending))],
            ]
            .concat(),
            render_after_ms: 300,
        },
        Scenario {
            name: "send_5_direct",
            opts: send.clone(),
            events: send_transferring(direct()),
            render_after_ms: 50,
        },
        Scenario {
            name: "send_6_verifying",
            opts: send.clone(),
            events: [
                send_prefix(),
                vec![(4_000, key()), (4_100, file_offer(Direction::Sending))],
            ]
            .concat()
            .into_iter()
            .chain([(4_600, direct())])
            .chain(progress_until(4_600, 12 * MIB, 12 * MIB))
            .collect(),
            render_after_ms: 40,
        },
        Scenario {
            name: "send_7_done",
            opts: send.clone(),
            events: send_transferring(direct())
                .into_iter()
                .chain(
                    progress_until(4_600, 12 * MIB, 12 * MIB)
                        .into_iter()
                        .skip(5),
                )
                .chain([(
                    5_900,
                    Event::Done {
                        saved_to: None,
                        sha256: Some(SHA256.into()),
                    },
                )])
                .collect(),
            render_after_ms: 0,
        },
        Scenario {
            name: "send_8_failed",
            opts: send.clone(),
            events: [
                send_prefix(),
                vec![
                    (4_000, key()),
                    (4_100, file_offer(Direction::Sending)),
                    (
                        9_000,
                        Event::Failed("The receiver rejected the file.".into()),
                    ),
                ],
            ]
            .concat(),
            render_after_ms: 0,
        },
        Scenario {
            name: "send_9_text_done",
            opts: send.clone(),
            events: [
                send_prefix(),
                vec![
                    (4_000, key()),
                    (
                        4_050,
                        Event::Offer {
                            direction: Direction::Sending,
                            kind: OfferKind::Text { length: 42 },
                        },
                    ),
                    (
                        4_300,
                        Event::Done {
                            saved_to: None,
                            sha256: None,
                        },
                    ),
                ],
            ]
            .concat(),
            render_after_ms: 0,
        },
        Scenario {
            name: "receive_1_waiting",
            opts: receive.clone(),
            events: vec![(0, mailbox()), (200, Event::Code(CODE.into()))],
            render_after_ms: 900,
        },
        Scenario {
            name: "receive_2_relay_directory",
            opts: receive.clone(),
            events: receive_directory(),
            render_after_ms: 60,
        },
        Scenario {
            name: "send_tor_relay",
            opts: send.clone(),
            events: send_transferring(tor(true)),
            render_after_ms: 60,
        },
        Scenario {
            name: "send_tor_peer",
            opts: send.clone(),
            events: send_transferring(tor(false)),
            render_after_ms: 60,
        },
        Scenario {
            name: "send_tor_done",
            opts: send.clone(),
            events: send_transferring(tor(true))
                .into_iter()
                .chain([(
                    9_000,
                    Event::Done {
                        saved_to: None,
                        sha256: Some(SHA256.into()),
                    },
                )])
                .collect(),
            render_after_ms: 0,
        },
        Scenario {
            name: "receive_3_done",
            opts: receive.clone(),
            events: receive_directory()
                .into_iter()
                .chain([(
                    9_000,
                    Event::Done {
                        saved_to: Some(PathBuf::from("/home/alice/Downloads/holiday-photos")),
                        sha256: Some(SHA256.into()),
                    },
                )])
                .collect(),
            render_after_ms: 0,
        },
    ];
    all.push(Scenario {
        name: "send_qr",
        opts: TuiOptions {
            qr: true,
            ..send.clone()
        },
        events: send_prefix(),
        render_after_ms: 1_000,
    });
    all.push(Scenario {
        name: "send_zero_mode",
        opts: TuiOptions {
            qr: true,
            zero_mode: true,
            ..send.clone()
        },
        events: vec![(0, mailbox()), (300, Event::Code("0-".into()))],
        render_after_ms: 500,
    });
    all.push(Scenario {
        name: "receive_allocate",
        opts: TuiOptions {
            allocate: true,
            ..receive.clone()
        },
        events: vec![(0, mailbox()), (300, Event::Code(CODE.into()))],
        render_after_ms: 500,
    });
    all.push(Scenario {
        name: "receive_wrong_code",
        opts: receive.clone(),
        events: vec![
            (0, mailbox()),
            (200, Event::Code("7-crossover-clockwerk".into())),
            (
                2_500,
                Event::Failed(
                    "ERROR:  Key confirmation failed. Either you or your correspondent\n\
                     typed the code wrong, or a would-be man-in-the-middle attacker guessed\n\
                     incorrectly. Try sending the file again."
                        .into(),
                ),
            ),
        ],
        render_after_ms: 0,
    });
    all
}

fn tor(via_relay: bool) -> Event {
    let (prefix, host) = match via_relay {
        true => ("tor->relay:", "transit.magic-wormhole.io:4001"),
        false => ("tor->", "203.0.113.7:40000"),
    };
    Event::TransitConnected {
        path: TransitPath::Tor {
            via_relay,
            address: format!("tcp:{host}"),
        },
        description: format!("{prefix}tcp:{host}"),
    }
}

fn receive_directory() -> Vec<(u64, Event)> {
    let offer = Event::Offer {
        direction: Direction::Receiving,
        kind: OfferKind::Directory {
            name: "holiday-photos".into(),
            zip_size: 20 * MIB,
            total_bytes: 24 * MIB,
            file_count: 37,
        },
    };
    let mut events = vec![
        (0, mailbox()),
        (200, Event::Code(CODE.into())),
        (900, key()),
        (1_000, offer),
    ];
    events.push((3_100, relay()));
    events.extend(progress_until(3_100, 7 * MIB, 20 * MIB));
    events
}

// ---- Rendering ----

fn build_state(scenario: &Scenario, base: Instant) -> (TuiState, Instant) {
    let mut state = TuiState::new(scenario.opts.clone(), base);
    let mut last = 0;
    for (at, event) in &scenario.events {
        state.apply(event.clone(), base + Duration::from_millis(*at));
        last = *at;
    }
    (
        state,
        base + Duration::from_millis(last + scenario.render_after_ms),
    )
}

fn render(scenario: &Scenario, width: u16, color: bool) -> Buffer {
    render_at_depth(scenario, width, depth(color))
}

fn depth(color: bool) -> ColorDepth {
    if color {
        ColorDepth::TrueColor
    } else {
        ColorDepth::Mono
    }
}

/// The scenario's last state at `width` columns and its screen's own height.
fn render_at_depth(scenario: &Scenario, width: u16, depth: ColorDepth) -> Buffer {
    let base = Instant::now();
    let (mut state, now) = build_state(scenario, base);
    state.opts.depth = depth;
    let height = live_height(&state, width);
    render_with(&state, now, Rect::new(0, 0, width, height))
}

fn render_state(state: &TuiState, now: Instant, area: Rect, color: bool) -> Buffer {
    let mut state = state.clone();
    state.opts.depth = depth(color);
    render_with(&state, now, area)
}

fn render_with(state: &TuiState, now: Instant, area: Rect) -> Buffer {
    let mut buf = Buffer::empty(area);
    if state.is_finished() {
        SummaryView { state, now }.render(area, &mut buf);
    } else {
        LiveView { state, now }.render(area, &mut buf);
    }
    buf
}

/// The buffer as text: one line per row, trailing spaces and trailing blank rows dropped. Wide
/// glyphs (⚡) occupy two cells; the cell they cover is skipped, as a terminal would.
fn buffer_text(buf: &Buffer) -> String {
    let width = usize::from(buf.area.width);
    let mut rows: Vec<String> = buf
        .content
        .chunks(width)
        .map(|cells| {
            let mut row = String::new();
            let mut skip = 0usize;
            for cell in cells {
                if skip > 0 {
                    skip -= 1;
                    continue;
                }
                row.push_str(cell.symbol());
                skip = usize::from(cell.cell_width()).saturating_sub(1);
            }
            row.trim_end().to_string()
        })
        .collect();
    while rows.last().is_some_and(String::is_empty) {
        rows.pop();
    }
    rows.join("\n") + "\n"
}

fn check_golden(name: &str, actual: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(format!("{name}.txt"));
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(path.parent().expect("golden dir")).expect("create golden dir");
        std::fs::write(&path, actual).expect("write golden");
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "reading {}: {err} (run with UPDATE_GOLDEN=1 to create it)",
            path.display()
        )
    });
    assert!(
        expected == actual,
        "golden {name} differs (UPDATE_GOLDEN=1 to accept)\n--- expected\n{expected}--- actual\n{actual}"
    );
}

// ---- Tests ----

#[test]
fn every_stage_matches_its_golden_at_every_width() {
    for scenario in scenarios() {
        for width in WIDTHS {
            let text = buffer_text(&render(&scenario, width, true));
            check_golden(&format!("{}_{width}", scenario.name), &text);
        }
    }
}

#[test]
fn no_color_theme_renders_the_same_text_without_any_colour() {
    for scenario in scenarios() {
        for width in WIDTHS {
            let colored = render(&scenario, width, true);
            let plain = render(&scenario, width, false);
            assert_eq!(
                buffer_text(&colored),
                buffer_text(&plain),
                "{} at {width}",
                scenario.name
            );
            for cell in &plain.content {
                assert!(
                    cell.fg == Color::Reset && cell.bg == Color::Reset,
                    "{} at {width}: coloured cell {cell:?}",
                    scenario.name
                );
            }
        }
    }
}

#[test]
fn colour_theme_actually_colours_the_code() {
    let scenario = scenarios()
        .into_iter()
        .find(|s| s.name == "send_2_code")
        .expect("scenario");
    let buf = render(&scenario, 80, true);
    let code_cell = buf.cell((5, 2)).expect("cell inside the code slab");
    assert_ne!(
        code_cell.bg,
        Color::Reset,
        "code slab should have a background colour"
    );
}

#[test]
fn nothing_is_drawn_outside_the_viewport_width() {
    // ratatui clips, but a row whose text overflowed would have lost its tail: check every
    // row of every live golden ends inside the border, i.e. the right border survives.
    for scenario in scenarios() {
        let buf = render(&scenario, 80, true);
        let text = buffer_text(&buf);
        if text.starts_with('╭') {
            for line in text.lines() {
                let last = line.chars().last().expect("non-empty row");
                assert!(
                    "╮│╯".contains(last),
                    "{}: row lost its border: {line:?}",
                    scenario.name
                );
            }
        }
    }
}

#[test]
fn control_characters_in_peer_names_are_not_written_to_the_terminal() {
    let scenario = Scenario {
        name: "hostile_name",
        opts: opts(Role::Receive),
        events: vec![
            (0, Event::Code(CODE.into())),
            (50, Event::Motd("hi\u{1b}[2J there".into())),
            (100, key()),
            (
                200,
                Event::Offer {
                    direction: Direction::Receiving,
                    kind: OfferKind::File {
                        name: "evil\u{1b}]0;pwned\u{7}.txt".into(),
                        size: 10,
                    },
                },
            ),
        ],
        render_after_ms: 0,
    };
    for width in WIDTHS {
        let text = buffer_text(&render(&scenario, width, true));
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "{text:?}"
        );
    }
    let text = buffer_text(&render(&scenario, 120, true));
    assert!(text.contains("evil�]0;pwned�.txt"), "{text}");
    let text = buffer_text(&render(&scenario, 80, true));
    assert!(
        text.contains("evil�]0;…ned�.txt"),
        "shortened in the middle at 80:\n{text}"
    );
    let mut before_offer = scenario;
    before_offer.events.truncate(2);
    let text = buffer_text(&render(&before_offer, 80, true));
    assert!(text.contains("Server says: hi�[2J there"), "{text}");
}

// ---- Copying: the hint, the flash, and what is clickable ----

fn scenario(name: &str) -> Scenario {
    scenarios()
        .into_iter()
        .find(|s| s.name == name)
        .expect("scenario")
}

/// The waiting-for-the-receiver state with copy keys available and mouse capture on, as the
/// event loop would have it on a real terminal.
fn waiting_with_keys(qr: bool) -> (TuiState, Instant) {
    let mut scenario = scenario(if qr { "send_qr" } else { "send_2_code" });
    scenario.opts.qr = qr;
    let (mut state, now) = build_state(&scenario, Instant::now());
    state.keys = true;
    state.mouse = true;
    (state, now)
}

#[test]
fn the_copy_hint_shows_while_waiting_when_keys_work() {
    for qr in [false, true] {
        let (state, now) = waiting_with_keys(qr);
        for width in WIDTHS {
            let area = Rect::new(0, 0, width, live_height(&state, width));
            let text = buffer_text(&render_state(&state, now, area, true));
            let name = if qr { "send_qr_keys" } else { "send_keys" };
            check_golden(&format!("{name}_{width}"), &text);
            assert_eq!(text, buffer_text(&render_state(&state, now, area, false)));
        }
    }
}

#[test]
fn copying_flashes_beside_what_was_copied_then_clears() {
    for (target, name) in [
        (CopyTarget::Code, "send_copied_code"),
        (CopyTarget::Command, "send_copied_command"),
    ] {
        let (mut state, now) = waiting_with_keys(false);
        state.copied = Some((target, now));
        for width in WIDTHS {
            let area = Rect::new(0, 0, width, live_height(&state, width));
            let text = buffer_text(&render_state(&state, now, area, true));
            check_golden(&format!("{name}_{width}"), &text);
            assert!(text.contains("copied ✓"), "{name} at {width}:\n{text}");
            let later = now + COPIED_FLASH;
            let text = buffer_text(&render_state(&state, later, area, true));
            assert!(!text.contains("copied"), "{name} at {width} still flashing");
        }
    }
}

#[test]
fn the_hint_is_not_shown_without_keys_or_once_the_peer_is_here() {
    let (mut state, now) = waiting_with_keys(false);
    state.keys = false;
    let area = Rect::new(0, 0, 80, live_height(&state, 80));
    assert!(!buffer_text(&render_state(&state, now, area, true)).contains("copy code"));
    let (mut state, now) = waiting_with_keys(false);
    state.apply(key(), now);
    assert!(!buffer_text(&render_state(&state, now, area, true)).contains("copy code"));
}

#[test]
fn the_clickable_regions_are_the_badge_and_the_command_rows() {
    let (state, _) = waiting_with_keys(false);
    // At 80 columns: the border, a row of air, then the three-row badge two columns in; air,
    // the label, then the command on one row.
    let layout = live_layout(&state, Rect::new(0, 5, 80, live_height(&state, 80)));
    let badge = layout.code.expect("badge");
    assert_eq!((badge.x, badge.y, badge.height), (3, 7, 3));
    assert_eq!(
        badge.width as usize,
        CODE.len() + 6,
        "the code and its padding"
    );
    let command = layout.command.expect("command");
    assert_eq!(
        (command.y, command.height),
        (12, 1),
        "one row at 80 columns"
    );
    assert_eq!(layout.hit(3, 7), Some(CopyTarget::Code));
    assert_eq!(layout.hit(badge.right() - 1, 9), Some(CopyTarget::Code));
    assert_eq!(
        layout.hit(badge.right(), 8),
        None,
        "just right of the badge"
    );
    assert_eq!(layout.hit(3, 6), None, "the air above it");
    assert_eq!(layout.hit(3, 11), None, "the label is not the command");
    assert_eq!(layout.hit(40, 12), Some(CopyTarget::Command));
    assert_eq!(layout.hit(3, 13), None, "the air under the command");

    // At 40 columns the command takes two rows; both are clickable.
    let layout = live_layout(&state, Rect::new(0, 0, 40, live_height(&state, 40)));
    let command = layout.command.expect("command");
    assert_eq!(command.height, 2);
    assert_eq!(layout.hit(4, command.y + 1), Some(CopyTarget::Command));

    // The receiver has nothing to copy, and once the peer is here nothing is clickable.
    let receiving = scenario("receive_1_waiting");
    let (state, _) = build_state(&receiving, Instant::now());
    let layout = live_layout(&state, Rect::new(0, 0, 80, 24));
    assert_eq!((layout.code, layout.command), (None, None));
    let (mut state, now) = waiting_with_keys(false);
    state.apply(key(), now);
    let layout = live_layout(&state, Rect::new(0, 0, 80, 24));
    assert_eq!((layout.code, layout.command), (None, None));
}

// ---- The QR ----

#[test]
fn the_qr_leaves_no_strip_of_paper_under_itself() {
    let qr = scenario("send_qr");
    for width in [80, 120] {
        let buf = render(&qr, width, true);
        let rows: Vec<&[ratatui::buffer::Cell]> = buf.content.chunks(usize::from(width)).collect();
        let paper = |row: &[ratatui::buffer::Cell]| row.iter().any(|c| c.bg == Color::Black);
        let last_paper = rows.iter().rposition(|row| paper(row)).expect("a QR");
        let edge = rows[last_paper + 1];
        let halves: Vec<_> = edge.iter().filter(|c| c.symbol() == "▀").collect();
        assert_eq!(
            halves.len(),
            31,
            "the quiet zone's last half row, all of it"
        );
        for cell in halves {
            assert_eq!(cell.bg, Color::Reset, "terminal background below the QR");
            assert_eq!(cell.fg, Color::White, "QR ink above");
        }
        assert!(
            rows[last_paper + 2..].iter().all(|row| !paper(row)),
            "no paper further down at {width}"
        );
    }
}

#[test]
fn the_qr_keeps_a_cell_from_the_border_and_a_usable_text_column_beside_it() {
    let text = buffer_text(&render(&scenario("send_qr"), 80, true));
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 18, "16 QR rows and the border:\n{text}");
    for line in &lines[1..17] {
        let before_border: String = line.chars().rev().skip(1).take(1).collect();
        assert_eq!(before_border, " ", "a cell right of the QR: {line:?}");
    }
    // 79 columns still leave the 42-cell text column; 78 do not.
    let narrower = buffer_text(&render(&scenario("send_qr"), 78, true));
    assert!(!narrower.contains('▀'), "no QR at 78:\n{narrower}");
}

// ---- Short terminals ----

#[test]
fn a_short_viewport_drops_air_before_content_and_the_qr_rather_than_clip_it() {
    let (state, now) = waiting_with_keys(false);
    let full_height = live_height(&state, 80);
    assert_eq!(full_height, 12, "nine rows, the MOTD and the border");
    let full = buffer_text(&render_state(
        &state,
        now,
        Rect::new(0, 0, 80, full_height),
        true,
    ));
    let content = |text: &str| -> Vec<String> {
        text.lines()
            .map(|l| l.trim_matches(|c| c == '│' || c == ' ').to_string())
            .filter(|l| !l.is_empty() && !l.starts_with('╭') && !l.starts_with('╰'))
            .collect()
    };
    // Twelve rows is the full budget; nine has room for the content only (seven rows, two of
    // them the badge's blank slab rows). One row less and the MOTD goes.
    for height in [12, 11, 10, 9] {
        let text = buffer_text(&render_state(
            &state,
            now,
            Rect::new(0, 0, 80, height),
            true,
        ));
        assert_eq!(content(&text), content(&full), "height {height}:\n{text}");
    }
    let tight = buffer_text(&render_state(&state, now, Rect::new(0, 0, 80, 9), true));
    check_golden("send_keys_80_tight", &tight);
    let tighter = buffer_text(&render_state(&state, now, Rect::new(0, 0, 80, 8), true));
    let mut expected = content(&full);
    assert!(
        expected
            .pop()
            .is_some_and(|motd| motd.starts_with("Server says"))
    );
    assert_eq!(content(&tighter), expected, "{tighter}");

    let (state, now) = waiting_with_keys(true);
    let roomy = buffer_text(&render_state(&state, now, Rect::new(0, 0, 80, 18), true));
    assert!(roomy.contains('▀'), "16 inner rows fit the QR:\n{roomy}");
    let short = buffer_text(&render_state(&state, now, Rect::new(0, 0, 80, 17), true));
    assert!(
        !short.contains('▀'),
        "15 rows cannot: no QR at all:\n{short}"
    );
    assert!(
        short.contains("wormhole receive 7-crossover-clockwork"),
        "{short}"
    );
}

// ---- Colour depths, glyphs and the relay palette ----

/// Every colour in `buf`, foreground and background.
fn colours(buf: &Buffer) -> Vec<Color> {
    buf.content
        .iter()
        .flat_map(|cell| [cell.fg, cell.bg])
        .collect()
}

#[test]
fn sixteen_colours_use_only_named_colours_and_256_never_truecolor() {
    for scenario in scenarios() {
        for width in [60, 80] {
            let buf = render_at_depth(&scenario, width, ColorDepth::Ansi16);
            for colour in colours(&buf) {
                assert!(
                    !matches!(colour, Color::Rgb(..) | Color::Indexed(_)),
                    "{} at {width}: {colour:?} in 16-colour mode",
                    scenario.name
                );
            }
            let buf = render_at_depth(&scenario, width, ColorDepth::Ansi256);
            for colour in colours(&buf) {
                assert!(
                    !matches!(colour, Color::Rgb(..)),
                    "{} at {width}: {colour:?} in 256-colour mode",
                    scenario.name
                );
            }
            // The text is the same at every depth: colour never carries words.
            assert_eq!(
                buffer_text(&render_at_depth(&scenario, width, ColorDepth::Ansi16)),
                buffer_text(&render(&scenario, width, true)),
                "{} at {width}",
                scenario.name
            );
        }
    }
}

#[test]
fn the_narrow_glyph_replaces_the_wide_one_everywhere_it_appears() {
    for name in ["send_5_direct", "send_7_done"] {
        let mut scenario = scenario(name);
        scenario.opts.glyphs = Glyphs::NARROW;
        for width in WIDTHS {
            let text = buffer_text(&render(&scenario, width, true));
            assert!(!text.contains('⚡'), "{name} at {width}:\n{text}");
            assert!(text.contains("↯ direct"), "{name} at {width}:\n{text}");
        }
    }
    // With the narrow glyph every cell is one column wide, so no row has a blank tail cell.
    let mut scenario = scenario("send_5_direct");
    scenario.opts.glyphs = Glyphs::NARROW;
    let buf = render(&scenario, 80, true);
    assert!(buf.content.iter().all(|cell| cell.symbol() != "⚡"));
}

#[test]
fn a_relay_transfer_draws_its_graph_and_gauge_in_amber() {
    let warm =
        |colour: Color| matches!(colour, Color::Rgb(r, _, b) if u16::from(r) > u16::from(b) + 64);
    let gauge_row = |buf: &Buffer| -> Vec<Color> {
        let width = usize::from(buf.area.width);
        let row = usize::from(buf.area.height) - 1;
        buf.content[row * width..(row + 1) * width]
            .iter()
            .filter(|cell| cell.symbol() == "█")
            .map(|cell| cell.fg)
            .collect()
    };
    let relay = render(&scenario("receive_2_relay_directory"), 80, true);
    let relay_fill = gauge_row(&relay);
    assert!(!relay_fill.is_empty(), "the relay gauge has filled cells");
    assert!(relay_fill.iter().copied().all(warm), "{relay_fill:?}");
    let direct = render(&scenario("send_5_direct"), 80, true);
    let direct_fill = gauge_row(&direct);
    assert!(!direct_fill.is_empty());
    assert!(!direct_fill.iter().copied().any(warm), "{direct_fill:?}");
}

#[test]
fn a_tor_transfer_says_tor_and_never_direct() {
    for (name, label) in [
        ("send_tor_relay", "tor → relay"),
        ("send_tor_peer", "tor → peer"),
        ("send_tor_done", "tor → relay"),
    ] {
        for width in [40, 60, 80, 120] {
            let golden = std::fs::read_to_string(format!("tests/golden/{name}_{width}.txt"))
                .expect("golden file");
            assert!(
                !golden.contains("direct") && !golden.contains('⚡'),
                "{golden}"
            );
            assert!(width < 80 || golden.contains(label), "{golden}");
        }
    }
}

// ---- Heights ----

#[test]
fn each_screen_has_its_own_height() {
    let height_of = |name: &str, width: u16| {
        let (state, _) = build_state(&scenario(name), Instant::now());
        live_height(&state, width)
    };
    assert_eq!(
        height_of("send_2_code", 80),
        12,
        "waiting, with the MOTD row"
    );
    assert_eq!(height_of("send_qr", 80), 18, "waiting with the QR");
    assert_eq!(height_of("send_qr", 60), 11, "no room for the QR");
    for name in [
        "send_3_key_verify",
        "send_5_direct",
        "receive_2_relay_directory",
    ] {
        for width in [60, 80, 120] {
            assert_eq!(height_of(name, width), 9, "{name} at {width}");
        }
    }
    assert_eq!(height_of("send_1_connecting", 80), 4);
    assert_eq!(height_of("send_7_done", 120), 5, "the done card");
}

#[test]
fn nothing_is_drawn_right_of_100_columns() {
    for scenario in scenarios() {
        let buf = render(&scenario, 140, true);
        for row in buf.content.chunks(140) {
            assert!(
                row[100..].iter().all(|cell| cell.symbol() == " "),
                "{}: drawn past column 100",
                scenario.name
            );
        }
    }
}

// ---- The offer card ----

#[test]
fn the_offer_card_names_the_offer_and_how_to_answer() {
    use wormhole::ui::tui::offer_card;
    use wormhole::ui::tui::widgets::Palette;
    let kind = OfferKind::Directory {
        name: "holiday\u{1b}[2Jphotos".into(),
        zip_size: 310 * MIB,
        total_bytes: 312 * MIB,
        file_count: 37,
    };
    let card = offer_card(&kind, Palette::new(ColorDepth::Mono), 60);
    let rows: Vec<String> = card.lines().map(strip_sgr).collect();
    assert_eq!(rows.len(), 3, "{rows:#?}");
    assert!(
        rows[0].starts_with("╭─┐ wormhole-rs ↓ incoming ┌"),
        "{rows:#?}"
    );
    assert!(
        rows[1].starts_with("│ ↓ holiday�[2Jphotos/ · 37 files · 312.0 MiB"),
        "{rows:#?}"
    );
    assert!(rows[2].contains("enter accepts · n declines"), "{rows:#?}");
    assert_eq!(rows[1].chars().count(), 60);
    let colour = offer_card(&kind, Palette::new(ColorDepth::TrueColor), 200);
    assert_eq!(
        colour
            .lines()
            .map(strip_sgr)
            .next()
            .map(|r| r.chars().count()),
        Some(100),
        "capped at 100 columns"
    );
}

/// `text` without its SGR escape sequences.
fn strip_sgr(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

// ---- Long values found in real use ----

#[test]
fn a_long_saved_path_is_shown_whole_and_an_ipv6_peer_keeps_its_port() {
    let peer: SocketAddr = "[2604:3d09:148c:8b00:a105:9e6f:6bfb:16ff]:59576"
        .parse()
        .expect("literal address");
    let path = "/private/tmp/claude-501/a-rather-long-directory-name/with/several/levels/big.bin";
    let scenario = Scenario {
        name: "long_values",
        opts: opts(Role::Receive),
        events: [
            vec![
                (0, mailbox()),
                (300, Event::Code(CODE.into())),
                (400, key()),
            ],
            vec![
                (450, file_offer(Direction::Receiving)),
                (
                    500,
                    Event::TransitConnected {
                        path: TransitPath::Direct { peer },
                        description: format!("<-{peer}"),
                    },
                ),
            ],
            progress_until(500, 12 * MIB, 12 * MIB),
        ]
        .concat(),
        render_after_ms: 0,
    };
    let live = buffer_text(&render(&scenario, 100, true));
    assert!(
        live.contains("peer     [2604:3d09:148c…fb:16ff]:59576"),
        "{live}"
    );

    let mut done = scenario;
    done.events.push((
        1_800,
        Event::Done {
            saved_to: Some(PathBuf::from(path)),
            sha256: Some(SHA256.into()),
        },
    ));
    for width in [60, 100] {
        let text = buffer_text(&render(&done, width, true));
        let joined: String = text
            .lines()
            .map(|line| line.trim_matches(|c| c == '│' || c == ' '))
            .collect();
        assert!(joined.contains(path), "the whole path at {width}:\n{text}");
        assert!(
            text.lines()
                .all(|line| line.chars().count() <= usize::from(width)),
            "{text}"
        );
    }
}

// ---- Review fixes ----

/// Display columns of `text` (wide glyphs count two).
fn columns(text: &str) -> usize {
    ratatui::text::Line::raw(text.to_string()).width()
}

#[test]
fn the_offer_card_wraps_a_long_name_and_keeps_the_size() {
    use wormhole::ui::tui::offer_card;
    use wormhole::ui::tui::widgets::Palette;
    let name = format!("{}.tar.zst", "a".repeat(72));
    let kind = OfferKind::File {
        name: name.clone(),
        size: 12 * MIB,
    };
    let card = offer_card(&kind, Palette::new(ColorDepth::Mono), 80);
    let rows: Vec<String> = card.lines().map(strip_sgr).collect();
    let inside: String = rows[1..rows.len() - 1]
        .iter()
        .map(|row| row.trim_matches(|c| c == '│' || c == ' '))
        .collect::<Vec<_>>()
        .concat();
    assert!(inside.contains(&name), "the whole name: {rows:#?}");
    assert!(inside.contains("12.0 MiB"), "and the size: {rows:#?}");
    assert!(rows.iter().all(|row| columns(row) <= 80), "{rows:#?}");
    let directory = OfferKind::Directory {
        name: "d".repeat(90),
        zip_size: MIB,
        total_bytes: 2 * MIB,
        file_count: 37,
    };
    let card = offer_card(&directory, Palette::new(ColorDepth::Mono), 60);
    let text: String = card.lines().map(strip_sgr).collect();
    assert!(
        text.contains("37 files") && text.contains("2.0 MiB"),
        "{text}"
    );
}

#[test]
fn the_offer_card_is_never_wider_than_the_terminal() {
    use wormhole::ui::tui::offer_card;
    use wormhole::ui::tui::widgets::Palette;
    let kind = OfferKind::File {
        name: "report.pdf".into(),
        size: 12 * MIB,
    };
    for width in [1, 5, 10, 19, 20, 40] {
        let card = offer_card(&kind, Palette::new(ColorDepth::Mono), width);
        let rows: Vec<String> = card.lines().map(strip_sgr).collect();
        assert!(
            rows.iter().all(|row| columns(row) <= usize::from(width)),
            "at {width}: {rows:#?}"
        );
        let text: String = rows.concat();
        assert!(
            text.contains("12.0 MiB") || width < 10,
            "at {width}: {rows:#?}"
        );
    }
}

#[test]
fn a_wide_character_name_moves_the_speed_to_the_gauge_rather_than_losing_it() {
    let name = format!("{}.bin", "界".repeat(20));
    let mut events = send_prefix();
    events.extend([
        (4_000, key()),
        (
            4_100,
            Event::Offer {
                direction: Direction::Sending,
                kind: OfferKind::File {
                    name,
                    size: 12 * MIB,
                },
            },
        ),
        (4_600, direct()),
    ]);
    events.extend(progress_until(4_600, 5 * MIB, 12 * MIB));
    let scenario = Scenario {
        name: "wide_name",
        opts: opts(Role::Send),
        events,
        render_after_ms: 0,
    };
    for width in [60, 80, 100] {
        let text = buffer_text(&render(&scenario, width, true));
        // The footer's peak/average does not count: the *current* speed must be in the
        // title or on the gauge row.
        let current = text
            .lines()
            .filter(|line| !line.starts_with('╰'))
            .any(|line| line.contains("MiB/s"));
        assert!(current, "the current speed somewhere at {width}:\n{text}");
        assert!(
            text.lines().all(|line| columns(line) <= usize::from(width)),
            "{text}"
        );
    }
}

#[test]
fn a_transfer_too_short_for_a_speed_has_no_empty_sparkline_row() {
    let scenario = Scenario {
        name: "instant",
        opts: opts(Role::Send),
        events: [
            send_prefix(),
            vec![
                (4_000, key()),
                (4_100, file_offer(Direction::Sending)),
                (4_600, direct()),
                (
                    4_700,
                    Event::Progress {
                        done: 12 * MIB,
                        total: 12 * MIB,
                    },
                ),
                (
                    4_710,
                    Event::Done {
                        saved_to: None,
                        sha256: Some(SHA256.into()),
                    },
                ),
            ],
        ]
        .concat(),
        render_after_ms: 0,
    };
    let text = buffer_text(&render(&scenario, 80, true));
    let blank_inside = text.lines().any(|line| {
        line.starts_with('│') && line.trim_matches(|c| c == '│' || c == ' ').is_empty()
    });
    assert!(!blank_inside, "{text}");
}
