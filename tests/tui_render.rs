//! Golden snapshots of the TUI: every stage of a send and a receive, the summaries, and the QR,
//! rendered at 40, 80 and 120 columns (plus 30, the unboxed fallback) into a ratatui buffer and
//! compared with the text files under `tests/golden/`.
//!
//! After an intended change to the look, regenerate and review the diff:
//!
//! ```sh
//! UPDATE_GOLDEN=1 cargo test --test tui_render
//! git diff tests/golden
//! ```
//!
//! Goldens hold text only. Colour is covered separately: every scenario is also rendered with
//! `NO_COLOR`'s theme and must produce the same text with no colour in any cell.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ratatui::buffer::{Buffer, CellWidth};
use ratatui::layout::Rect;
use ratatui::style::Color;
use ratatui::widgets::Widget;
use wormhole::ui::theme::Theme;
use wormhole::ui::tui::{
    COPIED_FLASH, CopyTarget, LiveView, Role, SummaryView, TuiOptions, TuiState, live_height,
    live_layout,
};
use wormhole::ui::{Direction, Event, OfferKind, TransitPath};

const WIDTHS: [u16; 4] = [30, 40, 80, 120];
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
        color: true,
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
    let base = Instant::now();
    let (state, now) = build_state(scenario, base);
    let height = live_height(scenario.opts.shows_qr());
    render_state(&state, now, Rect::new(0, 0, width, height), color)
}

fn render_state(state: &TuiState, now: Instant, area: Rect, color: bool) -> Buffer {
    let state = state.clone();
    let theme = Theme::new(color);
    let mut buf = Buffer::empty(area);
    if state.is_finished() {
        SummaryView {
            state: &state,
            theme: &theme,
            now,
        }
        .render(area, &mut buf);
    } else {
        LiveView {
            state: &state,
            theme: &theme,
            now,
        }
        .render(area, &mut buf);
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
    let text = buffer_text(&render(&scenario, 80, true));
    assert!(
        !text.chars().any(|c| c.is_control() && c != '\n'),
        "{text:?}"
    );
    assert!(text.contains("evil�]0;pwned�.txt"), "{text}");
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
            let area = Rect::new(0, 0, width, live_height(qr));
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
            let area = Rect::new(0, 0, width, live_height(false));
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
    let area = Rect::new(0, 0, 80, live_height(false));
    assert!(!buffer_text(&render_state(&state, now, area, true)).contains("copy code"));
    let (mut state, now) = waiting_with_keys(false);
    state.apply(key(), now);
    assert!(!buffer_text(&render_state(&state, now, area, true)).contains("copy code"));
}

#[test]
fn the_clickable_regions_are_the_badge_and_the_command_rows() {
    let (state, _) = waiting_with_keys(false);
    // Boxed at 80: border, a row of air, then the three-row badge two columns in.
    let layout = live_layout(&state, Rect::new(0, 5, 80, live_height(false)));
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
        (10, 1),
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
    assert_eq!(layout.hit(40, 10), Some(CopyTarget::Command));
    assert_eq!(layout.hit(3, 11), None, "the air under the command");

    // At 40 columns the command takes two rows; both are clickable.
    let layout = live_layout(&state, Rect::new(0, 0, 40, live_height(false)));
    let command = layout.command.expect("command");
    assert_eq!(command.height, 2);
    assert_eq!(layout.hit(4, command.y + 1), Some(CopyTarget::Command));

    // The receiver has nothing to copy.
    let receiving = scenario("receive_1_waiting");
    let (state, _) = build_state(&receiving, Instant::now());
    let layout = live_layout(&state, Rect::new(0, 0, 80, live_height(false)));
    assert_eq!((layout.code, layout.command), (None, None));
}

// ---- The QR's last row ----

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
fn the_qr_keeps_a_margin_and_clears_the_timer() {
    let buf = render(&scenario("send_qr"), 80, true);
    let text = buffer_text(&buf);
    let lines: Vec<&str> = text.lines().collect();
    let first_qr = lines.iter().position(|l| l.contains('█')).expect("QR");
    assert!(
        first_qr >= 2,
        "a blank row between the border and the QR:\n{text}"
    );
    for line in &lines[first_qr..first_qr + 16] {
        let before_border: String = line.chars().rev().skip(1).take(3).collect();
        assert_eq!(before_border, "   ", "padding right of the QR: {line:?}");
    }
}

// ---- Short terminals ----

#[test]
fn a_short_viewport_drops_air_before_content_and_the_qr_rather_than_clip_it() {
    let (state, now) = waiting_with_keys(false);
    let full = buffer_text(&render_state(&state, now, Rect::new(0, 0, 80, 15), true));
    let content = |text: &str| -> Vec<String> {
        text.lines()
            .map(|l| l.trim_matches(|c| c == '│' || c == ' ').to_string())
            .filter(|l| !l.is_empty() && !l.starts_with('╭') && !l.starts_with('╰'))
            .collect()
    };
    // 15 rows is the full budget; 12 has room for the content only (ten rows, two of them
    // the badge's blank slab rows). One row less and the copy hint goes first.
    for height in [15, 14, 13, 12] {
        let text = buffer_text(&render_state(
            &state,
            now,
            Rect::new(0, 0, 80, height),
            true,
        ));
        assert_eq!(content(&text), content(&full), "height {height}:\n{text}");
    }
    let tight = buffer_text(&render_state(&state, now, Rect::new(0, 0, 80, 12), true));
    check_golden("send_keys_80_tight", &tight);
    let tighter = buffer_text(&render_state(&state, now, Rect::new(0, 0, 80, 11), true));
    let mut expected = content(&full);
    assert!(
        expected
            .pop()
            .is_some_and(|hint| hint.starts_with("c copy code"))
    );
    assert_eq!(content(&tighter), expected, "{tighter}");

    let (state, now) = waiting_with_keys(true);
    let roomy = buffer_text(&render_state(&state, now, Rect::new(0, 0, 80, 20), true));
    assert!(
        roomy.contains('▀'),
        "16 inner rows still fit the QR:\n{roomy}"
    );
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
