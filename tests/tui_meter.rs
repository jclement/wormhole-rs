//! The TUI's arithmetic: throughput smoothing, stall decay, ETA, and the formatting of sizes,
//! speeds and durations, plus the TUI-or-plain decision and the stage model. All pure, so
//! every expectation here is exact.

use std::time::{Duration, Instant};

use wormhole::ui::tui::HISTORY_STEP;
use wormhole::ui::tui::widgets::{ColorDepth, Glyphs};
use wormhole::ui::tui::{
    Outcome, RATE_TIME_CONSTANT, RateMeter, Role, STALL_GRACE, Step, TuiEnvironment, TuiOptions,
    TuiState, decide_tui, eta, format_bytes, format_clock, format_duration, format_rate, qr_lines,
    short_digest,
};
use wormhole::ui::{Direction, Event, OfferKind};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn close(actual: f64, expected: f64) -> bool {
    (actual - expected).abs() <= expected.abs() * 1e-9 + 1e-9
}

// ---- RateMeter ----

#[test]
fn rate_is_unknown_until_two_samples() {
    let t0 = Instant::now();
    let mut meter = RateMeter::default();
    assert_eq!(meter.rate(t0), None);
    meter.sample(t0, 0);
    assert_eq!(meter.rate(t0), None);
    meter.sample(t0 + ms(500), 500);
    assert_eq!(meter.rate(t0 + ms(500)), Some(1000.0));
}

#[test]
fn steady_rate_is_reported_exactly() {
    let t0 = Instant::now();
    let mut meter = RateMeter::default();
    for step in 0..=20u64 {
        meter.sample(t0 + ms(step * 50), step * 5_000);
    }
    let rate = meter.rate(t0 + ms(1_000)).expect("rate");
    assert!(close(rate, 100_000.0), "{rate}");
}

#[test]
fn rate_follows_a_step_change_with_the_time_constant() {
    let t0 = Instant::now();
    let mut meter = RateMeter::new(Duration::from_secs(2));
    meter.sample(t0, 0);
    meter.sample(t0 + ms(1_000), 1_000); // 1000 B/s
    // One sample 2 s later at 3000 B/s: alpha = 1 - e^-1.
    meter.sample(t0 + ms(3_000), 7_000);
    let alpha = 1.0 - (-1.0f64).exp();
    let expected = 1_000.0 + alpha * (3_000.0 - 1_000.0);
    let rate = meter.rate(t0 + ms(3_000)).expect("rate");
    assert!(close(rate, expected), "{rate} vs {expected}");
}

#[test]
fn irregular_sample_spacing_does_not_bias_the_average() {
    // The same constant speed sampled at uneven intervals must stay exactly that speed.
    let t0 = Instant::now();
    let mut meter = RateMeter::default();
    let mut at = 0u64;
    for gap in [10, 300, 20, 700, 5, 50, 1_000, 15] {
        at += gap;
        meter.sample(t0 + ms(at), at * 2_000); // 2 MB/s
    }
    let rate = meter.rate(t0 + ms(at)).expect("rate");
    assert!(close(rate, 2_000_000.0), "{rate}");
}

#[test]
fn backwards_samples_are_ignored() {
    let t0 = Instant::now();
    let mut meter = RateMeter::default();
    meter.sample(t0, 0);
    meter.sample(t0 + ms(1_000), 1_000);
    meter.sample(t0 + ms(1_500), 500); // bytes went backwards
    meter.sample(t0 + ms(1_000), 9_000); // time did not advance
    meter.sample(t0 + ms(500), 9_000); // time went backwards
    assert_eq!(meter.rate(t0 + ms(1_000)), Some(1_000.0));
}

#[test]
fn a_stalled_transfer_decays_towards_zero_after_the_grace_period() {
    let t0 = Instant::now();
    let mut meter = RateMeter::default();
    meter.sample(t0, 0);
    meter.sample(t0 + ms(1_000), 1_000);
    let last = t0 + ms(1_000);
    assert_eq!(
        meter.rate(last + STALL_GRACE),
        Some(1_000.0),
        "no decay within the grace"
    );
    let later = last + STALL_GRACE + RATE_TIME_CONSTANT;
    let rate = meter.rate(later).expect("rate");
    assert!(close(rate, 1_000.0 * (-1.0f64).exp()), "{rate}");
    let much_later = last + Duration::from_secs(60);
    assert!(meter.rate(much_later).expect("rate") < 1e-6);
}

// ---- ETA ----

#[test]
fn eta_is_remaining_bytes_over_rate() {
    assert_eq!(eta(250, 1_250, Some(100.0)), Some(Duration::from_secs(10)));
    assert_eq!(eta(1_250, 1_250, Some(100.0)), Some(Duration::ZERO));
    assert_eq!(
        eta(2_000, 1_250, Some(100.0)),
        Some(Duration::ZERO),
        "overshoot clamps"
    );
}

#[test]
fn eta_is_unknown_without_a_meaningful_rate_or_total() {
    assert_eq!(eta(0, 1_000, None), None);
    assert_eq!(eta(0, 1_000, Some(0.0)), None);
    assert_eq!(eta(0, 1_000, Some(0.5)), None);
    assert_eq!(eta(0, 1_000, Some(f64::NAN)), None);
    assert_eq!(eta(0, 0, Some(100.0)), None);
    assert_eq!(
        eta(0, 1 << 40, Some(1.0)),
        Some(Duration::from_secs(1 << 40))
    );
    assert_eq!(
        eta(0, u64::MAX, Some(1.0)),
        None,
        "beyond Duration's range: unknown, no panic"
    );
}

// ---- Formatting ----

#[test]
fn bytes_format_in_iec_units() {
    let cases = [
        (0, "0 B"),
        (1023, "1023 B"),
        (1024, "1.0 KiB"),
        (1536, "1.5 KiB"),
        (1024 * 1024 - 1, "1.0 MiB"),
        (12_900_000, "12.3 MiB"),
        (5 * 1024u64.pow(3), "5.0 GiB"),
        (u64::MAX, "16.0 EiB"),
    ];
    for (bytes, expected) in cases {
        assert_eq!(format_bytes(bytes), expected, "{bytes}");
    }
}

#[test]
fn rates_format_per_second_and_survive_nonsense() {
    assert_eq!(format_rate(3.2 * 1024.0 * 1024.0), "3.2 MiB/s");
    assert_eq!(format_rate(0.0), "0 B/s");
    assert_eq!(format_rate(-5.0), "0 B/s");
    assert_eq!(format_rate(f64::INFINITY), "0 B/s");
}

#[test]
fn clocks_and_durations_format_compactly() {
    assert_eq!(format_clock(Duration::ZERO), "0:00");
    assert_eq!(format_clock(ms(5_999)), "0:05");
    assert_eq!(format_clock(Duration::from_secs(754)), "12:34");
    assert_eq!(format_clock(Duration::from_secs(3_723)), "1:02:03");
    assert_eq!(format_duration(ms(400)), "0.4s");
    assert_eq!(format_duration(ms(42_000)), "42.0s");
    assert_eq!(format_duration(Duration::from_secs(185)), "3m05s");
    assert_eq!(format_duration(Duration::from_secs(3_720)), "1h02m");
}

#[test]
fn digests_shorten_to_both_ends() {
    let digest = "3f2a9c1d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5e4b07a12";
    assert_eq!(short_digest(digest), "3f2a9c1d…e4b07a12");
    assert_eq!(short_digest("abc"), "abc");
}

// ---- TUI-or-plain decision ----

#[test]
fn tui_only_on_an_interactive_capable_terminal() {
    let tty = TuiEnvironment {
        stdout_is_tty: true,
        term: Some("xterm-256color".into()),
        ..TuiEnvironment::default()
    };
    assert!(decide_tui(&tty));
    assert!(
        decide_tui(&TuiEnvironment {
            term: None,
            ..tty.clone()
        }),
        "unset TERM is fine"
    );
    assert!(!decide_tui(&TuiEnvironment {
        stdout_is_tty: false,
        ..tty.clone()
    }));
    assert!(!decide_tui(&TuiEnvironment {
        plain: true,
        ..tty.clone()
    }));
    assert!(!decide_tui(&TuiEnvironment {
        hide_progress: true,
        ..tty.clone()
    }));
    assert!(!decide_tui(&TuiEnvironment {
        ci: true,
        ..tty.clone()
    }));
    assert!(!decide_tui(&TuiEnvironment {
        term: Some("dumb".into()),
        ..tty
    }));
}

// ---- Stage model ----

fn send_opts() -> TuiOptions {
    TuiOptions {
        depth: ColorDepth::Mono,
        glyphs: Glyphs::WIDE,
        ..TuiOptions::new(Role::Send)
    }
}

#[test]
fn steps_advance_with_the_events() {
    let t0 = Instant::now();
    let mut state = TuiState::new(send_opts(), t0);
    let mut step = |event: Event| {
        state.apply(event, t0);
        state.current_step()
    };
    assert_eq!(
        step(Event::ConnectingMailbox {
            url: "ws://x/v1".into()
        }),
        Some(Step::Mailbox)
    );
    assert_eq!(step(Event::Code("1-a-b".into())), Some(Step::Peer));
    assert_eq!(
        step(Event::KeyEstablished {
            verifier: "ab".into()
        }),
        Some(Step::Transit)
    );
    let offer = OfferKind::File {
        name: "f".into(),
        size: 10,
    };
    assert_eq!(
        step(Event::Offer {
            direction: Direction::Sending,
            kind: offer
        }),
        Some(Step::Transit)
    );
    let path = wormhole::ui::TransitPath::Relay {
        relay: "r:1".into(),
    };
    assert_eq!(
        step(Event::TransitConnected {
            path,
            description: "->relay:tcp:r:1".into()
        }),
        Some(Step::Transfer)
    );
    assert_eq!(
        step(Event::Progress { done: 5, total: 10 }),
        Some(Step::Transfer)
    );
    assert_eq!(
        step(Event::Progress {
            done: 10,
            total: 10
        }),
        Some(Step::Verify)
    );
    assert_eq!(
        step(Event::Done {
            saved_to: None,
            sha256: Some("00".into())
        }),
        None
    );
}

#[test]
fn text_transfers_skip_transit_and_verify() {
    let t0 = Instant::now();
    let mut state = TuiState::new(send_opts(), t0);
    state.apply(
        Event::KeyEstablished {
            verifier: "ab".into(),
        },
        t0,
    );
    let offer = OfferKind::Text { length: 3 };
    state.apply(
        Event::Offer {
            direction: Direction::Sending,
            kind: offer,
        },
        t0,
    );
    assert_eq!(state.steps(), &[Step::Mailbox, Step::Peer, Step::Transfer]);
    assert_eq!(state.current_step(), Some(Step::Transfer));
}

#[test]
fn the_first_outcome_wins_and_freezes_the_clock() {
    let t0 = Instant::now();
    let mut state = TuiState::new(send_opts(), t0);
    state.apply(Event::Failed("nope".into()), t0 + ms(1_500));
    state.apply(
        Event::Done {
            saved_to: None,
            sha256: None,
        },
        t0 + ms(2_000),
    );
    state.finish(Outcome::Interrupted, t0 + ms(3_000));
    assert_eq!(state.outcome, Some(Outcome::Failed("nope".into())));
    assert_eq!(state.elapsed(t0 + ms(60_000)), ms(1_500));
}

#[test]
fn the_peer_command_mirrors_python() {
    let t0 = Instant::now();
    let mut state = TuiState::new(
        TuiOptions {
            verify: true,
            ..send_opts()
        },
        t0,
    );
    assert_eq!(state.peer_command(), None, "no code yet");
    state.apply(Event::Code("7-crossover-clockwork".into()), t0);
    assert_eq!(
        state.peer_command().as_deref(),
        Some("wormhole receive --verify 7-crossover-clockwork")
    );
    let mut receiver = TuiState::new(
        TuiOptions {
            role: Role::Receive,
            ..send_opts()
        },
        t0,
    );
    receiver.apply(Event::Code("7-crossover-clockwork".into()), t0);
    assert_eq!(
        receiver.peer_command(),
        None,
        "the receiver has nobody to instruct"
    );
}

// ---- QR ----

#[test]
fn qr_fits_its_budget_for_ordinary_codes_and_refuses_huge_ones() {
    let lines = qr_lines("7-crossover-clockwork").expect("a normal code fits");
    // Version 3 (29 modules) plus a one-module quiet zone each side: 31 wide, 16 rows.
    assert_eq!(lines.len(), 16);
    assert!(lines.iter().all(|line| line.chars().count() == 31));
    let huge = "123-".to_string() + &"crossover-clockwork-".repeat(10);
    assert_eq!(qr_lines(&huge), None);
}

#[test]
fn the_peer_command_covers_zero_mode_and_allocate() {
    let t0 = Instant::now();
    let zero = TuiOptions {
        zero_mode: true,
        verify: true,
        ..send_opts()
    };
    let mut state = TuiState::new(zero, t0);
    state.apply(Event::Code("0-".into()), t0);
    assert_eq!(
        state.peer_command().as_deref(),
        Some("wormhole receive --verify -0")
    );
    let allocate = TuiOptions {
        role: Role::Receive,
        allocate: true,
        ..send_opts()
    };
    let mut state = TuiState::new(allocate, t0);
    state.apply(Event::Code("3-a-b".into()), t0);
    assert_eq!(
        state.peer_command().as_deref(),
        Some("wormhole send --code 3-a-b <filename>")
    );
}

#[test]
fn offer_text_for_prompts_is_plain_and_printable() {
    let file = OfferKind::File {
        name: "evil\u{1b}[2J.txt".into(),
        size: 2048,
    };
    assert_eq!(
        wormhole::ui::tui::offer_text(&file),
        "evil\u{fffd}[2J.txt · 2.0 KiB"
    );
    let dir = OfferKind::Directory {
        name: "photos".into(),
        zip_size: 1,
        total_bytes: 3 * 1024 * 1024,
        file_count: 1,
    };
    assert_eq!(
        wormhole::ui::tui::offer_text(&dir),
        "photos/ · 1 file · 3.0 MiB"
    );
}

// ---- Throughput history ----

#[test]
fn the_history_samples_every_step_from_progress_and_ticks_and_stops_at_the_end() {
    let t0 = Instant::now();
    let mut state = TuiState::new(send_opts(), t0);
    assert!(state.progress.history.samples().is_empty());
    state.tick(t0 + ms(1000));
    assert!(
        state.progress.history.samples().is_empty(),
        "nothing before the first byte"
    );
    // 1 MiB every 100 ms for a second: ten events, and a sample 250 ms after the first event
    // and every 250 ms after that (350, 600, 850).
    for step in 1..=10u64 {
        let done = step * 1024 * 1024;
        state.apply(
            Event::Progress {
                done,
                total: 20 * 1024 * 1024,
            },
            t0 + ms(step * 100),
        );
    }
    assert_eq!(state.progress.history.samples().len(), 3);
    // A stall: the loop's tick keeps sampling, and the samples decay after the grace period.
    state.tick(t0 + ms(1000) + HISTORY_STEP * 12);
    let samples = state.progress.history.samples();
    assert_eq!(samples.len(), 15, "1100 ms to 3850 ms: twelve more");
    assert!(samples[14] < samples[2], "decaying: {samples:?}");
    assert!(state.progress.history.peak() >= samples[2]);
    // The average leaves out the bytes that had moved before the first event.
    let average = state.average_speed(t0 + ms(1000)).expect("measurable");
    assert!(close(average, 9.0 * 1024.0 * 1024.0 / 0.9), "{average}");
    state.apply(
        Event::Done {
            saved_to: None,
            sha256: None,
        },
        t0 + ms(5000),
    );
    state.tick(t0 + ms(9000));
    assert_eq!(
        state.progress.history.samples().len(),
        15,
        "frozen once the run ends"
    );
}
