//! Fake transfers for the mockup: throughput, bytes done and history as pure functions of the
//! time since the scene started, so a dump at a given time is reproducible and the animation
//! needs no state beyond a clock.

use wormhole::ui::tui::widgets::RateHistory;

/// Seconds between throughput samples: one braille dot column each. Four a second makes a
/// 60-cell graph show the last 30 s, about what btop shows by default.
pub const SAMPLE_STEP: f64 = 0.25;

/// Samples the graph keeps: enough for the widest graph the mockup draws (2 per cell).
pub const HISTORY_SAMPLES: usize = 240;

/// One pretend transfer.
#[derive(Debug, Clone, Copy)]
pub struct FakeTransfer {
    /// What is being sent, as the offer names it.
    pub name: &'static str,
    /// A word on what it is: `file`, `37 files`.
    pub detail: &'static str,
    /// Total bytes.
    pub total: u64,
    /// Bytes per second once up to speed.
    pub base_rate: f64,
    /// Seconds to reach most of `base_rate` (TCP slow start, the relay warming up).
    pub ramp: f64,
    /// Phase offset so two transfers do not wobble identically.
    pub seed: f64,
}

const MIB: f64 = 1024.0 * 1024.0;

/// The send-side example: a big archive over a direct LAN connection.
pub const SEND: FakeTransfer = FakeTransfer {
    name: "dataset-2026-11.tar.zst",
    detail: "file",
    total: (1.8 * 1024.0 * MIB) as u64,
    base_rate: 88.0 * MIB,
    ramp: 0.9,
    seed: 0.0,
};

/// The receive-side example: a folder through the public relay, slower and burstier.
pub const RECEIVE: FakeTransfer = FakeTransfer {
    name: "holiday-photos/",
    detail: "37 files",
    total: (310.0 * MIB) as u64,
    base_rate: 11.5 * MIB,
    ramp: 1.6,
    seed: 2.1,
};

impl FakeTransfer {
    /// Throughput at `t` seconds: a ramp up to the base rate, with a few incommensurate
    /// wobbles so the graph looks like a network rather than a sine wave.
    pub fn rate_at(&self, t: f64) -> f64 {
        if t <= 0.0 || self.done_at(t) >= self.total {
            return 0.0;
        }
        let ramp = 1.0 - (-t / self.ramp).exp();
        let s = self.seed;
        let wobble = 1.0
            + 0.10 * (1.7 * t + s).sin()
            + 0.06 * (4.3 * t + 2.0 * s).sin()
            + 0.04 * (11.1 * t + 3.0 * s).sin();
        self.base_rate * ramp * wobble
    }

    /// Bytes done by `t`: the integral of the ramp (the wobbles average out), capped at the
    /// total.
    pub fn done_at(&self, t: f64) -> u64 {
        if t <= 0.0 {
            return 0;
        }
        let moved = self.base_rate * (t - self.ramp * (1.0 - (-t / self.ramp).exp()));
        (moved.max(0.0) as u64).min(self.total)
    }

    /// Seconds the whole transfer takes.
    pub fn duration(&self) -> f64 {
        self.total as f64 / self.base_rate + self.ramp
    }

    /// The throughput history at `t`: one sample every [`SAMPLE_STEP`] from the start.
    pub fn history(&self, t: f64) -> RateHistory {
        let mut history = RateHistory::new(HISTORY_SAMPLES);
        let samples = (t.max(0.0) / SAMPLE_STEP) as usize;
        for index in 1..=samples {
            history.push(self.rate_at(index as f64 * SAMPLE_STEP));
        }
        history
    }

    /// The average speed by `t`: bytes over elapsed, the honest figure.
    pub fn average(&self, t: f64) -> f64 {
        if t <= 0.0 {
            return 0.0;
        }
        self.done_at(t) as f64 / t.min(self.duration())
    }
}
