//! Throughput, ETA and the human formatting of sizes and durations. Pure functions of their
//! inputs (time is always passed in, never read), so the maths is unit-tested exactly and the
//! renderer stays deterministic under test.

use std::time::{Duration, Instant};

/// How quickly the displayed speed follows the real one. Two seconds smooths over the burstiness
/// of 20 Hz progress events (and TCP's own) without lagging visibly behind a genuine change.
pub const RATE_TIME_CONSTANT: Duration = Duration::from_secs(2);

/// How long without a progress event before the displayed speed starts to decay towards zero,
/// so a stalled transfer stops claiming its last good speed (and an ETA that never arrives).
pub const STALL_GRACE: Duration = Duration::from_secs(1);

/// A smoothed bytes-per-second estimate fed by cumulative progress samples.
///
/// It is an exponentially weighted moving average whose weight depends on the time since the
/// previous sample (`alpha = 1 - e^(-dt/tau)`), so irregular sample spacing does not bias it the
/// way a fixed-alpha average would.
#[derive(Debug, Clone)]
pub struct RateMeter {
    time_constant: Duration,
    last: Option<(Instant, u64)>,
    rate: Option<f64>,
}

impl Default for RateMeter {
    fn default() -> Self {
        Self::new(RATE_TIME_CONSTANT)
    }
}

impl RateMeter {
    /// A meter with the given smoothing time constant and no samples yet.
    pub fn new(time_constant: Duration) -> Self {
        Self {
            time_constant,
            last: None,
            rate: None,
        }
    }

    /// Records that `done` bytes (cumulative) had moved at `now`. Samples that go backwards in
    /// time or in bytes are ignored rather than trusted: they can only come from a confused
    /// producer, and a negative speed is meaningless.
    pub fn sample(&mut self, now: Instant, done: u64) {
        let Some((then, before)) = self.last else {
            self.last = Some((now, done));
            return;
        };
        if now <= then || done < before {
            return;
        }
        let elapsed = now.duration_since(then).as_secs_f64();
        let instant_rate = (done - before) as f64 / elapsed;
        let alpha = 1.0 - (-elapsed / self.time_constant.as_secs_f64()).exp();
        self.rate = Some(match self.rate {
            None => instant_rate,
            Some(previous) => previous + alpha * (instant_rate - previous),
        });
        self.last = Some((now, done));
    }

    /// The smoothed speed in bytes per second as seen at `now`, or `None` before two samples.
    /// After [`STALL_GRACE`] without a sample it decays with the meter's time constant.
    pub fn rate(&self, now: Instant) -> Option<f64> {
        let rate = self.rate?;
        let (then, _) = self.last?;
        let quiet = now.saturating_duration_since(then);
        let Some(stalled) = quiet.checked_sub(STALL_GRACE) else {
            return Some(rate);
        };
        Some(rate * (-stalled.as_secs_f64() / self.time_constant.as_secs_f64()).exp())
    }
}

/// Time left at `rate` bytes/second, or `None` when it cannot be estimated (unknown total,
/// no speed yet, or a speed so low the answer would be meaningless).
pub fn eta(done: u64, total: u64, rate: Option<f64>) -> Option<Duration> {
    /// Below one byte a second an ETA is noise; say nothing rather than "ETA 9999:00:00".
    const MIN_RATE: f64 = 1.0;
    let rate = rate.filter(|rate| *rate >= MIN_RATE)?;
    if total == 0 {
        return None;
    }
    let remaining = total.saturating_sub(done) as f64;
    Duration::try_from_secs_f64(remaining / rate).ok()
}

/// Bytes in IEC units with one decimal above 1 KiB: `512 B`, `1.0 KiB`, `12.3 MiB`.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    // Round first so 1023.96 KiB prints as "1.0 MiB", never "1024.0 KiB".
    while (value * 10.0).round() / 10.0 >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// A speed as `3.2 MiB/s`.
pub fn format_rate(bytes_per_second: f64) -> String {
    let whole = if bytes_per_second.is_finite() && bytes_per_second > 0.0 {
        bytes_per_second.round() as u64
    } else {
        0
    };
    format!("{}/s", format_bytes(whole))
}

/// A clock-style duration for live counters: `0:05`, `12:34`, `1:02:03`. Whole seconds,
/// truncated, so the counter never runs ahead of reality.
pub fn format_clock(duration: Duration) -> String {
    let seconds = duration.as_secs();
    let (hours, minutes, secs) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    if hours > 0 {
        format!("{hours}:{minutes:02}:{secs:02}")
    } else {
        format!("{minutes}:{secs:02}")
    }
}

/// A compact duration for the summary: `0.4s`, `42.0s`, `3m05s`, `1h02m`.
pub fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    if seconds < 60 {
        return format!("{:.1}s", duration.as_secs_f64());
    }
    if seconds < 3600 {
        return format!("{}m{:02}s", seconds / 60, seconds % 60);
    }
    format!("{}h{:02}m", seconds / 3600, seconds / 60 % 60)
}

/// The first and last eight hex digits of a digest, `3f2a9c1d…e4b07a12`: enough to compare by
/// eye, short enough for one line. Short or non-ASCII input is returned unchanged.
pub fn short_digest(hex: &str) -> String {
    const KEEP: usize = 8;
    if hex.len() <= KEEP * 2 + 1 || !hex.is_ascii() {
        return hex.to_string();
    }
    format!("{}…{}", &hex[..KEEP], &hex[hex.len() - KEEP..])
}
