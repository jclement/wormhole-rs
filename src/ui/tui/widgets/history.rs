//! A bounded history of throughput samples: what the braille graph draws, plus the peak the
//! graph's title reports. The average is deliberately *not* computed here: bytes ÷ elapsed is
//! the honest average, and a mean of smoothed samples would drift from it.

use std::collections::VecDeque;

/// The most recent throughput samples (bytes per second), oldest first, at most `capacity`.
///
/// Feed it at a fixed cadence (the graph assumes evenly spaced samples: one braille dot column
/// each), e.g. the smoothed rate every 250 ms. The peak covers every sample ever pushed, not
/// just those still held, so it does not drop when a burst scrolls off the graph.
#[derive(Debug, Clone)]
pub struct RateHistory {
    samples: VecDeque<f64>,
    capacity: usize,
    peak: f64,
}

impl RateHistory {
    /// An empty history holding at most `capacity` samples (at least one).
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            samples: VecDeque::with_capacity(capacity),
            capacity,
            peak: 0.0,
        }
    }

    /// Appends a sample, dropping the oldest when full. Negative or non-finite values (which
    /// only a confused producer could send) are recorded as zero.
    pub fn push(&mut self, bytes_per_second: f64) {
        let value = if bytes_per_second.is_finite() {
            bytes_per_second.max(0.0)
        } else {
            0.0
        };
        if self.samples.len() == self.capacity {
            self.samples.pop_front();
        }
        self.samples.push_back(value);
        self.peak = self.peak.max(value);
    }

    /// The held samples, oldest first.
    pub fn samples(&self) -> Vec<f64> {
        self.samples.iter().copied().collect()
    }

    /// The newest sample, or zero before any.
    pub fn latest(&self) -> f64 {
        self.samples.back().copied().unwrap_or(0.0)
    }

    /// The largest sample ever pushed, or zero before any.
    pub fn peak(&self) -> f64 {
        self.peak
    }
}
