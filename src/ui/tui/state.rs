//! The TUI's model: everything the screen shows, folded from the [`Event`] stream. It holds no
//! terminal and reads no clock (every method takes `now`), so a test can replay a script of
//! events at chosen instants and render the result byte-for-byte reproducibly.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::meter::RateMeter;
use super::widgets::RateHistory;
use super::{Role, TuiOptions};
use crate::ui::{Event, OfferKind, TransitPath};

/// One milestone in the stepper. Text transfers skip [`Step::Transit`] and [`Step::Verify`]:
/// a text message rides the mailbox and has no transit connection or sha256.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    /// Connecting to the rendezvous server.
    Mailbox,
    /// Waiting for the peer to join with the code; done once the key is confirmed.
    Peer,
    /// Negotiating the offer and the transit connection.
    Transit,
    /// Bytes are moving.
    Transfer,
    /// Waiting for (or done with) the peer's sha256 confirmation.
    Verify,
}

impl Step {
    /// The short label the stepper shows for this step.
    pub fn label(self) -> &'static str {
        match self {
            Step::Mailbox => "mailbox",
            Step::Peer => "peer",
            Step::Transit => "transit",
            Step::Transfer => "transfer",
            Step::Verify => "verify",
        }
    }
}

/// Something on the panel the user can copy to the clipboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyTarget {
    /// The wormhole code alone (`c`, or a click on the code badge).
    Code,
    /// The whole command the peer should type (`y`, or a click on the command line).
    Command,
}

/// How the run ended, once it has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The transfer finished and (for files and directories) the peer confirmed the sha256.
    Done {
        saved_to: Option<PathBuf>,
        sha256: Option<String>,
    },
    /// `transfer` reported a failure, already phrased for a human.
    Failed(String),
    /// The user pressed Ctrl-C.
    Interrupted,
    /// The event channel closed without a `Done` or `Failed`: the producer went away.
    Abandoned,
}

/// How often the throughput graph takes a sample: one braille dot column each. Four a second
/// scrolls the graph visibly without making a long transfer's history a blur.
pub const HISTORY_STEP: Duration = Duration::from_millis(250);

/// Samples kept: about 17 minutes at [`HISTORY_STEP`]. The live graph shows only the newest
/// that fit its width; the done card's sparkline squeezes all of them into one row.
const HISTORY_CAPACITY: usize = 4096;

/// Progress of the bulk transfer: the latest cumulative counts plus the speed estimate.
#[derive(Debug, Clone)]
pub struct Progress {
    /// Bytes moved so far.
    pub done: u64,
    /// Bytes expected in total (0 when unknown).
    pub total: u64,
    /// Smoothed speed estimate.
    pub meter: RateMeter,
    /// When the first progress event arrived: the start of the average-speed window.
    pub started: Option<Instant>,
    /// Bytes already moved at the first progress event, which the average leaves out: they
    /// moved before `started`, so counting them would overstate the speed.
    pub first_done: u64,
    /// The smoothed speed every [`HISTORY_STEP`] since `started`, for the graph.
    pub history: RateHistory,
    /// The instant the next history sample is due.
    next_sample: Option<Instant>,
}

impl Default for Progress {
    fn default() -> Self {
        Self {
            done: 0,
            total: 0,
            meter: RateMeter::default(),
            started: None,
            first_done: 0,
            history: RateHistory::new(HISTORY_CAPACITY),
            next_sample: None,
        }
    }
}

impl Progress {
    /// Records one history sample per [`HISTORY_STEP`] that has passed by `now`. Samples are
    /// taken on progress events and on the event loop's tick, so a stall shows as the speed
    /// decaying (the meter's own decay) rather than as a gap. Steps missed between two calls
    /// get the current speed: the loop ticks far more often than a step, so that only happens
    /// when the whole process was paused.
    fn sample_history(&mut self, now: Instant) {
        let Some(mut due) = self.next_sample else {
            return;
        };
        let rate = self.meter.rate(now).unwrap_or(0.0);
        while due <= now {
            self.history.push(rate);
            due += HISTORY_STEP;
        }
        self.next_sample = Some(due);
    }
}

/// Everything the TUI knows, updated by [`TuiState::apply`].
#[derive(Debug, Clone)]
pub struct TuiState {
    /// The options the run was started with.
    pub opts: TuiOptions,
    /// When the run started; the elapsed counter counts from here.
    pub started: Instant,
    /// The rendezvous server being contacted, once known.
    pub mailbox_url: Option<String>,
    /// The server's message of the day.
    pub motd: Option<String>,
    /// The wormhole code, once allocated or given.
    pub code: Option<String>,
    /// The verifier hex, once the key is confirmed.
    pub verifier: Option<String>,
    /// Whether the peer has joined and the key is confirmed.
    pub key_confirmed: bool,
    /// What is being transferred, once offered.
    pub offer: Option<OfferKind>,
    /// How transit connected, once it has.
    pub transit: Option<TransitPath>,
    /// Python's rendering of the transit path (`->tcp:h:p`, `->relay:tcp:h:p`, `<-ip:port`).
    pub transit_description: Option<String>,
    /// Bulk transfer progress (empty until the first progress event).
    pub progress: Progress,
    /// A received text message, printed to stdout once the TUI has torn down.
    pub received_text: Option<String>,
    /// How the run ended, once it has.
    pub outcome: Option<Outcome>,
    /// When the run ended; the summary measures durations up to here.
    pub finished: Option<Instant>,
    /// The copy keys (`c`, `y`) work in this terminal, so the panel may advertise them. Set
    /// by the event loop from its console; false in tests and wherever input is unavailable.
    pub keys: bool,
    /// Mouse capture is on (only while the code waits for the peer), so a click copies.
    pub mouse: bool,
    /// What was last copied and when, for the brief "copied ✓" flash.
    pub copied: Option<(CopyTarget, Instant)>,
}

impl TuiState {
    /// A fresh state for a run that starts at `now`.
    pub fn new(opts: TuiOptions, now: Instant) -> Self {
        Self {
            opts,
            started: now,
            mailbox_url: None,
            motd: None,
            code: None,
            verifier: None,
            key_confirmed: false,
            offer: None,
            transit: None,
            transit_description: None,
            progress: Progress::default(),
            received_text: None,
            outcome: None,
            finished: None,
            keys: false,
            mouse: false,
            copied: None,
        }
    }

    /// Folds one event into the state. Events after the run has ended are ignored, so a
    /// producer that sends `Failed` after `Done` cannot rewrite the summary.
    pub fn apply(&mut self, event: Event, now: Instant) {
        if self.outcome.is_some() {
            return;
        }
        match event {
            Event::ConnectingMailbox { url } => self.mailbox_url = Some(url),
            Event::Motd(motd) => self.motd = Some(motd),
            Event::Code(code) => self.code = Some(code),
            Event::KeyEstablished { verifier } => {
                self.key_confirmed = true;
                self.verifier = Some(verifier);
            }
            Event::Offer { kind, .. } => self.offer = Some(kind),
            Event::TransitConnected { path, description } => {
                self.transit = Some(path);
                self.transit_description = Some(description).filter(|d| !d.is_empty());
            }
            Event::Progress { done, total } => self.record_progress(done, total, now),
            Event::TextReceived(text) => self.received_text = Some(text),
            Event::Done { saved_to, sha256 } => {
                self.finish(Outcome::Done { saved_to, sha256 }, now)
            }
            Event::Failed(message) => self.finish(Outcome::Failed(message), now),
        }
    }

    /// Ends the run with `outcome` at `now` unless it has already ended.
    pub fn finish(&mut self, outcome: Outcome, now: Instant) {
        if self.outcome.is_none() {
            self.outcome = Some(outcome);
            self.finished = Some(now);
        }
    }

    fn record_progress(&mut self, done: u64, total: u64, now: Instant) {
        let progress = &mut self.progress;
        if progress.started.is_none() {
            progress.started = Some(now);
            progress.first_done = done;
        }
        progress.next_sample.get_or_insert(now + HISTORY_STEP);
        progress.meter.sample(now, done);
        progress.done = done;
        progress.total = total;
        progress.sample_history(now);
    }

    /// Advances what depends on time alone (the throughput history) to `now`. The event loop
    /// calls it before every frame; it does nothing once the run has ended, so the done card's
    /// sparkline ends where the transfer did.
    pub fn tick(&mut self, now: Instant) {
        if self.outcome.is_none() {
            self.progress.sample_history(now);
        }
    }

    /// Whether the run has ended and only the summary is left to draw.
    pub fn is_finished(&self) -> bool {
        self.outcome.is_some()
    }

    /// Whether this is a text message transfer (no transit, no sha256).
    pub fn is_text(&self) -> bool {
        matches!(self.offer, Some(OfferKind::Text { .. }))
    }

    /// The steps the stepper shows for this transfer.
    pub fn steps(&self) -> &'static [Step] {
        if self.is_text() {
            &[Step::Mailbox, Step::Peer, Step::Transfer]
        } else {
            &[
                Step::Mailbox,
                Step::Peer,
                Step::Transit,
                Step::Transfer,
                Step::Verify,
            ]
        }
    }

    /// The step in progress (`None` once everything is done).
    pub fn current_step(&self) -> Option<Step> {
        if matches!(self.outcome, Some(Outcome::Done { .. })) {
            return None;
        }
        if self.code.is_none() && !self.key_confirmed {
            return Some(Step::Mailbox);
        }
        if !self.key_confirmed {
            return Some(Step::Peer);
        }
        if self.is_text() {
            return Some(Step::Transfer);
        }
        if self.transit.is_none() {
            return Some(Step::Transit);
        }
        let all_moved = self.progress.total > 0 && self.progress.done >= self.progress.total;
        Some(if all_moved {
            Step::Verify
        } else {
            Step::Transfer
        })
    }

    /// Time since the run started, frozen when it ends.
    pub fn elapsed(&self, now: Instant) -> Duration {
        self.finished
            .unwrap_or(now)
            .saturating_duration_since(self.started)
    }

    /// The bulk transfer's duration (first progress event to finish), if it moved any bytes.
    pub fn transfer_duration(&self, now: Instant) -> Option<Duration> {
        let started = self.progress.started?;
        Some(
            self.finished
                .unwrap_or(now)
                .saturating_duration_since(started),
        )
    }

    /// The average speed over the bulk transfer (first progress event to now, or to the
    /// finish), or `None` when it was too quick for the figure to mean anything (a 2 KiB file
    /// "at 4 GiB/s").
    pub fn average_speed(&self, now: Instant) -> Option<f64> {
        const MIN_MEASURABLE: Duration = Duration::from_millis(100);
        let duration = self.transfer_duration(now)?;
        let moved = self.progress.done.saturating_sub(self.progress.first_done);
        (duration >= MIN_MEASURABLE && moved > 0).then(|| moved as f64 / duration.as_secs_f64())
    }

    /// The command the peer should type, as Python words it: `wormhole receive [--verify]
    /// <code>` (or `-0` in no-code mode) when sending, `wormhole send --code <code> <filename>`
    /// when receiving with `--allocate`. It names the reference client because the peer may
    /// run any compatible implementation. `None` when there is nobody to instruct.
    pub fn peer_command(&self) -> Option<String> {
        let code = self.code.as_deref()?;
        match self.opts.role {
            Role::Send => {
                let verify = if self.opts.verify { " --verify" } else { "" };
                let target = if self.opts.zero_mode { "-0" } else { code };
                Some(format!("wormhole receive{verify} {target}"))
            }
            Role::Receive if self.opts.allocate => {
                Some(format!("wormhole send --code {code} <filename>"))
            }
            Role::Receive => None,
        }
    }

    /// Whether the code is on screen and the peer has not joined yet: the only phase in which
    /// anyone needs to copy it, and so the only phase with mouse capture and the copy hint.
    pub fn waiting_for_peer(&self) -> bool {
        self.code.is_some() && !self.key_confirmed && self.outcome.is_none()
    }

    /// The text `target` copies, or `None` when there is nothing to copy: the receiver never
    /// copies the code it typed (only `--allocate` shows one worth passing on).
    pub fn copy_text(&self, target: CopyTarget) -> Option<String> {
        let ours = self.opts.role == Role::Send || self.opts.allocate;
        match target {
            CopyTarget::Code => self.code.clone().filter(|_| ours),
            CopyTarget::Command => self.peer_command(),
        }
    }

    /// Whether the panel should offer copying right now: keys available, code waiting.
    pub fn offers_copy(&self) -> bool {
        self.keys && self.waiting_for_peer() && self.copy_text(CopyTarget::Code).is_some()
    }
}
