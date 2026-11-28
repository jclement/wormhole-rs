//! Running the TUI beside a transfer: [`spawn`] starts it on its own task and returns a
//! [`TuiSession`] holding the event sender (the transfer's `EventSink`) and a [`Suspender`]
//! that borrows the terminal back for a prompt.
//!
//! Prompts suspend the panel rather than being drawn inside it: the CLI already has a tested
//! line editor (tab completion of nameplates and words, Ctrl-W, Ctrl-C), and the question and
//! answer then stay in scrollback like Python's. Drawing a prompt inside the panel would mean
//! raw mode for the whole run and a second editor.

use std::future::Future;
use std::io;

use tokio::sync::mpsc::{self, UnboundedSender};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::{Outcome, TuiOptions, run_with};
use crate::ui::Event;

/// A request to the TUI's event loop.
#[derive(Debug)]
pub enum Control {
    /// Clear the panel and give the terminal to the requester: reply on `ready` once the
    /// terminal is free, then wait for `resume` (sent, or dropped) before drawing again.
    Suspend {
        ready: oneshot::Sender<()>,
        resume: oneshot::Receiver<()>,
    },
}

/// Lends the terminal to prompts. Cheap to clone; if the TUI has already ended, suspending
/// is a no-op.
#[derive(Debug, Clone)]
pub struct Suspender {
    control: UnboundedSender<Control>,
}

/// Holds the terminal while alive; dropping it lets the TUI resume drawing.
#[derive(Debug)]
pub struct SuspendGuard {
    _resume: Option<oneshot::Sender<()>>,
}

impl Suspender {
    /// A suspender for a TUI listening on the other end of `control`.
    pub fn new(control: UnboundedSender<Control>) -> Self {
        Self { control }
    }

    /// Waits until the panel has been cleared and the cursor shown, then returns a guard; do
    /// the terminal I/O while holding it. Returns at once (with an inert guard) if the TUI is
    /// gone.
    pub async fn suspend(&self) -> SuspendGuard {
        let (ready, ready_rx) = oneshot::channel();
        let (resume, resume_rx) = oneshot::channel();
        let request = Control::Suspend {
            ready,
            resume: resume_rx,
        };
        if self.control.send(request).is_err() || ready_rx.await.is_err() {
            return SuspendGuard { _resume: None };
        }
        SuspendGuard {
            _resume: Some(resume),
        }
    }
}

/// A TUI running on its own task.
pub struct TuiSession {
    events: UnboundedSender<Event>,
    suspender: Suspender,
    task: JoinHandle<io::Result<Outcome>>,
}

/// Starts the TUI on a new task. `interrupt` ends the run as [`Outcome::Interrupted`] when it
/// resolves; the CLI passes its cancellation token, so one Ctrl-C handler (the CLI's) both
/// cancels the transfer and ends the panel.
pub fn spawn(opts: TuiOptions, interrupt: impl Future<Output = ()> + Send + 'static) -> TuiSession {
    let (events, event_rx) = mpsc::unbounded_channel();
    let (control, control_rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(run_with(event_rx, control_rx, opts, interrupt));
    TuiSession {
        events,
        suspender: Suspender::new(control),
        task,
    }
}

impl TuiSession {
    /// The sender the transfer reports to (it is an `EventSink`).
    pub fn events(&self) -> &UnboundedSender<Event> {
        &self.events
    }

    /// A handle for borrowing the terminal back for prompts.
    pub fn suspender(&self) -> Suspender {
        self.suspender.clone()
    }

    /// Closes the event channel and waits for the TUI to draw its summary and restore the
    /// terminal. If no `Done`/`Failed` was sent the outcome is [`Outcome::Abandoned`].
    pub async fn finish(self) -> io::Result<Outcome> {
        drop(self.events);
        self.task.await.map_err(io::Error::other)?
    }
}
