//! The CLI's two renderers behind one type, and the prompter that keeps prompts working while
//! the TUI is on screen. `cli.rs` decides which renderer to use (`make_renderer`, the UI switch
//! point); everything else just talks to a [`Renderer`].
//!
//! The TUI starts lazily, on the first event the transfer emits, so anything the CLI asks
//! before the transfer starts ("Text to send:") and usage errors print as plain lines without
//! a panel flashing up and away.

use std::sync::Mutex;

use wormhole::transfer::{CancelToken, EventSink, NameplateLister, Prompter};
use wormhole::ui::plain::PlainRenderer;
use wormhole::ui::tui::{self, Outcome, Suspender, TuiOptions, TuiSession};
use wormhole::ui::{Event, OfferKind};

/// Where events go: Python-exact lines, or the TUI.
pub enum Renderer {
    Plain(PlainRenderer),
    Tui(TuiRenderer),
}

impl Renderer {
    /// A status line outside the event stream ("Reading text message from stdin.."). Plain
    /// only: in TUI mode it happens before the panel exists and needs no announcement.
    pub fn status(&self, line: &str) {
        if let Renderer::Plain(plain) = self {
            plain.status(line);
        }
    }

    /// A line that matters in either mode (how Tor was found). It is printed before the TUI
    /// starts, so it stays in scrollback above the panel.
    pub fn notice(&self, line: &str) {
        match self {
            Renderer::Plain(plain) => plain.status(line),
            Renderer::Tui(_) => eprintln!("{line}"),
        }
    }

    /// The TUI, if that is what this is (for the prompter).
    pub fn tui(&self) -> Option<&TuiRenderer> {
        match self {
            Renderer::Plain(_) => None,
            Renderer::Tui(tui) => Some(tui),
        }
    }

    /// Lets the renderer finish (the TUI draws its summary and restores the terminal) and
    /// returns how the TUI saw the run end, if it was running.
    pub async fn finish(self) -> Option<Outcome> {
        let Renderer::Tui(tui) = self else {
            return None;
        };
        let session = tui.session.into_inner().ok().flatten()?;
        match session.finish().await {
            Ok(outcome) => Some(outcome),
            Err(err) => {
                eprintln!("ERROR: the terminal UI failed: {err}");
                None
            }
        }
    }
}

impl EventSink for Renderer {
    fn emit(&self, event: Event) {
        match self {
            Renderer::Plain(plain) => plain.emit(event),
            Renderer::Tui(tui) => tui.emit(event),
        }
    }
}

/// The TUI, started on first use.
pub struct TuiRenderer {
    opts: TuiOptions,
    cancel: CancelToken,
    session: Mutex<Option<TuiSession>>,
}

impl TuiRenderer {
    /// A TUI with these options that ends as interrupted when `cancel` fires (the CLI's
    /// Ctrl-C handler owns the signal; the TUI installs none of its own here).
    pub fn new(opts: TuiOptions, cancel: CancelToken) -> Self {
        Self {
            opts,
            cancel,
            session: Mutex::new(None),
        }
    }

    fn emit(&self, event: Event) {
        let Ok(mut session) = self.session.lock() else {
            return;
        };
        if session.is_none() {
            // A failure before anything was shown (a usage error, an unreadable file) is one
            // line on stderr, not a panel drawn only to be replaced by its summary.
            if let Event::Failed(message) = &event {
                eprintln!("{message}");
                return;
            }
            let cancel = self.cancel.clone();
            *session = Some(tui::spawn(self.opts.clone(), async move {
                cancel.cancelled().await;
            }));
        }
        if let Some(session) = session.as_ref() {
            let _ = session.events().send(event);
        }
    }

    /// The incoming offer as a card in the TUI's colours, sized to the terminal, for the
    /// accept prompt.
    fn offer_card(&self, offer: &OfferKind) -> String {
        let width = crossterm::terminal::size().map_or(tui::MAX_WIDTH, |(width, _)| width);
        tui::offer_card(offer, self.opts.palette(), width)
    }

    /// The suspender of the running TUI, if it has started.
    fn suspender(&self) -> Option<Suspender> {
        self.session
            .lock()
            .ok()?
            .as_ref()
            .map(TuiSession::suspender)
    }
}

/// Wraps the terminal prompter: when the TUI is on screen, each question first suspends the
/// panel (clearing it and showing the cursor), asks with the ordinary line prompt or line
/// editor, and lets the panel resume below the answer.
pub struct CliPrompter<'a, P> {
    pub inner: P,
    pub tui: Option<&'a TuiRenderer>,
}

impl<P: Prompter> CliPrompter<'_, P> {
    fn suspender(&self) -> Option<Suspender> {
        self.tui.and_then(TuiRenderer::suspender)
    }
}

impl<P: Prompter> Prompter for CliPrompter<'_, P> {
    async fn confirm_verifier(&self, verifier: &str) -> bool {
        let Some(suspender) = self.suspender() else {
            return self.inner.confirm_verifier(verifier).await;
        };
        let _terminal = suspender.suspend().await;
        self.inner.confirm_verifier(verifier).await
    }

    async fn accept_offer(&self, offer: &OfferKind) -> bool {
        let (Some(tui), Some(suspender)) = (self.tui, self.suspender()) else {
            return self.inner.accept_offer(offer).await;
        };
        let _terminal = suspender.suspend().await;
        // The panel is gone while we ask; the card says what is being accepted, and stays in
        // scrollback above the answer like Python's question does.
        eprint!("{}", tui.offer_card(offer));
        self.inner.accept_offer(offer).await
    }

    async fn input_code(&self, lister: NameplateLister, code_length: usize) -> Option<String> {
        let Some(suspender) = self.suspender() else {
            return self.inner.input_code(lister, code_length).await;
        };
        let _terminal = suspender.suspend().await;
        self.inner.input_code(lister, code_length).await
    }
}
