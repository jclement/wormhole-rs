//! Subchannels (upstream L5, `_dilation/subchannel.py`) as tokio byte streams.
//!
//! A [`Subchannel`] is `AsyncRead + AsyncWrite`. Its close semantics are upstream's
//! *half-close* protocol, which is what a tokio stream naturally is:
//!
//! - `shutdown()` (or dropping the handle) sends CLOSE: we write no more, but keep reading;
//! - the peer's CLOSE is end-of-file on the read side; we may keep writing until we close;
//! - the subchannel is gone once both CLOSEs have crossed.
//!
//! A Python peer whose protocol is not half-closeable answers our CLOSE with its own at
//! once, so after `shutdown()` we may see EOF before the peer has written everything it
//! might have liked to: that is Python's documented full-close behaviour, not data loss.
//!
//! The handle never touches the network. Writes reserve room in the shared send
//! [`Window`] and hand bytes to the manager task; reads drain a buffer the manager fills.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use super::budget::Charge;
use super::manager::Command;
use super::noise::NOISE_MAX_PAYLOAD;
use super::record::DATA_HEADER_LEN;
use super::reliable::{Window, data_cost};

/// The largest DATA payload we send: one record then fits one Noise message.
pub const MAX_DATA_CHUNK: usize = NOISE_MAX_PAYLOAD - DATA_HEADER_LEN;

/// The inbound side of one subchannel, shared between its handle and the manager.
pub struct Shared {
    state: Mutex<SharedState>,
}

#[derive(Default)]
struct SharedState {
    /// Received chunks, each with its charge against the receive budget; a chunk's charge
    /// shrinks as it is read and is released when the chunk is dropped (finding r2#1).
    buffer: VecDeque<(Vec<u8>, Charge)>,
    /// Bytes of `buffer[0]` already read.
    offset: usize,
    buffered: usize,
    /// Set by the manager when this buffer pushed past the limit; the reader clears it and
    /// tells the manager once it has drained half.
    over_limit: bool,
    limit: usize,
    remote_closed: bool,
    /// Set when dilation stops: reads fail (after buffered data), writes fail.
    failed: Option<String>,
    read_waker: Option<Waker>,
}

impl Shared {
    pub fn new(limit: usize) -> Arc<Shared> {
        Arc::new(Shared {
            state: Mutex::new(SharedState {
                limit: limit.max(1),
                ..SharedState::default()
            }),
        })
    }

    /// Manager: appends inbound bytes and the budget charge that covers them. Returns
    /// `true` if the buffer is now over its limit, meaning the manager should stop reading
    /// the connection until it drains.
    pub fn push(&self, data: Vec<u8>, charge: Charge) -> bool {
        let mut state = self.lock();
        if !data.is_empty() {
            state.buffered += data.len();
            state.buffer.push_back((data, charge));
        }
        if let Some(waker) = state.read_waker.take() {
            waker.wake();
        }
        state.over_limit = state.buffered >= state.limit;
        state.over_limit
    }

    /// Manager: whether this buffer is still over its limit.
    pub fn is_over_limit(&self) -> bool {
        self.lock().over_limit
    }

    /// Manager: the peer sent CLOSE; reads end after the buffered bytes.
    pub fn remote_close(&self) {
        let mut state = self.lock();
        state.remote_closed = true;
        if let Some(waker) = state.read_waker.take() {
            waker.wake();
        }
    }

    /// Manager: dilation has stopped.
    pub fn fail(&self, reason: &str) {
        let mut state = self.lock();
        state.failed.get_or_insert_with(|| reason.to_owned());
        if let Some(waker) = state.read_waker.take() {
            waker.wake();
        }
    }

    /// Manager: the handle is gone; nobody will read what is buffered.
    pub fn discard(&self) {
        let mut state = self.lock();
        state.buffer.clear();
        state.buffered = 0;
        state.offset = 0;
        state.over_limit = false;
    }

    fn lock(&self) -> MutexGuard<'_, SharedState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// One subchannel: a reliable, ordered, encrypted byte stream to the peer that survives
/// reconnections. See the module docs for close semantics.
pub struct Subchannel {
    scid: u32,
    subprotocol: String,
    shared: Arc<Shared>,
    window: Arc<Window>,
    commands: mpsc::UnboundedSender<Command>,
    closed: bool,
}

impl Subchannel {
    pub(super) fn new(
        scid: u32,
        subprotocol: String,
        shared: Arc<Shared>,
        window: Arc<Window>,
        commands: mpsc::UnboundedSender<Command>,
    ) -> Subchannel {
        Subchannel {
            scid,
            subprotocol,
            shared,
            window,
            commands,
            closed: false,
        }
    }

    /// The subprotocol name given when the subchannel was opened.
    pub fn subprotocol(&self) -> &str {
        &self.subprotocol
    }

    /// The subchannel id on the wire (odd: opened by the leader, even: by the follower).
    /// For logs and debugging only.
    pub fn id(&self) -> u32 {
        self.scid
    }

    fn broken(reason: &str) -> io::Error {
        io::Error::new(io::ErrorKind::BrokenPipe, reason.to_owned())
    }
}

impl AsyncRead for Subchannel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut state = this.shared.lock();
        let start = state.offset;
        if let Some((front, charge)) = state.buffer.front_mut() {
            let n = (front.len() - start).min(buf.remaining());
            buf.put_slice(&front[start..start + n]);
            let finished = start + n == front.len();
            charge.release(n);
            state.offset += n;
            state.buffered -= n;
            if finished {
                state.buffer.pop_front();
                state.offset = 0;
            }
            if state.over_limit && state.buffered <= state.limit / 2 {
                state.over_limit = false;
                let _ = this.commands.send(Command::Drained);
            }
            return Poll::Ready(Ok(()));
        }
        if state.remote_closed {
            return Poll::Ready(Ok(())); // end of file
        }
        if let Some(reason) = &state.failed {
            return Poll::Ready(Err(Self::broken(reason)));
        }
        state.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for Subchannel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Err(Self::broken("subchannel is closed for writing")));
        }
        if let Some(reason) = &this.shared.lock().failed {
            return Poll::Ready(Err(Self::broken(reason)));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // The window counts what the replay queue will hold, record overhead included.
        let overhead = data_cost(0);
        let want = data_cost(buf.len().min(MAX_DATA_CHUNK));
        let granted = match ready!(this.window.poll_reserve(cx, data_cost(1), want)) {
            Ok(granted) => granted,
            Err(()) => return Poll::Ready(Err(Self::broken("dilation has stopped"))),
        };
        let payload = granted - overhead;
        let command = Command::Data {
            scid: this.scid,
            data: buf[..payload].to_vec(),
        };
        if this.commands.send(command).is_err() {
            this.window.release(granted);
            return Poll::Ready(Err(Self::broken("dilation has stopped")));
        }
        Poll::Ready(Ok(payload))
    }

    /// Bytes are queued for reliable delivery as soon as `poll_write` accepts them; there is
    /// nothing further to flush.
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Sends CLOSE (once). Reading continues until the peer's CLOSE.
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.closed {
            this.closed = true;
            let _ = this.commands.send(Command::Close { scid: this.scid });
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for Subchannel {
    /// Closes our side (if `shutdown` was not called) and stops buffering inbound data.
    fn drop(&mut self) {
        let _ = self.commands.send(Command::Dropped {
            scid: self.scid,
            send_close: !self.closed,
        });
    }
}

impl std::fmt::Debug for Subchannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Subchannel")
            .field("id", &self.scid)
            .field("subprotocol", &self.subprotocol)
            .finish()
    }
}

/// Accepts the subchannels the peer opens for one subprotocol name.
pub struct SubchannelListener {
    subprotocol: String,
    incoming: mpsc::UnboundedReceiver<Subchannel>,
    /// Keeps the dilation task alive while someone is listening.
    _keepalive: mpsc::UnboundedSender<Command>,
}

impl SubchannelListener {
    pub(super) fn new(
        subprotocol: String,
        incoming: mpsc::UnboundedReceiver<Subchannel>,
        keepalive: mpsc::UnboundedSender<Command>,
    ) -> Self {
        SubchannelListener {
            subprotocol,
            incoming,
            _keepalive: keepalive,
        }
    }

    /// The next subchannel the peer opened, or `None` once dilation has stopped.
    pub async fn accept(&mut self) -> Option<Subchannel> {
        self.incoming.recv().await
    }

    /// The subprotocol name this listener accepts.
    pub fn subprotocol(&self) -> &str {
        &self.subprotocol
    }
}
