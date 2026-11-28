//! The reliable OPEN/DATA/CLOSE stream (upstream calls it L4; `outbound.py`, `inbound.py`):
//! every sequenced record we send stays queued until the peer ACKs it and is replayed, in
//! order, on each new connection; on the receiving side a high-water mark drops replays we
//! have already processed.
//!
//! Also the send window: subchannel writers reserve bytes before queueing DATA and the
//! bytes are released when the peer ACKs them, so the replay queue (which must survive a
//! reconnection) is bounded and writers feel backpressure. Python's queue is unbounded.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use super::DilationError;
use super::record::Record;

/// Sequenced records we have sent and the peer has not acknowledged yet.
#[derive(Default)]
pub struct Outbound {
    queue: VecDeque<Arc<Record>>,
    next_seqnum: u32,
    exhausted: bool,
}

impl Outbound {
    /// Assigns the next sequence number, queues the record `make` builds with it, and
    /// returns it for sending. Fails once 2^32 records have been sent (sequence numbers are
    /// 4 bytes and do not wrap; Python fails the same way).
    pub fn push(&mut self, make: impl FnOnce(u32) -> Record) -> Result<Arc<Record>, DilationError> {
        if self.exhausted {
            return Err(DilationError::Protocol("sequence numbers exhausted".into()));
        }
        let record = Arc::new(make(self.next_seqnum));
        debug_assert_eq!(record.seqnum(), Some(self.next_seqnum));
        match self.next_seqnum.checked_add(1) {
            Some(next) => self.next_seqnum = next,
            None => self.exhausted = true,
        }
        self.queue.push_back(Arc::clone(&record));
        Ok(record)
    }

    /// Retires every queued record with a sequence number up to `seqnum` and returns how
    /// many DATA payload bytes that freed (to release from the send window).
    pub fn ack(&mut self, seqnum: u32) -> usize {
        let mut freed = 0;
        while let Some(front) = self.queue.front() {
            if front.seqnum().is_none_or(|s| s > seqnum) {
                break;
            }
            if let Record::Data { data, .. } = &**front {
                freed += data.len();
            }
            self.queue.pop_front();
        }
        freed
    }

    /// Everything still unacknowledged, oldest first, for replay on a new connection.
    pub fn unacked(&self) -> impl Iterator<Item = &Arc<Record>> {
        self.queue.iter()
    }
}

/// The receive side: the highest sequence number processed (and ACKed) so far.
#[derive(Default)]
pub struct Inbound {
    highest: Option<u32>,
}

impl Inbound {
    /// Whether a record with `seqnum` is new; if so it becomes the high-water mark. Old
    /// records are replays after a reconnection: ACK them again, but do not process them.
    pub fn accept(&mut self, seqnum: u32) -> bool {
        if self.highest.is_some_and(|h| seqnum <= h) {
            return false;
        }
        self.highest = Some(seqnum);
        true
    }
}

/// Unacknowledged outbound bytes across all subchannels, shared by writers and the manager.
pub struct Window {
    state: Mutex<WindowState>,
}

struct WindowState {
    in_flight: usize,
    limit: usize,
    waiters: Vec<Waker>,
    closed: bool,
}

impl Window {
    pub fn new(limit: usize) -> Arc<Window> {
        Arc::new(Window {
            state: Mutex::new(WindowState {
                in_flight: 0,
                limit: limit.max(1),
                waiters: Vec::new(),
                closed: false,
            }),
        })
    }

    /// Reserves up to `want` bytes (at least one when any is free). Pending while the window
    /// is full; `Err` once it is closed.
    pub fn poll_reserve(&self, cx: &mut Context<'_>, want: usize) -> Poll<Result<usize, ()>> {
        let mut state = self.lock();
        if state.closed {
            return Poll::Ready(Err(()));
        }
        let free = state.limit.saturating_sub(state.in_flight);
        if free == 0 {
            if !state.waiters.iter().any(|w| w.will_wake(cx.waker())) {
                state.waiters.push(cx.waker().clone());
            }
            return Poll::Pending;
        }
        let granted = want.min(free);
        state.in_flight += granted;
        Poll::Ready(Ok(granted))
    }

    /// Returns `bytes` to the window and wakes waiting writers.
    pub fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let waiters = {
            let mut state = self.lock();
            state.in_flight = state.in_flight.saturating_sub(bytes);
            std::mem::take(&mut state.waiters)
        };
        waiters.into_iter().for_each(Waker::wake);
    }

    /// Fails every current and future reservation.
    pub fn close(&self) {
        let waiters = {
            let mut state = self.lock();
            state.closed = true;
            std::mem::take(&mut state.waiters)
        };
        waiters.into_iter().for_each(Waker::wake);
    }

    fn lock(&self) -> MutexGuard<'_, WindowState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Waker;

    fn data(seqnum: u32, len: usize) -> Record {
        Record::Data {
            seqnum,
            scid: 1,
            data: vec![0; len],
        }
    }

    #[test]
    fn acks_retire_in_order_and_free_data_bytes() {
        let mut out = Outbound::default();
        out.push(|seqnum| Record::Open {
            seqnum,
            scid: 1,
            subprotocol: "x".into(),
        })
        .unwrap();
        out.push(|s| data(s, 10)).unwrap();
        out.push(|s| data(s, 20)).unwrap();
        out.push(|seqnum| Record::Close { seqnum, scid: 1 })
            .unwrap();
        assert_eq!(out.ack(1), 10);
        assert_eq!(out.unacked().count(), 2);
        assert_eq!(out.ack(1), 0); // a repeated ACK is harmless
        assert_eq!(out.ack(3), 20);
        assert_eq!(out.unacked().count(), 0);
        let replay: Vec<_> = {
            out.push(|s| data(s, 1)).unwrap();
            out.unacked().map(|r| r.seqnum()).collect()
        };
        assert_eq!(replay, vec![Some(4)]);
    }

    #[test]
    fn sequence_numbers_never_wrap() {
        let mut out = Outbound {
            next_seqnum: u32::MAX,
            ..Outbound::default()
        };
        assert!(out.push(|s| data(s, 1)).is_ok());
        assert!(out.push(|s| data(s, 1)).is_err());
    }

    #[test]
    fn inbound_drops_replays() {
        let mut inbound = Inbound::default();
        assert!(inbound.accept(0));
        assert!(inbound.accept(1));
        assert!(!inbound.accept(1));
        assert!(!inbound.accept(0));
        assert!(inbound.accept(5)); // gaps are allowed, as upstream allows them
        assert!(!inbound.accept(3));
    }

    #[test]
    fn window_blocks_when_full_and_wakes_on_release() {
        let window = Window::new(10);
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(window.poll_reserve(&mut cx, 7), Poll::Ready(Ok(7)));
        assert_eq!(window.poll_reserve(&mut cx, 7), Poll::Ready(Ok(3)));
        assert_eq!(window.poll_reserve(&mut cx, 1), Poll::Pending);
        window.release(5);
        assert_eq!(window.poll_reserve(&mut cx, 9), Poll::Ready(Ok(5)));
        window.close();
        assert_eq!(window.poll_reserve(&mut cx, 1), Poll::Ready(Err(())));
    }
}
