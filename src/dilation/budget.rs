//! The byte budget for everything the peer can make us hold on the receiving side
//! (finding r2#1): records the reader has decrypted but the manager has not dispatched,
//! the frame being read, subprotocol names of opens waiting for a listener, and every
//! subchannel's receive buffer, all counted together.
//!
//! Counts alone were not enough: 64 queued records, 256 pending names or 4096 subchannels
//! could each be tens of megabytes. Every inbound byte is now charged when its frame is
//! read and the [`Charge`] travels with the bytes (reader queue → pending open or
//! subchannel buffer), shrinking as they are consumed and released when dropped. When the
//! budget is spent the reader stops reading the connection until something is released:
//! the same backpressure as upstream's "pause when a subchannel is full", now with a bound.
//!
//! It is a semaphore of bytes: waiting is fair and cancel-safe, and a dropped permit
//! releases exactly what it held, so a connection torn down mid-frame leaks nothing.

use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::DilationError;

/// The smallest budget we accept: two full Noise messages, so a record of the largest
/// size an ordinary peer sends (one Noise message, charged twice, see
/// [`Budget::reserve_frame`]) always fits.
pub const MIN_BUDGET: usize = 2 * super::noise::NOISE_MAX_CIPHERTEXT;

/// The shared pool of inbound bytes.
pub struct Budget {
    semaphore: Arc<Semaphore>,
    limit: usize,
}

impl Budget {
    /// A budget of `limit` bytes (at least [`MIN_BUDGET`]).
    pub fn new(limit: usize) -> Arc<Budget> {
        let limit = limit.clamp(MIN_BUDGET, Semaphore::MAX_PERMITS);
        Arc::new(Budget {
            semaphore: Arc::new(Semaphore::new(limit)),
            limit,
        })
    }

    /// Waits until a frame of `len` bytes can be read and returns its charge. The frame is
    /// charged twice its length because its ciphertext and plaintext (and then the parsed
    /// payload) briefly coexist; the caller shrinks the charge to what it keeps. A frame
    /// that could never fit is [`DilationError::RecordTooLarge`].
    pub async fn reserve_frame(&self, len: usize) -> Result<Charge, DilationError> {
        let cost = len.saturating_mul(2);
        let too_large = || DilationError::RecordTooLarge {
            len,
            limit: self.limit / 2,
        };
        if cost > self.limit {
            return Err(too_large());
        }
        let permits = u32::try_from(cost).map_err(|_| too_large())?;
        let permit = Arc::clone(&self.semaphore)
            .acquire_many_owned(permits)
            .await
            .map_err(|_| DilationError::Stopped("receive budget closed".into()))?;
        Ok(Charge(permit))
    }

    /// Bytes currently charged, for tests.
    #[cfg(test)]
    pub fn in_use(&self) -> usize {
        self.limit - self.semaphore.available_permits()
    }
}

/// Bytes held against a [`Budget`]; released when dropped.
pub struct Charge(OwnedSemaphorePermit);

impl Charge {
    /// How many bytes this charge holds.
    pub fn bytes(&self) -> usize {
        self.0.num_permits()
    }

    /// Gives back `bytes` (or everything, if it holds less).
    pub fn release(&mut self, bytes: usize) {
        drop(self.0.split(bytes.min(self.bytes())));
    }

    /// Keeps only `bytes`, giving back the rest.
    pub fn shrink_to(&mut self, bytes: usize) {
        self.release(self.bytes().saturating_sub(bytes));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn charges_follow_the_bytes() {
        let budget = Budget::new(MIN_BUDGET);
        let mut charge = budget.reserve_frame(1000).await.unwrap();
        assert_eq!(budget.in_use(), 2000);
        charge.shrink_to(600);
        assert_eq!(budget.in_use(), 600);
        charge.release(100);
        assert_eq!((charge.bytes(), budget.in_use()), (500, 500));
        drop(charge);
        assert_eq!(budget.in_use(), 0);
    }

    #[tokio::test]
    async fn a_full_budget_waits_and_an_impossible_frame_fails() {
        let budget = Budget::new(MIN_BUDGET);
        let half = MIN_BUDGET / 2;
        let held = budget.reserve_frame(half).await.unwrap();
        let waiting = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            budget.reserve_frame(1),
        )
        .await;
        assert!(waiting.is_err(), "the budget is spent");
        drop(held);
        assert!(budget.reserve_frame(half).await.is_ok());
        assert!(matches!(
            budget.reserve_frame(half + 1).await,
            Err(DilationError::RecordTooLarge { .. })
        ));
    }
}
