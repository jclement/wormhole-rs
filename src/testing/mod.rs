//! In-process test servers: a minimal mailbox (rendezvous) server and a transit relay, so the
//! integration tests in `tests/` exercise the real client code over real sockets with no
//! network and no docker. Not part of the public API; hidden from docs.

pub mod mailbox;
pub mod relay;
