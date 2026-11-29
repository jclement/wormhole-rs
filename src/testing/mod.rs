//! In-process test servers: a minimal mailbox (rendezvous) server and a transit relay, so the
//! integration tests in `tests/` exercise the real client code over real sockets with no
//! network and no docker, plus a canned-response HTTP server for `update` and a fake Tor
//! (SOCKS proxy and control port). Not part of the public API; hidden from docs.

pub mod http;
pub mod mailbox;
pub mod relay;
pub mod tor;
