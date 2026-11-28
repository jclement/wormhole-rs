//! Progress reporting. `transfer` emits [`Event`]s; a ratatui TUI or a plain line printer
//! renders them, chosen by whether stdout is a terminal. See DESIGN.md §"ui".

mod events;
pub mod plain;
pub mod theme;
pub mod tui;

pub use events::{Direction, Event, OfferKind, TransitPath};
