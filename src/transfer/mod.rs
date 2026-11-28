//! The file-transfer application protocol (text, file, directory) and `wormhole ssh`,
//! built on [`crate::core::Wormhole`] and [`crate::transit::RecordPipe`]. See DESIGN.md
//! §"transfer". Owned by the transfer worker (phase 2).
