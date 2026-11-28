//! `wormhole send`: offer a text message, a file or a directory, following upstream
//! `cli/cmd_send.py` step for step:
//!
//! 1. Build the offer first (stat the file, or zip the directory), so its summary shows
//!    before the code, as Python prints "Sending 5.2 MB file named 'x'" first.
//! 2. Allocate a code (or use `--code`, or `0-` for `-0`), show it, wait for the peer.
//! 3. With `--verify`, ask the user to compare verifiers; "no" sends
//!    `{"error": "sender rejected verification check, abandoned transfer"}`.
//! 4. For files and directories: send our `{"transit": ...}` hints, then the offer.
//! 5. Read peer messages until the answer: `{"error"}` aborts, `{"transit"}` adds hints.
//! 6. On `file_ack: ok`, connect transit, stream the bytes in [`RECORD_SIZE`] records while
//!    hashing them, then wait for the receiver's `{"ack": "ok", "sha256": ...}` and check
//!    the hash.

use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, BufReader};

use super::messages::{
    Answer, DIRECTORY_MODE, Offer, PeerMessage, TransitAck, error_message, offer_message,
    transit_message,
};
use super::zipdir::{BuiltZip, build_zip};
use super::{
    CancelToken, EventSink, ProgressThrottle, Prompter, RECORD_SIZE, TransferConfig, TransferError,
    ask, cancelled_or, close_with, establish, hex_lower, report_welcome, transit_event,
};
use crate::core::Wormhole;
use crate::transit::hints::extend_bounded;
use crate::transit::{RecordPipe, Transit, TransitKey, TransitMessage, TransitRole};
use crate::ui::{Direction, Event, OfferKind};

/// Most transit routes (direct hints plus nested relay routes) kept across all of the
/// receiver's `transit` messages (findings 2 and r2#6). One message is bounded by the
/// wormhole's budgets, but a peer may send many, and one relay hint may nest many routes; the
/// connect race dials at most 32 direct and 8 relay routes anyway, so the rest would only
/// cost memory.
const MAX_PEER_ROUTES: usize = 256;

/// What to send.
#[derive(Debug, Clone)]
pub enum SendWhat {
    /// A text message (`--text`); it travels inside the offer, no transit.
    Text(String),
    /// A file or directory path as the user typed it (relative paths resolve against
    /// `SendOptions::cwd`).
    Path(PathBuf),
}

/// `wormhole send` options.
#[derive(Debug, Clone)]
pub struct SendOptions {
    /// Use this code instead of allocating one (`--code`; `"0-"` for `-0`).
    pub code: Option<String>,
    /// Words in an allocated code (`--code-length`, default 2).
    pub code_length: usize,
    /// Ask the user to confirm the verifier before sending (`--verify`).
    pub verify: bool,
    /// Directory relative paths are resolved against.
    pub cwd: PathBuf,
}

/// Sends `what` and returns once the receiver has confirmed it (for files and
/// directories, with a matching sha256).
pub async fn send<P: Prompter>(
    config: &TransferConfig,
    what: SendWhat,
    options: &SendOptions,
    events: &dyn EventSink,
    prompter: &P,
    cancel: &CancelToken,
) -> Result<(), TransferError> {
    let payload = prepare(what, &options.cwd, events, cancel).await?;
    events.emit(Event::ConnectingMailbox {
        url: config.mailbox_url.clone(),
    });
    let rendezvous = cancel
        .guard(Wormhole::connect(config.wormhole_config()))
        .await?;
    report_welcome(rendezvous.welcome(), events);
    let pending = match &options.code {
        Some(code) => cancel.guard(rendezvous.use_code(code)).await?,
        None => {
            cancel
                .guard(rendezvous.allocate_code(options.code_length))
                .await?
        }
    };
    events.emit(Event::Code(pending.code().to_owned()));
    let mut wormhole = establish(pending, events, cancel).await?;
    let result = send_established(
        &mut wormhole,
        config,
        payload,
        options,
        events,
        prompter,
        cancel,
    )
    .await;
    close_with(wormhole, result).await
}

/// What we will put on the wire, prepared before connecting.
enum Payload {
    Text(String),
    File {
        path: PathBuf,
        offer: Offer,
        size: u64,
    },
    Directory {
        zip: BuiltZip,
        offer: Offer,
    },
}

impl Payload {
    fn offer(&self) -> Offer {
        match self {
            Payload::Text(text) => Offer::Message(text.clone()),
            Payload::File { offer, .. } | Payload::Directory { offer, .. } => offer.clone(),
        }
    }
}

/// Builds the offer (zipping a directory if need be) and reports it.
async fn prepare(
    what: SendWhat,
    cwd: &Path,
    events: &dyn EventSink,
    cancel: &CancelToken,
) -> Result<Payload, TransferError> {
    let (payload, kind) = match what {
        SendWhat::Text(text) => {
            // Python reports len(text), a count of characters.
            let kind = OfferKind::Text {
                length: text.chars().count(),
            };
            (Payload::Text(text), kind)
        }
        SendWhat::Path(path) => prepare_path(&path, cwd, cancel).await?,
    };
    events.emit(Event::Offer {
        direction: Direction::Sending,
        kind,
    });
    Ok(payload)
}

async fn prepare_path(
    path: &Path,
    cwd: &Path,
    cancel: &CancelToken,
) -> Result<(Payload, OfferKind), TransferError> {
    let joined = cwd.join(path);
    let name = offered_name(&joined).ok_or_else(|| {
        TransferError::Usage(format!(
            "Cannot send: '{}' has no usable name",
            path.display()
        ))
    })?;
    // Like Python: the *name* is what the user typed (a symlink's own name), the
    // *content* is what it resolves to.
    let meta = tokio::fs::metadata(&joined).await.map_err(|_| {
        TransferError::Usage(format!(
            "Cannot send: no file/directory named '{}'",
            path.display()
        ))
    })?;
    if meta.is_file() {
        let size = meta.len();
        let offer = Offer::File {
            filename: name.clone(),
            filesize: size,
        };
        let kind = OfferKind::File { name, size };
        return Ok((
            Payload::File {
                path: joined,
                offer,
                size,
            },
            kind,
        ));
    }
    if meta.is_dir() {
        let temp_dir = std::env::temp_dir();
        let source = joined.clone();
        // The zip work checks the token itself (a blocking task cannot be dropped), and we
        // wait for it so its temp file is cleaned up before we return (finding 9).
        let token = cancel.clone();
        let zip = tokio::task::spawn_blocking(move || {
            build_zip(&source, &temp_dir, &|| token.is_cancelled())
        })
        .await
        .map_err(|err| TransferError::Protocol(format!("zip task failed: {err}")))?
        .map_err(cancelled_or)?;
        let offer = Offer::Directory {
            mode: DIRECTORY_MODE.into(),
            dirname: name.clone(),
            zipsize: zip.zip_size,
            numbytes: zip.total_bytes,
            numfiles: zip.file_count,
        };
        let kind = OfferKind::Directory {
            name,
            zip_size: zip.zip_size,
            total_bytes: zip.total_bytes,
            file_count: zip.file_count,
        };
        return Ok((Payload::Directory { zip, offer }, kind));
    }
    Err(TransferError::Usage(format!(
        "'{}' is neither file nor directory",
        path.display()
    )))
}

/// The name to offer: the last component of the lexically normalised path, as Python's
/// `basename(normpath(join(cwd, what)))` (so `dir/`, `./dir` and `dir/.` all offer `dir`).
pub fn offered_name(path: &Path) -> Option<String> {
    let mut normal: Vec<&std::ffi::OsStr> = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => normal.push(part),
            Component::ParentDir => {
                normal.pop();
            }
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }
    normal
        .last()
        .map(|name| name.to_string_lossy().into_owned())
}

/// Everything after the key is confirmed; any error here closes the mailbox "errory".
async fn send_established<P: Prompter>(
    wormhole: &mut Wormhole,
    config: &TransferConfig,
    payload: Payload,
    options: &SendOptions,
    events: &dyn EventSink,
    prompter: &P,
    cancel: &CancelToken,
) -> Result<(), TransferError> {
    if options.verify {
        let verifier = hex_lower(&wormhole.verifier());
        if !ask(cancel, prompter.confirm_verifier(&verifier)).await? {
            let reason = "sender rejected verification check, abandoned transfer";
            cancel
                .guard(wormhole.send_json(&error_message(reason)))
                .await?;
            return Err(TransferError::Rejected(reason.into()));
        }
    }
    let transit = match payload {
        Payload::Text(_) => None,
        _ => {
            let transit = cancel
                .guard(Transit::new(TransitRole::Sender, config.transit.clone()))
                .await?;
            let hints = transit_message(&transit.message())
                .map_err(|err| TransferError::Protocol(format!("encoding hints: {err}")))?;
            cancel.guard(wormhole.send_json(&hints)).await?;
            Some(transit)
        }
    };
    cancel
        .guard(wormhole.send_json(&offer_message(&payload.offer())))
        .await?;
    let (answer, peer_hints) = await_answer(wormhole, cancel).await?;
    match (payload, transit) {
        (Payload::Text(_), _) => {
            if !matches!(&answer, Answer::MessageAck(ack) if ack == "ok") {
                return Err(TransferError::Protocol(format!(
                    "error sending text: {}",
                    answer.to_json()
                )));
            }
            events.emit(Event::Done {
                saved_to: None,
                sha256: None,
            });
            Ok(())
        }
        (payload, Some(transit)) => {
            if !matches!(&answer, Answer::FileAck(ack) if ack == "ok") {
                return Err(TransferError::Protocol(format!(
                    "ambiguous response from remote, transfer abandoned: {}",
                    answer.to_json()
                )));
            }
            let key = TransitKey::from_slice(
                &wormhole.derive_key(&format!("{}/transit-key", crate::APPID), 32),
            )?;
            let pipe = cancel.guard(transit.connect(&key, &peer_hints)).await?;
            events.emit(transit_event(pipe.path()));
            let sha256 = stream_payload(pipe, payload, events, cancel).await?;
            events.emit(Event::Done {
                saved_to: None,
                sha256: Some(sha256),
            });
            Ok(())
        }
        (_, None) => unreachable!("file and directory payloads always have a transit"),
    }
}

/// Reads peer messages until the answer, collecting the receiver's transit hints on the
/// way. Python checks `error` first, then `transit`, then `answer` in each message.
async fn await_answer(
    wormhole: &mut Wormhole,
    cancel: &CancelToken,
) -> Result<(Answer, TransitMessage), TransferError> {
    let mut peer_hints = TransitMessage {
        abilities: Vec::new(),
        hints: Vec::new(),
    };
    loop {
        let message = PeerMessage::parse(&cancel.guard(wormhole.receive_json()).await?);
        if let Some(error) = message.error {
            return Err(TransferError::PeerError(error));
        }
        match message.transit {
            Some(Ok(hints)) => merge_hints(&mut peer_hints, hints),
            Some(Err(err)) => {
                return Err(TransferError::Protocol(format!(
                    "the receiver sent unusable transit hints: {err}"
                )));
            }
            None => {}
        }
        if let Some(answer) = message.answer {
            return Ok((answer, peer_hints));
        }
    }
}

/// Folds another `transit` message into what we have: its abilities replace ours (Python keeps
/// the latest), its new routes are appended up to [`MAX_PEER_ROUTES`] and the excess and
/// repeats dropped.
fn merge_hints(into: &mut TransitMessage, more: TransitMessage) {
    into.abilities = more.abilities;
    extend_bounded(&mut into.hints, more.hints, MAX_PEER_ROUTES);
}

/// Streams the file or zip, then checks the receiver's ack. Returns our sha256 hex.
async fn stream_payload(
    mut pipe: RecordPipe,
    payload: Payload,
    events: &dyn EventSink,
    cancel: &CancelToken,
) -> Result<String, TransferError> {
    // Keep the zip's guard alive until the stream is done; it deletes the temp file.
    let (path, size, _zip_guard) = match payload {
        Payload::File { path, size, .. } => (path, size, None),
        Payload::Directory { zip, offer } => {
            let size = match offer {
                Offer::Directory { zipsize, .. } => zipsize,
                _ => zip.zip_size,
            };
            (zip.temp.path().to_owned(), size, Some(zip))
        }
        Payload::Text(_) => unreachable!("text never streams"),
    };
    let file = tokio::fs::File::open(&path)
        .await
        .map_err(TransferError::io(format!("opening {}", path.display())))?;
    let sha256 = cancel
        .guard(send_bytes(&mut pipe, file, size, events))
        .await?;
    let ack_bytes = cancel.guard(pipe.receive_record()).await?;
    let _ = pipe.close().await;
    let ack = TransitAck::from_bytes(&ack_bytes).map_err(|_| {
        TransferError::Protocol(format!(
            "Transfer failed (remote says: {:?})",
            String::from_utf8_lossy(&ack_bytes)
        ))
    })?;
    if ack.ack != "ok" {
        return Err(TransferError::Protocol(format!(
            "Transfer failed (remote says: {:?})",
            String::from_utf8_lossy(&ack_bytes)
        )));
    }
    match ack.sha256 {
        Some(theirs) if theirs != sha256 => Err(TransferError::HashMismatch),
        _ => Ok(sha256),
    }
}

/// Sends exactly `size` bytes of `file` as records, hashing as it goes. The size was
/// promised in the offer; a file that shrank meanwhile is an error, and one that grew is
/// cut at the promise, since the receiver stops there.
async fn send_bytes(
    pipe: &mut RecordPipe,
    file: tokio::fs::File,
    size: u64,
    events: &dyn EventSink,
) -> Result<String, TransferError> {
    let mut reader = BufReader::with_capacity(1 << 20, file);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; RECORD_SIZE];
    let mut throttle = ProgressThrottle::new(size);
    let mut sent = 0u64;
    throttle.update(events, 0);
    while sent < size {
        let want = usize::try_from((size - sent).min(RECORD_SIZE as u64)).unwrap_or(RECORD_SIZE);
        let chunk = &mut buf[..want];
        reader
            .read_exact(chunk)
            .await
            .map_err(|err| TransferError::Io {
                context: "reading the file being sent (did it shrink?)".into(),
                source: err,
            })?;
        hasher.update(&*chunk);
        pipe.send_record(chunk).await?;
        sent += want as u64;
        throttle.update(events, sent);
    }
    Ok(hex_lower(&hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offered_name_matches_python_basename_of_normpath() {
        assert_eq!(
            offered_name(Path::new("/home/me/file.txt")).as_deref(),
            Some("file.txt")
        );
        assert_eq!(
            offered_name(Path::new("/home/me/dir/")).as_deref(),
            Some("dir")
        );
        assert_eq!(
            offered_name(Path::new("/home/me/dir/.")).as_deref(),
            Some("dir")
        );
        assert_eq!(
            offered_name(Path::new("/home/me/dir/sub/..")).as_deref(),
            Some("dir")
        );
        assert_eq!(offered_name(Path::new("/")), None);
    }

    /// Finding 2: a receiver sending transit message after transit message must not grow
    /// our hint list without bound.
    #[test]
    fn accumulated_peer_hints_are_capped() {
        use crate::transit::{DirectHint, Hint};
        let batch = |n: usize| TransitMessage {
            abilities: vec![format!("batch-{n}")],
            hints: (0..100)
                .map(|port| Hint::Direct(DirectHint::new(format!("10.0.0.{n}"), port)))
                .collect(),
        };
        let mut all = TransitMessage {
            abilities: Vec::new(),
            hints: Vec::new(),
        };
        for n in 0..10 {
            merge_hints(&mut all, batch(n));
        }
        assert_eq!(all.hints.len(), MAX_PEER_ROUTES);
        assert_eq!(all.abilities, vec!["batch-9".to_owned()]);
    }

    /// Finding r2#6: nested relay routes count against the accumulated bound too, and
    /// repeats are not stored twice. Each message carries one relay hint with thousands of
    /// routes, which the outer-hint count alone let through.
    #[test]
    fn accumulated_nested_relay_routes_are_capped() {
        use crate::transit::{DirectHint, Hint, RelayHint};
        /// Total routes held: one per direct/Tor hint, one per nested relay route.
        fn route_total(hints: &[Hint]) -> usize {
            hints
                .iter()
                .map(|hint| match hint {
                    Hint::Relay(relay) => relay.hints.len(),
                    _ => 1,
                })
                .sum()
        }
        let batch = |n: u16| TransitMessage {
            abilities: Vec::new(),
            hints: vec![Hint::Relay(RelayHint {
                hints: (0..2000)
                    .map(|port| DirectHint::new(format!("relay-{n}.example"), port + 1))
                    .collect(),
            })],
        };
        let mut all = TransitMessage::default();
        for n in 0..50 {
            merge_hints(&mut all, batch(n));
        }
        assert!(
            route_total(&all.hints) <= MAX_PEER_ROUTES,
            "{} routes held",
            route_total(&all.hints)
        );

        let same = || TransitMessage {
            abilities: Vec::new(),
            hints: vec![Hint::Direct(DirectHint::new("10.0.0.1", 9))],
        };
        let mut all = TransitMessage::default();
        for _ in 0..10 {
            merge_hints(&mut all, same());
        }
        assert_eq!(all.hints.len(), 1, "duplicates are not accumulated");
    }
}
