//! `wormhole receive`: accept a text message, file or directory, following upstream
//! `cli/cmd_receive.py`:
//!
//! 1. Get a code: given on the command line, allocated here (`--allocate`, the sender then
//!    types it), or typed at a prompt with tab completion.
//! 2. Wait for the key. With `--verify`, ask the user to compare verifiers before reading
//!    or sending anything else, so an impostor's text is never shown and our addresses never
//!    leave; "no" sends `{"error": "receiver rejected verification check, abandoned
//!    transfer"}`. Python only prints the verifier here. Then read messages: the sender's
//!    `transit` (answered at once with ours) and its `offer`.
//! 3. Text is printed and acknowledged. A file or directory is checked (destination name,
//!    overwrite policy, free space), shown, and accepted with `file_ack` (asking the user
//!    unless `--accept-file`) or refused with `{"error": "transfer rejected"}`.
//! 4. Data is written to a temporary name next to the destination, exactly `filesize` (or
//!    `zipsize`) bytes, hashed; a directory zip is then unpacked safely ([`super::zipdir`]).
//!    Only then is the result renamed into place and the `{"ack": "ok", "sha256"}` record
//!    sent.
//!
//! Destination rules are Python's `_decide_destname`: the sender's name is reduced to its
//! last path component; `-o` overrides it, and an existing directory given to `-o` receives
//! the transfer inside it; an existing destination is refused unless it is a file named by
//! `-o` (then it is replaced, but only after the new data is complete and verified; Python
//! deletes first). An existing *directory* is never replaced.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncWriteExt, BufWriter};

use super::messages::{
    Answer, Offer, PeerMessage, TransitAck, answer_message, error_message, transit_message,
};
use super::temp::TempPath;
use super::zipdir::{ExtractLimits, extract_zip, is_windows_prefix};
use super::{
    CancelToken, EventSink, NameplateLister, ProgressThrottle, Prompter, TransferConfig,
    TransferError, ask, cancelled_or, close_with, establish, hex_lower, report_welcome,
    transit_event,
};
use crate::core::{Rendezvous, Wormhole};
use crate::transit::{RecordPipe, Transit, TransitError, TransitKey, TransitRole};
use crate::ui::{Direction, Event, OfferKind};

/// The response every refusal sends the peer, as upstream's `TransferRejectedError`.
const REJECTED: &str = "transfer rejected";

/// Where the code comes from.
#[derive(Debug, Clone)]
pub enum CodeSource {
    /// Given on the command line (or `"0-"` for `-0`).
    Given(String),
    /// Allocate one here and show it; the sender types it (`--allocate`).
    Allocate { code_length: usize },
    /// Ask the user, with tab completion.
    Prompt { code_length: usize },
}

/// `wormhole receive` options.
#[derive(Debug, Clone)]
pub struct ReceiveOptions {
    pub code: CodeSource,
    /// Accept files and directories without asking (`--accept-file`).
    pub accept_file: bool,
    /// Ask the user to confirm the verifier before anything is shown or accepted
    /// (`--verify`). `accept_file` does not skip this.
    pub verify: bool,
    /// Destination override (`-o/--output-file`), relative to `cwd`.
    pub output: Option<PathBuf>,
    /// Refuse file and directory offers (`--only-text`). Upstream parses this flag but
    /// ignores it; we honour what its help text promises.
    pub only_text: bool,
    /// Directory relative destinations resolve against.
    pub cwd: PathBuf,
}

/// What arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    Text(String),
    File(PathBuf),
    Directory(PathBuf),
}

/// Receives one transfer.
pub async fn receive<P: Prompter>(
    config: &TransferConfig,
    options: &ReceiveOptions,
    events: &dyn EventSink,
    prompter: &P,
    cancel: &CancelToken,
) -> Result<Received, TransferError> {
    events.emit(Event::ConnectingMailbox {
        url: config.mailbox_url.clone(),
    });
    let mut rendezvous = cancel
        .guard(Wormhole::connect(config.wormhole_config()))
        .await?;
    report_welcome(rendezvous.welcome(), events);
    let pending = match &options.code {
        CodeSource::Given(code) => cancel.guard(rendezvous.use_code(code)).await?,
        CodeSource::Allocate { code_length } => {
            cancel.guard(rendezvous.allocate_code(*code_length)).await?
        }
        CodeSource::Prompt { code_length } => {
            let code = prompt_for_code(&mut rendezvous, *code_length, prompter, cancel).await?;
            cancel.guard(rendezvous.use_code(&code)).await?
        }
    };
    // Reported however the code was obtained, so the TUI shows it rather than "waiting for
    // a code…"; the plain renderer prints it only for --allocate, as Python does.
    events.emit(Event::Code(pending.code().to_owned()));
    let mut wormhole = establish(pending, events, cancel).await?;
    let result =
        receive_established(&mut wormhole, config, options, events, prompter, cancel).await;
    close_with(wormhole, result).await
}

/// Runs the prompt while answering its nameplate-list requests from the server.
async fn prompt_for_code<P: Prompter>(
    rendezvous: &mut Rendezvous,
    code_length: usize,
    prompter: &P,
    cancel: &CancelToken,
) -> Result<String, TransferError> {
    let (lister, mut requests) = NameplateLister::empty();
    let input = prompter.input_code(lister, code_length);
    tokio::pin!(input);
    loop {
        tokio::select! {
            code = &mut input => {
                // A prompter that saw Ctrl-C (a key press in raw mode) fires the token and
                // returns no code: that is a cancellation, not a missing code (finding 17).
                if cancel.is_cancelled() {
                    return Err(TransferError::Cancelled);
                }
                return code
                    .map(|code| code.trim().to_owned())
                    .filter(|code| !code.is_empty())
                    .ok_or_else(|| TransferError::Usage("no code was entered".into()));
            }
            Some(reply) = requests.next() => {
                let nameplates = rendezvous.list_nameplates().await.unwrap_or_default();
                let _ = reply.send(nameplates);
            }
            () = cancel.cancelled() => return Err(TransferError::Cancelled),
        }
    }
}

/// Everything after the key is confirmed.
async fn receive_established<P: Prompter>(
    wormhole: &mut Wormhole,
    config: &TransferConfig,
    options: &ReceiveOptions,
    events: &dyn EventSink,
    prompter: &P,
    cancel: &CancelToken,
) -> Result<Received, TransferError> {
    if options.verify {
        let verifier = hex_lower(&wormhole.verifier());
        if !ask(cancel, prompter.confirm_verifier(&verifier)).await? {
            let reason = "receiver rejected verification check, abandoned transfer";
            cancel
                .guard(wormhole.send_json(&error_message(reason)))
                .await?;
            return Err(TransferError::Rejected(reason.into()));
        }
    }
    let mut transit: Option<(Transit, crate::transit::TransitMessage)> = None;
    loop {
        let message = PeerMessage::parse(&cancel.guard(wormhole.receive_json()).await?);
        if let Some(error) = message.error {
            return Err(TransferError::PeerError(error));
        }
        match message.transit {
            // Like Python, only the first transit message counts.
            Some(Ok(hints)) if transit.is_none() => {
                let ours = cancel
                    .guard(Transit::new(TransitRole::Receiver, config.transit.clone()))
                    .await?;
                let reply = transit_message(&ours.message())
                    .map_err(|err| TransferError::Protocol(format!("encoding hints: {err}")))?;
                cancel.guard(wormhole.send_json(&reply)).await?;
                transit = Some((ours, hints));
            }
            Some(Err(err)) => {
                return Err(TransferError::Protocol(format!(
                    "the sender sent unusable transit hints: {err}"
                )));
            }
            _ => {}
        }
        if let Some(offer) = message.offer {
            let context = Context {
                wormhole,
                options,
                events,
                cancel,
            };
            return handle_offer(context, offer, transit, prompter).await;
        }
    }
}

/// The pieces every offer handler needs.
struct Context<'a> {
    wormhole: &'a mut Wormhole,
    options: &'a ReceiveOptions,
    events: &'a dyn EventSink,
    cancel: &'a CancelToken,
}

impl Context<'_> {
    /// Tells the peer why we stopped and returns the matching local error.
    async fn refuse(&mut self, response: &str, local: String) -> TransferError {
        let _ = self
            .cancel
            .guard(self.wormhole.send_json(&error_message(response)))
            .await;
        TransferError::Rejected(local)
    }
}

async fn handle_offer<P: Prompter>(
    mut ctx: Context<'_>,
    offer: Offer,
    transit: Option<(Transit, crate::transit::TransitMessage)>,
    prompter: &P,
) -> Result<Received, TransferError> {
    if let Offer::Message(text) = &offer {
        ctx.events.emit(Event::Offer {
            direction: Direction::Receiving,
            kind: OfferKind::Text {
                length: text.chars().count(),
            },
        });
        ctx.events.emit(Event::TextReceived(text.clone()));
        let ack = answer_message(&Answer::MessageAck("ok".into()));
        ctx.cancel.guard(ctx.wormhole.send_json(&ack)).await?;
        ctx.events.emit(Event::Done {
            saved_to: None,
            sha256: None,
        });
        return Ok(Received::Text(text.clone()));
    }
    let plan = match plan_bulk(&offer, ctx.options) {
        Ok(plan) => plan,
        Err((response, local)) => return Err(ctx.refuse(response, local).await),
    };
    if ctx.options.only_text {
        return Err(ctx
            .refuse(REJECTED, "refusing a file transfer (--only-text)".into())
            .await);
    }
    if let Err(local) = check_free_space(&plan) {
        return Err(ctx.refuse(REJECTED, local).await);
    }
    ctx.events.emit(Event::Offer {
        direction: Direction::Receiving,
        kind: plan.kind.clone(),
    });
    if !ctx.options.accept_file && !ask(ctx.cancel, prompter.accept_offer(&plan.kind)).await? {
        return Err(ctx.refuse(REJECTED, REJECTED.into()).await);
    }
    let Some((ours, peer_hints)) = transit else {
        return Err(ctx
            .refuse(
                "no transit hints",
                "the sender offered a file but sent no transit hints".into(),
            )
            .await);
    };
    let accept = answer_message(&Answer::FileAck("ok".into()));
    ctx.cancel.guard(ctx.wormhole.send_json(&accept)).await?;
    let key = TransitKey::from_slice(
        &ctx.wormhole
            .derive_key(&format!("{}/transit-key", crate::APPID), 32),
    )?;
    let pipe = ctx.cancel.guard(ours.connect(&key, &peer_hints)).await?;
    ctx.events.emit(transit_event(pipe.path()));
    receive_bulk(pipe, plan, ctx.events, ctx.cancel).await
}

/// A checked file or directory offer: where it goes and how big it is.
#[derive(Debug, Clone)]
struct BulkPlan {
    kind: OfferKind,
    destination: PathBuf,
    /// Replace an existing file at `destination` (only when `-o` named it).
    overwrite: bool,
    /// Bytes on the wire: `filesize`, or `zipsize` for a directory.
    wire_bytes: u64,
    /// Bytes on disk afterwards, for the free-space check.
    disk_bytes: u64,
    directory: Option<ExtractLimits>,
}

/// Validates the offer and decides the destination. `Err((response, local))` is a refusal:
/// `response` goes to the peer, `local` to our user.
fn plan_bulk(offer: &Offer, options: &ReceiveOptions) -> Result<BulkPlan, (&'static str, String)> {
    let (name, kind, wire_bytes, disk_bytes, directory) = match offer {
        Offer::File { filename, filesize } => (
            filename,
            OfferKind::File {
                name: String::new(),
                size: *filesize,
            },
            *filesize,
            *filesize,
            None,
        ),
        Offer::Directory {
            mode,
            dirname,
            zipsize,
            numbytes,
            numfiles,
        } => {
            if !mode.starts_with("zipfile") {
                return Err((
                    "unknown mode",
                    format!("unknown directory-transfer mode '{mode}'"),
                ));
            }
            let kind = OfferKind::Directory {
                name: String::new(),
                zip_size: *zipsize,
                total_bytes: *numbytes,
                file_count: *numfiles,
            };
            let limits = ExtractLimits::for_offer(*numfiles, *numbytes);
            (
                dirname,
                kind,
                *zipsize,
                numbytes.saturating_add(*zipsize),
                Some(limits),
            )
        }
        _ => {
            return Err((
                "unknown offer type",
                "I don't know what they're offering".into(),
            ));
        }
    };
    let safe_name = last_component(name).ok_or((
        REJECTED,
        format!("the sender's name {name:?} is not a usable file name"),
    ))?;
    let (destination, overwrite) = decide_destination(&safe_name, options)?;
    let shown = destination
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or(safe_name);
    let kind = match kind {
        OfferKind::File { size, .. } => OfferKind::File { name: shown, size },
        OfferKind::Directory {
            zip_size,
            total_bytes,
            file_count,
            ..
        } => OfferKind::Directory {
            name: shown,
            zip_size,
            total_bytes,
            file_count,
        },
        other => other,
    };
    Ok(BulkPlan {
        kind,
        destination,
        overwrite,
        wire_bytes,
        disk_bytes,
        directory,
    })
}

/// The last component of a peer-supplied name (Python's `os.path.basename`, which "is
/// intended to protect us against `~/.ssh/authorized_keys`"), splitting on both `/` and
/// `\`. Empty, `.`, `..` and names with NUL are refused outright.
pub fn last_component(name: &str) -> Option<String> {
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    let bad = last.is_empty()
        || last == "."
        || last == ".."
        || last.contains('\0')
        // `C:payload` is drive-relative on Windows (finding 5); refused everywhere, as zip
        // entries are, plus Windows' reserved device names and stream syntax there.
        || is_windows_prefix(last)
        || (cfg!(windows) && is_reserved_windows_name(last));
    // Belt and braces: whatever this platform's parser makes of it, exactly one plain name.
    let mut components = Path::new(last).components();
    let single = matches!(components.next(), Some(std::path::Component::Normal(_)))
        && components.next().is_none();
    (!bad && single).then(|| last.to_owned())
}

/// `CON`, `NUL`, `COM1`, ... (with any extension), and names ending in a dot or space, which
/// Windows silently rewrites: a file created as `NUL.txt` goes nowhere.
fn is_reserved_windows_name(name: &str) -> bool {
    const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    let numbered = (stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem.len() == 4
        && stem.as_bytes()[3].is_ascii_digit();
    RESERVED.contains(&stem.as_str()) || numbered || name.ends_with(['.', ' '])
}

/// Python's `_decide_destname`; returns the path and whether replacing an existing file
/// there is allowed.
fn decide_destination(
    safe_name: &str,
    options: &ReceiveOptions,
) -> Result<(PathBuf, bool), (&'static str, String)> {
    let mut destination = match &options.output {
        Some(output) => options.cwd.join(output),
        None => options.cwd.join(safe_name),
    };
    let mut overwrite = false;
    if options.output.is_some() && destination.exists() {
        if destination.is_dir() {
            destination = destination.join(safe_name);
        }
        overwrite = true;
    }
    match std::fs::symlink_metadata(&destination) {
        Err(_) => Ok((destination, false)),
        Ok(meta) if overwrite && !meta.is_dir() => Ok((destination, true)),
        Ok(meta) if meta.is_dir() && overwrite => Err((
            REJECTED,
            format!("not deleting existing directory: {}", destination.display()),
        )),
        Ok(_) => Err((
            REJECTED,
            format!("refusing to overwrite existing '{safe_name}'"),
        )),
    }
}

/// Refuses when the destination's filesystem reports less free space than the transfer
/// needs. Unknown free space (non-Unix, or a filesystem that does not track it) passes.
fn check_free_space(plan: &BulkPlan) -> Result<(), String> {
    let parent = plan.destination.parent().unwrap_or(Path::new("."));
    match free_space(parent) {
        Some(free) if free < plan.disk_bytes => Err(format!(
            "insufficient free space ({free}B) for {}B",
            plan.disk_bytes
        )),
        _ => Ok(()),
    }
}

#[cfg(unix)]
fn free_space(dir: &Path) -> Option<u64> {
    let stats = rustix::fs::statvfs(dir).ok()?;
    if stats.f_blocks == 0 {
        // ramfs and friends report zero blocks: unknown, not full (upstream does the same).
        return None;
    }
    stats.f_bavail.checked_mul(stats.f_frsize)
}

#[cfg(not(unix))]
fn free_space(_dir: &Path) -> Option<u64> {
    None
}

/// Receives the bytes, verifies, moves them into place, and sends the ack.
async fn receive_bulk(
    mut pipe: RecordPipe,
    plan: BulkPlan,
    events: &dyn EventSink,
    cancel: &CancelToken,
) -> Result<Received, TransferError> {
    let parent = plan
        .destination
        .parent()
        .map(Path::to_owned)
        .unwrap_or_else(|| PathBuf::from("."));
    let stem = plan
        .destination
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "wormhole".into());
    let (temp, file) = TempPath::create_file(&parent, &stem).map_err(TransferError::io(
        format!("creating a file in {}", parent.display()),
    ))?;
    let sha256 = cancel
        .guard(receive_bytes(&mut pipe, file, plan.wire_bytes, events))
        .await?;
    let received = match plan.directory {
        None => {
            temp.persist(&plan.destination, plan.overwrite)
                .map_err(TransferError::io(format!(
                    "saving {}",
                    plan.destination.display()
                )))?;
            Received::File(plan.destination.clone())
        }
        Some(limits) => {
            let zip_path = temp.path().to_owned();
            let (unzip_parent, unzip_stem) = (parent.clone(), stem.clone());
            // The unpack checks the token itself (a blocking task cannot be dropped); we wait
            // for it so its staging is removed, and check again before publishing, so Ctrl-C
            // during or after unpacking never leaves a new directory behind (finding 9).
            let token = cancel.clone();
            let unpacked = tokio::task::spawn_blocking(move || {
                extract_zip(&zip_path, &unzip_parent, &unzip_stem, limits, &|| {
                    token.is_cancelled()
                })
            })
            .await
            .map_err(|err| TransferError::Protocol(format!("unzip task failed: {err}")))?
            .map_err(cancelled_or)?;
            drop(temp);
            if cancel.is_cancelled() {
                return Err(TransferError::Cancelled);
            }
            unpacked
                .publish(&plan.destination)
                .map_err(TransferError::io(format!(
                    "saving {}",
                    plan.destination.display()
                )))?;
            Received::Directory(plan.destination.clone())
        }
    };
    let ack = TransitAck::ok(sha256.clone()).to_bytes();
    cancel.guard(pipe.send_record(&ack)).await?;
    let _ = pipe.close().await;
    events.emit(Event::Done {
        saved_to: Some(plan.destination),
        sha256: Some(sha256),
    });
    Ok(received)
}

/// Writes exactly `expected` bytes of records to `file`, hashing them. A sender that sends
/// more than it offered is cut off with an error rather than trusted.
async fn receive_bytes(
    pipe: &mut RecordPipe,
    file: std::fs::File,
    expected: u64,
    events: &dyn EventSink,
) -> Result<String, TransferError> {
    let mut writer = BufWriter::with_capacity(1 << 20, tokio::fs::File::from_std(file));
    let mut hasher = Sha256::new();
    let mut throttle = ProgressThrottle::new(expected);
    let mut received = 0u64;
    throttle.update(events, 0);
    while received < expected {
        let record = match pipe.receive_record().await {
            Ok(record) => record,
            Err(TransitError::Closed | TransitError::Truncated) => {
                return Err(TransferError::Protocol(format!(
                    "Connection dropped before full file received (got {received} bytes, wanted {expected})"
                )));
            }
            Err(err) => return Err(err.into()),
        };
        let len = record.len() as u64;
        if len > expected - received {
            return Err(TransferError::Protocol(format!(
                "the sender sent more than the {expected} bytes it offered"
            )));
        }
        hasher.update(&record);
        writer
            .write_all(&record)
            .await
            .map_err(TransferError::io("writing the received data"))?;
        received += len;
        throttle.update(events, received);
    }
    writer
        .flush()
        .await
        .map_err(TransferError::io("writing the received data"))?;
    writer
        .into_inner()
        .sync_all()
        .await
        .map_err(TransferError::io("writing the received data"))?;
    Ok(hex_lower(&hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(cwd: &Path, output: Option<&str>) -> ReceiveOptions {
        ReceiveOptions {
            code: CodeSource::Given("1-a-b".into()),
            accept_file: true,
            verify: false,
            output: output.map(PathBuf::from),
            only_text: false,
            cwd: cwd.to_owned(),
        }
    }

    /// Finding 5: `C:payload` is a drive-relative path on Windows, not a file name; joining it
    /// to the receive directory would escape to drive C's current directory. Refused on every
    /// platform (as zip entries already are), so behaviour does not depend on the receiver.
    #[test]
    fn drive_prefixed_names_are_refused() {
        for bad in ["C:payload", "c:", "Z:x.txt", "dir/C:payload", "..\\C:x"] {
            assert_eq!(last_component(bad), None, "{bad:?}");
        }
        // A colon later in the name is an ordinary character off Windows.
        if !cfg!(windows) {
            assert_eq!(
                last_component("notes: today").as_deref(),
                Some("notes: today")
            );
        }
    }

    #[test]
    fn reserved_windows_names_are_recognised() {
        for name in [
            "CON",
            "nul.txt",
            "Com1",
            "LPT9.log",
            "aux ",
            "trailing.",
            "x ",
        ] {
            assert!(is_reserved_windows_name(name), "{name:?}");
        }
        for name in ["CONSOLE", "COM", "COMX", "nul_", "a.txt", "LPT10"] {
            assert!(!is_reserved_windows_name(name), "{name:?}");
        }
    }

    #[test]
    fn last_component_strips_directories_and_refuses_specials() {
        assert_eq!(last_component("a.txt").as_deref(), Some("a.txt"));
        assert_eq!(
            last_component("/home/x/.ssh/authorized_keys").as_deref(),
            Some("authorized_keys")
        );
        assert_eq!(
            last_component("..\\..\\win.ini").as_deref(),
            Some("win.ini")
        );
        for bad in ["", ".", "..", "dir/", "a/..", "x\0y"] {
            assert_eq!(last_component(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn destination_rules_follow_python() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path();
        // fresh name: allowed, no overwrite
        assert_eq!(
            decide_destination("new.txt", &options(cwd, None)).unwrap(),
            (cwd.join("new.txt"), false)
        );
        // existing name without -o: refused
        std::fs::write(cwd.join("old.txt"), b"x").unwrap();
        assert!(decide_destination("old.txt", &options(cwd, None)).is_err());
        // -o naming an existing file: overwrite allowed
        assert_eq!(
            decide_destination("whatever", &options(cwd, Some("old.txt"))).unwrap(),
            (cwd.join("old.txt"), true)
        );
        // -o naming an existing directory: goes inside it
        std::fs::create_dir(cwd.join("box")).unwrap();
        assert_eq!(
            decide_destination("in.txt", &options(cwd, Some("box"))).unwrap(),
            (cwd.join("box").join("in.txt"), false)
        );
        // ... but an existing directory inside it is never replaced
        std::fs::create_dir(cwd.join("box").join("sub")).unwrap();
        assert!(decide_destination("sub", &options(cwd, Some("box"))).is_err());
        // an existing directory without -o is refused
        assert!(decide_destination("box", &options(cwd, None)).is_err());
    }

    #[test]
    fn offers_are_planned_or_refused() {
        let dir = tempfile::tempdir().unwrap();
        let opts = options(dir.path(), None);
        let plan = plan_bulk(
            &Offer::File {
                filename: "../../etc/passwd".into(),
                filesize: 5 << 30,
            },
            &opts,
        )
        .unwrap();
        assert_eq!(plan.destination, dir.path().join("passwd"));
        assert_eq!(plan.wire_bytes, 5 << 30);

        let unknown_mode = Offer::Directory {
            mode: "tarball".into(),
            dirname: "d".into(),
            zipsize: 1,
            numbytes: 1,
            numfiles: 1,
        };
        assert_eq!(
            plan_bulk(&unknown_mode, &opts).unwrap_err().0,
            "unknown mode"
        );
        let unknown = Offer::Unknown(serde_json::json!({"x": 1}));
        assert_eq!(
            plan_bulk(&unknown, &opts).unwrap_err().0,
            "unknown offer type"
        );
        let max = Offer::Directory {
            mode: "zipfile/deflated".into(),
            dirname: "d".into(),
            zipsize: u64::MAX,
            numbytes: u64::MAX,
            numfiles: u64::MAX,
        };
        assert_eq!(plan_bulk(&max, &opts).unwrap().disk_bytes, u64::MAX);
    }

    #[test]
    fn absurd_sizes_fail_the_free_space_check() {
        let dir = tempfile::tempdir().unwrap();
        let plan = plan_bulk(
            &Offer::File {
                filename: "huge".into(),
                filesize: u64::MAX,
            },
            &options(dir.path(), None),
        )
        .unwrap();
        if free_space(dir.path()).is_some() {
            assert!(check_free_space(&plan).is_err());
        }
    }
}
