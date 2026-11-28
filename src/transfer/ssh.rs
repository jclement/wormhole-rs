//! `wormhole ssh invite` / `wormhole ssh accept`: hand an SSH public key to someone who
//! wants to authorise it, following upstream `cli/cmd_ssh.py` and `xfer_util.py`.
//!
//! The exchange is a plain text transfer under its own application id,
//! `lothar.com/wormhole/ssh-add`: the *inviter* allocates the code and receives; the
//! *accepter* sends `{"offer": {"message": "<public key line>"}}` and waits for any
//! `{"answer": ...}`. The inviter appends the key to `~/.ssh/authorized_keys` (or `~USER`'s
//! with `-u`), creating `~/.ssh` with mode 0700 and the file with mode 0600 if missing, and
//! acknowledges only once the key is written (an install failure becomes an `error` to the
//! accepter, unlike upstream, which acks first).
//!
//! Where upstream appends whatever arrives, we refuse oddities first: the key must be one
//! line of printable text that starts with a known key type and has a base64 blob, so a
//! hostile peer cannot smuggle an extra `authorized_keys` line or a `command="..."`
//! option in.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::messages::{Answer, Offer, PeerMessage, answer_message, error_message, offer_message};
use super::{
    CancelToken, EventSink, TransferConfig, TransferError, close_with, establish, report_welcome,
};
use crate::core::{Wormhole, WormholeConfig};
use crate::ui::{Direction, Event, OfferKind};

/// The application id upstream uses for ssh key exchange.
pub const SSH_APPID: &str = "lothar.com/wormhole/ssh-add";

/// Key types an `authorized_keys` line may start with.
const KEY_TYPE_PREFIXES: &[&str] = &["ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-sha2-"];

/// A public key read from disk or received from a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// The key type, e.g. `ssh-ed25519`.
    pub kind: String,
    /// The comment (third field), or `unknown` as upstream says when there is none.
    pub key_id: String,
    /// The whole key line, as it will be written (no trailing newline).
    pub line: String,
}

impl PublicKey {
    /// Parses and validates one public-key line (surrounding whitespace is ignored).
    pub fn parse(text: &str) -> Result<PublicKey, String> {
        let line = text.trim();
        if line.is_empty() {
            return Err("the key is empty".into());
        }
        if line.chars().any(|c| c.is_control()) {
            return Err("the key spans several lines or contains control characters".into());
        }
        let parts: Vec<&str> = line.splitn(3, char::is_whitespace).collect();
        let kind = parts[0];
        if !KEY_TYPE_PREFIXES
            .iter()
            .any(|prefix| kind.starts_with(prefix))
        {
            return Err(format!("'{kind}' is not an SSH public key type"));
        }
        let blob = parts.get(1).copied().unwrap_or("");
        let base64ish = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=');
        if blob.len() < 16 || !blob.chars().all(base64ish) {
            return Err("the key data is missing or not base64".into());
        }
        let key_id = parts
            .get(2)
            .map(|id| id.trim().to_owned())
            .filter(|id| !id.is_empty())
            .unwrap_or_else(|| "unknown".into());
        Ok(PublicKey {
            kind: kind.to_owned(),
            key_id,
            line: line.to_owned(),
        })
    }
}

// ---- accept (sender of the key) ----

/// Finds the public key to send: `hint` if it is a file, else the only `*.pub` in `hint`
/// (default `~/.ssh`), else asks `choose` to pick from the sorted list (it returns an
/// index, or `None` to give up). Upstream treats `-F` as a directory only; a file is the
/// obvious meaning too, so both work.
pub fn find_public_key(
    hint: Option<&Path>,
    home: &Path,
    choose: impl FnOnce(&[String]) -> Option<usize>,
) -> Result<PublicKey, TransferError> {
    let dir = match hint {
        Some(path) if path.is_file() => return read_key(path),
        Some(path) if !path.exists() => {
            return Err(TransferError::Usage(format!(
                "Can't find '{}'",
                path.display()
            )));
        }
        Some(path) => path.to_owned(),
        None => home.join(".ssh"),
    };
    let mut names: Vec<String> = fs::read_dir(&dir)
        .map_err(TransferError::io(format!("listing {}", dir.display())))?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".pub"))
        .collect();
    names.sort();
    let chosen = match names.len() {
        0 => {
            return Err(TransferError::Usage(format!(
                "No public keys in '{}'",
                dir.display()
            )));
        }
        1 => 0,
        _ => choose(&names)
            .filter(|index| *index < names.len())
            .ok_or_else(|| TransferError::Usage("no public key chosen".into()))?,
    };
    read_key(&dir.join(&names[chosen]))
}

fn read_key(path: &Path) -> Result<PublicKey, TransferError> {
    let text = fs::read_to_string(path)
        .map_err(TransferError::io(format!("reading {}", path.display())))?;
    PublicKey::parse(&text)
        .map_err(|why| TransferError::Usage(format!("{}: {why}", path.display())))
}

/// Sends `key` to the inviter waiting on `code`.
pub async fn accept(
    config: &TransferConfig,
    code: &str,
    key: &PublicKey,
    events: &dyn EventSink,
    cancel: &CancelToken,
) -> Result<(), TransferError> {
    let mut wormhole_config = WormholeConfig::new(config.mailbox_url.clone());
    wormhole_config.appid = SSH_APPID.into();
    events.emit(Event::ConnectingMailbox {
        url: config.mailbox_url.clone(),
    });
    let rendezvous = cancel.guard(Wormhole::connect(wormhole_config)).await?;
    report_welcome(rendezvous.welcome(), events);
    let pending = cancel.guard(rendezvous.use_code(code)).await?;
    let mut wormhole = establish(pending, events, cancel).await?;
    let result = async {
        let offer = offer_message(&Offer::Message(key.line.clone()));
        cancel.guard(wormhole.send_json(&offer)).await?;
        let message = PeerMessage::parse(&cancel.guard(wormhole.receive_json()).await?);
        if let Some(error) = message.error {
            return Err(TransferError::PeerError(error));
        }
        match message.answer {
            Some(_) => Ok(()),
            None => Err(TransferError::Protocol(
                "unknown answer from the inviter".into(),
            )),
        }
    }
    .await;
    if result.is_ok() {
        events.emit(Event::Done {
            saved_to: None,
            sha256: None,
        });
    }
    close_with(wormhole, result).await
}

// ---- invite (receiver of the key) ----

/// Where an invited key will go, checked before any code is allocated (as upstream does).
#[derive(Debug, Clone)]
pub struct InvitePlan {
    pub ssh_dir: PathBuf,
    pub authorized_keys: PathBuf,
    /// Upstream's informational notes ("'...' not found; will be created").
    pub notes: Vec<String>,
}

/// Checks `ssh_dir/authorized_keys` can be written (or created), like upstream's
/// pre-flight. Fails with upstream's messages when it cannot.
pub fn plan_invite(ssh_dir: &Path) -> Result<InvitePlan, TransferError> {
    let authorized_keys = ssh_dir.join("authorized_keys");
    let mut notes = Vec::new();
    if !authorized_keys.exists() {
        notes.push(format!(
            "Note: '{}' not found; will be created",
            authorized_keys.display()
        ));
        if !ssh_dir.exists() {
            notes.push(format!(
                "      '{}' doesn't exist either",
                ssh_dir.display()
            ));
        }
    } else if fs::OpenOptions::new()
        .append(true)
        .open(&authorized_keys)
        .is_err()
    {
        return Err(TransferError::Usage(format!(
            "No write permission on '{}'",
            authorized_keys.display()
        )));
    }
    if ssh_dir.exists() && fs::read_dir(ssh_dir).is_err() {
        return Err(TransferError::Usage(format!(
            "Can't read '{}'",
            ssh_dir.display()
        )));
    }
    Ok(InvitePlan {
        ssh_dir: ssh_dir.to_owned(),
        authorized_keys,
        notes,
    })
}

/// The `.ssh` directory of `user` (or of whoever runs us). Another user's home comes from
/// `/etc/passwd`; on systems whose accounts live elsewhere (macOS directory services) only
/// the current user is supported.
pub fn ssh_dir_for(user: Option<&str>) -> Result<PathBuf, TransferError> {
    let home = match user {
        None => home_dir()
            .ok_or_else(|| TransferError::Usage("cannot find your home directory".into()))?,
        Some(name) if std::env::var("USER").ok().as_deref() == Some(name) => home_dir()
            .ok_or_else(|| TransferError::Usage("cannot find your home directory".into()))?,
        Some(name) => {
            home_from_passwd(name, &fs::read_to_string("/etc/passwd").unwrap_or_default())
                .ok_or_else(|| {
                    TransferError::Usage(format!("cannot find the home directory of user '{name}'"))
                })?
        }
    };
    Ok(home.join(".ssh"))
}

/// `$HOME` (or `%USERPROFILE%` on Windows).
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
}

/// The home field of `user`'s line in passwd(5) text.
fn home_from_passwd(user: &str, passwd: &str) -> Option<PathBuf> {
    passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        (fields.len() >= 7 && fields[0] == user && !fields[5].is_empty())
            .then(|| PathBuf::from(fields[5]))
    })
}

/// Allocates a code (reported as [`Event::Code`]), receives one public key, and appends it
/// to `plan.authorized_keys`. Returns the key that was added.
pub async fn invite(
    config: &TransferConfig,
    plan: &InvitePlan,
    code_length: usize,
    events: &dyn EventSink,
    cancel: &CancelToken,
) -> Result<PublicKey, TransferError> {
    let mut wormhole_config = WormholeConfig::new(config.mailbox_url.clone());
    wormhole_config.appid = SSH_APPID.into();
    events.emit(Event::ConnectingMailbox {
        url: config.mailbox_url.clone(),
    });
    let rendezvous = cancel.guard(Wormhole::connect(wormhole_config)).await?;
    report_welcome(rendezvous.welcome(), events);
    let pending = cancel.guard(rendezvous.allocate_code(code_length)).await?;
    events.emit(Event::Code(pending.code().to_owned()));
    let mut wormhole = establish(pending, events, cancel).await?;
    let result = async {
        let message = cancel.guard(wormhole.receive_json()).await?;
        // The key is installed *before* the accepter is acknowledged (finding 14; upstream
        // acks first): if installing fails, the accepter hears an error instead of
        // printing "Key sent." for a key that is not there.
        let installed = received_key(&message).and_then(|key| {
            events.emit(Event::Offer {
                direction: Direction::Receiving,
                kind: OfferKind::SshKey {
                    key_type: key.kind.clone(),
                },
            });
            append_authorized_key(plan, &key).map(|()| key)
        });
        match installed {
            Ok(key) => {
                let ack = answer_message(&Answer::MessageAck("ok".into()));
                cancel.guard(wormhole.send_json(&ack)).await?;
                Ok(key)
            }
            Err(err) => {
                // Tell the accepter, or it would wait for an answer forever.
                let _ = cancel
                    .guard(wormhole.send_json(&error_message(&err.to_string())))
                    .await;
                Err(err)
            }
        }
    }
    .await;
    let key = close_with(wormhole, result).await?;
    events.emit(Event::Done {
        saved_to: Some(plan.authorized_keys.clone()),
        sha256: None,
    });
    Ok(key)
}

/// Extracts and validates the key from the accepter's offer message.
fn received_key(message: &Value) -> Result<PublicKey, TransferError> {
    let parsed = PeerMessage::parse(message);
    if let Some(error) = parsed.error {
        return Err(TransferError::PeerError(error));
    }
    match parsed.offer {
        Some(Offer::Message(text)) => PublicKey::parse(&text)
            .map_err(|why| TransferError::Protocol(format!("refusing the received key: {why}"))),
        Some(_) => Err(TransferError::Protocol(
            "expected a public key, got a file offer".into(),
        )),
        None => Err(TransferError::Protocol(format!(
            "Do not understand response: {message}"
        ))),
    }
}

/// Appends `key` as one line, creating `.ssh` (0700) and `authorized_keys` (0600). If the
/// file's last line lacks its newline, one is added first, or the key would become part of
/// that line (finding 13; upstream has the same bug). The check and the append use one
/// handle under an exclusive advisory lock, so two of us appending at once cannot both
/// decide no separator is needed.
fn append_authorized_key(plan: &InvitePlan, key: &PublicKey) -> Result<(), TransferError> {
    if !plan.ssh_dir.exists() {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
            .create(&plan.ssh_dir)
            .map_err(TransferError::io(format!(
                "creating {}",
                plan.ssh_dir.display()
            )))?;
    }
    let mut options = fs::OpenOptions::new();
    options.read(true).append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let shown = plan.authorized_keys.display();
    let mut file = options
        .open(&plan.authorized_keys)
        .map_err(TransferError::io(format!("opening {shown}")))?;
    file.lock()
        .map_err(TransferError::io(format!("locking {shown}")))?;
    let separator = if ends_without_newline(&mut file)
        .map_err(TransferError::io(format!("reading {shown}")))?
    {
        "\n"
    } else {
        ""
    };
    // One write: O_APPEND keeps it in one piece even against writers that ignore the lock.
    let written = file
        .write_all(format!("{separator}{}\n", key.line).as_bytes())
        .map_err(TransferError::io(format!("writing {shown}")));
    let _ = file.unlock();
    written
}

/// True when `file` is non-empty and its last byte is not `\n`.
fn ends_without_newline(file: &mut fs::File) -> std::io::Result<bool> {
    use std::io::{Read, Seek, SeekFrom};
    if file.metadata()?.len() == 0 {
        return Ok(false);
    }
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)?;
    Ok(last[0] != b'\n')
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEIQczXkVx9q alice@laptop";

    #[test]
    fn parses_upstream_style() {
        let key = PublicKey::parse(&format!("{ED}\n")).unwrap();
        assert_eq!(key.kind, "ssh-ed25519");
        assert_eq!(key.key_id, "alice@laptop");
        assert_eq!(key.line, ED);
        let no_comment =
            PublicKey::parse("ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAA").unwrap();
        assert_eq!(no_comment.key_id, "unknown");
        let spaced =
            PublicKey::parse("ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB my key with spaces").unwrap();
        assert_eq!(spaced.key_id, "my key with spaces");
    }

    #[test]
    fn refuses_oddities() {
        for bad in [
            "",
            "hello world",
            &format!("{ED}\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEVIL evil"),
            "command=\"rm -rf /\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0w x",
            "ssh-ed25519",
            "ssh-ed25519 not*base64*at*all!!",
            "ssh-ed25519 AAAA\u{1b}[2J x",
        ] {
            assert!(PublicKey::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn finds_keys_like_upstream() {
        let home = tempfile::tempdir().unwrap();
        let ssh = home.path().join(".ssh");
        fs::create_dir(&ssh).unwrap();
        assert!(
            find_public_key(None, home.path(), |_| None).is_err(),
            "no keys"
        );
        fs::write(ssh.join("id_ed25519.pub"), format!("{ED}\n")).unwrap();
        fs::write(ssh.join("id_ed25519"), "PRIVATE").unwrap();
        let key = find_public_key(None, home.path(), |_| panic!("only one key")).unwrap();
        assert_eq!(key.key_id, "alice@laptop");
        fs::write(
            ssh.join("a_rsa.pub"),
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB bob\n",
        )
        .unwrap();
        let key = find_public_key(None, home.path(), |names| {
            assert_eq!(names, ["a_rsa.pub", "id_ed25519.pub"]);
            Some(0)
        })
        .unwrap();
        assert_eq!(key.key_id, "bob");
        assert!(find_public_key(None, home.path(), |_| Some(9)).is_err());
        let direct = find_public_key(Some(&ssh.join("a_rsa.pub")), home.path(), |_| None).unwrap();
        assert_eq!(direct.kind, "ssh-rsa");
        assert!(find_public_key(Some(&ssh.join("missing")), home.path(), |_| None).is_err());
    }

    #[test]
    fn plan_and_append_create_with_tight_permissions() {
        let home = tempfile::tempdir().unwrap();
        let ssh = home.path().join(".ssh");
        let plan = plan_invite(&ssh).unwrap();
        assert_eq!(plan.notes.len(), 2);
        let key = PublicKey::parse(ED).unwrap();
        append_authorized_key(&plan, &key).unwrap();
        append_authorized_key(&plan, &key).unwrap();
        let text = fs::read_to_string(ssh.join("authorized_keys")).unwrap();
        assert_eq!(text, format!("{ED}\n{ED}\n"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&ssh), 0o700);
            assert_eq!(mode(&ssh.join("authorized_keys")), 0o600);
        }
        assert!(plan_invite(&ssh).unwrap().notes.is_empty());
    }

    #[test]
    fn passwd_lookup() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n#comment\nbob:x:1000:1000:Bob,,,:/home/bob:/bin/zsh\n";
        assert_eq!(
            home_from_passwd("bob", passwd),
            Some(PathBuf::from("/home/bob"))
        );
        assert_eq!(
            home_from_passwd("root", passwd),
            Some(PathBuf::from("/root"))
        );
        assert_eq!(home_from_passwd("nobody", passwd), None);
    }

    #[test]
    fn received_key_checks_the_message() {
        let good = serde_json::json!({"offer": {"message": ED}});
        assert_eq!(received_key(&good).unwrap().kind, "ssh-ed25519");
        assert!(received_key(&serde_json::json!({"offer": {"message": "rm -rf"}})).is_err());
        assert!(received_key(&serde_json::json!({"error": "nope"})).is_err());
        assert!(received_key(&serde_json::json!({"hello": 1})).is_err());
    }
}
