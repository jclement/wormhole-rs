//! Command-line parsing and wiring: clap definitions mirroring the Python client's flags
//! (DESIGN.md §"CLI contract"), a terminal [`Prompter`], Ctrl-C handling, and the mapping
//! from errors to messages and exit codes. Everything protocol-shaped lives in
//! `wormhole::transfer`; this file only translates between it and a shell.
//!
//! Exit codes: 0 on success, 1 on any failure (wrong code, rejection, I/O, protocol), 2 on
//! a usage error (clap's convention), 130 when cancelled with Ctrl-C.

mod lineedit;
mod render;
mod update;

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::{Args, Parser, Subcommand};

use wormhole::core::WormholeError;
use wormhole::tor::{self, TorMode, TorProcess};
use wormhole::transfer::receive::{CodeSource, ReceiveOptions, receive};
use wormhole::transfer::send::{SendOptions, SendWhat, send};
use wormhole::transfer::{
    CancelHandle, CancelToken, EventSink, NameplateLister, Prompter, TransferConfig, TransferError,
    ssh,
};
use wormhole::transit::TransitConfig;
use wormhole::ui::plain::{PlainOptions, PlainRenderer, PlainRole};
use wormhole::ui::tui::{self, Outcome, Role, TuiOptions};
use wormhole::ui::{Event, OfferKind};

use render::{CliPrompter, Renderer, TuiRenderer};

/// `--version` output: the version and a tagline.
const VERSION: &str = concat!(
    env!("WORMHOLE_VERSION"),
    " — get things from one computer to another, safely (magic-wormhole compatible)"
);

/// Create a Magic Wormhole and communicate through it.
///
/// Wormholes are created by speaking the same magic CODE in two different places at the
/// same time. Wormholes are secure against anyone who doesn't use the same code.
#[derive(Debug, Parser)]
#[command(name = "wormhole-rs", version = VERSION)]
pub struct Cli {
    /// rendezvous relay to use
    #[arg(long, global = true, value_name = "URL", env = "WORMHOLE_RELAY_URL",
          default_value = wormhole::DEFAULT_MAILBOX_URL)]
    relay_url: String,
    /// transit relay to use
    #[arg(long, global = true, value_name = "tcp:HOST:PORT", env = "WORMHOLE_TRANSIT_HELPER",
          default_value = wormhole::DEFAULT_TRANSIT_RELAY)]
    transit_helper: String,
    /// appid to use
    #[arg(long, global = true, value_name = "APPID")]
    appid: Option<String>,
    /// plain line output even on a terminal (the TUI's off switch)
    #[arg(long, global = true)]
    plain: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Send a text message, file, or directory
    #[command(visible_alias = "tx")]
    Send(SendArgs),
    /// Receive a text message, file, or directory (from 'wormhole send')
    #[command(visible_aliases = ["rx", "recv"], alias = "recieve")]
    Receive(ReceiveArgs),
    /// Facilitate sending/receiving SSH public keys
    #[command(subcommand)]
    Ssh(SshCommand),
    /// Update wormhole-rs to the latest release (checksum-verified)
    Update(UpdateArgs),
}

#[derive(Debug, Args)]
struct UpdateArgs {
    /// only report whether a newer release exists
    #[arg(long)]
    check: bool,
    /// reinstall even when already on the latest release (never downgrades)
    #[arg(long)]
    force: bool,
}

/// Options `send` and `receive` share (upstream's `CommonArgs`).
#[derive(Debug, Args)]
struct CommonArgs {
    /// enable no-code anything-goes mode
    #[arg(short = '0')]
    zeromode: bool,
    /// length of code (in bytes/words)
    #[arg(short = 'c', long, value_name = "NUMWORDS")]
    code_length: Option<usize>,
    /// display verification string (and wait for approval)
    #[arg(short = 'v', long)]
    verify: bool,
    /// suppress progress-bar display
    #[arg(long)]
    hide_progress: bool,
    /// (debug) open a listening socket for Transit (the default)
    #[arg(long, overrides_with = "no_listen", hide = true)]
    listen: bool,
    /// (debug) don't open a listening socket for Transit (relay only)
    #[arg(long, overrides_with = "listen")]
    no_listen: bool,
}

/// Options of every command that makes a wormhole (upstream's `TorArgs`).
#[derive(Debug, Default, Args)]
struct TorArgs {
    /// use Tor when connecting (not for files on network drives; see the README)
    #[arg(long)]
    tor: bool,
    /// launch Tor, rather than use existing control/socks port (implies --tor)
    #[arg(long, conflicts_with = "tor_control_port")]
    launch_tor: bool,
    /// endpoint descriptor for a Tor control port you trust, e.g. tcp:127.0.0.1:9051 (implies
    /// --tor)
    #[arg(long, value_name = "ENDPOINT")]
    tor_control_port: Option<String>,
}

impl TorArgs {
    /// Which Tor to use, or `None` to connect directly. Upstream ignores `--launch-tor` and
    /// `--tor-control-port` without `--tor`, and so connects in the clear. Someone who gives
    /// either one wants Tor, so here both imply it.
    fn mode(&self) -> Result<Option<TorMode>, TransferError> {
        Ok(match &self.tor_control_port {
            Some(endpoint) => Some(TorMode::ControlPort(tor::parse_control_endpoint(endpoint)?)),
            None if self.launch_tor => Some(TorMode::Launch),
            None => self.tor.then_some(TorMode::Find),
        })
    }

    /// Whether any option asks for Tor, valid or not. Nothing optional may use the network
    /// then.
    fn requested(&self) -> bool {
        self.tor || self.launch_tor || self.tor_control_port.is_some()
    }
}

/// The Tor launched for this run, if any. Shared with the Ctrl-C handler: `exit` runs no
/// destructors, so whoever ends the process must empty this first.
type TorSlot = Arc<Mutex<Option<TorProcess>>>;

/// Stops the Tor we launched, if any, and deletes its files.
fn stop_tor(slot: &TorSlot) {
    // Dropped, and so stopped, when this function returns.
    let _process = slot
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
}

#[derive(Debug, Args)]
struct SendArgs {
    #[command(flatten)]
    common: CommonArgs,
    #[command(flatten)]
    tor: TorArgs,
    /// human-generated code phrase
    #[arg(long, value_name = "CODE")]
    code: Option<String>,
    /// text message to send, instead of a file. Use '-' to read from stdin.
    #[arg(long, value_name = "MESSAGE", allow_hyphen_values = true)]
    text: Option<String>,
    /// Generate and show ASCII-based QR code. (the default) [env: WORMHOLE_QR]
    #[arg(long, overrides_with = "no_qr")]
    qr: bool,
    /// Don't show the QR code.
    #[arg(long, overrides_with = "qr")]
    no_qr: bool,
    /// the file or directory to send
    what: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ReceiveArgs {
    #[command(flatten)]
    common: CommonArgs,
    #[command(flatten)]
    tor: TorArgs,
    /// refuse file transfers, only accept text transfers
    #[arg(short = 't', long)]
    only_text: bool,
    /// accept file transfer without asking for confirmation
    #[arg(long, env = "WORMHOLE_ACCEPT_FILE")]
    accept_file: bool,
    /// The file or directory to create, overriding the name suggested by the sender. If
    /// the directory exists already, the incoming transfer will be put inside it.
    #[arg(short = 'o', long, value_name = "FILENAME|DIRNAME")]
    output_file: Option<PathBuf>,
    /// Allocate a fresh code (do not prompt for one)
    #[arg(short = 'a', long)]
    allocate: bool,
    /// the code from the sender (prompted for, with tab completion, if omitted)
    code: Vec<String>,
}

#[derive(Debug, Subcommand)]
enum SshCommand {
    /// Add a public-key to a ~/.ssh/authorized_keys file
    Invite {
        /// length of code (in bytes/words)
        #[arg(short = 'c', long, value_name = "NUMWORDS", default_value_t = 2)]
        code_length: usize,
        /// Add to USER's ~/.ssh/authorized_keys
        #[arg(short = 'u', long, value_name = "USER")]
        user: Option<String>,
        #[command(flatten)]
        tor: TorArgs,
    },
    /// Send your SSH public-key
    ///
    /// In response to a 'wormhole ssh invite' this will send the public-key you specify
    /// (if there's only one in ~/.ssh/* that will be sent).
    Accept {
        code: String,
        /// the public key file (or a directory to look for *.pub files in)
        #[arg(short = 'F', long, value_name = "PATH")]
        key_file: Option<PathBuf>,
        /// Skip confirmation prompt to send key
        #[arg(short = 'y', long)]
        yes: bool,
        #[command(flatten)]
        tor: TorArgs,
    },
}

impl Command {
    /// The Tor options, for the commands that have them.
    fn tor(&self) -> Option<&TorArgs> {
        match self {
            Command::Send(args) => Some(&args.tor),
            Command::Receive(args) => Some(&args.tor),
            Command::Ssh(SshCommand::Invite { tor, .. } | SshCommand::Accept { tor, .. }) => {
                Some(tor)
            }
            Command::Update(_) => None,
        }
    }
}

/// Parses the command line, runs it, and returns the process exit code.
pub fn main() -> i32 {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) if err.kind() == clap::error::ErrorKind::DisplayVersion => {
            print_version();
            return 0;
        }
        Err(err) => err.exit(),
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("ERROR: cannot start the async runtime: {err}");
            return 1;
        }
    };
    let code = runtime.block_on(run(cli));
    // A prompt may still be blocked reading stdin after a Ctrl-C; don't wait for it.
    runtime.shutdown_timeout(Duration::from_millis(100));
    code
}

/// `--version`, with the update notice when the cache knows of a newer release (on a
/// terminal, not in `--plain` mode; see `update::version_line`).
fn print_version() {
    let base = format!("wormhole-rs {VERSION}");
    let plain = std::env::args().any(|arg| arg == "--plain");
    println!(
        "{}",
        update::version_line(&base, io::stdout().is_terminal(), plain)
    );
}

async fn run(cli: Cli) -> i32 {
    if let Command::Update(args) = &cli.command {
        return update::run_update(args.check, args.force).await;
    }
    let (handle, cancel) = CancelToken::new();
    let prompt_cancel = handle.clone();
    let tor_slot = TorSlot::default();
    let signal_slot = Arc::clone(&tor_slot);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            handle.cancel();
            // A second Ctrl-C means "now": skip the tidy close (but give the shell its cursor
            // back if the TUI had hidden it; exit() runs no destructors).
            if tokio::signal::ctrl_c().await.is_ok() {
                tui::restore_terminal();
                stop_tor(&signal_slot);
                std::process::exit(130);
            }
        }
    });
    let renderer = make_renderer(&cli, &cancel);
    // Shown only if its background check is done by the time the summary is.
    let notice = (wants_update_notice(&cli.command, renderer.tui().is_some())
        && wormhole::update::notice::notice_allowed_here(
            wormhole::update::CURRENT_VERSION,
            true,
            cli.plain,
        ))
    .then(update::NoticeCheck::start);
    let result = dispatch(cli, &renderer, &cancel, prompt_cancel, &tor_slot).await;
    stop_tor(&tor_slot);
    if let Err(err) = &result {
        renderer.emit(Event::Failed(describe_error(err)));
    }
    let outcome = renderer.finish().await;
    if outcome.is_some()
        && let Some(text) = notice.and_then(update::NoticeCheck::take)
    {
        eprintln!("{text}");
    }
    exit_code(&result, outcome.as_ref())
}

/// Whether this run may check for an update in the background: only with the TUI (a terminal,
/// never `--plain` or a pipe), and never when Tor was asked for, because the check connects
/// to GitHub directly and would show it the user's own address.
fn wants_update_notice(command: &Command, has_tui: bool) -> bool {
    has_tui && !command.tor().is_some_and(TorArgs::requested)
}

/// 0 on success, 130 when cancelled, 1 for any other failure. The TUI's view only matters when
/// the transfer failed: if the panel ended as interrupted (Ctrl-C), the failure that followed
/// is the cancellation winding down, so it is 130 like the plain path's `Cancelled`.
fn exit_code(result: &Result<(), TransferError>, outcome: Option<&Outcome>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(TransferError::Cancelled) => 130,
        Err(_) if outcome == Some(&Outcome::Interrupted) => 130,
        Err(_) => 1,
    }
}

/// THE UI SWITCH POINT: the TUI for `send`/`receive` when stdout is a terminal and neither
/// `--plain`, `--hide-progress`, `CI` nor `TERM=dumb` says otherwise (`tui::should_use_tui`;
/// `NO_COLOR` keeps the TUI and drops its colour). `ssh` always uses plain lines: its
/// prompts and messages are printed directly. Everything non-interactive (pipes, the
/// interop harness's `docker exec -T`) therefore gets the Python-exact plain output.
fn make_renderer(cli: &Cli, cancel: &CancelToken) -> Renderer {
    let tui_role = match &cli.command {
        Command::Send(args) => Some((Role::Send, &args.common)),
        Command::Receive(args) => Some((Role::Receive, &args.common)),
        Command::Ssh(_) | Command::Update(_) => None,
    };
    if let Some((role, common)) = tui_role
        && tui::should_use_tui(cli.plain, common.hide_progress)
    {
        let opts = TuiOptions {
            verify: common.verify,
            qr: matches!(&cli.command, Command::Send(args) if qr_wanted(args)),
            zero_mode: common.zeromode,
            allocate: matches!(&cli.command, Command::Receive(args) if args.allocate),
            ..TuiOptions::new(role)
        };
        return Renderer::Tui(TuiRenderer::new(opts, cancel.clone()));
    }
    Renderer::Plain(make_plain_renderer(cli))
}

fn make_plain_renderer(cli: &Cli) -> PlainRenderer {
    let (role, common, qr) = match &cli.command {
        Command::Send(args) => (PlainRole::Send, Some(&args.common), qr_wanted(args)),
        Command::Receive(args) if args.allocate => {
            (PlainRole::ReceiveAllocate, Some(&args.common), false)
        }
        Command::Receive(args) => (PlainRole::Receive, Some(&args.common), false),
        Command::Ssh(SshCommand::Invite { .. }) => (PlainRole::SshInvite, None, false),
        Command::Ssh(SshCommand::Accept { .. }) | Command::Update(_) => {
            (PlainRole::SshAccept, None, false)
        }
    };
    PlainRenderer::new(PlainOptions {
        role,
        verify: common.is_some_and(|c| c.verify),
        zero_mode: common.is_some_and(|c| c.zeromode),
        qr,
        hide_progress: common.is_none_or(|c| c.hide_progress),
    })
}

/// `--qr` is the default; `--no-qr`, or `WORMHOLE_QR` set to a false value, turns it off
/// (click's boolean env parsing: 0/false/no/off). An explicit `--qr` beats the env var.
fn qr_wanted(args: &SendArgs) -> bool {
    if args.no_qr {
        return false;
    }
    if args.qr {
        return true;
    }
    let env = std::env::var("WORMHOLE_QR")
        .unwrap_or_default()
        .to_ascii_lowercase();
    !matches!(env.as_str(), "0" | "false" | "no" | "off" | "f" | "n")
}

async fn dispatch(
    cli: Cli,
    renderer: &Renderer,
    cancel: &CancelToken,
    prompt_cancel: CancelHandle,
    tor_slot: &TorSlot,
) -> Result<(), TransferError> {
    let listen = match &cli.command {
        Command::Send(SendArgs { common, .. }) | Command::Receive(ReceiveArgs { common, .. }) => {
            !common.no_listen
        }
        Command::Ssh(_) | Command::Update(_) => true,
    };
    let mut transit = TransitConfig::default()
        .with_relay(&cli.transit_helper)
        .map_err(|err| TransferError::Usage(format!("{err}; expected tcp:HOST:PORT")))?;
    transit.allow_direct = listen;
    // Before anything else can connect, and a failure ends the run: never fall back.
    if let Some(mode) = cli.command.tor().map(TorArgs::mode).transpose()?.flatten() {
        let status = |line: &str| renderer.notice(line);
        let started = cancel.guard(tor::start(&mode, &status)).await?;
        transit.dialer = started.dialer;
        *tor_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = started.process;
    }
    let mut config = TransferConfig::new(cli.relay_url.clone(), transit);
    if let Some(appid) = &cli.appid {
        config.appid = appid.clone();
    }
    let cwd =
        std::env::current_dir().map_err(TransferError::io("finding the current directory"))?;
    let prompter = CliPrompter {
        inner: TerminalPrompter {
            cancel: prompt_cancel,
        },
        tui: renderer.tui(),
    };
    match cli.command {
        Command::Send(args) => run_send(&config, args, cwd, renderer, &prompter, cancel).await,
        Command::Receive(args) => {
            run_receive(&config, args, cwd, renderer, &prompter, cancel).await
        }
        Command::Ssh(command) => run_ssh(&config, command, cancel, renderer).await,
        // handled in `run` before any renderer exists
        Command::Update(_) => Ok(()),
    }
}

async fn run_send(
    config: &TransferConfig,
    args: SendArgs,
    cwd: PathBuf,
    renderer: &Renderer,
    prompter: &CliPrompter<'_, TerminalPrompter>,
    cancel: &CancelToken,
) -> Result<(), TransferError> {
    let code = match (args.common.zeromode, args.code) {
        (true, Some(_)) => {
            return Err(TransferError::Usage(
                "-0 cannot be combined with --code".into(),
            ));
        }
        (true, None) => Some("0-".to_owned()),
        (false, code) => code,
    };
    let what = match (args.text, args.what) {
        (Some(text), _) if text == "-" => {
            renderer.status("Reading text message from stdin..");
            let mut text = String::new();
            io::stdin()
                .read_to_string(&mut text)
                .map_err(TransferError::io("reading stdin"))?;
            SendWhat::Text(text)
        }
        (Some(text), _) => SendWhat::Text(text),
        (None, Some(path)) => SendWhat::Path(path),
        (None, None) => SendWhat::Text(read_prompted_line("Text to send: ")?),
    };
    let options = SendOptions {
        code,
        code_length: args.common.code_length.unwrap_or(2),
        verify: args.common.verify,
        cwd,
    };
    send(config, what, &options, renderer, prompter, cancel).await
}

async fn run_receive(
    config: &TransferConfig,
    args: ReceiveArgs,
    cwd: PathBuf,
    renderer: &Renderer,
    prompter: &CliPrompter<'_, TerminalPrompter>,
    cancel: &CancelToken,
) -> Result<(), TransferError> {
    if !args.code.is_empty() && args.allocate {
        return Err(TransferError::Usage(
            "Cannot specify a code when using --allocate".into(),
        ));
    }
    if args.common.code_length.is_some() && !args.allocate {
        return Err(TransferError::Usage(
            "Must use --allocate with --code-length".into(),
        ));
    }
    if args.code.len() > 1 {
        return Err(TransferError::Usage(format!(
            "Pass either no code or just one code; you passed {}: {}",
            args.code.len(),
            args.code.join(", ")
        )));
    }
    let code_length = args.common.code_length.unwrap_or(2);
    let code = match (args.common.zeromode, args.code.into_iter().next()) {
        (true, Some(_)) => {
            return Err(TransferError::Usage(
                "-0 cannot be combined with a code".into(),
            ));
        }
        (true, None) => CodeSource::Given("0-".into()),
        (false, Some(code)) => CodeSource::Given(code),
        (false, None) if args.allocate => CodeSource::Allocate { code_length },
        (false, None) => CodeSource::Prompt { code_length },
    };
    let options = ReceiveOptions {
        code,
        accept_file: args.accept_file,
        verify: args.common.verify,
        output: args.output_file,
        only_text: args.only_text,
        cwd,
    };
    receive(config, &options, renderer, prompter, cancel)
        .await
        .map(drop)
}

async fn run_ssh(
    config: &TransferConfig,
    command: SshCommand,
    cancel: &CancelToken,
    renderer: &Renderer,
) -> Result<(), TransferError> {
    match command {
        SshCommand::Invite {
            code_length, user, ..
        } => {
            let plan = ssh::plan_invite(&ssh::ssh_dir_for(user.as_deref())?)?;
            for note in &plan.notes {
                println!("{note}");
            }
            let key = ssh::invite(config, &plan, code_length, renderer, cancel).await?;
            println!(
                "Appended key type='{}' id='{}' to '{}'",
                key.kind,
                key.key_id,
                plan.authorized_keys.display()
            );
            Ok(())
        }
        SshCommand::Accept {
            code,
            key_file,
            yes,
            ..
        } => {
            let home = ssh::home_dir().unwrap_or_default();
            let key = ssh::find_public_key(key_file.as_deref(), &home, choose_key)?;
            println!(
                "Sending public key type='{}' keyid='{}'",
                key.kind, key.key_id
            );
            if !yes
                && !confirm(&format!(
                    "Really send public key '{}' ? [y/N]: ",
                    key.key_id
                ))?
            {
                println!("Aborted!");
                return Err(TransferError::Rejected("not sending the key".into()));
            }
            ssh::accept(config, &code, &key, renderer, cancel).await?;
            println!("Key sent.");
            Ok(())
        }
    }
}

/// Upstream's key menu: "Multiple public-keys found: ... Send which one?".
fn choose_key(names: &[String]) -> Option<usize> {
    let menu: Vec<String> = names
        .iter()
        .enumerate()
        .map(|(i, n)| format!("  {i}: {n}"))
        .collect();
    loop {
        let answer = read_prompted_line(&format!(
            "Multiple public-keys found:\n{}\nSend which one?: ",
            menu.join("\n")
        ))
        .ok()?;
        if let Ok(index) = answer.trim().parse::<usize>()
            && index < names.len()
        {
            return Some(index);
        }
    }
}

fn confirm(question: &str) -> Result<bool, TransferError> {
    let answer = read_prompted_line(question)?;
    Ok(answer.trim().to_ascii_lowercase().starts_with('y'))
}

/// Prints `prompt` on stderr and reads one line from stdin (without its newline). EOF is
/// an error: there is no answer to act on.
fn read_prompted_line(prompt: &str) -> Result<String, TransferError> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    let mut line = String::new();
    let read = io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(TransferError::io("reading stdin"))?;
    if read == 0 {
        return Err(TransferError::Usage("no answer (end of input)".into()));
    }
    Ok(line.trim_end_matches(['\n', '\r']).to_owned())
}

/// Python-style messages: `TransferError: ...` for transfer failures, `ERROR: ...` with
/// upstream's wording for the well-known ones.
fn describe_error(err: &TransferError) -> String {
    match err {
        TransferError::Wormhole(WormholeError::WrongCode) => {
            "ERROR:  Key confirmation failed. Either you or your correspondent\n\
             typed the code wrong, or a would-be man-in-the-middle attacker guessed\n\
             incorrectly. Try sending the file again."
                .into()
        }
        TransferError::Wormhole(WormholeError::Server(reason)) if reason.contains("crowded") => {
            "ERROR: Too many peers have attempted to connect to this mailbox. Try again with \
             your intended peer, making sure you get a brand-new code and that it is \
             transcribed correctly. If this keeps happening, it may be due to an attack."
                .into()
        }
        TransferError::Wormhole(other) => format!("ERROR: {other}"),
        TransferError::Transit(other) => format!("ERROR: {other}"),
        TransferError::Tor(other) => format!("ERROR: {other}"),
        TransferError::Cancelled => "ERROR: cancelled".into(),
        TransferError::Usage(message) => format!("ERROR: {message}"),
        other => format!("TransferError: {other}"),
    }
}

/// Asks on the terminal. Every read runs on a blocking thread so the transfer's other
/// tasks (and Ctrl-C) keep running.
struct TerminalPrompter {
    /// Fired when Ctrl-C is pressed in the raw-mode code editor, where it arrives as a key
    /// rather than SIGINT, so it cancels like any other Ctrl-C (exit 130, finding 17).
    cancel: CancelHandle,
}

impl Prompter for TerminalPrompter {
    async fn confirm_verifier(&self, verifier: &str) -> bool {
        let prompt = format!("Verifier {verifier}. ok? (yes/no): ");
        blocking(move || {
            loop {
                match read_prompted_line(&prompt).map(|a| a.to_ascii_lowercase()) {
                    Ok(answer) if answer == "yes" => return true,
                    Ok(answer) if answer == "no" => return false,
                    Ok(_) => continue,
                    Err(_) => return false,
                }
            }
        })
        .await
    }

    async fn accept_offer(&self, _offer: &OfferKind) -> bool {
        blocking(|| match read_prompted_line("ok? (Y/n): ") {
            Ok(answer) => answer.is_empty() || answer.to_ascii_lowercase().starts_with('y'),
            Err(_) => false,
        })
        .await
    }

    async fn input_code(&self, lister: NameplateLister, code_length: usize) -> Option<String> {
        let cancel = self.cancel.clone();
        blocking(move || {
            let prompt = "Enter receive wormhole code: ";
            if !io::stdin().is_terminal() {
                return read_prompted_line(prompt).ok();
            }
            let complete = |line: &str| {
                let nameplates = if line.contains('-') {
                    Vec::new()
                } else {
                    lister.list_blocking()
                };
                wormhole::core::wordlist::complete_code(line, &nameplates, code_length)
            };
            let (code, used_tab) = match lineedit::read_line(prompt, complete).ok()? {
                lineedit::LineOutcome::Line(code, used_tab) => (code, used_tab),
                lineedit::LineOutcome::Interrupted => {
                    cancel.cancel();
                    return None;
                }
                lineedit::LineOutcome::Eof => return None,
            };
            if !used_tab {
                eprintln!(" (note: you can use <Tab> to complete words)");
            }
            Some(code)
        })
        .await
    }
}

/// Runs a blocking closure off the runtime; a panicked closure counts as "no".
async fn blocking<T: Send + Default + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("wormhole-rs").chain(args.iter().copied())).unwrap()
    }

    #[test]
    fn clap_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn python_flags_parse() {
        let cli = parse(&[
            "--relay-url",
            "ws://x:4000/v1",
            "--transit-helper",
            "tcp:r:4001",
            "send",
            "--hide-progress",
            "--code",
            "7-a-b",
            "-v",
            "--no-listen",
            "--no-qr",
            "file.bin",
        ]);
        assert_eq!(cli.relay_url, "ws://x:4000/v1");
        let Command::Send(args) = cli.command else {
            panic!()
        };
        assert!(
            args.common.verify && args.common.hide_progress && args.common.no_listen && args.no_qr
        );
        assert_eq!(args.code.as_deref(), Some("7-a-b"));
        assert_eq!(args.what, Some(PathBuf::from("file.bin")));

        let cli = parse(&["rx", "--accept-file", "-o", "out", "--only-text", "-0"]);
        let Command::Receive(args) = cli.command else {
            panic!()
        };
        assert!(args.accept_file && args.only_text && args.common.zeromode);
        assert_eq!(args.output_file, Some(PathBuf::from("out")));

        let cli = parse(&["send", "--text", "-"]);
        let Command::Send(args) = cli.command else {
            panic!()
        };
        assert_eq!(args.text.as_deref(), Some("-"));

        let cli = parse(&["ssh", "accept", "4-x-y", "-y", "-F", "k.pub"]);
        assert!(matches!(
            cli.command,
            Command::Ssh(SshCommand::Accept { yes: true, .. })
        ));
        let cli = parse(&["ssh", "invite", "-u", "bob", "-c", "3"]);
        assert!(matches!(
            cli.command,
            Command::Ssh(SshCommand::Invite { code_length: 3, .. })
        ));
        let cli = parse(&["recieve", "1-a-b"]);
        assert!(matches!(cli.command, Command::Receive(_)));
    }

    #[test]
    fn every_tor_option_means_tor() {
        let mode = |args: &[&str]| parse(args).command.tor().unwrap().mode().unwrap();
        let port = tor::parse_control_endpoint("tcp:127.0.0.1:9251").unwrap();
        for command in [
            &["send", "--text", "x"][..],
            &["receive", "1-a-b"],
            &["ssh", "invite"],
            &["ssh", "accept", "1-a-b"],
        ] {
            let with = |extra: &[&'static str]| [command, extra].concat();
            assert_eq!(mode(command), None);
            assert_eq!(mode(&with(&["--tor"])), Some(TorMode::Find));
            assert_eq!(mode(&with(&["--launch-tor"])), Some(TorMode::Launch));
            assert_eq!(
                mode(&with(&["--tor", "--launch-tor"])),
                Some(TorMode::Launch)
            );
            assert_eq!(
                mode(&with(&["--tor-control-port=tcp:127.0.0.1:9251"])),
                Some(TorMode::ControlPort(port.clone()))
            );
        }
        // An unusable value is an error, never "no Tor", and still counts as asking for Tor.
        let cli = parse(&["send", "--tor", "--tor-control-port="]);
        assert!(cli.command.tor().unwrap().mode().is_err());
        assert!(cli.command.tor().unwrap().requested());
    }

    #[test]
    fn the_update_check_never_runs_with_any_tor_option() {
        let wanted = |args: &[&str]| wants_update_notice(&parse(args).command, true);
        assert!(wanted(&["send", "x"]) && wanted(&["receive"]));
        assert!(!wants_update_notice(&parse(&["send", "x"]).command, false));
        for command in ["send", "receive"] {
            for option in ["--tor", "--launch-tor", "--tor-control-port=nonsense"] {
                assert!(!wanted(&[command, option]), "{command} {option}");
            }
        }
    }

    #[test]
    fn tor_options_that_make_no_sense_are_usage_errors() {
        for args in [
            &[
                "send",
                "--tor",
                "--launch-tor",
                "--tor-control-port=tcp:127.0.0.1:9051",
            ][..],
            &["update", "--tor"],
        ] {
            let args = std::iter::once("wormhole-rs").chain(args.iter().copied());
            assert_eq!(Cli::try_parse_from(args).unwrap_err().exit_code(), 2);
        }
    }

    #[test]
    fn update_flags_parse() {
        let Command::Update(args) = parse(&["update", "--check", "--force"]).command else {
            panic!("expected update");
        };
        assert!(args.check && args.force);
        let Command::Update(args) = parse(&["update"]).command else {
            panic!("expected update");
        };
        assert!(!args.check && !args.force);
    }

    #[test]
    fn exit_codes_match_the_plain_path_whatever_the_tui_saw() {
        let failed = Err(TransferError::HashMismatch);
        let cancelled = Err(TransferError::Cancelled);
        assert_eq!(exit_code(&Ok(()), None), 0);
        assert_eq!(exit_code(&Ok(()), Some(&Outcome::Interrupted)), 0);
        assert_eq!(exit_code(&cancelled, None), 130);
        assert_eq!(exit_code(&cancelled, Some(&Outcome::Interrupted)), 130);
        assert_eq!(exit_code(&failed, None), 1);
        assert_eq!(exit_code(&failed, Some(&Outcome::Failed("x".into()))), 1);
        assert_eq!(
            exit_code(&failed, Some(&Outcome::Interrupted)),
            130,
            "a failure while winding down from Ctrl-C is still a cancel"
        );
    }

    #[test]
    fn errors_read_like_python() {
        let wrong = describe_error(&TransferError::Wormhole(WormholeError::WrongCode));
        assert!(wrong.starts_with("ERROR:  Key confirmation failed."));
        assert_eq!(
            describe_error(&TransferError::PeerError("transfer rejected".into())),
            "TransferError: remote error, transfer abandoned: transfer rejected"
        );
        assert_eq!(
            describe_error(&TransferError::HashMismatch),
            "TransferError: Transfer failed (bad remote hash)"
        );
    }
}
