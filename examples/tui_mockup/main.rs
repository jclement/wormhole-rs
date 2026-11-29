//! A runnable mockup of the proposed btop-style TUI, with fake data: nothing here touches the
//! network or the real send/receive code. It exists so the design can be judged (and argued
//! about) before anything real is built.
//!
//! ```sh
//! cargo run --example tui_mockup                        # interactive: ←/→ or 1–9, q quits
//! cargo run --example tui_mockup -- --dump send-transfer --width 100
//! cargo run --example tui_mockup -- --dump done --width 60 --no-color
//! cargo run --example tui_mockup -- --dump-all docs/mockup   # regenerate the review dumps
//! cargo run --example tui_mockup -- --list
//! ```
//!
//! Like the real TUI it draws in an *inline* viewport (never the alternate screen), so what it
//! leaves on `q` stays in scrollback; each scene gets a viewport exactly its own height, which
//! is how the height cost of each screen can be seen. Colour follows the terminal: truecolor,
//! 256 or 16 colours from `COLORTERM`/`TERM`, none with `NO_COLOR`; `--depth` overrides.

mod fake;
mod scenes;

use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm::terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::buffer::Buffer;
use ratatui::layout::{Position, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::Widget;
use ratatui::{Terminal, TerminalOptions, Viewport};
use wormhole::ui::tui::widgets::{ColorDepth, Palette, Tone, buffer_to_ansi, buffer_to_text};

use scenes::{Ctx, Scene};

/// The design never grows wider than this: past it panels just stretch and the eye has to
/// travel. Today's panel takes the full width; this is one of the choices up for review.
const MAX_WIDTH: u16 = 100;

/// Frame interval: smooth enough for the graph to glide, cheap enough to ignore.
const FRAME: Duration = Duration::from_millis(50);

/// The widths the committed review dumps are made at.
const DUMP_WIDTHS: [u16; 2] = [100, 60];

/// What the command line asked for.
struct Args {
    dump: Option<String>,
    dump_all: Option<String>,
    list: bool,
    width: u16,
    height: Option<u16>,
    at: Option<f64>,
    depth: Option<ColorDepth>,
}

fn main() -> io::Result<()> {
    let args = match parse_args(std::env::args().skip(1).collect()) {
        Ok(args) => args,
        Err(message) => {
            eprintln!("tui_mockup: {message}");
            eprintln!(
                "usage: tui_mockup [--dump SCENE [--width N] [--height N] [--at SECONDS] \
                 [--no-color]] [--dump-all DIR] [--depth true|256|16|mono] [--list]"
            );
            std::process::exit(2);
        }
    };
    let depth = args.depth.unwrap_or_else(ColorDepth::detect);
    if args.list {
        for (index, scene) in Scene::ALL.iter().enumerate() {
            println!("{}  {:<17} {}", index + 1, scene.slug(), scene.blurb());
        }
        return Ok(());
    }
    if let Some(dir) = &args.dump_all {
        return dump_all(Path::new(dir));
    }
    if let Some(slug) = &args.dump {
        let scene = Scene::from_slug(slug).unwrap_or_else(|| {
            eprintln!("tui_mockup: no scene {slug:?}; --list shows them");
            std::process::exit(2);
        });
        let buf = render_frame(scene, args.width, args.height, args.at, depth);
        let text = if depth == ColorDepth::Mono {
            buffer_to_text(&buf)
        } else {
            buffer_to_ansi(&buf)
        };
        print!("{text}");
        return Ok(());
    }
    if !io::stdout().is_terminal() {
        eprintln!("tui_mockup: stdout is not a terminal; use --dump SCENE to print a frame");
        std::process::exit(1);
    }
    run_interactive(depth)
}

fn parse_args(raw: Vec<String>) -> Result<Args, String> {
    let mut args = Args {
        dump: None,
        dump_all: None,
        list: false,
        width: MAX_WIDTH,
        height: None,
        at: None,
        depth: None,
    };
    let mut iter = raw.into_iter();
    while let Some(flag) = iter.next() {
        let mut value = || iter.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--dump" => args.dump = Some(value()?),
            "--dump-all" => args.dump_all = Some(value()?),
            "--list" => args.list = true,
            "--width" => args.width = parse_number(&value()?, "--width")?,
            "--height" => args.height = Some(parse_number(&value()?, "--height")?),
            "--at" => args.at = Some(value()?.parse().map_err(|_| "--at takes seconds")?),
            "--no-color" => args.depth = Some(ColorDepth::Mono),
            "--depth" => args.depth = Some(parse_depth(&value()?)?),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(args)
}

fn parse_number(text: &str, flag: &str) -> Result<u16, String> {
    match text.parse::<u16>() {
        Ok(n) if (20..=400).contains(&n) => Ok(n),
        _ => Err(format!("{flag} takes a number from 20 to 400")),
    }
}

fn parse_depth(text: &str) -> Result<ColorDepth, String> {
    match text {
        "true" | "truecolor" | "24bit" => Ok(ColorDepth::TrueColor),
        "256" => Ok(ColorDepth::Ansi256),
        "16" => Ok(ColorDepth::Ansi16),
        "mono" | "none" => Ok(ColorDepth::Mono),
        _ => Err(format!("--depth takes true, 256, 16 or mono, not {text:?}")),
    }
}

// ---- Dumps ----

/// One frame of `scene` in a fresh buffer: `width` columns (or the scene's forced width),
/// the scene's own height unless `height` overrides it, at the scene's snapshot time unless
/// `at` says otherwise.
fn render_frame(
    scene: Scene,
    width: u16,
    height: Option<u16>,
    at: Option<f64>,
    depth: ColorDepth,
) -> Buffer {
    let width = scene.forced_width().unwrap_or(width);
    let height = height.unwrap_or_else(|| scene.height(width));
    let depth = if scene.forces_mono() {
        ColorDepth::Mono
    } else {
        depth
    };
    let area = Rect::new(0, 0, width, height);
    let mut buf = Buffer::empty(area);
    let ctx = Ctx {
        palette: Palette::new(depth),
        t: at.unwrap_or_else(|| scene.snapshot()),
    };
    scene.render(area, &mut buf, &ctx);
    buf
}

/// Writes `<scene>-<width>.txt` (plain) and `<scene>-<width>.ansi` (truecolor) for every
/// scene at every review width, plus an index with each scene's height.
fn dump_all(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut index = String::from("scene              rows@100  rows@60\n");
    for scene in Scene::ALL {
        for width in DUMP_WIDTHS {
            let plain = render_frame(scene, width, None, None, ColorDepth::Mono);
            let color = render_frame(scene, width, None, None, ColorDepth::TrueColor);
            let stem = format!("{}-{width}", scene.slug());
            std::fs::write(dir.join(format!("{stem}.txt")), buffer_to_text(&plain))?;
            std::fs::write(dir.join(format!("{stem}.ansi")), buffer_to_ansi(&color))?;
        }
        let rows = |width| scene.height(scene.forced_width().unwrap_or(width));
        index.push_str(&format!(
            "{:<18} {:>8}  {:>7}\n",
            scene.slug(),
            rows(100),
            rows(60)
        ));
    }
    std::fs::write(dir.join("heights.txt"), index)
}

// ---- Interactive ----

/// Raw mode on for the keys, restored however the loop ends.
struct RawMode;

impl RawMode {
    fn enable() -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}

type Term = Terminal<CrosstermBackend<io::Stdout>>;

/// The mockup's own help line under each scene; not part of the design or its height.
const HELP_ROWS: u16 = 1;

fn run_interactive(depth: ColorDepth) -> io::Result<()> {
    let _raw = RawMode::enable()?;
    let mut index = 0usize;
    let mut started = Instant::now();
    let mut term = open_viewport(Scene::ALL[index])?;
    loop {
        let scene = Scene::ALL[index];
        let t = started.elapsed().as_secs_f64() % scene.period();
        term.draw(|frame| draw(frame.area(), frame.buffer_mut(), scene, index, t, depth))?;
        if !event::poll(FRAME)? {
            continue;
        }
        let next = match event::read()? {
            Event::Key(key) => match navigate(key, index) {
                Navigation::Quit => break,
                Navigation::Stay => continue,
                Navigation::Go(next) => next,
            },
            Event::Resize(..) => index,
            _ => continue,
        };
        index = next;
        started = Instant::now();
        term = reopen_viewport(term, Scene::ALL[index])?;
    }
    leave(term)
}

enum Navigation {
    Quit,
    Stay,
    Go(usize),
}

fn navigate(key: KeyEvent, index: usize) -> Navigation {
    let count = Scene::ALL.len();
    match key.code {
        KeyCode::Char('q') | KeyCode::Esc => Navigation::Quit,
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => Navigation::Quit,
        KeyCode::Right | KeyCode::Char('l') | KeyCode::Char(' ') => {
            Navigation::Go((index + 1) % count)
        }
        KeyCode::Left | KeyCode::Char('h') => Navigation::Go((index + count - 1) % count),
        KeyCode::Char(digit @ '1'..='9') => {
            let picked = usize::from(digit as u8 - b'1');
            if picked < count {
                Navigation::Go(picked)
            } else {
                Navigation::Stay
            }
        }
        _ => Navigation::Stay,
    }
}

/// The scene's width in this terminal: the terminal's, capped at [`MAX_WIDTH`], or the
/// scene's forced width.
fn scene_width(scene: Scene, terminal_width: u16) -> u16 {
    let width = terminal_width.min(MAX_WIDTH);
    scene
        .forced_width()
        .map_or(width, |forced| forced.min(terminal_width))
}

fn open_viewport(scene: Scene) -> io::Result<Term> {
    let (columns, _) = terminal::size()?;
    let height = scene.height(scene_width(scene, columns)) + HELP_ROWS;
    let options = TerminalOptions {
        viewport: Viewport::Inline(height),
    };
    Terminal::with_options(CrosstermBackend::new(io::stdout()), options)
}

/// Clears the current viewport and opens one sized for `scene` in the same place, the way the
/// real TUI re-anchors after a prompt.
fn reopen_viewport(mut term: Term, scene: Scene) -> io::Result<Term> {
    let top = term.get_frame().area().top();
    term.clear()?;
    term.set_cursor_position(Position::new(0, top))?;
    drop(term);
    open_viewport(scene)
}

/// Parks the cursor under the last frame, so it stays in scrollback like the real summary.
fn leave(mut term: Term) -> io::Result<()> {
    let bottom = term.get_frame().area().bottom();
    term.set_cursor_position(Position::new(0, bottom.saturating_sub(HELP_ROWS)))?;
    crossterm::execute!(
        io::stdout(),
        terminal::Clear(terminal::ClearType::FromCursorDown),
        crossterm::cursor::Show
    )?;
    io::stdout().flush()
}

fn draw(area: Rect, buf: &mut Buffer, scene: Scene, index: usize, t: f64, depth: ColorDepth) {
    let width = scene_width(scene, area.width);
    let depth = if scene.forces_mono() {
        ColorDepth::Mono
    } else {
        depth
    };
    let palette = Palette::new(depth);
    let height = area.height.saturating_sub(HELP_ROWS);
    let ctx = Ctx { palette, t };
    scene.render(Rect::new(area.x, area.y, width, height), buf, &ctx);

    let help = Line::from(vec![
        Span::styled(
            format!(" ◀ {}/{} ▶ ", index + 1, Scene::ALL.len()),
            palette.tone(Tone::Accent),
        ),
        Span::styled(scene.slug(), palette.tone(Tone::Strong)),
        Span::styled(
            format!(" · {} · {height} rows · ←/→ 1–9 · q", scene.blurb()),
            palette.tone(Tone::Dim),
        ),
    ]);
    help.render(
        Rect::new(area.x, area.y + height, area.width, HELP_ROWS),
        buf,
    );
}
