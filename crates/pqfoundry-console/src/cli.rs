//! Command-line parsing and the headless/interactive dispatch.

use std::io::{self, IsTerminal};
use std::path::PathBuf;

use crate::app::App;
use crate::headless::{custody_json, render_plain};
use crate::render::Theme;
use crate::terminal::run_tui;

/// Default number of retained events.
pub const DEFAULT_CAPACITY: usize = 256;
/// Default custody-record export path.
pub const DEFAULT_EXPORT: &str = "pqfoundry-custody.json";

/// Parsed command line for one run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Options {
    /// Command script, one console command per line.
    pub script: Option<PathBuf>,
    /// Custody-record export path.
    pub export: PathBuf,
    /// Retained event capacity.
    pub capacity: usize,
    /// Force line-oriented output.
    pub plain: bool,
    /// Force JSON output.
    pub json: bool,
    /// Use ASCII borders.
    pub ascii: bool,
    /// Disable colour.
    pub no_color: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            script: None,
            export: PathBuf::from(DEFAULT_EXPORT),
            capacity: DEFAULT_CAPACITY,
            plain: false,
            json: false,
            ascii: false,
            no_color: false,
        }
    }
}

/// What the command line asked for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command {
    /// Run the console with these options.
    Run(Options),
    /// Print help and exit.
    Help,
}

/// Parses arguments (without the program name).
///
/// # Errors
///
/// Returns a usage message for unknown flags, missing values, or conflicting
/// modes.
pub fn parse<I: IntoIterator<Item = String>>(args: I) -> Result<Command, String> {
    let mut options = Options::default();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--script" => options.script = Some(PathBuf::from(next_value(&mut args, &arg)?)),
            "--export" => options.export = PathBuf::from(next_value(&mut args, &arg)?),
            "--capacity" => {
                let value = next_value(&mut args, &arg)?;
                options.capacity = value
                    .parse::<usize>()
                    .map_err(|_| format!("--capacity expects a positive integer, got {value}"))?;
            }
            "--plain" => options.plain = true,
            "--json" => options.json = true,
            "--ascii" => options.ascii = true,
            "--no-color" => options.no_color = true,
            "--help" | "-h" => return Ok(Command::Help),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if options.plain && options.json {
        return Err("--plain and --json are mutually exclusive".to_owned());
    }
    if options.capacity == 0 {
        return Err("--capacity must be at least 1".to_owned());
    }
    Ok(Command::Run(options))
}

fn next_value<I: Iterator<Item = String>>(args: &mut I, flag: &str) -> Result<String, String> {
    args.next().ok_or_else(|| format!("{flag} needs a value"))
}

/// Runs the console and returns the process exit code.
///
/// Codes: `0` clean, `1` a scripted or interactive command failed, `2` usage,
/// script, JSON, or terminal failure.
#[must_use]
pub fn run(options: Options) -> i32 {
    let interactive = io::stdout().is_terminal() && !options.plain && !options.json;
    let mut app = App::new(options.export.clone(), options.capacity);
    if let Some(path) = &options.script {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) => {
                eprintln!(
                    "pqfoundry-console: cannot read script {}: {error}",
                    path.display()
                );
                return 2;
            }
        };
        run_script(&mut app, &text);
    }
    if interactive {
        let theme = Theme::detect(options.no_color, options.ascii);
        return match run_tui(app, theme) {
            Ok(code) => code,
            Err(error) => {
                eprintln!("pqfoundry-console: terminal error: {error}");
                2
            }
        };
    }
    if options.json {
        return match custody_json(&app) {
            Ok(document) => {
                println!("{document}");
                app.exit_code()
            }
            Err(error) => {
                eprintln!("pqfoundry-console: JSON error: {error}");
                2
            }
        };
    }
    println!("{}", render_plain(&app));
    app.exit_code()
}

/// Applies every non-comment line of a script through the same reducer the
/// TUI uses.
pub fn run_script(app: &mut App, text: &str) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        app.run_line(line);
    }
}

/// Returns the help text.
#[must_use]
pub fn help_text() -> &'static str {
    "pqfoundry-console - host-only PQFoundry ceremony console

USAGE:
  pqfoundry-console [OPTIONS]

OPTIONS:
  --script FILE     run console commands from FILE (headless-first)
  --export FILE     custody-record path (default pqfoundry-custody.json)
  --capacity N      retained events (default 256)
  --plain           force line-oriented output
  --json            force the custody-record JSON document
  --ascii           ASCII borders and gauge glyphs
  --no-color        disable colour (NO_COLOR is also honoured)
  -h, --help        print this help

COMMANDS (interactive `:` prompt or --script):
  create t=2 n=3 [max-rejections=0] [serial=NAME] [epoch=1]
  begin
  submit FILE
  paste signer=<32 hex> role=<role> decision=<approve|reject> attestation=<128 hex> [digest=<64 hex>]
  finalize confirm
  execute <digest-prefix>   (at least 8 hex digits of the transcript digest)
  reject confirm
  verify
  export [FILE]
  help

KEYS (interactive):
  q quit   : command   c create   b begin   s submit   p paste
  f finalize (y/n)   x execute   r reject (y/n)   v verify   e export
  ? help   tab focus   up/down scroll the focused pane

Non-TTY stdout, --plain, and --json never enter raw mode or the alternate
screen. Exit codes: 0 clean, 1 a command failed, 2 usage or terminal failure.
"
}
