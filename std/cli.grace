//! Grace CLI Argument Parser & ANSI Terminal Styling (`std.cli`).
//!
//! Provides the `Cli` declarative flag/option/subcommand parser (with auto `--help`
//! and `--version` generation) plus TTY-aware ANSI color helpers honoring `NO_COLOR`.

/// Declarative CLI argument, flag, option, and subcommand parser (RAII-freed at scope exit).
pub struct Cli

impl Cli {
    /// Creates a new CLI parser with application `name`, `version`, and `description`.
    pub fn new(name: str, version: str, desc: str) -> Cli
    /// Returns the application name.
    pub fn name(self) -> str
    /// Returns the version string.
    pub fn version(self) -> str
    /// Returns the application description.
    pub fn description(self) -> str
    /// Returns the application name and version, separated by a space only when both are non-empty, without a trailing newline.
    pub fn version_text(self) -> str
    /// Registers a boolean flag (`--long_name`, optional `-short_name`).
    pub fn flag(mut self, long_name: str, short_name: str, help: str)
    /// Registers a value-taking option (`--long_name <val>`) with `default_val`.
    pub fn opt(mut self, long_name: str, short_name: str, default_val: str, help: str)
    /// Parses process `sys.arg(...)` arguments; returns `true` on success.
    pub fn parse(mut self) -> bool
    /// Parses an explicit `StrVec` of arguments (useful for unit tests).
    pub fn parse_args(mut self, args: StrVec) -> bool
    /// Returns `true` if flag or option `name` was supplied on the command line.
    pub fn has(self, name: str) -> bool
    /// Returns string value of option `name` (or its default).
    pub fn get(self, name: str) -> str
    /// Parses option `name` as `i64`, falling back to `default_val`.
    pub fn get_i64(self, name: str, default_val: i64) -> i64
    /// Returns the number of positional arguments parsed.
    pub fn pos_count(self) -> i64
    /// Returns positional argument at 0-based `idx`, or `""`.
    pub fn pos(self, idx: i64) -> str
    /// Returns the first positional argument (subcommand), or `""`.
    pub fn subcommand(self) -> str
    /// Returns `true` if `-h` or `--help` was passed.
    pub fn wants_help(self) -> bool
    /// Returns `true` if `-V` or `--version` was passed.
    pub fn wants_version(self) -> bool
    /// Renders formatted usage & option help text.
    pub fn help_text(self) -> str
    /// Enables strict argument validation for subsequent parses. Off by default.
    pub fn strict(mut self, enabled: bool)
    /// Returns newline-separated diagnostics from the last parse, or `""` on success.
    pub fn errors(self) -> str
    /// Returns the number of diagnostics from the last parse.
    pub fn error_count(self) -> i64
    /// Returns the diagnostic at zero-based index `idx`, or `""` if out of range.
    pub fn error(self, idx: i64) -> str
}

/// Returns `true` if stdout is attached to an interactive terminal (TTY).
/// To check stdin instead, use `std.term.is_tty_fd(0)`.
pub fn is_tty() -> bool {
    __rt.cli_term_is_tty()
}

/// Returns current terminal column width (defaults to 80 when not a TTY).
pub fn term_width() -> i64 {
    __rt.cli_term_width()
}

/// Returns `true` if ANSI colors should be emitted (honors `NO_COLOR` and `FORCE_COLOR`).
pub fn color_enabled() -> bool {
    __rt.cli_term_color_enabled()
}

/// Wraps `s` in ANSI SGR escape `code` when terminal color is enabled.
pub fn style(code: str, s: str) -> str {
    __rt.cli_ansi_wrap(code, s)
}

/// Formats `s` in bold when terminal color is enabled.
pub fn bold(s: str) -> str { __rt.cli_ansi_wrap("1", s) }
/// Formats `s` in dim/faint style when terminal color is enabled.
pub fn dim(s: str) -> str { __rt.cli_ansi_wrap("2", s) }
/// Formats `s` in red foreground when terminal color is enabled.
pub fn red(s: str) -> str { __rt.cli_ansi_wrap("31", s) }
/// Formats `s` in green foreground when terminal color is enabled.
pub fn green(s: str) -> str { __rt.cli_ansi_wrap("32", s) }
/// Formats `s` in yellow foreground when terminal color is enabled.
pub fn yellow(s: str) -> str { __rt.cli_ansi_wrap("33", s) }
/// Formats `s` in blue foreground when terminal color is enabled.
pub fn blue(s: str) -> str { __rt.cli_ansi_wrap("34", s) }
/// Formats `s` in magenta foreground when terminal color is enabled.
pub fn magenta(s: str) -> str { __rt.cli_ansi_wrap("35", s) }
/// Formats `s` in cyan foreground when terminal color is enabled.
pub fn cyan(s: str) -> str { __rt.cli_ansi_wrap("36", s) }
/// Formats `s` in gray foreground when terminal color is enabled.
pub fn gray(s: str) -> str { __rt.cli_ansi_wrap("90", s) }

/// Strips all ANSI CSI escape sequences from `s`.
pub fn strip_ansi(s: str) -> str {
    __rt.cli_ansi_strip(s)
}

/// Displays `label` and reads a single line from stdin.
pub fn prompt(label: str) -> str {
    __rt.cli_prompt(label)
}

/// Displays a yes/no prompt and returns the user's boolean choice.
pub fn confirm(label: str, default_yes: bool) -> bool {
    __rt.cli_confirm(label, default_yes)
}
