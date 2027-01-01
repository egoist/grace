# `std.cli`

```grace
use std.cli
```

Grace CLI Argument Parser & ANSI Terminal Styling (`std.cli`).

Provides the `Cli` declarative flag/option/subcommand parser (with auto `--help`
and `--version` generation) plus TTY-aware ANSI color helpers honoring `NO_COLOR`.

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/cli.grace)

## Types & Structs

### `Cli` · [L7](https://github.com/egoist/grace/blob/master/std/cli.grace#L7)

```grace
pub struct Cli
```

Declarative CLI argument, flag, option, and subcommand parser (RAII-freed at scope exit).

## Functions

### `is_tty` · [L58](https://github.com/egoist/grace/blob/master/std/cli.grace#L58)

```grace
pub fn is_tty() -> bool
```

Returns `true` if stdout is attached to an interactive terminal (TTY).
To check stdin instead, use `std.term.is_tty_fd(0)`.

### `term_width` · [L63](https://github.com/egoist/grace/blob/master/std/cli.grace#L63)

```grace
pub fn term_width() -> i64
```

Returns current terminal column width (defaults to 80 when not a TTY).

### `color_enabled` · [L68](https://github.com/egoist/grace/blob/master/std/cli.grace#L68)

```grace
pub fn color_enabled() -> bool
```

Returns `true` if ANSI colors should be emitted (honors `NO_COLOR` and `FORCE_COLOR`).

### `style` · [L73](https://github.com/egoist/grace/blob/master/std/cli.grace#L73)

```grace
pub fn style(code: str, s: str) -> str
```

Wraps `s` in ANSI SGR escape `code` when terminal color is enabled.

### `bold` · [L78](https://github.com/egoist/grace/blob/master/std/cli.grace#L78)

```grace
pub fn bold(s: str) -> str
```

Formats `s` in bold when terminal color is enabled.

### `dim` · [L80](https://github.com/egoist/grace/blob/master/std/cli.grace#L80)

```grace
pub fn dim(s: str) -> str
```

Formats `s` in dim/faint style when terminal color is enabled.

### `red` · [L82](https://github.com/egoist/grace/blob/master/std/cli.grace#L82)

```grace
pub fn red(s: str) -> str
```

Formats `s` in red foreground when terminal color is enabled.

### `green` · [L84](https://github.com/egoist/grace/blob/master/std/cli.grace#L84)

```grace
pub fn green(s: str) -> str
```

Formats `s` in green foreground when terminal color is enabled.

### `yellow` · [L86](https://github.com/egoist/grace/blob/master/std/cli.grace#L86)

```grace
pub fn yellow(s: str) -> str
```

Formats `s` in yellow foreground when terminal color is enabled.

### `blue` · [L88](https://github.com/egoist/grace/blob/master/std/cli.grace#L88)

```grace
pub fn blue(s: str) -> str
```

Formats `s` in blue foreground when terminal color is enabled.

### `magenta` · [L90](https://github.com/egoist/grace/blob/master/std/cli.grace#L90)

```grace
pub fn magenta(s: str) -> str
```

Formats `s` in magenta foreground when terminal color is enabled.

### `cyan` · [L92](https://github.com/egoist/grace/blob/master/std/cli.grace#L92)

```grace
pub fn cyan(s: str) -> str
```

Formats `s` in cyan foreground when terminal color is enabled.

### `gray` · [L94](https://github.com/egoist/grace/blob/master/std/cli.grace#L94)

```grace
pub fn gray(s: str) -> str
```

Formats `s` in gray foreground when terminal color is enabled.

### `strip_ansi` · [L97](https://github.com/egoist/grace/blob/master/std/cli.grace#L97)

```grace
pub fn strip_ansi(s: str) -> str
```

Strips all ANSI CSI escape sequences from `s`.

### `prompt` · [L102](https://github.com/egoist/grace/blob/master/std/cli.grace#L102)

```grace
pub fn prompt(label: str) -> str
```

Displays `label` and reads a single line from stdin.

### `confirm` · [L107](https://github.com/egoist/grace/blob/master/std/cli.grace#L107)

```grace
pub fn confirm(label: str, default_yes: bool) -> bool
```

Displays a yes/no prompt and returns the user's boolean choice.

## Methods

### `Cli.new` · [L11](https://github.com/egoist/grace/blob/master/std/cli.grace#L11)

```grace
pub fn new(name: str, version: str, desc: str) -> Cli
```

Creates a new CLI parser with application `name`, `version`, and `description`.

### `Cli.name` · [L13](https://github.com/egoist/grace/blob/master/std/cli.grace#L13)

```grace
pub fn name(self) -> str
```

Returns the application name.

### `Cli.version` · [L15](https://github.com/egoist/grace/blob/master/std/cli.grace#L15)

```grace
pub fn version(self) -> str
```

Returns the version string.

### `Cli.description` · [L17](https://github.com/egoist/grace/blob/master/std/cli.grace#L17)

```grace
pub fn description(self) -> str
```

Returns the application description.

### `Cli.version_text` · [L19](https://github.com/egoist/grace/blob/master/std/cli.grace#L19)

```grace
pub fn version_text(self) -> str
```

Returns the application name and version, separated by a space only when both are non-empty, without a trailing newline.

### `Cli.flag` · [L21](https://github.com/egoist/grace/blob/master/std/cli.grace#L21)

```grace
pub fn flag(mut self, long_name: str, short_name: str, help: str)
```

Registers a boolean flag (`--long_name`, optional `-short_name`).

### `Cli.opt` · [L23](https://github.com/egoist/grace/blob/master/std/cli.grace#L23)

```grace
pub fn opt(mut self, long_name: str, short_name: str, default_val: str, help: str)
```

Registers a value-taking option (`--long_name <val>`) with `default_val`.

### `Cli.parse` · [L25](https://github.com/egoist/grace/blob/master/std/cli.grace#L25)

```grace
pub fn parse(mut self) -> bool
```

Parses process `sys.arg(...)` arguments; returns `true` on success.

### `Cli.parse_args` · [L27](https://github.com/egoist/grace/blob/master/std/cli.grace#L27)

```grace
pub fn parse_args(mut self, args: StrVec) -> bool
```

Parses an explicit `StrVec` of arguments (useful for unit tests).

### `Cli.has` · [L29](https://github.com/egoist/grace/blob/master/std/cli.grace#L29)

```grace
pub fn has(self, name: str) -> bool
```

Returns `true` if flag or option `name` was supplied on the command line.

### `Cli.get` · [L31](https://github.com/egoist/grace/blob/master/std/cli.grace#L31)

```grace
pub fn get(self, name: str) -> str
```

Returns string value of option `name` (or its default).

### `Cli.get_i64` · [L33](https://github.com/egoist/grace/blob/master/std/cli.grace#L33)

```grace
pub fn get_i64(self, name: str, default_val: i64) -> i64
```

Parses option `name` as `i64`, falling back to `default_val`.

### `Cli.pos_count` · [L35](https://github.com/egoist/grace/blob/master/std/cli.grace#L35)

```grace
pub fn pos_count(self) -> i64
```

Returns the number of positional arguments parsed.

### `Cli.pos` · [L37](https://github.com/egoist/grace/blob/master/std/cli.grace#L37)

```grace
pub fn pos(self, idx: i64) -> str
```

Returns positional argument at 0-based `idx`, or `""`.

### `Cli.subcommand` · [L39](https://github.com/egoist/grace/blob/master/std/cli.grace#L39)

```grace
pub fn subcommand(self) -> str
```

Returns the first positional argument (subcommand), or `""`.

### `Cli.wants_help` · [L41](https://github.com/egoist/grace/blob/master/std/cli.grace#L41)

```grace
pub fn wants_help(self) -> bool
```

Returns `true` if `-h` or `--help` was passed.

### `Cli.wants_version` · [L43](https://github.com/egoist/grace/blob/master/std/cli.grace#L43)

```grace
pub fn wants_version(self) -> bool
```

Returns `true` if `-V` or `--version` was passed.

### `Cli.help_text` · [L45](https://github.com/egoist/grace/blob/master/std/cli.grace#L45)

```grace
pub fn help_text(self) -> str
```

Renders formatted usage & option help text.

### `Cli.strict` · [L47](https://github.com/egoist/grace/blob/master/std/cli.grace#L47)

```grace
pub fn strict(mut self, enabled: bool)
```

Enables strict argument validation for subsequent parses. Off by default.

### `Cli.errors` · [L49](https://github.com/egoist/grace/blob/master/std/cli.grace#L49)

```grace
pub fn errors(self) -> str
```

Returns newline-separated diagnostics from the last parse, or `""` on success.

### `Cli.error_count` · [L51](https://github.com/egoist/grace/blob/master/std/cli.grace#L51)

```grace
pub fn error_count(self) -> i64
```

Returns the number of diagnostics from the last parse.

### `Cli.error` · [L53](https://github.com/egoist/grace/blob/master/std/cli.grace#L53)

```grace
pub fn error(self, idx: i64) -> str
```

Returns the diagnostic at zero-based index `idx`, or `""` if out of range.

