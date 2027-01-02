# `std.cli`

```grace
use std.cli
```

Grace CLI Argument Parser & ANSI Terminal Styling (`std.cli`).

Provides the `Cli` declarative flag/option/subcommand parser (with auto `--help`
and `--version` generation) plus TTY-aware ANSI color helpers honoring `NO_COLOR`.

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/cli.grace)

## Types & Structs

### `Cli` · [L114](https://github.com/egoist/grace/blob/master/std/cli.grace#L114)

```grace
pub struct Cli {
    slab: Bytes,
    dyn_slab: Bytes,
    app_name: i64,
    app_ver: i64,
    app_desc: i64,
    // Spec definitions & parse state (parallel Vecs)
    sp_long: Vec,
    sp_short: Vec,
    sp_takes_val: Vec,
    sp_def: Vec,
    sp_help: Vec,
    sp_is_set: Vec,
    sp_val: Vec,        // -1 = unset (use sp_def in slab); >= 0 = packed (off, len) in dyn_slab
    sp_vhead: Vec,      // head in repeatable value list (-1 if none)
    sp_vtail: Vec,      // tail in repeatable value list (-1 if none)
    // Repeatable value linked-list pool (cleared on each parse)
    vl_str: Vec,
    vl_next: Vec,
    // Positionals (cleared on each parse)
    pos_str: Vec,
    error_str: Vec,
    strict_mode: bool,
    wants_help_flag: i64,
    wants_ver_flag: i64,
}
```

Declarative CLI argument, flag, option, repeatable-option, and subcommand parser
(RAII-freed at scope exit).

## Functions

### `is_tty` · [L675](https://github.com/egoist/grace/blob/master/std/cli.grace#L675)

```grace
pub fn is_tty() -> bool
```

Returns `true` if stdout is attached to a terminal. For stdin use `std.term.is_tty_fd(0)`.

### `term_width` · [L680](https://github.com/egoist/grace/blob/master/std/cli.grace#L680)

```grace
pub fn term_width() -> i64
```

Returns terminal column width from `COLUMNS` env var, defaulting to `80`.

### `color_enabled` · [L690](https://github.com/egoist/grace/blob/master/std/cli.grace#L690)

```grace
pub fn color_enabled() -> bool
```

Returns whether to emit ANSI colors on stdout, honoring permitted environment overrides.

### `prompt` · [L695](https://github.com/egoist/grace/blob/master/std/cli.grace#L695)

```grace
pub fn prompt(label: str) -> str
```

Displays `label` and reads a single line from stdin.

### `confirm` · [L704](https://github.com/egoist/grace/blob/master/std/cli.grace#L704)

```grace
pub fn confirm(label: str, default_yes: bool) -> bool
```

Displays a yes/no prompt and returns the user's boolean choice.

### `style` · [L728](https://github.com/egoist/grace/blob/master/std/cli.grace#L728)

```grace
pub fn style(code: str, s: str) -> str
```

Wraps `s` in ANSI SGR escape `code` when terminal color is enabled.

### `bold` · [L744](https://github.com/egoist/grace/blob/master/std/cli.grace#L744)

```grace
pub fn bold(s: str) -> str
```

Formats `s` in bold when terminal color is enabled.

### `dim` · [L746](https://github.com/egoist/grace/blob/master/std/cli.grace#L746)

```grace
pub fn dim(s: str) -> str
```

Formats `s` in dim/faint style when terminal color is enabled.

### `red` · [L748](https://github.com/egoist/grace/blob/master/std/cli.grace#L748)

```grace
pub fn red(s: str) -> str
```

Formats `s` in red foreground when terminal color is enabled.

### `green` · [L750](https://github.com/egoist/grace/blob/master/std/cli.grace#L750)

```grace
pub fn green(s: str) -> str
```

Formats `s` in green foreground when terminal color is enabled.

### `yellow` · [L752](https://github.com/egoist/grace/blob/master/std/cli.grace#L752)

```grace
pub fn yellow(s: str) -> str
```

Formats `s` in yellow foreground when terminal color is enabled.

### `blue` · [L754](https://github.com/egoist/grace/blob/master/std/cli.grace#L754)

```grace
pub fn blue(s: str) -> str
```

Formats `s` in blue foreground when terminal color is enabled.

### `magenta` · [L756](https://github.com/egoist/grace/blob/master/std/cli.grace#L756)

```grace
pub fn magenta(s: str) -> str
```

Formats `s` in magenta foreground when terminal color is enabled.

### `cyan` · [L758](https://github.com/egoist/grace/blob/master/std/cli.grace#L758)

```grace
pub fn cyan(s: str) -> str
```

Formats `s` in cyan foreground when terminal color is enabled.

### `gray` · [L760](https://github.com/egoist/grace/blob/master/std/cli.grace#L760)

```grace
pub fn gray(s: str) -> str
```

Formats `s` in gray foreground when terminal color is enabled.

### `strip_ansi` · [L763](https://github.com/egoist/grace/blob/master/std/cli.grace#L763)

```grace
pub fn strip_ansi(s: str) -> str
```

Strips all ANSI CSI (`ESC[...`) and OSC (`ESC]...`) escape sequences from `s`.

## Methods

### `Cli.new` · [L280](https://github.com/egoist/grace/blob/master/std/cli.grace#L280)

```grace
pub fn new(name: str, version: str, desc: str) -> Cli
```

Creates a new CLI parser with application `name`, `version`, and `desc`.

### `Cli.name` · [L330](https://github.com/egoist/grace/blob/master/std/cli.grace#L330)

```grace
pub fn name(self) -> str
```

Returns the application name.

### `Cli.version` · [L335](https://github.com/egoist/grace/blob/master/std/cli.grace#L335)

```grace
pub fn version(self) -> str
```

Returns the version string.

### `Cli.description` · [L340](https://github.com/egoist/grace/blob/master/std/cli.grace#L340)

```grace
pub fn description(self) -> str
```

Returns the application description.

### `Cli.version_text` · [L345](https://github.com/egoist/grace/blob/master/std/cli.grace#L345)

```grace
pub fn version_text(self) -> str
```

Returns the application name and version, separated by a space only when both are non-empty, without a trailing newline.

### `Cli.flag` · [L352](https://github.com/egoist/grace/blob/master/std/cli.grace#L352)

```grace
pub fn flag(mut self, long_name: str, short_name: str, help: str)
```

Registers a boolean flag (`--long_name`, optional `-short_name`).

### `Cli.opt` · [L358](https://github.com/egoist/grace/blob/master/std/cli.grace#L358)

```grace
pub fn opt(mut self, long_name: str, short_name: str, default_val: str, help: str)
```

Registers a value-taking option (`--long_name <VAL>`) with `default_val`.
Options can be passed multiple times and inspected via `get_list`.

### `Cli.strict` · [L363](https://github.com/egoist/grace/blob/master/std/cli.grace#L363)

```grace
pub fn strict(mut self, enabled: bool)
```

Enables strict argument validation for subsequent parses. Off by default.

### `Cli.errors` · [L368](https://github.com/egoist/grace/blob/master/std/cli.grace#L368)

```grace
pub fn errors(self) -> str
```

Returns newline-separated diagnostics from the last parse, or `""` on success.

### `Cli.error_count` · [L382](https://github.com/egoist/grace/blob/master/std/cli.grace#L382)

```grace
pub fn error_count(self) -> i64
```

Returns the number of diagnostics from the last parse.

### `Cli.error` · [L387](https://github.com/egoist/grace/blob/master/std/cli.grace#L387)

```grace
pub fn error(self, idx: i64) -> str
```

Returns the diagnostic at zero-based index `idx`, or `""` if out of range.

### `Cli.parse` · [L393](https://github.com/egoist/grace/blob/master/std/cli.grace#L393)

```grace
pub fn parse(mut self) -> bool
```

Parses process command-line arguments from `std.sys.argc()` / `std.sys.arg(...)`.

### `Cli.parse_args` · [L405](https://github.com/egoist/grace/blob/master/std/cli.grace#L405)

```grace
pub fn parse_args(mut self, args: StrVec) -> bool
```

Parses an explicit `StrVec` of arguments (excluding program name).

### `Cli.has` · [L549](https://github.com/egoist/grace/blob/master/std/cli.grace#L549)

```grace
pub fn has(self, name: str) -> bool
```

Returns `true` if flag or option `name` was supplied on the command line.

### `Cli.get` · [L556](https://github.com/egoist/grace/blob/master/std/cli.grace#L556)

```grace
pub fn get(self, name: str) -> str
```

Returns the string value of option `name` (latest supplied value, or default).

### `Cli.get_i64` · [L567](https://github.com/egoist/grace/blob/master/std/cli.grace#L567)

```grace
pub fn get_i64(self, name: str, default_val: i64) -> i64
```

Parses option `name` as `i64`, falling back to `default_val`.

### `Cli.get_f64` · [L576](https://github.com/egoist/grace/blob/master/std/cli.grace#L576)

```grace
pub fn get_f64(self, name: str, default_val: f64) -> f64
```

Parses option `name` as `f64`, falling back to `default_val`.

### `Cli.get_list` · [L585](https://github.com/egoist/grace/blob/master/std/cli.grace#L585)

```grace
pub fn get_list(self, name: str) -> StrVec
```

Returns all supplied values for repeatable option `name` in order of appearance.

### `Cli.pos_count` · [L598](https://github.com/egoist/grace/blob/master/std/cli.grace#L598)

```grace
pub fn pos_count(self) -> i64
```

Returns the number of positional arguments parsed.

### `Cli.pos` · [L603](https://github.com/egoist/grace/blob/master/std/cli.grace#L603)

```grace
pub fn pos(self, idx: i64) -> str
```

Returns positional argument at 0-based `idx`, or `""`.

### `Cli.subcommand` · [L609](https://github.com/egoist/grace/blob/master/std/cli.grace#L609)

```grace
pub fn subcommand(self) -> str
```

Returns the first positional argument (subcommand), or `""`.

### `Cli.wants_help` · [L614](https://github.com/egoist/grace/blob/master/std/cli.grace#L614)

```grace
pub fn wants_help(self) -> bool
```

Returns `true` if `-h` or `--help` was passed.

### `Cli.wants_version` · [L619](https://github.com/egoist/grace/blob/master/std/cli.grace#L619)

```grace
pub fn wants_version(self) -> bool
```

Returns `true` if `-V` or `--version` was passed.

### `Cli.help_text` · [L624](https://github.com/egoist/grace/blob/master/std/cli.grace#L624)

```grace
pub fn help_text(self) -> str
```

Renders formatted usage & option help text.

