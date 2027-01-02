# The Grace Programming Language — Design & Grammar Specification

> **Status note (v0.5.7):** This document is Grace's overarching language design and target grammar specification (originally drafted at v0.1). Sections below are annotated with **v0.5.7 implementation status** where the self-hosted compiler (`0.5.7`) intentionally differs or defers a post-v0.5 feature. For what works out of the box today, see the [language tour](docs/tour.md), [standard library overview](STDLIB.md), and [build guide](docs/guide-build.md).

> *Effortless speed. Modular safety. Unified effects.*

**Grace** is a statically typed, compiled, general-purpose systems programming language targeting native machine code (`x86_64`, `aarch64`) and WebAssembly (`wasm32`, Component Model). It takes the core breakthroughs of [Blood](https://github.com/anomalyco/blood) (zero-GC value semantics, definition-level incremental verification, capability-tracked packages, deterministic simulation, SMT-free IR proof checking) and resolves Blood's structural limitations—interprocedural borrow leakage, second-class closures, fragmented effects, VM-vs-native concurrency divergence, silent clones, linear API duplication, and ambient native FFI—through a small set of orthogonal, modular primitives.

---

## Table of Contents

1. [Design Principles](#1-design-principles)
2. [Lexical Structure](#2-lexical-structure)
3. [Complete Formal Grammar (EBNF)](#3-complete-formal-grammar-ebnf)
4. [Grammar Disambiguation & Parsing Rules](#4-grammar-disambiguation--parsing-rules)
5. [Type System & Memory Representation](#5-type-system--memory-representation)
6. [Ownership, Modular Provenance & Split Borrows](#6-ownership-modular-provenance--split-borrows)
7. [Resource Tiers: `copy`, Affine `Drop`, and `must` Obligations](#7-resource-tiers-copy-affine-drop-and-must-obligations)
8. [Unified Algebraic Effects, Errors & Native Concurrency](#8-unified-algebraic-effects-errors--native-concurrency)
9. [Static Relational Verification](#9-static-relational-verification)
10. [Metaprogramming: `@derive`, Pure `comptime`, and Tagged Literals](#10-metaprogramming-derive-pure-comptime-and-tagged-literals)
11. [Modules, Visibility, Packages, Capabilities & Sandboxed FFI](#11-modules-visibility-packages-capabilities--sandboxed-ffi)
12. [Standard Library Laws & Numerics](#12-standard-library-laws--numerics)
13. [Compiler Architecture, Incremental Engine & CLI](#13-compiler-architecture-incremental-engine--cli)
14. [Complete Worked Examples](#14-complete-worked-examples)

---

## 1. Design Principles

1. **Modular Signatures Only:** Every function's signature completely determines its aliasing, mutation, provenance, effects, errors, and preconditions. Editing a function's body without changing its signature can **never** break a caller's type/borrow check or invalidate callers' cached verification artifacts.
2. **Orthogonal Core:** One provenance model unifies slices, field borrows, arenas, and scoped closures. One typed algebraic effect model unifies errors, capabilities, generators, async I/O, and deterministic simulation.
3. **Zero Silent Cost, Zero Silent Danger:** No GC, no hidden RC, no silent clones in `std`, no silent copy-on-mutate of views, no unseeded HashDoS default maps, no silent lossy integer casts, no ambient I/O authority.
4. **Safety Without Ceremony:** Full memory safety with zero `'a` lifetime annotations; static bounds and contract verification with zero SMT solver pauses; linear protocol safety (`must`) with zero duplicate container APIs.
5. **Single Semantics Across All Targets:** Dev builds, release builds, Wasm32, and deterministic simulation execute identical semantics at native compiled speed.

---

## 2. Lexical Structure

### 2.1 Encoding & Whitespace
- Source files are valid UTF-8 (`.grace` extension). A leading UTF-8 BOM is rejected *(proposed; not currently enforced by `compiler/lexer.grace`)*.
- Horizontal whitespace (`' '`, `'\t'`) separates tokens.
- Newlines (`'\n'` or `"\r\n"`) terminate statements according to the [newline continuation rules](#41-newline-statement-termination). Semicolons (`;`) are optional and permitted to place multiple statements on one line.

### 2.2 Comments
- Line comment: `// ...` to end of line.
- Item documentation comment: `/// ...` attached to the immediately following declaration.
- Module documentation comment: `//! ...` at the top of a file.
- Nestable block comment: `/* ... /* ... */ ... */` (properly nested; unlike Blood, block comments are allowed).

### 2.3 Identifiers & Keywords
- Standard identifiers start with an ASCII letter or `_` (or Unicode `XID_Start`) followed by `XID_Continue` characters.
- Raw identifiers `r#<ident>` escape any keyword (e.g., `r#match`, `r#type`) *(proposed; not yet lexed in v0.5.7)*.
- Convention (target for `grace lint --style`; not yet enforced by `grace lint`): `UpperCamelCase` for types, traits, effects, handlers, and enum variants; `snake_case` for functions, methods, variables, fields, modules, and packages; `SCREAMING_SNAKE_CASE` for constants.

#### Reserved Keywords (50)
```text
as        become    break     catch     check     comptime  const     continue
copy      defer     dyn       effect    else      enum      errdefer  extern
false     fn        for       handle    handler   if        impl      in
is        let       loop      match     mut       must      never     pub
return    self      Self      struct    take      test      throw     throws
trait     true      try       type      union     use       var       where
while     with
```

> **v0.5.7 Parser Status:** keywords are permitted as dot-qualified *member* names (e.g. `impl Box { pub fn take(self) }`, `x.take()`, `x.copy()`), while free and `extern` declarations named `take` (`fn take(...)` / `pub fn take(...)`) are rejected with `error[reserved_keyword_fn_name]` because `take expr` always parses as the unary ownership-transfer operator (`compiler/parser.grace`).

#### Contextual Keywords (only special in specific syntactic slots)
```text
abort     assert    bench     ctl       ensures   of        on_close  once
origin    own       read      ref       requires  resume    sandbox   static
sync      trusted   yield
```
*(Note: `abort`, `sync`, `ctl` are contextual inside `effect`/`handler` bodies; `origin` inside `[...]` generic parameter lists; `of` in type provenance suffixes; `requires`/`ensures` in signature contract clauses; `on_close` in `use` statements; `read` inside `pub(read)`; `own`/`ref`/`once` in callable/reference types; `resume` inside `ctl` handler arms; `assert` and `bench` as statement/item heads.)*

### 2.4 Literals

| Kind | Syntax Examples | Type / Rule |
|---|---|---|
| Integer | `0`, `42`, `1_000_000`, `0xff`, `0o755`, `0b1010_0101`, `42u64`, `7usize`, `-1i32` | Inferred from context; defaults to `i64` if unconstrained |
| Float | `3.14`, `1.0e-9`, `2.5f32`, `1_000.5f64` | Inferred from context; defaults to `f64` if unconstrained |
| Char | `'a'`, `'\n'`, `'\''`, `'\u{1F600}'` | Unicode scalar value `char` (32-bit, non-surrogate) |
| Byte char | `b'a'`, `b'\n'`, `b'\x7f'` | Single ASCII/byte `u8` |
| String | `"hello"`, `"hi $name, ${n + 1}"`, `"cost: $$5"` | UTF-8 `str` (or `ref str of(static)` when constant); `$$` escapes `$`. *(v0.4.4: NUL-terminated UTF-8 pointer; interior `\0` is rejected with `embedded_nul`.)* |
| Raw string | `r"no \escapes $here"`, `r#"quotes "ok" here"#` | Verbatim UTF-8 `str`; no escapes or interpolation |
| Block string | `"""\n  line 1\n  line 2\n  """` | Target: leading newline + closing-line indentation stripped; interpolation supported. *(v0.4.4: strips only the leading newline; no dedent or `$` interpolation yet.)* |
| Byte string | `b"PNG\r\n\x1a\n"` | Target: fixed array `[u8; N]` (auto-borrows to `[u8]`). *(v0.4.4: NUL-safe byte sequence / `Bytes`, or inline `[u8; N]` in `const` / `extern struct`.)* |
| C string | `c"hello"` | Null-terminated C string literal (rejects interior NUL; `std.ffi.CStr` wrapper type proposed) |
| Tagged literal | `sql"SELECT * FROM t WHERE id = $id"`, `re"^[a-z]+$"` | Target: dispatched to pure `comptime` `@tag_literal` parser. *(v0.4.4: built-in compile-time validation for `re"..."` and `sql"..."` only, yielding `str`.)* |
| Boolean | `true`, `false` | `bool` |

### 2.5 Operators & Precedence Table

Ordered from **highest (tightest)** to **lowest (loosest)** precedence:

| Level | Category | Operators | Associativity |
|---|---|---|---|
| 1 | Postfix | `.field`, `.0`, `.method(...)`, `(...)`, `[...]`, `?`, `catch` *(v0.4.4)* | Left |
| 2 | Prefix unary | `-`, `!`, `~`, `take`, `mut`, `&` *(v0.4.4 alias)* | Right (prefix) |
| 3 | Cast *(v0.4.4)* | `as Type` | Left |
| 4 | Multiplicative | `*`, `/`, `%` | Left |
| 5 | Additive | `+`, `-` | Left |
| 6 | Bit shift | `<<`, `>>` | Left |
| 7 | Bitwise AND | `&` | Left |
| 8 | Bitwise XOR | `^` | Left |
| 9 | Bitwise OR | `\|` | Left |
| 10 | Range | `..`, `..=` | Non-associative |
| 11 | Relational | `<`, `<=`, `>`, `>=` | Non-associative |
| 12 | Equality | `==`, `!=` | Non-associative |
| 13 | Pattern test | `is Pattern` | Non-associative |
| 14 | Logical AND | `&&` | Left |
| 15 | Logical OR | `\|\|` | Left |
| 16 | Coalesce | `??` *(v0.4.4: empty-`str` / zero-scalar fallback; target: `Option`/`throws`)* | Right (`a ?? b ?? c` = `a ?? (b ?? c)`) |
| 17 | Assignment | `=`, `+=`, `-=`, `*=`, `/=`, `%=`, `&=`, `\|=`, `^=`, `<<=`, `>>=` | Right (statement-level; yields `()`) |

---

## 3. Complete Formal Grammar (EBNF)

Notation:
- `'lit'` denotes a literal token.
- `UPPER_CASE` denotes a lexical terminal.
- `PascalCase` denotes a non-terminal.
- `[ X ]` denotes optional `X` (0 or 1); `{ X }` denotes repetition (0 or more); `( X | Y )` denotes grouping/alternation.
- `NL` denotes one or more significant newlines (where not suppressed by continuation rules).

### 3.1 Lexical Terminals

```ebnf
IDENT        ::= XID_START { XID_CONTINUE } | 'r#' XID_START { XID_CONTINUE }
INT_LIT      ::= ( DEC_DIGITS | '0x' HEX_DIGITS | '0o' OCT_DIGITS | '0b' BIN_DIGITS ) [ INT_SUFFIX ]
INT_SUFFIX   ::= 'i8' | 'i16' | 'i32' | 'i64' | 'i128' | 'isize'
               | 'u8' | 'u16' | 'u32' | 'u64' | 'u128' | 'usize'
FLOAT_LIT    ::= DEC_DIGITS '.' DEC_DIGITS [ EXPONENT ] [ FLOAT_SUFFIX ]
               | DEC_DIGITS EXPONENT [ FLOAT_SUFFIX ]
FLOAT_SUFFIX ::= 'f16' | 'f32' | 'f64'
EXPONENT     ::= ('e' | 'E') [ '+' | '-' ] DEC_DIGITS
DEC_DIGITS   ::= [0-9] { [0-9] | '_' }
HEX_DIGITS   ::= [0-9a-fA-F] { [0-9a-fA-F] | '_' }
OCT_DIGITS   ::= [0-7] { [0-7] | '_' }
BIN_DIGITS   ::= [01] { [01] | '_' }

CHAR_LIT     ::= "'" ( CHAR_BODY | ESCAPE ) "'"
BYTE_LIT     ::= "b'" ( ASCII_CHAR | BYTE_ESCAPE ) "'"
STR_LIT      ::= '"' { STR_PART } '"'
               | '"""' '\n' { BLOCK_STR_PART } '"""'
RAW_STR_LIT  ::= 'r' { '#' } '"' { ANY_CHAR } '"' { '#' }   (* matching '#' counts *)
BYTE_STR_LIT ::= 'b"' { ASCII_CHAR | BYTE_ESCAPE } '"'
C_STR_LIT    ::= 'c"' { NON_NUL_CHAR | ESCAPE } '"'
TAG_STR_LIT  ::= IDENT ( STR_LIT | RAW_STR_LIT )            (* no whitespace between IDENT and quote *)

STR_PART     ::= STR_TEXT | ESCAPE | '$$' | '$' IDENT | '${' Expr '}'
ESCAPE       ::= '\\' ( 'n' | 'r' | 't' | '\\' | '"' | "'" | '0' | 'x' HEX HEX | 'u{' HEX+ '}' )
BYTE_ESCAPE  ::= '\\' ( 'n' | 'r' | 't' | '\\' | '"' | "'" | '0' | 'x' HEX HEX )
```

### 3.2 Source Files, Modules & Top-Level Items

```ebnf
SourceFile   ::= { InnerAttr } { Item } EOF

InnerAttr    ::= '@!' AttrBody
Attr         ::= '@' AttrBody
AttrBody     ::= Path [ '(' [ AttrArgList ] ')' ]
AttrArgList  ::= AttrArg { ',' AttrArg } [ ',' ]
AttrArg      ::= IDENT ':' Expr
               | Expr

(* v0.5.7 implemented deprecation attribute; reason <= 256 bytes, plain STR_LIT;
   allowed targets: fn, struct, enum, trait, const, extern blocks/fns, impl/trait methods, and pub declarations *)
DeprecatedAttr ::= '@deprecated' [ '(' STR_LIT ')' ]
(* v0.5.7 implemented API tier attributes; no arguments; single tier per declaration;
   invalid placement/format fails closed with error[api_tier_attr] *)
ApiTierAttr  ::= '@stable' | '@experimental' | '@internal' 

Item         ::= { Attr } ( ImportDecl
                          | VisItem
                          | ImplDecl
                          | TestDecl
                          | BenchDecl )

VisItem      ::= [ Visibility ] ( FnDecl
                                | StructDecl
                                | EnumDecl
                                | UnionDecl
                                | TypeAliasDecl
                                | TraitDecl
                                | EffectDecl
                                | HandlerDecl
                                | ConstDecl
                                | StaticDecl
                                | ExternDecl )

Visibility   ::= 'pub' [ '(' 'read' ')' ]   (* 'pub(read)' valid on struct fields only *)

ImportDecl   ::= 'use' ImportTree Sep
ImportTree   ::= Path [ 'as' IDENT ]
               | Path '.' '*'                               (* glob import; implemented in v0.4.4 *)
               | Path '.' '{' ImportTree { ',' ImportTree } [ ',' ] '}'

Path         ::= IDENT { '.' IDENT }
Sep          ::= ';' | NL
```

### 3.3 Functions, Contracts & Clauses

```ebnf
FnDecl       ::= [ 'comptime' ] [ 'must' ] 'fn' IDENT [ GenericParams ]
                 '(' [ ParamList ] ')'
                 [ '->' Type ]
                 { FnClause }
                 ( Block | '=' Expr Sep | Sep )

FnClause     ::= WithClause
               | ThrowsClause
               | WhereClause
               | RequiresClause
               | EnsuresClause

WithClause     ::= 'with' EffectRow
ThrowsClause   ::= 'throws' UnionType                       (* e.g. IoError | ParseError *)
RequiresClause ::= 'requires' Expr
EnsuresClause  ::= 'ensures' ( '{' IDENT '=>' Expr '}'      (* proposed *)
                             | Expr )                       (* v0.4.4: implicit `result` binding *)

EffectRow      ::= EffectItem { '+' EffectItem }            (* '+' eliminates comma ambiguity in param lists *)
                 | '{' '}'                                  (* explicit empty / pure row *)
EffectItem     ::= Path [ GenericArgs ]
                 | IDENT                                    (* effect row variable *)

ParamList    ::= SelfParam [ ',' Param { ',' Param } ] [ ',' ]
               | Param { ',' Param } [ ',' ]

SelfParam    ::= [ 'mut' | 'take' ] 'self' [ FieldProj ]
               | 'self' FieldProj                           (* e.g. self.{mut score, level} *)

Param        ::= { Attr } [ 'comptime' ] [ 'mut' | 'take' ] IDENT [ FieldProj ]
                 ':' Type [ '=' Expr ]

FieldProj    ::= '.' '{' FieldProjItem { ',' FieldProjItem } [ ',' ] '}'
FieldProjItem ::= [ 'mut' ] FieldPath
FieldPath    ::= IDENT { '.' IDENT }
```

**Return-type rules for named functions & `main`:**
- Omitting `-> Type` on any named `fn` declaration (free functions, methods, trait methods, `extern fn`, and `fn main()`) is equivalent to writing `-> ()` (unit). Named function return types are **never** inferred from the function body; closures (`|x| expr`, `{ x => expr }`) continue to infer their return type when `-> Type` is omitted.
- Inside a unit-returning function (`fn f()` or `fn f() -> ()`), `return <expr>` with a non-unit expression and expression-bodied `fn f() = <expr>` with a non-unit expression are rejected with `error[type_mismatch]`. Bare `return` and `return ()` are valid; bare `return` inside a non-unit function is rejected with `error[type_mismatch]`.
- Because semicolons are optional, block-bodied unit functions evaluate and discard a trailing non-`must` expression statement (for example `items.push(x)` at the end of a void block) rather than treating it as a return value. Discarded pure expressions (such as literals, arithmetic, comparisons, variables, field/index reads, or struct/array/tuple literals in a unit block tail, expression statement, or void-position `match` arm) emit `warning[unused_value]` (without failing compilation); bind with `let _ = ...` to discard a pure value explicitly or add `-> Type` to return it.
- `fn main()` returns `()`, discards its body, and exits with status `0` across native and Wasm targets. Declare `fn main() -> i64` to return an explicit process exit code.

### 3.4 Generics & Bounds

```ebnf
GenericParams ::= '[' GenericParam { ',' GenericParam } [ ',' ] ']'
GenericParam  ::= 'origin' IDENT
                | 'effect' IDENT
                | 'const' IDENT ':' Type [ '=' Expr ]
                | IDENT [ ':' TypeBounds ] [ '=' Type ]

GenericArgs   ::= '[' GenericArg { ',' GenericArg } [ ',' ] ']'
GenericArg    ::= ProvenanceClause                          (* e.g. of(src) *)
                | Type
                | Expr                                      (* const generic arg *)

TypeBounds    ::= TypeBound { '+' TypeBound }
TypeBound     ::= Path [ GenericArgs ]
                | CallableType

WhereClause   ::= 'where' WherePred { ',' WherePred } [ ',' ]
WherePred     ::= Type ':' TypeBounds
                | Type '==' Type                            (* associated type equality *)
                | Expr                                      (* refinement predicate *)
```

### 3.5 Type Declarations (`struct`, `enum`, `union`, `type`, `trait`, `impl`)

```ebnf
StructDecl   ::= [ ResourceQual ] 'struct' IDENT [ GenericParams ] [ WhereClause ]
                 ( '{' [ FieldDeclList ] '}'
                 | '(' [ TupleFieldList ] ')' Sep
                 | Sep )

ResourceQual ::= 'copy' | 'must'

FieldDeclList ::= FieldDecl { ( ',' | NL ) FieldDecl } [ ',' ]
FieldDecl     ::= { Attr } [ Visibility ] IDENT ':' Type [ '=' Expr ]

TupleFieldList ::= TupleField { ',' TupleField } [ ',' ]
TupleField     ::= { Attr } [ Visibility ] Type [ '=' Expr ]

EnumDecl     ::= [ ResourceQual ] 'enum' IDENT [ GenericParams ] [ WhereClause ]
                 '{' [ VariantList ] '}'
VariantList  ::= Variant { ( ',' | NL ) Variant } [ ',' ]
Variant      ::= { Attr } IDENT [ VariantBody ] [ '=' Expr ]
VariantBody  ::= '(' [ TupleFieldList ] ')'
               | '{' [ FieldDeclList ] '}'

UnionDecl    ::= [ 'copy' ] 'union' IDENT [ GenericParams ] [ WhereClause ]
                 '{' [ FieldDeclList ] '}'

TypeAliasDecl ::= 'type' IDENT [ GenericParams ] '=' Type [ 'where' Expr ] Sep

TraitDecl    ::= 'trait' IDENT [ GenericParams ] [ ':' TypeBounds ] [ WhereClause ]
                 '{' { TraitItem } '}'
TraitItem    ::= { Attr } ( FnDecl
                          | 'type' IDENT [ ':' TypeBounds ] [ '=' Type ] Sep
                          | 'const' IDENT ':' Type [ '=' Expr ] Sep )

ImplDecl     ::= 'impl' [ GenericParams ] [ Type 'for' ] Type [ WhereClause ]
                 '{' { ImplItem } '}'
ImplItem     ::= { Attr } [ Visibility ] ( FnDecl
                                         | 'type' IDENT '=' Type Sep
                                         | 'const' IDENT ':' Type '=' Expr Sep )
```

### 3.6 Algebraic Effects, Handlers & Extern FFI

```ebnf
EffectDecl   ::= 'effect' IDENT [ GenericParams ] [ WhereClause ]
                 '{' { EffectOp } '}'
EffectOp     ::= { Attr } OpDiscipline 'fn' IDENT [ GenericParams ]
                 '(' [ ParamList ] ')' [ '->' Type ]
                 { FnClause } Sep
OpDiscipline ::= 'abort' | 'sync' | 'ctl'

HandlerDecl  ::= 'handler' Path [ GenericParams ]
                 [ '(' [ ParamList ] ')' ]
                 'for' EffectRow
                 { FnClause }
                 '{' { HandlerMember } [ '..' [ Sep ] ] '}'
HandlerMember ::= LetStmt
                | VarStmt
                | UseStmt
                | DeferStmt
                | ErrDeferStmt
                | HandlerArm

HandlerArm   ::= OpDiscipline IDENT '(' [ PatternList ] ')' '=>' Expr [ Sep ]
               | OpDiscipline 'fn' IDENT '(' [ ParamList ] ')' [ '->' Type ] Block
               | 'return' IDENT '=>' Expr [ Sep ]           (* optional return-value transform *)

ConstDecl    ::= 'const' IDENT [ ':' Type ] '=' Expr Sep
StaticDecl   ::= 'static' [ 'mut' ] IDENT [ ':' Type ] '=' Expr Sep

(* v0.4.4 C FFI + proposed two-tier sandboxed FFI *)
ExternDecl   ::= 'extern' [ STR_LIT ] 'struct' IDENT '{' [ FieldDeclList ] '}'   (* v0.4.4 C-layout struct *)
               | 'extern' [ STR_LIT ] '{' { ExternItem } '}'                     (* v0.4.4 native C ABI *)
               | 'extern' [ STR_LIT ] ExternItem                                 (* v0.4.4 single extern fn decl *)
               | 'extern' [ STR_LIT ] [ Visibility ] 'fn' IDENT '(' [ ParamList ] ')' [ '->' Type ] Block  (* defined C ABI fn *)
               | 'extern' FfiTier IDENT '{' { ExternItem } '}'                   (* proposed two-tier FFI *)
FfiTier      ::= '(' 'sandbox' ':' 'wasm' ')'
               | '(' 'trusted' ':' 'native' ')'
ExternItem   ::= { Attr } [ Visibility ] 'fn' IDENT '(' [ ParamList [ ',' '...' ] ] ')'
                 [ '->' Type ] [ ThrowsClause ] [ '=' STR_LIT ] Sep

TestDecl     ::= 'test' STR_LIT [ '(' ParamList ')' ] Block
BenchDecl    ::= 'bench' STR_LIT [ '(' ParamList ')' ] Block
```

### 3.7 Types & Provenance

```ebnf
Type         ::= UnionType [ ProvenanceClause ]

UnionType    ::= BaseType { '|' BaseType }                  (* structural error/sum union *)

BaseType     ::= PrimitiveType
               | Path [ GenericArgs ]
               | '[' Type ']'                               (* borrowed slice *)
               | '[' Type ';' Expr ']'                      (* fixed-size array *)
               | '(' ')'                                    (* unit *)
               | '(' Type ',' [ Type { ',' Type } [ ',' ] ] ')'  (* tuple *)
               | '(' Type ')'                               (* grouping *)
               | ( 'ref' | '&' ) [ 'mut' ] BaseType         (* borrowed reference; `&` alias in v0.4.4 *)
               | '{' IDENT ':' Type '|' Expr '}'            (* inline refined type; implemented in v0.4.4 *)
               | 'dyn' TypeBounds                           (* trait object *)
               | CallableType
               | 'extern' [ STR_LIT ] 'fn' '(' [ CallableParamList [ ',' '...' ] ] ')' [ '->' Type ]  (* v0.4.4 C fn ptr *)
               | 'never'
               | 'Self'

CallableType ::= [ 'own' | 'ref' ] [ 'mut' | 'once' ] 'fn'
                 '(' [ CallableParamList ] ')'
                 [ '->' BaseType ]
                 [ WithClause ] [ ThrowsClause ]
CallableParamList ::= CallableParam { ',' CallableParam } [ ',' ]
CallableParam     ::= [ 'mut' | 'take' ] Type

ProvenanceClause ::= 'of' '(' ProvenanceList ')'
ProvenanceList   ::= ProvenanceItem { ',' ProvenanceItem } [ ',' ]
ProvenanceItem   ::= IDENT | 'self' | 'static'

PrimitiveType ::= 'bool' | 'char' | 'str'
                | 'i8' | 'i16' | 'i32' | 'i64' | 'i128' | 'isize'
                | 'u8' | 'u16' | 'u32' | 'u64' | 'u128' | 'usize'
                | 'f16' | 'f32' | 'f64'
```

### 3.8 Patterns

```ebnf
Pattern      ::= OrPattern
OrPattern    ::= GuardedBasePat { '|' GuardedBasePat }
GuardedBasePat ::= BasePattern                              (* guards sit on match/catch arms *)

BasePattern  ::= '_'
               | '..'
               | LiteralPat
               | RangePat
               | [ 'take' ] [ 'mut' ] IDENT [ '@' BasePattern ]
               | '(' [ PatternList ] ')'                    (* tuple pattern *)
               | '[' [ SlicePatList ] ']'                   (* slice/array pattern *)
               | StructPat
               | VariantPat

LiteralPat   ::= [ '-' ] INT_LIT | [ '-' ] FLOAT_LIT | CHAR_LIT | BYTE_LIT
               | STR_LIT | BYTE_STR_LIT | 'true' | 'false'

RangePat     ::= LiteralPat ( '..' | '..=' ) LiteralPat

StructPat    ::= Path '{' [ FieldPatList ] '}'
FieldPatList ::= FieldPat { ',' FieldPat } [ ',' ]
               | '..'
FieldPat     ::= [ 'take' ] [ 'mut' ] IDENT [ ':' Pattern ]
               | '..'

VariantPat   ::= ( Path | '.' IDENT ) [ VariantPatArgs ]
VariantPatArgs ::= '(' [ PatternList ] ')'
                 | '{' [ FieldPatList ] '}'

SlicePatList ::= SlicePatItem { ',' SlicePatItem } [ ',' ]
SlicePatItem ::= '..' [ IDENT ]
               | Pattern

PatternList  ::= Pattern { ',' Pattern } [ ',' ]
```

### 3.9 Statements & Expressions

```ebnf
Block        ::= '{' { Stmt } [ Expr ] '}'

Stmt         ::= LetStmt
               | VarStmt
               | UseStmt
               | DeferStmt
               | ErrDeferStmt
               | CheckStmt
               | AssertStmt
               | ImportDecl
               | Item
               | ExprStmt

LetStmt      ::= 'let' Pattern [ ':' Type ] '=' Expr [ 'else' Block ] Sep
VarStmt      ::= 'var' ( '&' IDENT '=' 'mut' Expr          (* mutable place alias *)
                       | Pattern [ ':' Type ] '=' Expr ) Sep
UseStmt      ::= 'use' [ 'mut' ] Pattern [ ':' Type ] '=' Expr
                 [ 'on_close' ClosureExpr ] Sep
DeferStmt    ::= 'defer' ( Block | Expr ) Sep
ErrDeferStmt ::= 'errdefer' ( Block | Expr ) Sep
CheckStmt    ::= 'check' Expr 'else' DivertExpr Sep
AssertStmt   ::= 'assert' Expr [ ',' Expr ] Sep
ExprStmt     ::= Expr Sep                                   (* Sep optional after block-ended exprs *)

DivertExpr   ::= ThrowExpr | ReturnExpr | BreakExpr | ContinueExpr | Block

Expr         ::= AssignExpr
AssignExpr   ::= CoalesceExpr [ AssignOp AssignExpr ]
AssignOp     ::= '=' | '+=' | '-=' | '*=' | '/=' | '%='
               | '&=' | '|=' | '^=' | '<<=' | '>>='

CoalesceExpr ::= OrExpr [ '??' CoalesceExpr ]
OrExpr       ::= AndExpr { '||' AndExpr }
AndExpr      ::= IsExpr { '&&' IsExpr }
IsExpr       ::= EqExpr [ 'is' Pattern ]
EqExpr       ::= RelExpr [ ( '==' | '!=' ) RelExpr ]
RelExpr      ::= RangeExpr [ ( '<' | '<=' | '>' | '>=' ) RangeExpr ]
RangeExpr    ::= BitOrExpr [ ( '..' | '..=' ) [ BitOrExpr ] ]
               | ( '..' | '..=' ) [ BitOrExpr ]
BitOrExpr    ::= BitXorExpr { '|' BitXorExpr }
BitXorExpr   ::= BitAndExpr { '^' BitAndExpr }
BitAndExpr   ::= ShiftExpr { '&' ShiftExpr }
ShiftExpr    ::= AddExpr { ( '<<' | '>>' ) AddExpr }
AddExpr      ::= MulExpr { ( '+' | '-' ) MulExpr }
MulExpr      ::= CastExpr { ( '*' | '/' | '%' ) CastExpr }
CastExpr     ::= UnaryExpr { 'as' Type }                    (* implemented in v0.4.4 *)

UnaryExpr    ::= ( '-' | '!' | '~' ) UnaryExpr
               | 'take' UnaryExpr
               | 'mut' UnaryExpr
               | '&' [ 'mut' ] UnaryExpr                    (* v0.4.4 alias *)
               | PostfixExpr

PostfixExpr  ::= PrimaryExpr { PostfixOp }
PostfixOp    ::= '.' IDENT [ GenericArgs ] [ '(' [ CallArgList ] ')' ] [ TrailingClosure ]
               | '.' INT_LIT                                (* tuple projection; `t.0.1` is two *)
               | '.' '(' Expr ')'                           (* comptime field projection: val.(field) *)
               | GenericArgs '(' [ CallArgList ] ')' [ TrailingClosure ]
               | '(' [ CallArgList ] ')' [ TrailingClosure ]
               | TrailingClosure                            (* only when same-line & has '=>' *)
               | '[' IndexArg ']'
               | '?'
               | 'catch' [ IDENT [ '=>' ] ] Expr            (* implemented inline error catch in v0.4.4 *)

IndexArg     ::= Expr                                       (* single index or range a..b, ..b, a.., .. *)

CallArgList  ::= CallArg { ',' CallArg } [ ',' ]
CallArg      ::= [ IDENT ':' ] [ 'mut' | 'take' ] Expr

PrimaryExpr  ::= LiteralExpr
               | Path [ GenericArgs ] [ StructLitBody ]
               | '.' IDENT [ VariantCallArgs ]              (* leading-dot enum / variant *)
               | 'self'
               | '(' ')'
               | '(' Expr ')'
               | '(' Expr ',' [ Expr { ',' Expr } [ ',' ] ] ')'   (* tuple *)
               | ArrayOrCompLit
               | MapLit
               | ClosureExpr
               | Block
               | IfExpr
               | MatchExpr
               | ForExpr
               | WhileExpr
               | LoopExpr
               | TryExpr
               | HandleExpr
               | WithExpr
               | ComptimeExpr
               | ReturnExpr
               | BecomeExpr
               | BreakExpr
               | ContinueExpr
               | ThrowExpr
               | ResumeExpr

LiteralExpr  ::= INT_LIT | FLOAT_LIT | CHAR_LIT | BYTE_LIT
               | STR_LIT | RAW_STR_LIT | BYTE_STR_LIT | C_STR_LIT | TAG_STR_LIT
               | 'true' | 'false'

StructLitBody ::= '{' [ FieldInitList ] '}'
FieldInitList ::= FieldInit { ( ',' | NL ) FieldInit } [ ',' ]
                | '..' Expr
FieldInit     ::= IDENT [ ':' Expr ]
                | '..' Expr

VariantCallArgs ::= '(' [ CallArgList ] ')'
                  | StructLitBody

ArrayOrCompLit ::= '[' ']'
                 | '[' Expr ';' Expr ']'                    (* repeat array: [0; 64] *)
                 | '[' Expr 'for' Pattern 'in' Expr [ 'if' Expr ] ']'  (* comprehension *)
                 | '[' Expr { ',' Expr } [ ',' ] ']'

MapLit       ::= '{' ':' '}'
               | '{' MapEntry { ( ',' | NL ) MapEntry } [ ',' ] '}'
MapEntry     ::= Expr ':' Expr

ClosureExpr  ::= '{' [ ClosureHeader ] { Stmt } [ Expr ] '}'
               | [ 'move' ] '||' [ '->' Type ] Expr         (* pipe & moving closure; implemented in v0.4.4 *)
               | [ 'move' ] '|' [ PipeClosureParams ] '|' [ '->' Type ] Expr
ClosureHeader ::= ClosureParamList '=>'
                | '(' [ TypedClosureParams ] ')' '->' Type '=>'
                | '=>'                                      (* explicit 0-arg closure: { => expr } *)
ClosureParamList ::= ClosureParam { ',' ClosureParam }
ClosureParam ::= [ 'take' ] [ 'mut' ] Pattern [ ':' Type ]
TypedClosureParams ::= ClosureParam { ',' ClosureParam } [ ',' ]
PipeClosureParams  ::= [ 'mut' | 'take' ] IDENT [ ':' Type ] { ',' [ 'mut' | 'take' ] IDENT [ ':' Type ] } [ ',' ]
TrailingClosure ::= ClosureExpr                             (* same-line only; see Section 4.3 *)

IfExpr       ::= 'if' Expr Block [ 'else' ( IfExpr | Block ) ]
MatchExpr    ::= 'match' [ 'take' ] Expr '{' { MatchArm } '}'
MatchArm     ::= Pattern [ 'if' Expr ] '=>' Expr [ ',' | NL ]

ForExpr      ::= 'for' [ 'take' ] [ 'mut' ] Pattern 'in' Expr Block [ 'else' Block ]
WhileExpr    ::= 'while' Expr Block
LoopExpr     ::= 'loop' Block

TryExpr      ::= 'try' ( Block | Expr ) [ 'catch' '{' { MatchArm } '}' ]
HandleExpr   ::= 'handle' Expr 'with' EffectRow '{' { HandlerArm } '}'
WithExpr     ::= 'with' WithBindingList Block
WithBindingList ::= WithBinding { ',' WithBinding } [ ',' ]
WithBinding  ::= [ Path '=' ] Expr

ComptimeExpr ::= 'comptime' ( Block | IfExpr | ForExpr | Expr )

ReturnExpr   ::= 'return' [ Expr ]
BecomeExpr   ::= 'become' PostfixExpr                       (* tail call; must be a call *)
BreakExpr    ::= 'break' [ Expr ]
ContinueExpr ::= 'continue'
ThrowExpr    ::= 'throw' Expr
ResumeExpr   ::= 'resume' '(' [ Expr ] ')'                  (* linear one-shot resume inside ctl handler arm *)
```

> **v0.5.7 Parser Status:** `compiler/parser.grace` parses the core grammar including one-shot `ctl fn` / `resume(val)` / `return x => expr`, `[T, effect e]` / `[origin a]` generic parameters, structural error unions (`throws E1 | E2`, `try expr`, exhaustive `catch { ... }`, `??`), storable callable qualifiers (`own fn`, `ref fn of(x)`, `once fn`), consuming `for take x in v`, two-tier FFI (`extern (sandbox: wasm)` and `extern (trusted: native)`), `@tag_literal`, `@budget`, `@deprecated` / `@deprecated("reason")` (allowed on `fn`, `struct`, `enum`, `trait`, `const`, `extern` blocks/fns, `impl`/`trait` methods, and `pub` declarations, including generics; checked by `compiler/checker.grace` as `warning[deprecated]` at use sites with self-deprecation suppression and `error[deprecated_attr]` on invalid placement/format; see [docs/api-stability.md](docs/api-stability.md) §3), `@stable` / `@experimental` / `@internal` API tier attributes (`warning[experimental_api]` / `warning[internal_api]` at use sites, `error[api_tier_attr]` on invalid placement/arguments/duplicates, machine-readable `grace api surface` / `grace api diff --strict`, see [docs/api-stability.md](docs/api-stability.md) §2 and §5), `@overflow(wrap|trap)`, unified View DSL (`html { ... }` and `ui { ... }`), `include_str("path")` / `include_bytes("path")`, `sizeof(T)` / `alignof(T)`, `move ||` closures, `let pat = expr else { ... }`, `mut self.{f1, f2}` split-borrow projections, `pub`/`pub(read)`/private struct field visibility, `must struct` / `must enum`, checked `use [mut] f = expr [on_close { ... }]` scopes, and `use __mem` / `__cpu` / `__atomic` intrinsics. Post-v0.5 EBNF forms not yet active include `for ... else`, `[expr; N]` repeat arrays, `type T = U where expr`, and list comprehensions / map literals / `union` bodies / `bench` blocks.

### 3.10 Manifest Grammar (`package.grace` & `workspace.grace`)

Manifests are pure declarative Grace data literals validated against built-in `Package` and `Workspace` schemas:

```ebnf
PackageManifest   ::= 'Package' StructLitBody EOF
WorkspaceManifest ::= 'workspace' StructLitBody EOF
```

**Implemented in v0.5.7 (`compiler/pkg.grace` & `compiler/checker.grace`):**
```grace
Package {
    name: "my_app"
    version: "0.1.0"
    entry: "src/main.grace"
    caps: [.Stdio, .FsRead, .FsWrite]                       // optional enforced host capability allowlist
    test_caps: [.FsRead, .FsWrite, .NetListen, .Clock]      // additional capabilities granted to `test` blocks
    ffi: .SandboxWasm                                       // optional: .Deny | .SandboxWasm | .TrustedNative([...])
    arith: .Trap                                            // optional: .Wrap (default) | .Trap (checked integer overflow)
    hash: .Secure                                           // optional: .Fast (default) | .Secure (reject unkeyed hash maps)
    backtrace: .None                                        // optional: .None (default, zero cost) | .OnTrap (`GRACE_BACKTRACE=1`)
    revocation: .OCSPStaplingCRL                            // optional: .None (default, zero cost) | .OCSPStapling | .OCSPStaplingCRL
    debug: .None                                            // optional: .None (default, zero cost; .LineTables fails closed)
    sanitize: .None                                         // optional: .None (default, zero cost; .Address/.Undefined/.Thread fail closed)
    libs: ["m"]                                             // optional native libraries to link
    deps: {
        "std": Dep { source: .Std, caps: [] }
        "local": Dep { path: "../local" }
        "slug": Dep { github: "owner/repo", tag: "v0.1.0" }
        "extra": Dep { git: "https://example.com/extra.git", rev: "9f8e7d6c5b" }
    }
}
```
Workspaces use `workspace.grace` (`workspace { members: ["crates/core", "crates/app"] }`, scaffolded via `grace new --workspace`). Pinned commits and BLAKE3 lock entries are stored in `grace.lock` (`grace pkg lock|update|why`; see [docs/guide-packages.md](docs/guide-packages.md)). When a manifest declares `caps: [...]`, ambient host capabilities used in `main` or `test` blocks outside an enclosing `with` handler are statically checked (`error[undeclared_capability]`); when `ffi:` is set, `extern` blocks are checked against the policy (`error[ffi_policy_denied]`). Per-dependency `Dep.ffi` (defaulting to `.Deny` when omitted) / `Dep.caps` restrictions and structured `grants: [Grant { via, caps, ffi }]` for transitive dependencies are enforced and intersected with the root policy based on module origin tracked during discovery (root submodules are never treated as dependencies, and transitive dependencies without a matching root `Grant.via` chain fail closed with `caps: []` and `ffi: .Deny`; strict token-level AST manifest parsing is enforced, rejecting unknown fields, duplicate fields, and malformed syntax with `error[manifest_parse]` instead of silently failing open. Under `grace audit --strict-prod`, every hop of a `Grant.via` path must be declared in its parent manifest and content-pinned in `grace.lock` under the slash-chain alias with matching installed sha256 digests, and git dependencies must pin a 40-character commit SHA (`error[grant_lock_attestation]` with `hint[grant_lock_attestation]`), and the static `use` import graph of root and installed dependencies is cross-checked against `Grant.via` (`error[grant_graph_mismatch]` on uncovered transitive imports across `pkg verify` / `pkg lock` / `audit --strict-prod`, and on declared-but-unused grants under `audit --strict-prod` or `--grant-graph`); the optional `revocation: .None | .OCSPStapling | .OCSPStaplingCRL` manifest policy is validated fail-closed with `error[manifest_parse]` and audited by `grace audit --strict-prod` (whenever the audited program transitively imports `std.tls` or `std.http`, both omitted `revocation:` and explicit `.None` fail closed with `error[strict_prod]` and `hint[revocation_policy]`; non-TLS programs treat omitted and `.None` identically); RFC 5280 CRL parsing, explicit clock-skew tolerance and caller-provided OCSP/CRL DER are implemented in `std.tls`, while active `.OCSP`/`.CRL` responder fetches remain post-v0.5).

**Extended schema (full structured `Grant` records — partially enforced in v0.5.7):**
```grace
struct Package {
    name: str
    version: str = "0.1.0"
    entry: Option[str] = .None
    toolchain: Option[str] = .None
    caps: [Cap] = []                      // default: PURE (zero ambient authority!)
    test_caps: [Cap] = []
    deps: Map[str, Dep] = {:}             // local alias -> Dep (zero global collisions)
    test_deps: Map[str, Dep] = {:}
    grants: [Grant] = []
    ffi: Option[Ffi] = .None
}

struct Dep {
    source: Source
    caps: [Cap] = []
    ffi: FfiGrant = .Deny                 // .Deny | .SandboxWasm | .TrustedNative(symbols)
}

enum Source {
    Path(str)
    Git { url: str, rev: str, path: Option[str] = .None }
    Std
}

struct Grant {
    via: [str]
    caps: [Cap] = []
    ffi: FfiGrant = .Deny
}
```

---

## 4. Grammar Disambiguation & Parsing Rules

### 4.1 Newline Statement Termination
A newline terminates a statement **unless**:
1. Inside `(...)` or `[...]`, OR
2. The previous line ended with an open binary/assignment/delimiter token (`+`, `-`, `*`, `/`, `%`, `&&`, `||`, `??`, `=`, `,`, `=>`, `:`, `.`, `|`, `&`, `^`, `<<`, `>>`, `==`, `!=`, `<`, `<=`, `>`, `>=`), OR
3. The next non-whitespace token begins a continuation: `.` (chained method call), `else`, `catch`, `where`, `with`, `throws`, `requires`, `ensures`, `on_close`.

### 4.2 `[T]` Generics vs. `[T]` Slices vs. `a[i]` Indexing
- **In Type Position:**
  - `IDENT [ ... ]` is always a generic instantiation (`Vec[u8]`, `Map[str, u64]`).
  - `[ Type ]` (no leading identifier) is always a borrowed slice type (`[u8]`).
  - `[ Type ; Expr ]` is always a fixed-size array type (`[u8; 32]`).
  - This is strictly LL(1) with zero lookahead ambiguity.
- **In Expression Position:**
  - `PostfixExpr [ ArgList ]` followed by `(` or `.` is resolved using type/value lookup (identical to Scala 3):
    - If `PostfixExpr` resolves to a generic item (function, type constructor, or method), `[ ... ]` supplies explicit type/const arguments (`Vec[u64].new()`, `parse[Order](s)`).
    - Otherwise `[ ... ]` is indexing/slicing (`handlers[i](req)`).
  - Because types use `UpperCamelCase` and values use `snake_case` by convention, and type-only syntax (`ref`, `[T]`, `fn(...)`, `of(...)`) is syntactically distinct, ambiguities practically never arise; if a generic call's argument is ever ambiguous with an index expression, parenthesizing `(arr[i])(x)` forces indexing.

### 4.3 Brace Closures vs. Struct Literals vs. Blocks vs. Map Literals
1. `{}` is always an empty block returning `()`.
2. `{:}` is always an empty map literal; `{ k: v, ... }` (depth-0 `:` without `=>`) is a map literal.
3. `{ ... => ... }` (contains a depth-0 `=>` after a valid parameter header) is always a closure literal.
4. `TypePath { ... }` (preceded by an `UpperCamel` path with no depth-0 `=>`) is always a struct literal (`Player { name: "Ada" }`).
5. **Same-line trailing closures:**
   - `xs.filter { x => x > 0 }` attaches because `{` is on the same line and has a `=>` header.
   - `retry() { ping() }` attaches because an explicit argument list `(...)` immediately precedes same-line `{ ... }` (0-arg closure).
   - A newline before `{` never attaches a trailing closure.
   - Inside `if`, `while`, `for`, and `match` header expressions, `{` opens the control-flow body; parenthesize closures in headers: `if xs.any({ x => x > 0 }) { ... }`.

---

## 5. Type System & Memory Representation

### 5.1 Core Representation Guarantees
- **Zero GC, Zero Hidden RC:** Values live inline on the stack or in uniquely owned heap buffers. Only explicit sharing types (`Shared[T]`, `Channel[T]`) use atomic reference counts.
- **24-byte Buffers (64-bit) / 12-byte Buffers (32-bit Wasm):**
  - `Vec[T]` and `Bytes`: `{ ptr, len: usize, cap: usize }`.
  - `str`: 24 bytes on 64-bit hosts with **23-byte Small String Optimization (SSO)** inline (12 bytes / 11-byte SSO on `wasm32`). Valid UTF-8 by convention, not enforced: see the note below.
  - `[T]` (slice): fat pointer `{ ptr, len: usize }`.
- **UTF-8 in `str`:** `Bytes.to_str()` and `str.from_byte` copy bytes unchecked, so a `str` can hold text that is not UTF-8, and it ends at the first NUL byte. For bytes from outside the program, `std.bytes.to_str_checked(b)` returns `Option[str]` and `Bytes.to_str_lossy()` writes U+FFFD for each bad byte. `std.json` enforces UTF-8 itself: writers replace bad bytes with U+FFFD, and `parse` and `validate` reject them.
- **Niche Optimizations (Guaranteed):**
  - `Option[NonNullPtr[T]]`, `Option[NonNullMut[T]]`, `Option[ref T]`, `Option[Box[T]]`, `Option[NonZeroUsize]` have the exact same size as their inner type.
  - `Option[bool]` is 1 byte.
  - `Option[Vec[T]]` and `Option[str]` use capacity/SSO tag niches (zero extra tag word).
- **Layout Attributes:** `@repr(C)`, `@repr(transparent)`, `@repr(u8|u16|u32|u64|i8..i64)`, `@align(N)`, `@packed`.
- **SIMD:** Built-in `std.simd.Simd[T, const N: usize]` maps directly to hardware vector registers (`AVX2`, `NEON`, `Wasm SIMD128`).

### 5.2 Traits, Generics & Coherence
- Traits support methods, default methods, associated types, associated constants, and **behavioral contracts (`requires` / `ensures`)**.
- **Blanket implementations** (`impl[T: Display] ToString for T`) are fully supported under standard orphan + overlap rules (an `impl` must be in the package defining either the trait or the head type, and no two impls may unify).
- **`dyn Trait`:** First-class fat-pointer `(data_ptr, vtable_ptr)` dynamic dispatch for object-safe traits (no generic methods, no `Self` by-value return). Usable as `ref dyn Trait`, `ref mut dyn Trait`, `ref dyn Trait of(arena)`, or `Box[dyn Trait]`.

### 5.3 Structural Marker Traits
Computed automatically from fields (cannot be hand-implemented, except via trusted `std` primitives):
- `Copy`: declared with `copy struct` / `copy enum`, all fields `Copy`, `<= 64 B` (unless `@copy(large)`).
- `Drop`: every non-`must` type whose fields are all `Drop` (automatic LIFO destruction).
- `Clone`: explicit deep duplication (`@derive(Clone)` or custom `impl Clone`). Never implicit. A `T: Clone` bound also accepts builtin types, and types with a derived `clone` or a plain `clone` method.
- `Send`: safe to move across threads/tasks.
- `Sync`: safe to share `ref` across threads/tasks.

> **v0.5.7 Status (Type System & Representation):**
> - **Unit type `()`:** Distinct from unknown/generic/never types (`error[type_mismatch]` whenever a `()` value is assigned to a non-unit type, returned from a non-unit function, omitted at the end of a non-unit block-bodied function, passed as a non-unit argument, used in operators/compound assignments/conditions/range bounds/indexing/field access, or when a unit-returning `fn` is used where `fn(...) -> T` is expected). Omitting `-> Type` on a named `fn` defaults to `()` (never body-inferred; closures still infer return types). Void `throws` functions (`fn f() throws E`) and `fn main()` discard their body and return `0` on the ok path without leaking expression values.
> - **Strings (`Str`, `StrSlice`, `str`):** `std.str` ships the **24-byte 23B-SSO `Str`** owned string and **16-byte zero-copy `StrSlice`** (with `s[a..b]`/`s[a..=b]` slicing and interior-NUL safety). Bare `str` remains a NUL-terminated UTF-8 pointer (with SIMD short-string fast paths and per-thread length caching in `std/rt_str.grace`) for zero-overhead C/runtime ABI interop.
> - **`dyn Trait`:** Implemented via `compiler/mono.grace` as a **tagged dispatch struct** (`__dyn_<Trait> { __tag, __data }`) with switch dispatch (portable across x86-64, ARM64, and Wasm32).
> - **Niche optimization & Enum RAII:** Two-variant enums whose first variant is unit and second carries a single non-null pointer payload (`Option[Struct]`, `Option[Vec[T]]`, `Option[LockGuard[T]]`, `Option[str]`, etc.) use a **zero-allocation direct pointer niche** (`None == 0`, `Some(ptr) == ptr`), and recursive 2-variant enums use arena-compatible niche packing. All payload enums that own something, recursive ones included, synthesize deterministic `__drop` destructors (long lists are dropped in a loop, not by recursion) and support ownership-transferring `match` / `let ... else` extraction.
> - **`Vec[T]` elements:** Scalars of 1 to 8 bytes, `bool`, floats and plain structs are stored inline at their own size; `str`, nested `Vec`, tuples, enums, `dyn Trait` and function values take one word each. An element keeps its type through indexing, `for`, `pop`, patterns, closures and branches. An array literal takes the element type of its destination (annotation, parameter, field, variant payload, return type, assignment or `push`), and otherwise that of its first element, except that an unannotated literal of strings is a `StrVec`. The elements of a literal, `push`ed values, `v[i] = x` and whole vectors of another element type are rejected with `type_mismatch`; there is no implicit conversion between element types.
> - **SIMD & primitives:** `usize` and `isize` are implemented (`i64`/`u64` on every target; the 32-bit form on `wasm32` is proposed). `std.simd` ships concrete vector and mask types (`u8x16`..`f64x4`, `m8x16`..`m64x4`) lowering to AVX2/NEON/Wasm SIMD128. Generic `Simd[T, const N]` and primitive `i128`/`u128`/`f16` types are post-v0.5 (`f16` conversions exist via `math.f16_to_f32`/`f32_to_f16`); their type annotations are explicitly rejected with `error[post_v05_scalar_type]` rather than silently degraded to 64-bit.
> - **Generics & traits:** Generic functions, structs, enums, `impl[T]`, `[T, effect e]` effect-polymorphic generics, `[origin a]` provenance parameters, `Option[T]`/`Result[T, E]` helper methods, trait bounds, default trait methods, conditional generic impls, `std.ops` operator overloading traits, and structural `!Send` checking are all implemented. Associated types/consts and const generics remain post-v0.5 and fail closed with `error[post_v05_associated_types]` / `error[post_v05_const_generics]` instead of being silently ignored; use generic trait parameters (`Trait[Item]`) or explicit value parameters.

---

## 6. Ownership, Modular Provenance & Split Borrows

### 6.1 Bindings & Access Modes
- `let x = expr`: immutable local binding.
- `var x = expr`: mutable local binding.
- `var &r = mut place`: exclusive mutable reference alias to a sub-place (`var &cell = mut grid[i][j]`).
- **Parameter modes:**
  - `x: T` — shared read borrow (default).
  - `mut x: T` — exclusive mutable borrow (call site writes `mut x`; dot-calls supply `mut` on `self` automatically).
  - `take x: T` — consumes ownership (call site writes `take x` for named non-`Copy` locals; temporaries and `Copy` values move implicitly).
- **Giving a value away:** storing a value that owns memory moves it, as `take v` does: an enum constructor (`B.Full(v)`), struct literal, tuple, array literal, `push(v)`, field or element assignment, and an argument for a `take` parameter. `let w = v` is a second name for the value `v` owns. Borrowed parameters, container elements, second names, statics and values inside a map cannot be moved (`cannot_move_borrowed`).
- **Names of parts:** a name for an element, a field, a loop item, a pattern payload or an `of(...)` result may not be used once its container was changed, or a call could have changed it (`use_after_move`). `let old = x.f; x.f = new` and a pattern name whose matched variable is assigned take the old value over.
- **Structs that borrow:** a struct literal given a borrowed parameter borrows that field and owns the rest. It may be returned as `of(param)`. The borrowed field cannot be assigned (`cannot_replace_borrowed`), every returned struct has to borrow the same fields, and it cannot be stored where it would be owned (`mixed_ownership`).
- **Statics:** the same rules hold for parts of a `static mut`, across every function that is called in between. Assigning to one drops its old value.
- **Blocks:** the value of a block may not borrow from a local of that block (`dangling_ref_escape`).
- **No silent copy-on-mutate:** `let r = rows[i]` has type `ref Row`. Writing `r.n = 5` is a compile error (`cannot_mutate_ref`).

### 6.2 Provenance Lattice (`ref T of(...)`)
Every borrowed type carries a **provenance set** $P \subseteq \text{Places} \cup \{\text{static}\}$, representing the exact source bindings that must remain live and unmutated while the borrow is live.

- **Single-source elision rules (in order):**
  1. If a method has a borrowing `self` parameter (`self` or `mut self`), any unannotated `ref` in the return type defaults to `of(self)`.
  2. Otherwise, if there is exactly one borrowing parameter `p`, any unannotated `ref` in the return type defaults to `of(p)`.
  3. Otherwise, returning a `ref` requires an explicit `of(p1, p2, ...)` or `of(static)` clause.
- **Modular checking:** Checking a caller uses **only** the callee's signature provenance—never the callee's body. Checking a callee verifies that every returned/stored borrow's provenance is a subset of its declared `of(...)` set.
- **Polonius flow-sensitivity:** Loans are tracked per CFG edge and end immediately at their holder's last use. Early-return borrows do not poison sibling branches:
  ```grace
  impl Names {
      pub fn first_or_insert(mut self, fallback: str) -> ref str {
          if self.items.get(0) is .Some(v) { return v }
          self.items.push(fallback)
          self.items[0]
      }
  }
  ```
- **Temporary `mut` holes:** Moving a field out of `mut x.field` is valid provided every CFG exit (including `throw` paths) refills `x.field` before leaving the block.

### 6.3 Modular Split-Borrow Projections
A parameter may project a subset of its struct fields using `.{...}`:
```grace
impl Engine {
    pub fn step(self.{mut physics, mut clock, config}) {
        // Exclusive access to self.physics & self.clock;
        // Shared read access to self.config;
        // Zero access (and zero lock!) on self.renderer or self.audio.
    }
}
```
- Two concurrent borrows of `e` are valid iff no field path is accessed mutably by one and read/written by the other (prefix-overlap check on field paths).
- Because projections live in the signature, they are **SemVer-checked, IDE-visible, and incrementally cacheable**.

### 6.4 First-Class Arenas
An `Arena` is an ordinary value whose allocator methods return `ref [T] of(self)` / `ref mut T of(self)`. Because `of(arena)` uses the exact same provenance lattice:
- A function can accept `mut arena: Arena` and return data `of(arena)` directly into the caller's arena.
- Multiple arenas (`frame_arena`, `scene_arena`) coexist safely; storing a `ref T of(frame_arena)` inside a `scene_arena` struct is rejected statically (`provenance_escape`).

### 6.5 First-Class Closures
| Type | Can Capture Borrows? | Can Be Stored / Returned? | Allocation |
|---|---|---|---|
| `fn(A) -> B with e` (param) | Yes (scoped to call) | No (non-escaping) | Zero (stack / monomorphized) |
| `ref fn(A) -> B of(x)` | Yes (subset of `x`) | Yes (within lifetime of `x`) | Zero (stack or `Arena`) |
| `own fn(A) -> B with e` | No (moves/clones captures) | Yes (anywhere; `Send` if captures `Send`) | Inline generic or `Box[dyn Fn]` |

Each form supports shared (`fn`), mutable (`mut fn`), and single-shot consuming (`once fn`) calling conventions.

> **v0.5.7 Status (Ownership, Provenance & Arenas):**
> - **Implemented:** `let` (immutable) vs `var` (mutable), `let &r = place` / `var &r = mut place` zero-copy references, `read`/`mut`/`take` parameter modes (`use_after_move`), **single ownership of stored values** (every store moves, `cannot_move_borrowed`; tracked through branches, loops, patterns, aliases and nested fields), **names of parts that end with the part** and **structs that borrow some fields** (`cannot_replace_borrowed`, `mixed_ownership`), closures that give a capture away callable once (`once_fn_expected`), `cannot_rebind_mut_handle`, signature-level split-borrow projections **`mut self.{f1, f2}`** (`split_borrow_violation` + disjoint call-site borrows), **`move ||`** moving closures + `cannot_mutate_captured_var`, modular return provenance `ref T of(...)` (`dangling_ref_escape`, `provenance_mismatch`), NLL borrow conflict checking (`borrow_conflict`), **Polonius CFG-aware early-return & mutually-exclusive branch loans**, **temporary `mut` holes** (`take x.f` + refill `x.f = new_val`, `partial_move_hole`), disjoint call-site field borrows, **first-class caller-passed arenas** (`mut arena: Arena`, `of(arena)`, `[origin a]`, `arena.alloc(val)`, `.reset()`, `.bytes_used`, `Arena.with_capacity`), block-scoped `with Arena.new() { ... }` (`arena_escape`), **storable callable qualifiers** (`own fn` with `own_fn_borrows_local`, `ref fn of(x)`, single-shot `once fn`), and defense-in-depth MIR CFG ownership verification (`compiler/mir_own.grace`).

---

## 7. Resource Tiers: `copy`, Affine `Drop`, and `must` Obligations

Grace separates **automatic memory cleanup** from **mandatory protocol completion**:

| Tier | Declaration | Destruction | Intended For |
|---|---|---|---|
| **Copy** | `copy struct` / `copy enum` | Trivial bitwise copy (no drop) | Scalars, coordinates, IDs, `Duration`, `Span`, small PODs |
| **Affine (`Drop`)** | `struct` / `enum` (default) | Automatic deterministic LIFO `Drop` | `Vec`, `str`, `Map`, `Box`, `Shared`, `Mutex`, `Channel`, domain structs |
| **Obligation (`must`)** | `must struct` / `must enum` | **Must** be consumed by a `take self` method (compile error if dropped) | `File`, `TcpStream`, `SqlTx`, `Task[T]`, `Secret` |

### Conditional Linearity in Generics (Zero `_linear` APIs)
- Generic parameters `[T]` do **not** implicitly assume `T: Drop`.
- Methods that discard values declare `where T: Drop` (e.g., `Vec.clear(mut self) where T: Drop`, `Vec.truncate(mut self, n: usize) where T: Drop`).
- Methods that insert, borrow, swap, pop, or drain (`Vec.new`, `push`, `pop`, `get`, `replace`, `into_iter`) require **no** `Drop` bound!
- A generic container `C[T]` is automatically `Drop` iff its owned payload fields are `Drop`; otherwise `C[T]` is automatically `must`. Thus `Vec[File]` uses the exact same `Vec` API and forces the caller to drain and close every `File`.

### Checked `use` Scopes, `defer`, and `errdefer`
- Any `must` type implementing `trait Close { type Error; fn close(take self) throws Self.Error }` works with `use`:
  ```grace
  use mut f = File.create(path)?
  // ... body ...
  // f.close()? runs automatically on normal exit.
  // On error exit, f.close() still runs; any secondary close error is attached or handled via `on_close { e => ... }`.
  ```
- `defer { ... }` runs LIFO on normal exit, `return`, `break`, `continue`, `throw`, and task cancellation.
- `errdefer { ... }` runs LIFO on `throw` or cancellation exits only (cannot itself `throw`).
- Control-flow jumps (`return`, `break`, `continue`) out of a `defer`/`errdefer` block are rejected statically (`jump_out_of_defer`).

> **v0.5.7 Status (Resource Tiers):**
> - **Implemented:** `copy struct`, affine RAII `Drop` (automatic NLL cleanup of containers, manual and auto-synthesized struct, tuple, generic struct **and payload enum** `__drop` destructors, container elements, temporaries and the captures of closures that stay in their function; a user-written `__drop` runs before the fields are dropped; stack-unboxed `Vec`/`Bytes`), **`Shared[T]`** atomic reference-counted owner with recursive RAII drop, **`must fn`** (`unused_must`), linear **`must struct` / `must enum`** obligations (`unconsumed_must`), **conditional-`Drop` linearity propagation through generics & containers** (`Option[Must]`, `Wrapper[Must]`, `Vec[Must]` rejecting `.clear()`/`.truncate()` with `error[cannot_drop_must]`, consuming `for take x in v`, and `match` consumption of `must` enums), checked **`use [mut] f = expr [on_close { e => ... }]`** scopes with LIFO `.close()` cleanup, `let pat = expr else { ... }` (`let_else_must_diverge`), `defer`, and `errdefer`.
> - **Kept for the rest of the program:** what a closure captured when the closure is returned or stored, and `str` text stored in fields, containers and enum payloads other than `Option[str]` (it may be shared; the owned `Str` of `std.str` is freed with its holder). `str` variables free what they replace, and functions hand text they built to their caller.
> - **Casts:** casting a non-zero address to a struct type turns automatic destruction of that type off.

---

## 8. Unified Algebraic Effects, Errors & Native Concurrency

### 8.1 Effects & Resumption Disciplines
Every effect operation carries one of three explicit resumption disciplines:
1. **`abort fn`** — Never resumes. Unwinds to the enclosing handler, running `defer`/`errdefer` LIFO. Compiles to zero-cost dual-return ABI (`(val, tag)`).
2. **`sync fn`** — Tail-resumptive (always resumes exactly once at the end of the handler arm). Compiles to direct monomorphized calls or evidence-passing indirect calls with **zero heap allocation and zero stack switching**.
3. **`ctl fn`** — General **one-shot delimited continuation**. Inside a `ctl` handler arm, `resume(val)` is a `must`-affine continuation value that may be invoked **at most once**. Dropping `resume` without calling it triggers structured cancellation and runs all inner `defer`s LIFO. Because continuations are strictly one-shot, moved values and `must` resources can never be duplicated or double-freed.

### 8.2 Effect Polymorphism & Row Subtyping
- Pure functions have an empty row `with {}` (omitted in syntax).
- Higher-order functions quantify over effect rows via `effect e`:
  ```grace
  pub fn filter_map[T, U, effect e](
      xs: [T],
      f: fn(T) -> Option[U] with e,
  ) -> Vec[U] with e
  ```
- Effect rows are unordered conjunctions (`+`): `with A + B` equals `with B + A`; duplicate effects collapse (`with A + A` = `with A`). Using `+` for effect rows (matching `T: Eq + Hash` trait bounds) and `|` for error rows (`throws IoError | ParseError`, matching `Result[T, IoError | ParseError]`) completely eliminates comma ambiguity inside callable parameter lists and tuples.

### 8.3 Handlers & `with` Wiring
- **Inline handler:** `handle expr with Eff { ctl op(x) => { ... resume(y) } }` — may freely capture `mut` borrows from the enclosing scope.
- **Named handler:** `handler Eff.Impl(args...) for Eff with DepEff { ... }`.
- **Middleware forwarding:** A handler ending with `..` forwards all omitted operations to the enclosing handler of the same effect.
- **Topological `with` blocks:** `with A.Live, B.Live, B.Metrics { ... }` automatically orders distinct dependencies and stacks same-effect wrappers left-to-right (`B.Metrics` innermost), tearing down stateful handlers LIFO.

### 8.4 Unified Errors (`throws`, `?`, `??`, `try`, `catch`)
- `throws E1 | E2` is exact syntactic sugar for `with std.Fail[E1] + std.Fail[E2]`.
- `throw e` calls `std.Fail.raise(e)`. Leading-dot `throw .NotFound` infers the error type from the unique matching variant in the current `throws` row.
- `expr?` propagates errors from `throws` calls, `Result[T, E]`, or `.None` from `Option[T]` (when the enclosing function returns `Option`).
- `expr ?? fallback` evaluates `fallback` lazily if `expr` fails or is `.None`.
- `try expr` catches all error effects in `expr` and produces `Result[T, E1 | E2 | ...]`—a closed **structural error union**.
  - A structural union `E1 | E2` automatically implements `Display` / `Eq` / `Debug` whenever every member does.
  - `catch` arms match union members exhaustively, supporting leading-dot `.Variant` patterns when unambiguous and binding the remaining subset on a final `e => ...` arm.

### 8.5 Native Structured Concurrency & Deterministic Simulation
`std.task.Async`, `std.time.Clock`, `std.rand.Random`, `std.fs.*`, and `std.net.*` are all standard algebraic effects.
- **Production runtime (`with task.multi_thread()`):** M:N work-stealing executor over `io_uring` / `kqueue` / IOCP (or single-threaded event loop on `wasm32`).
- **Deterministic simulation (`with task.deterministic(seed)`):** Native compiled single-threaded discrete-event scheduler handling `Async`, `Clock`, `Random`, `Fs`, and `Net` with virtual time, fault injection, and reproducible `gt1_...` replay tokens. Runs **100% natively at `-O3` speed** with identical semantics to production!
- **Structured combinators:** `task.scope { s => ... }`, `s.spawn { ... } -> must Task[T]`, `task.all(...)`, `task.race(...)`, `task.race_ok(...)`, `task.timeout(d) { ... }`.
- **Uniform cancellation:** Cancelling a task drops its suspended `ctl` continuation cleanly, running all `defer`/`use` cleanups and waking **every** blocking primitive uniformly (`sleep`, `Channel`, `Net`, `Mutex`, `Semaphore`, `Latch`, `Barrier`).

> **v0.5.7 Status (Algebraic Effects, Errors & Concurrency):**
> - **Implemented:** User-defined `effect`, named `handler`, inline `handle ... with`, `with Handler` blocks with **topological dependency ordering**, **`sync`**, **`abort`**, and **full one-shot delimited continuations (`ctl fn` + linear `resume(val)` + `return x => expr`)** backed by pooled-fiber `CtlFrame` runtime (statically rejecting double-resume and `resume` outside `ctl`, with LIFO `defer` cleanup on early cancel), **effect polymorphism (`[T, effect e]`, `with {}`, `with { E1, E2 }`)**, stateful capturing handlers, partial forwarding, `std.memfs.MemFs`, and attenuated non-escalatable handlers (`fs.scoped_dir`, `env.allow_keys`, `proc.allow_bins`, `net.allow_hosts`); **structural multi-error unions** (`throws E1 | E2`, auto-widening `throw`/`?`, exhaustive multi-arm `catch { ... }`, `try expr -> Result[T, E]`, and `??` on `Option[T]`/`throws`); **library-level structured concurrency in `std.task`** (`task.scope`, `s.spawn -> must Task[T]`, `task.race`, `task.race_ok`, `task.all`, `task.timeout`, `task.sleep`, `with task.deterministic(seed)`, `with task.multi_thread()`); OS threads in `std.thread`; and unified `std.sync` (`Mutex[T]`, `RwLock[T]` with `downgrade()`, lexical `must` guards, `Condvar`, `Channel[T]`, `Shared[T]`, `Barrier`, `Once`, `Semaphore`, atomics, `cannot_suspend_under_lock`, structural `!Send` checks, `move ||`, and **race-freedom checks** across `thread.spawn`, `ThreadPool.submit`/`try_submit`, `thread.Scope.spawn`, and `TaskScope.spawn` outside `with task.deterministic(seed)`—including indirect callees and closure variables: unsynchronized `static mut` access (same- or cross-module) reports `error[static_mut_data_race]` and unsynchronized shared mutable non-`Copy` bindings report `error[captured_mut_data_race]`; `Copy`/value scalars, `move ||` ownership transfers, genuine `std.sync` wrappers, and accesses guarded by exclusive locks (`Mutex.with_lock`/`try_with_lock`/`lock`, `RwLock.write`/`try_write`/`write_lock`, `RawMutex.lock`, `RawRwLock.write_lock`) are allowed, while shared `RwLock.read`/`try_read` do not exempt concurrent writes and `with task.deterministic(seed)` remains single-threaded).
> - **Proposed (post-v0.5):** Stackless state-machine `ctl` lowering for Wasm32 and `gt1_...` token serialization format (native property testing uses `std.prop` with `--seed` / `--replay`).

---

## 9. Static Relational Verification

Grace embeds a fast, deterministic, pure-Grace **Relational Abstract Interpreter** (intervals plus difference bounds `a - b <= k` over value numbers, zero external SMT) in semantic checking ([compiler/relprove.grace](compiler/relprove.grace)). It is the only component that may remove a bounds, division or contract check:

1. **Static Preconditions & Postconditions:**
   - `requires P` on a function, trait method, or effect operation is checked statically at every call site: a proved violation is a compile error, a proved success removes the check, and anything else is checked at run time.
   - `ensures Q` (over `result`) is proved on every non-throwing return path or checked at run time; either way callers may rely on it.
   - `check cond else throw Err` performs a runtime check at untrusted boundaries and injects `cond` as a proven relational fact for the remainder of the block.
2. **Relational Invariants Discharged Automatically (Zero Runtime Cost):**
   - `0 <= a && a <= b && b < v.len()` -> `v[a]` and `v[b]` emit zero bounds checks (transitivity, across signed and unsigned widths).
   - `0 <= at && at <= buf.len() - k` -> `buf[at]` .. `buf[at + k - 1]` emit zero bounds checks. The form `at + k <= buf.len()` proves nothing, because default arithmetic wraps and `at + k` may overflow.
   - `v.len() == w.len()`, `mid = lo + (hi - lo) / 2`, `i > 0` -> `v[i - 1]`, and loop invariants such as `lo <= hi` are found without annotations.
   - `x != 0`, or `x < y` for the divisor `y - x` -> division and remainder emit zero division-by-zero checks.
   - Facts attach to values rather than names, so shadowing cannot transfer them; they are dropped when the value, the container’s length, or any alias of the container may change.
3. **Refined Types:**
   - `type Percent = u8 where self <= 100`
   - `Percent(n)` requires a static proof that `n <= 100` (compile error otherwise—never a surprise runtime panic!).
   - `Percent.try_new(n) -> Option[Percent]` handles runtime construction explicitly.
4. **Structurally Sealed Purity:**
   - Functions with `with {}` are mathematically guaranteed pure and deterministic. Internal stdlib memory mutations (`Vec.push`, `str.clear`) operate strictly on uniquely owned `mut self` storage and are verified pure—never leaking host non-determinism into caller test cacheability.

> **v0.5.7 Status (Static Verification):**
> - **Implemented:** Relational (interval + difference-bound) bounds and div-by-zero check elision with interprocedural resize analysis, `--verify-proofs` (keeps proved checks and traps with `proof_violation` if one fails), `requires`, including on `trait` and `effect` methods, `ensures` (with implicit `result` binding, e.g. `ensures result > 0`), `check cond else ...`, and inline refined types **`{ v: T | pred }`** (see [docs/verification.md](docs/verification.md)).
> - **Implemented:** `grace opt-check` ([compiler/opt_check.grace](compiler/opt_check.grace)) tests the optimizer on the user’s own functions: generated arguments, `-O0` against `--release`, inside a Linux system call filter. It is differential testing, not translation validation. `f64` results may differ between `-O0` and `-O3` only through fused multiply-add.
> - **Implemented (container refinement length bounds):** `{ v: Vec[T] | v.len() > 0 }` and `.is_empty()` predicates substitute the bound value inside `.len()`/`.is_empty()` receivers and evaluate statically known length intervals at `grace check` time (`0` for builtin/`std.collections` `new`/`with_capacity`, `max(0, n)` for constant `Vec`/`Bytes.zeroed(n)`, exact length for array literals and `const` arrays), rejecting proved violations with `refinement_violated`. Inside functions, check elision and propagation across assignments, mutations, aliasing, and loops are discharged solely by `compiler/relprove.grace`'s DBM prover. Named refined container aliases unwrap in MIR kind/type inference so unproved `.len()` predicates lower and trap at runtime (`refinement_failed`); see [docs/verification.md](docs/verification.md).
> - **3-valued hybrid enforcement (intentional v0.5.7 model):** Statically proved violations are compile errors (`precondition_violated`, `postcondition_violated`, `refinement_violated`); statically proved valid checks are elided; statically **unknown** cases fail closed to runtime traps (`precondition_failed`, `refinement_failed`) rather than rejecting dynamic values at compile time.
> - **Proposed (post-v0.5):** `type Percent = u8 where self <= 100` alias syntax, elision of overflow checks under `--checked-arith`, octagonal (`a + b <= k`) and congruence facts, and behavioral-subtyping rules for contracts on overriding methods.

---

## 10. Metaprogramming: `@derive`, Pure `comptime`, and Tagged Literals

Grace avoids untyped token-stream proc-macros (slow, opaque, cache-hostile) while going far beyond `@derive`-only rigidity:

1. **Declarative `@derive`:** Built-in and library derives for `Eq`, `Ord`, `Hash`, `Clone`, `Display`, `Default`, `Json`, `Pack`, `Sql.Row`, `Http.Api`, `Cli`, `SoA`, `Abi.C`.
2. **Pure Staged `comptime`:**
   - Any pure (`with {}`) function can execute at compile time under bounded step/memory budgets (`@budget(max_steps: ..., max_allocs: ...)`).
   - `comptime for field in Type.fields(T)` and `comptime if ...` unroll at monomorphization time, letting users write zero-overhead generic serializers, ORM mappers, CLI parsers, and lookup tables in plain Grace.
   - `val.(field)` accesses the reflected struct field with full static type and visibility checking.
3. **Hygienic Compile-Time Tagged Literals:**
   ```grace
   @tag_literal("re")
   pub comptime fn compile_regex(parts: [str]) -> Regex throws RegexSyntaxError { ... }
   ```
   - `re"^[a-z0-9_]+$"` compiles directly into a static DFA table in `.rodata` at compile time; invalid regex syntax is a **compile error with caret span inside the string literal!**
   - `sql"SELECT * FROM orders WHERE total > $min"` parses SQL at compile time, rejects SQL injection structurally (interpolations only bind as typed query parameters, never raw SQL text!), and validates column/parameter types!

> **v0.5.7 Status (Metaprogramming & Comptime):**
> - **Implemented:** **`@derive(Eq, Clone, Debug, Default, Json, Ord, Hash, Display, Pack, SoA, Abi.C)`** (`compiler/derive.grace`; `SoA` synthesizes `<Name>SoA` columnar structs; `Clone` copies every field deeply and also works on generic structs and enums, the other derives do not), **post-monomorphization generic `comptime for Type.fields(T)` reflection** (`val.(field)`, `comptime if`), **`@budget(max_steps: N, max_allocs: M)`** loop/resource budgets, typed bounded `const`/`comptime` evaluation, `include_str("path")` / `include_bytes("path")`, **user-defined `@tag_literal("tag")`** handlers, compile-time **`.rodata` regex bytecode NFA/DFA** (`re"...".is_match(s)`) with `invalid_regex` diagnostics, `sql"..."` quote-interpolation validation (`sql_injection`), compile-time static folding for `html { ... }`, and `--supercompile` on Linux x86-64 (see [docs/comptime.md](docs/comptime.md)).
> - **Proposed (post-v0.5):** Additional domain derives (`Sql.Row`, `Http.Api`, `Cli`) and compile-time SQL schema-bound query typing.

---

## 11. Modules, Visibility, Packages, Capabilities & Sandboxed FFI

### 11.1 Folder = Module & Explicit `use` Imports
- Every directory under `src/` is a module (`src/net/http/*.grace` belongs to module `net.http`). All `.grace` files in the same directory share one module scope.
- External packages are mounted under their manifest alias (`deps: { http = ... }`), eliminating global namespace squatting across packages.
- Imports are explicit (`use std.fs`, `use http.{Client, Request}`, `use old.Name as NewName`). Wildcard imports are disallowed.

### 11.2 Two-Level Visibility
- **Default (bare):** Package-private—visible to every file in the same package (including methods and free functions). Struct fields are writable/constructible only inside their defining module and readable package-wide.
- **`pub`:** Exported outside the package.
- **`pub(read)` (struct fields only):** Readable anywhere, writable/constructible only in the defining module.

### 11.3 Least-Privilege Capabilities & Attenuation
- Every package—including workspace members—defaults to `caps: []` (strictly pure).
- Direct dependencies receive only what `Dep.caps` grants; transitive dependencies requiring capabilities require an explicit root `Grant { via: [...], caps: [...] }`.
- Capabilities attenuate dynamically at runtime via scoped handlers (`fs.scoped_dir(path, mode: .ReadOnly)`, `net.allow_hosts([...])`, `env.allow_keys([...])`).

### 11.4 Two-Tier FFI Isolation
- **`extern (sandbox: wasm) LibName { ... }` (Default for third-party C/C++):** Compiles C sources via embedded Clang to Wasm32/RLBox SFI and executes them in an isolated linear-memory sandbox inside the same process. Memory corruption inside a third-party C parser, codec, or driver cannot touch Grace's heap or secrets.
- **`extern (trusted: native) LibName { ... }`:** Zero-overhead direct C ABI linking for audited OS/GPU APIs (`wgpu`, Vulkan, Metal, POSIX). Requires explicit root approval (`ffi: .TrustedNative(symbols)`) and lockfile attestation (`grace audit`).
- **Safe ABI Types:** `NonNullPtr[T]`, `NonNullMut[T]`, `Option[NonNullPtr[T]]` (null-niched), `CStr`, `@c_ptr` slice bindings, and explicit `pinned` scope guards ensuring buffers stay alive across foreign calls.

> **v0.5.7 Status (Modules, Visibility, Packages & FFI):**
> - **Modules & visibility (intentional v0.5.7 model):** Each `.grace` file is its own module (`foo/bar.grace` or `foo/bar/mod.grace`), top-level items default to **file-private** (`pub` exports across modules), wildcard imports (`use mod.*`) are supported, and **struct field visibility (`pub`, `pub(read)`, private) is statically enforced** across modules (`error[private_field]`). Folder-as-module and package-private defaults remain post-v0.5. Dependency resolution is confined to each dependency's own directory (real paths, symlinks followed): local non-`std.*` imports always resolve before deduplication by canonical realpath (never via another module's `use` key, with disambiguated module keys/symbol prefixes so root and sibling dependencies never shadow or leak modules), `deps:` entrypoints (`entry:`, default entrypoints, submodules) and dependency `package.grace` manifests must resolve inside `dep_dir`, manifest discovery inside a dependency never climbs above `dep_dir`, project-module and relative imports inside a dependency never search the working directory (`error[module_not_found]`), and `include_str`/`include_bytes` inside a dependency resolve strictly within `dep_dir` (`error[include_str_confined]` / `error[include_bytes_confined]`); see [docs/guide-packages.md](docs/guide-packages.md).
> - **Packages, workspaces & attenuated capabilities:** `workspace.grace` (`grace new --workspace`), `package.grace` (`path`/`github`/`git` deps, BLAKE3 `grace.lock` via `grace pkg lock|update|why`, `libs: [...]`, root `ffi:` policy, enforced `caps`/`test_caps` -> `error[undeclared_capability]`), **per-dep `Dep.ffi` grants** (defaulting to `.Deny` when omitted; `.Deny` / `.SandboxWasm` / `.TrustedNative([...])` enforced against `extern` declarations in that dependency's modules and independently intersected with the root `ffi:` allowlist -> `error[ffi_policy_denied]`, rejecting empty allowlists and unannotated `extern "C"` blocks without a library name under `TrustedNative`), **per-dep `Dep.caps` restriction** of a direct dependency's ambient effects (root submodules remain governed only by root `caps`/`test_caps` and `with` handlers), **structured top-level `grants: [Grant { via: [...], caps: [...], ffi: ... }]`** for transitive dependencies matched against the full dependency chain tracked at module discovery (failing closed with `caps: []` and `ffi: .Deny` when no matching `Grant` exists, intersected with root `caps`/`ffi`), plus **non-escalatable attenuated runtime handlers** (`with fs.scoped_dir(root, read_only)`, `with env.allow_keys([...])`, `with proc.allow_bins([...])`, `with net.allow_hosts([...])`, trapping `capability_denied` with intersection semantics across nested frames) and `std.memfs.MemFs`, **strict token-level manifest AST parsing** (unknown/duplicate/conflicting fields, invalid value kinds/enum variants, and syntax errors fail closed via `error[manifest_parse]` across all compiler, `pkg`, `audit`, `lint`, and `lsp` commands), and **manifest-level production guardrails** `arith: .Trap` (enables checked integer overflow in `run`/`build`/`test`/`web build`) and `hash: .Secure` (rejects unkeyed `std.collections` hash containers—`HashMap`, `HashSet`, `StrMap`, `Dict`, `Map[K, V]`, `Set[T]`, `IndexMap[K, V]`, `IndexSet[T]`—in user modules with `error[insecure_hash_default]`), auditable with `grace audit --strict-prod` and `tools/security_baseline.sh`, which also enforces per-hop `Grant.via` attestation against `grace.lock` digests under slash-chain aliases and full-SHA git pinning (`error[grant_lock_attestation]`). `revocation: .None | .OCSPStapling | .OCSPStaplingCRL` is an explicit auditable manifest contract; `std.tls.RevocationPolicy` (`.None` default, `.OCSPStapling`, `.OCSPStaplingCRL`) verifies fail-closed RFC 6960 stapled responses and RFC 5280 CRL DER with explicit `skew_secs` (default 0) and caller-provided OCSP/CRL DER only (zero implicit fetches or caches); active `.OCSP`/`.CRL` responder fetches remain post-v0.5.
> - **Two-tier FFI & Safe ABI:** `extern (sandbox: wasm)` + pure-Grace bounds-checked **`std.wasm_sandbox.WasmSandbox`** SFI runtime, `extern (trusted: native)` and `extern "C"` direct C ABI (`extern struct`, `@packed`, 1..16-byte integer C structs passed and returned by value across `extern "C" { fn ... }`, defined `extern "C" fn ... { ... }`, and indirect `extern "C" fn(...)` callbacks on SysV AMD64, AAPCS64, and Win64 x64, varargs, `@link` / `-l` with `{target}` substitution and direct static `.o`/`.obj`/`.a`/`.lib` linking across ELF x64/ARM64, Mach-O ARM64/x64, and Windows PE x64/ARM64), enforced against `package.grace` `ffi: .Deny | .SandboxWasm | .TrustedNative([...])` (`error[ffi_policy_denied]`), audited by `grace audit`, and paired with **`std.ffi`** (`NonNullPtr[T]`, `NonNullMut[T]`, `CStr`, linear `must PinnedBuf`).

---

## 12. Standard Library Laws & Numerics

1. **Zero-Silent-Clone Law:**
   - `v.get(i)` / `m.get(k)` -> `Option[ref T]` (O(1), 0 alloc).
   - `v.get_mut(i)` / `m.get_mut(k)` -> `Option[ref mut T]`.
   - `v[a..b]`, `s[a..b]`, `s.trim()` -> always borrow (`ref [T]` / `ref str`), never allocate.
   - `v.pop()` / `m.remove(k)` -> `Option[T]`.
   - `v.iter()` / `m.iter()` -> lazy zero-alloc `Iter[ref T]` with `.filter`, `.map`, `.enumerate`, `.zip`, `.fold`, `.collect`.
   - Deep duplication occurs **only** via explicit `.clone()` / `.cloned()` / `.to_owned()`. `.clone()` is implemented for `Vec[T]` of every `T`, tuples, `Option`, `Result`, `Bytes`, `StrVec`, `StringBuilder`, `BitSet` and everything in `std.collections`; `.cloned()` and `.to_owned()` are proposed.
   - `x.clone()` is a new value with one owner. Elements and fields that own memory are copied with their own `clone`; buffers of plain values are copied with one `memcpy`. `str` elements of a `Vec` are shared with the copy, as their text is never freed.
   - A type that owns something and has no `clone` is rejected with `error[missing_clone]`, also when it is an element or a field, and for a generic function at the call that uses it with such a type. A type that owns nothing needs no `clone` of its own.
   - A `Vec` without a declared type that is cloned before its first `push` of something that owns memory is `error[missing_type]`.
2. **HashDoS Safety (v0.5.7: opt-in):** `SecureMap` uses keyed SipHash-1-3 seeded from `Random` (automatically deterministic under `task.deterministic(seed)` and `comptime`); the default `HashMap` / `Map[K, V]` / `Set[T]` use fast unkeyed hashing for trusted data. **Network-facing code with attacker-controlled keys must use `SecureMap`** (see §12 v0.5.7 Status note).
3. **Numerics & Conversions:**
   - Pointer-sized `usize` / `isize` for lengths, indices, and spans.
   - Bounds and division-by-zero are always checked (unless DBM-proved); signed integer overflow traps are **opt-in in v0.5.7** via `--checked-arith` or `@overflow(trap)`, and the verifier elides provably safe checks. Explicit `.wrapping_*`, `.saturating_*`, `.checked_*`, and scoped `@overflow(wrap)` blocks are available. **Production builds handling untrusted numeric input should pass `--checked-arith`** (see §12 v0.5.7 Status note).
   - Honest conversions: lossless `u64.from(x)`, fallible `u8.try_from(x)`, explicit lossy `x.truncate[u8]()`, `x.saturate[i32]()`, `x.bitcast[u32]()`.
   - Full `std.ops` operator traits (`Add`, `Sub`, `Mul`, `Div`, `Rem`, `Neg`, `Bit*`, `Index`, `Eq`, `Ord`, `Hash`).
4. **Guaranteed Tail Calls (`become`):** Explicit tail calls in MIR for interpreters, state machines, and recursive pipelines.
5. **Built-in Testing & Verification:** Inline `test "..."` blocks, property tests with shrinking and `gt1_...` replay tokens, and finite-state model checking (`std.verify`) running at full native speed.

> **v0.5.7 Status (Standard Library & Numerics):**
> - **Strings, collections, iterators & hashing:** `std.str` provides **24-byte 23B-SSO `Str`** and **16-byte zero-copy `StrSlice`** (`s[a..b]`/`s[a..=b]`). `std.iter` provides lazy zero-silent-clone `Iter[T]` & `EnumIter[T]` pipelines (`for x in it`). `std.collections` provides insertion-order-preserving **`IndexMap[K, V]` & `IndexSet[T]`**, generic **`Map[K, V]` & `Set[T]`**, and monomorphic containers (`HashMap`, `SecureMap`, `HashSet`, `StrMap`, `Dict`, `Deque`, `BinaryHeap`; plus `std.collections_ext`). `std.crypto` exposes pure-Grace **BLAKE3** (`blake3_raw`, `blake3_bytes`, `blake3_str`) alongside SHA-2/Ed25519/X25519/AES-GCM/ChaCha20-Poly1305. Keyed SipHash-1-3 HashDoS resistance is opt-in via **`SecureMap`** and can be enforced at the package level with `hash: .Secure` (`error[insecure_hash_default]`).
> - **Numerics, conversions & operators:** `usize`/`isize`, honest conversions (`T.from`, `T.try_from -> Option[T]`, `.truncate[T]()`, `.saturate[T]()`, `.bitcast[T]()`, `.wrapping_*`, `.saturating_*`, `.checked_*`), `@overflow(wrap)`/`@overflow(trap)` blocks, and **`std.ops` algebraic operator overloading** are all implemented. Bounds and division-by-zero are always checked unless DBM-proved; integer overflow traps are enabled via `--checked-arith`, `arith: .Trap` in `package.grace`, or `@overflow(trap)` (including `INT64_MIN` negation).
> - **Testing & verification:** Inline `test "..."` (`grace test -k/--seed/--replay`), `std.test`, `std.prop` (deterministic `Tape` generators + shrinking), and `std.verify` (bounded BFS model checker) are all implemented natively (see [STDLIB.md](STDLIB.md)).

---

## 13. Compiler Architecture, Incremental Engine & CLI

### 13.1 Pipeline

**Actual v0.5.7 self-hosted pipeline (`compiler/native.grace`):**
```text
.grace files (disk = sole source of truth)
  │
  ▼ [Whole-Program Caches (.gfast/.gcheck/.gexe) + Definition-Level BLAKE3 Cache (`incr_cache.grace`)]
Parallel Lex & Parse ──▶ @derive, @tag_literal & Concrete comptime (`derive.grace`)
  ──▶ Generics, Traits & dyn Trait Mono (`mono.grace`)
  ──▶ Post-Mono Generic `comptime for Type.fields(T)` (`derive.grace`)
  ──▶ Algebraic Effects (`sync`/`abort`/`ctl`), Error Unions & MemFs Lowering (`effects_lower.grace`)
  ──▶ Semantic Type, Provenance, Polonius, Mut-Hole, Effect, FFI Policy (`checker.grace`) & Relational Prover (`relprove.grace`)
  ──▶ Typed MIR Lowering (`mir_lower.grace`, incl. `.rodata` regex bytecode & `@budget`)
  ──▶ MIR Verifier & CFG Ownership Verifier (`mir_own.grace`)
  ──▶ MIR Optimizer (`mir_opt.grace`)
        ├── Direct x86-64 / ARM64 Native Codegen + ELF / Mach-O / PE Direct Linkers
        │     (Linux glibc/musl, macOS, Windows, iOS/iOS-sim ARM64, Android ARM64 PIE)
        ├── Optional `--supercompile` (Linux x86-64 pure closed-program ELF residualizer)
        └── WebAssembly (`mir_wasm.grace` + SIMD128 + return_call)
              ├── Browser application (`--target web`, JavaScript host + SSR/RPC)
              ├── Standalone module (`--target wasm32`, same language, only the runtime and imports it uses)
              └── Wasm Component Model (`--emit component`, Component v13 binary + embedded WIT interface)
```

### 13.2 CLI Surface

**Implemented in v0.5.7 (`compiler/main.grace`):**
```sh
grace new [--lib | --workspace] <NAME>
grace add <SPEC> [--as ALIAS] [--tag T | --branch B | --rev SHA]
grace install [--help]
grace remove <ALIAS>
grace pkg <add|install|remove|list|lock|verify|update|why> [--help]
grace check [FILE] [--target TARGET]
grace test <FILE> [-k|--filter SUBSTR] [--seed N] [--replay TOKEN] [--release | --dev | -O1..-O3] [--checked-arith] [--verify-proofs] [-l LIB]
grace run [FILE] [--target web] [--port N] [--server] [--release|--dev] [--checked-arith] [--verify-proofs] [-l LIB] [-- ARGS...]
grace build [FILE] [--dev|--release|-O0..-O3] [--target TARGET] [--emit exe|shared|cdylib|wasm|component|mir|staticlib]
                   [--emit-mir] [--test-runner] [--supercompile] [--checked-arith] [--verify-proofs] [-l LIB] [--no-ssr] [--server] [-o PATH]
grace opt-check <FILE>... [-k SUBSTR] [--runs N] [--seed N] [--keep DRIVER]
grace bench [FILE_OR_DIR] [-k SUBSTR] [-n N | --iters N]
grace profile <FILE>
grace web <build|dev> [DIR] [-o OUT] [--port N] [--server] [--help]
grace doc [PATH] [-o DIR] [--format html|md|json] [--title T] [--prefix P] [--repo URL] [--private] [--serve [--port N]] [--help]
grace api [MODULE | MODULE.SYMBOL | FILE.grace]... [--docs] [--help]
grace api surface [PATH] [--out FILE] [--private] [--help]
grace api diff <OLD> <NEW> [--strict] [--help]
grace debug capabilities [--out FILE] [--help]
grace fmt [--check] <FILE>
grace lint [--fix] <FILE>
grace audit [--strict-ffi] [--strict-prod] <FILE>
grace repl
grace lsp [--semantic] [--help]
```

Runtime traps (`grace_trap_at`, emitted for assertions, bounds/index checks, division-by-zero, `--checked-arith` / `arith: .Trap` / `@overflow(trap)` integer overflows, preconditions, `@budget` and let-else fallthrough) include the source `file:line | <source line>` in their stderr diagnostic (the snippet is captured at compile time, adding zero runtime cost). Opt-in trap backtraces are controlled by `backtrace: .None` (default: links zero backtrace code/strings/anchor/symbol table and never reads the environment or frame pointers) or `backtrace: .OnTrap` in `package.grace`, which preserves standard frame pointers on x86-64 and ARM64 and checks `GRACE_BACKTRACE=1` (exact `"1"`, case-insensitive key on Windows, gated by `env.allow_keys` / `grace_cap_env_check`) at trap time to emit a bounded frame-pointer chain (max 32 frames; unavailable on wasm32). Under `.OnTrap`, Linux x64 ELF (including hot/cold split `.rodata`) and macOS/iOS Mach-O linkers emit a compact read-only `GRACEBT1` function-entry symbol table anchored via an explicit `bt_anchor_ro_id` slot with a `text_end_vaddr` upper bound so matched Grace frames print `  #N 0x... module.fn (+0xN)` via thread-safe stack-local lookup while unmatched addresses stay plain hex with no fabricated names (Linux ARM64/Android ELF and Windows PE emit hex return addresses only). `grace lsp` (v0.5.0) tracks open documents in a per-URI map and provides package-policy-aware diagnostics, incremental `textDocumentSync: 2` (`contentChanges` with UTF-16-aware `range` edits), full-document `textDocument/formatting`, `documentSymbol`, `definition`, `hover`, lexical `completion` (keywords + top-level/package declarations), single-document `rename` (skipping strings and comments), `references` and `workspace/symbol`. `grace lsp --semantic` explicitly opts into a bounded canonical `module.name` AST/import-graph index enabling cross-package `definition`/`references`/`rename` and tier/deprecation-aware `workspace/symbol`; ambiguous unqualified names fail closed with `null` / `[]` / empty `changes`, and the default mode keeps zero indexing cost. Full stdlib navigation and semantic type inference remain post-v0.5. DWARF debug info (`.debug_line`/`.debug_info`), `.eh_frame`, sanitizers (ASan/UBSan/TSan) and code coverage remain post-v0.5 tooling work: manifest `debug: .None` / `sanitize: .None` are the explicit defaults, unsupported values fail closed with `error[manifest_parse]`, and `grace debug capabilities [--out <file>]` emits a deterministic JSON capability matrix (including per-target `backtrace_symbols` / `backtrace_hex`).

Unresolved-name diagnostics (`undefined_name`, `undefined_function`, `undefined_method`, `unknown_field`, `unknown_variant`, `unknown_module_item` and `use` imports) append a `did you mean \`X\`?` hint to their `= help:` line when a category-appropriate candidate actually in scope (locals, top-level declarations, resolved `use` aliases/symbols, glob-imported public items, accessible struct fields, enum variants, callable `impl` methods/fn-fields, builtins) is within a bounded Damerau-Levenshtein edit distance (1 edit for 3–4 byte names, 2 edits for names of 5–64 bytes, silent below 3 or above 64 bytes; ties prefer longer common prefix then lexicographic order); private cross-module items/fields, internal `__*` symbols and unresolved `use` imports are never suggested, and specific stdlib import hints and unrelated diagnostics keep their existing help text.

---

## 14. Complete Worked Examples

> **Note:** The six examples below illustrate Grace's full target design syntax (including a few post-v0.5 shorthands such as `std.sql` schema-typed queries and `type T = U where ...` aliases). For runnable, CI-verified v0.5.7 programs covering every Wave 1–4 feature, see [`examples/`](examples/), [`tests/v050_wave1_tests.grace`](tests/v050_wave1_tests.grace)–[`tests/v050_wave4_tests.grace`](tests/v050_wave4_tests.grace), and the [language tour](docs/tour.md).

### Example 1: Zero-Copy Binary Frame Parser (Static DBM Proofs, Caller Arena & Split Borrows)

```grace
use std.mem.Arena

pub copy enum ParseError {
    Truncated { need: usize, have: usize }
    BadMagic(u32)
    InvalidUtf8
}

pub struct Frame[origin arena, origin src] {
    pub(read) version: u16
    pub(read) kind: u16
    pub(read) payload: ref [u8] of(src)
    pub(read) tags: [ref str of(src)] of(arena)
}

pub struct Header {
    pub version: u16
    pub kind: u16
    pub body_len: usize
}

// Static relational precondition, written so that it cannot wrap: zero bounds checks emitted!
pub fn read_u32_be(buf: [u8], at: usize) -> u32
    requires buf.len() >= 4 && at <= buf.len() - 4
{
    u32.from_be_bytes(buf[at..at + 4])
}

pub fn read_u16_be(buf: [u8], at: usize) -> u16
    requires buf.len() >= 2 && at <= buf.len() - 2
{
    u16.from_be_bytes(buf[at..at + 2])
}

pub fn parse_header(buf: [u8]) -> Header throws ParseError {
    check buf.len() >= 12 else throw .Truncated { need: 12, have: buf.len() }

    let magic = read_u32_be(buf, 0)         // proved: 0 <= 12 - 4 <= buf.len() - 4
    if magic != 0x4752_4143 { throw .BadMagic(magic) }

    let version = read_u16_be(buf, 4)       // proved: 4 <= 12 - 2
    let kind = read_u16_be(buf, 6)          // proved: 6 <= 12 - 2
    let body_len = usize.from(read_u32_be(buf, 8))
    Header { version, kind, body_len }
}

// Allocates tag slices directly into the CALLER's arena — zero heap copies!
pub fn parse_tags(
    mut arena: Arena,
    src: [u8],
) -> [ref str of(src)] of(arena) throws ParseError {
    let text = std.bytes.to_str_checked(src) ?? throw .InvalidUtf8
    text.split(',')
        .map { part => part.trim() }
        .filter { part => !part.is_empty() }
        .collect_in(mut arena)
}

// Modular split borrow on a connection state
pub struct Session {
    pub(read) id: str
    pub rx_bytes: u64 = 0
    pub frames: u64 = 0
}

impl Session {
    pub fn record_frame(self.{mut rx_bytes, mut frames}, size: usize) {
        self.rx_bytes += u64.from(size)
        self.frames += 1
    }
}

test "zero-copy parse with caller arena and modular split borrow" {
    let raw = b"GRAC\x00\x01\x00\x02\x00\x00\x00\x05hello"
    let hdr = parse_header(raw)?
    assert hdr.version == 1
    assert hdr.kind == 2
    assert hdr.body_len == 5

    var arena = Arena.new()
    let tags = parse_tags(mut arena, b"alpha, beta, , gamma")?
    assert tags == ["alpha", "beta", "gamma"]

    var sess = Session { id: "conn-01" }
    let sid: ref str = sess.id              // borrows only `sess.id`
    sess.record_frame(raw.len())            // mutates only `rx_bytes` & `frames`
    assert sid == "conn-01"
    assert sess.frames == 1
}
```

---

### Example 2: Custom Algebraic Effects — Generators, Logging Middleware & Mutable Capture

```grace
pub effect Yield[T] {
    ctl fn yield(value: T)
}

pub effect Log {
    sync fn info(msg: str)
}

// Effect-polymorphic generator combinator
pub fn range_evens(lo: u64, hi: u64) with Yield[u64] + Log {
    var n = lo
    while n <= hi {
        if n % 2 == 0 {
            Log.info("emitting $n")
            Yield.yield(n)
        }
        n += 1
    }
}

// Handler directly captures `mut out` from enclosing lexical scope!
pub fn take_yields[T, effect e](
    limit: usize,
    body: fn() -> () with Yield[T] + e,
) -> Vec[T] with e {
    var out: Vec[T] = []
    if limit == 0 { return out }
    handle body() with Yield[T] {
        ctl yield(val) => {
            out.push(take val)
            if out.len() < limit {
                resume(())
            }
            // Dropping `resume` cleanly cancels `body` and runs all inner defers!
        }
    }
    out
}

// Middleware wrapper handler using `..` forwarding
pub handler Log.Prefixed(prefix: str) for Log with Log {
    sync fn info(msg: str) {
        Log.info("[$prefix] $msg")
    }
    ..
}

pub handler Log.Memory(mut lines: Vec[str]) for Log {
    sync fn info(msg: str) {
        lines.push(msg.to_owned())
    }
}

test "composable algebraic effects with cancellation and middleware" {
    var logs: Vec[str] = []
    // Stacking handlers left-to-right: Log.Prefixed wraps Log.Memory
    with Log.Memory(mut logs), Log.Prefixed("evens") {
        let first_three = take_yields(3) { range_evens(1, 100) }
        assert first_three == [2, 4, 6]
    }
    assert logs == [
        "[evens] emitting 2",
        "[evens] emitting 4",
        "[evens] emitting 6",
    ]
}
```

---

### Example 3: Structured Concurrency & Native Deterministic Simulation

```grace
use std.sync.{Channel, Mutex, Shared}
use std.task
use std.time.{Clock, Duration, ms}

pub fn fetch_fastest() -> str with task.Async + Clock {
    task.race(
        { task.sleep(40.ms); "primary" },
        { task.sleep(10.ms); "replica" },
    )
}

pub fn parallel_sum(nums: [u64]) -> u64 with task.Async {
    // Channel, Shared, and Mutex are ordinary affine Drop types — zero `.release(move x)`!
    let (tx, rx) = Channel.bounded[u64](8)
    let acc = Shared.new(Mutex.new(0u64))

    task.scope { s =>
        let tx_worker = tx.clone()
        let producer = s.spawn {
            for n in nums {
                if tx_worker.send(n * n) is .Err(_) { break }
            }
        }
        drop(take tx) // drops local sender; producer drop closes channel on exit

        while rx.recv() is .Some(v) {
            acc.with_lock { mut total => total += v }
        }
        producer.join() // `Task` is `must` -> compiler enforces join or cancel
    }

    acc.with_lock { total => total }
}

test "native deterministic race advances virtual clock identically to prod" {
    with task.deterministic(seed: 42) {
        let winner = fetch_fastest()
        assert winner == "replica"
        assert Clock.now() == 10.ms
        assert parallel_sum([1, 2, 3, 4]) == 30
    }
}
```

---

### Example 4: `must` Linear Resource Safety, Checked `use` & Multi-Error Unions

```grace
use std.fs
use std.io.IoError

pub enum ConfigError {
    EmptyFile
    InvalidPort(str)
}

pub must struct AuditFile {
    file: fs.File
}

impl AuditFile {
    pub fn open_append(path: Path) -> AuditFile with fs.Write throws IoError {
        let file = fs.File.open_append(path)?
        AuditFile { file }
    }

    pub fn append_line(mut self, line: str) throws IoError {
        self.file.write_all(line.as_bytes())?
        self.file.write_all(b"\n")?
    }

    pub fn close(take self) throws IoError {
        self.file.sync()?
        self.file.close()?
    }
}

// `use mut` guarantees `close()?` on every exit path
pub fn log_event(path: Path, entry: str) with fs.Write throws IoError {
    use mut audit = AuditFile.open_append(path)?
    audit.append_line(entry)?
}

// Standard `Vec` holds `must` resources with ZERO `_linear` duplicate APIs!
pub fn flush_all(paths: [Path], msg: str) with fs.Write throws IoError {
    var open_files: Vec[AuditFile] = []
    for p in paths {
        open_files.push(AuditFile.open_append(p)?)
    }
    // `open_files` is automatically `must`; must be drained & closed
    for take mut f in open_files {
        f.append_line(msg)?
        f.close()?
    }
}

pub fn load_port(path: Path) -> u16 with fs.Read throws IoError | ConfigError {
    let text = fs.read_text(path)?
    let trimmed = text.trim()
    if trimmed.is_empty() { throw .EmptyFile }
    std.parse.u16(trimmed) ?? throw .InvalidPort(trimmed.to_owned())
}

test "multi-error structural union catch with Display" {
    with fs.memory({"port.txt": "not-a-number\n"}) {
        // `try` produces `Result[u16, IoError | ConfigError]`
        let res = try load_port(Path.from("port.txt"))
        let summary = match res {
            .Ok(port) => "port=$port"
            .Err(IoError { kind: .NotFound, .. }) => "missing"
            .Err(ConfigError.InvalidPort(bad)) => "bad port: $bad"
            .Err(other) => "error: $other"
        }
        assert summary == "bad port: not-a-number"
    }
}
```

---

### Example 5: Pure `comptime` Reflection, Compile-Time SQL & Zero-Alloc Regex DFA

```grace
use std.bytes.Bytes
use std.sql

// Compiled into a static DFA table in `.rodata` at compile time!
const SLUG_RE = re"^[a-z0-9]+(-[a-z0-9]+)*$"

@derive(sql.Row, Eq, Display)
pub struct Order {
    pub id: i64
    pub customer: str
    pub total_cents: i64
}

// Generic JSON object encoder written in plain Grace via `comptime` reflection!
pub fn encode_json_object[T](val: T, mut out: Bytes) {
    out.push_byte(b'{')
    comptime for i, field in Type.fields(T) {
        comptime if i > 0 { out.push_byte(b',') }
        out.push_str(comptime "\"${field.name}\":")
        std.json.encode_into(val.(field), mut out)
    }
    out.push_byte(b'}')
}

test "comptime regex, reflection, and statically checked SQL" {
    assert SLUG_RE.is_match("grace-lang-01")
    assert !SLUG_RE.is_match("Invalid Slug!")

    var buf = Bytes.new()
    let ord = Order { id: 7, customer: "Ada", total_cents: 18_000 }
    encode_json_object(ord, mut buf)
    assert buf.as_str()? == r#"{"id":7,"customer":"Ada","total_cents":18000}"#

    with sql.sqlite.memory() {
        sql.exec(sql"CREATE TABLE orders(id INTEGER, customer TEXT, total_cents INTEGER)")?
        let min_cents: i64 = 10_000
        sql.exec(sql"INSERT INTO orders VALUES (7, 'Ada', 18000), (8, 'Bob', 4500)")?

        // Parameter `$min_cents` is bound safely and type-checked at compile time!
        let big = sql.query_as[Order](
            sql"SELECT id, customer, total_cents FROM orders WHERE total_cents > $min_cents"
        )?
        assert big.len() == 1 && big[0] == ord
    }
}
```

---

### Example 6: Guaranteed Tail-Call VM (`become`), Attenuated Capabilities & Reactive UI

```grace
use std.fs
use std.net
use std.task
use ui

// 1. Constant-stack threaded bytecode interpreter via `become`
pub copy enum Instr {
    Push(i64)
    Add
    Sub
    JumpIfPos(usize)
    Halt
}

pub fn eval(code: [Instr], pc: usize, mut stack: Vec[i64]) -> i64
    requires pc < code.len()
{
    match code[pc] {
        .Push(v) => {
            stack.push(v)
            check pc + 1 < code.len() else return v
            become eval(code, pc + 1, mut stack)
        }
        .Add => {
            let b = stack.pop() ?? 0
            let a = stack.pop() ?? 0
            stack.push(a + b)
            check pc + 1 < code.len() else return a + b
            become eval(code, pc + 1, mut stack)
        }
        .Sub => {
            let b = stack.pop() ?? 0
            let a = stack.pop() ?? 0
            stack.push(a - b)
            check pc + 1 < code.len() else return a - b
            become eval(code, pc + 1, mut stack)
        }
        .JumpIfPos(target) => {
            let top = stack.get(stack.len().saturating_sub(1)).copied() ?? 0
            let next = if top > 0 { target } else { pc + 1 }
            check next < code.len() else return top
            become eval(code, next, mut stack)
        }
        .Halt => stack.pop() ?? 0
    }
}

// 2. Attenuated sandboxed plugin execution
pub fn run_webhook_plugin(
    plugin: fn() -> () with fs.Read + net.Http + task.Async throws net.HttpError | fs.IoError,
) with fs.Read + net.Http + task.Async throws net.HttpError | fs.IoError {
    // Plugin can ONLY read `/srv/templates` and call `hooks.example.com:443`
    with fs.scoped_dir("/srv/templates", mode: .ReadOnly),
         net.allow_hosts(["hooks.example.com:443"])
    {
        plugin()?
    }
}

// 3. Reactive UI leveraging first-class storable closures (`own mut fn`)
pub fn counter_app() -> ui.App {
    var count: i64 = 0

    ui.app("Grace Counter", width: 320, height: 180) { mut v =>
        v.col(gap: 16, pad: 24, align: .Center) { mut v =>
            v.text("Count: $count", size: 24, weight: .Bold)
            v.row(gap: 12) { mut v =>
                v.button(label: "-", on_click: { count -= 1 })
                v.button(label: "Reset", disabled: count == 0, on_click: { count = 0 })
                v.button(label: "+", on_click: { count += 1 })
            }
        }
    }
}

test "tail-call bytecode interpreter runs in O(1) stack" {
    let prog = [
        Instr.Push(10),
        Instr.Push(1),
        Instr.Sub,
        Instr.JumpIfPos(1),
        Instr.Halt,
    ]
    var stack: Vec[i64] = []
    assert eval(prog, 0, mut stack) == 0
}
```
