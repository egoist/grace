# The Grace Programming Language — Design & Grammar Specification (v0.1)

> This design document includes proposed features. The [feature status matrix](docs/feature-status.md) separates implemented features from proposals, and the [build guide](docs/guide-build.md) describes the compiler, targets and cache behavior available today.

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
- Source files are valid UTF-8 (`.grace` extension). A leading UTF-8 BOM is rejected.
- Horizontal whitespace (`' '`, `'\t'`) separates tokens.
- Newlines (`'\n'` or `"\r\n"`) terminate statements according to the [newline continuation rules](#41-newline-statement-termination). Semicolons (`;`) are optional and permitted to place multiple statements on one line.

### 2.2 Comments
- Line comment: `// ...` to end of line.
- Item documentation comment: `/// ...` attached to the immediately following declaration.
- Module documentation comment: `//! ...` at the top of a file.
- Nestable block comment: `/* ... /* ... */ ... */` (properly nested; unlike Blood, block comments are allowed).

### 2.3 Identifiers & Keywords
- Standard identifiers start with an ASCII letter or `_` (or Unicode `XID_Start`) followed by `XID_Continue` characters.
- Raw identifiers `r#<ident>` escape any keyword (e.g., `r#match`, `r#type`).
- Convention (enforced by `grace lint --style`): `UpperCamelCase` for types, traits, effects, handlers, and enum variants; `snake_case` for functions, methods, variables, fields, modules, and packages; `SCREAMING_SNAKE_CASE` for constants.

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
| String | `"hello"`, `"hi $name, ${n + 1}"`, `"cost: $$5"` | UTF-8 `str` (or `ref str of(static)` when constant); `$$` escapes `$` |
| Raw string | `r"no \escapes $here"`, `r#"quotes "ok" here"#` | Verbatim UTF-8 `str`; no escapes or interpolation |
| Block string | `"""\n  line 1\n  line 2\n  """` | Leading newline stripped; closing line indentation stripped; supports interpolation |
| Byte string | `b"PNG\r\n\x1a\n"` | Fixed array `[u8; N]` (auto-borrows to `[u8]`) |
| C string | `c"hello"` | Null-terminated `std.ffi.CStr` (static lifetime, rejects interior NUL) |
| Tagged literal | `sql"SELECT * FROM t WHERE id = $id"`, `re"^[a-z]+$"` | Dispatched to pure `comptime` `@tag_literal` parser |
| Boolean | `true`, `false` | `bool` |

### 2.5 Operators & Precedence Table

Ordered from **highest (tightest)** to **lowest (loosest)** precedence:

| Level | Category | Operators | Associativity |
|---|---|---|---|
| 1 | Postfix | `.field`, `.0`, `.method(...)`, `(...)`, `[...]`, `?` | Left |
| 2 | Prefix unary | `-`, `!`, `~`, `take`, `mut` | Right (prefix) |
| 3 | Multiplicative | `*`, `/`, `%` | Left |
| 4 | Additive | `+`, `-` | Left |
| 5 | Bit shift | `<<`, `>>` | Left |
| 6 | Bitwise AND | `&` | Left |
| 7 | Bitwise XOR | `^` | Left |
| 8 | Bitwise OR | `\|` | Left |
| 9 | Range | `..`, `..=` | Non-associative |
| 10 | Relational | `<`, `<=`, `>`, `>=` | Non-associative |
| 11 | Equality | `==`, `!=` | Non-associative |
| 12 | Pattern test | `is Pattern` | Non-associative |
| 13 | Logical AND | `&&` | Left |
| 14 | Logical OR | `\|\|` | Left |
| 15 | Coalesce | `??` | Right (`a ?? b ?? c` = `a ?? (b ?? c)`) |
| 16 | Assignment | `=`, `+=`, `-=`, `*=`, `/=`, `%=`, `&=`, `\|=`, `^=`, `<<=`, `>>=` | Right (statement-level; yields `()`) |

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
               | Path '.' '{' ImportTree { ',' ImportTree } [ ',' ] '}'

Path         ::= IDENT { '.' IDENT }
Sep          ::= ';' | NL
```

### 3.3 Functions, Contracts & Clauses

```ebnf
FnDecl       ::= [ 'comptime' ] 'fn' IDENT [ GenericParams ]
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
EnsuresClause  ::= 'ensures' ( '{' IDENT '=>' Expr '}' | Expr )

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

ConstDecl    ::= 'const' IDENT ':' Type '=' Expr Sep
StaticDecl   ::= 'static' IDENT ':' Type '=' Expr Sep

ExternDecl   ::= 'extern' FfiTier IDENT '{' { ExternItem } '}'
FfiTier      ::= '(' 'sandbox' ':' 'wasm' ')'
               | '(' 'trusted' ':' 'native' ')'
ExternItem   ::= { Attr } 'fn' IDENT '(' [ ParamList ] ')' [ '->' Type ]
                 [ ThrowsClause ] [ '=' STR_LIT ] Sep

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
               | 'ref' [ 'mut' ] BaseType                   (* borrowed reference *)
               | 'dyn' TypeBounds                           (* trait object *)
               | CallableType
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
MulExpr      ::= UnaryExpr { ( '*' | '/' | '%' ) UnaryExpr }

UnaryExpr    ::= ( '-' | '!' | '~' ) UnaryExpr
               | 'take' UnaryExpr
               | 'mut' UnaryExpr
               | PostfixExpr

PostfixExpr  ::= PrimaryExpr { PostfixOp }
PostfixOp    ::= '.' IDENT [ GenericArgs ] [ '(' [ CallArgList ] ')' ] [ TrailingClosure ]
               | '.' INT_LIT                                (* tuple projection *)
               | '.' '(' Expr ')'                           (* comptime field projection: val.(field) *)
               | GenericArgs '(' [ CallArgList ] ')' [ TrailingClosure ]
               | '(' [ CallArgList ] ')' [ TrailingClosure ]
               | TrailingClosure                            (* only when same-line & has '=>' *)
               | '[' IndexArg ']'
               | '?'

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
ClosureHeader ::= ClosureParamList '=>'
                | '(' [ TypedClosureParams ] ')' '->' Type '=>'
                | '=>'                                      (* explicit 0-arg closure: { => expr } *)
ClosureParamList ::= ClosureParam { ',' ClosureParam }
ClosureParam ::= [ 'take' ] [ 'mut' ] Pattern [ ':' Type ]
TypedClosureParams ::= ClosureParam { ',' ClosureParam } [ ',' ]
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
ResumeExpr   ::= 'resume' '(' [ Expr ] ')'                  (* valid inside ctl handler arm *)
```

### 3.10 Manifest Grammar (`package.grace` & `workspace.grace`)

Manifests are pure declarative Grace data literals validated against built-in `Package` and `Workspace` schemas:

```ebnf
PackageManifest   ::= 'Package' StructLitBody EOF
WorkspaceManifest ::= 'Workspace' StructLitBody EOF
```

Schema definitions:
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
  - `str`: 24 bytes on 64-bit hosts with **23-byte Small String Optimization (SSO)** inline (12 bytes / 11-byte SSO on `wasm32`). Valid UTF-8 invariant enforced at construction.
  - `[T]` (slice): fat pointer `{ ptr, len: usize }`.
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
- `Clone`: explicit deep duplication (`@derive(Clone)` or custom `impl Clone`). Never implicit.
- `Send`: safe to move across threads/tasks.
- `Sync`: safe to share `ref` across threads/tasks.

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

---

## 9. Static Relational Verification

Grace embeds a fast, deterministic, pure-Grace **Relational Abstract Interpreter** (Octagon / Difference-Bound Matrix domain + sign/interval + congruence lattice, zero external SMT) directly inside the IR verification gate:

1. **Static Preconditions & Postconditions:**
   - `requires P` on a function, trait method, or effect operation is **proved statically at every call site** (compile error if unproved).
   - `ensures { r => Q }` is proved on every non-throwing return path and exposed to callers as a known fact.
   - `check cond else throw Err` performs a runtime check at untrusted boundaries and injects `cond` as a proven relational fact for the remainder of the block.
2. **Relational Invariants Discharged Automatically (Zero Runtime Cost):**
   - `at <= end && end <= buf.len()` -> `buf[at..end]` emits zero bounds checks.
   - `at + k <= buf.len()` -> `at + k` emits zero overflow checks and `buf[at..at + k]` emits zero bounds checks.
   - `while len - at >= 4` (with `at <= len`) -> `len - at` emits zero underflow checks.
   - `x != 0` -> `a / x` and `a % x` emit zero division-by-zero checks.
   - `a <= b && b <= c` -> transitivity proved across signed and unsigned widths.
3. **Refined Types:**
   - `type Percent = u8 where self <= 100`
   - `Percent(n)` requires a static proof that `n <= 100` (compile error otherwise—never a surprise runtime panic!).
   - `Percent.try_new(n) -> Option[Percent]` handles runtime construction explicitly.
4. **Structurally Sealed Purity:**
   - Functions with `with {}` are mathematically guaranteed pure and deterministic. Internal stdlib memory mutations (`Vec.push`, `str.clear`) operate strictly on uniquely owned `mut self` storage and are verified pure—never leaking host non-determinism into caller test cacheability.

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

---

## 12. Standard Library Laws & Numerics

1. **Zero-Silent-Clone Law:**
   - `v.get(i)` / `m.get(k)` -> `Option[ref T]` (O(1), 0 alloc).
   - `v.get_mut(i)` / `m.get_mut(k)` -> `Option[ref mut T]`.
   - `v[a..b]`, `s[a..b]`, `s.trim()` -> always borrow (`ref [T]` / `ref str`), never allocate.
   - `v.pop()` / `m.remove(k)` -> `Option[T]`.
   - `v.iter()` / `m.iter()` -> lazy zero-alloc `Iter[ref T]` with `.filter`, `.map`, `.enumerate`, `.zip`, `.fold`, `.collect`.
   - Deep duplication occurs **only** via explicit `.clone()` / `.cloned()` / `.to_owned()`.
2. **HashDoS-Safe by Default:** `Map[K, V]` and `Set[T]` use fast keyed hashing seeded from `Random` (automatically deterministic under `task.deterministic(seed)` and `comptime`).
3. **Numerics & Conversions:**
   - Pointer-sized `usize` / `isize` for lengths, indices, and spans.
   - Checked `+`, `-`, `*`, `/`, `%`, unary `-`, and shifts by default; verifier elides provably safe checks. Explicit `.wrapping_*`, `.saturating_*`, `.checked_*`, and scoped `@overflow(wrap)` blocks.
   - Honest conversions: lossless `u64.from(x)`, fallible `u8.try_from(x)`, explicit lossy `x.truncate[u8]()`, `x.saturate[i32]()`, `x.bitcast[u32]()`.
   - Full `std.ops` operator traits (`Add`, `Sub`, `Mul`, `Div`, `Rem`, `Neg`, `Bit*`, `Index`, `Eq`, `Ord`, `Hash`).
4. **Guaranteed Tail Calls (`become`):** Explicit tail calls in MIR for interpreters, state machines, and recursive pipelines.
5. **Built-in Testing & Verification:** Inline `test "..."` blocks, property tests with shrinking and `gt1_...` replay tokens, and finite-state model checking (`std.verify`) running at full native speed.

---

## 13. Compiler Architecture, Incremental Engine & CLI

### 13.1 Pipeline
```text
.grace files (disk = sole source of truth)
  │
  ▼ [Transparent BLAKE3 Content-Addressed Query Cache]
Lex & Parse ──▶ Name & Module Resolve ──▶ Type, Provenance & Effect Check
  │                                               │
  │   (Modular signature firewall:                ▼
  │    body edits NEVER re-check callers)   Comptime Eval (pure, cached)
  │                                               │
  │                                               ▼
  │                                     Algebraic Effect Lowering
  │                                     (abort->Result, sync->evidence, ctl->state machine)
  │                                               │
  │                                               ▼
  │                                     Relational Static Verifier (Octagon/DBM + Ownership)
  │                                     ──▶ Verified GIR
  │                                       ├── Dev Backend (direct x86_64/arm64, <50ms rebuild)
  │                                       ├── Release Backend (optimized MIR, native x86-64 and ARM64 code generation)
  │                                       └── Wasm Backend (Wasm32 + SIMD128 + return_call)
```

### 13.2 CLI Surface
```sh
grace new [PATH] [--lib | --workspace]
grace check [PATH | SYM...]             # sub-second incremental verification
grace test [TARGET...] [-k SUBSTR] [--fuzz 10s] [--seed N] [--replay TOKEN]
grace build [ENTRY] [--dev | --release] [--target TRIPLE] [--emit exe|cdylib|staticlib|wasm]
grace run [ENTRY | FILE.grace] [-- ARGS...]
grace fmt [--check]
grace lint [--fix]
grace audit                             # prints full capability + FFI trust graph
grace bench [-k SUBSTR] [--compare REF]
grace profile ENTRY [--alloc]
grace pkg add|remove|update|lock|why
grace lsp
```

---

## 14. Complete Worked Examples

Every line below strictly conforms to the formal EBNF grammar in [Section 3](#3-complete-formal-grammar-ebnf).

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

// Static relational precondition: zero bounds checks and zero overflow checks emitted!
pub fn read_u32_be(buf: [u8], at: usize) -> u32
    requires at + 4 <= buf.len()
{
    u32.from_be_bytes(buf[at..at + 4])
}

pub fn read_u16_be(buf: [u8], at: usize) -> u16
    requires at + 2 <= buf.len()
{
    u16.from_be_bytes(buf[at..at + 2])
}

pub fn parse_header(buf: [u8]) -> Header throws ParseError {
    check buf.len() >= 12 else throw .Truncated { need: 12, have: buf.len() }

    let magic = read_u32_be(buf, 0)         // proved: 0 + 4 <= 12 <= buf.len()
    if magic != 0x4752_4143 { throw .BadMagic(magic) }

    let version = read_u16_be(buf, 4)       // proved: 4 + 2 <= 12
    let kind = read_u16_be(buf, 6)          // proved: 6 + 2 <= 12
    let body_len = usize.from(read_u32_be(buf, 8))
    Header { version, kind, body_len }
}

// Allocates tag slices directly into the CALLER's arena — zero heap copies!
pub fn parse_tags(
    mut arena: Arena,
    src: [u8],
) -> [ref str of(src)] of(arena) throws ParseError {
    let text = std.str.from_utf8(src) ?? throw .InvalidUtf8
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
