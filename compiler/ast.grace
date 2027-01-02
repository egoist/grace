// compiler/ast.grace — Data-Oriented SoA AST, Diagnostics, and DBM Proof Pools.
//
// Every AST node (item, stmt, expr, type, pattern, view node, param, arm) is a compact
// `i64` index into flat `Vec` / `StrVec` arrays with zero per-node heap allocations.
// Child lists are committed contiguously into `g_ch` after recursive parsing completes.

use std.str
use std.collections.{StrMap, HashMap, HashSet}

// ---------------------------------------------------------------------------
// Node Kind Tags
// ---------------------------------------------------------------------------

// Module / Top-Level Items (1..29)
pub const NK_MODULE: i64     = 1
pub const NK_USE: i64        = 2    // s0=path ("std.str" or "compiler.lexer")
pub const NK_FN: i64         = 3    // s0=name, s1=owner_type ("" or impl type), i0=flags, i1=ret_ty, i2=body, i3=throws_ty; children=[params..., effects..., requires..., ensures...]
pub const NK_STRUCT: i64     = 4    // s0=name, i0=is_pub; children=[NK_FIELD...]
pub const NK_ENUM: i64       = 5    // s0=name, i0=is_pub; children=[NK_VARIANT...]
pub const NK_VARIANT: i64    = 6    // s0=name, i0=arity; children=[NK_FIELD...]
pub const NK_FIELD: i64      = 7    // s0=name, i0=ty_node, i1=is_pub
pub const NK_TYPE_ALIAS: i64 = 8    // s0=name, i0=ty_node
pub const NK_EFFECT: i64     = 9    // s0=name; children=[NK_FN...]
pub const NK_HANDLER: i64    = 10   // s0=name, s1=effect_name; children=[NK_FN...]
pub const NK_TRAIT: i64      = 11   // s0=name; children=[NK_FN...]
pub const NK_IMPL: i64       = 12   // s0=target_name, s1=trait_name; children=[NK_FN...]
pub const NK_TEST: i64       = 13   // s0=name, i0=body_block
pub const NK_CONST: i64      = 14   // s0=name, i0=ty_node, i1=init_expr, i2=is_pub
pub const NK_STATIC: i64     = 15   // s0=name, i0=ty_node, i1=init_expr, i2=is_mut, i3=is_pub
pub const NK_EXTERN: i64     = 16   // s0=abi; children=[NK_FN...]
pub const NK_PARAM: i64      = 17   // s0=name, i0=mode(0=read,1=mut,2=take), i1=ty_node, i2=is_self

// Use import kinds (stored in NK_USE.i0)
pub const USE_AUTO: i64      = 0    // s0=full_path, s1=alias_or_empty (resolved to module or symbol)
pub const USE_MODULE: i64    = 1    // s0=mod_path, s1=alias
pub const USE_SYMBOL: i64    = 2    // s0=mod_path, s1="sym" or "sym=alias"
pub const USE_GLOB: i64      = 3    // s0=mod_path, s1="*"
pub const USE_INTRINSIC: i64 = 4    // s0=intrinsic name ("__mem", "__sys", ...)

// Fn flags (bitmask in NK_FN.i0)
pub const FN_PUB: i64        = 1
pub const FN_MUST: i64       = 2
pub const FN_COMPTIME: i64   = 4
pub const FN_EXTERN: i64     = 8
pub const FN_EXPORT: i64     = 16
pub const FN_EXPR_BODY: i64  = 32
pub const FN_INLINE: i64     = 64
pub const FN_NOINLINE: i64   = 128
pub const FN_COLD: i64       = 256
pub const FN_HOT: i64        = 512
pub const FN_SERVER: i64     = 1024
pub const FN_HAS_REQ: i64    = 2048
pub const FN_HAS_ENS: i64    = 4096
pub const FN_ABORT: i64      = 8192
pub const FN_VARIADIC: i64   = 16384
pub const FN_C_ABI: i64      = 32768 // defined Grace fn using C ABI (`extern "C" fn ... { ... }`)
pub const FN_CTL: i64        = 32768

// Callable type qualifier bitmask (NK_TY_FN.i3)
pub const FN_QUAL_OWN: i64   = 1
pub const FN_QUAL_REF: i64   = 2
pub const FN_QUAL_ONCE: i64  = 4

// Two-tier FFI isolation tier (NK_EXTERN.i0)
pub const EXTERN_TIER_DEFAULT: i64        = 0
pub const EXTERN_TIER_SANDBOX_WASM: i64   = 1
pub const EXTERN_TIER_TRUSTED_NATIVE: i64 = 2

// Manifest FFI policy (package.grace `ffi:`)
pub const FFI_POL_UNSPECIFIED: i64    = 0
pub const FFI_POL_DENY: i64           = 1
pub const FFI_POL_SANDBOX_WASM: i64   = 2
pub const FFI_POL_TRUSTED_NATIVE: i64 = 3

// Module origin classification (g_mod_origin[mid])
pub const MOD_ORIGIN_ROOT: i64       = 0
pub const MOD_ORIGIN_DIRECT_DEP: i64 = 1
pub const MOD_ORIGIN_TRANS_DEP: i64  = 2

// Struct / Enum flags (bitmask in NK_STRUCT.i0 / NK_ENUM.i0; bit 0 remains is_pub)
pub const STRUCT_PUB: i64    = 1
pub const STRUCT_PACKED: i64 = 2
pub const STRUCT_VALUE: i64  = 4
pub const STRUCT_COPY: i64   = 8
pub const STRUCT_MUST: i64   = 16

// Field visibility (NK_FIELD.i1)
pub const FIELD_PRIV: i64     = 0
pub const FIELD_PUB: i64      = 1
pub const FIELD_PUB_READ: i64 = 2

// Param modes
pub const PM_READ: i64       = 0
pub const PM_MUT: i64        = 1
pub const PM_TAKE: i64       = 2

// Statements (30..49)
pub const NK_STMT_LET: i64      = 30 // s0=name, i0=ty_node, i1=init_expr, i2=is_ref, i3=pat_node
pub const NK_STMT_VAR: i64      = 31 // s0=name, i0=ty_node, i1=init_expr, i2=is_ref, i3=pat_node
pub const NK_STMT_EXPR: i64     = 32 // i0=expr
pub const NK_STMT_DEFER: i64    = 33 // i0=expr, i1=is_errdefer
pub const NK_STMT_CHECK: i64    = 34 // i0=cond_expr, i1=else_expr
pub const NK_STMT_ASSERT: i64   = 35 // i0=cond_expr, i1=msg_expr

// Expressions (50..109)
pub const NK_LIT_INT: i64       = 50 // i0=int_val, s0=raw, s1=suffix
pub const NK_LIT_FLOAT: i64     = 51 // i0=f64_bits, s0=raw, s1=suffix
pub const NK_LIT_BOOL: i64      = 52 // i0=0 or 1
pub const NK_LIT_CHAR: i64      = 53 // i0=codepoint
pub const NK_LIT_BYTE: i64      = 54 // i0=byte_val
pub const NK_LIT_STR: i64       = 55 // s0=decoded_str
pub const NK_LIT_BSTR: i64      = 56 // s0=bytes_str
pub const NK_LIT_CSTR: i64      = 57 // s0=c_str
pub const NK_LIT_TAGSTR: i64    = 58 // s0=body, s1=tag("re"|"sql"), i0=has_interp
pub const NK_INTERP_STR: i64    = 59 // children=[NK_LIT_STR or expr...]
pub const NK_PATH: i64          = 60 // s0=full_path ("a.b" or "x"), s1=last_seg
pub const NK_UNARY: i64         = 61 // i0=op (UOP_*), i1=inner_expr
pub const NK_BINARY: i64        = 62 // i0=op (BOP_*), i1=lhs, i2=rhs
pub const NK_ASSIGN: i64        = 63 // i0=op (AOP_*), i1=target, i2=value
pub const NK_CALL: i64          = 64 // i0=callee; children=[NK_ARG...]
pub const NK_METHOD_CALL: i64   = 65 // i0=receiver, s0=method; children=[NK_ARG...]
pub const NK_ARG: i64           = 66 // i0=value_expr, i1=mode(PM_*), s0=label_or_empty
pub const NK_FIELD_ACCESS: i64  = 67 // i0=base, s0=field_name
pub const NK_INDEX: i64         = 68 // i0=base, i1=index
pub const NK_RANGE: i64         = 69 // i0=start_expr, i1=end_expr, i2=inclusive(0|1)
pub const NK_CAST: i64          = 70 // i0=expr, i1=ty_node
pub const NK_IS: i64            = 71 // i0=expr, i1=pat_node
pub const NK_TRY: i64           = 72 // i0=expr
pub const NK_CATCH: i64         = 73 // i0=expr, i1=handler_expr, s0=bind_name
pub const NK_BLOCK: i64         = 74 // i0=tail_expr (-1 if none); children=[stmts...]
pub const NK_IF: i64            = 75 // i0=cond, i1=then_block, i2=else_expr (-1 if none)
pub const NK_MATCH: i64         = 76 // i0=scrutinee; children=[NK_MATCH_ARM...]
pub const NK_MATCH_ARM: i64     = 77 // i0=pat, i1=guard (-1), i2=body_expr
pub const NK_WHILE: i64         = 78 // i0=cond, i1=body_block
pub const NK_LOOP: i64          = 79 // i0=body_block
pub const NK_FOR: i64           = 80 // s0=var_name, i0=iter_expr, i1=body_block
pub const NK_BREAK: i64         = 81 // i0=val_expr (-1)
pub const NK_CONTINUE: i64      = 82
pub const NK_RETURN: i64        = 83 // i0=val_expr (-1)
pub const NK_THROW: i64         = 84 // i0=val_expr
pub const NK_BECOME: i64        = 85 // i0=call_expr
pub const NK_STRUCT_LIT: i64    = 86 // s0=type_name; children=[NK_ARG(s0=field, i0=val)...]
pub const NK_ARRAY_LIT: i64     = 87 // children=[elem_exprs...]
pub const NK_TUPLE: i64         = 88 // children=[elem_exprs...]
pub const NK_CLOSURE: i64       = 89 // i0=body_expr; children=[NK_PARAM...]
pub const NK_WITH: i64          = 90 // i0=body_block; children=[handler_exprs...]
pub const NK_HANDLE: i64        = 91 // i0=body_block; children=[NK_HANDLER...]
pub const NK_COMPTIME: i64      = 92 // i0=inner_expr
pub const NK_VIEW: i64          = 93 // i0=view_kind(0=html,1=ui); children=[NK_VNODE_*...]
pub const NK_LIT_BYTES: i64     = 94 // i0=blit_id (compile-time `include_bytes(...)` -> `Bytes`)

// View DSL Nodes (110..124)
pub const VIEW_HTML: i64        = 0
pub const VIEW_UI: i64          = 1
pub const NK_VNODE_ELEM: i64    = 110 // s0=tag, s1=id, i0=class_expr_or_attr_count, i1=attrs_end_idx; children=[attrs..., child_vnodes...]
// Layout of NK_VNODE_ELEM:
//   s0 = tag name ("div", "a", "section", ...)
//   s1 = static id ("" if none)
//   i0 = number of NK_VATTR children at start of children list (rest are child view nodes)
//   i1 = class_node (-1 if none, else NK_LIT_STR with space-joined classes)
pub const NK_VATTR: i64         = 111 // s0=attr_name, i0=val_expr (-1 for boolean attr)
pub const NK_VNODE_TEXT: i64    = 112 // i0=expr
pub const NK_VNODE_RAW: i64     = 113 // i0=expr
pub const NK_VNODE_COMP: i64    = 114 // i0=expr
pub const NK_VNODE_IF: i64      = 115 // i0=cond, i1=then_count; children=[then_vnodes..., else_vnodes...]
pub const NK_VNODE_FOR: i64     = 116 // s0=var_name, i0=iter_expr; children=[body_vnodes...]
pub const NK_VNODE_STMT: i64    = 117 // i0=stmt_node
pub const NK_VNODE_CODE: i64    = 118 // i0=expr (@code(expr))

// Types (130..145)
pub const NK_TY_PATH: i64       = 130 // s0=full_path, s1=last_name; children=[type_args...]
pub const NK_TY_REF: i64        = 131 // i0=is_mut, i1=inner_ty, s0=prov_str
pub const NK_TY_SLICE: i64      = 132 // i0=elem_ty
pub const NK_TY_ARRAY: i64      = 133 // i0=elem_ty, i1=len_expr
pub const NK_TY_OPT: i64        = 134 // i0=inner_ty
pub const NK_TY_TUPLE: i64      = 135 // children=[elem_tys...]
pub const NK_TY_UNIT: i64       = 136
pub const NK_TY_NEVER: i64      = 137
pub const NK_TY_FN: i64         = 138 // i0=ret_ty; children=[param_tys...]
pub const NK_TY_REFINED: i64    = 139 // s0=bind_name, i0=base_ty, i1=pred_expr
pub const NK_TY_UNION: i64      = 140 // structural error union `E1 | E2`; children=[member_tys...]

// Patterns (150..165)
pub const NK_PAT_WILD: i64      = 150
pub const NK_PAT_IDENT: i64     = 151 // s0=name, i0=is_mut
pub const NK_PAT_LIT: i64       = 152 // i0=lit_expr
pub const NK_PAT_VARIANT: i64   = 153 // s0=variant_name, s1=full_path; children=[sub_pats...]
pub const NK_PAT_TUPLE: i64     = 154 // children=[sub_pats...]
pub const NK_PAT_RANGE: i64     = 155 // i0=lo_expr, i1=hi_expr, i2=inclusive
pub const NK_PAT_OR: i64        = 156 // children=[sub_pats...]

// Clause / Contract helper nodes (170..175)
pub const NK_CLAUSE_EFF: i64    = 170 // s0=effect_name ("fs.Read", "Log", ...)
pub const NK_CLAUSE_REQ: i64    = 171 // i0=expr
pub const NK_CLAUSE_ENS: i64    = 172 // i0=expr

// Unary operators
pub const UOP_NEG: i64          = 1
pub const UOP_NOT: i64          = 2
pub const UOP_BITNOT: i64       = 3
pub const UOP_TAKE: i64         = 4
pub const UOP_MUT: i64          = 5

// Binary operators
pub const BOP_ADD: i64          = 1
pub const BOP_SUB: i64          = 2
pub const BOP_MUL: i64          = 3
pub const BOP_DIV: i64          = 4
pub const BOP_MOD: i64          = 5
pub const BOP_BITAND: i64       = 6
pub const BOP_BITOR: i64        = 7
pub const BOP_BITXOR: i64       = 8
pub const BOP_SHL: i64          = 9
pub const BOP_SHR: i64          = 10
pub const BOP_EQ: i64           = 11
pub const BOP_NE: i64           = 12
pub const BOP_LT: i64           = 13
pub const BOP_LE: i64           = 14
pub const BOP_GT: i64           = 15
pub const BOP_GE: i64           = 16
pub const BOP_AND: i64          = 17
pub const BOP_OR: i64           = 18
pub const BOP_COALESCE: i64     = 19

// Assign operators
pub const AOP_ASSIGN: i64       = 1
pub const AOP_ADD: i64          = 2
pub const AOP_SUB: i64          = 3
pub const AOP_MUL: i64          = 4
pub const AOP_DIV: i64          = 5
pub const AOP_MOD: i64          = 6
pub const AOP_BITAND: i64       = 7
pub const AOP_BITOR: i64        = 8
pub const AOP_BITXOR: i64       = 9
pub const AOP_SHL: i64          = 10
pub const AOP_SHR: i64          = 11

// ---------------------------------------------------------------------------
// Global SoA AST Pools
// ---------------------------------------------------------------------------
pub static mut g_n_kind: Vec     = 0
pub static mut g_n_start: Vec    = 0
pub static mut g_n_end: Vec      = 0
pub static mut g_n_i0: Vec       = 0
pub static mut g_n_i1: Vec       = 0
pub static mut g_n_i2: Vec       = 0
pub static mut g_n_i3: Vec       = 0
pub static mut g_n_cstart: Vec   = 0
pub static mut g_n_clen: Vec     = 0
pub static mut g_n_s0: StrVec    = 0
pub static mut g_n_s1: StrVec    = 0
pub static mut g_n_sym0: Vec     = 0    // interned SymId (>=0) or -(lit_idx+1) (<0)
pub static mut g_n_sym1: Vec     = 0    // interned SymId (>=0) or -(lit_idx+1) (<0)
pub static mut g_n_mod: Vec      = 0    // owning module ID (0 = entry file, 1.. = imported modules)
pub static mut g_ch: Vec         = 0
pub static mut g_kid_stk: Vec    = 0    // reusable flat child stack for parser
pub static mut g_cur_parse_mod: i64 = 0
pub static mut g_ast_inited: i64 = 0
pub static mut g_ast_lazy_strs: i64 = 0
static mut g_ast_strs_ready: i64 = 1
static mut g_lit_pool: StrVec    = 0
pub static mut g_blit_data: Bytes = 0 // NUL-safe byte-string literal pool (`b"..."`)
pub static mut g_blit_off: Vec    = 0
pub static mut g_blit_len: Vec    = 0
pub static mut g_ast_become_cnt: i64 = 0
pub static mut g_ast_tail_fns: HashMap = 0
// Lightweight side tables for `@derive(...)` and `comptime for` (zero cost when absent)
pub static mut g_ast_has_derive: i64 = 0
pub static mut g_ast_has_derive_json: i64 = 0
pub static mut g_ast_has_comptime_for: i64 = 0
pub static mut g_ast_has_checked_conv: i64 = 0
pub static mut g_ast_has_err_union: i64 = 0
pub static mut g_ast_has_tag_lit: i64 = 0
pub static mut g_ast_eff_params: HashSet = 0    // generic param syms declared via `effect e`
pub static mut g_ast_origin_params: HashSet = 0 // generic param syms declared via `origin a`
pub static mut g_ast_for_take: HashSet = 0      // NK_FOR nodes declared with `for take x in v`
pub static mut g_ast_fn_ty_eff: HashMap = 0     // NK_TY_FN node -> effect row sym (e.g. `e` or `Log`)
pub static mut g_fn_budget_steps: HashMap = 0   // NK_FN node -> @budget(max_steps: N)
pub static mut g_fn_budget_allocs: HashMap = 0  // NK_FN node -> @budget(max_allocs: N)
pub static mut g_tag_literal_fns: StrMap = 0    // tag -> NK_FN node for @tag_literal("tag")
pub static mut g_derive_map: HashMap = 0    // item_node_id -> start index in g_derive_*
pub static mut g_derive_len: HashMap = 0    // item_node_id -> trait count
pub static mut g_derive_syms: Vec    = 0    // trait SymIds
pub static mut g_derive_st: Vec      = 0    // span starts
pub static mut g_derive_en: Vec      = 0    // span ends

// `@deprecated` side table (zero cost when absent): item_node_id -> deprecation metadata
pub static mut g_ast_has_deprecated: i64 = 0
pub static mut g_deprecated_map: HashMap = 0    // item_node_id -> index in g_deprecated_*
pub static mut g_deprecated_reason: StrVec = 0  // optional reason ("" when omitted)
pub static mut g_deprecated_name: StrVec = 0    // optional display name override (unmangled generic name)
pub static mut g_deprecated_st: Vec = 0         // attribute span start
pub static mut g_deprecated_en: Vec = 0         // attribute span end

// ---------------------------------------------------------------------------
// Global Zero-Allocation String Interner (`SymId: i64`, 0 == "")
// ---------------------------------------------------------------------------
pub const SYM_EMPTY: i64 = 0

pub const SYMF_PRIM_INT: i64      = 1
pub const SYMF_PRIM_FLOAT: i64    = 2
pub const SYMF_PRIM_BOOL: i64     = 4
pub const SYMF_PRIM_STR: i64      = 8
pub const SYMF_PRIM_ANY: i64      = 15
pub const SYMF_SIMD: i64          = 16
pub const SYMF_BUILTIN_NS: i64    = 32
pub const SYMF_MOD_OWNED_RT: i64  = 64
pub const SYMF_MUTATING_MTH: i64  = 128
pub const SYMF_SHRINKING_MTH: i64 = 256
pub const SYMF_UI_HANDLE: i64     = 512
pub const SYMF_UI_CTOR_SELF: i64  = 1024
pub const SYMF_STD_INTRINSIC: i64 = 2048
pub const SYMF_MTH_RET_INT: i64   = 4096
pub const SYMF_MTH_RET_BOOL: i64  = 8192
pub const SYMF_MTH_RET_STR: i64   = 16384
pub const SYMF_MTH_RET_FLOAT: i64 = 32768
pub const SYMF_SIMD_LOAD_MTH: i64 = 65536
pub const SYMF_STR_OWNED_MTH: i64 = 131072
pub const SYMF_TYPE_TOK: i64      = 262144

static mut g_sym_inited: i64 = 0
static mut g_sym_slab: Bytes = 0
static mut g_sym_off: Vec    = 0
static mut g_sym_len: Vec    = 0
static mut g_sym_hash: Vec   = 0
static mut g_sym_first: Vec  = 0
static mut g_sym_str: StrVec = 0
static mut g_sym_flags: Vec  = 0
static mut g_sym_simd_w: Vec = 0
static mut g_sym_simd_ln: Vec = 0
static mut g_sym_ht: Vec     = 0
static mut g_sym_ht_mask: i64 = 0
static mut g_sym_dot_cache: HashMap = 0
static mut g_sym_und_cache: HashMap = 0

// Pre-interned well-known symbol IDs (populated once per process)
pub static mut SYM_REF: i64 = 0
pub static mut SYM_OF: i64 = 0
pub static mut SYM_OWN: i64 = 0
pub static mut SYM_ASSERT: i64 = 0
pub static mut SYM_STATIC: i64 = 0
pub static mut SYM_BENCH: i64 = 0
pub static mut SYM_HTML: i64 = 0
pub static mut SYM_UI: i64 = 0
pub static mut SYM_RAW: i64 = 0
pub static mut SYM_CODE: i64 = 0
pub static mut SYM_REQUIRES: i64 = 0
pub static mut SYM_ENSURES: i64 = 0
pub static mut SYM_ON_CLOSE: i64 = 0
pub static mut SYM_EXPORT: i64 = 0
pub static mut SYM_WASM: i64 = 0
pub static mut SYM_INLINE: i64 = 0
pub static mut SYM_NEVER: i64 = 0
pub static mut SYM_NOINLINE: i64 = 0
pub static mut SYM_COLD: i64 = 0
pub static mut SYM_HOT: i64 = 0
pub static mut SYM_SERVER: i64 = 0
pub static mut SYM_PACKED: i64 = 0
pub static mut SYM_LINK: i64 = 0
pub static mut SYM_VALUE: i64 = 0
pub static mut SYM_REPR: i64 = 0
pub static mut SYM_DERIVE: i64 = 0
pub static mut SYM_DEPRECATED: i64 = 0
pub static mut SYM_JSON_CAP: i64 = 0
pub static mut SYM_C_UPPER: i64 = 0
pub static mut SYM_C_LOWER: i64 = 0
pub static mut SYM_ONCE: i64 = 0
pub static mut SYM_MULTI: i64 = 0
pub static mut SYM_TAIL: i64 = 0
pub static mut SYM_RE: i64 = 0
pub static mut SYM_SQL: i64 = 0
pub static mut SYM_UNDERSCORE: i64 = 0
pub static mut SYM_SELF: i64 = 0
pub static mut SYM_SELF_UPPER: i64 = 0
pub static mut SYM_TEST: i64 = 0
pub static mut SYM_DIV: i64 = 0
pub static mut SYM_VEC: i64 = 0
pub static mut SYM_INCLUDE_STR: i64 = 0
pub static mut SYM_INCLUDE_BYTES: i64 = 0
pub static mut SYM_TRUE: i64 = 0
pub static mut SYM_FALSE: i64 = 0
pub static mut SYM_ZERO: i64 = 0
pub static mut SYM_STAR: i64 = 0
pub static mut SYM_DYN_FIELD: i64 = 0
pub static mut SYM_MAIN: i64 = 0
pub static mut SYM_STR: i64 = 0
pub static mut SYM_BYTES: i64 = 0
pub static mut SYM_STRVEC: i64 = 0
pub static mut SYM_SB: i64 = 0
pub static mut SYM_ARENA: i64 = 0
pub static mut SYM_LEN: i64 = 0
pub static mut SYM_BYTE_AT: i64 = 0
pub static mut SYM_LIKELY: i64 = 0
pub static mut SYM_UNLIKELY: i64 = 0
pub static mut SYM_SIZEOF: i64 = 0
pub static mut SYM_ALIGNOF: i64 = 0
pub static mut SYM_PRINTLN: i64 = 0
pub static mut SYM_PRINT: i64 = 0
pub static mut SYM_EPRINTLN: i64 = 0
pub static mut SYM_EPRINT: i64 = 0
pub static mut SYM_RPC: i64 = 0
pub static mut SYM_RPC_WITH_STATUS: i64 = 0
pub static mut SYM_FIND: i64 = 0
pub static mut SYM_STATUS: i64 = 0
pub static mut SYM_RESPONSE: i64 = 0
pub static mut SYM_QUERY: i64 = 0
pub static mut SYM_QUERY_OR: i64 = 0
pub static mut SYM_REQUEST: i64 = 0
pub static mut SYM_ROUTER: i64 = 0
pub static mut SYM_ROUTE_CTX: i64 = 0
pub static mut SYM_APP: i64 = 0
pub static mut SYM_WINDOW: i64 = 0
pub static mut SYM_STYLE: i64 = 0
pub static mut SYM_COLOR: i64 = 0
pub static mut SYM_ROUTE: i64 = 0
pub static mut SYM_UINODE: i64 = 0
pub static mut SYM_KEY: i64 = 0
pub static mut SYM_TEXT: i64 = 0
pub static mut SYM_CLEAR: i64 = 0
pub static mut SYM_STORE: i64 = 0
pub static mut SYM_STORE_VEC: i64 = 0
pub static mut SYM_LOAD: i64 = 0
pub static mut SYM_LOAD_VEC: i64 = 0
pub static mut SYM_LOAD_I8: i64 = 0
pub static mut SYM_LOAD_U8: i64 = 0
pub static mut SYM_LOAD_I16: i64 = 0
pub static mut SYM_LOAD_U16: i64 = 0
pub static mut SYM_FS: i64 = 0
pub static mut SYM_IO: i64 = 0
pub static mut SYM_ALL: i64 = 0
pub static mut SYM_MEM: i64 = 0
pub static mut SYM_SYS: i64 = 0
pub static mut SYM_CPU: i64 = 0
pub static mut SYM_ATOMIC: i64 = 0
pub static mut SYM_RT: i64 = 0
pub static mut SYM_TASK: i64 = 0
pub static mut SYM_SIM: i64 = 0
pub static mut SYM_NEW: i64 = 0
pub static mut SYM_WITH_CAPACITY: i64 = 0
pub static mut SYM_ZEROED: i64 = 0
pub static mut SYM_SET_LEN: i64 = 0
pub static mut SYM_PARSE: i64 = 0
pub static mut SYM_PUSH: i64 = 0
pub static mut SYM_POP: i64 = 0
pub static mut SYM_REMOVE: i64 = 0
pub static mut SYM_SWAP_REMOVE: i64 = 0
pub static mut SYM_CLONE: i64 = 0
pub static mut SYM_GET: i64 = 0
pub static mut SYM_SET: i64 = 0
pub static mut SYM_MOD_STD_STR: i64 = 0
pub static mut SYM_MOD_STD_UI: i64 = 0
pub static mut SYM_MOD_STD_HINT: i64 = 0
pub static mut SYM_MOD_STD_WEB: i64 = 0
pub static mut SYM_MOD_STD_JSON: i64 = 0
pub static mut SYM_MOD_STD_JSON_PURE: i64 = 0
pub static mut SYM_MOD_STD_HTTP: i64 = 0
pub static mut SYM_MOD_STD_WS: i64 = 0
pub static mut SYM_MOD_STD_SSE: i64 = 0
pub static mut SYM_OUTLET: i64 = 0
pub static mut SYM_RENDER_VIEW: i64 = 0
pub static mut SYM_F32X4: i64 = 0
pub static mut SYM_F32X8: i64 = 0
pub static mut SYM_F32X16: i64 = 0
pub static mut SYM_I32X8: i64 = 0
pub static mut SYM_I32X16: i64 = 0
pub static mut SYM_I32X4: i64 = 0
pub static mut SYM_U8X16: i64 = 0
pub static mut SYM_U8X32: i64 = 0
pub static mut SYM_NS: i64 = 0
pub static mut SYM_US: i64 = 0
pub static mut SYM_MS: i64 = 0
pub static mut SYM_SEC: i64 = 0
pub static mut SYM_DROP: i64 = 0
pub static mut SYM_IS_EMPTY: i64 = 0
pub static mut SYM_FREE: i64 = 0
pub static mut SYM_JSONDOC: i64 = 0
pub static mut SYM_PURE_JSONDOC: i64 = 0
pub static mut SYM_RACE: i64 = 0
pub static mut SYM_TASK_ALL: i64 = 0
pub static mut SYM_TIMEOUT: i64 = 0
pub static mut SYM_SCOPED_DIR: i64 = 0
pub static mut SYM_ON_SSR: i64 = 0
pub static mut SYM_WS: i64 = 0
pub static mut SYM_SSE: i64 = 0
pub static mut SYM_WSCONN: i64 = 0
pub static mut SYM_SSEWRITER: i64 = 0
pub static mut SYM_FINISH: i64 = 0
pub static mut SYM_GET_STR: i64 = 0
pub static mut SYM_AT_STR: i64 = 0
pub static mut SYM_GET_PATH: i64 = 0
pub static mut SYM_TO_STR: i64 = 0
pub static mut SYM_TO_STR_LOSSY: i64 = 0
pub static mut SYM_SLICE_STR: i64 = 0
pub static mut SYM_SLICE_COPY: i64 = 0
pub static mut SYM_TRIM: i64 = 0
pub static mut SYM_JOIN: i64 = 0
pub static mut SYM_SPLIT: i64 = 0
pub static mut SYM_LINES: i64 = 0
pub static mut SYM_KEYS: i64 = 0
pub static mut SYM_FIND_ALL: i64 = 0
pub static mut SYM_REPLACE_ALL: i64 = 0
pub static mut SYM_GET_OR: i64 = 0
pub static mut SYM_GROUP: i64 = 0
pub static mut SYM_CHILD: i64 = 0
pub static mut SYM_FIND_ID: i64 = 0
pub static mut SYM_PROP_F64: i64 = 0
pub static mut SYM_JSON: i64 = 0
pub static mut SYM_QUERY_I64: i64 = 0
pub static mut SYM_OK: i64 = 0
pub static mut SYM_TAG: i64 = 0
pub static mut SYM_ID: i64 = 0
pub static mut SYM_CLASS: i64 = 0
pub static mut SYM_PROP: i64 = 0
pub static mut SYM_TO_JSON: i64 = 0
pub static mut SYM_TO_HTML: i64 = 0
pub static mut SYM_READ_F32_LE: i64 = 0
pub static mut SYM_READ_F64_LE: i64 = 0
pub static mut SYM_PARSE_F64: i64 = 0
pub static mut SYM_PARSE_F64_OR: i64 = 0
pub static mut SYM_GET_F64: i64 = 0
pub static mut SYM_AT_F64: i64 = 0
pub static mut SYM_SLICE_EQ: i64 = 0
pub static mut SYM_SLICE_EQ_STR: i64 = 0
pub static mut SYM_EQ: i64 = 0
pub static mut SYM_CONTAINS: i64 = 0
pub static mut SYM_STARTS_WITH: i64 = 0
pub static mut SYM_ENDS_WITH: i64 = 0
pub static mut SYM_HAS_PROP: i64 = 0
pub static mut SYM_IS_VALID: i64 = 0
pub static mut SYM_IS_MATCH: i64 = 0
pub static mut SYM_HAS_KEY: i64 = 0
pub static mut SYM_HAS: i64 = 0
pub static mut SYM_GET_BOOL: i64 = 0
pub static mut SYM_DETERMINISTIC: i64 = 0
pub static mut SYM_ABORT: i64 = 0
pub static mut SYM_SYNC: i64 = 0
pub static mut SYM_CTL: i64 = 0
pub static mut SYM_MEMFS: i64 = 0
pub static mut SYM_MEMORY: i64 = 0
pub static mut SYM_NEVER_UPPER: i64 = 0
pub static mut SYM_NEXT: i64 = 0
pub static mut SYM_SLICE: i64 = 0
pub static mut SYM_ADD: i64 = 0
pub static mut SYM_SUB: i64 = 0
pub static mut SYM_MUL: i64 = 0
pub static mut SYM_REM: i64 = 0
pub static mut SYM_NEG: i64 = 0
pub static mut SYM_BITAND: i64 = 0
pub static mut SYM_BITOR: i64 = 0
pub static mut SYM_BITXOR: i64 = 0
pub static mut SYM_SHL: i64 = 0
pub static mut SYM_SHR: i64 = 0
pub static mut SYM_INDEX: i64 = 0
pub static mut SYM_CMP: i64 = 0
pub static mut SYM_FROM: i64 = 0
pub static mut SYM_TRY_FROM: i64 = 0
pub static mut SYM_TRUNCATE: i64 = 0
pub static mut SYM_SATURATE: i64 = 0
pub static mut SYM_BITCAST: i64 = 0
pub static mut SYM_WRAPPING_ADD: i64 = 0
pub static mut SYM_WRAPPING_SUB: i64 = 0
pub static mut SYM_WRAPPING_MUL: i64 = 0
pub static mut SYM_SATURATING_ADD: i64 = 0
pub static mut SYM_SATURATING_SUB: i64 = 0
pub static mut SYM_SATURATING_MUL: i64 = 0
pub static mut SYM_CHECKED_ADD: i64 = 0
pub static mut SYM_CHECKED_SUB: i64 = 0
pub static mut SYM_CHECKED_MUL: i64 = 0
pub static mut SYM_ORDERING: i64 = 0
pub static mut SYM_RESUME: i64 = 0
pub static mut SYM_RETURN_ARM: i64 = 0
pub static mut SYM_MULTI_THREAD: i64 = 0
pub static mut SYM_RACE_OK: i64 = 0
pub static mut SYM_SCOPE: i64 = 0

// Real Namespaced Module Registry & Per-Module Symbol Tables (shared by parser, checker, codegen, gmeta)
pub static mut g_mod_count: i64           = 0
pub static mut g_mod_key: StrVec          = 0 // mod_id -> canonical module key ("main", "std.fs", "app.routes")
pub static mut g_mod_prefix: StrVec       = 0 // mod_id -> canonical symbol prefix ("" for main, "gm_std_fs", ...)
pub static mut g_mod_fpath: StrVec        = 0 // mod_id -> source path on disk or "std/<name>.grace"
pub static mut g_mod_src_hash: StrVec     = 0 // mod_id -> SHA-256 of module source text
pub static mut g_mod_abi_hash: StrVec     = 0 // mod_id -> SHA-256 of exported .gmeta interface
pub static mut g_mod_from_gmeta: Vec      = 0 // mod_id -> 1 if loaded from cached .gmeta stub, 0 if parsed from src
pub static mut g_mod_deps_str: StrVec     = 0 // mod_id -> comma-separated direct dependency module keys
pub static mut g_mod_incs_str: StrVec     = 0 // mod_id -> newline-separated "path|sha256" include_str records
pub static mut g_mod_root: Vec            = 0 // mod_id -> NK_MODULE AST node ID
pub static mut g_mod_key_sym: Vec         = 0 // mod_id -> SymId of canonical module key
pub static mut g_mod_is_std: Vec          = 0 // mod_id -> 1 if std.* or std/
pub static mut g_mod_is_rt: Vec           = 0 // mod_id -> 1 if std.rt_*
pub static mut g_mod_origin: Vec          = 0 // mod_id -> MOD_ORIGIN_ROOT | DIRECT_DEP | TRANS_DEP
pub static mut g_mod_dep_chain: StrVec    = 0 // mod_id -> "" (root), "alias" (direct), or "a/b" (transitive)
pub static mut g_mod_intrinsics: Vec      = 0 // mod_id -> bitmask of opted-in intrinsics (`use __mem`, ...)
pub static mut g_mod_pfx_empty: Vec       = 0 // mod_id -> 1 if prefix is ""
pub static mut g_mod_by_key: StrMap       = 0 // key -> mod_id
pub static mut g_mod_by_realpath: StrMap  = 0 // canonical realpath -> mod_id
pub static mut g_mod_by_prefix: StrMap    = 0 // symbol prefix -> mod_id
pub static mut g_mod_sym_node: StrMap     = 0 // legacy (unused internally)
pub static mut g_mod_sym_pub: StrMap      = 0 // legacy (unused internally)
pub static mut g_mod_alias_target: StrMap = 0 // legacy (unused internally)
pub static mut g_mod_imp_mod: StrMap      = 0 // legacy (unused internally)
pub static mut g_mod_imp_orig_idx: StrMap = 0 // legacy (unused internally)
pub static mut g_mod_imp_orig_str: StrVec = 0 // legacy (unused internally)
pub static mut g_mod_var_enum: StrMap     = 0 // legacy (unused internally)
static mut g_mod_sym_i: HashMap           = 0 // (mid << 32) | sym -> (node_id << 1) | is_pub
static mut g_mod_alias_i: HashMap         = 0 // (cur_mod << 32) | alias_sym -> target_mod
static mut g_mod_imp_i: HashMap           = 0 // (cur_mod << 32) | local_sym -> (src_mod << 32) | orig_sym
pub static mut g_mod_alias_cur: Vec       = 0 // flat list of cur_mod for each alias
pub static mut g_mod_alias_tgt: Vec       = 0 // flat list of target_mod for each alias
pub static mut g_mod_imp_cur: Vec         = 0 // flat list of cur_mod for each sym import
pub static mut g_mod_imp_src: Vec         = 0 // flat list of src_mod for each sym import
pub static mut g_mod_imp_sym: Vec         = 0 // flat list of orig_sym for each sym import
static mut g_mod_var_i: HashMap           = 0 // (mid << 32) | var_sym -> enum_node_id
static mut g_mod_mangle_i: HashMap        = 0 // (mid << 32) | name_sym -> mangled_sym_id

// Pre-resolved metadata hydrated from cached `.gmeta` stub modules (avoids re-parsing bodies!)
pub static mut g_gmeta_fn_ret_lk: StrMap     = 0 // "<mangled_fn>" -> LocalKind (incl. LK_OWNED_STR!)
pub static mut g_gmeta_fn_tailcc: StrMap     = 0 // "<mangled_fn>" -> 1 if fastcc
pub static mut g_gmeta_fn_throws: StrMap     = 0 // "<mangled_fn>" -> 1 if throws %GraceResult
pub static mut g_gmeta_fn_ret_stype: StrMap  = 0 // "<mangled_fn>" -> mangled struct type name (idx into g_gmeta_str_pool)
pub static mut g_gmeta_fn_ret_tkinds: StrMap = 0 // "<mangled_fn>" -> idx into g_gmeta_str_pool
pub static mut g_gmeta_fn_ret_velem: StrMap  = 0 // "<mangled_fn>" -> Vec[T] elem desc idx into g_gmeta_str_pool
pub static mut g_gmeta_fn_param_lks: StrMap  = 0 // "<mangled_fn>" -> comma-separated param LocalKinds idx
pub static mut g_gmeta_struct_fstype: StrMap = 0 // "<mangled_struct>.<field>" -> idx into g_gmeta_str_pool
pub static mut g_gmeta_struct_flk: StrMap    = 0 // "<mangled_struct>.<field>" -> LocalKind
pub static mut g_gmeta_struct_fvelem: StrMap = 0 // "<mangled_struct>.<field>" -> Vec[T] elem desc idx
pub static mut g_gmeta_struct_foff: StrMap   = 0 // "<mangled_struct>.<field>" -> byte offset
pub static mut g_gmeta_struct_ftag: StrMap   = 0 // "<mangled_struct>.<field>" -> FT_* scalar storage tag
pub static mut g_gmeta_struct_size: StrMap   = 0 // "<mangled_struct>" -> byte size
pub static mut g_gmeta_struct_align: StrMap  = 0 // "<mangled_struct>" -> byte align
pub static mut g_gmeta_static_lk: StrMap     = 0 // "<mangled_static>" -> LocalKind
pub static mut g_gmeta_static_stype: StrMap  = 0 // "<mangled_static>" -> idx into g_gmeta_str_pool
pub static mut g_gmeta_static_velem: StrMap  = 0 // "<mangled_static>" -> idx into g_gmeta_str_pool
pub static mut g_gmeta_fn_ret_ty: StrMap     = 0 // "<mod_id>:<name>" -> checker TY_*
pub static mut g_gmeta_fn_param_tys: StrMap  = 0 // "<mod_id>:<name>" -> idx into g_gmeta_str_pool ("1,4,...")
pub static mut g_gmeta_str_pool: StrVec      = 0 // string pool for gmeta StrMap values

// Last resolution result from `mod_resolve_*`
pub static mut g_res_mod: i64    = -1
pub static mut g_res_name: str   = ""
pub static mut g_res_sym: i64    = 0
pub static mut g_res_pub: i64    = 0

// Diagnostics pool
pub static mut g_diag_sev: Vec   = 0 // 0=warning, 1=error
pub static mut g_diag_st: Vec    = 0
pub static mut g_diag_en: Vec    = 0
pub static mut g_diag_code: StrVec = 0
pub static mut g_diag_msg: StrVec  = 0
pub static mut g_diag_help: StrVec = 0
pub static mut g_diag_file: StrVec = 0
static mut g_diag_warn_spans: HashSet = 0
pub static mut g_diag_quiet: i64 = 0 // 1 = render nothing; `opt-check` reads the errors itself
pub static mut g_message_format: i64 = 0 // 0 = human, 1 = JSON Lines (`--message-format=json`)

// Multi-file source span registry (maps global byte offsets -> exact imported file + text)
pub static mut g_src_base: Vec    = 0
pub static mut g_src_end: Vec     = 0
pub static mut g_src_path: StrVec = 0
pub static mut g_src_text: StrVec = 0
pub static mut g_src_slab: Bytes  = 0
pub static mut g_src_slab_off: Vec = 0
pub static mut g_src_slab_len: Vec = 0
// Lazily indexed source files share a single pool of line-start byte offsets.
static mut g_src_line_base: Vec = 0
static mut g_src_line_count: Vec = 0
static mut g_line_offsets: Vec = 0

// DBM Proof Report pools (span_key = (start << 32) | (end & 0xFFFFFFFF))
pub static mut g_proved_bounds: HashSet = 0
pub static mut g_proved_div0: HashSet   = 0
pub static mut g_proved_preconds: i64   = 0
pub static mut g_proved_refines: i64    = 0
pub static mut g_req_unproved_fns: HashSet = 0
pub static mut g_req_called_fns: HashSet   = 0
pub static mut g_ens_proved_fns: HashSet = 0
// `--verify-proofs`: proved checks stay in the program and report a wrong proof.
pub static mut g_verify_proofs: i64     = 0
pub static mut g_refine_unproved: HashSet  = 0
pub static mut g_refine_checked: HashSet   = 0
pub static mut g_chk_f64_vecs: HashSet     = 0
pub const CL_ONCE: i64 = 1 // it gives away something it captured
pub const CL_LOCAL: i64 = 2 // it has a name
pub const CL_VALUE: i64 = 4 // ... which is used for more than calling it
pub const CL_OLD: i64 = 8 // not a closure but `w.f` in `let t = w.f`: once `w.f` is assigned the old value is `t`'s
pub const CL_MOVED: i64 = 16 // not a closure but a name or field whose value goes to a new owner here
pub const CL_KEPT: i64 = 32 // a value that goes into a struct or tuple but still belongs to somebody else
pub const CL_VIEW: i64 = 64 // a struct literal given something like that, which only names a local or is an argument
pub const CL_TAKEN: i64 = 128 // a name in a pattern that takes its value over when what it was matched from gets a new one
pub static mut g_chk_ret_view: HashMap     = 0 // function, or call of one -> the struct literal that stands for what it returns: a struct that does not own all it has
pub static mut g_chk_no_drop: HashSet      = 0 // structs without a destructor of their own, by node, or by the type node of a field or -1 - its name
pub static mut g_chk_closures: HashMap     = 0 // node -> CL_*
pub static mut g_chk_view_copy: HashSet    = 0 // `v[i]` in a `let`, or a `for`, whose struct must be copied: `v` changes while it is in use
pub static mut g_chk_vec_elems: HashMap    = 0
pub static mut g_chk_ran: i64              = 0
pub static mut g_ast_has_clone: i64        = 0 // something calls a method `clone`
pub static mut g_clone_runs: i64           = 0 // copying a vector or another builtin value may run a `clone` from the source
pub static mut g_mono_inst: HashSet        = 0 // functions made from a generic one, or a method of a generic type
pub static mut g_enum_clone: HashMap       = 0 // enum -> its `clone`, when mono turned that into a function

// Lightweight side tables for user generics, trait bounds, explicit type args, and `dyn Trait`
// (zero cost when empty; existing AST node layouts remain completely unchanged)
pub static mut g_gp_map: HashMap         = 0 // decl node_id -> (start << 16) | count
pub static mut g_gp_name: Vec            = 0 // SymId of type parameter (`T`, `U`, ...)
pub static mut g_gp_bstart: Vec          = 0 // start index into g_gp_bounds
pub static mut g_gp_blen: Vec            = 0 // count of trait bounds on this type param
pub static mut g_gp_bounds: Vec          = 0 // SymId of trait bound (`Display`, ...)
pub static mut g_targ_map: HashMap       = 0 // expr/pat node_id -> (start << 16) | count
pub static mut g_targ_nodes: Vec         = 0 // AST type node IDs for explicit type arguments
pub static mut g_impl_target_ty: HashMap = 0 // NK_IMPL node_id -> target NK_TY_* node ID
pub static mut g_impl_trait_ty: HashMap  = 0 // NK_IMPL node_id -> trait NK_TY_* node ID
pub static mut g_dyn_ty_set: HashSet     = 0 // NK_TY_PATH node_ids marked with `dyn`
pub static mut g_ast_ty_prov: HashMap    = 0 // NK_TY_* node_id -> prov SymId (trailing `of(...)`)
pub static mut g_ast_has_trait: i64      = 0
pub static mut g_ast_has_generic: i64    = 0

fn sym_ht_grow() {
    let old_cap = g_sym_ht_mask + 1
    let new_cap = old_cap * 2
    let new_mask = new_cap - 1
    var nht = Vec.with_capacity(new_cap)
    var i: i64 = 0
    while i < new_cap { nht.push(-1); i += 1 }
    let n = g_sym_off.len()
    i = 1
    while i < n {
        let h: i64 = g_sym_hash[i]
        var slot = h & new_mask
        while nht[slot] >= 0 { slot = (slot + 1) & new_mask }
        nht[slot] = i
        i += 1
    }
    g_sym_ht = nht
    g_sym_ht_mask = new_mask
}

pub fn sym_ht_reserve(need_syms: i64) {
    var target: i64 = g_sym_ht_mask + 1
    while target < need_syms * 2 {
        target = target * 2
    }
    if target <= g_sym_ht_mask + 1 { return }
    let new_mask = target - 1
    var nht = Vec.with_capacity(target)
    var i: i64 = 0
    while i < target { nht.push(-1); i += 1 }
    let n = g_sym_off.len()
    i = 1
    while i < n {
        let h: i64 = g_sym_hash[i]
        var slot = h & new_mask
        while nht[slot] >= 0 { slot = (slot + 1) & new_mask }
        nht[slot] = i
        i += 1
    }
    g_sym_ht = nht
    g_sym_ht_mask = new_mask
}

fn sym_hash_str(s: str) -> i64 {
    let len = str.len(s)
    if len <= 0 { return 0 }
    var h: i64 = 0x9E3779B97F4A7C15 ^ len
    var i: i64 = 0
    while i + 8 <= len {
        let w = str.byte_at(s, i) |
                (str.byte_at(s, i + 1) << 8) |
                (str.byte_at(s, i + 2) << 16) |
                (str.byte_at(s, i + 3) << 24) |
                (str.byte_at(s, i + 4) << 32) |
                (str.byte_at(s, i + 5) << 40) |
                (str.byte_at(s, i + 6) << 48) |
                (str.byte_at(s, i + 7) << 56)
        h = (h ^ w) * 0xBF58476D1CE4E5B9
        i += 8
    }
    while i < len {
        h = (h ^ str.byte_at(s, i)) * 0x100000001B3
        i += 1
    }
    h = h ^ ((h >> 30) & 0x3FFFFFFFF)
    h = h * 0xBF58476D1CE4E5B9
    h = h ^ ((h >> 27) & 0x1FFFFFFFFF)
    h
}

pub fn sym_intern_bytes(buf: Bytes, off: i64, len: i64) -> i64 {
    if len <= 0 { return 0 }
    sym_intern_bytes_hashed(buf, off, len, buf.slice_hash(off, len))
}

@hot
pub fn sym_intern_bytes_hashed(buf: Bytes, off: i64, len: i64, h: i64) -> i64 {
    if len <= 0 { return 0 }
    var slot = h & g_sym_ht_mask
    while true {
        let id: i64 = g_sym_ht[slot]
        if id < 0 { break }
        if g_sym_hash[id] == h && g_sym_len[id] == len && g_sym_slab.slice_eq(g_sym_off[id], len, buf, off) {
            return id
        }
        slot = (slot + 1) & g_sym_ht_mask
    }
    let s = buf.slice_str(off, len)
    let id = g_sym_off.len()
    let soff = g_sym_slab.len()
    g_sym_slab.push_bytes_slice(buf, off, len)
    g_sym_off.push(soff)
    g_sym_len.push(len)
    g_sym_hash.push(h)
    g_sym_first.push(buf[off])
    g_sym_str.push(s)
    g_sym_flags.push(0)
    g_sym_simd_w.push(0)
    g_sym_simd_ln.push(0)
    g_sym_ht[slot] = id
    if g_sym_off.len() * 2 >= g_sym_ht_mask + 1 {
        sym_ht_grow()
    }
    id
}

pub fn sym_lookup_bytes_ro_hashed(buf: Bytes, off: i64, len: i64, h: i64) -> i64 {
    if len <= 0 { return 0 }
    let mask = g_sym_ht_mask
    var slot = h & mask
    while true {
        let id: i64 = g_sym_ht[slot]
        if id < 0 { return -1 }
        if g_sym_hash[id] == h && g_sym_len[id] == len && g_sym_slab.slice_eq(g_sym_off[id], len, buf, off) {
            return id
        }
        slot = (slot + 1) & mask
    }
    -1
}

pub fn sym_lookup_bytes_ro(buf: Bytes, off: i64, len: i64) -> i64 {
    if len <= 0 { return 0 }
    sym_lookup_bytes_ro_hashed(buf, off, len, buf.slice_hash(off, len))
}

pub fn sym_lookup_str_ro(s: str) -> i64 {
    let len = str.len(s)
    if len == 0 { return 0 }
    let h = sym_hash_str(s)
    let mask = g_sym_ht_mask
    var slot = h & mask
    while true {
        let id: i64 = g_sym_ht[slot]
        if id < 0 { return -1 }
        if g_sym_hash[id] == h && g_sym_len[id] == len && g_sym_slab.slice_eq_str(g_sym_off[id], len, s) {
            return id
        }
        slot = (slot + 1) & mask
    }
    -1
}

pub fn sym_intern_str(s: str) -> i64 {
    let n = str.len(s)
    if n == 0 { return 0 }
    let h = sym_hash_str(s)
    let mask = g_sym_ht_mask
    var slot = h & mask
    while true {
        let id: i64 = g_sym_ht[slot]
        if id < 0 { break }
        if g_sym_hash[id] == h && g_sym_len[id] == n && g_sym_slab.slice_eq_str(g_sym_off[id], n, s) {
            return id
        }
        slot = (slot + 1) & mask
    }
    let b = Bytes.from_str(s)
    sym_intern_bytes_hashed(b, 0, n, h)
}

pub fn sym_str(id: i64) -> str {
    if id <= 0 { return "" }
    g_sym_str.get(id)
}

pub fn sym_len(id: i64) -> i64 {
    if id <= 0 { return 0 }
    g_sym_len[id]
}

pub fn sym_first(id: i64) -> i64 {
    if id <= 0 { return 0 }
    g_sym_first[id]
}

pub fn sym_flags(id: i64) -> i64 {
    if id <= 0 { return 0 }
    g_sym_flags[id]
}

pub fn sym_simd_w(id: i64) -> i64 {
    if id <= 0 { return 0 }
    g_sym_simd_w[id]
}

pub fn sym_simd_ln(id: i64) -> i64 {
    if id <= 0 { return 0 }
    g_sym_simd_ln[id]
}

pub fn sym_count() -> i64 {
    g_sym_off.len()
}

pub fn sym_concat_dot(a: i64, b: i64) -> i64 {
    if a <= 0 { return b }
    if b <= 0 { return a }
    let k = (a << 32) | (b & 0xFFFFFFFF)
    let ex = g_sym_dot_cache.get_or(k, -1)
    if ex >= 0 { return ex }
    let res = sym_intern_str(str.concat(sym_str(a), str.concat(".", sym_str(b))))
    g_sym_dot_cache.insert(k, res)
    res
}

pub fn sym_concat_und_ro(a: i64, b: i64) -> i64 {
    if a <= 0 { return b }
    if b <= 0 { return a }
    let k = (a << 32) | (b & 0xFFFFFFFF)
    g_sym_und_cache.get_or(k, 0)
}

pub fn sym_concat_und(a: i64, b: i64) -> i64 {
    if a <= 0 { return b }
    if b <= 0 { return a }
    let k = (a << 32) | (b & 0xFFFFFFFF)
    let ex = g_sym_und_cache.get_or(k, -1)
    if ex >= 0 { return ex }
    let res = sym_intern_str(str.concat(sym_str(a), str.concat("_", sym_str(b))))
    g_sym_und_cache.insert(k, res)
    res
}

pub fn sym_starts_with_grace(id: i64) -> bool {
    if id <= 0 || g_sym_len[id] < 6 { return false }
    g_sym_slab.slice_eq_str(g_sym_off[id], 6, "grace_")
}

pub fn sym_find_dot(id: i64) -> i64 {
    if id <= 0 { return -1 }
    let off = g_sym_off[id]
    let n = g_sym_len[id]
    var i: i64 = 0
    while i < n {
        if g_sym_slab[off + i] == 46 { return i }
        i += 1
    }
    -1
}

pub fn sym_concat_dot_ro(a: i64, b: i64) -> i64 {
    if a <= 0 { return b }
    if b <= 0 { return a }
    let k = (a << 32) | (b & 0xFFFFFFFF)
    g_sym_dot_cache.get_or(k, 0)
}

pub fn sym_prefix_lookup_ro(id: i64, len: i64) -> i64 {
    if id <= 0 || len <= 0 { return 0 }
    let r = sym_lookup_bytes_ro(g_sym_slab, g_sym_off[id], len)
    if r < 0 { return 0 }
    r
}

pub fn sym_prefix_sym(id: i64, len: i64) -> i64 {
    if id <= 0 || len <= 0 { return 0 }
    sym_intern_bytes(g_sym_slab, g_sym_off[id], len)
}

pub fn sym_parse_tuple_idx(id: i64) -> i64 {
    if id <= 0 { return -1 }
    let fc = g_sym_first[id]
    if fc < 48 || fc > 57 { return -1 }
    let n = g_sym_len[id]
    if n == 1 { return fc - 48 }
    let off = g_sym_off[id]
    var val: i64 = fc - 48
    var i: i64 = 1
    while i < n {
        let b = g_sym_slab[off + i]
        if b < 48 || b > 57 { return -1 }
        val = val * 10 + (b - 48)
        i += 1
    }
    val
}

fn sym_add_flag(s: str, fl: i64) -> i64 {
    let id = sym_intern_str(s)
    g_sym_flags[id] = g_sym_flags[id] | fl
    id
}

fn sym_add_simd(s: str, bw: i64, ln: i64, is_tok: bool) -> i64 {
    var fl = SYMF_SIMD | SYMF_MOD_OWNED_RT
    if is_tok { fl = fl | SYMF_TYPE_TOK }
    let id = sym_add_flag(s, fl)
    g_sym_simd_w[id] = bw
    g_sym_simd_ln[id] = ln
    id
}

pub fn sym_init() {
    if g_sym_inited == 1 && g_sym_off.len() < 262144 { return }
    g_sym_slab = Bytes.with_capacity(16384)
    g_sym_off = Vec.with_capacity(2048)
    g_sym_len = Vec.with_capacity(2048)
    g_sym_hash = Vec.with_capacity(2048)
    g_sym_first = Vec.with_capacity(2048)
    g_sym_str = StrVec.with_capacity(2048)
    g_sym_flags = Vec.with_capacity(2048)
    g_sym_simd_w = Vec.with_capacity(2048)
    g_sym_simd_ln = Vec.with_capacity(2048)
    g_sym_dot_cache = HashMap.with_capacity(512)
    g_sym_und_cache = HashMap.with_capacity(512)

    let init_cap: i64 = 4096
    g_sym_ht = Vec.with_capacity(init_cap)
    var i: i64 = 0
    while i < init_cap { g_sym_ht.push(-1); i += 1 }
    g_sym_ht_mask = init_cap - 1

    // Slot 0 = SYM_EMPTY ("")
    g_sym_off.push(0)
    g_sym_len.push(0)
    g_sym_hash.push(0)
    g_sym_first.push(0)
    g_sym_str.push("")
    g_sym_flags.push(0)
    g_sym_simd_w.push(0)
    g_sym_simd_ln.push(0)

    // Pre-intern well-known symbols
    SYM_REF = sym_intern_str("ref")
    SYM_OF = sym_intern_str("of")
    SYM_OWN = sym_intern_str("own")
    SYM_ASSERT = sym_intern_str("assert")
    SYM_STATIC = sym_intern_str("static")
    SYM_BENCH = sym_intern_str("bench")
    SYM_HTML = sym_intern_str("html")
    SYM_UI = sym_intern_str("ui")
    SYM_RAW = sym_intern_str("raw")
    SYM_CODE = sym_intern_str("code")
    SYM_REQUIRES = sym_intern_str("requires")
    SYM_ENSURES = sym_intern_str("ensures")
    SYM_ON_CLOSE = sym_intern_str("on_close")
    SYM_EXPORT = sym_intern_str("export")
    SYM_WASM = sym_intern_str("wasm")
    SYM_INLINE = sym_intern_str("inline")
    SYM_NEVER = sym_intern_str("never")
    SYM_NOINLINE = sym_intern_str("noinline")
    SYM_COLD = sym_intern_str("cold")
    SYM_HOT = sym_intern_str("hot")
    SYM_SERVER = sym_intern_str("server")
    SYM_PACKED = sym_intern_str("packed")
    SYM_LINK = sym_intern_str("link")
    SYM_VALUE = sym_intern_str("value")
    SYM_REPR = sym_intern_str("repr")
    SYM_DERIVE = sym_intern_str("derive")
    SYM_DEPRECATED = sym_intern_str("deprecated")
    SYM_JSON_CAP = sym_intern_str("Json")
    SYM_C_UPPER = sym_intern_str("C")
    SYM_C_LOWER = sym_intern_str("c")
    SYM_ONCE = sym_intern_str("once")
    SYM_MULTI = sym_intern_str("multi")
    SYM_TAIL = sym_intern_str("tail")
    SYM_RE = sym_intern_str("re")
    SYM_SQL = sym_intern_str("sql")
    SYM_UNDERSCORE = sym_intern_str("_")
    SYM_SELF = sym_intern_str("self")
    SYM_SELF_UPPER = sym_intern_str("Self")
    SYM_TEST = sym_intern_str("test")
    SYM_DIV = sym_intern_str("div")
    SYM_VEC = sym_intern_str("Vec")
    SYM_INCLUDE_STR = sym_intern_str("include_str")
    SYM_INCLUDE_BYTES = sym_intern_str("include_bytes")
    SYM_TRUE = sym_intern_str("true")
    SYM_FALSE = sym_intern_str("false")
    SYM_ZERO = sym_intern_str("0")
    SYM_STAR = sym_intern_str("*")
    SYM_DYN_FIELD = sym_intern_str("__dyn")
    SYM_MAIN = sym_intern_str("main")
    SYM_STR = sym_intern_str("str")
    SYM_BYTES = sym_intern_str("Bytes")
    SYM_STRVEC = sym_intern_str("StrVec")
    SYM_SB = sym_intern_str("StringBuilder")
    SYM_ARENA = sym_intern_str("Arena")
    SYM_LEN = sym_intern_str("len")
    SYM_BYTE_AT = sym_intern_str("byte_at")
    SYM_LIKELY = sym_intern_str("likely")
    SYM_UNLIKELY = sym_intern_str("unlikely")
    SYM_SIZEOF = sym_intern_str("sizeof")
    SYM_ALIGNOF = sym_intern_str("alignof")
    SYM_PRINTLN = sym_intern_str("println")
    SYM_PRINT = sym_intern_str("print")
    SYM_EPRINTLN = sym_intern_str("eprintln")
    SYM_EPRINT = sym_intern_str("eprint")
    SYM_RPC = sym_intern_str("rpc")
    SYM_RPC_WITH_STATUS = sym_intern_str("rpc_with_status")
    SYM_FIND = sym_intern_str("find")
    SYM_STATUS = sym_intern_str("status")
    SYM_RESPONSE = sym_intern_str("Response")
    SYM_QUERY = sym_intern_str("query")
    SYM_QUERY_OR = sym_intern_str("query_or")
    SYM_REQUEST = sym_intern_str("Request")
    SYM_ROUTER = sym_intern_str("Router")
    SYM_ROUTE_CTX = sym_intern_str("RouteCtx")
    SYM_APP = sym_intern_str("App")
    SYM_WINDOW = sym_intern_str("Window")
    SYM_STYLE = sym_intern_str("Style")
    SYM_COLOR = sym_intern_str("Color")
    SYM_ROUTE = sym_intern_str("Route")
    SYM_UINODE = sym_intern_str("UiNode")
    SYM_KEY = sym_intern_str("key")
    SYM_TEXT = sym_intern_str("text")
    SYM_CLEAR = sym_intern_str("clear")
    SYM_STORE = sym_intern_str("store")
    SYM_STORE_VEC = sym_intern_str("store_vec")
    SYM_LOAD = sym_intern_str("load")
    SYM_LOAD_VEC = sym_intern_str("load_vec")
    SYM_LOAD_I8 = sym_intern_str("load_i8")
    SYM_LOAD_U8 = sym_intern_str("load_u8")
    SYM_LOAD_I16 = sym_intern_str("load_i16")
    SYM_LOAD_U16 = sym_intern_str("load_u16")
    SYM_FS = sym_intern_str("fs")
    SYM_IO = sym_intern_str("IO")
    SYM_ALL = sym_intern_str("All")
    SYM_MEM = sym_add_flag("__mem", SYMF_STD_INTRINSIC)
    SYM_SYS = sym_add_flag("__sys", SYMF_STD_INTRINSIC)
    SYM_CPU = sym_add_flag("__cpu", SYMF_STD_INTRINSIC)
    SYM_ATOMIC = sym_add_flag("__atomic", SYMF_STD_INTRINSIC)
    SYM_RT = sym_add_flag("__rt", SYMF_STD_INTRINSIC)
    SYM_TASK = sym_intern_str("task")
    SYM_SIM = sym_intern_str("sim")
    SYM_NEW = sym_intern_str("new")
    SYM_WITH_CAPACITY = sym_intern_str("with_capacity")
    SYM_ZEROED = sym_intern_str("zeroed")
    SYM_SET_LEN = sym_intern_str("set_len")
    SYM_PARSE = sym_intern_str("parse")
    SYM_PUSH = sym_intern_str("push")
    SYM_POP = sym_intern_str("pop")
    SYM_REMOVE = sym_intern_str("remove")
    SYM_SWAP_REMOVE = sym_intern_str("swap_remove")
    SYM_CLONE = sym_intern_str("clone")
    SYM_GET = sym_intern_str("get")
    SYM_SET = sym_intern_str("set")
    SYM_MOD_STD_STR = sym_intern_str("std.str")
    SYM_MOD_STD_UI = sym_intern_str("std.ui")
    SYM_MOD_STD_HINT = sym_intern_str("std.hint")
    SYM_MOD_STD_WEB = sym_intern_str("std.web")
    SYM_MOD_STD_JSON = sym_intern_str("std.json")
    SYM_MOD_STD_JSON_PURE = sym_intern_str("std.json_pure")
    SYM_MOD_STD_HTTP = sym_intern_str("std.http")
    SYM_MOD_STD_WS = sym_intern_str("std.ws")
    SYM_MOD_STD_SSE = sym_intern_str("std.sse")
    SYM_OUTLET = sym_intern_str("outlet")
    SYM_RENDER_VIEW = sym_intern_str("render_view")
    SYM_NS = sym_intern_str("ns")
    SYM_US = sym_intern_str("us")
    SYM_MS = sym_intern_str("ms")
    SYM_SEC = sym_intern_str("s")
    SYM_DROP = sym_intern_str("__drop")
    SYM_IS_EMPTY = sym_intern_str("is_empty")
    SYM_FREE = sym_intern_str("free")
    SYM_JSONDOC = sym_intern_str("JsonDoc")
    SYM_PURE_JSONDOC = sym_intern_str("PureJsonDoc")
    SYM_RACE = sym_intern_str("race")
    SYM_TASK_ALL = sym_intern_str("all")
    SYM_TIMEOUT = sym_intern_str("timeout")
    SYM_SCOPED_DIR = sym_intern_str("scoped_dir")
    SYM_ON_SSR = sym_intern_str("on_ssr")
    SYM_WS = sym_intern_str("ws")
    SYM_SSE = sym_intern_str("sse")
    SYM_WSCONN = sym_intern_str("WsConn")
    SYM_SSEWRITER = sym_intern_str("SseWriter")
    SYM_FINISH = sym_intern_str("finish")
    SYM_GET_STR = sym_intern_str("get_str")
    SYM_AT_STR = sym_intern_str("at_str")
    SYM_GET_PATH = sym_intern_str("get_path")
    SYM_TO_STR = sym_intern_str("to_str")
    SYM_TO_STR_LOSSY = sym_intern_str("to_str_lossy")
    SYM_SLICE_STR = sym_intern_str("slice_str")
    SYM_SLICE_COPY = sym_intern_str("slice_copy")
    SYM_TRIM = sym_intern_str("trim")
    SYM_JOIN = sym_intern_str("join")
    SYM_SPLIT = sym_intern_str("split")
    SYM_LINES = sym_intern_str("lines")
    SYM_KEYS = sym_intern_str("keys")
    SYM_FIND_ALL = sym_intern_str("find_all")
    SYM_REPLACE_ALL = sym_intern_str("replace_all")
    SYM_GET_OR = sym_intern_str("get_or")
    SYM_GROUP = sym_intern_str("group")
    SYM_CHILD = sym_intern_str("child")
    SYM_FIND_ID = sym_intern_str("find_id")
    SYM_PROP_F64 = sym_intern_str("prop_f64")
    SYM_JSON = sym_intern_str("json")
    SYM_QUERY_I64 = sym_intern_str("query_i64")
    SYM_OK = sym_intern_str("ok")
    SYM_TAG = sym_intern_str("tag")
    SYM_ID = sym_intern_str("id")
    SYM_CLASS = sym_intern_str("class")
    SYM_PROP = sym_intern_str("prop")
    SYM_TO_JSON = sym_intern_str("to_json")
    SYM_TO_HTML = sym_intern_str("to_html")
    SYM_READ_F32_LE = sym_intern_str("read_f32_le")
    SYM_READ_F64_LE = sym_intern_str("read_f64_le")
    SYM_PARSE_F64 = sym_intern_str("parse_f64")
    SYM_PARSE_F64_OR = sym_intern_str("parse_f64_or")
    SYM_GET_F64 = sym_intern_str("get_f64")
    SYM_AT_F64 = sym_intern_str("at_f64")
    SYM_SLICE_EQ = sym_intern_str("slice_eq")
    SYM_SLICE_EQ_STR = sym_intern_str("slice_eq_str")
    SYM_EQ = sym_intern_str("eq")
    SYM_CONTAINS = sym_intern_str("contains")
    SYM_STARTS_WITH = sym_intern_str("starts_with")
    SYM_ENDS_WITH = sym_intern_str("ends_with")
    SYM_HAS_PROP = sym_intern_str("has_prop")
    SYM_IS_VALID = sym_intern_str("is_valid")
    SYM_IS_MATCH = sym_intern_str("is_match")
    SYM_HAS_KEY = sym_intern_str("has_key")
    SYM_HAS = sym_intern_str("has")
    SYM_GET_BOOL = sym_intern_str("get_bool")
    SYM_DETERMINISTIC = sym_intern_str("deterministic")
    SYM_ABORT = sym_intern_str("abort")
    SYM_SYNC = sym_intern_str("sync")
    SYM_CTL = sym_intern_str("ctl")
    SYM_MEMFS = sym_intern_str("MemFs")
    SYM_MEMORY = sym_intern_str("memory")
    SYM_NEVER_UPPER = sym_intern_str("Never")
    SYM_NEXT = sym_intern_str("next")
    SYM_SLICE = sym_intern_str("slice")
    SYM_ADD = sym_intern_str("add")
    SYM_SUB = sym_intern_str("sub")
    SYM_MUL = sym_intern_str("mul")
    SYM_REM = sym_intern_str("rem")
    SYM_NEG = sym_intern_str("neg")
    SYM_BITAND = sym_intern_str("bitand")
    SYM_BITOR = sym_intern_str("bitor")
    SYM_BITXOR = sym_intern_str("bitxor")
    SYM_SHL = sym_intern_str("shl")
    SYM_SHR = sym_intern_str("shr")
    SYM_INDEX = sym_intern_str("index")
    SYM_CMP = sym_intern_str("cmp")
    SYM_FROM = sym_intern_str("from")
    SYM_TRY_FROM = sym_intern_str("try_from")
    SYM_TRUNCATE = sym_intern_str("truncate")
    SYM_SATURATE = sym_intern_str("saturate")
    SYM_BITCAST = sym_intern_str("bitcast")
    SYM_WRAPPING_ADD = sym_intern_str("wrapping_add")
    SYM_WRAPPING_SUB = sym_intern_str("wrapping_sub")
    SYM_WRAPPING_MUL = sym_intern_str("wrapping_mul")
    SYM_SATURATING_ADD = sym_intern_str("saturating_add")
    SYM_SATURATING_SUB = sym_intern_str("saturating_sub")
    SYM_SATURATING_MUL = sym_intern_str("saturating_mul")
    SYM_CHECKED_ADD = sym_intern_str("checked_add")
    SYM_CHECKED_SUB = sym_intern_str("checked_sub")
    SYM_CHECKED_MUL = sym_intern_str("checked_mul")
    SYM_ORDERING = sym_intern_str("Ordering")
    SYM_RESUME = sym_intern_str("resume")
    SYM_RETURN_ARM = sym_intern_str("__return_arm")
    SYM_MULTI_THREAD = sym_intern_str("multi_thread")
    SYM_RACE_OK = sym_intern_str("race_ok")
    SYM_SCOPE = sym_intern_str("scope")

    // Primitive types
    let _ = sym_add_flag("i64", SYMF_PRIM_INT | SYMF_TYPE_TOK)
    let _ = sym_add_flag("i32", SYMF_PRIM_INT | SYMF_TYPE_TOK)
    let _ = sym_add_flag("i16", SYMF_PRIM_INT | SYMF_TYPE_TOK)
    let _ = sym_add_flag("i8", SYMF_PRIM_INT | SYMF_TYPE_TOK)
    let _ = sym_add_flag("u64", SYMF_PRIM_INT | SYMF_TYPE_TOK)
    let _ = sym_add_flag("u32", SYMF_PRIM_INT | SYMF_TYPE_TOK)
    let _ = sym_add_flag("u16", SYMF_PRIM_INT | SYMF_TYPE_TOK)
    let _ = sym_add_flag("u8", SYMF_PRIM_INT | SYMF_TYPE_TOK)
    let _ = sym_add_flag("usize", SYMF_PRIM_INT | SYMF_TYPE_TOK)
    let _ = sym_add_flag("isize", SYMF_PRIM_INT | SYMF_TYPE_TOK)
    let _ = sym_add_flag("char", SYMF_PRIM_INT | SYMF_TYPE_TOK)
    let _ = sym_add_flag("f64", SYMF_PRIM_FLOAT | SYMF_TYPE_TOK)
    let _ = sym_add_flag("f32", SYMF_PRIM_FLOAT | SYMF_TYPE_TOK)
    let _ = sym_add_flag("bool", SYMF_PRIM_BOOL | SYMF_TYPE_TOK)
    let _ = sym_add_flag("str", SYMF_PRIM_STR | SYMF_TYPE_TOK)

    // SIMD types (width, lanes, type_tok)
    SYM_U8X16 = sym_add_simd("u8x16", 16, 16, true)
    SYM_U8X32 = sym_add_simd("u8x32", 32, 32, true)
    SYM_I32X4 = sym_add_simd("i32x4", 16, 4, true)
    SYM_I32X8 = sym_add_simd("i32x8", 32, 8, true)
    SYM_I32X16 = sym_add_simd("i32x16", 64, 16, true)
    let _ = sym_add_simd("i64x2", 16, 2, true)
    let _ = sym_add_simd("i64x4", 32, 4, true)
    SYM_F32X4 = sym_add_simd("f32x4", 16, 4, true)
    SYM_F32X8 = sym_add_simd("f32x8", 32, 8, true)
    SYM_F32X16 = sym_add_simd("f32x16", 64, 16, true)
    let _ = sym_add_simd("f64x2", 16, 2, true)
    let _ = sym_add_simd("f64x4", 32, 4, true)
    let _ = sym_add_simd("m8x16", 0, 0, false)
    let _ = sym_add_simd("m8x32", 0, 0, false)
    let _ = sym_add_simd("m32x4", 0, 0, false)
    let _ = sym_add_simd("m32x8", 0, 0, false)
    let _ = sym_add_simd("m32x16", 0, 0, false)
    let _ = sym_add_simd("m64x2", 0, 0, false)
    let _ = sym_add_simd("m64x4", 0, 0, false)

    // Module-owned stdlib runtime types
    let _ = sym_add_flag("HashMap", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("SecureMap", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("HashSet", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("StrMap", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("Dict", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("Deque", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("BinaryHeap", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("BitSet", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("Html", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("UiNode", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("App", SYMF_MOD_OWNED_RT | SYMF_UI_HANDLE | SYMF_UI_CTOR_SELF)
    let _ = sym_add_flag("Window", SYMF_MOD_OWNED_RT | SYMF_UI_HANDLE)
    let _ = sym_add_flag("Signal", SYMF_MOD_OWNED_RT | SYMF_UI_HANDLE | SYMF_UI_CTOR_SELF)
    let _ = sym_add_flag("StrSignal", SYMF_MOD_OWNED_RT | SYMF_UI_HANDLE | SYMF_UI_CTOR_SELF)
    let _ = sym_add_flag("Router", SYMF_MOD_OWNED_RT | SYMF_UI_HANDLE | SYMF_UI_CTOR_SELF)
    let _ = sym_add_flag("Route", SYMF_MOD_OWNED_RT | SYMF_UI_HANDLE | SYMF_UI_CTOR_SELF)
    let _ = sym_add_flag("RouteCtx", SYMF_MOD_OWNED_RT | SYMF_UI_HANDLE | SYMF_UI_CTOR_SELF)
    let _ = sym_add_flag("UiCanvas", SYMF_MOD_OWNED_RT | SYMF_UI_HANDLE)
    let _ = sym_add_flag("UiEvent", SYMF_MOD_OWNED_RT | SYMF_UI_HANDLE)
    let _ = sym_add_flag("Color", SYMF_MOD_OWNED_RT | SYMF_UI_HANDLE | SYMF_UI_CTOR_SELF)
    let _ = sym_add_flag("Style", SYMF_MOD_OWNED_RT | SYMF_UI_HANDLE | SYMF_UI_CTOR_SELF)
    let _ = sym_add_flag("HttpServer", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("Request", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("Response", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("HttpResp", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("JsonDoc", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("JsonBuilder", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("Regex", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("Rng", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("AtomicI64", SYMF_MOD_OWNED_RT)
    let _ = sym_add_flag("EventLoop", SYMF_MOD_OWNED_RT)

    // Built-in ambient namespaces / prelude symbols
    let _ = sym_add_flag("Vec", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("Bytes", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("StrVec", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("StringBuilder", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("Arena", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("Clock", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("task", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("sim", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("wasm", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("canvas", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("dom", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("mem", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("println", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("print", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("eprintln", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("eprint", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("sizeof", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("alignof", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("self", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("Self", SYMF_BUILTIN_NS)
    let _ = sym_add_flag("_", SYMF_BUILTIN_NS)

    // Mutating methods
    let _ = sym_add_flag("push", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("pop", SYMF_MUTATING_MTH | SYMF_SHRINKING_MTH)
    let _ = sym_add_flag("set", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("clear", SYMF_MUTATING_MTH | SYMF_SHRINKING_MTH)
    let _ = sym_add_flag("insert", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("remove", SYMF_MUTATING_MTH | SYMF_SHRINKING_MTH)
    let _ = sym_add_flag("sort", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("push_str", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("push_byte", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("push_i64", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("push_f64", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("push_bool", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("push_null", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("push_raw", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("push_slice", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("push_u32_le", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("push_u16_le", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("push_u64_le", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("push_bytes", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("push_back", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("push_front", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("pop_back", SYMF_MUTATING_MTH | SYMF_SHRINKING_MTH)
    let _ = sym_add_flag("pop_front", SYMF_MUTATING_MTH | SYMF_SHRINKING_MTH)
    let _ = sym_add_flag("reserve", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("swap", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("reverse", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("raw", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("text", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("open", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("elem", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("link", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("island", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("code_grace", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("route", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("static_dir", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("add", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("store", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("begin_obj", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("end_obj", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("begin_arr", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("end_arr", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("key", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("kv_str", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("kv_i64", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("kv_f64", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("kv_bool", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("kv_null", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("kv_raw", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("flag", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("opt", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("cors", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("logger", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("post", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("put", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("patch", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("delete", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("push_zeroed", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("resize_zeroed", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("set_len", SYMF_MUTATING_MTH | SYMF_SHRINKING_MTH)
    let _ = sym_add_flag("write_u16_le", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("write_u32_le", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("write_u64_le", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("write_f32_le", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("write_f64_le", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("copy_from", SYMF_MUTATING_MTH)
    let _ = sym_add_flag("truncate", SYMF_MUTATING_MTH | SYMF_SHRINKING_MTH)
    let _ = sym_add_flag("swap_remove", SYMF_MUTATING_MTH | SYMF_SHRINKING_MTH)
    let _ = sym_add_flag("resize", SYMF_SHRINKING_MTH)
    let _ = sym_add_flag("drain", SYMF_SHRINKING_MTH)

    // Method return type hints (checker)
    let _ = sym_add_flag("len", SYMF_MTH_RET_INT)
    let _ = sym_add_flag("rfind", SYMF_MTH_RET_INT)
    let _ = sym_add_flag("byte_at", SYMF_MTH_RET_INT)
    let _ = sym_add_flag("parse_i64", SYMF_MTH_RET_INT)
    let _ = sym_add_flag("parse_i64_or", SYMF_MTH_RET_INT)
    let _ = sym_add_flag("get_i64", SYMF_MTH_RET_INT)
    let _ = sym_add_flag("get_path_i64", SYMF_MTH_RET_INT)
    let _ = sym_add_flag("child_count", SYMF_MTH_RET_INT)
    let _ = sym_add_flag("diff_count", SYMF_MTH_RET_INT)
    let _ = sym_add_flag("serve", SYMF_MTH_RET_INT)
    let _ = sym_add_flag("start_server_bg", SYMF_MTH_RET_INT)

    let _ = sym_add_flag("is_empty", SYMF_MTH_RET_BOOL)
    let _ = sym_add_flag("contains", SYMF_MTH_RET_BOOL)
    let _ = sym_add_flag("starts_with", SYMF_MTH_RET_BOOL)
    let _ = sym_add_flag("ends_with", SYMF_MTH_RET_BOOL)
    let _ = sym_add_flag("is_valid", SYMF_MTH_RET_BOOL)
    let _ = sym_add_flag("is_match", SYMF_MTH_RET_BOOL)
    let _ = sym_add_flag("has_key", SYMF_MTH_RET_BOOL)
    let _ = sym_add_flag("has", SYMF_MTH_RET_BOOL)
    let _ = sym_add_flag("ok", SYMF_MTH_RET_BOOL)
    let _ = sym_add_flag("get_bool", SYMF_MTH_RET_BOOL)
    let _ = sym_add_flag("at_bool", SYMF_MTH_RET_BOOL)
    let _ = sym_add_flag("has_prop", SYMF_MTH_RET_BOOL)
    let _ = sym_add_flag("matches", SYMF_MTH_RET_BOOL)
    let _ = sym_add_flag("can_back", SYMF_MTH_RET_BOOL)
    let _ = sym_add_flag("can_forward", SYMF_MTH_RET_BOOL)
    let _ = sym_add_flag("is_ssr", SYMF_MTH_RET_BOOL)
    let _ = sym_add_flag("has_ssr_data", SYMF_MTH_RET_BOOL)

    let _ = sym_add_flag("trim", SYMF_MTH_RET_STR | SYMF_STR_OWNED_MTH)
    let _ = sym_add_flag("trim_start", SYMF_STR_OWNED_MTH)
    let _ = sym_add_flag("trim_end", SYMF_STR_OWNED_MTH)
    let _ = sym_add_flag("to_lower", SYMF_MTH_RET_STR | SYMF_STR_OWNED_MTH)
    let _ = sym_add_flag("to_upper", SYMF_MTH_RET_STR | SYMF_STR_OWNED_MTH)
    let _ = sym_add_flag("replace", SYMF_MTH_RET_STR | SYMF_STR_OWNED_MTH)
    let _ = sym_add_flag("replace_all", SYMF_STR_OWNED_MTH)
    let _ = sym_add_flag("slice", SYMF_MTH_RET_STR | SYMF_STR_OWNED_MTH)
    let _ = sym_add_flag("strip_prefix", SYMF_MTH_RET_STR | SYMF_STR_OWNED_MTH)
    let _ = sym_add_flag("strip_suffix", SYMF_MTH_RET_STR | SYMF_STR_OWNED_MTH)
    let _ = sym_add_flag("repeat", SYMF_MTH_RET_STR | SYMF_STR_OWNED_MTH)
    let _ = sym_add_flag("finish", SYMF_MTH_RET_STR)
    let _ = sym_add_flag("join", SYMF_MTH_RET_STR)
    let _ = sym_add_flag("get_str", SYMF_MTH_RET_STR)
    let _ = sym_add_flag("get_path", SYMF_MTH_RET_STR)
    let _ = sym_add_flag("to_str", SYMF_MTH_RET_STR)
    let _ = sym_add_flag("to_str_lossy", SYMF_MTH_RET_STR)
    let _ = sym_add_flag("body", SYMF_MTH_RET_STR)
    let _ = sym_add_flag("param", SYMF_MTH_RET_STR)
    let _ = sym_add_flag("get_ssr_data", SYMF_MTH_RET_STR)

    let _ = sym_add_flag("parse_f64", SYMF_MTH_RET_FLOAT)
    let _ = sym_add_flag("parse_f64_or", SYMF_MTH_RET_FLOAT)
    let _ = sym_add_flag("read_f32_le", SYMF_MTH_RET_FLOAT)
    let _ = sym_add_flag("read_f64_le", SYMF_MTH_RET_FLOAT)
    let _ = sym_add_flag("get_f64", SYMF_MTH_RET_FLOAT)
    let _ = sym_add_flag("at_f64", SYMF_MTH_RET_FLOAT)

    let _ = sym_add_flag("splat", SYMF_SIMD_LOAD_MTH)
    let _ = sym_add_flag("zero", SYMF_SIMD_LOAD_MTH)
    let _ = sym_add_flag("load", SYMF_SIMD_LOAD_MTH)
    let _ = sym_add_flag("load_vec", SYMF_SIMD_LOAD_MTH)
    let _ = sym_add_flag("load_str", SYMF_SIMD_LOAD_MTH)
    let _ = sym_add_flag("load_i8", SYMF_SIMD_LOAD_MTH)
    let _ = sym_add_flag("load_u8", SYMF_SIMD_LOAD_MTH)
    let _ = sym_add_flag("load_i16", SYMF_SIMD_LOAD_MTH)
    let _ = sym_add_flag("load_u16", SYMF_SIMD_LOAD_MTH)
    let _ = sym_add_flag("pack_i32x8", SYMF_SIMD_LOAD_MTH)

    g_sym_inited = 1
}

pub fn ast_lit_put(s: str) -> i64 {
    if str.len(s) == 0 { return 0 }
    let idx = g_lit_pool.len()
    g_lit_pool.push(s)
    0 - idx - 1
}

pub fn ast_lit_pool_append(lits: StrVec) -> i64 {
    let base = g_lit_pool.len()
    let n = lits.len()
    var i: i64 = 0
    while i < n {
        g_lit_pool.push(lits.get(i))
        i += 1
    }
    base
}

pub fn ast_blit_put(b: Bytes) -> i64 {
    let id = g_blit_off.len()
    g_blit_off.push(g_blit_data.len())
    g_blit_len.push(b.len())
    if b.len() > 0 { g_blit_data.push_bytes(b) }
    id
}

pub fn ast_blit_append(data: Bytes, offs: Vec[i64], lens: Vec[i64]) -> i64 {
    let base = g_blit_off.len()
    let n = offs.len()
    if n == 0 { return base }
    let data_base = g_blit_data.len()
    if data.len() > 0 { g_blit_data.push_bytes(data) }
    var i: i64 = 0
    while i < n {
        g_blit_off.push(data_base + offs[i])
        g_blit_len.push(lens[i])
        i += 1
    }
    base
}

pub fn ast_blit_bytes(id: i64) -> Bytes {
    if id < 0 || id >= g_blit_off.len() { return Bytes.new() }
    let ln: i64 = g_blit_len[id]
    if ln <= 0 { return Bytes.new() }
    g_blit_data.slice_copy(g_blit_off[id], ln)
}

pub fn ast_blit_len(id: i64) -> i64 {
    if id < 0 || id >= g_blit_len.len() { return 0 }
    g_blit_len[id]
}

pub fn ast_sym_or_lit(s: i64) -> str {
    if s == 0 { return "" }
    if s > 0 { return g_sym_str.get(s) }
    g_lit_pool.get(0 - s - 1)
}

pub fn ast_str0(id: i64) -> str {
    let s: i64 = g_n_sym0[id]
    if s == 0 { return "" }
    if s > 0 { return g_sym_str.get(s) }
    g_lit_pool.get(0 - s - 1)
}

pub fn ast_str1(id: i64) -> str {
    let s: i64 = g_n_sym1[id]
    if s == 0 { return "" }
    if s > 0 { return g_sym_str.get(s) }
    g_lit_pool.get(0 - s - 1)
}

pub fn ast_set_sym0(id: i64, sym: i64) {
    g_n_sym0[id] = sym
    if g_ast_strs_ready != 0 { g_n_s0.set(id, ast_str0(id)) }
}

pub fn ast_set_sym1(id: i64, sym: i64) {
    g_n_sym1[id] = sym
    if g_ast_strs_ready != 0 { g_n_s1.set(id, ast_str1(id)) }
}

pub fn ast_set_lit0(id: i64, s: str) {
    g_n_sym0[id] = ast_lit_put(s)
    if g_ast_strs_ready != 0 { g_n_s0.set(id, s) }
}

pub fn ast_begin_lazy() {
    g_ast_lazy_strs = 1
    g_ast_strs_ready = 0
}

pub fn ast_ensure_strs() {
    if g_ast_strs_ready != 0 { return }
    let n = g_n_kind.len()
    var i: i64 = g_n_s0.len()
    while i < n {
        g_n_s0.push(ast_str0(i))
        g_n_s1.push(ast_str1(i))
        i += 1
    }
    g_ast_strs_ready = 1
}

pub fn ast_init() {
    sym_init()
    g_ast_lazy_strs = 0
    g_ast_strs_ready = 1
    g_ast_become_cnt = 0
    if g_ast_inited == 1 {
        g_ast_tail_fns.clear()
        g_n_kind.clear()
        g_n_start.clear()
        g_n_end.clear()
        g_n_i0.clear()
        g_n_i1.clear()
        g_n_i2.clear()
        g_n_i3.clear()
        g_n_cstart.clear()
        g_n_clen.clear()
        g_n_s0.clear()
        g_n_s1.clear()
        g_n_sym0.clear()
        g_n_sym1.clear()
        g_n_mod.clear()
        g_ch.clear()
        g_kid_stk.clear()
        g_lit_pool.clear()
        g_blit_data.clear()
        g_blit_off.clear()
        g_blit_len.clear()
        g_cur_parse_mod = 0
        g_mod_count = 0
        g_mod_key.clear()
        g_mod_prefix.clear()
        g_mod_fpath.clear()
        g_mod_src_hash.clear()
        g_mod_abi_hash.clear()
        g_mod_from_gmeta.clear()
        g_mod_deps_str.clear()
        g_mod_incs_str.clear()
        g_mod_root.clear()
        g_mod_key_sym.clear()
        g_mod_is_std.clear()
        g_mod_is_rt.clear()
        g_mod_origin.clear()
        g_mod_dep_chain.clear()
        g_mod_intrinsics.clear()
        g_mod_pfx_empty.clear()
        g_mod_by_key.clear()
        g_mod_by_realpath.clear()
        g_mod_by_prefix.clear()
        g_mod_sym_node.clear()
        g_mod_sym_pub.clear()
        g_mod_alias_target.clear()
        g_mod_imp_mod.clear()
        g_mod_imp_orig_idx.clear()
        g_mod_imp_orig_str.clear()
        g_mod_var_enum.clear()
        g_mod_sym_i.clear()
        g_mod_alias_i.clear()
        g_mod_imp_i.clear()
        g_mod_alias_cur.clear()
        g_mod_alias_tgt.clear()
        g_mod_imp_cur.clear()
        g_mod_imp_src.clear()
        g_mod_imp_sym.clear()
        g_mod_var_i.clear()
        g_mod_mangle_i.clear()
        g_gmeta_fn_ret_lk.clear()
        g_gmeta_fn_tailcc.clear()
        g_gmeta_fn_throws.clear()
        g_gmeta_fn_ret_stype.clear()
        g_gmeta_fn_ret_tkinds.clear()
        g_gmeta_fn_ret_velem.clear()
        g_gmeta_fn_param_lks.clear()
        g_gmeta_struct_fstype.clear()
        g_gmeta_struct_flk.clear()
        g_gmeta_struct_fvelem.clear()
        g_gmeta_struct_foff.clear()
        g_gmeta_struct_ftag.clear()
        g_gmeta_struct_size.clear()
        g_gmeta_struct_align.clear()
        g_gmeta_static_lk.clear()
        g_gmeta_static_stype.clear()
        g_gmeta_static_velem.clear()
        g_gmeta_fn_ret_ty.clear()
        g_gmeta_fn_param_tys.clear()
        g_gmeta_str_pool.clear()
        g_res_mod = -1
        g_res_name = ""
        g_res_sym = 0
        g_res_pub = 0
        g_diag_sev.clear()
        g_diag_st.clear()
        g_diag_en.clear()
        g_diag_code.clear()
        g_diag_msg.clear()
        g_diag_help.clear()
        g_diag_file.clear()
        g_diag_warn_spans.clear()
        g_src_base.clear()
        g_src_end.clear()
        g_src_path.clear()
        g_src_text.clear()
        g_src_slab.clear()
        g_src_slab_off.clear()
        g_src_slab_len.clear()
        g_src_line_base.clear()
        g_src_line_count.clear()
        g_line_offsets.clear()
        g_proved_bounds.clear()
        g_proved_div0.clear()
        g_proved_preconds = 0
        g_proved_refines = 0
        g_req_unproved_fns.clear()
        g_req_called_fns.clear()
        g_ens_proved_fns.clear()
        g_refine_unproved.clear()
        g_refine_checked.clear()
        g_chk_f64_vecs.clear()
        g_chk_vec_elems.clear()
        g_chk_view_copy.clear()
        g_chk_closures.clear()
        g_chk_no_drop.clear()
        g_chk_ran = 0
        g_ast_has_clone = 0
        g_clone_runs = 0
        g_mono_inst.clear()
        g_enum_clone.clear()
        if g_ast_has_derive != 0 {
            g_derive_map.clear()
            g_derive_len.clear()
            g_derive_syms.clear()
            g_derive_st.clear()
            g_derive_en.clear()
        }
        g_ast_has_derive = 0
        g_ast_has_derive_json = 0
        g_ast_has_comptime_for = 0
        g_ast_has_checked_conv = 0
        g_ast_has_err_union = 0
        g_ast_has_tag_lit = 0
        g_ast_has_deprecated = 0
        g_deprecated_map.clear()
        g_deprecated_reason.clear()
        g_deprecated_name.clear()
        g_deprecated_st.clear()
        g_deprecated_en.clear()
        g_ast_eff_params.clear()
        g_ast_origin_params.clear()
        g_ast_for_take.clear()
        g_ast_fn_ty_eff.clear()
        g_fn_budget_steps.clear()
        g_fn_budget_allocs.clear()
        g_tag_literal_fns.clear()
        g_gp_map.clear()
        g_gp_name.clear()
        g_gp_bstart.clear()
        g_gp_blen.clear()
        g_gp_bounds.clear()
        g_targ_map.clear()
        g_targ_nodes.clear()
        g_impl_target_ty.clear()
        g_impl_trait_ty.clear()
        g_dyn_ty_set.clear()
        g_ast_ty_prov.clear()
        g_ast_has_trait = 0
        g_ast_has_generic = 0
        return
    }
    g_n_kind   = Vec.new()
    g_n_start  = Vec.new()
    g_n_end    = Vec.new()
    g_n_i0     = Vec.new()
    g_n_i1     = Vec.new()
    g_n_i2     = Vec.new()
    g_n_i3     = Vec.new()
    g_n_cstart = Vec.new()
    g_n_clen   = Vec.new()
    g_n_s0     = StrVec.with_capacity(64)
    g_n_s1     = StrVec.with_capacity(64)
    g_n_sym0   = Vec.new()
    g_n_sym1   = Vec.new()
    g_n_mod    = Vec.new()
    g_ch       = Vec.new()
    g_kid_stk  = Vec.with_capacity(1024)
    g_lit_pool = StrVec.with_capacity(1024)
    g_blit_data = Bytes.with_capacity(64)
    g_blit_off = Vec.with_capacity(16)
    g_blit_len = Vec.with_capacity(16)
    g_cur_parse_mod = 0

    g_mod_count           = 0
    g_mod_key             = StrVec.with_capacity(32)
    g_mod_prefix          = StrVec.with_capacity(32)
    g_mod_fpath           = StrVec.with_capacity(32)
    g_mod_src_hash        = StrVec.with_capacity(32)
    g_mod_abi_hash        = StrVec.with_capacity(32)
    g_mod_from_gmeta      = Vec.with_capacity(32)
    g_mod_deps_str        = StrVec.with_capacity(32)
    g_mod_incs_str        = StrVec.with_capacity(32)
    g_mod_root            = Vec.with_capacity(32)
    g_mod_key_sym         = Vec.with_capacity(32)
    g_mod_is_std          = Vec.with_capacity(32)
    g_mod_is_rt           = Vec.with_capacity(32)
    g_mod_origin          = Vec.with_capacity(32)
    g_mod_dep_chain       = StrVec.with_capacity(32)
    g_mod_intrinsics      = Vec.with_capacity(32)
    g_mod_pfx_empty       = Vec.with_capacity(32)
    g_mod_by_key          = StrMap.with_capacity(32)
    g_mod_by_realpath     = StrMap.with_capacity(32)
    g_mod_by_prefix       = StrMap.with_capacity(32)
    g_mod_sym_node        = StrMap.with_capacity(4)
    g_mod_sym_pub         = StrMap.with_capacity(4)
    g_mod_alias_target    = StrMap.with_capacity(4)
    g_mod_imp_mod         = StrMap.with_capacity(4)
    g_mod_imp_orig_idx    = StrMap.with_capacity(4)
    g_mod_imp_orig_str    = StrVec.with_capacity(4)
    g_mod_var_enum        = StrMap.with_capacity(4)
    g_mod_sym_i           = HashMap.with_capacity(2048)
    g_mod_alias_i         = HashMap.with_capacity(256)
    g_mod_imp_i           = HashMap.with_capacity(2048)
    g_mod_alias_cur       = Vec.with_capacity(128)
    g_mod_alias_tgt       = Vec.with_capacity(128)
    g_mod_imp_cur         = Vec.with_capacity(512)
    g_mod_imp_src         = Vec.with_capacity(512)
    g_mod_imp_sym         = Vec.with_capacity(512)
    g_mod_var_i           = HashMap.with_capacity(256)
    g_mod_mangle_i        = HashMap.with_capacity(2048)
    g_ast_tail_fns        = HashMap.with_capacity(16)
    g_gmeta_fn_ret_lk     = StrMap.with_capacity(4)
    g_gmeta_fn_tailcc     = StrMap.with_capacity(4)
    g_gmeta_fn_throws     = StrMap.with_capacity(4)
    g_gmeta_fn_ret_stype  = StrMap.with_capacity(4)
    g_gmeta_fn_ret_tkinds = StrMap.with_capacity(4)
    g_gmeta_fn_ret_velem  = StrMap.with_capacity(4)
    g_gmeta_fn_param_lks  = StrMap.with_capacity(4)
    g_gmeta_struct_fstype = StrMap.with_capacity(4)
    g_gmeta_struct_flk    = StrMap.with_capacity(4)
    g_gmeta_struct_fvelem = StrMap.with_capacity(4)
    g_gmeta_struct_foff   = StrMap.with_capacity(4)
    g_gmeta_struct_ftag   = StrMap.with_capacity(4)
    g_gmeta_struct_size   = StrMap.with_capacity(4)
    g_gmeta_struct_align  = StrMap.with_capacity(4)
    g_gmeta_static_lk     = StrMap.with_capacity(4)
    g_gmeta_static_stype  = StrMap.with_capacity(4)
    g_gmeta_static_velem  = StrMap.with_capacity(4)
    g_gmeta_fn_ret_ty     = StrMap.with_capacity(4)
    g_gmeta_fn_param_tys  = StrMap.with_capacity(4)
    g_gmeta_str_pool      = StrVec.with_capacity(4)
    g_res_mod          = -1
    g_res_name         = ""
    g_res_sym          = 0
    g_res_pub          = 0

    g_diag_sev  = Vec.with_capacity(64)
    g_diag_st   = Vec.with_capacity(64)
    g_diag_en   = Vec.with_capacity(64)
    g_diag_code = StrVec.with_capacity(64)
    g_diag_msg  = StrVec.with_capacity(64)
    g_diag_help = StrVec.with_capacity(64)
    g_diag_file = StrVec.with_capacity(64)
    g_diag_warn_spans = HashSet.with_capacity(64)

    g_src_base  = Vec.with_capacity(32)
    g_src_end   = Vec.with_capacity(32)
    g_src_path  = StrVec.with_capacity(32)
    g_src_text  = StrVec.with_capacity(32)
    g_src_slab  = Bytes.new()
    g_src_slab_off = Vec.with_capacity(32)
    g_src_slab_len = Vec.with_capacity(32)
    g_src_line_base = Vec.with_capacity(32)
    g_src_line_count = Vec.with_capacity(32)
    g_line_offsets = Vec.new()

    g_proved_bounds = HashSet.with_capacity(256)
    g_proved_div0   = HashSet.with_capacity(64)
    g_proved_preconds = 0
    g_proved_refines  = 0
    g_req_unproved_fns = HashSet.with_capacity(8)
    g_req_called_fns   = HashSet.with_capacity(8)
    g_ens_proved_fns = HashSet.with_capacity(8)
    g_refine_unproved  = HashSet.with_capacity(8)
    g_refine_checked   = HashSet.with_capacity(8)
    g_chk_f64_vecs     = HashSet.with_capacity(8)
    g_chk_vec_elems    = HashMap.with_capacity(8)
    g_chk_view_copy    = HashSet.with_capacity(8)
    g_chk_closures     = HashMap.with_capacity(8)
    g_chk_no_drop      = HashSet.with_capacity(8)
    g_chk_ran          = 0
    g_mono_inst        = HashSet.with_capacity(64)
    g_enum_clone       = HashMap.with_capacity(8)
    g_ast_has_derive       = 0
    g_ast_has_derive_json  = 0
    g_ast_has_comptime_for = 0
    g_ast_has_checked_conv = 0
    g_ast_has_err_union    = 0
    g_ast_has_tag_lit      = 0
    g_ast_has_deprecated   = 0
    g_deprecated_map       = HashMap.with_capacity(4)
    g_deprecated_reason    = StrVec.with_capacity(4)
    g_deprecated_name      = StrVec.with_capacity(4)
    g_deprecated_st        = Vec.with_capacity(4)
    g_deprecated_en        = Vec.with_capacity(4)
    g_ast_eff_params       = HashSet.with_capacity(8)
    g_ast_origin_params    = HashSet.with_capacity(8)
    g_ast_for_take         = HashSet.with_capacity(8)
    g_ast_fn_ty_eff        = HashMap.with_capacity(8)
    g_fn_budget_steps      = HashMap.with_capacity(8)
    g_fn_budget_allocs     = HashMap.with_capacity(8)
    g_tag_literal_fns      = StrMap.with_capacity(8)
    g_derive_map       = HashMap.with_capacity(4)
    g_derive_len       = HashMap.with_capacity(4)
    g_derive_syms      = Vec.with_capacity(4)
    g_derive_st        = Vec.with_capacity(4)
    g_derive_en        = Vec.with_capacity(4)
    g_gp_map           = HashMap.with_capacity(8)
    g_gp_name          = Vec.with_capacity(16)
    g_gp_bstart        = Vec.with_capacity(16)
    g_gp_blen          = Vec.with_capacity(16)
    g_gp_bounds        = Vec.with_capacity(16)
    g_targ_map         = HashMap.with_capacity(8)
    g_targ_nodes       = Vec.with_capacity(16)
    g_impl_target_ty   = HashMap.with_capacity(8)
    g_impl_trait_ty    = HashMap.with_capacity(8)
    g_dyn_ty_set       = HashSet.with_capacity(8)
    g_ast_ty_prov      = HashMap.with_capacity(8)
    g_ast_has_trait    = 0
    g_ast_has_generic  = 0
    g_ast_inited = 1
}

pub fn ast_set_ty_prov(ty: i64, prov_sym: i64) {
    if ty < 0 || prov_sym <= 0 { return }
    if g_n_kind[ty] == NK_TY_REF {
        g_n_sym0[ty] = prov_sym
    } else {
        g_ast_ty_prov.insert(ty, prov_sym)
    }
}

pub fn ast_ty_prov_sym(ty: i64) -> i64 {
    if ty < 0 { return 0 }
    if g_n_kind[ty] == NK_TY_REF && g_n_sym0[ty] > 0 { return g_n_sym0[ty] }
    if g_ast_ty_prov.len() == 0 { return 0 }
    g_ast_ty_prov.get_or(ty, 0)
}

pub fn ast_copy_ty_prov(src: i64, dst: i64) {
    if src < 0 || dst < 0 || g_ast_ty_prov.len() == 0 { return }
    let p = g_ast_ty_prov.get_or(src, 0)
    if p > 0 { g_ast_ty_prov.insert(dst, p) }
}

pub fn ast_attach_derives(node_id: i64, start_idx: i64, count: i64) {
    if count <= 0 || node_id < 0 { return }
    g_derive_map.insert(node_id, start_idx)
    g_derive_len.insert(node_id, count)
    g_ast_has_derive = 1
}

pub fn ast_mark_deprecated(node_id: i64, reason: str, st: i64, en: i64) {
    ast_mark_deprecated_named(node_id, reason, st, en, "")
}

pub fn ast_mark_deprecated_named(node_id: i64, reason: str, st: i64, en: i64, orig_name: str) {
    if node_id < 0 || g_deprecated_map.contains(node_id) { return }
    let idx = g_deprecated_st.len()
    g_deprecated_map.insert(node_id, idx)
    g_deprecated_reason.push(reason)
    g_deprecated_name.push(orig_name)
    g_deprecated_st.push(st)
    g_deprecated_en.push(en)
    g_ast_has_deprecated = 1
}

pub fn ast_propagate_deprecated(src_id: i64, dst_id: i64) {
    if src_id < 0 || dst_id < 0 || !ast_is_deprecated(src_id) { return }
    let idx = g_deprecated_map.get_or(src_id, -1)
    if idx < 0 { return }
    var orig = g_deprecated_name.get(idx)
    if str.len(orig) == 0 && g_n_sym0[src_id] > 0 {
        orig = sym_str(g_n_sym0[src_id])
    }
    ast_mark_deprecated_named(dst_id, g_deprecated_reason.get(idx), g_deprecated_st[idx], g_deprecated_en[idx], orig)
}

pub fn ast_is_deprecated(node_id: i64) -> bool {
    node_id >= 0 && g_ast_has_deprecated != 0 && g_deprecated_map.contains(node_id)
}

pub fn ast_deprecated_reason(node_id: i64) -> str {
    if !ast_is_deprecated(node_id) { return "" }
    g_deprecated_reason.get(g_deprecated_map.get_or(node_id, 0))
}

pub fn ast_deprecated_name(node_id: i64) -> str {
    if !ast_is_deprecated(node_id) { return "" }
    g_deprecated_name.get(g_deprecated_map.get_or(node_id, 0))
}

pub fn ast_parallel_grow(total_nodes: i64, total_ch: i64) -> i64 {
    let was_strs_ready = g_ast_strs_ready
    g_ast_strs_ready = 0
    let old_n = g_n_kind.len()
    if total_nodes > old_n {
        let cur_cap = g_n_kind.cap()
        if total_nodes > cur_cap {
            // Exact fit + small headroom for Wave 1 (avoids rounding 1.2M -> 2.1M = 90 MiB waste!);
            // geometric doubling only if a rare Wave 2 expands further.
            var new_cap = if old_n == 0 { total_nodes + 1024 } else {
                var nc = if cur_cap > 0 { cur_cap } else { 32768 }
                while nc < total_nodes { nc = nc * 2 }
                nc
            }
            if new_cap < total_nodes { new_cap = total_nodes }
            let extra = new_cap - old_n
            g_n_kind.reserve(extra)
            g_n_start.reserve(extra)
            g_n_end.reserve(extra)
            g_n_i0.reserve(extra)
            g_n_i1.reserve(extra)
            g_n_i2.reserve(extra)
            g_n_i3.reserve(extra)
            g_n_cstart.reserve(extra)
            g_n_clen.reserve(extra)
            g_n_sym0.reserve(extra)
            g_n_sym1.reserve(extra)
            g_n_mod.reserve(extra)
        }
        g_n_kind.set_len(total_nodes)
        g_n_start.set_len(total_nodes)
        g_n_end.set_len(total_nodes)
        g_n_i0.set_len(total_nodes)
        g_n_i1.set_len(total_nodes)
        g_n_i2.set_len(total_nodes)
        g_n_i3.set_len(total_nodes)
        g_n_cstart.set_len(total_nodes)
        g_n_clen.set_len(total_nodes)
        g_n_sym0.set_len(total_nodes)
        g_n_sym1.set_len(total_nodes)
        g_n_mod.set_len(total_nodes)
    }
    let old_c = g_ch.len()
    if total_ch > old_c {
        let cur_ccap = g_ch.cap()
        if total_ch > cur_ccap {
            var new_ccap = if old_c == 0 { total_ch + 1024 } else {
                var nc = if cur_ccap > 0 { cur_ccap } else { 32768 }
                while nc < total_ch { nc = nc * 2 }
                nc
            }
            if new_ccap < total_ch { new_ccap = total_ch }
            g_ch.reserve(new_ccap - old_c)
        }
        g_ch.set_len(total_ch)
    }
    was_strs_ready
}

pub fn ast_reserve(need: i64) {
    if need <= g_n_kind.cap() { return }
    var ncap = g_n_kind.cap()
    if ncap < 32768 { ncap = 32768 }
    while ncap < need { ncap = ncap * 2 }
    g_n_kind.reserve(ncap)
    g_n_start.reserve(ncap)
    g_n_end.reserve(ncap)
    g_n_i0.reserve(ncap)
    g_n_i1.reserve(ncap)
    g_n_i2.reserve(ncap)
    g_n_i3.reserve(ncap)
    g_n_cstart.reserve(ncap)
    g_n_clen.reserve(ncap)
    g_n_sym0.reserve(ncap)
    g_n_sym1.reserve(ncap)
    g_n_mod.reserve(ncap)
    g_ch.reserve(ncap * 2)
}

pub fn ast_new_sym(kind: i64, start: i64, end_pos: i64, i0: i64, i1: i64, i2: i64, i3: i64, sym0: i64, sym1: i64) -> i64 {
    let id = g_n_kind.len()
    g_n_kind.push(kind)
    g_n_start.push(start)
    g_n_end.push(end_pos)
    g_n_i0.push(i0)
    g_n_i1.push(i1)
    g_n_i2.push(i2)
    g_n_i3.push(i3)
    g_n_cstart.push(0)
    g_n_clen.push(0)
    g_n_sym0.push(sym0)
    g_n_sym1.push(sym1)
    if g_ast_strs_ready != 0 {
        g_n_s0.push(if sym0 == 0 { "" } else if sym0 > 0 { g_sym_str.get(sym0) } else { g_lit_pool.get(0 - sym0 - 1) })
        g_n_s1.push(if sym1 == 0 { "" } else if sym1 > 0 { g_sym_str.get(sym1) } else { g_lit_pool.get(0 - sym1 - 1) })
    }
    g_n_mod.push(g_cur_parse_mod)
    id
}

pub fn ast_new(kind: i64, start: i64, end_pos: i64, i0: i64, i1: i64, i2: i64, i3: i64, s0: str, s1: str) -> i64 {
    let is_lit = kind == NK_LIT_STR || kind == NK_LIT_BSTR || kind == NK_LIT_CSTR ||
        kind == NK_LIT_TAGSTR || kind == NK_LIT_FLOAT || kind == NK_TEST
    let sym0 = if is_lit { ast_lit_put(s0) } else { sym_intern_str(s0) }
    let sym1 = sym_intern_str(s1)
    let id = g_n_kind.len()
    g_n_kind.push(kind)
    g_n_start.push(start)
    g_n_end.push(end_pos)
    g_n_i0.push(i0)
    g_n_i1.push(i1)
    g_n_i2.push(i2)
    g_n_i3.push(i3)
    g_n_cstart.push(0)
    g_n_clen.push(0)
    g_n_sym0.push(sym0)
    g_n_sym1.push(sym1)
    if g_ast_strs_ready != 0 {
        g_n_s0.push(s0)
        g_n_s1.push(s1)
    }
    g_n_mod.push(g_cur_parse_mod)
    id
}

pub fn ast_commit_kids(id: i64, mark: i64) {
    let end_k = g_kid_stk.len()
    let n = end_k - mark
    if n <= 0 {
        g_n_cstart[id] = 0
        g_n_clen[id] = 0
        return
    }
    let st = g_ch.len()
    g_n_cstart[id] = st
    g_n_clen[id] = n
    var i: i64 = mark
    while i < end_k {
        g_ch.push(g_kid_stk[i])
        i += 1
    }
    g_kid_stk.set_len(mark)
}

pub fn mod_key_of(mid: i64, name: str) -> str {
    var sb = StringBuilder.with_capacity(str.len(name) + 12)
    sb.push_i64(mid)
    sb.push_byte(58)
    sb.push_str(name)
    sb.finish()
}

pub fn mod_sym_prefix(key: str) -> str {
    if str.eq(key, "main") { return "" }
    let n = str.len(key)
    var sb = StringBuilder.with_capacity(n + 8)
    sb.push_str("gm_")
    var i: i64 = 0
    while i < n {
        let b = str.byte_at(key, i)
        if b == 46 { sb.push_byte(95) }             // '.' -> '_'
        else if b == 95 { sb.push_str("_u") }       // '_' -> '_u' (injective!)
        else if b == 45 { sb.push_str("_d") }       // '-' -> '_d'
        else if b == 47 { sb.push_str("_s") }       // '/' -> '_s'
        else { sb.push_byte(b) }
        i += 1
    }
    sb.finish()
}

pub fn mod_mangle_sym_ro(mid: i64, name_sym: i64) -> i64 {
    if mid <= 0 || g_mod_pfx_empty[mid] != 0 { return name_sym }
    let k = (mid << 32) | (name_sym & 0xFFFFFFFF)
    g_mod_mangle_i.get_or(k, 0)
}

pub fn mod_mangle_sym(mid: i64, name_sym: i64) -> i64 {
    if mid <= 0 || g_mod_pfx_empty[mid] != 0 { return name_sym }
    let k = (mid << 32) | (name_sym & 0xFFFFFFFF)
    let ex = g_mod_mangle_i.get_or(k, -1)
    if ex >= 0 { return ex }
    let pfx = g_mod_prefix.get(mid)
    let nm = sym_str(name_sym)
    var sb = StringBuilder.with_capacity(str.len(pfx) + str.len(nm) + 2)
    sb.push_str(pfx)
    sb.push_str("__")
    sb.push_str(nm)
    let res = sym_intern_str(sb.finish())
    g_mod_mangle_i.insert(k, res)
    res
}

pub fn mod_mangle(mid: i64, name: str) -> str {
    if mid <= 0 || g_mod_pfx_empty[mid] != 0 { return str.concat("", name) }
    sym_str(mod_mangle_sym(mid, sym_intern_str(name)))
}

pub fn gmeta_pool_put(s: str) -> i64 {
    let idx = g_gmeta_str_pool.len()
    g_gmeta_str_pool.push(s)
    idx
}

pub fn gmeta_pool_get(map: StrMap, key: str) -> str {
    let idx = map.get_or(key, -1)
    if idx < 0 { return "" }
    g_gmeta_str_pool.get(idx)
}

pub fn mod_item_is_pub(id: i64) -> i64 {
    let k: i64 = g_n_kind[id]
    if k == NK_FN {
        if (g_n_i0[id] & FN_PUB) != 0 { return 1 }
        return 0
    }
    if k == NK_STRUCT || k == NK_ENUM || k == NK_EFFECT || k == NK_TRAIT || k == NK_HANDLER {
        if (g_n_i0[id] & 1) != 0 { return 1 }
        return 0
    }
    if k == NK_TYPE_ALIAS {
        if g_n_i1[id] != 0 { return 1 }
        return 0
    }
    if k == NK_CONST {
        if g_n_i2[id] != 0 { return 1 }
        return 0
    }
    if k == NK_STATIC {
        if g_n_i3[id] != 0 { return 1 }
        return 0
    }
    0
}

pub fn mod_register_module(key: str) -> i64 {
    if g_mod_by_key.contains(key) {
        return g_mod_by_key.get_or(key, 0)
    }
    let id = g_mod_count
    g_mod_count += 1
    let pfx = mod_sym_prefix(key)
    g_mod_key.push(key)
    g_mod_prefix.push(pfx)
    g_mod_fpath.push("")
    g_mod_src_hash.push("")
    g_mod_abi_hash.push("")
    g_mod_from_gmeta.push(0)
    g_mod_deps_str.push("")
    g_mod_incs_str.push("")
    g_mod_root.push(-1)
    g_mod_key_sym.push(sym_intern_str(key))
    g_mod_is_std.push(if str.starts_with(key, "std.") { 1 } else { 0 })
    g_mod_is_rt.push(if str.starts_with(key, "std.rt_") && !str.starts_with(key, "std.rt_sqlite_") { 1 } else { 0 }) // the SQLite files only use safe code
    g_mod_origin.push(MOD_ORIGIN_ROOT)
    g_mod_dep_chain.push("")
    g_mod_intrinsics.push(0)
    g_mod_pfx_empty.push(if str.len(pfx) == 0 { 1 } else { 0 })
    g_mod_by_key.insert(key, id)
    if str.len(pfx) > 0 {
        g_mod_by_prefix.insert(pfx, id)
    }
    id
}

pub fn mod_alloc_unique_key(base: str) -> str {
    var cand = base
    if str.starts_with(cand, "std.") {
        cand = str.concat("local/", cand)
    }
    let pfx = mod_sym_prefix(cand)
    if !g_mod_by_key.contains(cand) && (str.len(pfx) == 0 || !g_mod_by_prefix.contains(pfx)) {
        return cand
    }
    var n: i64 = 2
    while true {
        let try_k = str.concat(cand, str.concat("-", str.from_i64(n)))
        let try_p = mod_sym_prefix(try_k)
        if !g_mod_by_key.contains(try_k) && !g_mod_by_prefix.contains(try_p) {
            return try_k
        }
        n += 1
    }
    cand
}

pub fn mod_set_fpath(mid: i64, fpath: str) {
    g_mod_fpath.set(mid, fpath)
    // A runtime module that is compiled on its own still is one
    if (str.starts_with(fpath, "std/rt_") || str.contains(fpath, "/std/rt_")) && !str.contains(fpath, "std/rt_sqlite_") { g_mod_is_rt[mid] = 1 }
    if g_mod_is_std[mid] == 0 && (str.starts_with(fpath, "std/") || str.find(fpath, "/std/") >= 0) {
        g_mod_is_std[mid] = 1
    }
}

pub fn mod_set_origin(mid: i64, origin: i64, dep_chain: str) {
    if mid < 0 || mid >= g_mod_origin.len() { return }
    g_mod_origin[mid] = origin
    g_mod_dep_chain.set(mid, dep_chain)
}

pub fn mod_intrinsic_bit(sym: i64) -> i64 {
    if sym == SYM_MEM { return 1 }
    if sym == SYM_SYS { return 2 }
    if sym == SYM_CPU { return 4 }
    if sym == SYM_ATOMIC { return 8 }
    0
}

pub fn mod_enable_intrinsic(mid: i64, sym: i64) {
    if mid < 0 || mid >= g_mod_intrinsics.len() { return }
    let bit = mod_intrinsic_bit(sym)
    if bit != 0 {
        g_mod_intrinsics[mid] = g_mod_intrinsics[mid] | bit
    }
}

pub fn mod_has_intrinsic(mid: i64, sym: i64) -> bool {
    if mid < 0 || mid >= g_mod_intrinsics.len() { return false }
    let bit = mod_intrinsic_bit(sym)
    bit != 0 && (g_mod_intrinsics[mid] & bit) != 0
}

pub fn mod_register_def_sym(mid: i64, sym: i64, node_id: i64, is_pub: i64) {
    let k = (mid << 32) | (sym & 0xFFFFFFFF)
    g_mod_sym_i.insert(k, (node_id << 1) | (is_pub & 1))
}

pub fn mod_register_def(mid: i64, name: str, node_id: i64, is_pub: i64) {
    mod_register_def_sym(mid, sym_intern_str(name), node_id, is_pub)
}

pub fn mod_add_alias_sym(cur_mod: i64, alias_sym: i64, target_mod: i64) {
    g_mod_alias_i.insert((cur_mod << 32) | (alias_sym & 0xFFFFFFFF), target_mod)
    g_mod_alias_cur.push(cur_mod)
    g_mod_alias_tgt.push(target_mod)
}

pub fn mod_add_alias(cur_mod: i64, alias: str, target_mod: i64) {
    mod_add_alias_sym(cur_mod, sym_intern_str(alias), target_mod)
}

pub fn mod_add_sym_import_sym(cur_mod: i64, local_sym: i64, src_mod: i64, orig_sym: i64) {
    let k = (cur_mod << 32) | (local_sym & 0xFFFFFFFF)
    // Never overwrite a local definition in cur_mod
    if g_mod_sym_i.contains(k) { return }
    g_mod_imp_i.insert(k, (src_mod << 32) | (orig_sym & 0xFFFFFFFF))
    g_mod_imp_cur.push(cur_mod)
    g_mod_imp_src.push(src_mod)
    g_mod_imp_sym.push(orig_sym)
}

pub fn mod_add_sym_import(cur_mod: i64, local_name: str, src_mod: i64, orig_name: str) {
    mod_add_sym_import_sym(cur_mod, sym_intern_str(local_name), src_mod, sym_intern_str(orig_name))
}

pub fn mod_register_var_sym(mid: i64, vsym: i64, enum_node: i64) {
    g_mod_var_i.insert((mid << 32) | (vsym & 0xFFFFFFFF), enum_node)
}

pub fn mod_resolve_alias_sym(cur_mod: i64, alias_sym: i64) -> i64 {
    if alias_sym <= 0 { return -1 }
    g_mod_alias_i.get_or((cur_mod << 32) | (alias_sym & 0xFFFFFFFF), -1)
}

pub fn mod_resolve_alias(cur_mod: i64, alias: str) -> i64 {
    let s = sym_lookup_str_ro(alias)
    if s <= 0 { return -1 }
    mod_resolve_alias_sym(cur_mod, s)
}

pub struct ModRes {
    pub nid: i64,
    pub rmod: i64,
    pub rsym: i64,
    pub rpub: i64,
}

pub fn mod_resolve_member_pure(target_mod: i64, mem_sym: i64) -> ModRes {
    if mem_sym <= 0 {
        return ModRes { nid: -1, rmod: -1, rsym: 0, rpub: 0 }
    }
    let packed = g_mod_sym_i.get_or((target_mod << 32) | (mem_sym & 0xFFFFFFFF), -1)
    if packed >= 0 {
        let nid = packed >> 1
        return ModRes { nid: nid, rmod: target_mod, rsym: g_n_sym0[nid], rpub: packed & 1 }
    }
    ModRes { nid: -1, rmod: -1, rsym: 0, rpub: 0 }
}

pub fn mod_resolve_member_str_pure(target_mod: i64, member: str) -> ModRes {
    let s = sym_lookup_str_ro(member)
    if s <= 0 {
        return ModRes { nid: -1, rmod: -1, rsym: 0, rpub: 0 }
    }
    mod_resolve_member_pure(target_mod, s)
}

pub fn mod_resolve_local_pure(cur_mod: i64, sym: i64) -> ModRes {
    if sym <= 0 {
        return ModRes { nid: -1, rmod: -1, rsym: 0, rpub: 0 }
    }
    let k = (cur_mod << 32) | (sym & 0xFFFFFFFF)
    let own = g_mod_sym_i.get_or(k, -1)
    if own >= 0 {
        let nid = own >> 1
        return ModRes { nid: nid, rmod: cur_mod, rsym: g_n_sym0[nid], rpub: 1 }
    }
    let imp = g_mod_imp_i.get_or(k, -1)
    if imp >= 0 {
        let smod = imp >> 32
        let osym = imp & 0xFFFFFFFF
        return mod_resolve_member_pure(smod, osym)
    }
    ModRes { nid: -1, rmod: -1, rsym: 0, rpub: 0 }
}

pub fn mod_resolve_member_sym(target_mod: i64, mem_sym: i64) -> i64 {
    if mem_sym <= 0 {
        g_res_mod = -1
        g_res_sym = 0
        g_res_pub = 0
        return -1
    }
    let packed = g_mod_sym_i.get_or((target_mod << 32) | (mem_sym & 0xFFFFFFFF), -1)
    if packed >= 0 {
        let nid = packed >> 1
        g_res_mod = target_mod
        g_res_sym = g_n_sym0[nid]
        g_res_pub = packed & 1
        return nid
    }
    g_res_mod = -1
    g_res_sym = 0
    g_res_pub = 0
    -1
}

pub fn mod_resolve_member(target_mod: i64, member: str) -> i64 {
    let s = sym_lookup_str_ro(member)
    if s <= 0 {
        g_res_mod = -1
        g_res_name = ""
        g_res_sym = 0
        g_res_pub = 0
        return -1
    }
    let nid = mod_resolve_member_sym(target_mod, s)
    g_res_name = if nid >= 0 { sym_str(g_res_sym) } else { "" }
    nid
}

pub fn mod_resolve_local_sym(cur_mod: i64, sym: i64) -> i64 {
    if sym <= 0 {
        g_res_mod = -1
        g_res_sym = 0
        g_res_pub = 0
        return -1
    }
    let k = (cur_mod << 32) | (sym & 0xFFFFFFFF)
    let own = g_mod_sym_i.get_or(k, -1)
    if own >= 0 {
        let nid = own >> 1
        g_res_mod = cur_mod
        g_res_sym = g_n_sym0[nid]
        g_res_pub = 1
        return nid
    }
    let imp = g_mod_imp_i.get_or(k, -1)
    if imp >= 0 {
        let smod = imp >> 32
        let osym = imp & 0xFFFFFFFF
        return mod_resolve_member_sym(smod, osym)
    }
    g_res_mod = -1
    g_res_sym = 0
    g_res_pub = 0
    -1
}

pub fn mod_resolve_local(cur_mod: i64, name: str) -> i64 {
    let s = sym_lookup_str_ro(name)
    if s <= 0 {
        g_res_mod = -1
        g_res_name = ""
        g_res_sym = 0
        g_res_pub = 0
        return -1
    }
    let nid = mod_resolve_local_sym(cur_mod, s)
    g_res_name = if nid >= 0 { sym_str(g_res_sym) } else { "" }
    nid
}

pub fn mod_resolve_variant_sym(cur_mod: i64, vsym: i64) -> i64 {
    if vsym <= 0 { return -1 }
    let k = (cur_mod << 32) | (vsym & 0xFFFFFFFF)
    let en = g_mod_var_i.get_or(k, -1)
    if en >= 0 { return en }
    let imp = g_mod_imp_i.get_or(k, -1)
    if imp >= 0 {
        let smod = imp >> 32
        return g_mod_var_i.get_or((smod << 32) | (vsym & 0xFFFFFFFF), -1)
    }
    -1
}

pub fn mod_resolve_variant_in_mod(cur_mod: i64, vname: str) -> i64 {
    let s = sym_lookup_str_ro(vname)
    if s <= 0 { return -1 }
    mod_resolve_variant_sym(cur_mod, s)
}

pub fn ast_set_children(id: i64, kids: Vec) {
    let n = kids.len()
    if n == 0 {
        g_n_cstart[id] = 0
        g_n_clen[id] = 0
        return
    }
    let st = g_ch.len()
    g_n_cstart[id] = st
    g_n_clen[id] = n
    var i: i64 = 0
    while i < n {
        g_ch.push(kids[i])
        i += 1
    }
}

@inline
pub fn ast_child(id: i64, idx: i64) -> i64 {
    g_ch[g_n_cstart[id] + idx]
}

@inline
pub fn ast_clen(id: i64) -> i64 {
    g_n_clen[id]
}

@inline
pub fn ast_span_key(id: i64) -> i64 {
    (g_n_start[id] << 32) | (g_n_end[id] & 0xFFFFFFFF)
}

pub fn ast_set_gparams(nid: i64, start: i64, cnt: i64) {
    if cnt <= 0 { return }
    g_gp_map.insert(nid, (start << 16) | (cnt & 0xFFFF))
    g_ast_has_generic = 1
}

pub fn ast_gparam_count(nid: i64) -> i64 {
    let v = g_gp_map.get_or(nid, -1)
    if v < 0 { return 0 }
    v & 0xFFFF
}

pub fn ast_gparam_start(nid: i64) -> i64 {
    let v = g_gp_map.get_or(nid, -1)
    if v < 0 { return 0 }
    v >> 16
}

pub fn ast_set_targs(nid: i64, start: i64, cnt: i64) {
    if cnt <= 0 { return }
    g_targ_map.insert(nid, (start << 16) | (cnt & 0xFFFF))
    g_ast_has_generic = 1
}

pub fn ast_targ_count(nid: i64) -> i64 {
    let v = g_targ_map.get_or(nid, -1)
    if v < 0 { return 0 }
    v & 0xFFFF
}

pub fn ast_targ_at(nid: i64, idx: i64) -> i64 {
    let v = g_targ_map.get_or(nid, -1)
    if v < 0 { return -1 }
    let st = v >> 16
    g_targ_nodes[st + idx]
}

pub fn ast_mark_dyn_ty(nid: i64) {
    if nid >= 0 { g_dyn_ty_set.insert(nid) }
}

pub fn ast_is_dyn_ty(nid: i64) -> bool {
    nid >= 0 && g_dyn_ty_set.contains(nid)
}

pub fn ast_register_source(base: i64, end_pos: i64, path: str, src_text: str) {
    g_src_base.push(base)
    g_src_end.push(end_pos)
    g_src_path.push(path)
    g_src_text.push(src_text)
    g_src_slab_off.push(-1)
    g_src_slab_len.push(0)
    g_src_line_base.push(-1)
    g_src_line_count.push(0)
}

pub fn ast_init_src_slab(total_bytes: i64) -> bool {
    if g_src_slab.len() != 0 { return false }
    g_src_slab = Bytes.zeroed(total_bytes)
    true
}

pub fn ast_register_source_slab(base: i64, end_pos: i64, path: str, slab_off: i64, slab_len: i64) {
    g_src_base.push(base)
    g_src_end.push(end_pos)
    g_src_path.push(path)
    g_src_text.push("")
    g_src_slab_off.push(slab_off)
    g_src_slab_len.push(slab_len)
    g_src_line_base.push(-1)
    g_src_line_count.push(0)
}

fn ast_src_text_at(si: i64) -> str {
    let soff = g_src_slab_off[si]
    if soff >= 0 {
        return g_src_slab.slice_str(soff, g_src_slab_len[si])
    }
    g_src_text.get(si)
}

// The parser registers disjoint source ranges in increasing offset order.
// End positions are inclusive so an EOF diagnostic belongs to its source.
fn source_for_offset(offset: i64) -> i64 {
    var lo = 0
    var hi = g_src_base.len()
    while lo < hi {
        let mid = lo + (hi - lo) / 2
        if g_src_end[mid] < offset { lo = mid + 1 } else { hi = mid }
    }
    if lo < g_src_base.len() && g_src_base[lo] <= offset { return lo }
    -1
}

// Scan once with length-carrying Bytes. Calling str.byte_at in a loop would
// remeasure the entire NUL-terminated source for every character. The final
// sentinel gives the last line the same exclusive end rule as other lines.
fn index_lines(text: str, mut offsets: Vec) {
    let buf = Bytes.from_str(text)
    var start = 0
    offsets.push(start)
    while start < buf.len() {
        let nl = buf.find_byte(10, start)
        if nl < 0 { break }
        start = nl + 1
        offsets.push(start)
    }
    offsets.push(buf.len() + 1)
}

fn index_lines_range(buf: Bytes, off: i64, len: i64, mut offsets: Vec) {
    let end = off + len
    var start = off
    offsets.push(0)
    while start < end {
        let nl = buf.find_byte(10, start)
        if nl < 0 || nl >= end { break }
        start = nl + 1
        offsets.push(start - off)
    }
    offsets.push(len + 1)
}

/// Builds line indexes for all registered sources up front, so read-only
/// location queries (`ast_format_loc_ro`) are safe and fast from parallel
/// MIR lowering workers without mutating shared globals.
pub fn ast_prepare_line_indexes() {
    var si: i64 = 0
    while si < g_src_path.len() {
        ensure_line_index(si)
        si += 1
    }
}

fn ensure_line_index(si: i64) {
    if g_src_line_base[si] >= 0 { return }
    let base = g_line_offsets.len()
    let soff = g_src_slab_off[si]
    if soff >= 0 {
        index_lines_range(g_src_slab, soff, g_src_slab_len[si], mut g_line_offsets)
    } else {
        index_lines(g_src_text.get(si), mut g_line_offsets)
    }
    g_src_line_base[si] = base
    g_src_line_count[si] = g_line_offsets.len() - base - 1
}

// Return a zero-based line number. The newline byte ends the preceding line.
fn line_for_offset(offsets: Vec, base: i64, count: i64, offset: i64) -> i64 {
    var lo = 0
    var hi = count
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2
        if offsets[base + mid] <= offset { lo = mid } else { hi = mid }
    }
    lo
}

pub fn ast_format_loc_ro(raw_st: i64) -> str {
    let si = source_for_offset(raw_st)
    if si < 0 { return "" }
    let local_off = raw_st - g_src_base[si]
    if g_src_line_base[si] >= 0 {
        let line = line_for_offset(g_line_offsets, g_src_line_base[si], g_src_line_count[si], local_off)
        return str.concat(g_src_path.get(si), str.concat(":", str.from_i64(line + 1)))
    }
    let soff = g_src_slab_off[si]
    if soff >= 0 {
        let slen = g_src_slab_len[si]
        let lim = if local_off < slen { local_off } else { slen }
        var line: i64 = 1
        var i: i64 = 0
        while i < lim {
            if g_src_slab[soff + i] == 10 { line += 1 }
            i += 1
        }
        return str.concat(g_src_path.get(si), str.concat(":", str.from_i64(line)))
    }
    let buf = Bytes.from_str(g_src_text.get(si))
    let lim = if local_off < buf.len() { local_off } else { buf.len() }
    var line: i64 = 1
    var i: i64 = 0
    while i < lim {
        if buf[i] == 10 { line += 1 }
        i += 1
    }
    str.concat(g_src_path.get(si), str.concat(":", str.from_i64(line)))
}

/// Returns `file:line | <source line>` for read-only parallel lowering.
/// The snippet is bounded so trap diagnostics stay short, valid UTF-8, and deterministic.
pub fn ast_format_loc_ctx_ro(raw_st: i64) -> str {
    let loc = ast_format_loc_ro(raw_st)
    let si = source_for_offset(raw_st)
    if si < 0 || str.len(loc) == 0 { return loc }
    let local_off = raw_st - g_src_base[si]
    if g_src_line_base[si] < 0 { return loc }
    let line = line_for_offset(g_line_offsets, g_src_line_base[si], g_src_line_count[si], local_off)
    let b = g_src_line_base[si]
    var ls = g_line_offsets[b + line]
    let le = g_line_offsets[b + line + 1]
    let soff = g_src_slab_off[si]
    var snippet = ""
    if soff >= 0 {
        let slen = g_src_slab_len[si]
        var end = if le < slen { le } else { slen }
        if ls < 0 { ls = 0 }
        if end < ls { end = ls }
        while end > ls {
            let ch = g_src_slab[soff + end - 1]
            if ch == 10 || ch == 13 || ch == 32 || ch == 9 { end -= 1 } else { break }
        }
        while ls < end {
            let ch = g_src_slab[soff + ls]
            if ch == 32 || ch == 9 { ls += 1 } else { break }
        }
        if ls < end {
            var cap_end = if end - ls > 100 { ls + 100 } else { end }
            if cap_end < end {
                while cap_end > ls && (g_src_slab[soff + cap_end] & 0xC0) == 0x80 {
                    cap_end -= 1
                }
            }
            var sb = StringBuilder.with_capacity(cap_end - ls)
            var p = ls
            while p < cap_end {
                sb.push_byte(g_src_slab[soff + p])
                p += 1
            }
            snippet = sb.finish()
        }
    } else {
        let text = g_src_text.get(si)
        let tlen = str.len(text)
        var end = if le < tlen { le } else { tlen }
        if ls < 0 { ls = 0 }
        if end < ls { end = ls }
        while end > ls {
            let ch = str.byte_at(text, end - 1)
            if ch == 10 || ch == 13 || ch == 32 || ch == 9 { end -= 1 } else { break }
        }
        while ls < end {
            let ch = str.byte_at(text, ls)
            if ch == 32 || ch == 9 { ls += 1 } else { break }
        }
        if ls < end {
            var cap_end = if end - ls > 100 { ls + 100 } else { end }
            if cap_end < end {
                while cap_end > ls && (str.byte_at(text, cap_end) & 0xC0) == 0x80 {
                    cap_end -= 1
                }
            }
            snippet = str.slice(text, ls, cap_end)
        }
    }
    if str.len(snippet) == 0 { return loc }
    str.concat(loc, str.concat(" | ", snippet))
}

pub fn ast_format_loc(raw_st: i64) -> str {
    let si = source_for_offset(raw_st)
    if si < 0 { return "" }
    ensure_line_index(si)
    let line = line_for_offset(g_line_offsets, g_src_line_base[si], g_src_line_count[si], raw_st - g_src_base[si])
    str.concat(g_src_path.get(si), str.concat(":", str.from_i64(line + 1)))
}

pub fn diag_clear() {
    g_diag_sev.clear()
    g_diag_st.clear()
    g_diag_en.clear()
    g_diag_code.clear()
    g_diag_msg.clear()
    g_diag_help.clear()
    g_diag_file.clear()
    g_diag_warn_spans.clear()
}

pub fn diag_error(code: str, msg: str, start: i64, end_pos: i64, help: str) {
    g_diag_sev.push(1)
    g_diag_st.push(start)
    g_diag_en.push(end_pos)
    g_diag_code.push(code)
    g_diag_msg.push(msg)
    g_diag_help.push(help)
    g_diag_file.push("")
}

pub fn diag_warn(code: str, msg: str, start: i64, end_pos: i64, help: str) {
    // Deduplicate identical warnings at the same source span (e.g. generic
    // monomorphizations or unrolled `comptime for` bodies).
    let skey = (start << 32) | (end_pos & 0xFFFFFFFF)
    if g_diag_warn_spans.contains(skey) {
        var i: i64 = 0
        let total = g_diag_sev.len()
        while i < total {
            if g_diag_sev[i] == 0 && g_diag_st[i] == start && g_diag_en[i] == end_pos && str.eq(g_diag_code.get(i), code) {
                return
            }
            i += 1
        }
    } else {
        g_diag_warn_spans.insert(skey)
    }
    g_diag_sev.push(0)
    g_diag_st.push(start)
    g_diag_en.push(end_pos)
    g_diag_code.push(code)
    g_diag_msg.push(msg)
    g_diag_help.push(help)
    g_diag_file.push("")
}

pub fn diag_error_count() -> i64 {
    var n: i64 = 0
    var i: i64 = 0
    let total = g_diag_sev.len()
    while i < total {
        if g_diag_sev[i] == 1 { n += 1 }
        i += 1
    }
    n
}

pub fn diag_warn_count() -> i64 {
    var n: i64 = 0
    var i: i64 = 0
    let total = g_diag_sev.len()
    while i < total {
        if g_diag_sev[i] == 0 { n += 1 }
        i += 1
    }
    n
}

/// 1-based lines of `path` that an error points at
pub fn diag_error_lines(path: str) -> Vec[i64] {
    var out: Vec[i64] = Vec.new()
    for i in 0..g_diag_sev.len() {
        let st: i64 = g_diag_st[i]
        let si = source_for_offset(st)
        if g_diag_sev[i] != 1 || si < 0 || g_src_path.get(si) != path { continue }
        ensure_line_index(si)
        out.push(line_for_offset(g_line_offsets, g_src_line_base[si], g_src_line_count[si], st - g_src_base[si]) + 1)
    }
    out
}

pub fn diag_render_all(src: str, file_path: str) -> str {
    let total = g_diag_sev.len()
    if total == 0 || g_diag_quiet != 0 { return "" }
    if g_message_format == 1 { return diag_render_json_all(src, file_path) }
    var sb = StringBuilder.with_capacity(512)
    var fallback = Vec.new()
    var i: i64 = 0
    while i < total {
        let sev = g_diag_sev[i]
        let raw_st: i64 = g_diag_st[i]
        let raw_en: i64 = g_diag_en[i]
        let code = g_diag_code.get(i)
        let msg = g_diag_msg.get(i)
        let help = g_diag_help.get(i)

        // Resolve exact source file & local byte offsets from multi-file registry
        var use_src: str = src
        var use_path: str = file_path
        var st: i64 = raw_st
        var en: i64 = raw_en
        let si = source_for_offset(raw_st)
        var line = 1
        var line_st = 0
        var line_en = 0
        if si >= 0 {
            use_src = ast_src_text_at(si)
            use_path = g_src_path.get(si)
            st -= g_src_base[si]
            en -= g_src_base[si]
            ensure_line_index(si)
            let base = g_src_line_base[si]
            let row = line_for_offset(g_line_offsets, base, g_src_line_count[si], st)
            line = row + 1
            line_st = g_line_offsets[base + row]
            line_en = g_line_offsets[base + row + 1] - 1
        } else {
            if fallback.len() == 0 { index_lines(src, mut fallback) }
            let row = line_for_offset(fallback, 0, fallback.len() - 1, st)
            line = row + 1
            line_st = fallback[row]
            line_en = fallback[row + 1] - 1
        }

        if sev == 1 { sb.push_str("error[") } else { sb.push_str("warning[") }
        sb.push_str(code)
        sb.push_str("]: ")
        sb.push_str(msg)
        sb.push_byte(10)

        var clamped_st = st
        if clamped_st < 0 { clamped_st = 0 }
        if clamped_st > line_en { clamped_st = line_en }
        let col = clamped_st - line_st + 1
        let line_txt = str.slice(use_src, line_st, line_en)

        sb.push_str("  --> ")
        sb.push_str(use_path)
        sb.push_byte(58)
        sb.push_i64(line)
        sb.push_byte(58)
        sb.push_i64(col)
        sb.push_byte(10)
        sb.push_str("   |\n")
        sb.push_i64(line)
        sb.push_str(" | ")
        sb.push_str(line_txt)
        sb.push_byte(10)
        sb.push_str("   | ")
        var sp: i64 = 1
        while sp < col { sb.push_byte(32); sp += 1 }
        var carets: i64 = en - st
        if carets < 1 { carets = 1 }
        if carets > 40 { carets = 40 }
        var cc: i64 = 0
        while cc < carets { sb.push_byte(94); cc += 1 }
        sb.push_byte(10)
        if str.len(help) > 0 {
            sb.push_str("  = help: ")
            sb.push_str(help)
            sb.push_byte(10)
        }
        i += 1
    }
    sb.finish()
}

/// Returns the byte length (1..4) of a well-formed RFC 3629 UTF-8 sequence
/// starting at `s[i]` within `s[0..n)`, or `0` if `s[i]` is invalid (rejecting
/// overlong encodings, UTF-16 surrogates U+D800..U+DFFF, truncated sequences,
/// stray continuations, and codepoints > U+10FFFF).
fn diag_utf8_seq_len(s: str, i: i64, n: i64) -> i64 {
    if i < 0 || i >= n { return 0 }
    let c = str.byte_at(s, i)
    if c < 0 { return 0 }
    if c < 0x80 { return 1 }
    if (c & 0xE0) == 0xC0 {
        if c < 0xC2 || i + 1 >= n { return 0 }
        let b1 = str.byte_at(s, i + 1)
        if (b1 & 0xC0) != 0x80 { return 0 }
        return 2
    }
    if (c & 0xF0) == 0xE0 {
        if i + 2 >= n { return 0 }
        let b1 = str.byte_at(s, i + 1)
        let b2 = str.byte_at(s, i + 2)
        if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 { return 0 }
        if c == 0xE0 && b1 < 0xA0 { return 0 }
        if c == 0xED && b1 >= 0xA0 { return 0 }
        return 3
    }
    if (c & 0xF8) == 0xF0 {
        if i + 3 >= n { return 0 }
        let b1 = str.byte_at(s, i + 1)
        let b2 = str.byte_at(s, i + 2)
        let b3 = str.byte_at(s, i + 3)
        if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80 { return 0 }
        if c == 0xF0 && b1 < 0x90 { return 0 }
        if c > 0xF4 || (c == 0xF4 && b1 > 0x8F) { return 0 }
        return 4
    }
    0
}

fn diag_json_escape(s: str) -> str {
    let n = str.len(s)
    var sb = StringBuilder.with_capacity(n + 16)
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if c == 34 { sb.push_str("\\\""); i += 1 }
        else if c == 92 { sb.push_str("\\\\"); i += 1 }
        else if c == 10 { sb.push_str("\\n"); i += 1 }
        else if c == 13 { sb.push_str("\\r"); i += 1 }
        else if c == 9 { sb.push_str("\\t"); i += 1 }
        else if c >= 0 && c < 32 {
            sb.push_str("\\u00")
            let hi = c >> 4
            let lo = c & 15
            var hc = 0
            if hi < 10 { hc = 48 + hi } else { hc = 87 + hi }
            var lc = 0
            if lo < 10 { lc = 48 + lo } else { lc = 87 + lo }
            sb.push_byte(hc)
            sb.push_byte(lc)
            i += 1
        } else if c < 0x80 {
            sb.push_byte(c)
            i += 1
        } else {
            let seq = diag_utf8_seq_len(s, i, n)
            if seq >= 2 {
                var k: i64 = 0
                while k < seq {
                    sb.push_byte(str.byte_at(s, i + k))
                    k += 1
                }
                i += seq
            } else {
                // Sanitize invalid UTF-8 bytes to U+FFFD (UTF-8: 0xEF 0xBF 0xBD),
                // matching `std.rt_json_write.json_utf8_lossy`.
                sb.push_byte(0xEF)
                sb.push_byte(0xBF)
                sb.push_byte(0xBD)
                i += 1
            }
        }
    }
    sb.finish()
}

/// The `snippet` field of a JSON diagnostic: the source line without trailing
/// whitespace, capped at 200 bytes on a UTF-8 boundary. Leading indentation is
/// kept so `snippet[col - 1 .. end_col - 1]` is the span text on single-line spans.
fn diag_json_snippet(use_src: str, line_st: i64, line_en: i64) -> str {
    let n = str.len(use_src)
    var end = line_en
    if end > n { end = n }
    var st = line_st
    if st < 0 { st = 0 }
    if end < st { return "" }
    while end > st {
        let ch = str.byte_at(use_src, end - 1)
        if ch == 10 || ch == 13 || ch == 32 || ch == 9 { end -= 1 } else { break }
    }
    if end - st > 200 {
        let lim = st + 200
        var pos = st
        while pos < lim {
            let seq = diag_utf8_seq_len(use_src, pos, end)
            let step = if seq > 0 { seq } else { 1 }
            if pos + step > lim { break }
            pos += step
        }
        end = pos
    }
    if end <= st { return "" }
    str.slice(use_src, st, end)
}

/// Renders the current diagnostics as JSON Lines (one `grace-diagnostic-v1` object
/// per diagnostic, `\n`-terminated), resolving each span against the multi-file
/// source registry exactly like `diag_render_all`.
pub fn diag_render_json_all(src: str, file_path: str) -> str {
    let total = g_diag_sev.len()
    var sb = StringBuilder.with_capacity(1024)
    var fallback = Vec.new()
    var i: i64 = 0
    while i < total {
        let sev = g_diag_sev[i]
        let raw_st: i64 = g_diag_st[i]
        let raw_en: i64 = g_diag_en[i]
        let code = g_diag_code.get(i)
        let msg = g_diag_msg.get(i)
        let help = g_diag_help.get(i)

        var use_src: str = src
        var use_path: str = file_path
        var st: i64 = raw_st
        var en: i64 = raw_en
        let si = source_for_offset(raw_st)
        if si >= 0 {
            use_src = ast_src_text_at(si)
            use_path = g_src_path.get(si)
            st -= g_src_base[si]
            en -= g_src_base[si]
        } else if fallback.len() == 0 {
            index_lines(src, mut fallback)
        }

        let slen = str.len(use_src)
        var bst = st
        if bst < 0 { bst = 0 }
        if bst > slen { bst = slen }
        var ben = en
        if ben < bst { ben = bst }
        if ben > slen { ben = slen }

        var line = 1
        var col = 1
        var end_line = 1
        var end_col = 1
        var snippet = ""
        if si >= 0 {
            ensure_line_index(si)
            let base = g_src_line_base[si]
            let cnt = g_src_line_count[si]
            let row = line_for_offset(g_line_offsets, base, cnt, bst)
            line = row + 1
            let line_st = g_line_offsets[base + row]
            let line_en = g_line_offsets[base + row + 1] - 1
            col = bst - line_st + 1
            if col < 1 { col = 1 }
            let erow = line_for_offset(g_line_offsets, base, cnt, ben)
            end_line = erow + 1
            let end_st = g_line_offsets[base + erow]
            end_col = ben - end_st + 1
            if end_col < 1 { end_col = 1 }
            snippet = diag_json_snippet(use_src, line_st, line_en)
        } else {
            let row = line_for_offset(fallback, 0, fallback.len() - 1, bst)
            line = row + 1
            let line_st = fallback[row]
            let line_en = fallback[row + 1] - 1
            col = bst - line_st + 1
            if col < 1 { col = 1 }
            let erow = line_for_offset(fallback, 0, fallback.len() - 1, ben)
            end_line = erow + 1
            let end_st = fallback[erow]
            end_col = ben - end_st + 1
            if end_col < 1 { end_col = 1 }
            snippet = diag_json_snippet(use_src, line_st, line_en)
        }

        sb.push_str("{\"schema\":\"grace-diagnostic-v1\",\"severity\":\"")
        if sev == 1 { sb.push_str("error") } else { sb.push_str("warning") }
        sb.push_str("\",\"code\":\"")
        sb.push_str(diag_json_escape(code))
        sb.push_str("\",\"message\":\"")
        sb.push_str(diag_json_escape(msg))
        sb.push_str("\",\"file\":\"")
        sb.push_str(diag_json_escape(use_path))
        sb.push_str("\",\"line\":")
        sb.push_i64(line)
        sb.push_str(",\"col\":")
        sb.push_i64(col)
        sb.push_str(",\"end_line\":")
        sb.push_i64(end_line)
        sb.push_str(",\"end_col\":")
        sb.push_i64(end_col)
        sb.push_str(",\"byte_start\":")
        sb.push_i64(bst)
        sb.push_str(",\"byte_end\":")
        sb.push_i64(ben)
        sb.push_str(",\"snippet\":\"")
        sb.push_str(diag_json_escape(snippet))
        sb.push_str("\",\"help\":\"")
        sb.push_str(diag_json_escape(help))
        sb.push_str("\"}\n")
        i += 1
    }
    sb.finish()
}

// ---------------------------------------------------------------------------
// "Did you mean" name suggestions (shared by parser and checker diagnostics)
// ---------------------------------------------------------------------------

const NAME_SUGGEST_MIN_LEN: i64 = 3
const NAME_SUGGEST_MAX_LEN: i64 = 64

/// Optimal-string-alignment edit distance between `a` and `b` (Levenshtein
/// plus adjacent transpositions, which score 1) returning `cap + 1` as soon as
/// either name exceeds the 64-byte length cap or the length difference exceeds
/// `cap`.
pub fn name_edit_dist(a: str, b: str, cap: i64) -> i64 {
    if cap < 0 { return 1 }
    let n = str.len(a)
    let m = str.len(b)
    if n > NAME_SUGGEST_MAX_LEN || m > NAME_SUGGEST_MAX_LEN { return cap + 1 }
    var diff = n - m
    if diff < 0 { diff = 0 - diff }
    if diff > cap { return cap + 1 }
    if n == 0 { return m }
    if m == 0 { return n }
    var prev2 = Vec[i64].with_capacity(m + 1)
    var prev = Vec[i64].with_capacity(m + 1)
    var cur = Vec[i64].with_capacity(m + 1)
    var j: i64 = 0
    while j <= m {
        prev2.push(0)
        prev.push(j)
        cur.push(0)
        j += 1
    }
    var i: i64 = 1
    while i <= n {
        let ca = str.byte_at(a, i - 1)
        let ca2 = if i > 1 { str.byte_at(a, i - 2) } else { 0 - 1 }
        cur[0] = i
        var jj: i64 = 1
        while jj <= m {
            let cb = str.byte_at(b, jj - 1)
            let cost = if cb == ca { 0 } else { 1 }
            var v = prev[jj - 1] + cost
            let del = prev[jj] + 1
            if del < v { v = del }
            let ins = cur[jj - 1] + 1
            if ins < v { v = ins }
            if i > 1 && jj > 1 && ca == str.byte_at(b, jj - 2) && ca2 == cb {
                let t = prev2[jj - 2] + 1
                if t < v { v = t }
            }
            cur[jj] = v
            jj += 1
        }
        var k: i64 = 0
        while k <= m {
            prev2[k] = prev[k]
            prev[k] = cur[k]
            k += 1
        }
        i += 1
    }
    prev[m]
}

fn name_common_prefix(a: str, b: str) -> i64 {
    let lim = if str.len(a) < str.len(b) { str.len(a) } else { str.len(b) }
    var i: i64 = 0
    while i < lim && str.byte_at(a, i) == str.byte_at(b, i) { i += 1 }
    i
}

/// Nearest candidate for a misspelled name ("" when nothing is close enough).
/// Names shorter than 3 bytes or longer than 64 bytes get no suggestion, and
/// internal `__*` candidates are always skipped. Otherwise up to 2 edits are
/// accepted for names of 5+ bytes and 1 edit for shorter ones. Ties go to the
/// candidate sharing the longest prefix with `name`, then to the
/// lexicographically smaller name, so diagnostics stay deterministic.
pub fn name_suggest(name: str, cands: StrVec) -> str {
    let n = str.len(name)
    if n < NAME_SUGGEST_MIN_LEN || n > NAME_SUGGEST_MAX_LEN { return "" }
    let cap = if n >= 5 { 2 } else { 1 }
    var best = ""
    var best_d = cap + 1
    var i: i64 = 0
    while i < cands.len() {
        let cand = cands.get(i)
        i += 1
        let cl = str.len(cand)
        if cl == 0 || cl > NAME_SUGGEST_MAX_LEN || str.starts_with(cand, "__") || str.eq(cand, name) {
            continue
        }
        var diff = cl - n
        if diff < 0 { diff = 0 - diff }
        if diff > cap { continue }
        let d = name_edit_dist(name, cand, cap)
        if d > cap { continue }
        var better = false
        if d < best_d { better = true }
        else if d == best_d {
            let pl = name_common_prefix(name, cand)
            let bl = name_common_prefix(name, best)
            if pl > bl || (pl == bl && str.cmp(cand, best) < 0) { better = true }
        }
        if better {
            best_d = d
            best = cand
        }
    }
    best
}

/// The `= help:` text for a misspelled name: `did you mean \`X\`?` when a
/// close candidate exists, otherwise `fallback` unchanged.
pub fn name_suggest_help(name: str, cands: StrVec, fallback: str) -> str {
    let s = name_suggest(name, cands)
    if str.len(s) == 0 { return str.slice(fallback, 0, str.len(fallback)) }
    str.concat("did you mean `", str.concat(s, "`?"))
}

/// Appends the top-level item names declared by module `tmod` (only `pub`
/// items when `pub_only`, excluding internal `__*` names) to `out`.
pub fn ast_mod_item_names(tmod: i64, pub_only: bool, mut out: StrVec) {
    if tmod < 0 || tmod >= g_mod_count { return }
    let root: i64 = g_mod_root[tmod]
    if root < 0 { return }
    let cnt = ast_clen(root)
    var i: i64 = 0
    while i < cnt {
        let it = ast_child(root, i)
        i += 1
        let k: i64 = g_n_kind[it]
        if (k == NK_FN || k == NK_STRUCT || k == NK_ENUM || k == NK_TYPE_ALIAS ||
            k == NK_CONST || k == NK_STATIC || k == NK_EFFECT || k == NK_TRAIT || k == NK_HANDLER) &&
           (!pub_only || mod_item_is_pub(it) != 0)
        {
            let s: i64 = g_n_sym0[it]
            if s > 0 {
                let nm = sym_str(s)
                if !str.starts_with(nm, "__") { out.push(nm) }
            }
        } else if k == NK_EXTERN {
            let fn_cnt = ast_clen(it)
            var fi: i64 = 0
            while fi < fn_cnt {
                let ef = ast_child(it, fi)
                fi += 1
                if g_n_kind[ef] == NK_FN && (!pub_only || mod_item_is_pub(ef) != 0) {
                    let s: i64 = g_n_sym0[ef]
                    if s > 0 {
                        let nm = sym_str(s)
                        if !str.starts_with(nm, "__") { out.push(nm) }
                    }
                }
            }
        }
    }
}

/// Appends the top-level type-declaring item names (structs, enums, traits and
/// type aliases) declared by module `tmod` (only `pub` items when `pub_only`,
/// excluding internal `__*` names) to `out`.
pub fn ast_mod_type_names(tmod: i64, pub_only: bool, mut out: StrVec) {
    if tmod < 0 || tmod >= g_mod_count { return }
    let root: i64 = g_mod_root[tmod]
    if root < 0 { return }
    let cnt = ast_clen(root)
    var i: i64 = 0
    while i < cnt {
        let it = ast_child(root, i)
        i += 1
        let k: i64 = g_n_kind[it]
        if (k == NK_STRUCT || k == NK_ENUM || k == NK_TYPE_ALIAS || k == NK_TRAIT) &&
           (!pub_only || mod_item_is_pub(it) != 0)
        {
            let s: i64 = g_n_sym0[it]
            if s > 0 {
                let nm = sym_str(s)
                if !str.starts_with(nm, "__") { out.push(nm) }
            }
        }
    }
}
