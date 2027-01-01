// Value representations and type queries shared by the Grace backends.

use std.str

// ---------------------------------------------------------------------------
// LocalKind Constants
// ---------------------------------------------------------------------------
pub const LK_SCALAR: i64      = 0
pub const LK_BOOL: i64        = 1
pub const LK_STR: i64         = 2
pub const LK_OWNED_STR: i64   = 3
pub const LK_VEC: i64         = 4
pub const LK_STACK_VEC: i64   = 5
pub const LK_BYTES: i64       = 6
pub const LK_STACK_BYTES: i64 = 7
pub const LK_ARENA: i64       = 8
pub const LK_HASHMAP: i64     = 9
pub const LK_HASHSET: i64     = 10
pub const LK_STRMAP: i64      = 11
pub const LK_BITSET: i64      = 12
pub const LK_DEQUE: i64       = 13
pub const LK_HEAP: i64        = 14
pub const LK_SB: i64          = 15
pub const LK_STRVEC: i64      = 16
pub const LK_HTML: i64        = 17
pub const LK_UINODE: i64      = 18
pub const LK_HTTP: i64        = 19
pub const LK_JSON: i64             = 20
pub const LK_RNG: i64              = 21
pub const LK_ATOMIC: i64           = 22
pub const LK_FLOAT: i64            = 23
pub const LK_JSON_BUILDER: i64     = 24
pub const LK_DICT: i64             = 25
pub const LK_REGEX: i64            = 26
pub const LK_CLI: i64              = 27
pub const LK_HTTP_REQ: i64         = 28
pub const LK_HTTP_RESP: i64        = 29
pub const LK_HTTP_CLIENT_RESP: i64 = 30
pub const LK_FN: i64               = 31
pub const LK_TUPLE: i64            = 32
pub const LK_FLAT_VEC: i64         = 37
pub const LK_STACK_FLAT_VEC: i64   = 38
pub const LK_EVENT_LOOP: i64       = 39
pub const LK_STRUCT_DROP: i64      = 72
pub const LK_CFN: i64              = 73
pub const LK_ENUM_DROP: i64        = 74

// First-class portable SIMD vector & mask LocalKinds
pub const LK_U8X16: i64            = 40
pub const LK_U8X32: i64            = 41
pub const LK_I32X4: i64            = 42
pub const LK_I32X8: i64            = 43
pub const LK_I32X16: i64           = 44
pub const LK_I64X2: i64            = 45
pub const LK_I64X4: i64            = 46
pub const LK_F32X4: i64            = 47
pub const LK_F32X8: i64            = 48
pub const LK_F32X16: i64           = 49
pub const LK_F64X2: i64            = 50
pub const LK_F64X4: i64            = 51
pub const LK_M8X16: i64            = 52
pub const LK_M8X32: i64            = 53
pub const LK_M32X4: i64            = 54
pub const LK_M32X8: i64            = 55
pub const LK_M32X16: i64           = 56
pub const LK_M64X2: i64            = 57
pub const LK_M64X4: i64            = 58

// Native Cross-Platform UI Runtime (`std.ui`) LocalKinds
pub const LK_UI_APP: i64           = 60
pub const LK_UI_WINDOW: i64        = 61
pub const LK_UI_SIGNAL: i64        = 62
pub const LK_UI_STR_SIGNAL: i64    = 63
pub const LK_UI_CANVAS: i64        = 64
pub const LK_UI_EVENT: i64         = 65
pub const LK_UI_COLOR: i64         = 66
pub const LK_UI_STYLE: i64         = 67
pub const LK_UI_ROUTER: i64        = 68
pub const LK_UI_ROUTE: i64         = 69
pub const LK_UI_ROUTE_CTX: i64     = 70

pub fn lk_is_bytes(k: i64) -> bool { k == LK_BYTES || k == LK_STACK_BYTES }
pub fn lk_is_vec(k: i64) -> bool { k == LK_VEC || k == LK_STACK_VEC }
pub fn lk_is_flat_vec(k: i64) -> bool { k == LK_FLAT_VEC || k == LK_STACK_FLAT_VEC }
pub fn lk_is_any_vec(k: i64) -> bool { lk_is_vec(k) || lk_is_flat_vec(k) }
pub fn lk_is_str(k: i64) -> bool { k == LK_STR || k == LK_OWNED_STR }

// String methods that allocate a new string. Keep their aliases, inferred
// ownership and runtime dispatch together so a pointer never becomes an
// integer operand just because the method was called on an instance.
pub fn str_owned_method(method: str) -> str {
    if method == "to_lower" { return "to_ascii_lower" }
    if method == "to_upper" { return "to_ascii_upper" }
    if method == "replace" { return "replace_all" }
    if method == "trim" || method == "to_ascii_lower" || method == "to_ascii_upper" ||
       method == "slice" || method == "replace_all" || method == "repeat" ||
       method == "strip_prefix" || method == "strip_suffix" ||
       method == "pad_left" || method == "pad_right" {
        return str.concat(method, "")
    }
    ""
}

pub fn lk_is_simd_vec(k: i64) -> bool { k >= LK_U8X16 && k <= LK_F64X4 }
pub fn lk_is_simd_mask(k: i64) -> bool { k >= LK_M8X16 && k <= LK_M64X4 }
pub fn lk_is_simd(k: i64) -> bool { k >= LK_U8X16 && k <= LK_M64X4 }
pub fn lk_is_simd_float(k: i64) -> bool { k >= LK_F32X4 && k <= LK_F64X4 }
pub fn lk_is_simd_unsigned(k: i64) -> bool { k == LK_U8X16 || k == LK_U8X32 }

pub fn lk_simd_lanes(k: i64) -> i64 {
    if k == LK_U8X16 || k == LK_M8X16 { return 16 }
    if k == LK_U8X32 || k == LK_M8X32 { return 32 }
    if k == LK_I32X4 || k == LK_F32X4 || k == LK_M32X4 { return 4 }
    if k == LK_I32X8 || k == LK_F32X8 || k == LK_M32X8 { return 8 }
    if k == LK_I32X16 || k == LK_F32X16 || k == LK_M32X16 { return 16 }
    if k == LK_I64X2 || k == LK_F64X2 || k == LK_M64X2 { return 2 }
    if k == LK_I64X4 || k == LK_F64X4 || k == LK_M64X4 { return 4 }
    0
}

pub fn lk_simd_elem_bytes(k: i64) -> i64 {
    if k == LK_U8X16 || k == LK_U8X32 { return 1 }
    if k == LK_I32X4 || k == LK_I32X8 || k == LK_I32X16 || k == LK_F32X4 || k == LK_F32X8 || k == LK_F32X16 { return 4 }
    if k == LK_I64X2 || k == LK_I64X4 || k == LK_F64X2 || k == LK_F64X4 { return 8 }
    0
}

pub fn lk_simd_byte_width(k: i64) -> i64 {
    lk_simd_lanes(k) * lk_simd_elem_bytes(k)
}

pub fn lk_simd_mask_of(k: i64) -> i64 {
    if k == LK_U8X16 { return LK_M8X16 }
    if k == LK_U8X32 { return LK_M8X32 }
    if k == LK_I32X4 || k == LK_F32X4 { return LK_M32X4 }
    if k == LK_I32X8 || k == LK_F32X8 { return LK_M32X8 }
    if k == LK_I32X16 || k == LK_F32X16 { return LK_M32X16 }
    if k == LK_I64X2 || k == LK_F64X2 { return LK_M64X2 }
    if k == LK_I64X4 || k == LK_F64X4 { return LK_M64X4 }
    LK_BOOL
}

pub fn lk_simd_from_name(name: str) -> i64 {
    if str.eq(name, "u8x16") { return LK_U8X16 }
    if str.eq(name, "u8x32") { return LK_U8X32 }
    if str.eq(name, "i32x4") { return LK_I32X4 }
    if str.eq(name, "i32x8") { return LK_I32X8 }
    if str.eq(name, "i32x16") { return LK_I32X16 }
    if str.eq(name, "i64x2") { return LK_I64X2 }
    if str.eq(name, "i64x4") { return LK_I64X4 }
    if str.eq(name, "f32x4") { return LK_F32X4 }
    if str.eq(name, "f32x8") { return LK_F32X8 }
    if str.eq(name, "f32x16") { return LK_F32X16 }
    if str.eq(name, "f64x2") { return LK_F64X2 }
    if str.eq(name, "f64x4") { return LK_F64X4 }
    if str.eq(name, "m8x16") { return LK_M8X16 }
    if str.eq(name, "m8x32") { return LK_M8X32 }
    if str.eq(name, "m32x4") { return LK_M32X4 }
    if str.eq(name, "m32x8") { return LK_M32X8 }
    if str.eq(name, "m32x16") { return LK_M32X16 }
    if str.eq(name, "m64x2") { return LK_M64X2 }
    if str.eq(name, "m64x4") { return LK_M64X4 }
    0
}

pub fn lk_from_type_name(name: str) -> i64 {
    if str.eq(name, "bool")        { return LK_BOOL }
    if str.eq(name, "f64") || str.eq(name, "f32") { return LK_FLOAT }
    if str.eq(name, "str")         { return LK_STR }
    if str.eq(name, "Bytes")       { return LK_BYTES }
    if str.eq(name, "Vec")         { return LK_VEC }
    if str.eq(name, "Arena")       { return LK_ARENA }
    if str.eq(name, "HashMap") || str.eq(name, "SecureMap") { return LK_HASHMAP }
    if str.eq(name, "HashSet")     { return LK_HASHSET }
    if str.eq(name, "StrMap")      { return LK_STRMAP }
    if str.eq(name, "BitSet")      { return LK_BITSET }
    if str.eq(name, "Deque")       { return LK_DEQUE }
    if str.eq(name, "BinaryHeap")  { return LK_HEAP }
    if str.eq(name, "StringBuilder") { return LK_SB }
    if str.eq(name, "StrVec")      { return LK_STRVEC }
    if str.eq(name, "Html")        { return LK_HTML }
    if str.eq(name, "UiNode")      { return LK_UINODE }
    if str.eq(name, "App")         { return LK_UI_APP }
    if str.eq(name, "Window")      { return LK_UI_WINDOW }
    if str.eq(name, "Signal")      { return LK_UI_SIGNAL }
    if str.eq(name, "StrSignal")   { return LK_UI_STR_SIGNAL }
    if str.eq(name, "UiCanvas")    { return LK_UI_CANVAS }
    if str.eq(name, "UiEvent")     { return LK_UI_EVENT }
    if str.eq(name, "Color")       { return LK_UI_COLOR }
    if str.eq(name, "Style")       { return LK_UI_STYLE }
    if str.eq(name, "Router")      { return LK_UI_ROUTER }
    if str.eq(name, "Route")       { return LK_UI_ROUTE }
    if str.eq(name, "RouteCtx")    { return LK_UI_ROUTE_CTX }
    if str.eq(name, "HttpServer")  { return LK_HTTP }
    if str.eq(name, "JsonDoc")     { return LK_JSON }
    if str.eq(name, "Rng")         { return LK_RNG }
    if str.eq(name, "AtomicI64")   { return LK_ATOMIC }
    if str.eq(name, "JsonBuilder") { return LK_JSON_BUILDER }
    if str.eq(name, "Dict")        { return LK_DICT }
    if str.eq(name, "Regex")       { return LK_REGEX }
    if str.eq(name, "Cli")         { return LK_CLI }
    if str.eq(name, "Request")     { return LK_HTTP_REQ }
    if str.eq(name, "Response")    { return LK_HTTP_RESP }
    if str.eq(name, "HttpResp")    { return LK_HTTP_CLIENT_RESP }
    if str.eq(name, "EventLoop")   { return LK_EVENT_LOOP }
    let sk = lk_simd_from_name(name)
    if sk != 0 { return sk }
    LK_SCALAR
}

pub fn rt_static_ctor_kind(tname: str, mth: str) -> i64 {
    if str.eq(tname, "Vec") && (str.eq(mth, "new") || str.eq(mth, "with_capacity") || str.eq(mth, "zeroed")) { return LK_VEC }
    if str.eq(tname, "Bytes") && (str.eq(mth, "new") || str.eq(mth, "with_capacity") || str.eq(mth, "zeroed") || str.eq(mth, "from_str")) { return LK_BYTES }
    let sk = lk_simd_from_name(tname)
    if sk != 0 && (str.eq(mth, "splat") || str.eq(mth, "zero") || str.eq(mth, "load") || str.eq(mth, "load_vec") || str.eq(mth, "load_str") ||
        str.eq(mth, "load_i8") || str.eq(mth, "load_u8") || str.eq(mth, "load_i16") || str.eq(mth, "load_u16") || str.eq(mth, "pack_i32x8"))
    {
        return sk
    }
    if str.eq(tname, "Arena") && (str.eq(mth, "new") || str.eq(mth, "with_capacity")) { return LK_ARENA }
    if (str.eq(tname, "HashMap") || str.eq(tname, "SecureMap")) && (str.eq(mth, "new") || str.eq(mth, "with_capacity")) { return LK_HASHMAP }
    if str.eq(tname, "HashSet") && (str.eq(mth, "new") || str.eq(mth, "with_capacity")) { return LK_HASHSET }
    if str.eq(tname, "StrMap") && (str.eq(mth, "new") || str.eq(mth, "with_capacity")) { return LK_STRMAP }
    if str.eq(tname, "BitSet") && str.eq(mth, "new") { return LK_BITSET }
    if str.eq(tname, "Deque") && (str.eq(mth, "new") || str.eq(mth, "with_capacity")) { return LK_DEQUE }
    if str.eq(tname, "BinaryHeap") && (str.eq(mth, "new") || str.eq(mth, "with_capacity")) { return LK_HEAP }
    if str.eq(tname, "StringBuilder") && (str.eq(mth, "new") || str.eq(mth, "with_capacity")) { return LK_SB }
    if str.eq(tname, "StrVec") && (str.eq(mth, "new") || str.eq(mth, "with_capacity")) { return LK_STRVEC }
    if str.eq(tname, "Html") && (str.eq(mth, "new") || str.eq(mth, "with_capacity")) { return LK_HTML }
    if str.eq(tname, "HttpServer") && str.eq(mth, "new") { return LK_HTTP }
    if str.eq(tname, "JsonDoc") && str.eq(mth, "parse") { return LK_JSON }
    if str.eq(tname, "JsonBuilder") && (str.eq(mth, "new") || str.eq(mth, "with_capacity")) { return LK_JSON_BUILDER }
    if str.eq(tname, "Dict") && (str.eq(mth, "new") || str.eq(mth, "with_capacity")) { return LK_DICT }
    if str.eq(tname, "Regex") && str.eq(mth, "compile") { return LK_REGEX }
    if str.eq(tname, "Cli") && str.eq(mth, "new") { return LK_CLI }
    if str.eq(tname, "Response") && (str.eq(mth, "new") || str.eq(mth, "bytes") || str.eq(mth, "html") || str.eq(mth, "json") || str.eq(mth, "text") || str.eq(mth, "empty") || str.eq(mth, "redirect")) { return LK_HTTP_RESP }
    if str.eq(tname, "Rng") && str.eq(mth, "seeded") { return LK_RNG }
    if str.eq(tname, "AtomicI64") && str.eq(mth, "new") { return LK_ATOMIC }
    if str.eq(tname, "EventLoop") && (str.eq(mth, "new") || str.eq(mth, "with_backend")) { return LK_EVENT_LOOP }
    if str.eq(tname, "App") && str.eq(mth, "new") { return LK_UI_APP }
    if str.eq(tname, "Signal") && (str.eq(mth, "new") || str.eq(mth, "from_f64") || str.eq(mth, "from_bool")) { return LK_UI_SIGNAL }
    if str.eq(tname, "StrSignal") && str.eq(mth, "new") { return LK_UI_STR_SIGNAL }
    if str.eq(tname, "Router") && (str.eq(mth, "new") || str.eq(mth, "from_routes")) { return LK_UI_ROUTER }
    if str.eq(tname, "Route") { return LK_UI_ROUTE }
    if str.eq(tname, "Style") && str.eq(mth, "new") { return LK_UI_STYLE }
    if str.eq(tname, "Color") && (str.eq(mth, "hex") || str.eq(mth, "hexa") || str.eq(mth, "rgb") || str.eq(mth, "rgba") || str.eq(mth, "parse") || str.eq(mth, "white") || str.eq(mth, "black") || str.eq(mth, "transparent")) { return LK_UI_COLOR }
    LK_SCALAR
}

pub fn rt_return_kind(method: str) -> i64 {
    if str.eq(method, "str_trim") || str.eq(method, "str_to_ascii_lower") ||
        str.eq(method, "str_to_ascii_upper") || str.eq(method, "str_from_i64") ||
        str.eq(method, "str_from_u64") ||
        str.eq(method, "str_from_f64") || str.eq(method, "str_slice") ||
        str.eq(method, "str_concat") || str.eq(method, "str_from_byte") ||
        str.eq(method, "str_replace_all") || str.eq(method, "str_repeat") ||
        str.eq(method, "str_pad_left") || str.eq(method, "str_pad_right") ||
        str.eq(method, "str_strip_prefix") || str.eq(method, "str_strip_suffix") ||
        str.eq(method, "fs_make_temp_dir") || str.eq(method, "fs_read_text") || str.eq(method, "fs_dir_read_text") ||
        str.eq(method, "fs_path_parent") ||
        str.eq(method, "fs_path_stem") || str.eq(method, "fs_path_ext") ||
        str.eq(method, "fs_path_join") || str.eq(method, "fs_abs_path") ||
        str.eq(method, "sys_arg") || str.eq(method, "sys_env") || str.eq(method, "sys_arch") ||
        str.eq(method, "sys_os") || str.eq(method, "sys_cwd") || str.eq(method, "sys_temp_dir") ||
        str.eq(method, "sys_find_in_path") || str.eq(method, "sys_last_stdout") ||
        str.eq(method, "sys_last_stderr") || str.eq(method, "sys_read_stdin_line") ||
        str.eq(method, "sys_read_stdin_bytes") || str.eq(method, "sys_read_stdin_all") ||
        str.eq(method, "sys_home_dir") || str.eq(method, "time_format_iso8601") ||
        str.eq(method, "time_format_http_date") || str.eq(method, "http_url_encode") ||
        str.eq(method, "http_url_decode") || str.eq(method, "cli_ansi_wrap") ||
        str.eq(method, "cli_ansi_strip") || str.eq(method, "cli_prompt") ||
        str.eq(method, "regex_find") || str.eq(method, "regex_replace_all") ||
        str.eq(method, "crypto_sha256_str") || str.eq(method, "crypto_sha256_bytes") ||
        str.eq(method, "crypto_sha384_bytes") || str.eq(method, "crypto_sha512_bytes") ||
        str.eq(method, "crypto_hmac_sha256_str") || str.eq(method, "enc_hex_encode_bytes") ||
        str.eq(method, "enc_hex_encode_str") || str.eq(method, "enc_base64_encode_bytes") ||
        str.eq(method, "enc_base64_encode_str") || str.eq(method, "enc_base64url_encode_bytes") ||
        str.eq(method, "json_minify") || str.eq(method, "json_stringify_i64_vec") ||
        str.eq(method, "web_escape_html") || str.eq(method, "web_escape_attr") ||
        str.eq(method, "web_slugify") || str.eq(method, "web_minify_css") ||
        str.eq(method, "web_highlight_grace") || str.eq(method, "web_markdown_to_html") ||
        str.eq(method, "web_document") || str.eq(method, "web_islands_runtime_js") ||
        str.eq(method, "web_island_tag") || str.eq(method, "net_system_ca_pem") ||
        str.eq(method, "http_resp_get_ctype") || str.eq(method, "http_resp_get_extra_headers") ||
        str.eq(method, "nui_default_backend") ||
        str.eq(method, "fs_readlink") || str.eq(method, "sys_self_exe") ||
        str.eq(method, "sandbox_landlock_apply")
    {
        return LK_OWNED_STR
    }
    if str.eq(method, "str_split") || str.eq(method, "str_lines") ||
        str.eq(method, "fs_list_dir") || str.eq(method, "fs_dir_list") || str.eq(method, "fs_walk_dir") ||
        str.eq(method, "fs_read_lines") || str.eq(method, "sys_env_entries")
    {
        return LK_STRVEC
    }
    if str.eq(method, "fs_read_bytes") || str.eq(method, "fs_read_head") || str.eq(method, "fs_dir_read_bytes") || str.eq(method, "crypto_sha256_raw") ||
        str.eq(method, "crypto_sha384_raw") || str.eq(method, "crypto_sha512_raw") ||
        str.eq(method, "crypto_sha1_raw") || str.eq(method, "crypto_hmac_sha256_raw") ||
        str.eq(method, "crypto_hmac_sha384_raw") || str.eq(method, "crypto_hmac_sha512_raw") ||
        str.eq(method, "crypto_random_bytes") || str.eq(method, "crypto_chacha20_block") ||
        str.eq(method, "crypto_aes_gcm_seal") || str.eq(method, "crypto_chacha20_poly1305_seal") ||
        str.eq(method, "crypto_x25519") || str.eq(method, "crypto_x25519_public_key") ||
        str.eq(method, "crypto_ed25519_public_key") || str.eq(method, "crypto_ed25519_sign") ||
        str.eq(method, "enc_hex_decode") || str.eq(method, "enc_base64_decode") ||
        str.eq(method, "http_resp_get_body_bytes") ||
        str.eq(method, "http_req_body_bytes") || str.eq(method, "http_cresp_body_bytes") ||
        str.eq(method, "sys_fd_read")
    {
        return LK_BYTES
    }
    if str.eq(method, "json_parse") { return LK_JSON }
    if str.eq(method, "http_request") || str.eq(method, "http_cresp_from_parts") { return LK_HTTP_CLIENT_RESP }
    if str.eq(method, "http_eval_raw") || str.eq(method, "http_resp_bytes") { return LK_HTTP_RESP }
    if str.eq(method, "str_parse_f64_or") ||
        str.eq(method, "math_sqrt_f64") || str.eq(method, "math_fabs_f64") ||
        str.eq(method, "math_floor_f64") || str.eq(method, "math_ceil_f64") || str.eq(method, "math_round_f64") ||
        str.eq(method, "math_fma_f64") || str.eq(method, "math_fmin_f64") || str.eq(method, "math_fmax_f64") ||
        str.eq(method, "math_f64_from_bits") || str.eq(method, "math_f32_from_bits") || str.eq(method, "math_f16_to_f32")
    {
        return LK_FLOAT
    }
    if str.eq(method, "str_eq") || str.eq(method, "str_starts_with") || str.eq(method, "str_ends_with") ||
        str.eq(method, "str_is_valid_utf8") || str.eq(method, "bytes_eq") || str.eq(method, "json_validate") ||
        str.eq(method, "crypto_ct_eq_bytes") || str.eq(method, "crypto_ct_eq_str") ||
        str.eq(method, "crypto_aes_gcm_open_into") ||
        str.eq(method, "crypto_chacha20_poly1305_open_into") ||
        str.eq(method, "crypto_ed25519_verify") ||
        str.eq(method, "fs_write_text") || str.eq(method, "fs_write_bytes") || str.eq(method, "fs_exists") ||
        str.eq(method, "fs_remove") || str.eq(method, "fs_mkdir_all") || str.eq(method, "fs_copy_file") ||
        str.eq(method, "fs_is_file") || str.eq(method, "fs_is_dir") || str.eq(method, "fs_rename") ||
        str.eq(method, "fs_hard_link") || str.eq(method, "fs_chmod_exec") || str.eq(method, "fs_remove_all") ||
        str.eq(method, "fs_append_text") || str.eq(method, "fs_glob_match") ||
        str.eq(method, "sys_isatty") ||
        str.eq(method, "sys_has_env") || str.eq(method, "sys_stdin_eof") ||
        str.eq(method, "sys_set_env") || str.eq(method, "sys_unset_env") || str.eq(method, "sys_chdir") ||
        str.eq(method, "cli_term_is_tty") || str.eq(method, "cli_term_color_enabled") ||
        str.eq(method, "cli_confirm") || str.eq(method, "regex_is_match") ||
        str.eq(method, "hint_likely") || str.eq(method, "hint_unlikely") ||
        str.eq(method, "bits_ult") || str.eq(method, "bits_ule") ||
        str.eq(method, "bits_ugt") || str.eq(method, "bits_uge") ||
        str.eq(method, "net_fd_set_nonblocking") || str.eq(method, "net_fd_poll_readable")
    {
        return LK_BOOL
    }
    LK_SCALAR
}

pub fn simd_method_ret_kind(rk: i64, method: str, a0k: i64) -> i64 {
    if lk_is_simd_mask(rk) {
        if str.eq(method, "and") || str.eq(method, "or") || str.eq(method, "xor") || str.eq(method, "not") {
            return rk
        }
        if str.eq(method, "any") || str.eq(method, "all") || str.eq(method, "none") {
            return LK_BOOL
        }
        if str.eq(method, "select") && lk_is_simd_vec(a0k) { return a0k }
        return LK_SCALAR
    }
    if lk_is_simd_vec(rk) {
        if str.eq(method, "eq") || str.eq(method, "ne") || str.eq(method, "lt") ||
            str.eq(method, "le") || str.eq(method, "gt") || str.eq(method, "ge")
        {
            return lk_simd_mask_of(rk)
        }
        if str.eq(method, "add") || str.eq(method, "sub") || str.eq(method, "mul") || str.eq(method, "div") ||
            str.eq(method, "and") || str.eq(method, "or") || str.eq(method, "xor") || str.eq(method, "not") ||
            str.eq(method, "shl") || str.eq(method, "shr") || str.eq(method, "min") || str.eq(method, "max") ||
            str.eq(method, "sat_add") || str.eq(method, "sat_sub") || str.eq(method, "select") || str.eq(method, "with_lane") ||
            str.eq(method, "fma") || str.eq(method, "sqrt") || str.eq(method, "abs") || str.eq(method, "shuffle")
        {
            return rk
        }
        if str.eq(method, "to_f32x16") || str.eq(method, "as_f32x16") { return LK_F32X16 }
        if str.eq(method, "to_i32x16") { return LK_I32X16 }
        if str.eq(method, "to_f32x8") || str.eq(method, "as_f32x8") { return LK_F32X8 }
        if str.eq(method, "to_i32x8") || str.eq(method, "as_i32x8") { return LK_I32X8 }
        if str.eq(method, "to_f32x4") || str.eq(method, "as_f32x4") { return LK_F32X4 }
        if str.eq(method, "to_i32x4") || str.eq(method, "as_i32x4") { return LK_I32X4 }
        if str.eq(method, "as_u8x16") { return LK_U8X16 }
        if str.eq(method, "as_u8x32") { return LK_U8X32 }
        if str.eq(method, "concat") && rk == LK_U8X16 { return LK_U8X32 }
        if str.eq(method, "concat") && rk == LK_F32X8 { return LK_F32X16 }
        if (str.eq(method, "dot_i8_vec") || str.eq(method, "dot_u8_i8_vec")) && rk == LK_U8X32 { return LK_I32X8 }
        if (str.eq(method, "dot_i8_vec16") || str.eq(method, "dot_u8_i8_vec16")) && rk == LK_U8X32 { return LK_I32X16 }
        if lk_is_simd_float(rk) && (str.eq(method, "reduce_add") || str.eq(method, "reduce_min") || str.eq(method, "reduce_max") || str.eq(method, "lane")) {
            return LK_FLOAT
        }
        return LK_SCALAR
    }
    LK_SCALAR
}
