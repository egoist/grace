// Bind compiler-known runtime entry points to ordinary Grace definitions.
// Symbols are resolved in the defining module, including when a user module
// contains a function or type with the same spelling.
use std.str
use compiler.ast.*
use compiler.value_kinds.{
    LK_UINODE, LK_UI_APP, LK_UI_WINDOW, LK_UI_SIGNAL, LK_UI_STR_SIGNAL,
    LK_UI_CANVAS, LK_UI_EVENT, LK_UI_COLOR, LK_UI_STYLE, LK_UI_ROUTER,
    LK_UI_ROUTE, LK_UI_ROUTE_CTX,
}

fn native_member(module: str, name: str) -> str {
    let mid = g_mod_by_key.get_or(module, -1)
    if mid < 0 { return "" }
    if mid == 0 || g_mod_pfx_empty[mid] != 0 { return str.concat("", name) }
    str.concat(g_mod_prefix.get(mid), str.concat("__", name))
}

fn native_method(module: str, owner: str, method: str) -> str {
    let member = if str.eq(method, "free") { "__drop" } else { method }
    native_member(module, str.concat(owner, str.concat("_", member)))
}

// Keep public UI declarations independent of the runtime handle types.
// Styles and colors are ordinary Grace structs with their own impl blocks.
pub fn native_ui_symbol(kind: i64, method: str) -> str {
    if kind == LK_UI_STYLE { return native_method("std.ui_pure", "PureStyle", method) }
    if kind == LK_UI_COLOR { return native_method("std.ui_pure", "PureColor", method) }
    if kind == LK_UINODE { return str.concat("grace_ui_", method) }
    if kind == LK_UI_APP { return str.concat("grace_nui_app_", method) }
    if kind == LK_UI_WINDOW { return str.concat("grace_nui_window_", method) }
    if kind == LK_UI_SIGNAL { return str.concat("grace_nui_sig_", method) }
    if kind == LK_UI_STR_SIGNAL { return str.concat("grace_nui_strsig_", method) }
    if kind == LK_UI_CANVAS { return str.concat("grace_nui_canvas_", method) }
    if kind == LK_UI_EVENT { return str.concat("grace_nui_event_", method) }
    if kind == LK_UI_ROUTER { return str.concat("grace_nui_router_", method) }
    if kind == LK_UI_ROUTE { return str.concat("grace_nui_route_", method) }
    if kind == LK_UI_ROUTE_CTX { return str.concat("grace_nui_ctx_", method) }
    ""
}

pub fn native_std_symbol(name: str) -> str {
    let n = str.len(name)
    if str.starts_with(name, "grace_crypto_") {
        return native_member("std.crypto_pure", str.slice(name, 13, n))
    }
    if str.starts_with(name, "grace_json_") {
        let method = str.slice(name, 11, n)
        if str.eq(method, "validate") || str.eq(method, "minify") || str.eq(method, "stringify_i64_vec") {
            return native_member("std.json_pure", method)
        }
        return native_method("std.json_pure", "PureJsonDoc", method)
    }
    if str.starts_with(name, "grace_jb_") {
        return native_method("std.json_pure", "PureJsonBuilder", str.slice(name, 9, n))
    }
    if str.starts_with(name, "grace_re_") {
        return native_member("std.regex_pure", str.slice(name, 9, n))
    }
    if str.starts_with(name, "grace_regex_") {
        return native_method("std.regex_pure", "PureRegex", str.slice(name, 12, n))
    }
    if str.starts_with(name, "grace_web_") {
        return native_member("std.web_pure", str.slice(name, 10, n))
    }
    if str.starts_with(name, "grace_html_") {
        return native_method("std.web_pure", "PureHtml", str.slice(name, 11, n))
    }
    if str.starts_with(name, "grace_ui_") {
        return native_method("std.web_pure", "PureUiNode", str.slice(name, 9, n))
    }
    ""
}
