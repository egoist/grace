// Native targets share MIR. The platform selects target-specific modules
// before symbol resolution, so no host OS definitions leak into cross builds.
use std.str
use std.sys

pub const NATIVE_NONE: i64 = 0
pub const NATIVE_LINUX_X64: i64 = 1
pub const NATIVE_LINUX_ARM64: i64 = 2
pub const NATIVE_MAC_ARM64: i64 = 3
pub const NATIVE_WINDOWS_X64: i64 = 4

pub const NATIVE_MAC_X64: i64 = 5
pub const NATIVE_WINDOWS_ARM64: i64 = 6
pub const NATIVE_WEB: i64 = 7
pub const NATIVE_IOS_ARM64: i64 = 8
pub const NATIVE_IOS_SIM: i64 = 9
pub const NATIVE_ANDROID_ARM64: i64 = 10
// A WebAssembly module without a browser host (`--target wasm32`).
pub const NATIVE_WASM: i64 = 11

pub fn native_host() -> i64 {
    let arch = sys.arch()
    let os = sys.os()
    if str.eq(arch, "x86_64") {
        if str.eq(os, "linux") { return NATIVE_LINUX_X64 }
        if str.eq(os, "windows") { return NATIVE_WINDOWS_X64 }
        if str.eq(os, "macos") { return NATIVE_MAC_X64 }
    } else if str.eq(arch, "aarch64") || str.eq(arch, "arm64") {
        if str.eq(os, "linux") { return NATIVE_LINUX_ARM64 }
        if str.eq(os, "macos") { return NATIVE_MAC_ARM64 }
        if str.eq(os, "windows") { return NATIVE_WINDOWS_ARM64 }
        if str.eq(os, "ios") { return NATIVE_IOS_ARM64 }
        if str.eq(os, "android") { return NATIVE_ANDROID_ARM64 }
    }
    NATIVE_NONE
}

pub fn native_target(triple: str) -> i64 {
    if str.eq(triple, "web") { return NATIVE_WEB }
    if str.eq(triple, "wasm32") { return NATIVE_WASM }
    if str.eq(triple, "x86_64-apple-darwin") { return NATIVE_MAC_X64 }
    if str.eq(triple, "aarch64-pc-windows-gnu") || str.eq(triple, "aarch64-pc-windows-msvc") { return NATIVE_WINDOWS_ARM64 }
    if str.eq(triple, "native") { return native_host() }
    if str.eq(triple, "x86_64-unknown-linux-gnu") || str.eq(triple, "x86_64-unknown-linux-musl") { return NATIVE_LINUX_X64 }
    if str.eq(triple, "aarch64-unknown-linux-gnu") || str.eq(triple, "aarch64-unknown-linux-musl") { return NATIVE_LINUX_ARM64 }
    if str.eq(triple, "aarch64-apple-darwin") { return NATIVE_MAC_ARM64 }
    if str.eq(triple, "x86_64-pc-windows-gnu") || str.eq(triple, "x86_64-pc-windows-msvc") { return NATIVE_WINDOWS_X64 }
    if str.eq(triple, "aarch64-apple-ios") { return NATIVE_IOS_ARM64 }
    if str.eq(triple, "aarch64-apple-ios-simulator") { return NATIVE_IOS_SIM }
    if str.eq(triple, "aarch64-linux-android") { return NATIVE_ANDROID_ARM64 }
    NATIVE_NONE
}

pub fn target_label(target: i64) -> str {
    if target == NATIVE_LINUX_X64 { return "linux-x64" }
    if target == NATIVE_LINUX_ARM64 { return "linux-arm64" }
    if target == NATIVE_MAC_ARM64 { return "macos-arm64" }
    if target == NATIVE_WINDOWS_X64 { return "windows-x64" }
    if target == NATIVE_MAC_X64 { return "macos-x64" }
    if target == NATIVE_WINDOWS_ARM64 { return "windows-arm64" }
    if target == NATIVE_WEB { return "web" }
    if target == NATIVE_WASM { return "wasm32" }
    if target == NATIVE_IOS_ARM64 { return "ios-arm64" }
    if target == NATIVE_IOS_SIM { return "ios-sim" }
    if target == NATIVE_ANDROID_ARM64 { return "android-arm64" }
    "unknown"
}

pub fn target_windows(target: i64) -> bool {
    target == NATIVE_WINDOWS_X64 || target == NATIVE_WINDOWS_ARM64
}

pub fn target_mac(target: i64) -> bool {
    target == NATIVE_MAC_X64 || target == NATIVE_MAC_ARM64
}

pub fn target_ios(target: i64) -> bool {
    target == NATIVE_IOS_ARM64 || target == NATIVE_IOS_SIM
}

pub fn target_darwin(target: i64) -> bool {
    target_mac(target) || target_ios(target)
}

pub fn target_android(target: i64) -> bool {
    target == NATIVE_ANDROID_ARM64
}

pub fn target_mobile(target: i64) -> bool {
    target_ios(target) || target_android(target)
}

pub fn target_arm64(target: i64) -> bool {
    target == NATIVE_MAC_ARM64 || target == NATIVE_WINDOWS_ARM64 || target == NATIVE_LINUX_ARM64 ||
        target == NATIVE_IOS_ARM64 || target == NATIVE_IOS_SIM || target == NATIVE_ANDROID_ARM64
}

pub fn target_wasm(target: i64) -> bool {
    target == NATIVE_WEB || target == NATIVE_WASM
}

pub fn target_ui_unsupported(target: i64) -> bool {
    target_windows(target) || target_mobile(target) || target == NATIVE_WASM
}

pub fn platform_module(target: i64, key: str) -> str {
    if target_wasm(target) {
        if str.eq(key, "std.rt_os") || str.eq(key, "std.rt_fs_sys_time") { return "std.rt_web" }
        if str.eq(key, "std.rt_sqlite_pager") { return "std.rt_web" }
        if str.eq(key, "std.rt_net_os") { return "std.rt_net_web" }
        if str.eq(key, "std.rt_arch") { return "std.rt_arch_wasm" }
    }
    if target == NATIVE_WEB {
        if str.eq(key, "std.rt_ui_platform") { return "std.rt_ui_web" }
        if str.eq(key, "std.rt_ui_ssr") { return "std.rt_ui_browser" }
    }
    if str.eq(key, "std.rt_arch") {
        if target_arm64(target) { return "std.rt_arch_arm64" }
        return "std.rt_arch_x64"
    }
    if str.eq(key, "std.rt_darwin_abi") {
        if target_ios(target) { return "std.rt_darwin_ios" }
        return "std.rt_darwin_abi"
    }
    if str.eq(key, "std.rt_ui_host") {
        if target_mac(target) { return "std.rt_ui_appkit" }
        return "std.rt_ui_gtk"
    }
    if str.eq(key, "std.rt_os") {
        if target_windows(target) { return "std.rt_windows" }
        if target_darwin(target) { return "std.rt_darwin" }
        return "std.rt_linux"
    }
    if str.eq(key, "std.rt_linux_abi") {
        if target == NATIVE_ANDROID_ARM64 { return "std.rt_android_arm64" }
        if target == NATIVE_LINUX_ARM64 { return "std.rt_linux_arm64" }
        return "std.rt_linux_x64"
    }
    if str.eq(key, "std.rt_net_os") {
        if target_windows(target) { return "std.rt_net_windows" }
        if target_darwin(target) { return "std.rt_net_darwin" }
        return "std.rt_net_linux"
    }
    if str.eq(key, "std.rt_fs_sys_time") {
        if target_windows(target) { return "std.rt_windows_fs" }
        if target_darwin(target) { return "std.rt_darwin_fs" }
    }
    str.concat(key, "")
}
