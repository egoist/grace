#!/bin/sh
# Build Grace with the native seed for this host. No system compiler or linker.
set -eu
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"

verify=0
cross_mac=0
cross_win=0
for arg in "$@"; do
    case "$arg" in
        --verify|--verify-native) verify=1 ;;
        --cross-macos-x86_64) cross_mac=1 ;;
        --cross-windows-x86_64) cross_win=1 ;;
        -h|--help)
            echo "usage: sh bootstrap/build.sh [--verify] [--cross-macos-x86_64] [--cross-windows-x86_64]"
            exit 0 ;;
        *) echo "error: unknown flag: $arg" >&2; exit 1 ;;
    esac
done

ext=""
case "$(uname -s)" in
    Linux) os=linux ;;
    Darwin) os=macos ;;
    MINGW*|MSYS*|CYGWIN*) os=windows; ext=.exe ;;
    *) echo "unsupported bootstrap host: $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
    x86_64|amd64) arch=x64 ;;
    arm64|aarch64) arch=arm64 ;;
    *) echo "unsupported bootstrap architecture: $(uname -m)" >&2; exit 1 ;;
esac
host=$os-$arch
seed=bootstrap/grace_stage0.$host.gz
seed_sums=bootstrap/SHA256SUMS
stage0=build/grace-stage0$ext
stage1=build/grace-stage1$ext
stage2=build/grace$ext
stage3=build/grace-stage3$ext
mkdir -p build
echo "==> Bootstrapping Grace for $host"
if [ ! -f "$seed_sums" ]; then
    echo "error: missing $seed_sums; refusing to execute unverified bootstrap seed" >&2
    exit 1
fi
seed_base=$(basename "$seed")
expected=$(awk -v name="$seed_base" '$2 == name && length($1) == 64 && $1 !~ /[^0-9a-f]/ { print $1 }' "$seed_sums")
if [ -z "$expected" ]; then
    echo "error: no SHA-256 checksum for $seed_base in $seed_sums" >&2
    exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$seed" | awk '{ print $1 }')
elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 "$seed" | awk '{ print $1 }')
else
    echo "error: neither sha256sum nor shasum found; cannot verify bootstrap seed" >&2
    exit 1
fi
if [ "$actual" != "$expected" ]; then
    echo "error: bootstrap seed checksum mismatch for $seed_base (expected $expected, got $actual)" >&2
    exit 1
fi
echo "==> Verified $seed_base SHA-256"
trap 'rm -f "$stage0.new"' EXIT
gzip -dc "$seed" > "$stage0.new"
chmod +x "$stage0.new"
mv -f "$stage0.new" "$stage0"
GRACE_NO_CACHE=1 "$stage0" build compiler/main.grace --release -o "$stage1"
GRACE_NO_CACHE=1 "$stage1" build compiler/main.grace --release -o "$stage2"
"$stage2" --version

if [ "$cross_mac" = 1 ]; then
    GRACE_NO_CACHE=1 "$stage2" build compiler/main.grace --target macos-x64 --release -o build/grace-x86_64-apple-darwin
fi
if [ "$cross_win" = 1 ]; then
    GRACE_NO_CACHE=1 "$stage2" build compiler/main.grace --target windows-x64 --release -o build/grace-x86_64-pc-windows-gnu.exe
fi
if [ "$verify" = 0 ]; then exit 0; fi

echo "==> Verifying uncached self-compilation with no external toolchain"
GRACE_NO_CACHE=1 PATH=/nonexistent "$stage2" build compiler/main.grace --release -o "$stage3"
cmp "$stage2" "$stage3"
echo "==> Identical native compiler binaries (stage2 == stage3)"
export GRACE_TEST_BIN="$ROOT/$stage2"
for f in tests/*_tests.grace; do
    case "$f" in
        tests/native_x64_elf_*|tests/native_x64_isel_*) [ "$host" = linux-x64 ] || continue ;;
        tests/native_rt_fs_sys_time_*|tests/native_rt_net_linux_*|tests/native_gtk_*) [ "$os" = linux ] || continue ;;
        tests/native_rt_net_posix_*) [ "$os" != windows ] || continue ;;
        tests/native_ui_web_lower_*) ;; # Tests the cross-compiler on every host.
        tests/native_ui_*) [ "$os" != windows ] || continue ;;
    esac
    echo "==> $f"
    "$stage2" test "$f"
done
case "$os" in
    macos)
        "$stage2" test tests/native_appkit.grace
        "$stage2" run tests/native_darwin_fs.grace
        "$stage2" run tests/native_darwin_fs_sqlite.grace ;;
    windows)
        for f in tests/native_windows_*.grace; do "$stage2" run "$f"; done ;;
esac

for f in examples/wasm_math.grace examples/ui_and_web_dsl.grace examples/deterministic_sim.grace examples/tailcall_vm.grace bench/grace/det_race_1000.grace; do
    "$stage2" test "$f"
done
echo "==> Verifying HTTP, TLS, tasks, CLI, SIMD and inference"
"$stage2" run examples/web_api_server.grace -- --self-test
"$stage2" run examples/https_ai_stream_and_ws.grace -- --self-test
for f in examples/deterministic_sim.grace examples/tailcall_vm.grace examples/simd_toml_parser.grace examples/local_ai_engine.grace; do
    "$stage2" run "$f" >/dev/null
done
printf "alpha\ngrace-fast\nbeta\n" | NO_COLOR=1 "$stage2" run examples/cli_grep_tool.grace -- -n "grace-[a-z]+" | grep -q "2:grace-fast"

echo "==> Checking examples and standard library modules"
for f in examples/*.grace std/*.grace; do
    # Resolve virtual OS imports in platform sources against their own ABI.
    case "$f" in
        std/rt_windows*|std/rt_net_windows*) target=windows-x64 ;;
        std/rt_android_arm64*) target=android-arm64 ;;
        std/rt_linux*|std/rt_net_linux*|std/rt_ui_gtk*|std/rt_fs_sys_time*) target=linux-x64 ;;
        std/rt_darwin_ios*) target=ios-arm64 ;;
        std/rt_darwin*|std/rt_net_darwin*|std/rt_ui_appkit*) target=macos-arm64 ;;
        std/rt_web*|std/rt_net_web*|std/rt_ui_browser*|std/rt_ui_web*) target=web ;;
        std/rt_ui_*) target=linux-x64 ;;
        *) target=native ;;
    esac
    "$stage2" check "$f" --target "$target" >/dev/null
done
echo "==> Verification passed on $host"
