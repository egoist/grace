#!/bin/sh
# Verify cross-target code generation and executable formats.
#
# This checks that the compiler emits well-formed ELF, Mach-O, PE, Wasm and web
# bundles for every supported target. It does NOT execute foreign binaries;
# Some targets are executed for real by verify_target_run.sh; the rest still
# require the target OS/architecture or an emulator.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"
GRACE="${GRACE:-$ROOT/build/grace}"
if [ ! -x "$GRACE" ]; then
    echo "error: $GRACE not found; run 'sh bootstrap/build.sh' first" >&2
    exit 1
fi
if ! command -v file >/dev/null 2>&1; then
    echo "error: 'file' command is required" >&2
    exit 1
fi

OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT

check_format() {
    path="$1"
    pattern="$2"
    info="$(file "$path")"
    if ! printf '%s\n' "$info" | grep -qi "$pattern"; then
        echo "FAIL: $path -> $info (expected pattern: $pattern)" >&2
        return 1
    fi
    echo "ok: $path -> $info"
}

echo "==> Cross-compiling the self-hosted compiler"
for target in linux-x64 linux-arm64 linux-x64-musl linux-arm64-musl \
              macos-x64 macos-arm64 ios-arm64 ios-sim android-arm64 \
              windows-x64 windows-arm64; do
    out="$OUT/grace-$target"
    case "$target" in windows-*) out="$out.exe" ;; esac
    "$GRACE" build compiler/main.grace --target "$target" -o "$out" >/dev/null
    case "$target" in
        linux-x64|linux-x64-musl)     check_format "$out" 'ELF 64-bit.*x86-64' ;;
        linux-arm64|linux-arm64-musl|android-arm64) check_format "$out" 'ELF 64-bit.*ARM aarch64' ;;
        macos-x64)    check_format "$out" 'Mach-O 64-bit executable x86_64' ;;
        macos-arm64|ios-arm64|ios-sim) check_format "$out" 'Mach-O 64-bit executable arm64' ;;
        windows-x64)  check_format "$out" 'PE32[+] executable.*x86-64' ;;
        windows-arm64) check_format "$out" 'PE32[+] executable.*Aarch64' ;;
    esac
done

echo "==> WebAssembly module"
"$GRACE" build examples/wasm_math.grace --target wasm32 -o "$OUT/math.wasm" >/dev/null
check_format "$OUT/math.wasm" 'WebAssembly'

echo "==> Full-stack web bundle"
"$GRACE" build examples/fullstack_app.grace --target web --release -o "$OUT/web-app" >/dev/null
if [ ! -x "$OUT/web-app/server" ] || [ ! -d "$OUT/web-app/public" ]; then
    echo "FAIL: web bundle is missing server binary or public directory" >&2
    exit 1
fi
echo "ok: web bundle -> server + public/"

echo "==> All cross-target artifacts verified (see verify_target_run.sh for target-side execution)"
