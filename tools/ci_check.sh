#!/bin/sh
# Quality gate for PRs and local runs: fmt --check, lint, strict FFI audit and
# differential fuzzing. Intended to be run alongside `bootstrap/build.sh --verify`.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"
GRACE="${GRACE:-$ROOT/build/grace}"
FUZZ_COUNT="${FUZZ_COUNT:-200}"
if [ ! -x "$GRACE" ]; then
    echo "error: $GRACE not found; run 'sh bootstrap/build.sh' first" >&2
    exit 1
fi

# Upstream baseline files that are not yet fmt-clean. Remove from this list once
# upstream formats them; every other compiler/std source must be fmt-clean.
fmt_exempt() {
    case "$1" in
        compiler/checker.grace|compiler/mir_lower.grace|compiler/parser.grace) return 0 ;;
    esac
    return 1
}

# std/rt_* are trusted host-ABI platform runtimes with raw extern declarations.
# They are exercised on their native hosts by `bootstrap/build.sh --verify`,
# not by the per-file lint / strict-ffi audit below.
is_platform_runtime() {
    case "$1" in
        std/rt_*) return 0 ;;
    esac
    return 1
}

echo "==> fmt --check"
for f in compiler/*.grace std/*.grace; do
    if fmt_exempt "$f"; then continue; fi
    if ! "$GRACE" fmt --check "$f" >/dev/null 2>&1; then
        echo "FAIL: fmt --check $f" >&2
        exit 1
    fi
done

echo "==> lint"
for f in compiler/*.grace std/*.grace; do
    if is_platform_runtime "$f"; then continue; fi
    if ! "$GRACE" lint "$f" >/dev/null 2>&1; then
        echo "FAIL: lint $f" >&2
        "$GRACE" lint "$f" >&2
        exit 1
    fi
done

echo "==> audit --strict-ffi"
for f in compiler/*.grace std/*.grace; do
    if is_platform_runtime "$f"; then continue; fi
    if ! "$GRACE" audit "$f" --strict-ffi >/dev/null 2>&1; then
        echo "FAIL: audit --strict-ffi $f" >&2
        "$GRACE" audit "$f" --strict-ffi >&2
        exit 1
    fi
done

echo "==> arena budget trap"
arena_tmp="$(mktemp -d)"
trap 'rm -rf "$arena_tmp"' EXIT
cat > "$arena_tmp/over.grace" <<'GRACE'
use std.arena
fn main() {
    var a = arena.with_capacity(16)
    let _ = a.alloc(16)
    let _ = a.alloc(8)
}
GRACE
if arena_out="$("$GRACE" run "$arena_tmp/over.grace" 2>&1)"; then
    echo "FAIL: arena budget overrun did not trap" >&2
    exit 1
fi
case "$arena_out" in
    *arena_budget_exceeded*) ;;
    *) echo "FAIL: unexpected arena budget output: $arena_out" >&2; exit 1 ;;
esac

echo "==> diff_fuzz (--count $FUZZ_COUNT)"
python3 "$ROOT/tools/diff_fuzz.py" --grace "$GRACE" --count "$FUZZ_COUNT" --seed 42 --jobs 4
echo "==> All quality checks passed"
