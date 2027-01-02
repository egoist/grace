#!/bin/sh
# Quality gate for PRs and local runs: fmt --check, lint, strict FFI audit,
# differential fuzzing of programs and proofs, and opt-check. Intended to be run alongside `bootstrap/build.sh --verify`.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"
GRACE="${GRACE:-$ROOT/build/grace}"
FUZZ_COUNT="${FUZZ_COUNT:-200}"
PROOF_FUZZ_COUNT="${PROOF_FUZZ_COUNT:-100}"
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

# std/rt_ui_browser.grace is the browser implementation of the virtual module
# `std.rt_ui_ssr`. On a native host, `grace lint` resolves `std.rt_ui_ssr` to
# the native SSR module, so two `type_mismatch` diagnostics are expected from
# host-target resolution (NuiServer / NuiFetch have different native fields).
# Allow ONLY this exact diagnostic output (fail-closed on any change) and
# additionally require a full semantic check under its real `--target web`.
lint_rt_ui_browser_expected() {
    cat <<'EOF'
error[type_mismatch]: assignment to field `server`: expected `NuiServer`, found `NuiServer`
  --> std/rt_ui_browser.grace:42:5
   |
42 |     a.server = NuiServer { next_request: 1 }
   |     ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
error[type_mismatch]: argument type mismatch for `Vec.push`: expected `NuiFetch`, found `NuiFetch`
  --> std/rt_ui_browser.grace:74:20
   |
74 |     a.fetches.push(NuiFetch { id: id, cb: cb, status: 0, response: 0 })
   |                    ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
EOF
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
    if "$GRACE" lint "$f" >/dev/null 2>&1; then
        continue
    fi
    if [ "$f" = "std/rt_ui_browser.grace" ]; then
        actual=$("$GRACE" lint "$f" 2>&1 || true)
        expected=$(lint_rt_ui_browser_expected)
        if [ "$actual" != "$expected" ]; then
            echo "FAIL: lint $f (host-target exception output changed)" >&2
            printf '%s\n' "$actual" >&2
            exit 1
        fi
        if ! "$GRACE" check "$f" --target web >/dev/null 2>&1; then
            echo "FAIL: check $f --target web (browser platform gate)" >&2
            "$GRACE" check "$f" --target web >&2
            exit 1
        fi
        echo "  known host-target resolution exception: $f (exact diagnostics attested, --target web check ok)"
        continue
    fi
    echo "FAIL: lint $f" >&2
    "$GRACE" lint "$f" >&2
    exit 1
done

echo "==> audit --strict-ffi"
for f in compiler/*.grace std/*.grace; do
    # std/rt_* use raw host-ABI `extern "C"` blocks; their explicit per-symbol
    # and per-effect baseline is enforced by `tools/rt_ffi_audit.py` below
    # instead of a whole-directory skip.
    case "$f" in std/rt_*) continue ;; esac
    if ! "$GRACE" audit "$f" --strict-ffi >/dev/null 2>&1; then
        echo "FAIL: audit --strict-ffi $f" >&2
        "$GRACE" audit "$f" --strict-ffi >&2
        exit 1
    fi
done

echo "==> rt_ffi_baseline"
python3 "$ROOT/tools/rt_ffi_audit.py" --check
python3 "$ROOT/tools/rt_ffi_audit.py" --selftest

echo "==> lsp_smoke"
python3 "$ROOT/tools/lsp_smoke.py"
echo "==> lsp_semantic_smoke"
python3 "$ROOT/tools/lsp_semantic_smoke.py"

echo "==> diff_fuzz (--count $FUZZ_COUNT)"
python3 "$ROOT/tools/diff_fuzz.py" --grace "$GRACE" --count "$FUZZ_COUNT" --seed 42 --jobs 4
echo "==> proof_fuzz (--count $PROOF_FUZZ_COUNT)"
python3 "$ROOT/tools/diff_fuzz.py" --proofs --grace "$GRACE" --count "$PROOF_FUZZ_COUNT" --seed 42 --jobs 4
if [ "$(uname -s)" = Linux ]; then
    # Not every std module: a few return addresses or read raw memory (docs/guide-build.md)
    echo "==> opt-check"
    "$GRACE" opt-check tests/opt_check_sample.grace std/str.grace std/math.grace std/json_pure.grace \
        std/collections.grace std/time.grace examples/simd_toml_parser.grace
fi

echo "==> security_baseline"
sh "$ROOT/tools/security_baseline.sh"

echo "==> release_attest selftest"
python3 "$ROOT/tools/release_attest.py" selftest

echo "==> api surface determinism"
api_tmp=$(mktemp -d)
trap 'rm -rf "$api_tmp"' EXIT
"$GRACE" api surface "$ROOT/std" --out "$api_tmp/a.jsonl"
"$GRACE" api surface "$ROOT/std" --out "$api_tmp/b.jsonl"
cmp -s "$api_tmp/a.jsonl" "$api_tmp/b.jsonl" || { echo "FAIL: api surface is not deterministic" >&2; exit 1; }
"$GRACE" api diff "$api_tmp/a.jsonl" "$api_tmp/b.jsonl" --strict
echo "==> All quality checks passed"
