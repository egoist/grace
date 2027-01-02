#!/bin/sh
# Reproducible security baseline for TLS / crypto / SQLite / manifest guardrails.
# Complements `bootstrap/build.sh --verify` with a focused gate suitable for
# nightly runs and external security audits. Includes seeded crypto differential
# fuzzing against Python/hashlib/RFC oracles for reproducibility.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"
GRACE="${GRACE:-$ROOT/build/grace}"
if [ ! -x "$GRACE" ]; then
    echo "error: $GRACE not found; run 'sh bootstrap/build.sh' first" >&2
    exit 1
fi

SUITES="
tests/std_crypto_pure_tests.grace
tests/crypto_pure_threads_tests.grace
tests/tls_net_tests.grace
tests/tls_revocation_tests.grace
tests/native_rt_core_tls_tests.grace
tests/postgres_tls_tests.grace
tests/sqlite_integrity_tests.grace
tests/sqlite_wal_codec_tests.grace
tests/sqlite_pager_tests.grace
tests/sqlite_foreign_key_tests.grace
tests/prod_guardrails_tests.grace
tests/trap_location_tests.grace
tests/trap_backtrace_tests.grace
tests/http_limits_tests.grace
tests/pkg_dep_grants_tests.grace
tests/pkg_grants_transitive_tests.grace
tests/pkg_grant_lock_tests.grace
tests/pkg_grant_perhop_tests.grace
tests/pkg_grant_graph_tests.grace
tests/pkg_dep_import_confine_tests.grace
tests/post_v05_diagnostics_tests.grace
tests/stdlib_signature_tests.grace
"

echo "==> security baseline suites"
for f in $SUITES; do
    if ! GRACE_TEST_BIN="$GRACE" "$GRACE" test "$f" >/dev/null 2>&1; then
        echo "FAIL: $f" >&2
        GRACE_TEST_BIN="$GRACE" "$GRACE" test "$f" >&2 || true
        exit 1
    fi
done

echo "==> rt_ffi_audit baseline & selftest"
python3 "$ROOT/tools/rt_ffi_audit.py" --check
python3 "$ROOT/tools/rt_ffi_audit.py" --selftest

echo "==> reproducible crypto differential fuzz (seed 42)"
python3 "$ROOT/tools/diff_fuzz.py" --grace "$GRACE" --crypto-audit --seed 42

echo "==> strict-prod manifest baseline"
TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT INT TERM
mkdir -p "$TMPD/src"
cat > "$TMPD/package.grace" <<'EOF'
Package {
    name: "prod_baseline"
    version: "0.1.0"
    entry: "src/main.grace"
    caps: []
    ffi: .Deny
    arith: .Trap
    hash: .Secure
    deps: {}
}
EOF
printf 'fn main() -> i64 { 0 }\n' > "$TMPD/src/main.grace"
if ! "$GRACE" audit "$TMPD/src/main.grace" --strict-ffi --strict-prod >/dev/null 2>&1; then
    echo "FAIL: strict-prod manifest baseline" >&2
    "$GRACE" audit "$TMPD/src/main.grace" --strict-ffi --strict-prod >&2 || true
    exit 1
fi

echo "==> Security baseline passed"
