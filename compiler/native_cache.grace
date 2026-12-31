// Whole-program caches. Check results require a full parse, and executables
// also require a full check. Both use the exact inputs parsed this run.
use std.collections.{StrMap}
use std.crypto
use std.crypto_pure.{Sha256}
use std.enc
use std.fs
use std.io
use std.str
use std.sys
use std.sync.{AtomicI64}
use std.thread
use std.thread.{Thread}
use compiler.par.{par_worker_count, par_run}
use compiler.ast.*
use compiler.gmeta.{gmeta_cache_root_ro, gmeta_unescape}
use compiler.native_target.{NATIVE_WEB}
use compiler.pkg.{pkg_find_root}

// Compiler processes can build several programs (e.g. grace test). Compute
// the identity once, including embedded std and runtime implementation bytes.
static mut compiler_digest: str = ""
static mut g_bg_id_started: i64 = 0
static mut g_bg_id_thread:  Thread = 0
static mut g_bg_exe:        str = ""
static mut g_bg_size:       i64 = 0
static mut g_bg_lsize:      i64 = 0
static mut g_bg_linux:      i64 = 0
static mut g_bg_digest:     str = ""
static mut g_cache_link_libs: str = ""

pub fn native_cache_set_link_libs(libs_csv: str) {
    g_cache_link_libs = str.concat(libs_csv, "")
}

// Hash independent, fixed-size leaves over the same read-only image. The root
// covers its byte length and the ordered leaf digests, so scheduling, CPU count
// or an unavailable worker cannot affect the key.
const IMAGE_CHUNK: i64 = 524288

fn hash_chunk(image: Bytes, mut leaf: Sha256, mut leaves: Bytes, i: i64) {
    let off = i * IMAGE_CHUNK
    let remain = image.len() - off
    leaf.reset()
    leaf.update_slice(image, off, if remain < IMAGE_CHUNK { remain } else { IMAGE_CHUNK })
    let digest = leaf.finalize()
    leaves.copy_from(8 + i * 32, digest, 0, 32)
}

fn image_digest_raw(image: Bytes) -> Bytes {
    let count = (image.len() + IMAGE_CHUNK - 1) / IMAGE_CHUNK
    var leaves = Bytes.zeroed(8 + count * 32)
    leaves.write_u64_le(0, image.len())
    // Initialize the hash tables & CPUID SHA-NI dispatch before publishing any jobs.
    let _ = crypto.sha256_raw(Bytes.new())
    let nw = par_worker_count(count, 1)
    if nw > 1 && count > 1 {
        let next_i = AtomicI64.new(0)
        par_run(nw, |_wid: i64| {
            var leaf = Sha256.new()
            while true {
                let index = next_i.fetch_add(1)
                if index >= count { break }
                hash_chunk(image, mut leaf, mut leaves, index)
            }
        })
        next_i.free()
    } else {
        var leaf = Sha256.new()
        for i in 0..count { hash_chunk(image, mut leaf, mut leaves, i) }
    }
    crypto.sha256_raw(leaves)
}

fn image_digest_seq(image: Bytes) -> str {
    let count = (image.len() + IMAGE_CHUNK - 1) / IMAGE_CHUNK
    var leaves = Bytes.zeroed(8 + count * 32)
    leaves.write_u64_le(0, image.len())
    var leaf = Sha256.new()
    for i in 0..count { hash_chunk(image, mut leaf, mut leaves, i) }
    enc.hex_encode_bytes(crypto.sha256_raw(leaves))
}

fn image_digest(image: Bytes) -> str {
    enc.hex_encode_bytes(image_digest_raw(image))
}

fn launcher_path() -> str {
    let arg = sys.arg(0)
    if arg.contains("/") || arg.contains("\\") { return arg }
    sys.find_in_path(arg)
}

/// Returns `true` when caching is enabled and `<cache>/native` does not yet exist
/// (so a lookup is guaranteed to miss, allowing identity hashing to overlap with compilation).
pub fn native_cache_is_cold() -> bool with fs.Read {
    if sys.has_env("GRACE_NO_CACHE") { return false }
    let root = gmeta_cache_root_ro()
    if root == fs.path_join(sys.temp_dir(), "grace-cache") { return false }
    !fs.is_dir(fs.path_join(root, "native"))
}

fn bg_identity_worker() -> i64 with fs.Read {
    let image = fs.read_bytes(g_bg_exe)
    if image.len() == 0 || (image.len() != g_bg_size && (g_bg_linux == 0 || image.len() != g_bg_lsize)) {
        return 0
    }
    g_bg_digest = image_digest_seq(image)
    1
}

/// Starts hashing the running compiler executable on a single background OS thread
/// so cold builds pay zero wall-clock wait for `compiler_identity()`.
pub fn native_cache_prefetch_identity() with fs.Read {
    if str.len(compiler_digest) > 0 || g_bg_id_started != 0 { return }
    if sys.cpu_count() <= 1 { return }
    let linux = sys.os() == "linux" || sys.os() == "android"
    let exe = if linux { "/proc/self/exe" } else { launcher_path() }
    if str.len(exe) == 0 { return }
    let size = fs.file_size(exe)
    if size <= 0 { return }
    let lsize = if linux { fs.file_size(launcher_path()) } else { size }
    // Pre-initialize SHA-256 constants & hardware CPUID state on main thread before spawn.
    let _ = crypto.sha256_raw(Bytes.new())
    g_bg_exe = exe
    g_bg_size = size
    g_bg_lsize = lsize
    g_bg_linux = if linux { 1 } else { 0 }
    g_bg_digest = ""
    let t = thread.spawn(|| -> i64 { bg_identity_worker() })
    if t.is_valid() {
        g_bg_id_thread = t
        g_bg_id_started = 1
    }
}

/// Joins any in-flight background `compiler_identity()` worker and publishes its digest.
pub fn native_cache_await_identity() {
    if g_bg_id_started == 0 { return }
    let _ = g_bg_id_thread.join()
    g_bg_id_started = 0
    if str.len(g_bg_digest) == 64 {
        compiler_digest = g_bg_digest
    }
}

fn compiler_identity() -> str with fs.Read {
    if g_bg_id_started != 0 { native_cache_await_identity() }
    if str.len(compiler_digest) > 0 { return compiler_digest }
    // /proc identifies the running image even after an atomic self-update.
    let linux = sys.os() == "linux" || sys.os() == "android"
    let exe = if linux { "/proc/self/exe" } else { launcher_path() }
    if str.len(exe) == 0 { return "" }
    let size = fs.file_size(exe)
    if size <= 0 { return "" }
    let image = fs.read_bytes(exe)
    // Under qemu-user, open("/proc/self/exe") reads the guest image but
    // stat on that path may describe the host emulator. Keep hashing the
    // running image and require a complete read in either case.
    if image.len() == 0 || (image.len() != size && (!linux || image.len() != fs.file_size(launcher_path()))) {
        return ""
    }
    compiler_digest = image_digest(image)
    compiler_digest
}

fn key_field(mut key: Bytes, value: str) {
    key.push_u64_le(str.len(value))
    key.push_str(value)
}

fn program_cache_path(
    path: str, level: i64, checked: bool, tests: bool, target: i64, triple: str, check_only: bool,
) -> str with fs.Read {
    if sys.has_env("GRACE_NO_CACHE") || path == "<repl>" || g_mod_count == 0 { return "" }
    // Neither a successful check nor an executable should come from a shared temp directory.
    let root = gmeta_cache_root_ro()
    if root == fs.path_join(sys.temp_dir(), "grace-cache") { return "" }
    let compiler = compiler_identity()
    if str.len(compiler) != 64 { return "" }

    var key = Bytes.with_capacity(256 + 144 * g_mod_count)
    key.push_str(if check_only { "grace-check-v1" } else { "grace-native-v1" })
    key_field(mut key, compiler)
    key_field(mut key, path)
    key_field(mut key, fs.abs_path(path))
    key_field(mut key, triple)
    key.push_u64_le(target)
    key.push_u64_le(level)
    key.push(if checked { 1 } else { 0 })
    key.push(if tests { 1 } else { 0 })
    // Test runners can be compiled with `--filter SUBSTR`; keep their cached
    // executables separate from unfiltered and differently filtered runs.
    if tests { key_field(mut key, g_ast_test_filter) }
    if !check_only && str.len(g_cache_link_libs) > 0 {
        key_field(mut key, g_cache_link_libs)
    }
    key.push_u64_le(g_mod_count)
    // The parser records modules in deterministic discovery order, including
    // implicit runtime modules. Reopening a source or include here would race
    // edits made between parsing and code generation.
    var i = 0
    while i < g_mod_count {
        let source = g_mod_src_hash.get(i)
        if g_mod_from_gmeta[i] != 0 || str.len(source) != 64 { return "" }
        key_field(mut key, g_mod_key.get(i))
        key_field(mut key, g_mod_fpath.get(i))
        key_field(mut key, source)
        key_field(mut key, g_mod_deps_str.get(i))
        key_field(mut key, g_mod_incs_str.get(i))
        i += 1
    }
    let digest = crypto.sha256_bytes(key)
    if check_only { return fs.path_join(fs.path_join(root, "check"), digest + ".gcheck") }
    fs.path_join(fs.path_join(root, "native"), digest + ".gexe")
}

pub fn native_cache_path(
    path: str, level: i64, checked: bool, tests: bool, target: i64, triple: str,
) -> str with fs.Read {
    program_cache_path(path, level, checked, tests, target, triple, false)
}

pub fn check_cache_path(path: str, target: i64) -> str with fs.Read {
    if g_mod_count == 0 || g_diag_sev.len() != 0 { return "" }
    program_cache_path(path, 0, false, false, target, "", true)
}

// Bind the checksum to the key so that a misplaced entry is also a miss.
// A single atomic rename publishes both payload and checksum.
fn cache_checksum(cache: str, body: Bytes) -> Bytes {
    var digest = if body.len() >= IMAGE_CHUNK * 2 {
        image_digest_raw(body)
    } else {
        crypto.sha256_raw(body)
    }
    digest.push_str(fs.path_stem(cache))
    crypto.sha256_raw(digest)
}

fn publish(path: str, body: Bytes, executable: bool) -> bool with fs.Write {
    let dir = fs.path_parent(path)
    if str.len(dir) > 0 && !fs.mkdir_all(dir) { return false }
    let tmp = fs.path_join(dir, ".grace-" + enc.hex_encode_bytes(crypto.random_bytes(16)))
    if fs.write_bytes(tmp, body) && (!executable || fs.chmod_exec(tmp)) && fs.rename(tmp, path) {
        return true
    }
    let _ = fs.remove(tmp)
    false
}

fn read_entry(cache: str) -> Bytes with fs.Read {
    if str.len(cache) == 0 || !fs.is_file(cache) { return Bytes.new() }
    var entry = fs.read_bytes(cache)
    let size = entry.len() - 32
    if size <= 0 { return Bytes.new() }
    var expected = Bytes.zeroed(32)
    expected.copy_from(0, entry, size, 32)
    entry.truncate(size)
    if !expected.eq(cache_checksum(cache, entry)) { return Bytes.new() }
    entry
}

fn store_entry(cache: str, mut body: Bytes) with fs.Write {
    let checksum = cache_checksum(cache, body)
    body.push_bytes(checksum)
    // A read-only or full cache must not fail an otherwise successful command.
    let _ = publish(cache, body, false)
}

pub fn native_cache_restore_ex(cache: str, out: str, executable: bool) -> bool with fs.Read + fs.Write {
    let entry = read_entry(cache)
    if entry.len() == 0 { return false }
    // Never hard-link a writable output to the cache or to another build.
    if !publish(out, entry, executable) { return false }
    if sys.has_env("GRACE_CACHE_TRACE") { io.eprintln("native cache hit " + cache) }
    true
}

pub fn native_cache_restore(cache: str, out: str) -> bool with fs.Read + fs.Write {
    native_cache_restore_ex(cache, out, true)
}

pub fn native_cache_store(cache: str, tmp: str) with fs.Read + fs.Write {
    if str.len(cache) == 0 { return }
    var body = fs.read_bytes(tmp)
    if body.len() == 0 || body.len() != fs.file_size(tmp) { return }
    store_entry(cache, mut body)
}

// A check hit can only answer the CLI's success summary. It never supplies
// symbols, AST nodes or proofs to code generation or other compiler clients.
pub struct CheckStats {
    checked: i64,
    bounds: i64,
    div0: i64,
    preconds: i64,
    refines: i64,
}

const CHECK_BYTES: i64 = 5 * 8

fn read_check_stats(cache: str, mut stats: CheckStats) -> bool with fs.Read {
    if str.len(cache) == 0 || fs.file_size(cache) != CHECK_BYTES + 32 { return false }
    let entry = read_entry(cache)
    if entry.len() != CHECK_BYTES { return false }
    stats.checked = entry.read_u64_le(0)
    stats.bounds = entry.read_u64_le(8)
    stats.div0 = entry.read_u64_le(16)
    stats.preconds = entry.read_u64_le(24)
    stats.refines = entry.read_u64_le(32)
    if sys.has_env("GRACE_CACHE_TRACE") { io.eprintln("check cache hit " + cache) }
    true
}

pub fn check_cache_restore(cache: str, mut stats: CheckStats) -> bool with fs.Read {
    if g_diag_sev.len() != 0 { return false }
    read_check_stats(cache, mut stats)
}

pub fn check_cache_store(cache: str, stats: CheckStats) with fs.Write {
    // Warnings also require a fresh check on every invocation.
    if str.len(cache) == 0 || g_diag_sev.len() != 0 { return }
    var body = Bytes.with_capacity(CHECK_BYTES + 32)
    body.push_u64_le(stats.checked)
    body.push_u64_le(stats.bounds)
    body.push_u64_le(stats.div0)
    body.push_u64_le(stats.preconds)
    body.push_u64_le(stats.refines)
    store_entry(cache, mut body)
}

// Pre-parse content-addressed fast-path manifests (`<cache>/fast/<key>.gfast`).
// Every local source file, `include_str` asset, and package manifest is verified
// live via SHA-256 before restoring the exact content-addressed `.gexe`/`.gcheck`.
pub struct NativeFastHit {
    pub srv_fns: i64,
}

struct FastResolved {
    cache: str,
    srv_fns: i64,
}

fn fast_manifest_path(
    path: str, level: i64, checked: bool, tests: bool, target: i64, triple: str,
    check_only: bool, pkg_root: str,
) -> str with fs.Read {
    if sys.has_env("GRACE_NO_CACHE") || path == "<repl>" { return "" }
    let root = gmeta_cache_root_ro()
    if root == fs.path_join(sys.temp_dir(), "grace-cache") { return "" }
    let compiler = compiler_identity()
    if str.len(compiler) != 64 { return "" }

    var key = Bytes.with_capacity(320)
    key.push_str(if check_only { "grace-fast-check-v1" } else { "grace-fast-native-v1" })
    key_field(mut key, compiler)
    key_field(mut key, path)
    key_field(mut key, fs.abs_path(path))
    key_field(mut key, sys.cwd())
    key_field(mut key, pkg_root)
    key_field(mut key, triple)
    key.push_u64_le(target)
    key.push_u64_le(level)
    key.push(if checked { 1 } else { 0 })
    key.push(if tests { 1 } else { 0 })
    if tests { key_field(mut key, g_ast_test_filter) }
    if !check_only && str.len(g_cache_link_libs) > 0 {
        key_field(mut key, g_cache_link_libs)
    }
    let digest = crypto.sha256_bytes(key)
    fs.path_join(fs.path_join(root, "fast"), digest + ".gfast")
}

fn fast_add_file(
    fpath: str, hash: str, mut fpaths: StrVec, mut fhashes: StrVec, mut seen: StrMap,
) -> bool {
    if str.len(fpath) == 0 || str.len(hash) != 64 { return false }
    let existing = seen.get_or(fpath, -1)
    if existing >= 0 {
        return str.eq(fhashes.get(existing), hash)
    }
    seen.insert(fpath, fpaths.len())
    fpaths.push(fpath)
    fhashes.push(hash)
    true
}

fn fast_store_manifest(
    path: str, level: i64, checked: bool, tests: bool, target: i64, triple: str,
    check_only: bool, cache: str, srv_fns: i64,
) with fs.Read + fs.Write {
    if str.len(cache) == 0 || g_mod_count == 0 { return }
    if check_only && g_diag_sev.len() != 0 { return }

    // Require every module in the build to come from full source with valid SHA-256.
    var i: i64 = 0
    while i < g_mod_count {
        if g_mod_from_gmeta[i] != 0 || str.len(g_mod_src_hash.get(i)) != 64 { return }
        i += 1
    }

    let pkg_root = pkg_find_root(fs.path_parent(path))
    let manifest = fast_manifest_path(path, level, checked, tests, target, triple, check_only, pkg_root)
    if str.len(manifest) == 0 { return }

    var fpaths = StrVec.with_capacity(g_mod_count + 8)
    var fhashes = StrVec.with_capacity(g_mod_count + 8)
    var seen = StrMap.with_capacity(g_mod_count + 8)

    // Record every non-embedded local module (`1..g_mod_count-1`). Module 0 is
    // verified directly against the in-memory `src` passed by the caller.
    i = 1
    while i < g_mod_count {
        if !str.starts_with(g_mod_key.get(i), "std.") {
            if !fast_add_file(g_mod_fpath.get(i), g_mod_src_hash.get(i), mut fpaths, mut fhashes, mut seen) {
                return
            }
        }
        i += 1
    }

    // Record every `include_str` asset across all modules (`gmeta_escape(path) + "|" + sha256`).
    i = 0
    while i < g_mod_count {
        let incs = g_mod_incs_str.get(i)
        if str.len(incs) > 0 {
            let lines = str.split(incs, "\n")
            var li: i64 = 0
            while li < lines.len() {
                let entry = lines.get(li)
                let elen = str.len(entry)
                if elen < 66 || str.byte_at(entry, elen - 65) != 124 { return }
                let raw_p = gmeta_unescape(str.slice(entry, 0, elen - 65))
                let inc_h = str.slice(entry, elen - 64, elen)
                if !fast_add_file(raw_p, inc_h, mut fpaths, mut fhashes, mut seen) { return }
                li += 1
            }
        }
        i += 1
    }

    // Bind `package.grace` and `grace.lock` when resolving inside a package.
    var has_lock: i64 = 0
    if str.len(pkg_root) > 0 {
        let pkg_file = fs.path_join(pkg_root, "package.grace")
        if fs.is_file(pkg_file) {
            let ph = crypto.sha256_bytes(fs.read_bytes(pkg_file))
            if !fast_add_file(pkg_file, ph, mut fpaths, mut fhashes, mut seen) { return }
        }
        let lock_file = fs.path_join(pkg_root, "grace.lock")
        if fs.is_file(lock_file) {
            has_lock = 1
            let lh = crypto.sha256_bytes(fs.read_bytes(lock_file))
            if !fast_add_file(lock_file, lh, mut fpaths, mut fhashes, mut seen) { return }
        }
    }

    var body = Bytes.with_capacity(256 + fpaths.len() * 128)
    body.push_str("GFAST1")
    body.push(has_lock)
    body.push(if check_only { 1 } else { 0 })
    body.push_u64_le(srv_fns)
    key_field(mut body, cache)
    body.push_str(g_mod_src_hash.get(0))
    body.push_u64_le(fpaths.len())
    var fi: i64 = 0
    while fi < fpaths.len() {
        key_field(mut body, fpaths.get(fi))
        body.push_str(fhashes.get(fi))
        fi += 1
    }
    store_entry(manifest, mut body)
}

fn fast_lookup_manifest(
    path: str, src: str, level: i64, checked: bool, tests: bool, target: i64, triple: str,
    check_only: bool, mut out_hit: FastResolved,
) -> bool with fs.Read {
    if sys.has_env("GRACE_NO_CACHE") || path == "<repl>" { return false }
    let root = gmeta_cache_root_ro()
    if !fs.is_dir(fs.path_join(root, "fast")) { return false }
    let pkg_root = pkg_find_root(fs.path_parent(path))
    let manifest = fast_manifest_path(path, level, checked, tests, target, triple, check_only, pkg_root)
    if str.len(manifest) == 0 { return false }
    let body = read_entry(manifest)
    let blen = body.len()
    if blen < 96 { return false }
    if !body.slice_eq_str(0, 6, "GFAST1") { return false }
    let has_lock = body[6]
    let is_chk = body[7]
    if is_chk != (if check_only { 1 } else { 0 }) { return false }
    if str.len(pkg_root) > 0 && has_lock == 0 {
        if fs.is_file(fs.path_join(pkg_root, "grace.lock")) { return false }
    }

    let srv_fns = body.read_u64_le(8)
    let cache_len = body.read_u64_le(16)
    var pos: i64 = 24
    if cache_len <= 0 || pos + cache_len + 64 + 8 > blen { return false }
    let cache_path = body.slice_str(pos, cache_len)
    pos += cache_len
    if !fs.is_file(cache_path) { return false }

    // Verify entry source content without re-reading the entry file from disk.
    let entry_hash = crypto.sha256_str(src)
    if !body.slice_eq_str(pos, 64, entry_hash) { return false }
    pos += 64

    let n_files = body.read_u64_le(pos)
    pos += 8
    if n_files < 0 { return false }
    var fi: i64 = 0
    while fi < n_files {
        if pos + 8 > blen { return false }
        let plen = body.read_u64_le(pos)
        pos += 8
        if plen <= 0 || pos + plen + 64 > blen { return false }
        let fpath = body.slice_str(pos, plen)
        pos += plen
        if !fs.is_file(fpath) { return false }
        let data = fs.read_bytes(fpath)
        if !body.slice_eq_str(pos, 64, crypto.sha256_bytes(data)) { return false }
        pos += 64
        fi += 1
    }
    if pos != blen { return false }
    out_hit.cache = cache_path
    out_hit.srv_fns = srv_fns
    true
}

pub fn native_cache_fast_restore(
    path: str, src: str, out: str, level: i64, checked: bool, tests: bool,
    target: i64, triple: str, mut hit: NativeFastHit,
) -> bool with fs.Read + fs.Write {
    var resolved = FastResolved { cache: "", srv_fns: 0 }
    if !fast_lookup_manifest(path, src, level, checked, tests, target, triple, false, mut resolved) {
        return false
    }
    if !native_cache_restore_ex(resolved.cache, out, target != NATIVE_WEB) {
        return false
    }
    hit.srv_fns = resolved.srv_fns
    true
}

pub fn native_cache_fast_store(
    path: str, level: i64, checked: bool, tests: bool, target: i64, triple: str,
    cache: str, srv_fns: i64,
) with fs.Read + fs.Write {
    fast_store_manifest(path, level, checked, tests, target, triple, false, cache, srv_fns)
}

pub fn check_cache_fast_restore(
    path: str, src: str, target: i64, mut stats: CheckStats,
) -> bool with fs.Read {
    var resolved = FastResolved { cache: "", srv_fns: 0 }
    if !fast_lookup_manifest(path, src, 0, false, false, target, "", true, mut resolved) {
        return false
    }
    read_check_stats(resolved.cache, mut stats)
}

pub fn check_cache_fast_store(path: str, target: i64, cache: str) with fs.Read + fs.Write {
    fast_store_manifest(path, 0, false, false, target, "", true, cache, 0)
}
