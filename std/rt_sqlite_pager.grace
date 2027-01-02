// Persistent SQLite snapshots. Lock bytes and rollback record checksums
// follow SQLite's on-disk protocol. Locks are held only while taking a
// snapshot or publishing it, except for BEGIN IMMEDIATE reservations.
use std.rt_fs_sys_time.{sql_open, sql_close, sql_lock, sql_size, sql_file_stamp, sql_read, sql_read_into, sql_read_at, sql_write, sql_write_slice, sql_sync, sql_data_sync, sql_truncate, sql_sync_parent}
use std.rt_sqlite_wal.{wal_replay_count, wal_locate, wal_transaction, wal_transaction_dirty, wal_transaction_dirty_into, changed_pages, wal_index_sum}
use std.rt_os.{os_monotonic_ns, os_sleep_ns, os_discard, os_sparse}
use std.rt_alloc.{grace_alloc_sparse, grace_free}
use std.crypto
use std.enc
use std.str

const PENDING: i64 = 0x40000000
const RESERVED: i64 = 0x40000001
const SHARED: i64 = 0x40000002
const BUSY: i64 = 5
const IOERR: i64 = 10
const CORRUPT: i64 = 11
const CANTOPEN: i64 = 14
const MAGIC: i64 = 0xd9d505f920a163d7
const MARK_HDR_LEN: i64 = 192
const MARK_SYNCED: i64 = 1
const MARK_DIRTY_MAP: i64 = 2
const MARK_DELETE_MODE: i64 = 4
const MARK_HAS_HASH: i64 = 8
const MARK_QUIET: i64 = 16 // a WAL database without any frames in its log

// Databases from this size on are read page by page, see PageMap
const SPARSE_MIN: i64 = 262144
const SPARSE_KEEP: i64 = 262144
const SPARSE_ROOM: i64 = 1048576

// Each descriptor owns its locks (OFD locks on Unix, LockFileEx on
// Windows), so independent handles in one process contend just like peers.
fn retry(start: i64, ms: i64) -> bool {
    if ms <= 0 || (os_monotonic_ns() - start) / 1000000 >= ms { return false }
    let _ = os_sleep_ns(1000000)
    true
}

pub fn pager_clock() -> i64 { os_monotonic_ns() }

// Waits a moment unless `ms` have passed since `start`, a pager_clock.
pub fn pager_retry(start: i64, ms: i64) -> bool { retry(start, ms) }

fn publish(path: str, data: Bytes) -> bool {
    let nonce = crypto.random_bytes(16)
    if nonce.len() != 16 { return false }
    let tmp = path + ".tmp-" + enc.hex_encode_bytes(nonce)
    let fd = sql_open(tmp, 2)
    if fd < 0 { return false }
    let ok = sql_write(fd, 0, data) && sql_data_sync(fd)
    sql_close(fd)
    if !ok || !__rt.fs_rename(tmp, path) {
        let _ = __rt.fs_remove(tmp)
        return false
    }
    sql_sync_parent(path)
}

// Create a brand-new WAL file directly (O_CREAT|O_EXCL) without a temp file
// rename. SQLite WAL recovery validates the 32B header checksum and every
// frame's rolling checksum, so any incomplete WAL written before a crash
// contributes zero committed frames and is safely ignored. Under
// synchronous=NORMAL (`sync == false`), defer fsync until checkpoint.
fn publish_wal(wal: str, frames: Bytes, sync: bool) -> bool {
    let fd = sql_open(wal, 2)
    if fd < 0 { return publish(wal, frames) }
    let ok = sql_write(fd, 0, frames) && (!sync || sql_data_sync(fd))
    sql_close(fd)
    if !ok {
        let _ = __rt.fs_remove(wal)
        return false
    }
    if !sync { return true }
    sql_sync_parent(wal)
}

pub fn pager_path(path: str) -> str {
    if path == "" { return "" }
    __rt.fs_abs_path(path)
}
pub fn pager_exists(path: str) -> bool { __rt.fs_exists(path) }

pub fn pager_backup(source: str, path: str, data: Bytes) -> bool {
    if path == "" || data.len() == 0 { return false }
    let target = pager_path(path)
    if target == "" || source == target { return false }
    // Keep the destination inode stable for peers that have it open.
    let fd = pager_reserve(path, 0)
    if fd < 0 { return false }
    defer { pager_release(fd) }
    if !lock_write(fd) { return false }
    defer { unlock_write(fd) }
    if has_file(path, "-journal") || has_file(path, "-wal") || has_file(path, "-shm") { return false }
    let n = sql_size(fd)
    if n < 0 { return false }
    let current = sql_read(fd, 0, n)
    if current.len() != n || (n > 0 && (n < 100 || !current.slice_eq_str(0, 15, "SQLite format 3"))) { return false }
    if n > 0 {
        // Backup images have a different change-counter history. Invalidate
        // cached pages and compiled schemas on every open destination handle.
        if data[20] != 0 { return false }
        var replacement = data.slice_copy(0, data.len())
        let next = current.read_u32_be(24) + 1
        replacement.write_u32_be(24, next)
        replacement.write_u32_be(92, next)
        replacement.write_u32_be(40, current.read_u32_be(40) + 1)
        return rollback_commit(fd, path, current, replacement) == 0
    }
    rollback_commit(fd, path, current, data) == 0
}

// Coalesce adjacent pages into one positioned zero-copy write. An interrupted
// checkpoint can leave the right length but only some of the new bytes,
// so always sync before retiring the recovery file. Use fdatasync when the
// file size did not change (saves unnecessary inode mtime metadata flushes).
fn persist(fd: i64, image: Bytes, dirty: Bytes, size: i64) -> bool {
    let n = image.len()
    let old_size = sql_size(fd)
    if old_size < 0 { return false }
    let pages = dirty.len()
    var off = 0
    while off < n {
        let pg = off / size
        if pg < pages && dirty[pg] == 0 { off += size; continue }
        let start = off
        while off < n && (off / size >= pages || dirty[off / size] != 0) { off += size }
        if off > n { off = n }
        if !sql_write_slice(fd, start, image, start, off - start) { return false }
    }
    if old_size == n { return sql_data_sync(fd) }
    (old_size < n || sql_truncate(fd, n)) && sql_sync(fd)
}

fn checksum(data: Bytes, off: i64, page: i64, seed: i64) -> i64 {
    var sum = seed
    var i = page - 200
    while i > 0 { sum += data[off + i]; i -= 200 }
    sum & 0xffffffff
}

// One complete synced journal segment. An empty original database has
// zero records and is restored by truncating back to zero.
pub fn rollback_image(before: Bytes) -> Bytes {
    journal_bytes(before, original_size(before), Bytes.new())
}

fn original_size(before: Bytes) -> i64 {
    var size = 4096
    if before.len() >= 100 {
        size = before.read_u16_be(16)
        if size == 1 { size = 65536 }
    }
    if size < 512 || (size & (size - 1)) != 0 || before.len() % size != 0 { return 0 }
    size
}

// SQLite's record checksum excludes the page number. Bind sparse page
// numbers and original length in unused header padding so that a damaged
// index cannot redirect recovery to another page.
fn index_sum(sum: i64, pg: i64) -> i64 { ((sum ^ pg) * 16777619) & 0xffffffff }

fn journal_bytes(before: Bytes, size: i64, dirty: Bytes) -> Bytes {
    if size == 0 { return Bytes.new() }
    let pages = before.len() / size
    let random = crypto.random_bytes(4)
    if random.len() != 4 { return Bytes.new() }
    let seed = random.read_u32_be(0)
    var j = Bytes.zeroed(4096)
    j.write_u64_be(0, MAGIC)
    let lock_page = PENDING / size + 1
    var count = 0
    var sum = index_sum(seed, pages)
    for i in 0..pages {
        if i + 1 == lock_page || (dirty.len() > 0 && dirty[i] == 0) { continue }
        count += 1
        sum = index_sum(sum, i + 1)
    }
    j.write_u32_be(8, count)
    if count < pages - (if pages >= lock_page { 1 } else { 0 }) {
        j.write_u32_be(28, 0x47524331)
        j.write_u32_be(32, sum)
    }
    j.write_u32_be(12, seed)
    j.write_u32_be(16, pages)
    j.write_u32_be(20, 4096)
    j.write_u32_be(24, size)
    j.reserve(count * (size + 8))
    for i in 0..pages {
        if i + 1 == lock_page || (dirty.len() > 0 && dirty[i] == 0) { continue }
        j.push_u32_be(i + 1)
        j.push_bytes_slice(before, i * size, size)
        j.push_u32_be(checksum(before, i * size, size, seed))
    }
    j
}

// Build a sparse rollback journal directly from saved original pages (0-based),
// sorted in ascending 1-based page order to match SQLite's journal format.
fn journal_bytes_sparse(old_pgs: Vec[i64], old_data: Bytes, pages: i64, size: i64) -> Bytes {
    let n_saved = old_pgs.len()
    if size == 0 || n_saved == 0 || old_data.len() != n_saved * size { return Bytes.new() }
    var order = Vec.with_capacity(n_saved)
    for i in 0..n_saved { order.push(i) }
    // Insertion sort tiny dirty page list by page number ascending.
    var i: i64 = 1
    while i < n_saved {
        let key = order[i]
        let key_pg = old_pgs[key]
        var j = i - 1
        while j >= 0 && old_pgs[order[j]] > key_pg {
            order[j + 1] = order[j]
            j -= 1
        }
        order[j + 1] = key
        i += 1
    }
    let random = crypto.random_bytes(4)
    if random.len() != 4 { return Bytes.new() }
    let seed = random.read_u32_be(0)
    var j = Bytes.zeroed(4096)
    j.write_u64_be(0, MAGIC)
    let lock_page = PENDING / size + 1
    var count = 0
    var sum = index_sum(seed, pages)
    for k in 0..n_saved {
        let pg1 = old_pgs[order[k]] + 1
        if pg1 == lock_page || pg1 < 1 || pg1 > pages { continue }
        count += 1
        sum = index_sum(sum, pg1)
    }
    if count == 0 { return Bytes.new() }
    j.write_u32_be(8, count)
    if count < pages - (if pages >= lock_page { 1 } else { 0 }) {
        j.write_u32_be(28, 0x47524331)
        j.write_u32_be(32, sum)
    }
    j.write_u32_be(12, seed)
    j.write_u32_be(16, pages)
    j.write_u32_be(20, 4096)
    j.write_u32_be(24, size)
    j.reserve(count * (size + 8))
    for k in 0..n_saved {
        let idx = order[k]
        let pg1 = old_pgs[idx] + 1
        if pg1 == lock_page || pg1 < 1 || pg1 > pages { continue }
        let off = idx * size
        j.push_u32_be(pg1)
        j.push_bytes_slice(old_data, off, size)
        j.push_u32_be(checksum(old_data, off, size, seed))
    }
    j
}

// Validate every record before replay. Leave an unfamiliar journal intact
// for SQLite itself, including multi-segment and super-journal transactions.
fn recover(fd: i64, path: str) -> bool {
    let name = path + "-journal"
    let j = __rt.fs_read_bytes(name)
    if j.len() < 28 || j.len() != __rt.fs_file_size(name) || j.read_u64_be(0) != MAGIC { return false }
    let n = j.read_u32_be(8)
    let seed = j.read_u32_be(12)
    let pages = j.read_u32_be(16)
    let sector = j.read_u32_be(20)
    let size = j.read_u32_be(24)
    if sector < 512 || sector > 65536 || (sector & (sector - 1)) != 0 ||
       size < 512 || size > 65536 || (size & (size - 1)) != 0 ||
       sector + n * (size + 8) != j.len() { return false }
    let lock_page = PENDING / size + 1
    let skipped = if pages >= lock_page { 1 } else { 0 }
    let sparse = pages - skipped != n
    if sparse && (sector != 4096 || j.read_u32_be(28) != 0x47524331) { return false }
    let length = sql_size(fd)
    if length < 0 || (pages > 0 && n == 0) { return false }
    var available = length / size
    var last = 0
    var sum = index_sum(seed, pages)
    for i in 0..n {
        let off = sector + i * (size + 8)
        let pg = j.read_u32_be(off)
        if pg <= last || pg > pages || pg == lock_page ||
           j.read_u32_be(off + 4 + size) != checksum(j, off + 4, size, seed) { return false }
        if i == 0 && (pg != 1 || !j.slice_eq_str(off + 4, 15, "SQLite format 3") ||
           j.read_u16_be(off + 20) != (if size == 65536 { 1 } else { size })) { return false }
        if available + 1 == lock_page { available += 1 }
        if pg > available + 1 { return false }
        if pg > available { available = pg }
        last = pg
        sum = index_sum(sum, pg)
    }
    if available + 1 == lock_page { available += 1 }
    if available < pages || (sparse && sum != j.read_u32_be(32)) { return false }

    // Replay is idempotent. Keep the journal until all writes and the
    // original length are durable, even if recovery itself is interrupted.
    for i in 0..n {
        let off = sector + i * (size + 8)
        if !sql_write(fd, (j.read_u32_be(off) - 1) * size, j.slice_copy(off + 4, size)) { return false }
    }
    sql_truncate(fd, pages * size) && sql_sync(fd) && __rt.fs_remove(name) && sql_sync_parent(path)
}

// Return the read buffer directly to the commit path. Comparing the entire
// snapshot under the exclusive lock still catches stale or replaced data.
struct Snapshot {
    image: Bytes,
    dirty: Bytes,
    tail: Bytes,
    log_size: i64,
    committed: i64,
    rc: i64,
}

fn snapshot_into(fd: i64, path: str, exclusive: bool, mut image: Bytes) -> Snapshot {
    var result = Snapshot { image: Bytes.new(), dirty: Bytes.new(), tail: Bytes.new(), log_size: 0, committed: 0, rc: 0 }
    let wal = path + "-wal"
    if has_file(path, "-journal") {
        if !exclusive { result.rc = BUSY; return result }
        if __rt.fs_exists(wal) || !recover(fd, path) { result.rc = CORRUPT; return result }
    }
    let n = sql_size(fd)
    if n < 0 { result.rc = IOERR; return result }
    if n > 0 {
        if !sql_read_into(fd, 0, n, mut image) { result.rc = IOERR; return result }
    } else {
        image.clear()
    }
    if __rt.fs_exists(wal) {
        let frames = __rt.fs_read_bytes(wal)
        if frames.len() != __rt.fs_file_size(wal) { result.rc = IOERR; return result }
        if frames.len() > 0 {
            result.log_size = frames.len()
            result.committed = wal_replay_count(mut image, frames, mut result.dirty, mut result.tail)
            if result.committed < 0 || image.len() < 100 || image[18] != 2 || image[19] != 2 {
                result.rc = CORRUPT
            }
        }
    }
    result
}

fn snapshot(fd: i64, path: str, exclusive: bool) -> Snapshot {
    var img = Bytes.new()
    var result = snapshot_into(fd, path, exclusive, mut img)
    result.image = img
    result
}

fn read_snapshot(fd: i64, path: str, mut image: Bytes, exclusive: bool) -> i64 {
    let result = snapshot_into(fd, path, exclusive, mut image)
    if result.rc != 0 { image.clear() }
    result.rc
}

// ---- Images that are only partly in memory -----------------------------------
// An image has room for the whole database, but a page is read when something
// needs it. Nothing touches the memory of the other pages, so it costs nothing.
// A page comes from the snapshot the image was opened with, or not at all: each
// read takes the locks of a snapshot reader and compares the mark first.
pub struct PageMap {
    pub size: i64,      // page size, or 0 when the image is complete
    pub want: bool,
    pub untried: bool,  // a commit replaced the image: see pages_find
    loaded: Bytes,      // one byte per page
    at: Vec[i64],       // where the newest content of a page is in the log, or -1
    pub count: i64,
    pub failed: i64,    // why the last page_need did not load a page, or 0
    pub fd: i64,        // open and locked between the first read and pages_end
    index: i64,
    log: i64,
    header: Bytes,      // of the WAL-index
}

pub fn pages_new(want: bool) -> PageMap {
    PageMap { size: 0, want: want, untried: false, loaded: Bytes.new(), at: Vec.new(), count: 0, failed: 0, fd: -1, index: -1, log: -1, header: Bytes.new() }
}

pub fn pages_end(mut map: PageMap) {
    if map.log >= 0 { sql_close(map.log); map.log = -1 }
    if map.index >= 0 { sql_close(map.index); map.index = -1 }
    if map.fd >= 0 {
        let _ = sql_lock(map.fd, SHARED, 510, 0)
        sql_close(map.fd)
        map.fd = -1
    }
}

// The image is complete from now on.
pub fn pages_whole(mut map: PageMap) {
    map.size = 0
    map.count = 0
    map.loaded.clear()
    map.at.clear()
}

// The caller added or removed pages at the end, which exist only in memory.
pub fn pages_resize(mut map: PageMap, pages: i64) {
    if map.size == 0 { return }
    while map.loaded.len() < pages { map.loaded.push(1); map.at.push(-1); map.count += 1 }
    while map.loaded.len() > pages {
        if map.loaded.pop() != 0 { map.count -= 1 }
        let _ = map.at.pop()
    }
}

// `frames` were written to the log at `start`, the first one at `first`.
fn pages_logged(mut map: PageMap, frames: Bytes, first: i64, start: i64) {
    if map.size == 0 { return }
    var off = first
    while off < frames.len() {
        let pg = frames.read_u32_be(off)
        if pg >= 1 && pg <= map.at.len() { map.at[pg - 1] = start + off + 24 }
        off += map.size + 24
    }
}

// Everything in the log was copied to the database.
pub fn pages_stored(mut map: PageMap) {
    for i in 0..map.at.len() { map.at[i] = -1 }
}

// Forget the pages in memory, which must not hold anything new.
pub fn pages_drop(mut map: PageMap, image: Bytes) {
    if map.size == 0 || map.count * map.size <= SPARSE_KEEP { return }
    let data = __mem.load_i64(__mem.ptr_of(image), 0)
    let from = (data + map.size + 4095) & ~4095
    let end = (data + image.len()) & ~4095
    if end <= from { return }
    os_discard(from, end - from)
    // Parts of the first and the last system page stay, but count as gone.
    for i in 1..map.loaded.len() { map.loaded[i] = 0 }
    map.count = 1
}

// Forget loaded pages except page 0 and `pinned` (0-based page numbers currently on a B-tree walk stack).
pub fn pages_drop_unpinned(mut map: PageMap, image: Bytes, pinned: Vec[i64]) {
    if map.size < 4096 || map.count < 32 { return }
    let data = __mem.load_i64(__mem.ptr_of(image), 0)
    let npgs = map.loaded.len()
    let npin = pinned.len()
    var pg: i64 = 1
    var kept: i64 = if map.loaded[0] != 0 { 1 } else { 0 }
    while pg < npgs {
        var is_pin = false
        var pi: i64 = 0
        while pi < npin {
            if pinned[pi] == pg { is_pin = true; break }
            pi += 1
        }
        if is_pin {
            if map.loaded[pg] != 0 { kept += 1 }
            pg += 1
            continue
        }
        let lo = pg
        var any = false
        while pg < npgs {
            var p2 = false
            var k: i64 = 0
            while k < npin {
                if pinned[k] == pg { p2 = true; break }
                k += 1
            }
            if p2 { break }
            if map.loaded[pg] != 0 { any = true }
            pg += 1
        }
        if any {
            let safe_start = (data + lo * map.size + 4095) & ~4095
            let safe_end = (data + pg * map.size) & ~4095
            if safe_end > safe_start { os_discard(safe_start, safe_end - safe_start) }
            var j = lo
            while j < pg {
                map.loaded[j] = 0
                j += 1
            }
        }
    }
    map.count = kept
}

fn page_read(mut map: PageMap, mut image: Bytes, pg: i64) -> bool {
    let logged = map.at[pg] >= 0
    let fd = if logged { map.log } else { map.fd }
    let off = if logged { map.at[pg] } else { pg * map.size }
    let dst = __mem.load_i64(__mem.ptr_of(image), 0) + pg * map.size
    if !sql_read_at(fd, off, dst, map.size) { return false }
    map.loaded[pg] = 1
    map.count += 1
    true
}

fn page_fetch(path: str, ms: i64, mut map: PageMap, mut image: Bytes, mark: Bytes, pg: i64) -> i64 {
    if map.fd < 0 {
        let start = os_monotonic_ns()
        var rc = open_locked(path, mut map)
        while rc == BUSY && retry(start, if ms < 250 { 250 } else { ms }) { rc = open_locked(path, mut map) }
        if rc != 0 { return rc }
        if !unchanged(path, image, mark, map) { pages_end(mut map); return BUSY }
    }
    if map.at[pg] >= 0 && map.log < 0 {
        map.log = sql_open(path + "-wal", 0)
        if map.log < 0 { return IOERR }
    }
    if !page_read(mut map, mut image, pg) { return IOERR }
    if index_appeared(path, map) {
        map.loaded[pg] = 0
        map.count -= 1
        pages_end(mut map)
        return BUSY
    }
    0
}

// Bring page `pg`, counted from 0, into `image`. Returns 0, or an error code;
// BUSY when the database changed since the image was opened.
pub fn page_need(path: str, ms: i64, mut map: PageMap, mut image: Bytes, mark: Bytes, pg: i64) -> i64 {
    map.failed = 0
    if map.size == 0 { return 0 }
    map.failed = if pg < 0 || pg >= map.loaded.len() { CORRUPT } else if map.loaded[pg] != 0 { 0 }
        else { page_fetch(path, ms, mut map, mut image, mark, pg) }
    map.failed
}

// Keep the snapshot locked until `pages_end`, so that nobody can replace it meanwhile.
pub fn pages_hold(path: str, ms: i64, mut map: PageMap, image: Bytes, mark: Bytes) -> bool {
    if map.size == 0 || map.fd >= 0 { return true }
    var rc = open_locked(path, mut map)
    if rc == BUSY {
        let start = os_monotonic_ns()
        let wait = if ms < 250 { 250 } else { ms }
        while rc == BUSY && retry(start, wait) { rc = open_locked(path, mut map) }
    }
    if rc != 0 { return false }
    if unchanged(path, image, mark, map) { return true }
    pages_end(mut map)
    false
}

pub fn pages_all(path: str, ms: i64, mut map: PageMap, mut image: Bytes, mark: Bytes) -> i64 {
    for pg in 0..map.loaded.len() {
        let rc = page_need(path, ms, mut map, mut image, mark, pg)
        if rc != 0 { pages_end(mut map); return rc }
    }
    pages_end(mut map)
    0
}

// The pages a checkpoint of the log behind `mark` copies.
pub fn pages_dirty(path: str, ms: i64, mut map: PageMap, mut image: Bytes, mark: Bytes) -> i64 {
    if map.size == 0 { return 0 }
    if mark.len() != MARK_HDR_LEN + map.loaded.len() || (mark[88] & MARK_DIRTY_MAP) == 0 {
        return pages_all(path, ms, mut map, mut image, mark)
    }
    for pg in 0..map.loaded.len() {
        if mark[MARK_HDR_LEN + pg] == 0 { continue }
        let rc = page_need(path, ms, mut map, mut image, mark, pg)
        if rc != 0 { pages_end(mut map); return rc }
    }
    pages_end(mut map)
    0
}

// Under the exclusive lock of a commit, whose mark was verified.
fn pages_load_dirty(fd: i64, path: str, mut map: PageMap, mut image: Bytes, dirty: Bytes) -> bool {
    if map.size == 0 { return true }
    let log = sql_open(path + "-wal", 0)
    if log < 0 { return false }
    map.fd = fd
    map.log = log
    var ok = true
    for pg in 0..map.loaded.len() {
        if pg < dirty.len() && dirty[pg] != 0 && map.loaded[pg] == 0 && !page_read(mut map, mut image, pg) { ok = false; break }
    }
    map.fd = -1
    map.log = -1
    sql_close(log)
    ok
}

// Only what the engine patches in place can stay on disk: no reserved bytes,
// no pointer maps.
fn sparse_header(hdr: Bytes, length: i64) -> i64 {
    let size = header_page_size(hdr)
    if length < SPARSE_MIN || size < 4096 || length % size != 0 || hdr[20] != 0 || hdr.read_u32_be(52) != 0 ||
       hdr[18] != hdr[19] || (hdr[18] != 1 && hdr[18] != 2) || !hdr.slice_eq_str(0, 15, "SQLite format 3") { return 0 }
    size
}

// -98 when this database has to be read as a whole
fn sparse_snapshot(path: str, mut image: Bytes, mut mark: Bytes, mut map: PageMap) -> i64 {
    let length = sql_size(map.fd)
    if length < SPARSE_MIN || has_file(path, "-journal") { return -98 }
    let hdr = sql_read(map.fd, 0, 100)
    let size = if hdr.len() == 100 { sparse_header(hdr, length) } else { 0 }
    if size == 0 || (map.index >= 0 && map.header.len() != SHM_MARK) { return -98 }
    let wal = path + "-wal"
    var frames = Bytes.new()
    if __rt.fs_exists(wal) {
        frames = __rt.fs_read_bytes(wal)
        if frames.len() != __rt.fs_file_size(wal) { return IOERR }
    }
    var tail = Bytes.new()
    let committed = wal_locate(size, length, frames, mut map.at, mut tail)
    if committed < 0 || (committed > 0 && (hdr[18] != 2 || (map.index < 0 && tail.len() != 16))) ||
       (map.index >= 0 && map.header.read_u32_le(16) != committed) { return -98 }
    let pages = map.at.len()
    let cap = pages * size + pages * size / 4 + SPARSE_ROOM
    let img_hdr = __mem.ptr_of(image)
    let old_ptr = __mem.load_i64(img_hdr, 0)
    if old_ptr != 0 { grace_free(old_ptr) }
    let data = grace_alloc_sparse(cap)
    __mem.store_i64(img_hdr, 0, data)
    __mem.store_i64(img_hdr, 8, pages * size)
    __mem.store_i64(img_hdr, 16, cap)
    map.size = size
    map.count = 0
    map.loaded = Bytes.zeroed(pages)
    if committed > 0 { map.log = sql_open(wal, 0) }
    if (committed > 0 && map.log < 0) || !page_read(mut map, mut image, 0) { pages_whole(mut map); return IOERR }
    if sparse_header(image, pages * size) != size || image[18] != hdr[18] { pages_whole(mut map); return -98 }
    if map.index >= 0 && committed > 0 {
        mark.push_bytes(map.header)
        return 0
    }
    var stamp = Vec.zeroed(4)
    if !sql_file_stamp(map.fd, mut stamp) { pages_whole(mut map); return IOERR }
    if committed == 0 {
        mark_write_common(mut mark, stamp, image, if image[18] == 1 { MARK_DELETE_MODE } else { MARK_QUIET }, 0, 0, Bytes.new(), 0, false)
        return 0
    }
    mark_write_common(mut mark, stamp, image, MARK_DIRTY_MAP, frames.len(), committed, tail, 0, false)
    for pg in 0..pages { mark.push(if map.at[pg] >= 0 { 1 } else { 0 }) }
    0
}

// A complete image that was just committed or read: find its pages on disk, so
// that they do not have to stay in memory.
pub fn pages_find(path: str, mut map: PageMap, image: Bytes, mark: Bytes) -> bool {
    if map.size != 0 || !map.want { map.untried = false; return map.size != 0 }
    if image.len() < SPARSE_MIN || image.len() < 100 { return false } // it may still grow
    map.untried = false
    let size = sparse_header(image, image.len())
    if size == 0 || open_locked(path, mut map) != 0 { return false }
    defer { pages_end(mut map) }
    if !unchanged(path, image, mark, map) { return false }
    let length = sql_size(map.fd)
    let wal = path + "-wal"
    var frames = Bytes.new()
    if __rt.fs_exists(wal) { frames = __rt.fs_read_bytes(wal) }
    var tail = Bytes.new()
    if length < size || wal_locate(size, length, frames, mut map.at, mut tail) < 0 || map.at.len() * size != image.len() {
        map.at.clear()
        return false
    }
    map.size = size
    map.loaded.clear()
    for i in 0..map.at.len() { map.loaded.push(1) }
    map.count = map.at.len()
    true
}

fn mark_store_quiet(mut mark: Bytes, fd: i64, image: Bytes) {
    mark.clear()
    if image.len() < 100 || image[18] != 2 { return }
    var stamp = Vec.zeroed(4)
    if !sql_file_stamp(fd, mut stamp) { return }
    mark_write_common(mut mark, stamp, image, MARK_QUIET, 0, 0, Bytes.new(), 0, false)
}

pub fn pager_log_empty(mark: Bytes) -> bool { quiet_mark(mark) }

fn quiet_mark(mark: Bytes) -> bool { mark.len() == MARK_HDR_LEN && (mark[88] & MARK_QUIET) != 0 }

// Nothing in the log then and now, and the database file is as it was.
fn quiet_unchanged(fd: i64, mark: Bytes) -> bool {
    if !quiet_mark(mark) { return false }
    var stamp = Vec.zeroed(4)
    if !sql_file_stamp(fd, mut stamp) || !mark_matches_stamp(mark, stamp) { return false }
    let hdr = sql_read(fd, 0, 100)
    hdr.len() == 100 && hdr.slice_eq(0, 100, mark, 92)
}

fn lock_write(fd: i64) -> bool {
    if !sql_lock(fd, PENDING, 1, 2) { return false }
    if sql_lock(fd, SHARED, 510, 2) { return true }
    let _ = sql_lock(fd, PENDING, 1, 0)
    false
}

fn unlock_write(fd: i64) {
    let _ = sql_lock(fd, SHARED, 510, 0)
    let _ = sql_lock(fd, PENDING, 1, 0)
}

fn header_page_size(img: Bytes) -> i64 {
    if img.len() < 100 { return 0 }
    let n = img.read_u16_be(16)
    let size = if n == 1 { 65536 } else { n }
    if size >= 512 && size <= 65536 && (size & (size - 1)) == 0 { size } else { 0 }
}

fn same_wal_fd(fd: i64, mark: Bytes) -> bool {
    if mark.len() != 24 && !(mark.len() >= MARK_HDR_LEN && (mark[88] & MARK_DELETE_MODE) == 0) { return false }
    let n = sql_size(fd)
    if n != mark.read_u64_be(0) || n < 32 { return false }
    let hdr = sql_read(fd, 0, 32)
    if hdr.len() != 32 || !hdr.slice_eq(16, 8, mark, 8) { return false }
    let size = hdr.read_u32_be(8)
    if size < 4096 || size > 65536 || (size & (size - 1)) != 0 || n < 32 + 2 * (size + 24) { return false }
    let tail = sql_read(fd, n - size - 16, 16)
    tail.len() == 16 && tail.slice_eq(0, 16, mark, 8)
}

// Reuse only a generation replayed through a verified final commit. A WAL
// restart changes the header salts even when the replacement has equal size.
// An append changes the size or the final frame.
fn same_wal(path: str, mark: Bytes) -> bool {
    if mark.len() != 24 && !(mark.len() >= MARK_HDR_LEN && (mark[88] & MARK_DELETE_MODE) == 0) { return false }
    let fd = sql_open(path, 0)
    if fd < 0 { return false }
    defer { sql_close(fd) }
    same_wal_fd(fd, mark)
}

fn mark_matches_stamp(mark: Bytes, stamp: Vec[i64]) -> bool {
    mark.len() >= MARK_HDR_LEN &&
        mark.read_u64_be(32) == stamp[0] &&
        mark.read_u64_be(40) == stamp[1] &&
        mark.read_u64_be(48) == stamp[2] &&
        mark.read_u64_be(56) == stamp[3]
}

fn mark_matches_before(mark: Bytes, before: Bytes, trusted: bool) -> bool {
    if mark.len() < MARK_HDR_LEN || before.len() < 100 || before.len() != mark.read_u64_be(64) { return false }
    if !before.slice_eq(0, 100, mark, 92) { return false }
    if trusted && __mem.ptr_of(before) == mark.read_u64_be(72) { return true }
    (mark[88] & MARK_HAS_HASH) != 0 && before.slice_hash(0, before.len()) == mark.read_u64_be(80)
}

fn mark_matches_hdr(mark: Bytes, old_hdr: Bytes, img_len: i64, img_ptr: i64) -> bool {
    mark.len() >= MARK_HDR_LEN && old_hdr.len() == 100 && img_len == mark.read_u64_be(64) &&
        img_ptr == mark.read_u64_be(72) && old_hdr.slice_eq(0, 100, mark, 92)
}

fn mark_write_common(mut mark: Bytes, stamp: Vec[i64], after: Bytes, flags: i64, log_size: i64, committed: i64, tail_src: Bytes, tail_off: i64, need_hash: bool) {
    mark.clear()
    mark.reserve(MARK_HDR_LEN)
    mark.set_len(MARK_HDR_LEN)
    mark.write_u64_be(0, log_size)
    if tail_src.len() >= tail_off + 16 {
        mark.copy_from(8, tail_src, tail_off, 16)
    } else {
        mark.write_u64_be(8, 0)
        mark.write_u64_be(16, 0)
    }
    mark.write_u64_be(24, committed)
    mark.write_u64_be(32, stamp[0])
    mark.write_u64_be(40, stamp[1])
    mark.write_u64_be(48, stamp[2])
    mark.write_u64_be(56, stamp[3])
    mark.write_u64_be(64, after.len())
    mark.write_u64_be(72, __mem.ptr_of(after))
    var f = flags
    if need_hash {
        mark.write_u64_be(80, after.slice_hash(0, after.len()))
        f = f | MARK_HAS_HASH
    } else {
        mark.write_u64_be(80, 0)
    }
    mark[88] = f
    mark[89] = 0; mark[90] = 0; mark[91] = 0
    mark.copy_from(92, after, 0, 100)
}

fn mark_store_wal(mut mark: Bytes, fd: i64, after: Bytes, frames: Bytes, previous: i64, committed: i64, size: i64, synced: bool, dirty: Bytes, need_hash: bool) {
    mark.clear()
    if size < 4096 || frames.len() < 2 * (size + 24) || after.len() < 100 { return }
    var stamp = Vec.zeroed(4)
    if !sql_file_stamp(fd, mut stamp) { return }
    let pages = after.len() / size
    var flags = if synced { MARK_SYNCED } else { 0 }
    // A transaction that made the database smaller lists the pages it dropped, too
    if dirty.len() >= pages { flags = flags | MARK_DIRTY_MAP }
    mark_write_common(mut mark, stamp, after, flags, previous + frames.len(), committed, frames, frames.len() - size - 16, need_hash)
    if dirty.len() >= pages {
        mark.push_bytes_slice(dirty, 0, pages)
    }
}

fn mark_store_delete(mut mark: Bytes, fd: i64, after: Bytes, need_hash: bool) {
    mark.clear()
    if after.len() < 100 { return }
    var stamp = Vec.zeroed(4)
    if !sql_file_stamp(fd, mut stamp) { return }
    mark_write_common(mut mark, stamp, after, MARK_DELETE_MODE, 0, 0, Bytes.new(), 0, need_hash)
}

// Fast read-only probe for `PRAGMA journal_mode` (bytes 18..19 of page 1).
// Returns 1 (delete), 2 (wal), 0 (new/empty file), -1 (fallback to full refresh), or -errcode.
pub fn pager_journal_mode_byte(path: str, ms: i64) -> i64 {
    if path == "" { return -CANTOPEN }
    if !__rt.fs_exists(path) { return 0 }
    if has_file(path, "-journal") || has_file(path, "-wal") || has_file(path, "-shm") {
        return -1
    }
    let start = os_monotonic_ns()
    while true {
        let fd = sql_open(path, 0)
        if fd < 0 { return -IOERR }
        if !sql_lock(fd, PENDING, 1, 1) {
            sql_close(fd)
            if !retry(start, ms) { return -BUSY }
            continue
        }
        let ok = sql_lock(fd, SHARED, 510, 1)
        let _ = sql_lock(fd, PENDING, 1, 0)
        if !ok {
            sql_close(fd)
            if !retry(start, ms) { return -BUSY }
            continue
        }
        if has_file(path, "-journal") || has_file(path, "-wal") || has_file(path, "-shm") {
            let _ = sql_lock(fd, SHARED, 510, 0)
            sql_close(fd)
            return -1
        }
        let n = sql_size(fd)
        var mode: i64 = 0
        if n >= 100 {
            let hdr = sql_read(fd, 0, 100)
            if hdr.len() == 100 && hdr.slice_eq_str(0, 15, "SQLite format 3") {
                mode = hdr[18]
            } else {
                mode = -1
            }
        } else if n > 0 {
            mode = -1
        }
        let _ = sql_lock(fd, SHARED, 510, 0)
        sql_close(fd)
        return mode
    }
    -IOERR
}

const SHM_WRITE: i64 = 120
const SHM_READERS: i64 = 123
const SHM_OPEN: i64 = 128
const SHM_REGION: i64 = 32768
const SHM_HEAD: i64 = 136
const SHM_SLOTS: i64 = 4096
const SHM_HASHES: i64 = 8192
const SHM_MARK: i64 = 48

// The WAL-index header while a write lock keeps it still, or nothing unless
// both copies and the checksum agree.
fn index_header(index: i64) -> Bytes {
    let hdr = sql_read(index, 0, SHM_MARK)
    let second = sql_read(index, SHM_MARK, SHM_MARK)
    if hdr.len() != SHM_MARK || second.len() != SHM_MARK || !hdr.slice_eq(0, SHM_MARK, second, 0) ||
       hdr.read_u32_le(0) != 3007000 || hdr[12] != 1 || hdr[13] != 0 ||
       wal_index_sum(hdr) != hdr.read_u64_le(40) { return Bytes.new() }
    hdr
}

// A mark of this length is the header the cached image was read or committed
// under. Its salts name the log generation and its rolling checksum covers
// every frame, so an equal header means equal content. An empty log has
// neither and proves nothing.
fn index_unchanged(hdr: Bytes, mark: Bytes) -> bool {
    mark.len() == SHM_MARK && hdr.len() == SHM_MARK && hdr.read_u32_le(16) > 0 && hdr.eq(mark)
}

fn has_file(path: str, suffix: str) -> bool {
    if path == "" { return false }
    let name = path + suffix
    __rt.fs_exists(name)
}

// Open the database and take the locks of a snapshot reader.
fn open_locked(path: str, mut map: PageMap) -> i64 {
    map.header.clear()
    if path == "" { return CANTOPEN }
    let fd = sql_open(path, 0)
    if fd < 0 { return IOERR }
    if !sql_lock(fd, PENDING, 1, 1) { sql_close(fd); return BUSY }
    let ok = sql_lock(fd, SHARED, 510, 1)
    let _ = sql_lock(fd, PENDING, 1, 0)
    if !ok { sql_close(fd); return BUSY }
    map.fd = fd
    // Hold SQLite's WAL write, checkpoint and recovery slots while reading
    // an externally managed WAL. Other snapshot readers may continue.
    let shm = path + "-shm"
    if __rt.fs_exists(shm) {
        map.index = sql_open(shm, 0)
        if map.index < 0 || !sql_lock(map.index, SHM_WRITE, 3, 1) { pages_end(mut map); return BUSY }
        map.header = index_header(map.index)
    }
    0
}

// Whether the database is still the one `previous` and `mark` came from.
fn unchanged(path: str, previous: Bytes, mark: Bytes, map: PageMap) -> bool {
    if previous.len() < 100 { return false }
    let wal = path + "-wal"
    if map.index >= 0 {
        return previous[18] == 2 && (index_unchanged(map.header, mark) ||
            (map.header.len() == SHM_MARK && map.header.read_u32_le(16) == 0 && quiet_unchanged(map.fd, mark)))
    }
    if has_file(path, "-journal") { return false }
    if previous[18] == 2 {
        if quiet_mark(mark) {
            return (!__rt.fs_exists(wal) || __rt.fs_file_size(wal) == 0) && quiet_unchanged(map.fd, mark)
        }
        return same_wal(wal, mark)
    }
    // A WAL checkpoint can change data without changing page one. Only
    // rollback-mode databases can use the header alone for cache validation.
    if previous[18] != 1 || __rt.fs_exists(wal) { return false }
    let header = sql_read(map.fd, 0, 100)
    // `previous` may be in the middle of a change. The mark has what was committed.
    if mark.len() == MARK_HDR_LEN && (mark[88] & MARK_DELETE_MODE) != 0 {
        return sql_size(map.fd) == mark.read_u64_be(64) && header.len() == 100 && header.slice_eq(0, 100, mark, 92)
    }
    sql_size(map.fd) == previous.len() && header.len() == 100 && header.slice_eq(0, 100, previous, 0)
}

// SQLite came after `open_locked` looked for its WAL-index. Our locks do not stop it, so
// the log may have grown, or a checkpoint may have run, while we read. It cannot remove
// the index again before we close the file.
fn index_appeared(path: str, map: PageMap) -> bool { map.index < 0 && has_file(path, "-shm") }

fn read_once(path: str, readonly: bool, previous: Bytes, mut image: Bytes, mut mark: Bytes, mut map: PageMap) -> i64 {
    if path == "" { return CANTOPEN }
    let hot = has_file(path, "-journal")
    if !__rt.fs_exists(path) {
        if readonly || hot || has_file(path, "-wal") || has_file(path, "-shm") { return CANTOPEN }
        return -2
    }
    if hot && readonly { return BUSY }
    if hot {
        let fd = sql_open(path, 3)
        if fd < 0 { return IOERR }
        defer { sql_close(fd) }
        mark.clear()
        if !sql_lock(fd, RESERVED, 1, 2) || !lock_write(fd) { return BUSY }
        return read_snapshot(fd, path, mut image, true)
    }
    let opened = open_locked(path, mut map)
    if opened != 0 { return opened }
    var keep = false
    defer { if !keep { pages_end(mut map) } }
    if unchanged(path, previous, mark, map) {
        if map.index < 0 && previous[18] == 1 && (mark.len() < MARK_HDR_LEN || (mark[88] & MARK_DELETE_MODE) == 0) { mark.clear() }
        return -1
    }
    mark.clear()
    if map.want {
        let rc = sparse_snapshot(path, mut image, mut mark, mut map)
        if index_appeared(path, map) { pages_whole(mut map); mark.clear(); return BUSY }
        if rc == 0 { keep = true; return 0 }
        mark.clear()
        if rc != -98 { return rc }
    }
    let result = snapshot_into(map.fd, path, false, mut image)
    if index_appeared(path, map) { image.clear(); return BUSY }
    if result.rc != 0 { image.clear(); return result.rc }
    if map.index >= 0 {
        if map.header.len() == SHM_MARK && map.header.read_u32_le(16) == result.committed { mark.push_bytes(map.header) }
    } else if result.tail.len() == 16 {
        mark.push_u64_be(result.log_size)
        mark.push_bytes(result.tail)
    }
    0
}

pub fn pager_read(path: str, readonly: bool, ms: i64, previous: Bytes, mut image: Bytes) -> i64 {
    var mark = Bytes.new()
    pager_read_cached(path, readonly, ms, previous, mut image, mut mark)
}

pub fn pager_read_cached(path: str, readonly: bool, ms: i64, previous: Bytes, mut image: Bytes, mut mark: Bytes) -> i64 {
    var map = pages_new(false)
    pager_open_pages(path, readonly, ms, previous, mut image, mut mark, mut map)
}

// Like `pager_read_cached`, but reads just the first page of a large database
// when `map` wants that. The snapshot stays locked until `pages_end` then.
pub fn pager_open_pages(path: str, readonly: bool, ms: i64, previous: Bytes, mut image: Bytes, mut mark: Bytes, mut map: PageMap) -> i64 {
    let start = os_monotonic_ns()
    while true {
        image.clear()
        let rc = read_once(path, readonly, previous, mut image, mut mark, mut map)
        if rc != BUSY || !retry(start, ms) { return rc }
    }
    IOERR
}

fn reserve_once(path: str) -> i64 {
    if path == "" { return -CANTOPEN }
    let fd = sql_open(path, 1)
    if fd < 0 { return -IOERR }
    if !sql_lock(fd, RESERVED, 1, 2) { sql_close(fd); return -BUSY }
    fd
}

pub fn pager_reserve(path: str, ms: i64) -> i64 {
    let start = os_monotonic_ns()
    while true {
        let fd = reserve_once(path)
        if fd != -BUSY || !retry(start, ms) { return fd }
    }
    -IOERR
}

pub fn pager_release(fd: i64) {
    if fd < 0 { return }
    sql_close(fd)
}

// Save the verified, durable WAL identity with the new in-memory image.
// The next transaction can recognize its own write without replaying the log.
// The write path still independently verifies every frame under its lock.
fn remember_commit(mut mark: Bytes, frames: Bytes, previous: i64, size: i64) {
    if size < 4096 || frames.len() < 2 * (size + 24) { return }
    mark.push_u64_be(previous + frames.len())
    mark.push_bytes_slice(frames, frames.len() - size - 16, 16)
}

// Collect a read-only WAL status while holding the same database and
// WAL-index locks as a snapshot reader. Never repair or retire a sidecar.
pub fn pager_wal_status(path: str, mut counts: Vec[i64]) -> i64 {
    if path == "" { return CANTOPEN }
    if counts.len() < 2 { return IOERR }
    let fd = sql_open(path, 0)
    if fd < 0 { return IOERR }
    defer { sql_close(fd) }
    if !sql_lock(fd, PENDING, 1, 1) { return BUSY }
    let ok = sql_lock(fd, SHARED, 510, 1)
    let _ = sql_lock(fd, PENDING, 1, 0)
    if !ok { return BUSY }
    let shm = path + "-shm"
    let index = if __rt.fs_exists(shm) { sql_open(shm, 0) } else { -1 }
    defer { if index >= 0 { sql_close(index) } }
    if index < 0 && __rt.fs_exists(shm) { return BUSY }
    if index >= 0 && !sql_lock(index, 120, 3, 1) { return BUSY }
    let result = snapshot(fd, path, false)
    if result.rc != 0 { return result.rc }
    counts[0] = result.committed
    counts[1] = 0
    if index >= 0 && result.committed > 0 {
        // nBackfill follows two copies of the native-endian index header.
        // Only accept it for the generation actually being inspected.
        let header = sql_read(index, 0, 100)
        if header.len() == 100 && header[12] == 1 && header.slice_eq(0,48,header,48) &&
           header.read_u32_le(16) == result.committed && header.read_u32_le(96) <= result.committed {
            let log = sql_open(path + "-wal", 0)
            if log < 0 { return IOERR }
            let salt = sql_read(log, 16, 8)
            sql_close(log)
            if salt.len() == 8 && header.slice_eq(32,8,salt,0) { counts[1] = header.read_u32_le(96) }
        }
    }
    0
}

// Automatic checkpointing is post-commit maintenance. A failed checkpoint
// must leave the committed WAL available and must not ask the client to
// retry an already committed transaction. The caller holds the writer lock.
fn auto_checkpoint(fd: i64, path: str, before: Bytes, after: Bytes, prior: Bytes, dirty_hint: Bytes, extra: bool, mut mark: Bytes) {
    let size = header_page_size(after)
    if size == 0 { return }
    let pages = after.len() / size
    var dirty = if dirty_hint.len() == pages && size >= 4096 { dirty_hint.slice_copy(0, pages) }
        else { changed_pages(before, after, size) }
    for i in 0..prior.len() {
        if i >= dirty.len() { break }
        if prior[i] != 0 { dirty[i] = 1 }
    }
    if !persist(fd, after, dirty, size) { return }
    mark.clear()
    if __rt.fs_remove(path + "-wal") {
        mark_store_quiet(mut mark, fd, after)
        if extra { let _ = sql_sync_parent(path) }
    }
}

// Release the append handle before attempting to retire the WAL.
// Windows denies deletion while a database handle is open.
fn append_wal(path: str, previous: i64, frames: Bytes, sync: bool) -> bool {
    let log = sql_open(path, 3)
    if log < 0 { return false }
    defer { sql_close(log) }
    if sql_size(log) != previous { return false }
    if sql_write(log, previous, frames) && (!sync || sql_data_sync(log)) { return true }
    if sql_truncate(log, previous) { let _ = sql_sync(log) }
    false
}

// For a log whose pages are not known. A checkpoint that misses one loses it.
fn every_page(pages: i64) -> Bytes {
    var all = Bytes.with_capacity(pages)
    for i in 0..pages { all.push(1) }
    all
}

fn merge_dirty(mut dst: Bytes, add: Bytes, pages: i64) {
    if dst.len() < pages {
        let extra = pages - dst.len()
        dst.push_bytes(Bytes.zeroed(extra))
    } else if dst.len() > pages {
        dst.truncate(pages)
    }
    let lim = if add.len() < pages { add.len() } else { pages }
    for i in 0..lim { if add[i] != 0 { dst[i] = 1 } }
}

// ---- Writing alongside open SQLite connections ------------------------------
// A libsqlite3 connection keeps a SHARED lock on a WAL database for as long as
// it is open, even when idle, so `lock_write` can never succeed next to one.
// Commit as SQLite's own writers do instead: append to the log under the write
// lock in the -shm file, then publish the new end of the log in the WAL-index.
// See https://sqlite.org/walformat.html for the layout used below.
// `in_place` callers pass only the old header page as `before`, so they get
// -99 unless the index proves that their cached image is current.
fn commit_shared(fd: i64, path: str, before: Bytes, after: Bytes, dirty_hint: Bytes, sync: bool, threshold: i64, trusted_before: bool, in_place: bool, mut mark: Bytes, mut map: PageMap) -> i64 {
    let shm = path + "-shm"
    // While SHARED is held no peer can retire the log or its index.
    if !sql_lock(fd, PENDING, 1, 1) { return BUSY }
    let shared = sql_lock(fd, SHARED, 510, 1)
    let _ = sql_lock(fd, PENDING, 1, 0)
    if !shared { return BUSY }
    defer { let _ = sql_lock(fd, SHARED, 510, 0) }
    if !__rt.fs_exists(shm) || has_file(path, "-journal") { return BUSY }
    let index = sql_open(shm, 3)
    if index < 0 { return BUSY }
    defer { sql_close(index) }
    // The write, checkpoint and recovery slots, and the slot every peer holds
    // so that a newly opened connection does not reset the index.
    if !sql_lock(index, SHM_OPEN, 1, 1) || !sql_lock(index, SHM_WRITE, 3, 2) { return BUSY }

    var hdr = index_header(index)
    if hdr.len() == 0 { return BUSY }
    let last = hdr.read_u32_le(16)
    if !trusted_before || !(index_unchanged(hdr, mark) || (last == 0 && quiet_unchanged(fd, mark))) {
        if in_place { return -99 }
        let result = snapshot(fd, path, false)
        if result.rc != 0 { return result.rc }
        if !before.eq(result.image) { return -BUSY }
        if last > 0 && last != result.committed { return BUSY }
    }
    let size = header_page_size(after)
    if size == 0 || before.len() < 100 || before[18] != 2 || after[18] != 2 ||
       before.read_u16_be(16) != after.read_u16_be(16) { return BUSY }

    // A zero end of log means every frame was checkpointed and the next
    // transaction starts a new generation. Otherwise continue the old one,
    // but only if the index describes the log on disk.
    let wal = path + "-wal"
    let stride = size + 24
    var start = 0
    var tail = Bytes.new()
    if last > 0 {
        start = 32 + last * stride
        tail.push_bytes_slice(hdr, 32, 8)
        tail.push_u32_be(hdr.read_u32_le(24))
        tail.push_u32_be(hdr.read_u32_le(28))
        let log = sql_open(wal, 0)
        if log < 0 { return IOERR }
        let end = sql_read(log, start - stride + 8, 16)
        sql_close(log)
        if end.len() != 16 || !end.eq(tail) { return BUSY }
    }
    let pages = after.len() / size
    let dirty = if dirty_hint.len() == pages && size >= 4096 { dirty_hint } else { changed_pages(before, after, size) }
    let frames = wal_transaction_dirty(before, after, tail, dirty)
    if frames.len() == 0 { return IOERR }
    let first = if last > 0 { 0 } else { 32 }
    let count = (frames.len() - first) / stride
    let log = sql_open(wal, 1)
    if log < 0 { return IOERR }
    defer { sql_close(log) }
    hdr.write_u16_le(14, if size == 65536 { 1 } else { size })
    hdr.write_u32_le(16, last + count)
    hdr.write_u32_le(20, pages)
    let final = frames.len() - stride
    hdr.write_u32_le(24, frames.read_u32_be(final + 16))
    hdr.write_u32_le(28, frames.read_u32_be(final + 20))
    hdr.copy_from(32, frames, final + 8, 8)
    if !sql_write(log, start, frames) || (sync && !sql_data_sync(log)) ||
       !index_frames(index, last, frames, first, stride, count) || !index_publish(index, mut hdr) {
        // The index still ends before these frames. Make a replay agree.
        let _ = sql_write(log, start + first, Bytes.zeroed(24))
        return IOERR
    }
    mark.clear()
    pages_logged(mut map, frames, first, start)
    if threshold > 0 && last + count >= threshold && restart_shared(fd, path, index, log, size, mut hdr) { pages_stored(mut map); return 0 }
    if trusted_before { mark.push_bytes(hdr) }
    0
}

// Record which page each appended frame holds. Peers ignore entries past the
// end of log in the header, so the order of these writes does not matter.
fn index_frames(index: i64, last: i64, frames: Bytes, first: i64, stride: i64, count: i64) -> bool {
    var frame = last + 1
    var done = 0
    while done < count {
        // The header takes the space of the first 34 slots of region zero.
        let region = (frame + 33) / SHM_SLOTS
        let skip = if region == 0 { SHM_HEAD } else { 0 }
        let zero = if region == 0 { 0 } else { region * SHM_SLOTS - 34 }
        let slots = SHM_SLOTS - skip / 4
        let at = region * SHM_REGION + skip
        let hashes = slots * 4
        var table = Bytes.new()
        if frame - zero == 1 {
            table.push_bytes(Bytes.zeroed(SHM_REGION - skip))
        } else {
            table = sql_read(index, at, SHM_REGION - skip)
            if table.len() != SHM_REGION - skip { return false }
            // Drop whatever an abandoned transaction left past the end of log.
            let used = frame - zero - 1
            if table.read_u32_le(used * 4) != 0 {
                for i in 0..SHM_HASHES {
                    if table.read_u16_le(hashes + i * 2) > used { table.write_u16_le(hashes + i * 2, 0) }
                }
                for i in used..slots { table.write_u32_le(i * 4, 0) }
            }
        }
        while done < count && frame - zero <= slots {
            let page = frames.read_u32_be(first + done * stride)
            table.write_u32_le((frame - zero - 1) * 4, page)
            var key = (page * 383) & (SHM_HASHES - 1)
            var probes = 0
            while table.read_u16_le(hashes + key * 2) != 0 {
                key = (key + 1) & (SHM_HASHES - 1)
                probes += 1
                if probes > slots { return false }
            }
            table.write_u16_le(hashes + key * 2, frame - zero)
            frame += 1
            done += 1
        }
        if !sql_write(index, at, table) { return false }
    }
    true
}

// Readers accept the header only when both copies and the checksum agree.
// They read the first copy first, so it has to change last.
fn index_publish(index: i64, mut hdr: Bytes) -> bool {
    hdr.write_u32_le(8, (hdr.read_u32_le(8) + 1) & 0xffffffff)
    hdr.write_u64_le(40, wal_index_sum(hdr))
    sql_write(index, 48, hdr) && sql_write(index, 0, hdr)
}

// Idle peers never checkpoint, so bound the log here. Skip it while anyone is
// reading. The commit has already succeeded, so a failure is not reported.
fn restart_shared(fd: i64, path: str, index: i64, log: i64, size: i64, mut hdr: Bytes) -> bool {
    if !sql_lock(index, SHM_READERS, 5, 2) { return false }
    let result = snapshot(fd, path, false)
    if result.rc != 0 || result.committed != hdr.read_u32_le(16) { return false }
    let salt = crypto.random_bytes(8)
    if salt.len() != 8 || !sql_data_sync(log) || !persist(fd, result.image, result.dirty, size) { return false }
    hdr.write_u32_le(16, 0)
    hdr.copy_from(32, salt, 0, 8)
    // No frames are backfilled or in use in the new generation.
    var info = Bytes.zeroed(24)
    for i in 3..6 { info.write_u32_le(i * 4, 0xffffffff) }
    let _ = index_publish(index, mut hdr) && sql_write(index, 96, info)
    true
}

// The database-wide exclusive lock also excludes external WAL connections.
// Checkpoint the previous generation before recycling any WAL or index.
fn commit_once(fd: i64, path: str, before: Bytes, after: Bytes, dirty_hint: Bytes, checkpoint: bool, sync_mode: i64, threshold: i64, trusted_before: bool, mut mark: Bytes, mut counts: Vec[i64]) -> i64 {
    if !lock_write(fd) {
        if checkpoint { return BUSY }
        var map = pages_new(false)
        return commit_shared(fd, path, before, after, dirty_hint, sync_mode > 0, threshold, trusted_before, false, mut mark, mut map)
    }
    defer { unlock_write(fd) }
    let normal = sync_mode == 0
    let extra = sync_mode >= 2
    let wal = path + "-wal"
    let shm = path + "-shm"
    let journal = path + "-journal"
    let need_hash = !trusted_before

    // Fast Path A: verified own-WAL generation (eliminates 1.1 MiB DB read,
    // O(T^2) WAL replay, redundant fsync(wal) on FULL checkpoint, and 1.1 MiB memcmp!).
    if mark.len() >= MARK_HDR_LEN && (mark[88] & MARK_DELETE_MODE) == 0 &&
       !__rt.fs_exists(journal) && !__rt.fs_exists(shm) &&
       mark_matches_before(mark, before, trusted_before) {
        var stamp = Vec.zeroed(4)
        if sql_file_stamp(fd, mut stamp) && mark_matches_stamp(mark, stamp) && same_wal(wal, mark) {
            let log_size = mark.read_u64_be(0)
            let committed = mark.read_u64_be(24)
            let wal_synced = (mark[88] & MARK_SYNCED) != 0
            let has_dmap = (mark[88] & MARK_DIRTY_MAP) != 0
            if counts.len() >= 2 { counts[0] = committed; counts[1] = 0 }
            let size = header_page_size(before)
            if checkpoint {
                if size > 0 && has_dmap && mark.len() == MARK_HDR_LEN + before.len() / size {
                    let prior_dirty = mark.slice_copy(MARK_HDR_LEN, before.len() / size)
                    if !wal_synced {
                        let log = sql_open(wal, 3)
                        if log < 0 { return IOERR }
                        let ok_sync = sql_sync(log)
                        sql_close(log)
                        if !ok_sync { return IOERR }
                    }
                    if !persist(fd, before, prior_dirty, size) { return IOERR }
                    if !__rt.fs_remove(wal) { return IOERR }
                    if extra && !sql_sync_parent(path) { return IOERR }
                    mark_store_quiet(mut mark, fd, before)
                    if counts.len() >= 2 { counts[1] = committed }
                    return 0
                }
            } else if after.len() >= 100 && before[18] == 2 && after[18] == 2 &&
                      before.read_u16_be(16) == after.read_u16_be(16) && size >= 4096 {
                let append = threshold >= 0 || log_size < 1048576
                if append {
                    let tail = mark.slice_copy(8, 16)
                    let pages = after.len() / size
                    let cur_dirty = if dirty_hint.len() == pages { dirty_hint } else { changed_pages(before, after, size) }
                    let frames = wal_transaction_dirty(before, after, tail, cur_dirty)
                    if frames.len() == 0 { return IOERR }
                    let new_frames = frames.len() / (size + 24)
                    let total_committed = committed + new_frames
                    let due = threshold > 0 && total_committed >= threshold
                    let do_sync = !normal || due
                    if !append_wal(wal, log_size, frames, do_sync) { return IOERR }
                    var cum_dirty = if has_dmap { mark.slice_copy(MARK_HDR_LEN, mark.len() - MARK_HDR_LEN) } else { every_page(pages) }
                    merge_dirty(mut cum_dirty, cur_dirty, pages)
                    if due {
                        auto_checkpoint(fd, path, before, after, cum_dirty, cur_dirty, extra, mut mark)
                    } else {
                        mark_store_wal(mut mark, fd, after, frames, log_size, total_committed, size, wal_synced && do_sync, cum_dirty, need_hash)
                    }
                    return 0
                }
            }
        }
    }

    // Fast Path B: verified DELETE-mode clean snapshot (skips 1.1 MiB full DB read + memcmp).
    if !checkpoint && mark.len() >= MARK_HDR_LEN && (mark[88] & MARK_DELETE_MODE) != 0 &&
       before.len() >= 100 && before[18] == 1 && after.len() >= 100 && after[18] == 1 &&
       !__rt.fs_exists(wal) && !__rt.fs_exists(shm) && !__rt.fs_exists(journal) &&
       mark_matches_before(mark, before, trusted_before) {
        var stamp = Vec.zeroed(4)
        if sql_file_stamp(fd, mut stamp) && mark_matches_stamp(mark, stamp) && stamp[1] == before.len() {
            let hdr = sql_read(fd, 0, 100)
            if hdr.len() == 100 && hdr.slice_eq(0, 100, before, 0) {
                let rc = rollback_commit_ex(fd, path, before, after, dirty_hint, extra)
                if rc == 0 { mark_store_delete(mut mark, fd, after, need_hash) }
                else { mark.clear() }
                return rc
            }
        }
    }

    // Full snapshot validation fallback (initial commit, stale snapshot, external writer, mode change).
    mark.clear()
    let result = snapshot(fd, path, true)
    if result.rc != 0 { return result.rc }
    if counts.len() >= 2 { counts[0] = result.committed; counts[1] = 0 }
    let current = result.image
    let dirty = result.dirty
    if !before.eq(current) { return -BUSY }
    let writing_wal = !checkpoint && current.len() >= 100 && after.len() >= 100 &&
        current[18] == 2 && after[18] == 2 && current.read_u16_be(16) == after.read_u16_be(16)
    // The standalone pager API retains its byte limit. SQL connections
    // configure an exact frame threshold, with zero disabling auto-checkpoints.
    let append = threshold >= 0 || result.log_size < 1048576
    if writing_wal && result.tail.len() == 16 && append && !__rt.fs_exists(shm) {
        let size = header_page_size(after)
        if size == 0 { return IOERR }
        let pages = after.len() / size
        let cur_dirty = if dirty_hint.len() == pages && size >= 4096 { dirty_hint } else { changed_pages(current, after, size) }
        let frames = wal_transaction_dirty(current, after, result.tail, cur_dirty)
        if frames.len() == 0 { return IOERR }
        let total_committed = result.committed + frames.len() / (size + 24)
        let due = threshold > 0 && total_committed >= threshold
        let do_sync = !normal || due
        if !append_wal(wal, result.log_size, frames, do_sync) { return IOERR }
        var cum_dirty = dirty.slice_copy(0, dirty.len())
        merge_dirty(mut cum_dirty, cur_dirty, pages)
        if due {
            auto_checkpoint(fd, path, current, after, cum_dirty, cur_dirty, extra, mut mark)
        } else if trusted_before {
            // Prior WAL frames came from snapshot(); mark synced=false unless we know they were synced.
            mark_store_wal(mut mark, fd, after, frames, result.log_size, total_committed, size, false, cum_dirty, false)
        } else {
            remember_commit(mut mark, frames, result.log_size, size)
        }
        return 0
    }
    if __rt.fs_exists(shm) {
        if current.len() < 100 || current[18] != 2 { return CORRUPT }
        if !__rt.fs_remove(shm) { return IOERR }
    }
    if __rt.fs_exists(wal) {
        if dirty.len() > 0 {
            // External writers may have left unsynced committed frames.
            let log = sql_open(wal, 3)
            if log < 0 { return IOERR }
            let synced = sql_sync(log)
            sql_close(log)
            if !synced || !persist(fd, current, dirty, current.len() / dirty.len()) { return IOERR }
        }
        if !__rt.fs_remove(wal) { return IOERR }
        if extra && !sql_sync_parent(path) { return IOERR }
    }
    if checkpoint {
        if counts.len() >= 2 { counts[1] = result.committed }
        if trusted_before { mark_store_quiet(mut mark, fd, before) }
        return 0
    }
    if after.len() < 100 { return IOERR }
    if writing_wal {
        let size = header_page_size(after)
        if size == 0 { return IOERR }
        let pages = after.len() / size
        let cur_dirty = if dirty_hint.len() == pages && size >= 4096 { dirty_hint } else { changed_pages(current, after, size) }
        let frames = wal_transaction_dirty(current, after, Bytes.new(), cur_dirty)
        if frames.len() == 0 { return IOERR }
        let new_frames = (frames.len() - 32) / (size + 24)
        let due = threshold > 0 && new_frames >= threshold
        let do_sync = !normal || due
        if !publish_wal(wal, frames, do_sync) { return IOERR }
        if due {
            auto_checkpoint(fd, path, current, after, Bytes.new(), cur_dirty, extra, mut mark)
        } else if trusted_before {
            mark_store_wal(mut mark, fd, after, frames, 0, new_frames, size, do_sync, cur_dirty, false)
        } else {
            remember_commit(mut mark, frames, 0, size)
        }
        return 0
    }
    let rc = rollback_commit_ex(fd, path, current, after, dirty_hint, extra)
    if rc == 0 && trusted_before && after[18] == 1 { mark_store_delete(mut mark, fd, after, false) }
    rc
}

fn rollback_commit(fd: i64, path: str, current: Bytes, after: Bytes) -> i64 {
    rollback_commit_ex(fd, path, current, after, Bytes.new(), false)
}

fn rollback_commit_ex(fd: i64, path: str, current: Bytes, after: Bytes, dirty_hint: Bytes, extra: bool) -> i64 {
    let journal = path + "-journal"
    let size = original_size(current)
    if size == 0 { return CORRUPT }
    let pages = if current.len() > after.len() { current.len() / size } else { after.len() / size }
    let dirty = if dirty_hint.len() == pages && size >= 4096 && current.len() == after.len() {
        dirty_hint
    } else {
        changed_pages(current, after, size)
    }
    let undo = journal_bytes(current, size, dirty)
    if undo.len() == 0 || !publish(journal, undo) { return IOERR }
    if !persist(fd, after, dirty, size) || !__rt.fs_remove(journal) {
        let _ = recover(fd, path)
        return IOERR
    }
    if extra && !sql_sync_parent(path) { return IOERR }
    0
}

pub fn pager_commit(path: str, reserved: i64, before: Bytes, after: Bytes, ms: i64, checkpoint: bool) -> i64 {
    var mark = Bytes.new()
    pager_commit_cached(path, reserved, before, after, ms, checkpoint, mut mark)
}

pub fn pager_commit_cached(path: str, reserved: i64, before: Bytes, after: Bytes, ms: i64, checkpoint: bool, mut mark: Bytes) -> i64 {
    var counts = Vec.new()
    pager_transact_ex(path, reserved, before, after, Bytes.new(), ms, checkpoint, 1, -1, false, mut mark, mut counts)
}

pub fn pager_transact(path: str, reserved: i64, before: Bytes, after: Bytes, ms: i64, checkpoint: bool, normal: bool, threshold: i64, mut mark: Bytes, mut counts: Vec[i64]) -> i64 {
    pager_transact_ex(path, reserved, before, after, Bytes.new(), ms, checkpoint, if normal { 0 } else { 1 }, threshold, false, mut mark, mut counts)
}

pub fn pager_transact_ex(path: str, reserved: i64, before: Bytes, after: Bytes, dirty_hint: Bytes, ms: i64, checkpoint: bool, sync_mode: i64, threshold: i64, trusted_before: bool, mut mark: Bytes, mut counts: Vec[i64]) -> i64 {
    let start = os_monotonic_ns()
    let fd = if reserved >= 0 { reserved } else { pager_reserve(path, ms) }
    if fd < 0 { mark.clear(); return -fd }
    defer { if reserved < 0 { pager_release(fd) } }
    while true {
        let rc = commit_once(fd, path, before, after, dirty_hint, checkpoint, sync_mode, threshold, trusted_before, mut mark, mut counts)
        // Sleeping cannot repair a stale snapshot. The caller must retry the transaction.
        if rc == -BUSY { mark.clear(); return BUSY }
        if rc != BUSY || !retry(start, ms) {
            if rc != 0 { mark.clear() }
            return rc
        }
    }
    mark.clear()
    IOERR
}

fn commit_inplace_once(fd: i64, path: str, after: Bytes, dirty_hint: Bytes, old_pgs: Vec[i64], old_data: Bytes, old_hdr: Bytes, old_len: i64, old_img_ptr: i64, sync_mode: i64, threshold: i64, mut mark: Bytes, mut wal_buf: Bytes, mut map: PageMap) -> i64 {
    if !lock_write(fd) {
        if !has_file(path, "-shm") { return BUSY }
        let size = header_page_size(after)
        if (mark.len() != SHM_MARK && !quiet_mark(mark)) || size < 4096 || dirty_hint.len() != after.len() / size { return -99 }
        return commit_shared(fd, path, old_hdr, after, dirty_hint, sync_mode > 0, threshold, true, true, mut mark, mut map)
    }
    defer { unlock_write(fd) }
    let normal = sync_mode == 0
    let extra = sync_mode >= 2
    let wal = path + "-wal"
    let shm = path + "-shm"
    let journal = path + "-journal"
    let size = header_page_size(after)
    if size < 4096 || after.len() % size != 0 || old_len < size || old_len % size != 0 { return -99 }
    let pages = after.len() / size
    let old_pages = old_len / size
    if dirty_hint.len() != pages { return -99 }

    // The log is empty: start one. No peer is connected, so an index is stale.
    if quiet_mark(mark) && !__rt.fs_exists(journal) &&
       old_hdr.len() == 100 && old_hdr[18] == 2 && after[18] == 2 &&
       old_hdr.read_u16_be(16) == after.read_u16_be(16) && after.len() >= old_len &&
       mark_matches_hdr(mark, old_hdr, old_len, old_img_ptr) && quiet_unchanged(fd, mark) {
        if __rt.fs_exists(wal) && (__rt.fs_file_size(wal) != 0 || !__rt.fs_remove(wal)) { return -99 }
        if __rt.fs_exists(shm) && !__rt.fs_remove(shm) { return -99 }
        let frames = wal_transaction_dirty(after, after, Bytes.new(), dirty_hint)
        if frames.len() == 0 { return IOERR }
        let new_frames = (frames.len() - 32) / (size + 24)
        let due = threshold > 0 && new_frames >= threshold
        let do_sync = !normal || due
        if !publish_wal(wal, frames, do_sync) { return IOERR }
        if due {
            auto_checkpoint(fd, path, after, after, Bytes.new(), dirty_hint, extra, mut mark)
            if quiet_mark(mark) { pages_stored(mut map) } else { mark.clear(); pages_logged(mut map, frames, 32, 0) }
        } else {
            mark_store_wal(mut mark, fd, after, frames, 0, new_frames, size, do_sync, dirty_hint, false)
            pages_logged(mut map, frames, 32, 0)
        }
        return 0
    }

    // Fast Path A (in-place WAL append, supports same-size and growing DBs, zero full-image copy)
    if mark.len() >= MARK_HDR_LEN && (mark[88] & MARK_DELETE_MODE) == 0 &&
       !__rt.fs_exists(journal) && !__rt.fs_exists(shm) &&
       old_hdr.len() == 100 && old_hdr[18] == 2 && after[18] == 2 &&
       old_hdr.read_u16_be(16) == after.read_u16_be(16) &&
       after.len() >= old_len &&
       mark_matches_hdr(mark, old_hdr, old_len, old_img_ptr) {
        var stamp = Vec.zeroed(4)
        if sql_file_stamp(fd, mut stamp) && mark_matches_stamp(mark, stamp) {
            let log = sql_open(wal, 3)
            if log >= 0 {
                let valid_wal = same_wal_fd(log, mark)
                if !valid_wal {
                    sql_close(log)
                } else {
                    let log_size = mark.read_u64_be(0)
                    let committed = mark.read_u64_be(24)
                    let wal_synced = (mark[88] & MARK_SYNCED) != 0
                    let has_dmap = (mark[88] & MARK_DIRTY_MAP) != 0
                    let append = threshold >= 0 || log_size < 1048576
                    if !append {
                        sql_close(log)
                    } else {
                        let tail = mark.slice_copy(8, 16)
                        if !wal_transaction_dirty_into(after, tail, dirty_hint, mut wal_buf) { sql_close(log); return IOERR }
                        let new_frames = wal_buf.len() / (size + 24)
                        let total_committed = committed + new_frames
                        let due = threshold > 0 && total_committed >= threshold
                        let do_sync = !normal || due
                        let wrote = sql_write(log, log_size, wal_buf) && (!do_sync || sql_data_sync(log))
                        if !wrote {
                            if sql_truncate(log, log_size) { let _ = sql_sync(log) }
                            sql_close(log)
                            return IOERR
                        }
                        sql_close(log)
                        if due {
                            var cum_dirty = if has_dmap { mark.slice_copy(MARK_HDR_LEN, mark.len() - MARK_HDR_LEN) } else { every_page(pages) }
                            merge_dirty(mut cum_dirty, dirty_hint, pages)
                            // A failed read leaves the log, like a failed checkpoint.
                            var image = (__mem.ptr_of(after) as Bytes)
                            if pages_load_dirty(fd, path, mut map, mut image, cum_dirty) {
                                auto_checkpoint(fd, path, after, after, cum_dirty, dirty_hint, extra, mut mark)
                            }
                            if quiet_mark(mark) { pages_stored(mut map) } else { mark.clear(); pages_logged(mut map, wal_buf, 0, log_size) }
                        } else if has_dmap && mark.len() == MARK_HDR_LEN + old_pages {
                            // Update verified WAL mark in-place: DB file stamp did not change.
                            if pages > old_pages {
                                mark.push_bytes(Bytes.zeroed(pages - old_pages))
                            }
                            mark.write_u64_be(0, log_size + wal_buf.len())
                            mark.copy_from(8, wal_buf, wal_buf.len() - size - 16, 16)
                            mark.write_u64_be(24, total_committed)
                            mark.write_u64_be(64, after.len())
                            mark.write_u64_be(72, __mem.ptr_of(after))
                            mark[88] = (if wal_synced && do_sync { MARK_SYNCED } else { 0 }) | MARK_DIRTY_MAP
                            mark.copy_from(92, after, 0, 100)
                            for k in 0..old_pgs.len() {
                                let pg = old_pgs[k]
                                if pg >= 0 && pg < pages { mark[MARK_HDR_LEN + pg] = 1 }
                            }
                            var np = old_pages
                            while np < pages {
                                mark[MARK_HDR_LEN + np] = 1
                                np += 1
                            }
                        } else {
                            var cum_dirty = if has_dmap { mark.slice_copy(MARK_HDR_LEN, mark.len() - MARK_HDR_LEN) } else { every_page(pages) }
                            merge_dirty(mut cum_dirty, dirty_hint, pages)
                            mark_store_wal(mut mark, fd, after, wal_buf, log_size, total_committed, size, wal_synced && do_sync, cum_dirty, false)
                        }
                        if !due { pages_logged(mut map, wal_buf, 0, log_size) }
                        return 0
                    }
                }
            }
        }
    }

    // Fast Path B (in-place DELETE commit, same-size zero full-image copy)
    if mark.len() >= MARK_HDR_LEN && (mark[88] & MARK_DELETE_MODE) != 0 &&
       old_hdr.len() == 100 && old_hdr[18] == 1 && after[18] == 1 &&
       after.len() == old_len &&
       !__rt.fs_exists(wal) && !__rt.fs_exists(shm) && !__rt.fs_exists(journal) &&
       mark_matches_hdr(mark, old_hdr, old_len, old_img_ptr) {
        var stamp = Vec.zeroed(4)
        if sql_file_stamp(fd, mut stamp) && mark_matches_stamp(mark, stamp) && stamp[1] == after.len() {
            let hdr = sql_read(fd, 0, 100)
            if hdr.len() == 100 && hdr.slice_eq(0, 100, old_hdr, 0) {
                let undo = journal_bytes_sparse(old_pgs, old_data, pages, size)
                if undo.len() == 0 || !publish(journal, undo) { mark.clear(); return IOERR }
                if !persist(fd, after, dirty_hint, size) || !__rt.fs_remove(journal) {
                    let _ = recover(fd, path)
                    mark.clear()
                    return IOERR
                }
                if extra && !sql_sync_parent(path) { mark.clear(); return IOERR }
                mark_store_delete(mut mark, fd, after, false)
                return 0
            }
        }
    }

    -99
}

// Attempt a zero-copy in-place commit using a verified own-generation mark and
// a sparse backup of modified pages. Returns 0 on success, -99 if the caller
// should restore the original pages and run full-snapshot `pager_transact_ex`,
// or an SQLite error code on lock timeout / I/O failure.
pub fn pager_transact_inplace(path: str, reserved: i64, after: Bytes, dirty_hint: Bytes, old_pgs: Vec[i64], old_data: Bytes, old_hdr: Bytes, old_len: i64, old_img_ptr: i64, ms: i64, sync_mode: i64, threshold: i64, mut mark: Bytes, mut wal_buf: Bytes, mut map: PageMap) -> i64 {
    let start = os_monotonic_ns()
    let fd = if reserved >= 0 { reserved } else { pager_reserve(path, ms) }
    if fd < 0 { mark.clear(); return -fd }
    defer { if reserved < 0 { pager_release(fd) } }
    while true {
        let rc = commit_inplace_once(fd, path, after, dirty_hint, old_pgs, old_data, old_hdr, old_len, old_img_ptr, sync_mode, threshold, mut mark, mut wal_buf, mut map)
        if rc == -99 { return -99 }
        if rc != BUSY || !retry(start, ms) {
            if rc != 0 { mark.clear() }
            return rc
        }
    }
    mark.clear()
    IOERR
}
