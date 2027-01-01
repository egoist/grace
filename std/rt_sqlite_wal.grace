// SQLite WAL records and recovery. File locks, syncing and checkpoint order
// belong to the caller. See https://sqlite.org/fileformat2.html#walformat
use std.crypto

const WAL_LE: i64 = 0x377f0682
const WAL_BE: i64 = 0x377f0683
const WAL_VERSION: i64 = 3007000
const WAL_HEADER: i64 = 32
const FRAME_HEADER: i64 = 24
const MAX_PAGE: i64 = 0xfffffffe
const LOCK_BYTE: i64 = 0x40000000

struct WalSum {
    a: i64,
    b: i64,
}

// Header fields and stored checksums are always big endian. Only the
// input words of the rolling checksum follow the low bit of the magic.
fn update(mut sum: WalSum, data: Bytes, off: i64, count: i64, big: bool) {
    var a = sum.a
    var b = sum.b
    var i = off
    let end = off + count
    if big {
        while i < end {
            a = (a + b + data.read_u32_be(i)) & 0xffffffff
            b = (b + a + data.read_u32_be(i + 4)) & 0xffffffff
            i += 8
        }
    } else {
        // Four pairs fit in 39 bits before reduction. Defer the masks
        // until the end of each group, retaining the exact low 32 bits.
        let dptr = __mem.load_i64(__mem.ptr_of(data), 0)
        while i <= end - 32 {
            let x = __mem.load_i64(dptr, i)
            let y = __mem.load_i64(dptr, i + 8)
            let z = __mem.load_i64(dptr, i + 16)
            let w = __mem.load_i64(dptr, i + 24)
            a += b + (x & 0xffffffff)
            b += a + ((x >> 32) & 0xffffffff)
            a += b + (y & 0xffffffff)
            b += a + ((y >> 32) & 0xffffffff)
            a += b + (z & 0xffffffff)
            b += a + ((z >> 32) & 0xffffffff)
            a = (a + b + (w & 0xffffffff)) & 0xffffffff
            b = (b + a + ((w >> 32) & 0xffffffff)) & 0xffffffff
            i += 32
        }
        while i < end {
            let x = __mem.load_i64(dptr, i)
            a = (a + b + (x & 0xffffffff)) & 0xffffffff
            b = (b + a + ((x >> 32) & 0xffffffff)) & 0xffffffff
            i += 8
        }
    }
    sum.a = a
    sum.b = b
}

/// Checksum of a WAL-index header, as stored in its last eight bytes.
pub fn wal_index_sum(hdr: Bytes) -> i64 {
    var sum = WalSum { a: 0, b: 0 }
    update(mut sum, hdr, 0, 40, false)
    sum.a | (sum.b << 32)
}

fn matches(sum: WalSum, wal: Bytes, off: i64) -> bool {
    sum.a == wal.read_u32_be(off) && sum.b == wal.read_u32_be(off + 4)
}

fn valid_page_size(size: i64) -> bool {
    size >= 512 && size <= 65536 && (size & (size - 1)) == 0
}

fn page_size(image: Bytes, off: i64) -> i64 {
    if image.len() - off < 100 || !image.slice_eq_str(off, 15, "SQLite format 3") || image[off + 15] != 0 {
        return 0
    }
    let n = image.read_u16_be(off + 16)
    if n == 1 { return 65536 }
    if valid_page_size(n) { return n }
    0
}

/// Replay only the prefix ending at the last valid commit. A torn, stale
/// or uncommitted tail contributes no pages. Return false without touching
/// the image for an invalid header or a commit that cannot be reconstructed.
pub fn wal_apply(mut image: Bytes, wal: Bytes) -> bool {
    var dirty = Bytes.new()
    var tail = Bytes.new()
    wal_replay(mut image, wal, mut dirty, mut tail)
}

// Report the committed pages to the checkpointer. Never include pending
// frames or pages discarded by a later truncation.
pub fn wal_replay(mut image: Bytes, wal: Bytes, mut dirty: Bytes, mut tail: Bytes) -> bool {
    wal_replay_count(mut image, wal, mut dirty, mut tail) >= 0
}

// Return the number of frames through the last valid commit, including
// any repeated pages. A negative result denotes an unusable log.
pub fn wal_replay_count(mut image: Bytes, wal: Bytes, mut dirty: Bytes, mut tail: Bytes) -> i64 {
    dirty.clear()
    var pages = Vec.zeroed(1)
    let size = if wal.len() >= WAL_HEADER { wal.read_u32_be(8) } else { 0 }
    let count = wal_scan(page_size(image, 0), image.len(), wal, mut tail, mut pages)
    if count <= 0 { return count }

    // No mutation until the whole committed prefix is known to be usable.
    // Walk backwards so each dirty page is copied only once, even if
    // many transactions rewrote the page before this checkpoint.
    let bytes = pages[0] * size
    let locked = LOCK_BYTE / size + 1
    let skip = image.len() / size < locked && locked <= pages[0]
    if bytes > image.len() { image.reserve(bytes - image.len()) }
    dirty.push_bytes(Bytes.zeroed(pages[0]))
    image.set_len(bytes)
    if skip { image.copy_from(LOCK_BYTE, Bytes.zeroed(size), 0, size) }
    let stride = FRAME_HEADER + size
    var off = WAL_HEADER + count * stride
    while off > WAL_HEADER {
        off -= stride
        let pg = wal.read_u32_be(off)
        if pg <= pages[0] && dirty[pg - 1] == 0 {
            dirty[pg - 1] = 1
            image.copy_from((pg - 1) * size, wal, off + FRAME_HEADER, size)
        }
    }
    count
}

// Like `wal_replay_count` for a database that stays on disk: `at` gets, for
// each page, the offset of its newest committed content in the log, or -1.
// `base` and `length` are the page size and the length of the database file.
pub fn wal_locate(base: i64, length: i64, wal: Bytes, mut at: Vec[i64], mut tail: Bytes) -> i64 {
    at.clear()
    var pages = Vec.zeroed(1)
    let count = wal_scan(base, length, wal, mut tail, mut pages)
    if count < 0 { return count }
    let n = if count > 0 { pages[0] } else { length / base }
    at.reserve(n)
    for i in 0..n { at.push(-1) }
    if count > 0 {
        let size = wal.read_u32_be(8)
        if size != base { return -1 }
        let stride = FRAME_HEADER + size
        for i in 0..count {
            let off = WAL_HEADER + i * stride
            let pg = wal.read_u32_be(off)
            if pg <= n { at[pg - 1] = off + FRAME_HEADER }
        }
    }
    count
}

// Verify the log up to its last valid commit, which leaves `pages[0]` pages.
fn wal_scan(base: i64, length: i64, wal: Bytes, mut tail: Bytes, mut pages_out: Vec[i64]) -> i64 {
    tail.clear()
    if wal.len() == 0 { return 0 }
    if wal.len() < WAL_HEADER { return -1 }
    let magic = wal.read_u32_be(0)
    if magic != WAL_LE && magic != WAL_BE { return -1 }
    let big = magic == WAL_BE
    let size = wal.read_u32_be(8)
    if wal.read_u32_be(4) != WAL_VERSION || !valid_page_size(size) { return -1 }
    var sum = WalSum { a: 0, b: 0 }
    update(mut sum, wal, 0, 24, big)
    if !matches(sum, wal, 24) { return -1 }

    let salt = wal.read_u64_be(16)
    let stride = FRAME_HEADER + size
    let locked = LOCK_BYTE / size + 1
    var end = WAL_HEADER
    var pages = 0
    var header = false
    var committed_header = false
    var off = WAL_HEADER
    while off <= wal.len() - stride {
        let pg = wal.read_u32_be(off)
        if pg == 0 || pg > MAX_PAGE || pg == locked || wal.read_u64_be(off + 8) != salt { break }
        update(mut sum, wal, off, 8, big)
        update(mut sum, wal, off + FRAME_HEADER, size, big)
        if !matches(sum, wal, off + 16) { break }
        if pg == 1 { header = true }
        let commit = wal.read_u32_be(off + 4)
        if commit > 0 {
            committed_header = header
            pages = commit
            end = off + stride
        }
        off += stride
    }
    if pages == 0 { return 0 }
    if pages > MAX_PAGE { return -1 }

    // A checkpoint interrupted during page one can leave no trustworthy
    // header. A committed page one supplies the layout in that case.
    // Only complete base pages may fill holes in a sparse transaction.
    let available = if base == size || (base == 0 && committed_header) { length / size } else { 0 }
    let extra = if pages > available { pages - available } else { 0 }
    let skip = if available < locked && locked <= pages { 1 } else { 0 }
    // Bound all allocations by the input lengths, even for a forged commit.
    if extra - skip > (end - WAL_HEADER) / stride { return -1 }
    var missing = extra - skip
    var covered = Bytes.zeroed(extra)
    var first = 0
    off = WAL_HEADER
    while off < end {
        let pg = wal.read_u32_be(off)
        if pg == 1 { first = off + FRAME_HEADER }
        if pg > available && pg <= pages && covered[pg - available - 1] == 0 {
            covered[pg - available - 1] = 1
            missing -= 1
        }
        off += stride
    }
    if missing != 0 || (first > 0 && page_size(wal, first) != size) { return -1 }

    // Resume only a fully verified generation ending at a commit. The
    // duplicate final frame keeps the preceding commit outside the sector
    // touched by the next append, even if the append tears that sector.
    if !big && size >= 4096 && end == wal.len() && end >= WAL_HEADER + 2 * stride {
        let last = end - stride
        if wal.read_u64_be(last) == wal.read_u64_be(last - stride) &&
           wal.slice_eq(last + FRAME_HEADER, size, wal, last - stride + FRAME_HEADER) {
            tail.push_bytes_slice(wal, last + 8, 16)
        }
    }

    pages_out[0] = pages
    (end - WAL_HEADER) / stride
}

/// Encode a complete snapshot as one fresh transaction. The caller supplies
/// the database header, including its read/write mode bytes, unchanged.
pub fn wal_encode(image: Bytes) -> Bytes {
    wal_diff(Bytes.new(), image)
}

// Protect whole 4 KiB sectors for sub-sector page sizes. Always include
// page one so that a torn checkpoint header can be repaired from the WAL.
// The longer image determines the extent, including any truncated tail.
pub fn changed_pages(before: Bytes, after: Bytes, size: i64) -> Bytes {
    if !valid_page_size(size) { return Bytes.new() }
    let span = if size < 4096 { 4096 } else { size }
    let end = if before.len() > after.len() { before.len() } else { after.len() }
    var dirty = Bytes.zeroed((end + size - 1) / size)
    let same = page_size(before, 0) == size && page_size(after, 0) == size
    var off = 0
    while off < end {
        let n = if end - off < span { end - off } else { span }
        if off == 0 || !same || off + n > before.len() || off + n > after.len() ||
           !before.slice_eq(off, n, after, off) {
            var i = off
            while i < off + n { dirty[i / size] = 1; i += size }
        }
        off += span
    }
    dirty
}

pub fn wal_diff(before: Bytes, image: Bytes) -> Bytes {
    encode(before, image, Bytes.new(), Bytes.new(), false)
}

// A nonempty tail contains the validated salt and rolling checksum from
// the previous commit. Return just the new frames for an existing WAL.
pub fn wal_transaction(before: Bytes, image: Bytes, tail: Bytes) -> Bytes {
    encode(before, image, tail, Bytes.new(), true)
}

// Same as `wal_transaction`, accepting an exact precomputed dirty-page bitmap
// (from in-place page patching) to avoid scanning unchanged database pages.
pub fn wal_transaction_dirty(before: Bytes, image: Bytes, tail: Bytes, dirty_hint: Bytes) -> Bytes {
    encode(before, image, tail, dirty_hint, true)
}

// Encode WAL append frames directly into a caller-owned scratch buffer to avoid
// per-commit 32 KiB heap allocations and minor page faults.
pub fn wal_transaction_dirty_into(image: Bytes, tail: Bytes, dirty_hint: Bytes, mut wal: Bytes) -> bool {
    wal.clear()
    let size = page_size(image, 0)
    if size < 4096 || image.len() % size != 0 || tail.len() != 16 { return false }
    let pages = image.len() / size
    if pages == 0 || pages > MAX_PAGE || dirty_hint.len() != pages { return false }
    let locked = LOCK_BYTE / size + 1
    let dptr = __mem.load_i64(__mem.ptr_of(dirty_hint), 0)
    var frames = 0
    for i in 0..pages {
        if i + 1 != locked && __mem.load_u8(dptr, i) != 0 { frames += 1 }
    }
    if frames == 0 { return false }
    let stride = FRAME_HEADER + size
    let commit = stride * frames
    let total = commit + stride
    wal.reserve(total)
    wal.set_len(total)
    let wptr = __mem.load_i64(__mem.ptr_of(wal), 0)
    let iptr = __mem.load_i64(__mem.ptr_of(image), 0)
    var sum = WalSum { a: tail.read_u32_be(8), b: tail.read_u32_be(12) }
    let salt = tail.read_u64_be(0)
    var off = 0
    var pg = 1
    while pg <= pages {
        if pg != locked && __mem.load_u8(dptr, pg - 1) != 0 {
            wal.write_u32_be(off, pg)
            wal.write_u32_be(off + 4, if off + stride >= commit { pages } else { 0 })
            wal.write_u64_be(off + 8, salt)
            __mem.memcpy(wptr + off + FRAME_HEADER, iptr + (pg - 1) * size, size)
            update(mut sum, wal, off, 8, false)
            update(mut sum, wal, off + FRAME_HEADER, size, false)
            wal.write_u32_be(off + 16, sum.a)
            wal.write_u32_be(off + 20, sum.b)
            off += stride
            if off == commit && off < total { continue }
        }
        pg += 1
    }
    true
}

fn encode(before: Bytes, image: Bytes, tail: Bytes, dirty_hint: Bytes, pad: bool) -> Bytes {
    let size = page_size(image, 0)
    if size == 0 || image.len() % size != 0 { return Bytes.new() }
    let pages = image.len() / size
    if pages == 0 || pages > MAX_PAGE { return Bytes.new() }
    let locked = LOCK_BYTE / size + 1
    let dirty = if dirty_hint.len() == pages && size >= 4096 { dirty_hint } else { changed_pages(before, image, size) }
    var frames = 0
    for i in 0..pages {
        if i + 1 != locked && dirty[i] != 0 { frames += 1 }
    }
    let stride = FRAME_HEADER + size
    let header = if tail.len() == 0 { WAL_HEADER } else { 0 }
    let commit = header + stride * frames
    let total = if pad && size >= 4096 { commit + stride } else { commit }
    var wal = Bytes.with_capacity(total)
    wal.set_len(total)
    var sum = WalSum { a: 0, b: 0 }
    var salt = 0
    if header > 0 {
        wal.write_u32_be(0, WAL_LE)
        wal.write_u32_be(4, WAL_VERSION)
        wal.write_u32_be(8, size)
        wal.write_u32_be(12, 0)
        let random = crypto.random_bytes(8)
        if random.len() != 8 { return Bytes.new() }
        salt = random.read_u64_be(0)
        wal.write_u64_be(16, salt)
        update(mut sum, wal, 0, 24, false)
        wal.write_u32_be(24, sum.a)
        wal.write_u32_be(28, sum.b)
    } else {
        if tail.len() != 16 { return Bytes.new() }
        salt = tail.read_u64_be(0)
        sum.a = tail.read_u32_be(8)
        sum.b = tail.read_u32_be(12)
    }
    var off = header
    var pg = 1
    while pg <= pages {
        if pg != locked && dirty[pg - 1] != 0 {
            wal.write_u32_be(off, pg)
            wal.write_u32_be(off + 4, if off + stride >= commit { pages } else { 0 })
            wal.write_u64_be(off + 8, salt)
            wal.copy_from(off + FRAME_HEADER, image, (pg - 1) * size, size)
            update(mut sum, wal, off, 8, false)
            update(mut sum, wal, off + FRAME_HEADER, size, false)
            wal.write_u32_be(off + 16, sum.a)
            wal.write_u32_be(off + 20, sum.b)
            off += stride
            if off == commit && off < total { continue }
        }
        pg += 1
    }
    wal
}
