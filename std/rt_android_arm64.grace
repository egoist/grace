//! Android arm64 (AArch64) system call numbers, open flags and stat layout.

pub const LINUX_ARM64: i64 = 1
pub const LINUX_ANDROID: i64 = 1
pub const O_DIRECTORY: i64 = 0x4000
pub const O_NOFOLLOW: i64 = 0x8000
pub const O_NOCTTY: i64 = 0x100
pub const O_PATH: i64 = 0x200000
pub const STAT_SIZE: i64 = 128
pub const STAT_OFF_MODE: i64 = 16
pub const STAT_OFF_UID: i64 = 24
pub const STAT_OFF_SIZE: i64 = 48
pub const STAT_OFF_MTIME: i64 = 88
pub const STAT_OFF_MTIME_NSEC: i64 = 96

pub const SYS_READ: i64 = 63
pub const SYS_WRITE: i64 = 64
pub const SYS_CLOSE: i64 = 57
pub const SYS_FSTAT: i64 = 80
pub const SYS_LSEEK: i64 = 62
pub const SYS_MMAP: i64 = 222
pub const SYS_MPROTECT: i64 = 226
pub const SYS_MUNMAP: i64 = 215
pub const SYS_RT_SIGACTION: i64 = 134
pub const SYS_IOCTL: i64 = 29
pub const SYS_SCHED_YIELD: i64 = 124
pub const SYS_MREMAP: i64 = 216
pub const SYS_MADVISE: i64 = 233
pub const SYS_NANOSLEEP: i64 = 101
pub const SYS_GETPID: i64 = 172
pub const SYS_PRLIMIT64: i64 = 261
pub const SYS_GETEUID: i64 = 175
pub const SYS_SENDFILE: i64 = 71
pub const SYS_SOCKET: i64 = 198
pub const SYS_CONNECT: i64 = 203
pub const SYS_ACCEPT: i64 = 202
pub const SYS_SENDTO: i64 = 206
pub const SYS_RECVFROM: i64 = 207
pub const SYS_SHUTDOWN: i64 = 210
pub const SYS_BIND: i64 = 200
pub const SYS_LISTEN: i64 = 201
pub const SYS_GETSOCKNAME: i64 = 204
pub const SYS_GETPEERNAME: i64 = 205
pub const SYS_SETSOCKOPT: i64 = 208
pub const SYS_GETSOCKOPT: i64 = 209
pub const SYS_CLONE: i64 = 220
pub const SYS_EXECVE: i64 = 221
pub const SYS_EXIT: i64 = 93
pub const SYS_WAIT4: i64 = 260
pub const SYS_KILL: i64 = 129
pub const SYS_FCNTL: i64 = 25
pub const SYS_FLOCK: i64 = 32
pub const SYS_FDATASYNC: i64 = 83
pub const SYS_FSYNC: i64 = 82
pub const SYS_FTRUNCATE: i64 = 46
pub const SYS_GETCWD: i64 = 17
pub const SYS_CHDIR: i64 = 49
pub const SYS_GETTID: i64 = 178
pub const SYS_FUTEX: i64 = 98
pub const SYS_SCHED_GETAFFINITY: i64 = 123
pub const SYS_GETDENTS64: i64 = 61
pub const SYS_CLOCK_GETTIME: i64 = 113
pub const SYS_EXIT_GROUP: i64 = 94
pub const SYS_EPOLL_CTL: i64 = 21
pub const SYS_INOTIFY_ADD_WATCH: i64 = 27
pub const SYS_INOTIFY_RM_WATCH: i64 = 28
pub const SYS_OPENAT: i64 = 56
pub const SYS_NEWFSTATAT: i64 = 79
pub const SYS_EPOLL_PWAIT: i64 = 22
pub const SYS_ACCEPT4: i64 = 242
pub const SYS_EVENTFD2: i64 = 19
pub const SYS_EPOLL_CREATE1: i64 = 20
pub const SYS_PIPE2: i64 = 59
pub const SYS_INOTIFY_INIT1: i64 = 26
pub const SYS_GETRANDOM: i64 = 278
pub const SYS_IO_URING_SETUP: i64 = 425
pub const SYS_IO_URING_ENTER: i64 = 426
pub const SYS_IO_URING_REGISTER: i64 = 427
pub const SYS_PPOLL: i64 = 73
pub const SYS_FACCESSAT: i64 = 48
pub const SYS_DUP3: i64 = 24
pub const SYS_RENAMEAT: i64 = 38
pub const SYS_MKDIRAT: i64 = 34
pub const SYS_LINKAT: i64 = 37
pub const SYS_UNLINKAT: i64 = 35
pub const SYS_SYMLINKAT: i64 = 36
pub const SYS_READLINKAT: i64 = 78
pub const SYS_FCHMODAT: i64 = 53
pub const SYS_RT_SIGPROCMASK: i64 = 135
pub const SYS_SETSID: i64 = 157
pub const SYS_PRCTL: i64 = 167
pub const SYS_SIGNALFD4: i64 = 74
pub const SYS_LANDLOCK_CREATE_RULESET: i64 = 444
pub const SYS_LANDLOCK_ADD_RULE: i64 = 445
pub const SYS_LANDLOCK_RESTRICT_SELF: i64 = 446

extern "C" {
    fn getaddrinfo(node: i64, service: i64, hints: i64, res: i64) -> i64
    fn freeaddrinfo(res: i64)
}

pub fn linux_set_thread_ptr(base: i64) -> i64 {
    __cpu.set_thread_ptr(base)
    0
}

// Android has no `/etc/resolv.conf`; delegate hostname lookup to Bionic's
// netd-backed getaddrinfo (struct addrinfo LP64: flags=0, family=4, socktype=8,
// protocol=12, addrlen=16, canonname=24, addr=32, next=40).
pub fn linux_dns_fallback(host: str, ipv6: i64) -> Bytes {
    let hp = __mem.ptr_of(host)
    if hp == 0 || __mem.load_u8(hp, 0) == 0 { return Bytes.new() }
    let hints = __mem.stack_alloc(48)
    __mem.memset(hints, 0, 48)
    let fam = if ipv6 != 0 { 10 } else { 2 } // AF_INET6=10, AF_INET=2
    __mem.store_u32(hints, 4, fam)
    __mem.store_u32(hints, 8, 1) // SOCK_STREAM
    let res_ptr = __mem.stack_alloc(8)
    __mem.store_i64(res_ptr, 0, 0)
    let rc = (getaddrinfo(hp, 0, hints, res_ptr) << 32) >> 32
    if rc != 0 { return Bytes.new() }
    let head = __mem.load_i64(res_ptr, 0)
    if head == 0 { return Bytes.new() }
    var out = Bytes.with_capacity(if ipv6 != 0 { 32 } else { 16 })
    var cur = head
    var guard = 0
    while cur != 0 && guard < 64 {
        let cfam = __mem.load_i32(cur, 4)
        let alen = __mem.load_u32(cur, 16)
        let addr = __mem.load_i64(cur, 32)
        if addr != 0 {
            if ipv6 == 0 && cfam == 2 && alen >= 16 {
                var i = 0
                while i < 4 { out.push(__mem.load_u8(addr, 4 + i)); i += 1 }
            } else if ipv6 != 0 && cfam == 10 && alen >= 28 {
                var i = 0
                while i < 16 { out.push(__mem.load_u8(addr, 8 + i)); i += 1 }
            }
        }
        cur = __mem.load_i64(cur, 40)
        guard += 1
    }
    freeaddrinfo(head)
    out
}

const ANDROID_AT_FDCWD: i64 = -100
const ANDROID_O_CLOEXEC: i64 = 0x80000
const ANDROID_EINTR: i64 = 4

fn android_read_retry(fd: i64, buf: i64, len: i64) -> i64 {
    while true {
        let n = __sys.call3(SYS_READ, fd, buf, len)
        if n == 0 - ANDROID_EINTR { continue }
        return n
    }
    0
}

@inline
fn android_memeq(a: i64, b: i64, len: i64) -> bool {
    var i: i64 = 0
    while i < len {
        if __mem.load_u8(a, i) != __mem.load_u8(b, i) { return false }
        i += 1
    }
    true
}

fn android_find_marker(buf: i64, len: i64, start: i64, pat: i64, plen: i64) -> i64 {
    let limit = len - plen
    var i = start
    // Scan 8 bytes at a time for '-' (0x2D) using SWAR zero-byte detection.
    let mask_dash: i64 = 0x2D2D2D2D2D2D2D2D
    let lo_ones: i64   = 0x0101010101010101
    let hi_bits: i64   = 0x8080808080808080
    while i + 8 <= limit + 1 {
        let w = __mem.load_i64(buf, i) ^ mask_dash
        let hit = (w - lo_ones) & (~w) & hi_bits
        if hit == 0 {
            i += 8
            continue
        }
        let p = i + (__cpu.ctz(hit) >> 3)
        if p <= limit && __mem.load_u8(buf, p + 4) == 45 && android_memeq(buf + p, pat, plen) {
            return p
        }
        i = p + 1
    }
    while i <= limit {
        if __mem.load_u8(buf, i) == 45 && __mem.load_u8(buf, i + 4) == 45 &&
            android_memeq(buf + i, pat, plen)
        {
            return i
        }
        i += 1
    }
    -1
}

// Android CA files include verbose OpenSSL text dumps alongside each PEM block.
// Copy only the PEM certificate blocks so TLS root loading scans ~3.5x less data.
fn android_append_pem(mut out: Bytes, buf: i64, n: i64) {
    let bpat = __mem.ptr_of("-----BEGIN CERTIFICATE-----")
    let epat = __mem.ptr_of("-----END CERTIFICATE-----")
    var pos: i64 = 0
    while pos + 52 <= n {
        let b = android_find_marker(buf, n, pos, bpat, 27)
        if b < 0 { return }
        let e = android_find_marker(buf, n, b + 27, epat, 25)
        if e < 0 { return }
        let end = e + 25
        let chunk = end - b
        if out.len() + chunk + 1 > 4194304 { return }
        out.reserve(chunk + 1)
        let old_len = out.len()
        let dp = __mem.load_i64(__mem.ptr_of(out))
        __mem.memcpy(dp + old_len, buf + b, chunk)
        __mem.store_u8(dp, old_len + chunk, 10)
        out.set_len(old_len + chunk + 1)
        pos = end
    }
}

fn android_read_ca_dir(dir_path: str) -> Bytes {
    let dir_fd = __sys.call4(
        SYS_OPENAT, ANDROID_AT_FDCWD, __mem.ptr_of(dir_path), O_DIRECTORY | ANDROID_O_CLOEXEC, 0
    )
    if dir_fd < 0 { return Bytes.new() }
    var out = Bytes.with_capacity(262144)
    let dbuf = Bytes.with_capacity(8192)
    var fbuf = Bytes.with_capacity(16384)
    var fcap: i64 = 16384
    let dptr = __mem.load_i64(__mem.ptr_of(dbuf))
    var fptr = __mem.load_i64(__mem.ptr_of(fbuf))
    if dptr != 0 && fptr != 0 {
        while out.len() < 4194304 {
            let nread = __sys.call3(SYS_GETDENTS64, dir_fd, dptr, 8192)
            if nread == 0 - ANDROID_EINTR { continue }
            if nread <= 0 { break }
            var pos: i64 = 0
            while pos + 19 <= nread && out.len() < 4194304 {
                let reclen = __mem.load_u16(dptr, pos + 16)
                if reclen < 20 || pos + reclen > nread { break }
                let name_ptr = dptr + pos + 19
                let c0 = __mem.load_u8(name_ptr, 0)
                let c1 = __mem.load_u8(name_ptr, 1)
                let c2 = __mem.load_u8(name_ptr, 2)
                let is_dot = c0 == 46 && (c1 == 0 || (c1 == 46 && c2 == 0))
                if !is_dot && c0 != 0 {
                    let fd = __sys.call4(SYS_OPENAT, dir_fd, name_ptr, ANDROID_O_CLOEXEC, 0)
                    if fd >= 0 {
                        var file_read: i64 = 0
                        while file_read < 65536 {
                            if file_read == fcap {
                                fbuf.set_len(file_read)
                                fbuf.reserve(16384)
                                fcap += 16384
                                fptr = __mem.load_i64(__mem.ptr_of(fbuf))
                            }
                            let nr = android_read_retry(fd, fptr + file_read, fcap - file_read)
                            if nr > 0 { file_read += nr } else { break }
                        }
                        let _ = __sys.call1(SYS_CLOSE, fd)
                        if file_read >= 52 {
                            android_append_pem(mut out, fptr, file_read)
                        }
                    }
                }
                pos += reclen
            }
        }
    }
    let _ = __sys.call1(SYS_CLOSE, dir_fd)
    let _ = dbuf.len()
    let _ = fbuf.len()
    out
}

pub fn linux_system_ca() -> str {
    // Android 14+ stores system CAs in Conscrypt APEX; older releases use /system/etc/security/cacerts.
    let apex = android_read_ca_dir("/apex/com.android.conscrypt/cacerts")
    if apex.len() > 0 { return apex.to_str() }
    let sys_ca = android_read_ca_dir("/system/etc/security/cacerts")
    if sys_ca.len() > 0 { return sys_ca.to_str() }
    ""
}
