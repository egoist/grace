//! Linux x64 system call numbers, open flags and stat layout.

pub const LINUX_ARM64: i64 = 0
pub const LINUX_ANDROID: i64 = 0
pub const O_DIRECTORY: i64 = 0x10000
pub const O_NOFOLLOW: i64 = 0x20000
pub const O_NOCTTY: i64 = 0x100
pub const O_PATH: i64 = 0x200000
pub const STAT_SIZE: i64 = 144
pub const STAT_OFF_MODE: i64 = 24
pub const STAT_OFF_UID: i64 = 28
pub const STAT_OFF_SIZE: i64 = 48
pub const STAT_OFF_MTIME: i64 = 88
pub const STAT_OFF_MTIME_NSEC: i64 = 96

pub const SYS_READ: i64 = 0
pub const SYS_WRITE: i64 = 1
pub const SYS_CLOSE: i64 = 3
pub const SYS_FSTAT: i64 = 5
pub const SYS_LSEEK: i64 = 8
pub const SYS_MMAP: i64 = 9
pub const SYS_MPROTECT: i64 = 10
pub const SYS_MUNMAP: i64 = 11
pub const SYS_RT_SIGACTION: i64 = 13
pub const SYS_IOCTL: i64 = 16
pub const SYS_SCHED_YIELD: i64 = 24
pub const SYS_MREMAP: i64 = 25
pub const SYS_MADVISE: i64 = 28
pub const SYS_NANOSLEEP: i64 = 35
pub const SYS_GETPID: i64 = 39
pub const SYS_PRLIMIT64: i64 = 302
pub const SYS_GETEUID: i64 = 107
pub const SYS_SENDFILE: i64 = 40
pub const SYS_SOCKET: i64 = 41
pub const SYS_CONNECT: i64 = 42
pub const SYS_ACCEPT: i64 = 43
pub const SYS_SENDTO: i64 = 44
pub const SYS_RECVFROM: i64 = 45
pub const SYS_SHUTDOWN: i64 = 48
pub const SYS_BIND: i64 = 49
pub const SYS_LISTEN: i64 = 50
pub const SYS_GETSOCKNAME: i64 = 51
pub const SYS_GETPEERNAME: i64 = 52
pub const SYS_SETSOCKOPT: i64 = 54
pub const SYS_GETSOCKOPT: i64 = 55
pub const SYS_CLONE: i64 = 56
pub const SYS_EXECVE: i64 = 59
pub const SYS_EXIT: i64 = 60
pub const SYS_WAIT4: i64 = 61
pub const SYS_KILL: i64 = 62
pub const SYS_FCNTL: i64 = 72
pub const SYS_FLOCK: i64 = 73
pub const SYS_FDATASYNC: i64 = 75
pub const SYS_FSYNC: i64 = 74
pub const SYS_FTRUNCATE: i64 = 77
pub const SYS_GETCWD: i64 = 79
pub const SYS_CHDIR: i64 = 80
pub const SYS_GETTID: i64 = 186
pub const SYS_FUTEX: i64 = 202
pub const SYS_SCHED_GETAFFINITY: i64 = 204
pub const SYS_GETDENTS64: i64 = 217
pub const SYS_CLOCK_GETTIME: i64 = 228
pub const SYS_EXIT_GROUP: i64 = 231
pub const SYS_EPOLL_CTL: i64 = 233
pub const SYS_INOTIFY_ADD_WATCH: i64 = 254
pub const SYS_INOTIFY_RM_WATCH: i64 = 255
pub const SYS_OPENAT: i64 = 257
pub const SYS_NEWFSTATAT: i64 = 262
pub const SYS_EPOLL_PWAIT: i64 = 281
pub const SYS_ACCEPT4: i64 = 288
pub const SYS_EVENTFD2: i64 = 290
pub const SYS_EPOLL_CREATE1: i64 = 291
pub const SYS_PIPE2: i64 = 293
pub const SYS_INOTIFY_INIT1: i64 = 294
pub const SYS_GETRANDOM: i64 = 318
pub const SYS_IO_URING_SETUP: i64 = 425
pub const SYS_IO_URING_ENTER: i64 = 426
pub const SYS_IO_URING_REGISTER: i64 = 427
pub const SYS_PPOLL: i64 = 271
pub const SYS_FACCESSAT: i64 = 269
pub const SYS_DUP3: i64 = 292
pub const SYS_RENAMEAT: i64 = 264
pub const SYS_MKDIRAT: i64 = 258
pub const SYS_LINKAT: i64 = 265
pub const SYS_UNLINKAT: i64 = 263
pub const SYS_SYMLINKAT: i64 = 266
pub const SYS_READLINKAT: i64 = 267
pub const SYS_FCHMODAT: i64 = 268
pub const SYS_RT_SIGPROCMASK: i64 = 14
pub const SYS_SETSID: i64 = 112
pub const SYS_PRCTL: i64 = 157
pub const SYS_SIGNALFD4: i64 = 289
pub const SYS_LANDLOCK_CREATE_RULESET: i64 = 444
pub const SYS_LANDLOCK_ADD_RULE: i64 = 445
pub const SYS_LANDLOCK_RESTRICT_SELF: i64 = 446

pub fn linux_set_thread_ptr(base: i64) -> i64 {
    // arch_prctl(ARCH_SET_GS, base)
    __sys.call2(158, 0x1001, base)
}

pub fn linux_dns_fallback(host: str, ipv6: i64) -> Bytes {
    let _ = host
    let _ = ipv6
    Bytes.new()
}

pub fn linux_system_ca() -> str { "" }
