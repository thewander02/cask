//! Compile-time seccomp-BPF denylist and strict OCI allowlist filters.

#[cfg(target_os = "linux")]
use crate::spec::SeccompMode;

/// Installs the configured seccomp-BPF filter, failing closed if the kernel rejects it.
#[cfg(target_os = "linux")]
pub(super) fn install_seccomp(mode: SeccompMode) -> std::io::Result<()> {
    match mode {
        SeccompMode::Denylist => install_seccomp_bpf(),
        SeccompMode::StrictAllowlist => install_seccomp_allowlist(),
    }
}

/// Installs a compact classic BPF seccomp filter (`SECCOMP_MODE_FILTER`) denying dangerous
/// host/kernel-escape syscalls with `EPERM` while allowing all normal workload syscalls at native speed.
#[cfg(target_os = "linux")]
pub(super) fn install_seccomp_bpf() -> std::io::Result<()> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
    const SECCOMP_MODE_FILTER: libc::c_long = 2;

    const OFFSET_NR: u32 = 0;
    const OFFSET_ARCH: u32 = 4;

    #[cfg(target_arch = "x86_64")]
    const EXPECTED_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
    #[cfg(target_arch = "aarch64")]
    const EXPECTED_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        const BLOCKED_SYSCALLS: &[u32] = &[
            libc::SYS_kexec_load as u32,
            libc::SYS_kexec_file_load as u32,
            libc::SYS_init_module as u32,
            libc::SYS_finit_module as u32,
            libc::SYS_delete_module as u32,
            libc::SYS_reboot as u32,
            libc::SYS_swapon as u32,
            libc::SYS_swapoff as u32,
            libc::SYS_ptrace as u32,
            libc::SYS_bpf as u32,
            libc::SYS_perf_event_open as u32,
            libc::SYS_acct as u32,
            libc::SYS_settimeofday as u32,
            libc::SYS_clock_settime as u32,
            libc::SYS_open_by_handle_at as u32,
            libc::SYS_mount as u32,
            libc::SYS_umount2 as u32,
            libc::SYS_pivot_root as u32,
            libc::SYS_unshare as u32,
            libc::SYS_setns as u32,
            libc::SYS_io_uring_setup as u32,
            libc::SYS_io_uring_enter as u32,
            libc::SYS_io_uring_register as u32,
            libc::SYS_userfaultfd as u32,
            libc::SYS_keyctl as u32,
            libc::SYS_add_key as u32,
            libc::SYS_request_key as u32,
            libc::SYS_process_vm_readv as u32,
            libc::SYS_process_vm_writev as u32,
            libc::SYS_mount_setattr as u32,
            libc::SYS_open_tree as u32,
            libc::SYS_move_mount as u32,
            libc::SYS_fsopen as u32,
            libc::SYS_fsconfig as u32,
            libc::SYS_fsmount as u32,
            libc::SYS_personality as u32,
        ];

        const PROG_LEN: usize = 4 + BLOCKED_SYSCALLS.len() + 2;
        const fn build_denylist_bpf() -> [SockFilter; PROG_LEN] {
            let mut prog = [SockFilter {
                code: 0,
                jt: 0,
                jf: 0,
                k: 0,
            }; PROG_LEN];
            prog[0] = SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFFSET_ARCH,
            };
            prog[1] = SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 1,
                jf: 0,
                k: EXPECTED_ARCH,
            };
            prog[2] = SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ERRNO_EPERM,
            };
            prog[3] = SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFFSET_NR,
            };
            let n = BLOCKED_SYSCALLS.len();
            let mut i = 0usize;
            while i < n {
                prog[4 + i] = SockFilter {
                    code: BPF_JMP | BPF_JEQ | BPF_K,
                    jt: (n - i) as u8,
                    jf: 0,
                    k: BLOCKED_SYSCALLS[i],
                };
                i += 1;
            }
            prog[4 + n] = SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            };
            prog[4 + n + 1] = SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ERRNO_EPERM,
            };
            prog
        }

        static DENYLIST_BPF: [SockFilter; PROG_LEN] = build_denylist_bpf();
        let fprog = SockFprog {
            len: PROG_LEN as u16,
            filter: DENYLIST_BPF.as_ptr(),
        };
        // SAFETY: compile-time static seccomp-BPF program installed after PR_SET_NO_NEW_PRIVS.
        if unsafe { libc::prctl(libc::PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &raw const fprog) } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Installs an OCI-grade default-deny seccomp-BPF **allowlist** blocking every syscall outside
/// the standard POSIX/Linux/musl/glibc/networking workload set with `EPERM`.
#[cfg(target_os = "linux")]
pub(super) fn install_seccomp_allowlist() -> std::io::Result<()> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
    const SECCOMP_MODE_FILTER: libc::c_long = 2;

    #[cfg(target_arch = "x86_64")]
    const EXPECTED_ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const EXPECTED_ARCH: u32 = 0xc000_00b7;

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        // Standard safe workload syscalls (I/O, memory, signals, threads, sockets, epoll, fs, time).
        const ALLOWED: &[u32] = &[
            libc::SYS_read as u32,
            libc::SYS_write as u32,
            libc::SYS_close as u32,
            libc::SYS_fstat as u32,
            libc::SYS_lseek as u32,
            libc::SYS_mmap as u32,
            libc::SYS_mprotect as u32,
            libc::SYS_munmap as u32,
            libc::SYS_brk as u32,
            libc::SYS_rt_sigaction as u32,
            libc::SYS_rt_sigprocmask as u32,
            libc::SYS_rt_sigreturn as u32,
            libc::SYS_ioctl as u32,
            libc::SYS_pread64 as u32,
            libc::SYS_pwrite64 as u32,
            libc::SYS_readv as u32,
            libc::SYS_writev as u32,
            libc::SYS_sched_yield as u32,
            libc::SYS_mremap as u32,
            libc::SYS_madvise as u32,
            libc::SYS_dup as u32,
            libc::SYS_dup3 as u32,
            libc::SYS_nanosleep as u32,
            libc::SYS_getpid as u32,
            libc::SYS_getppid as u32,
            libc::SYS_getuid as u32,
            libc::SYS_geteuid as u32,
            libc::SYS_getgid as u32,
            libc::SYS_getegid as u32,
            libc::SYS_gettid as u32,
            libc::SYS_getpgrp as u32,
            libc::SYS_getpgid as u32,
            libc::SYS_setpgid as u32,
            libc::SYS_setsid as u32,
            libc::SYS_socket as u32,
            libc::SYS_connect as u32,
            libc::SYS_accept as u32,
            libc::SYS_accept4 as u32,
            libc::SYS_sendto as u32,
            libc::SYS_recvfrom as u32,
            libc::SYS_sendmsg as u32,
            libc::SYS_recvmsg as u32,
            libc::SYS_shutdown as u32,
            libc::SYS_bind as u32,
            libc::SYS_listen as u32,
            libc::SYS_getsockname as u32,
            libc::SYS_getpeername as u32,
            libc::SYS_socketpair as u32,
            libc::SYS_setsockopt as u32,
            libc::SYS_getsockopt as u32,
            libc::SYS_clone as u32,
            libc::SYS_clone3 as u32,
            libc::SYS_execve as u32,
            libc::SYS_exit as u32,
            libc::SYS_exit_group as u32,
            libc::SYS_wait4 as u32,
            libc::SYS_kill as u32,
            libc::SYS_tgkill as u32,
            libc::SYS_uname as u32,
            libc::SYS_fcntl as u32,
            libc::SYS_flock as u32,
            libc::SYS_fsync as u32,
            libc::SYS_fdatasync as u32,
            libc::SYS_truncate as u32,
            libc::SYS_ftruncate as u32,
            libc::SYS_getcwd as u32,
            libc::SYS_chdir as u32,
            libc::SYS_fchdir as u32,
            libc::SYS_umask as u32,
            libc::SYS_getrlimit as u32,
            libc::SYS_prlimit64 as u32,
            libc::SYS_gettimeofday as u32,
            libc::SYS_clock_gettime as u32,
            libc::SYS_clock_getres as u32,
            libc::SYS_clock_nanosleep as u32,
            libc::SYS_getdents64 as u32,
            libc::SYS_openat as u32,
            libc::SYS_mkdirat as u32,
            libc::SYS_newfstatat as u32,
            libc::SYS_unlinkat as u32,
            libc::SYS_renameat as u32,
            libc::SYS_renameat2 as u32,
            libc::SYS_linkat as u32,
            libc::SYS_symlinkat as u32,
            libc::SYS_readlinkat as u32,
            libc::SYS_fchmod as u32,
            libc::SYS_fchmodat as u32,
            libc::SYS_fchown as u32,
            libc::SYS_fchownat as u32,
            libc::SYS_faccessat as u32,
            libc::SYS_faccessat2 as u32,
            libc::SYS_utimensat as u32,
            libc::SYS_statx as u32,
            libc::SYS_statfs as u32,
            libc::SYS_fstatfs as u32,
            libc::SYS_pipe2 as u32,
            libc::SYS_epoll_create1 as u32,
            libc::SYS_epoll_ctl as u32,
            libc::SYS_epoll_pwait as u32,
            libc::SYS_eventfd2 as u32,
            libc::SYS_timerfd_create as u32,
            libc::SYS_timerfd_settime as u32,
            libc::SYS_timerfd_gettime as u32,
            libc::SYS_signalfd4 as u32,
            libc::SYS_ppoll as u32,
            libc::SYS_pselect6 as u32,
            libc::SYS_futex as u32,
            libc::SYS_set_tid_address as u32,
            libc::SYS_set_robust_list as u32,
            libc::SYS_rseq as u32,
            libc::SYS_getrandom as u32,
            libc::SYS_memfd_create as u32,
            libc::SYS_copy_file_range as u32,
            libc::SYS_sendfile as u32,
            libc::SYS_splice as u32,
            libc::SYS_prctl as u32,
            libc::SYS_sched_getaffinity as u32,
            libc::SYS_sigaltstack as u32,
            libc::SYS_sysinfo as u32,
            libc::SYS_times as u32,
            libc::SYS_getrusage as u32,
            libc::SYS_capget as u32,
        ];
        #[cfg(target_arch = "x86_64")]
        const ALLOWED_ARCH: &[u32] = &[
            libc::SYS_arch_prctl as u32,
            libc::SYS_stat as u32,
            libc::SYS_lstat as u32,
            libc::SYS_access as u32,
            libc::SYS_poll as u32,
            libc::SYS_pipe as u32,
            libc::SYS_dup2 as u32,
            libc::SYS_fork as u32,
            libc::SYS_vfork as u32,
            libc::SYS_readlink as u32,
            libc::SYS_mkdir as u32,
            libc::SYS_rmdir as u32,
            libc::SYS_unlink as u32,
            libc::SYS_rename as u32,
            libc::SYS_chmod as u32,
            libc::SYS_epoll_wait as u32,
            libc::SYS_open as u32,
        ];
        #[cfg(not(target_arch = "x86_64"))]
        const ALLOWED_ARCH: &[u32] = &[];

        // Program layout:
        // [0] Load arch
        // [1] JEQ EXPECTED_ARCH -> +1 else deny
        // [2] RET EPERM
        // [3] Load nr
        // [4..4+N] JEQ nr -> jump to ALLOW (at 4+N+1); N < 200 so jt fits in u8
        // [4+N] RET EPERM (default deny!)
        // [4+N+1] RET ALLOW
        let mut prog = [SockFilter {
            code: 0,
            jt: 0,
            jf: 0,
            k: 0,
        }; 200];
        let mut idx = 0usize;
        prog[idx] = SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 4,
        };
        idx += 1;
        prog[idx] = SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: EXPECTED_ARCH,
        };
        idx += 1;
        prog[idx] = SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        };
        idx += 1;
        prog[idx] = SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        };
        idx += 1;

        let n = ALLOWED.len() + ALLOWED_ARCH.len();
        for (i, &nr) in ALLOWED.iter().chain(ALLOWED_ARCH.iter()).enumerate() {
            let jump_to_allow = (n - i) as u8;
            prog[idx] = SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: jump_to_allow,
                jf: 0,
                k: nr,
            };
            idx += 1;
        }
        prog[idx] = SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        };
        idx += 1;
        prog[idx] = SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        };
        idx += 1;

        let fprog = SockFprog {
            len: idx as u16,
            filter: prog.as_ptr(),
        };
        // SAFETY: valid default-deny seccomp-BPF allowlist installed after PR_SET_NO_NEW_PRIVS.
        if unsafe { libc::prctl(libc::PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &raw const fprog) } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}
