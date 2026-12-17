//! Linux Landlock LSM (ABI v1+) filesystem confinement helpers.

/// Applies Linux Landlock LSM (ABI v1+) filesystem confinement to non-pivoted sandboxes:
/// read+exec allowed only for system runtime directories, read+write allowed only for `rw_dir` and `/tmp`.
///
/// Gracefully succeeds when the running kernel lacks Landlock (`ENOSYS` / `EOPNOTSUPP`), and
/// fails closed on any unexpected error once Landlock is available.
#[cfg(target_os = "linux")]
pub(super) fn apply_landlock_sandbox(rw_dir: &std::ffi::CStr) -> std::io::Result<()> {
    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }
    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    // Landlock ABI v1 filesystem access rights (supported on every kernel >= 5.13).
    const ACCESS_RO: u64 = (1 << 0) // EXECUTE
        | (1 << 2) // READ_FILE
        | (1 << 3); // READ_DIR
    const ACCESS_RW: u64 = ACCESS_RO
        | (1 << 1) // WRITE_FILE
        | (1 << 4) // REMOVE_DIR
        | (1 << 5) // REMOVE_FILE
        | (1 << 6) // MAKE_CHAR
        | (1 << 7) // MAKE_DIR
        | (1 << 8) // MAKE_REG
        | (1 << 9) // MAKE_SOCK
        | (1 << 10) // MAKE_FIFO
        | (1 << 11) // MAKE_BLOCK
        | (1 << 12); // MAKE_SYM

    let attr = LandlockRulesetAttr {
        handled_access_fs: ACCESS_RW,
    };
    // SAFETY: valid Landlock ABI v1 ruleset struct passed to raw kernel syscall.
    let ruleset_fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &raw const attr,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    } as libc::c_int;
    if ruleset_fd < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) {
            return Ok(());
        }
        return Err(err);
    }

    let add_fd = |pfd: libc::c_int, access: u64| {
        if pfd < 0 {
            return;
        }
        let rule = LandlockPathBeneathAttr {
            allowed_access: access,
            parent_fd: pfd,
        };
        // SAFETY: attaching valid path_beneath rule to open Landlock ruleset FD.
        unsafe {
            let _ = libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &raw const rule,
                0u32,
            );
        }
    };

    for &(fd, is_rw) in static_landlock_path_fds() {
        add_fd(fd, if is_rw { ACCESS_RW } else { ACCESS_RO });
    }
    // SAFETY: single O_PATH open for this Box's private rw_dir.
    let rw_fd = unsafe { libc::open(rw_dir.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if rw_fd >= 0 {
        add_fd(rw_fd, ACCESS_RW);
        unsafe {
            libc::close(rw_fd);
        }
    }

    // SAFETY: PR_SET_NO_NEW_PRIVS is already set; restrict_self enforces the ruleset irrevocably.
    let rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
    let err = if rc != 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    unsafe {
        libc::close(ruleset_fd);
    }
    match err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[cfg(target_os = "linux")]
pub(super) fn static_landlock_path_fds() -> &'static [(libc::c_int, bool); 10] {
    static FDS: std::sync::OnceLock<[(libc::c_int, bool); 10]> = std::sync::OnceLock::new();
    FDS.get_or_init(|| {
        let paths: [(&std::ffi::CStr, bool); 10] = [
            (c"/usr", false),
            (c"/bin", false),
            (c"/sbin", false),
            (c"/lib", false),
            (c"/lib64", false),
            (c"/etc", false),
            (c"/proc", false),
            (c"/dev", false),
            (c"/dev/null", true),
            (c"/tmp", true),
        ];
        let mut out = [(-1, false); 10];
        for (i, &(path, is_rw)) in paths.iter().enumerate() {
            // SAFETY: pre-opening immutable system O_PATH FDs once per process (O_CLOEXEC).
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
            out[i] = (fd, is_rw);
        }
        out
    })
}

#[cfg(target_os = "linux")]
pub(super) unsafe fn apply_landlock_with_fds(
    static_fds: &[(libc::c_int, bool); 10],
    rw_dir: &std::ffi::CStr,
) {
    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }
    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const ACCESS_RO: u64 = (1 << 0) | (1 << 2) | (1 << 3);
    const ACCESS_RW: u64 = ACCESS_RO
        | (1 << 1)
        | (1 << 4)
        | (1 << 5)
        | (1 << 6)
        | (1 << 7)
        | (1 << 8)
        | (1 << 9)
        | (1 << 10)
        | (1 << 11)
        | (1 << 12);

    let attr = LandlockRulesetAttr {
        handled_access_fs: ACCESS_RW,
    };
    let ruleset_fd = libc::syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        &raw const attr,
        std::mem::size_of::<LandlockRulesetAttr>(),
        0u32,
    ) as libc::c_int;
    if ruleset_fd < 0 {
        return;
    }
    for &(pfd, is_rw) in static_fds {
        if pfd >= 0 {
            let rule = LandlockPathBeneathAttr {
                allowed_access: if is_rw { ACCESS_RW } else { ACCESS_RO },
                parent_fd: pfd,
            };
            let _ = libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &raw const rule,
                0u32,
            );
        }
    }
    let rw_fd = libc::open(rw_dir.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
    if rw_fd >= 0 {
        let rule = LandlockPathBeneathAttr {
            allowed_access: ACCESS_RW,
            parent_fd: rw_fd,
        };
        let _ = libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &raw const rule,
            0u32,
        );
        libc::close(rw_fd);
    }
    let _ = libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32);
    libc::close(ruleset_fd);
}

#[cfg(target_os = "linux")]
pub(super) unsafe fn create_base_landlock_ruleset() -> libc::c_int {
    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }
    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const ACCESS_RO: u64 = (1 << 0) | (1 << 2) | (1 << 3);
    const ACCESS_RW: u64 = ACCESS_RO
        | (1 << 1)
        | (1 << 4)
        | (1 << 5)
        | (1 << 6)
        | (1 << 7)
        | (1 << 8)
        | (1 << 9)
        | (1 << 10)
        | (1 << 11)
        | (1 << 12);

    let attr = LandlockRulesetAttr {
        handled_access_fs: ACCESS_RW,
    };
    let ruleset_fd = libc::syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        &raw const attr,
        std::mem::size_of::<LandlockRulesetAttr>(),
        0u32,
    ) as libc::c_int;
    if ruleset_fd < 0 {
        return -1;
    }
    let paths: [(&std::ffi::CStr, bool); 10] = [
        (c"/usr", false),
        (c"/bin", false),
        (c"/sbin", false),
        (c"/lib", false),
        (c"/lib64", false),
        (c"/etc", false),
        (c"/dev", false),
        (c"/proc", false),
        (c"/sys", false),
        (c"/tmp", true),
    ];
    for (p, is_rw) in paths {
        let pfd = libc::open(p.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
        if pfd >= 0 {
            let rule = LandlockPathBeneathAttr {
                allowed_access: if is_rw { ACCESS_RW } else { ACCESS_RO },
                parent_fd: pfd,
            };
            let _ = libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &raw const rule,
                0u32,
            );
            libc::close(pfd);
        }
    }
    ruleset_fd
}

#[cfg(target_os = "linux")]
pub(super) unsafe fn finish_landlock_ruleset(ruleset_fd: libc::c_int, rw_dir: &std::ffi::CStr) {
    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const ACCESS_RW: u64 = (1 << 0)
        | (1 << 1)
        | (1 << 2)
        | (1 << 3)
        | (1 << 4)
        | (1 << 5)
        | (1 << 6)
        | (1 << 7)
        | (1 << 8)
        | (1 << 9)
        | (1 << 10)
        | (1 << 11)
        | (1 << 12);

    if ruleset_fd < 0 {
        return;
    }
    let rw_fd = libc::open(rw_dir.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
    if rw_fd >= 0 {
        let rule = LandlockPathBeneathAttr {
            allowed_access: ACCESS_RW,
            parent_fd: rw_fd,
        };
        let _ = libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &raw const rule,
            0u32,
        );
        libc::close(rw_fd);
    }
    let _ = libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32);
    libc::close(ruleset_fd);
}
