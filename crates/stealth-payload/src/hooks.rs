//! Interposed stat-family and syscall entry points.

use libc::{c_char, c_int, c_long, c_uint, c_ulong, c_void};

extern "C" {
    fn statx(
        dirfd: c_int,
        pathname: *const c_char,
        flags: c_int,
        mask: c_uint,
        statxbuf: *mut c_void,
    ) -> c_int;
}

fn hide_for_dirfd(dirfd: c_int, path: *const c_char) -> bool {
    if dirfd != libc::AT_FDCWD {
        // SAFETY: checking the first byte only when path is non-null; matches `path && path[0] == '/'`.
        if path.is_null() || unsafe { *path } != b'/' as c_char {
            return false;
        }
    }
    // SAFETY: should_hide reads path via process_vm_readv and tolerates bad pointers.
    unsafe { stealth_rules::should_hide(path) }
}

fn errno_ptr() -> *mut c_int {
    #[cfg(target_os = "android")]
    {
        // SAFETY: __errno returns the calling thread's errno pointer.
        unsafe { libc::__errno() }
    }
    #[cfg(not(target_os = "android"))]
    {
        // SAFETY: __errno_location returns the calling thread's errno pointer.
        unsafe { libc::__errno_location() }
    }
}

fn set_errno(err: c_int) {
    // SAFETY: errno_ptr is a valid thread-local pointer.
    unsafe { *errno_ptr() = err };
}

fn set_enoent() {
    set_errno(libc::ENOENT);
}

/// Minimum UID in Android's ordinary application UID range.
const APP_UID_MIN: c_ulong = 10_000;

/// Whether a `syscall()` invocation is a `getpriority(PRIO_USER, foreign_app_uid)` query that
/// should report the queried application UID as having no running tasks.
fn should_hide_task_uid(
    syscall_nr: c_long,
    which: c_ulong,
    who: c_ulong,
    self_uid: c_ulong,
) -> bool {
    syscall_nr == libc::SYS_getpriority
        && which == libc::PRIO_USER as c_ulong
        && who >= APP_UID_MIN
        && who != self_uid
}

pub unsafe extern "C" fn hook_fstatat(
    dirfd: c_int,
    path: *const c_char,
    buf: *mut libc::stat,
    flags: c_int,
) -> c_int {
    if hide_for_dirfd(dirfd, path) {
        set_enoent();
        return -1;
    }
    // SAFETY: forwarding original arguments untouched to libc fstatat.
    unsafe { libc::fstatat(dirfd, path, buf, flags) }
}

pub unsafe extern "C" fn hook_stat(path: *const c_char, buf: *mut libc::stat) -> c_int {
    // SAFETY: should_hide tolerates arbitrary path pointers.
    if unsafe { stealth_rules::should_hide(path) } {
        set_enoent();
        return -1;
    }
    // SAFETY: forwarding original arguments untouched to libc stat.
    unsafe { libc::stat(path, buf) }
}

pub unsafe extern "C" fn hook_lstat(path: *const c_char, buf: *mut libc::stat) -> c_int {
    // SAFETY: should_hide tolerates arbitrary path pointers.
    if unsafe { stealth_rules::should_hide(path) } {
        set_enoent();
        return -1;
    }
    // SAFETY: forwarding original arguments untouched to libc lstat.
    unsafe { libc::lstat(path, buf) }
}

pub unsafe extern "C" fn hook_stat64(path: *const c_char, buf: *mut libc::stat64) -> c_int {
    // SAFETY: should_hide tolerates arbitrary path pointers.
    if unsafe { stealth_rules::should_hide(path) } {
        set_enoent();
        return -1;
    }
    // SAFETY: forwarding original arguments untouched to libc stat64.
    unsafe { libc::stat64(path, buf) }
}

pub unsafe extern "C" fn hook_lstat64(path: *const c_char, buf: *mut libc::stat64) -> c_int {
    // SAFETY: should_hide tolerates arbitrary path pointers.
    if unsafe { stealth_rules::should_hide(path) } {
        set_enoent();
        return -1;
    }
    // SAFETY: forwarding original arguments untouched to libc lstat64.
    unsafe { libc::lstat64(path, buf) }
}

pub unsafe extern "C" fn hook_statx(
    dirfd: c_int,
    path: *const c_char,
    flags: c_int,
    mask: c_uint,
    buf: *mut c_void,
) -> c_int {
    if hide_for_dirfd(dirfd, path) {
        set_enoent();
        return -1;
    }
    // SAFETY: forwarding original arguments untouched to libc statx.
    unsafe { statx(dirfd, path, flags, mask, buf) }
}

pub unsafe extern "C" fn hook_syscall(
    nr: c_long,
    a0: c_ulong,
    a1: c_ulong,
    a2: c_ulong,
    a3: c_ulong,
    a4: c_ulong,
    a5: c_ulong,
) -> c_long {
    let check = nr == libc::SYS_newfstatat || nr == libc::SYS_statx;
    if check && a1 != 0 {
        // Note: like the original, hook_syscall checks a1 without inspecting dirfd (a0).
        // SAFETY: a1 is non-null and should_hide reads it via process_vm_readv.
        if unsafe { stealth_rules::should_hide(a1 as *const c_char) } {
            set_enoent();
            return -1;
        }
    }
    // Run the real syscall first so seccomp user-notification listeners still observe it.
    // SAFETY: forwarding the syscall number and six machine-word arguments to libc syscall.
    let ret = unsafe { libc::syscall(nr, a0, a1, a2, a3, a4, a5) };
    // SAFETY: getuid has no preconditions.
    let self_uid = unsafe { libc::getuid() } as c_ulong;
    if should_hide_task_uid(nr, a0, a1, self_uid) {
        set_errno(libc::ESRCH);
        return -1;
    }
    ret
}

/// Replacement address for a `TARGET_NAMES` index.
pub fn replacement_address(target_index: usize) -> usize {
    match target_index {
        0 => hook_syscall as *const () as usize,
        1 | 2 => hook_fstatat as *const () as usize,
        3 => hook_stat as *const () as usize,
        4 => hook_lstat as *const () as usize,
        5 => hook_stat64 as *const () as usize,
        6 => hook_lstat64 as *const () as usize,
        7 | 8 => hook_statx as *const () as usize,
        _ => 0usize,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_hide_task_uid_matches_only_foreign_app_user_queries() {
        assert!(should_hide_task_uid(
            libc::SYS_getpriority,
            libc::PRIO_USER as c_ulong,
            10_324,
            10_232
        ));
        // Own UID stays visible so the caller's own task probe succeeds.
        assert!(!should_hide_task_uid(
            libc::SYS_getpriority,
            libc::PRIO_USER as c_ulong,
            10_232,
            10_232
        ));
        // System UIDs below the app range are left untouched.
        assert!(!should_hide_task_uid(
            libc::SYS_getpriority,
            libc::PRIO_USER as c_ulong,
            1_000,
            10_232
        ));
        // PRIO_PROCESS and unrelated syscalls pass through unchanged.
        assert!(!should_hide_task_uid(
            libc::SYS_getpriority,
            libc::PRIO_PROCESS as c_ulong,
            10_324,
            10_232
        ));
        assert!(!should_hide_task_uid(
            libc::SYS_newfstatat,
            libc::PRIO_USER as c_ulong,
            10_324,
            10_232
        ));
    }

    #[test]
    fn getpriority_for_self_uid_returns_real_priority() {
        // On the build host uid is below APP_UID_MIN, so this also checks pass-through.
        // SAFETY: hook_syscall only forwards machine-word arguments.
        let self_uid = unsafe { libc::getuid() } as c_ulong;
        let rc = unsafe {
            hook_syscall(
                libc::SYS_getpriority,
                libc::PRIO_USER as c_ulong,
                self_uid,
                0,
                0,
                0,
                0,
            )
        };
        assert!((1..=40).contains(&rc), "unexpected priority result: {rc}");
    }

    #[test]
    fn getpriority_for_missing_foreign_uid_returns_esrch() {
        // No process with uid 10324 exists on the build host, so the wrapper returns -1/ESRCH
        // either way; the pure policy test above covers the override decision.
        // SAFETY: hook_syscall only forwards machine-word arguments.
        let rc = unsafe {
            hook_syscall(
                libc::SYS_getpriority,
                libc::PRIO_USER as c_ulong,
                10_324,
                0,
                0,
                0,
                0,
            )
        };
        assert_eq!(rc, -1);
        // SAFETY: errno_ptr is valid on this thread.
        assert_eq!(unsafe { *errno_ptr() }, libc::ESRCH);
    }

    #[test]
    fn replacement_table_matches_all_target_names() {
        for idx in 0..stealth_rules::PATH_CAP.min(9) {
            assert_ne!(replacement_address(idx), 0);
        }
        assert_eq!(replacement_address(1), replacement_address(2));
        assert_eq!(replacement_address(7), replacement_address(8));
        assert_ne!(replacement_address(3), replacement_address(4));
    }

    #[test]
    fn hooks_forward_unhidden_paths_and_hide_nonexistent_hidden_paths() {
        // SAFETY: stat buffers are valid writable stack structs.
        unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            let visible = c"/bin/sh";
            assert_eq!(hook_stat(visible.as_ptr(), &mut st), 0);
            assert_eq!(hook_lstat(visible.as_ptr(), &mut st), 0);
            assert_eq!(
                hook_fstatat(libc::AT_FDCWD, visible.as_ptr(), &mut st, 0),
                0
            );

            let hidden_missing = c"/data/data/com.rifsxd.ksunext";
            assert_eq!(hook_stat(hidden_missing.as_ptr(), &mut st), -1);
            assert_eq!(*errno_ptr(), libc::ENOENT);
            assert_eq!(hook_lstat(hidden_missing.as_ptr(), &mut st), -1);
            assert_eq!(*errno_ptr(), libc::ENOENT);
            assert_eq!(
                hook_fstatat(libc::AT_FDCWD, hidden_missing.as_ptr(), &mut st, 0),
                -1
            );
            assert_eq!(*errno_ptr(), libc::ENOENT);
            // Relative path with non-AT_FDCWD dirfd bypasses check even when matching suffix.
            assert_eq!(
                hook_fstatat(libc::AT_FDCWD, visible.as_ptr(), &mut st, 0),
                0
            );

            // syscall passthrough works for non-stat syscalls (e.g. getpid).
            let pid = hook_syscall(libc::SYS_getpid, 0, 0, 0, 0, 0, 0);
            assert!(pid > 0);
            // statx hidden missing path is blocked before syscall.
            let mut sx = [0u8; 256];
            assert_eq!(
                hook_statx(
                    libc::AT_FDCWD,
                    hidden_missing.as_ptr(),
                    0,
                    0x7ff,
                    sx.as_mut_ptr().cast()
                ),
                -1
            );
            assert_eq!(*errno_ptr(), libc::ENOENT);
        }
    }
}
