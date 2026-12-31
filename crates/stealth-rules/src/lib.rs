//! Path hiding policy shared by the payload hooks.

use std::ffi::c_void;
use std::mem;

/// Data directory prefixes hidden from other UIDs.
pub const HIDDEN_PREFIXES: [&str; 6] = [
    "/data/user/0/org.frknkrc44.hma_oss",
    "/data/data/org.frknkrc44.hma_oss",
    "/data/user/0/com.rifsxd.ksunext",
    "/data/data/com.rifsxd.ksunext",
    "/data/user/0/moe.shizuku.privileged.api",
    "/data/data/moe.shizuku.privileged.api",
];

/// Size of the stack buffer used when copying a candidate path.
pub const PATH_CAP: usize = 256;

/// Match a byte string path against `prefix` on a path component boundary.
pub fn starts_with_path(path: &[u8], prefix: &[u8]) -> bool {
    if !path.starts_with(prefix) {
        return false;
    }
    path.len() == prefix.len() || path[prefix.len()] == b'/'
}

/// Return whether `path` (without its NUL terminator) hits any hidden prefix.
pub fn is_hidden_path(path: &[u8]) -> bool {
    HIDDEN_PREFIXES
        .iter()
        .any(|prefix| starts_with_path(path, prefix.as_bytes()))
}

/// Pure decision: hide when hidden and not proven to belong to `process_uid`.
pub fn should_hide_decision(hidden: bool, owner_uid: Option<u32>, process_uid: u32) -> bool {
    hidden && owner_uid != Some(process_uid)
}

/// Copy up to `dst.len() - 1` bytes from `src` without faulting on bad pointers.
///
/// # Safety
///
/// `src` must be a readable or invalid process address value; it is never dereferenced
/// directly, only read through `process_vm_readv`. `dst` is only written through its slice.
pub unsafe fn safe_path(src: *const libc::c_char, dst: &mut [u8]) -> bool {
    if src.is_null() || dst.len() < 2 {
        return false;
    }
    let limit = dst.len() - 1;
    let mut total = 0usize;
    while total < limit {
        let cur = (src as usize).wrapping_add(total);
        // Keep the original 4 KiB chunking: 4 KiB-aligned spans never cross a 16 KiB page either.
        let page_left = 4096 - (cur & 4095);
        let want = (limit - total).min(page_left);
        // SAFETY: dst has room for `limit` bytes and `total + want <= limit`.
        let local = unsafe {
            libc::iovec {
                iov_base: dst.as_mut_ptr().add(total).cast::<c_void>(),
                iov_len: want,
            }
        };
        let remote = libc::iovec {
            iov_base: cur as *mut c_void,
            iov_len: want,
        };
        // SAFETY: iovecs point to valid writable/readable spans for this process (remote is
        // read by the kernel via process_vm_readv, which reports -1 on unreadable pages).
        let got = unsafe { libc::process_vm_readv(libc::getpid(), &local, 1, &remote, 1, 0) };
        if got <= 0 {
            return false;
        }
        let got = got as usize;
        if dst[total..total + got].contains(&0) {
            return true;
        }
        total += got;
        if got < want {
            return false;
        }
    }
    dst[limit] = 0;
    true
}

/// Return whether `path` should be hidden from the current process.
///
/// # Safety
///
/// `path` is only inspected via `process_vm_readv` and NUL-safe local copies, so arbitrary
/// non-null pointer values are handled without faulting.
pub unsafe fn should_hide(path: *const libc::c_char) -> bool {
    let mut buf = [0u8; PATH_CAP];
    // SAFETY: buf is a valid 256-byte slice owned here.
    if !unsafe { safe_path(path, &mut buf) } {
        return false;
    }
    let mut end = buf.len() - 1;
    for (i, &b) in buf.iter().enumerate() {
        if b == 0 {
            end = i;
            break;
        }
    }
    let hidden = is_hidden_path(&buf[..end]);
    if !hidden {
        return false;
    }
    // SAFETY: zeroed() is valid for a POSIX stat struct before fstatat fills it.
    let mut st: libc::stat = unsafe { mem::zeroed() };
    // SAFETY: buf is always NUL-terminated within its bounds after safe_path returns true.
    let rc = unsafe { libc::fstatat(libc::AT_FDCWD, buf.as_ptr().cast(), &mut st, 0) };
    let owner_uid = if rc == 0 { Some(st.st_uid) } else { None };
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    should_hide_decision(hidden, owner_uid, uid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{c_char, CString};

    #[test]
    fn original_assertions_hold() {
        let mut out = [0u8; PATH_CAP];
        let p = c"/data/user/0/com.rifsxd.ksunext";
        assert!(unsafe { safe_path(p.as_ptr(), &mut out) });
        let expected = b"/data/user/0/com.rifsxd.ksunext";
        assert_eq!(&out[..expected.len()], expected);
        assert_eq!(out[expected.len()], 0);
        assert!(is_hidden_path(&out[..expected.len()]));
        assert!(is_hidden_path(b"/data/data/org.frknkrc44.hma_oss/child"));
        assert!(!is_hidden_path(b"/data/user/0/com.rifsxd.ksunext2"));
        assert!(!is_hidden_path(b"/data/user/0/com.rifsxd.ksunext_extra"));
        assert!(!is_hidden_path(b"/data/local/tmp/ksu"));

        assert!(!unsafe { safe_path(std::ptr::null(), &mut out) });
        assert!(!unsafe { safe_path(std::ptr::dangling::<c_char>(), &mut out) });
    }

    #[test]
    fn safe_path_crosses_page_boundary() {
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        assert!(ps >= 4096);
        // SAFETY: mmap anonymous private memory of two pages.
        let mem = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                ps * 2,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mem, libc::MAP_FAILED);
        let text = b"/data/user/0/org.frknkrc44.hma_oss\0";
        // Place the string so it crosses the page boundary with its last bytes.
        let base = mem as *mut u8;
        let crossing = unsafe { base.add(ps - (text.len() - 5)) };
        // SAFETY: crossing..crossing+text.len() lies within the two mapped pages.
        unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), crossing, text.len()) };
        let mut out = [0u8; PATH_CAP];
        let ok = unsafe { safe_path(crossing.cast(), &mut out) };
        assert!(ok);
        let end = out.iter().position(|&b| b == 0).unwrap_or(0);
        assert_eq!(&out[..end], &text[..text.len() - 1]);
        assert!(is_hidden_path(&out[..end]));
        // SAFETY: mem and ps*2 match the earlier successful mmap.
        unsafe { libc::munmap(mem, ps * 2) };
    }

    #[test]
    fn safe_path_rejects_tiny_buffer_and_truncates_long_path() {
        let mut tiny = [0u8; 1];
        assert!(!unsafe { safe_path(c"/data".as_ptr(), &mut tiny) });

        let long = vec![b'a'; 400];
        let mut src = long.clone();
        src.push(0);
        let mut out = [0x55u8; 256];
        assert!(unsafe { safe_path(src.as_ptr().cast(), &mut out) });
        assert_eq!(&out[..255], &long[..255]);
        assert_eq!(out[255], 0);
    }

    #[test]
    fn boundary_and_decision_cases() {
        assert!(starts_with_path(b"/abc", b"/abc"));
        assert!(starts_with_path(b"/abc/def", b"/abc"));
        assert!(!starts_with_path(b"/abcx", b"/abc"));
        assert!(!starts_with_path(b"/ab", b"/abc"));
        assert!(!starts_with_path(b"", b"/abc"));
        assert!(!is_hidden_path(b""));

        assert!(should_hide_decision(true, None, 1000));
        assert!(should_hide_decision(true, Some(1001), 1000));
        assert!(!should_hide_decision(true, Some(1000), 1000));
        assert!(!should_hide_decision(false, None, 1000));
        assert!(!should_hide_decision(false, Some(1001), 1000));
    }

    #[test]
    fn should_hide_handles_missing_and_unreadable_paths() {
        // Hidden prefixes do not exist on the Linux build host, so fstatat fails and they hide.
        let hidden = c"/data/data/com.rifsxd.ksunext/files";
        assert!(unsafe { should_hide(hidden.as_ptr()) });
        // Unreadable pointer must return false without crashing.
        assert!(!unsafe { should_hide(std::ptr::dangling::<c_char>()) });
        assert!(!unsafe { should_hide(std::ptr::null()) });
        // Non-hidden readable path is never hidden.
        let visible = CString::new("/system/bin/sh").unwrap_or_default();
        assert!(!unsafe { should_hide(visible.as_ptr()) });
    }
}
