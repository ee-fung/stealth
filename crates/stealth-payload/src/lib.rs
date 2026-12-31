//! Payload library embedded in the Zygisk loader and dlopened inside app processes.

mod elf_patch;
mod hooks;

use std::ffi::{c_void, CStr};
use std::sync::Mutex;
use std::time::Duration;

static PATCHED_LIBS: Mutex<Vec<usize>> = Mutex::new(Vec::new());

fn lock_patched_libs() -> std::sync::MutexGuard<'static, Vec<usize>> {
    PATCHED_LIBS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn is_patchable_library_name(name: &[u8]) -> bool {
    name.starts_with(b"/data/app/")
}

unsafe extern "C" fn patch_all_cb(
    info: *mut libc::dl_phdr_info,
    _size: usize,
    data: *mut c_void,
) -> libc::c_int {
    if info.is_null() || data.is_null() {
        return 0;
    }
    // SAFETY: info is supplied by dl_iterate_phdr and data points to our locked Vec<usize>.
    let info = unsafe { &*info };
    if info.dlpi_name.is_null() {
        return 0;
    }
    // SAFETY: dlpi_name is a linker-owned NUL-terminated library path string.
    let name_bytes = unsafe { CStr::from_ptr(info.dlpi_name) }.to_bytes();
    if !is_patchable_library_name(name_bytes) {
        return 0;
    }
    let base = info.dlpi_addr as usize;
    if base == 0 {
        return 0;
    }
    // SAFETY: data is the &mut Vec<usize> pointer passed below.
    let patched = unsafe { &mut *data.cast::<Vec<usize>>() };
    if patched.contains(&base) {
        return 0;
    }
    if patched.try_reserve(1).is_err() {
        return 0;
    }
    patched.push(base);
    // SAFETY: base came from a currently loaded shared object's dlpi_addr.
    unsafe { elf_patch::patch_library(base, &hooks::replacement_address) };
    0
}

fn patch_all_app_libs() {
    let mut patched = lock_patched_libs();
    // SAFETY: patch_all_cb only accesses the Vec<usize> we pass and returns 0 to continue.
    unsafe {
        libc::dl_iterate_phdr(
            Some(patch_all_cb),
            (&mut *patched as *mut Vec<usize>).cast::<c_void>(),
        )
    };
}

/// Entry point called by the loader via `dlsym`.
#[no_mangle]
pub extern "C" fn stealth_install() {
    patch_all_app_libs();
    // Original ignores pthread_create failure and detaches the thread on success; dropping
    // a Rust JoinHandle likewise detaches the thread.
    let spawn_result = std::thread::Builder::new().spawn(|| {
        for _ in 0..250 {
            patch_all_app_libs();
            std::thread::sleep(Duration::from_millis(20));
        }
        loop {
            patch_all_app_libs();
            std::thread::sleep(Duration::from_secs(1));
        }
    });
    drop(spawn_result);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patchable_library_prefix_matches_original_strncmp() {
        assert!(is_patchable_library_name(
            b"/data/app/~~abc/com.foo==/lib/arm64/libfoo.so"
        ));
        assert!(!is_patchable_library_name(b"/data/app"));
        assert!(!is_patchable_library_name(b"/data/appx/libfoo.so"));
        assert!(!is_patchable_library_name(
            b"/data/user/0/com.foo/libpshield.so"
        ));
        assert!(!is_patchable_library_name(b""));
    }

    #[test]
    fn stealth_install_runs_on_host_without_panicking() {
        // On host /proc maps have no /data/app/ libraries, so initial pass is a no-op.
        // We only test the non-blocking initial call here (not spawning the infinite loop).
        super::patch_all_app_libs();
        let guard = lock_patched_libs();
        drop(guard);
    }
}
