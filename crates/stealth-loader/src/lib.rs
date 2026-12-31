//! Zygisk loader module: releases and dlopens the embedded payload into each app process.

#[cfg(test)]
mod sha256;

mod payload_blob {
    include!(concat!(env!("OUT_DIR"), "/payload_blob.rs"));
}

use libc::{c_char, c_int, c_void};
use std::mem;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{Mutex, MutexGuard};
use stealth_zygisk::{
    app_data_dir_handle, get_string_utf_chars, register_module, release_string_utf_chars, Api,
    ApiTable, AppSpecializeArgs, JNIEnv, ModuleAbi,
};

const DATA_DIR_CAP: usize = 256;
const DIR_PATH_CAP: usize = 320;
const FINAL_PATH_CAP: usize = 400;

struct ModuleState {
    data_dir: [u8; DATA_DIR_CAP],
    have_dir: bool,
}

impl ModuleState {
    const fn new() -> Self {
        Self {
            data_dir: [0u8; DATA_DIR_CAP],
            have_dir: false,
        }
    }
}

static STATE: Mutex<ModuleState> = Mutex::new(ModuleState::new());
static API_TABLE: AtomicPtr<ApiTable> = AtomicPtr::new(std::ptr::null_mut());
static ENV_PTR: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

fn lock_state() -> MutexGuard<'static, ModuleState> {
    STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn errno_location() -> *mut c_int {
    #[cfg(target_os = "android")]
    {
        // SAFETY: __errno returns a thread-local errno pointer.
        unsafe { libc::__errno() }
    }
    #[cfg(not(target_os = "android"))]
    {
        // SAFETY: __errno_location returns a thread-local errno pointer.
        unsafe { libc::__errno_location() }
    }
}

fn errno_value() -> c_int {
    // SAFETY: errno_location returns a non-null pointer valid on this thread.
    unsafe { *errno_location() }
}

/// Concatenate `parts` into a NUL-terminated buffer with the exact truncation of `snprintf(buf, cap, ...)`.
fn format_c_buffer<const CAP: usize>(parts: &[&[u8]]) -> [u8; CAP] {
    let mut out = [0u8; CAP];
    if CAP == 0 {
        return out;
    }
    let limit = CAP - 1;
    let mut pos = 0usize;
    for part in parts {
        if pos >= limit {
            break;
        }
        let take = part.len().min(limit - pos);
        out[pos..pos + take].copy_from_slice(&part[..take]);
        pos += take;
    }
    out[pos] = 0;
    out
}

/// NUL-terminated view of a NUL-terminated byte buffer.
fn c_str_slice(nul_terminated: &[u8]) -> &[u8] {
    match nul_terminated.iter().position(|&b| b == 0) {
        Some(end) => &nul_terminated[..end],
        None => nul_terminated,
    }
}

/// Write the embedded payload to `final_path` with the original O_EXCL race handling.
fn write_payload(final_path: &[u8], payload: &[u8]) -> bool {
    // SAFETY: final_path is always NUL-terminated when produced by format_c_buffer.
    let path_ptr = final_path.as_ptr() as *const c_char;
    debug_assert_eq!(final_path.last(), Some(&0));

    for _attempt in 0..2 {
        // SAFETY: path_ptr is NUL-terminated; open returns fd >= 0 or -1 with errno.
        let fd = unsafe {
            libc::open(
                path_ptr,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd >= 0 {
            let mut left = payload.len();
            let mut p = payload.as_ptr();
            let mut ok = true;
            while left > 0 {
                // SAFETY: p points to `left` readable bytes of the embedded payload slice.
                let w = unsafe { libc::write(fd, p.cast::<c_void>(), left) };
                if w <= 0 {
                    ok = false;
                    break;
                }
                // SAFETY: 0 < w <= left, so advancing p by w stays within the slice.
                p = unsafe { p.add(w as usize) };
                left -= w as usize;
            }
            // SAFETY: fd was opened above and is closed once here.
            unsafe { libc::close(fd) };
            if !ok {
                // SAFETY: path_ptr still NUL-terminated.
                unsafe { libc::unlink(path_ptr) };
            }
            return ok;
        }
        if errno_value() != libc::EEXIST {
            return false;
        }
        // SAFETY: zeroed stat is a valid output buffer for libc::stat.
        let mut st: libc::stat = unsafe { mem::zeroed() };
        for _ in 0..200 {
            // SAFETY: path_ptr is NUL-terminated and st is a valid writable stat struct.
            if unsafe { libc::stat(path_ptr, &mut st) } == 0
                && st.st_size == payload.len() as libc::off_t
            {
                return true;
            }
            // SAFETY: usleep has no pointer preconditions.
            unsafe { libc::usleep(5000) };
        }
        // SAFETY: same stat and unlink preconditions as above.
        unsafe {
            if libc::stat(path_ptr, &mut st) == 0 && st.st_size != payload.len() as libc::off_t {
                libc::unlink(path_ptr);
                continue;
            }
        }
        return false;
    }
    false
}

#[cfg(target_os = "android")]
#[link(name = "log")]
extern "C" {
    fn __android_log_print(prio: c_int, tag: *const c_char, fmt: *const c_char, ...) -> c_int;
}

fn log_write_payload_failed(path: *const c_char, err: c_int) {
    #[cfg(target_os = "android")]
    {
        // SAFETY: all format args match "%s" (char*) and "%d" (int); tag and fmt are static NUL strings.
        unsafe {
            __android_log_print(
                4,
                c"Stealth".as_ptr(),
                c"write payload failed %s errno=%d".as_ptr(),
                path,
                err,
            );
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (path, err);
    }
}

fn log_dlopen_failed(path: *const c_char, detail: *const c_char) {
    #[cfg(target_os = "android")]
    {
        // SAFETY: all format args match two "%s" parameters; tag and fmt are static NUL strings.
        unsafe {
            __android_log_print(
                4,
                c"Stealth".as_ptr(),
                c"dlopen %s failed: %s".as_ptr(),
                path,
                detail,
            );
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (path, detail);
    }
}

extern "C" fn on_pre_app_specialize(_module: *mut c_void, args: *mut AppSpecializeArgs) {
    let table = API_TABLE.load(Ordering::SeqCst);
    if table.is_null() {
        return;
    }
    // SAFETY: API_TABLE only stores a non-null Zygisk-owned table after registerModule succeeded.
    let api = unsafe { Api::new(table) };
    api.set_option(stealth_zygisk::OPTION_DLCLOSE_MODULE_LIBRARY);

    let env = ENV_PTR.load(Ordering::SeqCst);
    if env.is_null() || args.is_null() {
        return;
    }
    // SAFETY: args checked non-null and env is a valid JNIEnv for this specialize call.
    let jstr = unsafe { app_data_dir_handle(args) };
    if jstr.is_null() {
        return;
    }
    // SAFETY: env and jstr checked non-null; jstr comes from AppSpecializeArgs.
    let dir = unsafe { get_string_utf_chars(env, jstr) };
    if dir.is_null() {
        return;
    }
    #[cfg(target_os = "android")]
    unsafe {
        __android_log_print(4, c"Stealth".as_ptr(), c"pre: dir=%s".as_ptr(), dir);
    }
    // Copy into a fixed stack buffer exactly like `snprintf(g_data_dir, 256, "%s", dir)`.
    let mut copied = [0u8; DATA_DIR_CAP];
    let mut len = 0usize;
    while len < DATA_DIR_CAP - 1 {
        // SAFETY: dir is a non-null GetStringUTFChars result valid until release below.
        let b = unsafe { *dir.add(len) } as u8;
        if b == 0 {
            break;
        }
        copied[len] = b;
        len += 1;
    }
    // SAFETY: same env/jstr/chars tuple produced by get_string_utf_chars.
    unsafe { release_string_utf_chars(env, jstr, dir) };

    let mut state = lock_state();
    state.data_dir = copied;
    state.have_dir = true;
}

extern "C" fn on_post_app_specialize(_module: *mut c_void, _args: *const AppSpecializeArgs) {
    if API_TABLE.load(Ordering::SeqCst).is_null() {
        return;
    }
    let (data_dir, have_dir) = {
        let state = lock_state();
        (state.data_dir, state.have_dir)
    };
    if !have_dir || data_dir[0] == 0 {
        return;
    }

    let dir: [u8; DIR_PATH_CAP] = format_c_buffer(&[c_str_slice(&data_dir), b"/files"]);
    // SAFETY: dir is NUL-terminated and mkdir mode 0700 matches original.
    unsafe { libc::mkdir(dir.as_ptr() as *const c_char, 0o700) };

    let final_path: [u8; FINAL_PATH_CAP] = format_c_buffer(&[
        c_str_slice(&dir),
        b"/libpshield_",
        payload_blob::PAYLOAD_TAG.as_bytes(),
        b".so",
    ]);
    let final_cstr = final_path.as_ptr() as *const c_char;
    if !write_payload(&final_path, payload_blob::PAYLOAD_SO) {
        log_write_payload_failed(final_cstr, errno_value());
        return;
    }

    // SAFETY: final_cstr is a valid NUL-terminated path to the payload .so.
    let handle = unsafe { libc::dlopen(final_cstr, libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        // SAFETY: dlerror returns a string describing the most recent dlopen failure (may be null).
        let err = unsafe { libc::dlerror() };
        log_dlopen_failed(final_cstr, err);
        return;
    }

    // SAFETY: handle is a live dlopen handle; symbol name is a static NUL-terminated literal.
    let sym = unsafe { libc::dlsym(handle, c"stealth_install".as_ptr()) };
    if !sym.is_null() {
        // SAFETY: stealth_install has signature `void (*)()` (zero arguments, extern "C").
        let install: extern "C" fn() = unsafe { mem::transmute(sym) };
        install();
    }
    // Original never dlcloses the payload handle so the hooks stay resident.
}

extern "C" fn on_pre_server_specialize(_module: *mut c_void, _args: *mut c_void) {}

extern "C" fn on_post_server_specialize(_module: *mut c_void, _args: *mut c_void) {}

// Zygisk Next rejects registerModule when module_abi.impl is null (observed on device), so
// pass a valid static address just as the C++ ModuleBase instance did.
static MODULE_ANCHOR: u8 = 0;

static mut MODULE_ABI: ModuleAbi = ModuleAbi {
    api_version: stealth_zygisk::ZYGISK_API_VERSION,
    module: core::ptr::addr_of!(MODULE_ANCHOR) as *mut c_void,
    pre_app_specialize: on_pre_app_specialize,
    post_app_specialize: on_post_app_specialize,
    pre_server_specialize: on_pre_server_specialize,
    post_server_specialize: on_post_server_specialize,
};

/// Zygisk entry point corresponding to `REGISTER_ZYGISK_MODULE(StealthModule)`.
///
/// # Safety
///
/// `table` must be the valid Zygisk `api_table*` supplied by Zygisk and `env` a valid `JNIEnv*`
/// for the calling thread.
#[no_mangle]
pub unsafe extern "C" fn zygisk_module_entry(table: *mut ApiTable, env: JNIEnv) {
    if table.is_null() {
        return;
    }
    let abi_ptr = core::ptr::addr_of_mut!(MODULE_ABI);
    // SAFETY: table checked non-null; MODULE_ABI is a static struct that outlives Zygisk.
    if !unsafe { register_module(table, abi_ptr) } {
        return;
    }
    API_TABLE.store(table, Ordering::SeqCst);
    ENV_PTR.store(env, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    static OPTION_SEEN: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn fake_set_option(_impl: *mut c_void, opt: c_int) {
        OPTION_SEEN.store(opt as usize, AtomicOrdering::SeqCst);
    }

    extern "C" fn fake_register(_t: *mut ApiTable, abi: *mut ModuleAbi) -> bool {
        assert!(!abi.is_null());
        true
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "stealth-loader-test-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn nul_buf(bytes: &[u8]) -> Vec<u8> {
        let mut v = bytes.to_vec();
        v.push(0);
        v
    }

    #[test]
    fn format_c_buffer_truncates_like_snprintf() {
        let long = [b'x'; 500];
        let out: [u8; 256] = format_c_buffer(&[&long]);
        assert_eq!(out.len(), 256);
        assert_eq!(out[255], 0);
        assert_eq!(&out[..255], &long[..255]);

        let dir: [u8; 320] = format_c_buffer(&[b"/data/user/0/com.example", b"/files"]);
        assert_eq!(c_str_slice(&dir), b"/data/user/0/com.example/files");

        let p: [u8; 400] = format_c_buffer(&[b"/abc", b"/libpshield_", b"12345678", b".so"]);
        assert_eq!(c_str_slice(&p), b"/abc/libpshield_12345678.so");
    }

    #[test]
    fn write_payload_creates_retries_and_cleans_wrong_size() {
        let dir = temp_dir("write");
        let file_path = dir.join("files/libpshield_test.so");
        let parent = file_path.parent().expect("parent");
        std::fs::create_dir_all(parent).expect("mkdir parent");
        let path_bytes = nul_buf(file_path.to_string_lossy().as_bytes());
        let payload = b"fake payload bytes for unit test";

        assert!(write_payload(&path_bytes, payload));
        assert_eq!(std::fs::read(&file_path).unwrap_or_default(), payload);
        // SAFETY: stat on an existing file with valid buffer.
        let mut st: libc::stat = unsafe { mem::zeroed() };
        assert_eq!(
            unsafe { libc::stat(path_bytes.as_ptr().cast(), &mut st) },
            0
        );
        assert_eq!(st.st_mode & 0o777, 0o600);

        // Same size already present -> EEXIST loop returns true immediately.
        assert!(write_payload(
            &path_bytes,
            b"FAKE PAYLOAD BYTES FOR UNIT TEST"
        ));
        assert_eq!(std::fs::read(&file_path).unwrap_or_default(), payload);

        // Wrong size present -> waits, unlinks and writes fresh payload on attempt 2.
        std::fs::write(&file_path, b"bad").expect("write wrong size");
        assert!(write_payload(&path_bytes, payload));
        assert_eq!(std::fs::read(&file_path).unwrap_or_default(), payload);

        // Missing parent directory -> ENOENT returns false.
        let missing = nul_buf(
            dir.join("missing/libpshield_x.so")
                .to_str()
                .unwrap_or("")
                .as_bytes(),
        );
        assert!(!write_payload(&missing, payload));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zygisk_entry_and_specialize_flow_sets_option_and_writes_payload() {
        let mut table = ApiTable {
            impl_ptr: std::ptr::null_mut(),
            register_module: Some(fake_register),
            hook_jni_native_methods: std::ptr::null_mut(),
            plt_hook_register: std::ptr::null_mut(),
            exempt_fd: std::ptr::null_mut(),
            plt_hook_commit: std::ptr::null_mut(),
            connect_companion: std::ptr::null_mut(),
            set_option: Some(fake_set_option),
            get_module_dir: std::ptr::null_mut(),
            get_flags: std::ptr::null_mut(),
        };
        // Without fake JNIEnv we pass null env (JNI string path is guarded by env non-null).
        unsafe { zygisk_module_entry(&mut table, std::ptr::null_mut()) };
        assert_eq!(
            API_TABLE.load(Ordering::SeqCst),
            &mut table as *mut ApiTable
        );

        on_pre_app_specialize(std::ptr::null_mut(), std::ptr::null_mut());
        assert_eq!(
            OPTION_SEEN.load(AtomicOrdering::SeqCst),
            stealth_zygisk::OPTION_DLCLOSE_MODULE_LIBRARY as usize
        );
        // With have_dir false, post_app_specialize returns before touching disk.
        on_post_app_specialize(std::ptr::null_mut(), std::ptr::null());

        // Simulate state populated from a data dir to verify filename derivation and install path.
        let tmp = temp_dir("post");
        {
            let mut state = lock_state();
            state.data_dir = format_c_buffer::<DATA_DIR_CAP>(&[tmp.to_string_lossy().as_bytes()]);
            state.have_dir = true;
        }
        on_post_app_specialize(std::ptr::null_mut(), std::ptr::null());
        let expected_name = format!("libpshield_{}.so", payload_blob::PAYLOAD_TAG);
        let expected_path = tmp.join("files").join(expected_name);
        assert_eq!(
            std::fs::read(&expected_path).unwrap_or_default(),
            payload_blob::PAYLOAD_SO
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn embedded_tag_matches_payload_sha256_prefix() {
        let digest = sha256::sha256_hex(payload_blob::PAYLOAD_SO);
        assert_eq!(&digest[..8], payload_blob::PAYLOAD_TAG);
        assert_eq!(payload_blob::PAYLOAD_TAG.len(), 8);
        assert!(!payload_blob::PAYLOAD_SO.is_empty());
    }
}
