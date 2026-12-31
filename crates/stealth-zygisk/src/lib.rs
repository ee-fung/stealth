//! Minimal Zygisk API v5 and JNI ABI declarations (`#[repr(C)]`, verified against `zygisk.hpp`).

use libc::{c_char, c_int, c_long, c_void};
use std::mem::{offset_of, size_of};

pub const ZYGISK_API_VERSION: c_long = 5;
pub const OPTION_DLCLOSE_MODULE_LIBRARY: c_int = 1;

/// `jstring` handle value.
pub type JString = *mut c_void;

/// Raw `JNIEnv*` pointer passed by Zygisk (pointer to a struct whose first field is the table).
pub type JNIEnv = *mut c_void;

/// Mirrors `zygisk::internal::ModuleAbi` (vtable-free C-compatible struct).
#[repr(C)]
pub struct ModuleAbi {
    pub api_version: c_long,
    pub module: *mut c_void,
    pub pre_app_specialize: extern "C" fn(*mut c_void, *mut AppSpecializeArgs),
    pub post_app_specialize: extern "C" fn(*mut c_void, *const AppSpecializeArgs),
    pub pre_server_specialize: extern "C" fn(*mut c_void, *mut c_void),
    pub post_server_specialize: extern "C" fn(*mut c_void, *mut c_void),
}

/// Mirrors `zygisk::AppSpecializeArgs`: reference members occupy one pointer slot each,
/// holding the address of the referenced variable.
#[repr(C)]
pub struct AppSpecializeArgs {
    pub uid: *mut c_void,
    pub gid: *mut c_void,
    pub gids: *mut c_void,
    pub runtime_flags: *mut c_void,
    pub rlimits: *mut c_void,
    pub mount_external: *mut c_void,
    pub se_info: *mut c_void,
    pub nice_name: *mut c_void,
    pub instruction_set: *mut c_void,
    /// Reference slot containing a `jstring*` (pointer to the `jstring` handle variable).
    pub app_data_dir: *mut *mut c_void,
    pub fds_to_ignore: *mut c_void,
    pub is_child_zygote: *mut c_void,
    pub is_top_app: *mut c_void,
    pub pkg_data_info_list: *mut c_void,
    pub whitelisted_data_info_list: *mut c_void,
    pub mount_data_dirs: *mut c_void,
    pub mount_storage_dirs: *mut c_void,
    pub mount_sysprop_overrides: *mut c_void,
}

/// Mirrors `zygisk::internal::api_table`. Slots the module does not call are opaque pointers
/// (same size and alignment as function pointers).
#[repr(C)]
pub struct ApiTable {
    pub impl_ptr: *mut c_void,
    pub register_module: Option<extern "C" fn(*mut ApiTable, *mut ModuleAbi) -> bool>,
    pub hook_jni_native_methods: *mut c_void,
    pub plt_hook_register: *mut c_void,
    pub exempt_fd: *mut c_void,
    pub plt_hook_commit: *mut c_void,
    pub connect_companion: *mut c_void,
    pub set_option: Option<extern "C" fn(*mut c_void, c_int)>,
    pub get_module_dir: *mut c_void,
    pub get_flags: *mut c_void,
}

/// Function table view containing only the two JNI string functions used by this module.
#[repr(C)]
struct JniStringFunctions {
    unused_before_get: [*const c_void; 169],
    pub get_string_utf_chars: extern "C" fn(*mut c_void, *mut c_void, *mut u8) -> *const c_char,
    pub release_string_utf_chars: extern "C" fn(*mut c_void, *mut c_void, *const c_char),
}

const fn check_layouts() {
    assert!(
        size_of::<Option<extern "C" fn(*mut ApiTable, *mut ModuleAbi) -> bool>>()
            == size_of::<*mut c_void>()
    );
    assert!(offset_of!(ModuleAbi, module) == 8);
    assert!(offset_of!(ModuleAbi, pre_app_specialize) == 16);
    assert!(offset_of!(ModuleAbi, post_app_specialize) == 24);
    assert!(offset_of!(ModuleAbi, pre_server_specialize) == 32);
    assert!(offset_of!(ModuleAbi, post_server_specialize) == 40);
    assert!(size_of::<ModuleAbi>() == 48);

    assert!(offset_of!(AppSpecializeArgs, app_data_dir) == 72);
    assert!(size_of::<AppSpecializeArgs>() == 144);

    assert!(offset_of!(ApiTable, register_module) == 8);
    assert!(offset_of!(ApiTable, set_option) == 56);
    assert!(size_of::<ApiTable>() == 80);

    assert!(offset_of!(JniStringFunctions, get_string_utf_chars) == 169 * size_of::<usize>());
    assert!(offset_of!(JniStringFunctions, release_string_utf_chars) == 170 * size_of::<usize>());
}

const _: () = check_layouts();

/// Thin wrapper over the module's `ApiTable` for setting options.
pub struct Api {
    table: *mut ApiTable,
}

impl Api {
    /// # Safety
    ///
    /// `table` must point to a valid `ApiTable` owned by Zygisk for the process lifetime.
    pub unsafe fn new(table: *mut ApiTable) -> Self {
        Self { table }
    }

    pub fn set_option(&self, option: c_int) {
        if self.table.is_null() {
            return;
        }
        // SAFETY: table checked non-null and Zygisk guarantees its lifetime.
        unsafe {
            let tbl = &*self.table;
            if let Some(set_option) = tbl.set_option {
                set_option(tbl.impl_ptr, option);
            }
        }
    }
}

/// Call `table.register_module`, returning false when the table is null or lacks the slot.
///
/// # Safety
///
/// `table` and `abi` must be valid pointers; `abi` must remain alive for as long as Zygisk
/// may invoke its callbacks.
pub unsafe fn register_module(table: *mut ApiTable, abi: *mut ModuleAbi) -> bool {
    if table.is_null() || abi.is_null() {
        return false;
    }
    // SAFETY: both pointers checked non-null above.
    unsafe {
        match (*table).register_module {
            Some(register) => register(table, abi),
            None => false,
        }
    }
}

/// Read a `jstring` into a freshly UTF-8 (modified UTF-8 per JNI) borrowed buffer pointer.
///
/// Returns `None` when `env` or `jstr` is null or `GetStringUTFChars` fails.
///
/// # Safety
///
/// `env` must be the thread's valid `JNIEnv*` and `jstr` a valid live `jstring` handle.
pub unsafe fn get_string_utf_chars(env: JNIEnv, jstr: JString) -> *const c_char {
    if env.is_null() || jstr.is_null() {
        return std::ptr::null();
    }
    // SAFETY: JNIEnv's first field is its JNINativeInterface table pointer (verified offset 0).
    unsafe {
        let functions = *(env.cast::<*const JniStringFunctions>());
        if functions.is_null() {
            return std::ptr::null();
        }
        ((*functions).get_string_utf_chars)(env, jstr, std::ptr::null_mut())
    }
}

/// Release a string previously returned by [`get_string_utf_chars`].
///
/// # Safety
///
/// Same `env` and `jstr` pair must have produced `chars` via `get_string_utf_chars`.
pub unsafe fn release_string_utf_chars(env: JNIEnv, jstr: JString, chars: *const c_char) {
    if env.is_null() || jstr.is_null() || chars.is_null() {
        return;
    }
    // SAFETY: same JNIEnv layout invariant as get_string_utf_chars.
    unsafe {
        let functions = *(env.cast::<*const JniStringFunctions>());
        if !functions.is_null() {
            ((*functions).release_string_utf_chars)(env, jstr, chars);
        }
    }
}

/// Read the `jstring` handle out of `AppSpecializeArgs::app_data_dir` (a `jstring&`).
///
/// # Safety
///
/// `args` must be null or point to a valid `AppSpecializeArgs` whose reference slots are bound.
pub unsafe fn app_data_dir_handle(args: *const AppSpecializeArgs) -> JString {
    if args.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: args non-null and app_data_dir offset verified to be 72.
    unsafe {
        let slot = (*args).app_data_dir;
        if slot.is_null() {
            std::ptr::null_mut()
        } else {
            *slot
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

    static PRE_CALLS: AtomicUsize = AtomicUsize::new(0);
    static SET_OPTION_SEEN: AtomicI32 = AtomicI32::new(-1);

    extern "C" fn fake_pre(_m: *mut c_void, _args: *mut AppSpecializeArgs) {
        PRE_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    extern "C" fn fake_post(_m: *mut c_void, _args: *const AppSpecializeArgs) {}

    extern "C" fn fake_server(_m: *mut c_void, _s: *mut c_void) {}

    extern "C" fn fake_set_option(_impl_ptr: *mut c_void, opt: c_int) {
        SET_OPTION_SEEN.store(opt, Ordering::SeqCst);
    }

    extern "C" fn fake_register(table: *mut ApiTable, abi: *mut ModuleAbi) -> bool {
        assert!(!table.is_null() && !abi.is_null());
        // SAFETY: test pointers are valid for the call duration.
        unsafe {
            assert_eq!((*abi).api_version, ZYGISK_API_VERSION);
            ((*abi).pre_app_specialize)(std::ptr::null_mut(), std::ptr::null_mut());
        }
        true
    }

    #[test]
    fn module_abi_registration_and_options_roundtrip() {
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
        let mut abi = ModuleAbi {
            api_version: ZYGISK_API_VERSION,
            module: std::ptr::null_mut(),
            pre_app_specialize: fake_pre,
            post_app_specialize: fake_post,
            pre_server_specialize: fake_server,
            post_server_specialize: fake_server,
        };
        assert!(unsafe { register_module(&mut table, &mut abi) });
        assert_eq!(PRE_CALLS.load(Ordering::SeqCst), 1);

        let api = unsafe { Api::new(&mut table) };
        api.set_option(OPTION_DLCLOSE_MODULE_LIBRARY);
        assert_eq!(SET_OPTION_SEEN.load(Ordering::SeqCst), 1);

        assert!(!unsafe { register_module(std::ptr::null_mut(), &mut abi) });
    }

    #[test]
    fn app_data_dir_reference_slot_reads_handle() {
        let mut handle: JString = 0x12345678usize as JString;
        let slot: *mut JString = &mut handle;
        // Build a zeroed args struct and write the reference slot at its exact field offset.
        let mut storage = [0u8; size_of::<AppSpecializeArgs>()];
        let dst = storage
            .as_mut_ptr()
            .wrapping_add(offset_of!(AppSpecializeArgs, app_data_dir))
            .cast::<*mut JString>();
        unsafe { std::ptr::write(dst, slot) };
        let args = storage.as_ptr().cast::<AppSpecializeArgs>();
        assert_eq!(unsafe { app_data_dir_handle(args) }, handle);
        assert!(unsafe { app_data_dir_handle(std::ptr::null()) }.is_null());
    }
}
