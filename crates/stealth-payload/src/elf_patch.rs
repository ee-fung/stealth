//! ELF64 dynamic segment lookup and RELA/GOT patching.

use std::ffi::c_char;
use std::mem::{offset_of, size_of};
use std::slice;

pub const DT_NULL: i64 = 0;
pub const DT_PLTRELSZ: i64 = 2;
pub const DT_STRTAB: i64 = 5;
pub const DT_SYMTAB: i64 = 6;
pub const DT_RELA: i64 = 7;
pub const DT_RELASZ: i64 = 8;
pub const DT_PLTREL: i64 = 20;
pub const DT_JMPREL: i64 = 23;

pub const PT_DYNAMIC: u32 = 2;
pub const PT_GNU_RELRO: u32 = 0x6474_e552;

pub const R_AARCH64_ABS64: u32 = 257;
pub const R_AARCH64_GLOB_DAT: u32 = 1025;
pub const R_AARCH64_JUMP_SLOT: u32 = 1026;

pub const PAGE_SIZE: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy)]
pub union Elf64DynUn {
    pub d_val: u64,
    pub d_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Elf64Dyn {
    pub d_tag: i64,
    pub d_un: Elf64DynUn,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Elf64Sym {
    pub st_name: u32,
    pub st_info: u8,
    pub st_other: u8,
    pub st_shndx: u16,
    pub st_value: u64,
    pub st_size: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Elf64Rela {
    pub r_offset: u64,
    pub r_info: u64,
    pub r_addend: i64,
}

const _: () = {
    assert!(size_of::<Elf64Dyn>() == 16);
    assert!(offset_of!(Elf64Dyn, d_un) == 8);
    assert!(size_of::<Elf64Sym>() == 24);
    assert!(offset_of!(Elf64Sym, st_value) == 8);
    assert!(size_of::<Elf64Rela>() == 24);
};

/// Target symbol names in the same order as the original `kTargets` table.
pub const TARGET_NAMES: [&[u8]; 9] = [
    b"syscall",
    b"fstatat",
    b"fstatat64",
    b"stat",
    b"lstat",
    b"stat64",
    b"lstat64",
    b"statx",
    b"__statx",
];

/// Return true when `r_type` is one of the three patched relocation kinds.
pub fn is_target_reloc_type(r_type: u32) -> bool {
    matches!(
        r_type,
        R_AARCH64_JUMP_SLOT | R_AARCH64_GLOB_DAT | R_AARCH64_ABS64
    )
}

/// Match a NUL-free symbol name against the target table, returning its index.
pub fn match_target_name(name: &[u8]) -> Option<usize> {
    TARGET_NAMES.iter().position(|&target| target == name)
}

/// Pure relocation filter mirroring the original `apply_rela` early-exit conditions.
pub fn relocation_target_index(
    r_info: u64,
    st_name: u32,
    symbol_name: Option<&[u8]>,
) -> Option<usize> {
    let sym_idx = (r_info >> 32) as u32;
    let r_type = r_info as u32;
    if sym_idx == 0 || st_name == 0 || !is_target_reloc_type(r_type) {
        return None;
    }
    match_target_name(symbol_name?)
}

/// Find `tag` in a dynamic table slice, returning its `d_val` or 0 when absent.
pub fn dyn_value(dyn_entries: &[Elf64Dyn], tag: i64) -> i64 {
    for d in dyn_entries {
        if d.d_tag == DT_NULL {
            break;
        }
        if d.d_tag == tag {
            // SAFETY: d_val and d_ptr share the union storage.
            return unsafe { d.d_un.d_val as i64 };
        }
    }
    0
}

/// Resolve a dynamic table pointer (`DT_SYMTAB`, `DT_STRTAB`, etc.) using the original
/// relative-vs-absolute fallback rules, with `is_readable` injected for testability.
pub fn resolve_dyn_ptr_with(
    dyn_entries: &[Elf64Dyn],
    tag: i64,
    base: usize,
    mut is_readable: impl FnMut(usize) -> bool,
) -> usize {
    for d in dyn_entries {
        if d.d_tag == DT_NULL {
            break;
        }
        if d.d_tag == tag {
            // SAFETY: reading d_ptr view of the union.
            let raw = unsafe { d.d_un.d_ptr } as usize;
            if raw == 0 {
                return 0;
            }
            if base != 0 {
                let reloc = base.wrapping_add(raw);
                if is_readable(reloc) {
                    return reloc;
                }
            }
            if is_readable(raw) {
                return raw;
            }
            return base.wrapping_add(raw);
        }
    }
    0
}

/// Copy one value from process memory via `process_vm_readv` without dereferencing raw pointers.
fn read_remote_value<T: Copy>(addr: usize) -> Option<T> {
    if addr == 0 {
        return None;
    }
    // SAFETY: MaybeUninit stack storage has size_of::<T>() bytes for the kernel to write into.
    let mut local = std::mem::MaybeUninit::<T>::uninit();
    let local_iov = libc::iovec {
        iov_base: local.as_mut_ptr().cast(),
        iov_len: size_of::<T>(),
    };
    let remote_iov = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: size_of::<T>(),
    };
    // SAFETY: iovec buffers and counts are valid; kernel reports -1 on unreadable source pages.
    let got = unsafe { libc::process_vm_readv(libc::getpid(), &local_iov, 1, &remote_iov, 1, 0) };
    if got != size_of::<T>() as isize {
        return None;
    }
    // SAFETY: all size_of::<T>() bytes were written by process_vm_readv above.
    Some(unsafe { local.assume_init() })
}

/// Probe whether the first byte at `p` is readable by this process via `process_vm_readv`.
pub fn memory_readable(p: usize) -> bool {
    if p == 0 {
        return false;
    }
    let mut byte = 0u8;
    let local = libc::iovec {
        iov_base: (&mut byte as *mut u8).cast(),
        iov_len: 1,
    };
    let remote = libc::iovec {
        iov_base: p as *mut libc::c_void,
        iov_len: 1,
    };
    // SAFETY: iovecs are valid stack descriptors; kernel returns -1 for unreadable remote pages.
    unsafe { libc::process_vm_readv(libc::getpid(), &local, 1, &remote, 1, 0) == 1 }
}

struct DynSearch {
    base: usize,
    dyn_ptr: usize,
    dyn_len: usize,
    relro_start: usize,
    relro_end: usize,
}

unsafe extern "C" fn find_dynamic_cb(
    info: *mut libc::dl_phdr_info,
    _size: usize,
    data: *mut libc::c_void,
) -> libc::c_int {
    if info.is_null() || data.is_null() {
        return 0;
    }
    // SAFETY: caller guarantees info is a valid dl_phdr_info and data points to DynSearch.
    let search = unsafe { &mut *data.cast::<DynSearch>() };
    // SAFETY: info checked non-null.
    let info = unsafe { &*info };
    if info.dlpi_addr as usize != search.base {
        return 0;
    }
    // SAFETY: dlpi_phdr points to dlpi_phnum program headers for a loaded library.
    let phdrs = unsafe { slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize) };
    for ph in phdrs {
        if ph.p_type == PT_DYNAMIC && search.dyn_ptr == 0 {
            search.dyn_ptr = (info.dlpi_addr as usize).wrapping_add(ph.p_vaddr as usize);
            search.dyn_len = (ph.p_memsz as usize) / size_of::<Elf64Dyn>();
        } else if ph.p_type == PT_GNU_RELRO {
            search.relro_start = (info.dlpi_addr as usize).wrapping_add(ph.p_vaddr as usize);
            search.relro_end = search.relro_start.wrapping_add(ph.p_memsz as usize);
        }
    }
    if search.dyn_ptr != 0 {
        1
    } else {
        0
    }
}

#[derive(Clone, Copy)]
pub struct PatchContext {
    pub base: usize,
    pub relro_start: usize,
    pub relro_end: usize,
    pub symtab: *const Elf64Sym,
    pub strtab: *const c_char,
}

/// Apply one RELA table (`DT_JMPREL` or `DT_RELA`) to its matching GOT slots.
///
/// # Safety
///
/// `rela_ptr`..+`count` and `symtab`/`strtab` must come from a mapped ELF library's dynamic
/// segment; unreadable symbol strings are skipped via `memory_readable` as in the original.
pub unsafe fn apply_rela(
    rela_ptr: usize,
    count: usize,
    ctx: &PatchContext,
    replacement_for: &dyn Fn(usize) -> usize,
) {
    let symtab = ctx.symtab;
    let strtab = ctx.strtab;
    if rela_ptr == 0 || symtab.is_null() || strtab.is_null() {
        return;
    }
    for i in 0..count {
        let rela_addr = rela_ptr.wrapping_add(i.wrapping_mul(size_of::<Elf64Rela>()));
        let Some(rela) = read_remote_value::<Elf64Rela>(rela_addr) else {
            break;
        };
        let r_info = rela.r_info;
        let r_type = r_info as u32;
        if !is_target_reloc_type(r_type) {
            continue;
        }
        let sym_idx = (r_info >> 32) as u32;
        if sym_idx == 0 {
            continue;
        }
        let sym_addr =
            (symtab as usize).wrapping_add((sym_idx as usize).wrapping_mul(size_of::<Elf64Sym>()));
        let Some(st_name) = read_remote_value::<Elf64Sym>(sym_addr).map(|s| s.st_name) else {
            continue;
        };
        if st_name == 0 {
            continue;
        }
        let name_addr = (strtab as usize).wrapping_add(st_name as usize);
        if !memory_readable(name_addr) {
            continue;
        }
        let mut name_buf = [0u8; 256];
        // SAFETY: safe_path reads name_addr via process_vm_readv and NUL-terminates name_buf.
        if !unsafe { stealth_rules::safe_path(name_addr as *const c_char, &mut name_buf) } {
            continue;
        }
        let mut name_end = name_buf.len() - 1;
        for (idx, &b) in name_buf.iter().enumerate() {
            if b == 0 {
                name_end = idx;
                break;
            }
        }
        let Some(target_idx) =
            relocation_target_index(r_info, st_name, Some(&name_buf[..name_end]))
        else {
            continue;
        };
        let slot = ctx.base.wrapping_add(rela.r_offset as usize);
        let page = slot & !(PAGE_SIZE - 1);
        // SAFETY: page is page-aligned and belongs to a mapped segment of the target library.
        if unsafe {
            libc::mprotect(
                page as *mut libc::c_void,
                PAGE_SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        } != 0
        {
            continue;
        }
        let replacement = replacement_for(target_idx);
        // SAFETY: mprotect made the GOT slot page writable; pointer-sized aligned store.
        unsafe { (slot as *mut usize).write(replacement) };
        if slot >= ctx.relro_start && slot.wrapping_add(size_of::<usize>()) <= ctx.relro_end {
            // SAFETY: restore RELRO page to read-only just as the original does.
            unsafe { libc::mprotect(page as *mut libc::c_void, PAGE_SIZE, libc::PROT_READ) };
        }
    }
}

/// Patch a single loaded library's PLT and non-PLT RELA tables identified by load bias `base`.
///
/// # Safety
///
/// `base` must come from `dlpi_addr` of a currently loaded ELF shared object.
pub unsafe fn patch_library(base: usize, replacement_for: &dyn Fn(usize) -> usize) {
    if base == 0 {
        return;
    }
    let mut search = DynSearch {
        base,
        dyn_ptr: 0,
        dyn_len: 0,
        relro_start: 0,
        relro_end: 0,
    };
    // SAFETY: callback and data pointer remain valid for the synchronous dl_iterate_phdr call.
    unsafe {
        libc::dl_iterate_phdr(
            Some(find_dynamic_cb),
            (&mut search as *mut DynSearch).cast(),
        )
    };

    if search.dyn_ptr == 0 || search.dyn_len == 0 {
        return;
    }
    let mut dyn_entries = Vec::new();
    if dyn_entries.try_reserve(search.dyn_len).is_err() {
        return;
    }
    for idx in 0..search.dyn_len {
        let addr = search.dyn_ptr.wrapping_add(idx * size_of::<Elf64Dyn>());
        let Some(entry) = read_remote_value::<Elf64Dyn>(addr) else {
            break;
        };
        let is_end = entry.d_tag == DT_NULL;
        dyn_entries.push(entry);
        if is_end {
            break;
        }
    }
    let dyn_entries = dyn_entries.as_slice();

    let symtab =
        resolve_dyn_ptr_with(dyn_entries, DT_SYMTAB, base, memory_readable) as *const Elf64Sym;
    let strtab =
        resolve_dyn_ptr_with(dyn_entries, DT_STRTAB, base, memory_readable) as *const c_char;
    if symtab.is_null() || strtab.is_null() {
        return;
    }

    let ctx = PatchContext {
        base,
        relro_start: search.relro_start,
        relro_end: search.relro_end,
        symtab,
        strtab,
    };
    let pltrel = dyn_value(dyn_entries, DT_PLTREL);
    if pltrel == 0 || pltrel == DT_RELA {
        let jmprel = resolve_dyn_ptr_with(dyn_entries, DT_JMPREL, base, memory_readable);
        let pltrelsz = dyn_value(dyn_entries, DT_PLTRELSZ) as usize;
        apply_rela(
            jmprel,
            pltrelsz / size_of::<Elf64Rela>(),
            &ctx,
            replacement_for,
        );
    }
    let rela = resolve_dyn_ptr_with(dyn_entries, DT_RELA, base, memory_readable);
    let relasz = dyn_value(dyn_entries, DT_RELASZ) as usize;
    apply_rela(rela, relasz / size_of::<Elf64Rela>(), &ctx, replacement_for);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dyn_entry(tag: i64, val: u64) -> Elf64Dyn {
        Elf64Dyn {
            d_tag: tag,
            d_un: Elf64DynUn { d_ptr: val },
        }
    }

    #[test]
    fn read_remote_value_reads_valid_and_rejects_bad_addresses() {
        let entry = dyn_entry(DT_STRTAB, 0x1234);
        let addr = (&entry as *const Elf64Dyn) as usize;
        let read_back = read_remote_value::<Elf64Dyn>(addr).expect("readable local value");
        assert_eq!(read_back.d_tag, DT_STRTAB);
        assert_eq!(unsafe { read_back.d_un.d_ptr }, 0x1234);
        assert!(read_remote_value::<Elf64Dyn>(0).is_none());
        assert!(read_remote_value::<Elf64Dyn>(1).is_none());
    }

    #[test]
    fn target_names_cover_all_nine_original_entries() {
        assert_eq!(TARGET_NAMES.len(), 9);
        for (i, name) in TARGET_NAMES.iter().enumerate() {
            assert_eq!(match_target_name(name), Some(i));
        }
        assert_eq!(match_target_name(b"fstatat"), Some(1));
        assert_eq!(match_target_name(b"fstatat64"), Some(2));
        assert_eq!(match_target_name(b"statx"), Some(7));
        assert_eq!(match_target_name(b"__statx"), Some(8));
        assert_eq!(match_target_name(b"openat"), None);
        assert_eq!(match_target_name(b"stat64x"), None);
    }

    #[test]
    fn relocation_filter_matches_original_conditions() {
        let sym_idx: u64 = 5;
        for ty in [R_AARCH64_ABS64, R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT] {
            let r_info = (sym_idx << 32) | ty as u64;
            assert_eq!(relocation_target_index(r_info, 1, Some(b"stat")), Some(3));
        }
        // RELATIVE (1027) and other types are skipped.
        let other = (sym_idx << 32) | 1027;
        assert_eq!(relocation_target_index(other, 1, Some(b"stat")), None);
        // sym_idx == 0 skipped.
        assert_eq!(relocation_target_index(1026, 1, Some(b"stat")), None);
        // st_name == 0 skipped.
        assert_eq!(
            relocation_target_index((sym_idx << 32) | 1026, 0, Some(b"stat")),
            None
        );
        // Unreadable name skipped.
        assert_eq!(
            relocation_target_index((sym_idx << 32) | 1026, 1, None),
            None
        );
    }

    #[test]
    fn dyn_value_stops_at_null_and_returns_zero_when_missing() {
        let table = [
            dyn_entry(DT_STRTAB, 0x1000),
            dyn_entry(DT_NULL, 0),
            dyn_entry(DT_SYMTAB, 0x2000),
        ];
        assert_eq!(dyn_value(&table, DT_STRTAB), 0x1000);
        assert_eq!(dyn_value(&table, DT_SYMTAB), 0);
        assert_eq!(dyn_value(&table, DT_RELA), 0);
    }

    #[test]
    fn resolve_dyn_ptr_prefers_relocated_readable_then_raw() {
        let table = [
            dyn_entry(DT_STRTAB, 0x3000),
            dyn_entry(DT_SYMTAB, 0),
            dyn_entry(DT_NULL, 0),
        ];
        // Case 1: base + raw is readable -> prefer it.
        assert_eq!(
            resolve_dyn_ptr_with(&table, DT_STRTAB, 0x10000, |p| p == 0x13000),
            0x13000
        );
        // Case 2: base + raw unreadable, raw readable -> use raw.
        assert_eq!(
            resolve_dyn_ptr_with(&table, DT_STRTAB, 0x10000, |p| p == 0x3000),
            0x3000
        );
        // Case 3: neither readable -> fall back to base + raw.
        assert_eq!(
            resolve_dyn_ptr_with(&table, DT_STRTAB, 0x10000, |_| false),
            0x13000
        );
        // Zero raw pointer returns 0 immediately.
        assert_eq!(
            resolve_dyn_ptr_with(&table, DT_SYMTAB, 0x10000, |_| true),
            0
        );
        // Base 0 skips relocated branch.
        assert_eq!(
            resolve_dyn_ptr_with(&table, DT_STRTAB, 0, |p| p == 0x3000),
            0x3000
        );
    }
}
