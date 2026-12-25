// Global path hiding for hidden-package data directories.
// Loaded into every app process by Zygisk Next. Native app libraries are
// GOT-patched as they appear under /data/app.

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <pthread.h>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include "path_rules.h"

namespace {

using namespace stealth_rules;

extern "C" int hook_fstatat(int dirfd, const char *path, struct stat *buf, int flags) {
    if ((dirfd == AT_FDCWD || (path && path[0] == '/')) && should_hide(path)) {
        errno = ENOENT;
        return -1;
    }
    return fstatat(dirfd, path, buf, flags);
}

extern "C" int hook_stat(const char *path, struct stat *buf) {
    if (should_hide(path)) {
        errno = ENOENT;
        return -1;
    }
    return stat(path, buf);
}

extern "C" int hook_lstat(const char *path, struct stat *buf) {
    if (should_hide(path)) {
        errno = ENOENT;
        return -1;
    }
    return lstat(path, buf);
}

extern "C" int hook_stat64(const char *path, struct stat64 *buf) {
    if (should_hide(path)) {
        errno = ENOENT;
        return -1;
    }
    return stat64(path, buf);
}

extern "C" int hook_lstat64(const char *path, struct stat64 *buf) {
    if (should_hide(path)) {
        errno = ENOENT;
        return -1;
    }
    return lstat64(path, buf);
}

extern "C" int hook_statx(int dirfd, const char *path, int flags, unsigned int mask,
                          struct statx *buf) {
    if ((dirfd == AT_FDCWD || (path && path[0] == '/')) && should_hide(path)) {
        errno = ENOENT;
        return -1;
    }
    return statx(dirfd, path, flags, mask, buf);
}

extern "C" long hook_syscall(long nr, unsigned long a0, unsigned long a1, unsigned long a2,
                             unsigned long a3, unsigned long a4, unsigned long a5) {
    bool check = false;
    switch (nr) {
#ifdef __NR_newfstatat
        case __NR_newfstatat:
#endif
#ifdef __NR_fstatat64
        case __NR_fstatat64:
#endif
#ifdef __NR_statx
        case __NR_statx:
#endif
            check = true;
            break;
        default:
            break;
    }
    if (check && a1) {
        const char *path = reinterpret_cast<const char *>(a1);
        if (should_hide(path)) {
            errno = ENOENT;
            return -1;
        }
    }
    return syscall(nr, a0, a1, a2, a3, a4, a5);
}

void patch_all_app_libs();

struct TargetSymbol {
    const char *name;
    void *replacement;
};

const TargetSymbol kTargets[] = {
    {"syscall", reinterpret_cast<void *>(&hook_syscall)},
    {"fstatat", reinterpret_cast<void *>(&hook_fstatat)},
    {"fstatat64", reinterpret_cast<void *>(&hook_fstatat)},
    {"stat", reinterpret_cast<void *>(&hook_stat)},
    {"lstat", reinterpret_cast<void *>(&hook_lstat)},
    {"stat64", reinterpret_cast<void *>(&hook_stat64)},
    {"lstat64", reinterpret_cast<void *>(&hook_lstat64)},
    {"statx", reinterpret_cast<void *>(&hook_statx)},
    {"__statx", reinterpret_cast<void *>(&hook_statx)},
};

bool memory_readable(const void *p) {
    if (!p) return false;
    unsigned char byte = 0;
    struct iovec local{&byte, 1};
    struct iovec remote{const_cast<void *>(p), 1};
    return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == 1;
}

uintptr_t resolve_dyn_ptr(const ElfW(Dyn) *dyn, ElfW(Sxword) tag, uintptr_t base) {
    for (const ElfW(Dyn) *d = dyn; d->d_tag != DT_NULL; ++d) {
        if (d->d_tag != tag) continue;
        const uintptr_t raw = static_cast<uintptr_t>(d->d_un.d_ptr);
        if (!raw) return 0;
        if (base) {
            const uintptr_t reloc = base + raw;
            if (memory_readable(reinterpret_cast<const void *>(reloc))) return reloc;
        }
        if (memory_readable(reinterpret_cast<const void *>(raw))) return raw;
        return base + raw;
    }
    return 0;
}

ElfW(Sxword) dyn_value(const ElfW(Dyn) *dyn, ElfW(Sxword) tag) {
    for (const ElfW(Dyn) *d = dyn; d->d_tag != DT_NULL; ++d) {
        if (d->d_tag == tag) return d->d_un.d_val;
    }
    return 0;
}

void apply_rela(ElfW(Rela) *rela, size_t count, const ElfW(Sym) *symtab, const char *strtab,
                uintptr_t base, uintptr_t relro_start, uintptr_t relro_end) {
    if (!rela || !symtab || !strtab) return;
    for (size_t i = 0; i < count; ++i) {
        const uint32_t type = ELF64_R_TYPE(rela[i].r_info);
        if (type != R_AARCH64_JUMP_SLOT && type != R_AARCH64_GLOB_DAT && type != R_AARCH64_ABS64) {
            continue;
        }
        const uint32_t sym_idx = ELF64_R_SYM(rela[i].r_info);
        if (sym_idx == 0) continue;
        const ElfW(Sym) &sym = symtab[sym_idx];
        if (!sym.st_name) continue;
        const char *name = strtab + sym.st_name;
        if (!memory_readable(name)) continue;
        for (const auto &target : kTargets) {
            if (strcmp(name, target.name) != 0) continue;
            const uintptr_t slot = base + rela[i].r_offset;
            const uintptr_t page = slot & ~static_cast<uintptr_t>(4095);
            if (mprotect(reinterpret_cast<void *>(page), 4096, PROT_READ | PROT_WRITE) != 0) {
                break;
            }
            *reinterpret_cast<uintptr_t *>(slot) = reinterpret_cast<uintptr_t>(target.replacement);
            if (slot >= relro_start && slot + sizeof(uintptr_t) <= relro_end) {
                mprotect(reinterpret_cast<void *>(page), 4096, PROT_READ);
            }
            break;
        }
    }
}

struct DynSearch {
    uintptr_t base;
    const ElfW(Dyn) *dyn;
    uintptr_t relro_start;
    uintptr_t relro_end;
};

void patch_library(uintptr_t base) {
    if (!base) return;
    DynSearch search{base, nullptr, 0, 0};
    dl_iterate_phdr(
        [](struct dl_phdr_info *info, size_t, void *data) -> int {
            auto *search = reinterpret_cast<DynSearch *>(data);
            if (info->dlpi_addr != search->base) return 0;
            for (int i = 0; i < info->dlpi_phnum; ++i) {
                const ElfW(Phdr) &ph = info->dlpi_phdr[i];
                if (ph.p_type == PT_DYNAMIC && !search->dyn) {
                    search->dyn = reinterpret_cast<const ElfW(Dyn) *>(
                        info->dlpi_addr + ph.p_vaddr);
                } else if (ph.p_type == PT_GNU_RELRO) {
                    search->relro_start = info->dlpi_addr + ph.p_vaddr;
                    search->relro_end = search->relro_start + ph.p_memsz;
                }
            }
            return search->dyn ? 1 : 0;
        },
        &search);
    const ElfW(Dyn) *dyn = search.dyn;
    if (!dyn) return;
    const ElfW(Sym) *symtab = reinterpret_cast<const ElfW(Sym) *>(
        resolve_dyn_ptr(dyn, DT_SYMTAB, base));
    const char *strtab = reinterpret_cast<const char *>(resolve_dyn_ptr(dyn, DT_STRTAB, base));
    if (!symtab || !strtab) return;
    const auto pltrel = dyn_value(dyn, DT_PLTREL);
    if (pltrel == 0 || pltrel == DT_RELA) {
        auto *jmprel = reinterpret_cast<ElfW(Rela) *>(resolve_dyn_ptr(dyn, DT_JMPREL, base));
        const size_t pltrelsz = dyn_value(dyn, DT_PLTRELSZ);
        apply_rela(jmprel, pltrelsz / sizeof(ElfW(Rela)), symtab, strtab, base,
                   search.relro_start, search.relro_end);
    }
    auto *rela = reinterpret_cast<ElfW(Rela) *>(resolve_dyn_ptr(dyn, DT_RELA, base));
    const size_t relasz = dyn_value(dyn, DT_RELASZ);
    apply_rela(rela, relasz / sizeof(ElfW(Rela)), symtab, strtab, base,
               search.relro_start, search.relro_end);
}

pthread_mutex_t g_patch_lock = PTHREAD_MUTEX_INITIALIZER;
uintptr_t *g_patched = nullptr;
size_t g_patched_count = 0;
size_t g_patched_cap = 0;

bool is_patchable_library(const char *name) {
    return name && strncmp(name, "/data/app/", 10) == 0;
}

bool already_patched(uintptr_t base) {
    for (size_t i = 0; i < g_patched_count; ++i) {
        if (g_patched[i] == base) return true;
    }
    return false;
}

bool mark_patched(uintptr_t base) {
    if (g_patched_count == g_patched_cap) {
        const size_t next = g_patched_cap ? g_patched_cap * 2 : 64;
        auto *next_list = static_cast<uintptr_t *>(realloc(g_patched, next * sizeof(uintptr_t)));
        if (!next_list) return false;
        g_patched = next_list;
        g_patched_cap = next;
    }
    g_patched[g_patched_count++] = base;
    return true;
}

void patch_all_libs_locked() {
    dl_iterate_phdr(
        [](struct dl_phdr_info *info, size_t, void *) -> int {
            const char *name = info->dlpi_name;
            if (!is_patchable_library(name)) return 0;
            const uintptr_t base = info->dlpi_addr;
            if (!base || already_patched(base)) return 0;
            if (mark_patched(base)) patch_library(base);
            return 0;
        },
        nullptr);
}

void patch_all_app_libs() {
    pthread_mutex_lock(&g_patch_lock);
    patch_all_libs_locked();
    pthread_mutex_unlock(&g_patch_lock);
}

}  // namespace

void *monitor_thread(void *) {
    for (int i = 0; i < 250; ++i) {
        patch_all_app_libs();
        usleep(20000);
    }
    for (;;) {
        patch_all_app_libs();
        usleep(1000000);
    }
    return nullptr;
}

extern "C" __attribute__((visibility("default"))) void stealth_install() {
    patch_all_app_libs();
    pthread_t thread;
    if (pthread_create(&thread, nullptr, monitor_thread, nullptr) == 0) {
        pthread_detach(thread);
    }
}

