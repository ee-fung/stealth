#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

namespace stealth_rules {

inline constexpr const char *kHiddenPrefixes[] = {
    "/data/user/0/org.frknkrc44.hma_oss",
    "/data/data/org.frknkrc44.hma_oss",
    "/data/user/0/com.rifsxd.ksunext",
    "/data/data/com.rifsxd.ksunext",
    "/data/user/0/moe.shizuku.privileged.api",
    "/data/data/moe.shizuku.privileged.api",
};

// Copy a caller-supplied pathname without risking a fault on a bad pointer.
inline bool safe_path(const char *src, char *dst, size_t cap) {
    if (!src || cap < 2) return false;
    size_t total = 0;
    while (total < cap - 1) {
        const uintptr_t cur = reinterpret_cast<uintptr_t>(src) + total;
        const size_t page_left = 4096 - static_cast<size_t>(cur & 4095);
        size_t want = cap - 1 - total;
        if (want > page_left) want = page_left;
        struct iovec local{dst + total, want};
        struct iovec remote{reinterpret_cast<void *>(cur), want};
        const ssize_t got = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
        if (got <= 0) return false;
        if (memchr(dst + total, '\0', static_cast<size_t>(got))) return true;
        total += static_cast<size_t>(got);
        if (static_cast<size_t>(got) < want) return false;
    }
    dst[cap - 1] = '\0';
    return true;
}

inline bool starts_with_path(const char *path, const char *prefix) {
    const size_t n = strlen(prefix);
    if (strncmp(path, prefix, n) != 0) return false;
    return path[n] == '\0' || path[n] == '/';
}

inline bool is_hidden_path(const char *path) {
    for (const char *prefix : kHiddenPrefixes) {
        if (starts_with_path(path, prefix)) return true;
    }
    return false;
}

// Hide matching paths from every app except the UID that owns the directory.
inline bool should_hide(const char *path) {
    char buf[256];
    if (!safe_path(path, buf, sizeof(buf))) return false;
    if (!is_hidden_path(buf)) return false;
    struct stat st{};
    if (fstatat(AT_FDCWD, buf, &st, 0) == 0 && st.st_uid == getuid()) return false;
    return true;
}

}  // namespace stealth_rules
