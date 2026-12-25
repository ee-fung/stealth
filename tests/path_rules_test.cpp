#include "path_rules.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <sys/mman.h>
#include <unistd.h>

int main() {
    using namespace stealth_rules;
    char out[256];

    assert(safe_path("/data/user/0/com.rifsxd.ksunext", out, sizeof(out)));
    assert(strcmp(out, "/data/user/0/com.rifsxd.ksunext") == 0);
    assert(is_hidden_path(out));
    assert(is_hidden_path("/data/data/org.frknkrc44.hma_oss/child"));
    assert(!is_hidden_path("/data/user/0/com.rifsxd.ksunext2"));
    assert(!is_hidden_path("/data/user/0/com.rifsxd.ksunext_extra"));
    assert(!is_hidden_path("/data/local/tmp/ksu"));

    assert(!safe_path(nullptr, out, sizeof(out)));
    assert(!safe_path(reinterpret_cast<const char *>(1), out, sizeof(out)));

    const long ps = sysconf(_SC_PAGESIZE);
    void *mem = mmap(nullptr, static_cast<size_t>(ps) * 2, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(mem != MAP_FAILED);
    const char *text = "/data/user/0/org.frknkrc44.hma_oss";
    char *crossing = static_cast<char *>(mem) + ps - 10;
    memcpy(crossing, text, strlen(text) + 1);
    assert(safe_path(crossing, out, sizeof(out)));
    assert(strcmp(out, text) == 0);
    assert(is_hidden_path(out));
    munmap(mem, static_cast<size_t>(ps) * 2);

    std::puts("path_rules_test: ok");
    return 0;
}
