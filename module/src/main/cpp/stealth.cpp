#define _GNU_SOURCE
#include "stealth.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <vector>

#include "log.h"
#include "And64InlineHook/And64InlineHook.hpp"

#if defined(__aarch64__)
// Dedicated 16 KiB executable page; the dl_iterate_phdr hook trampoline lives here.
// It is inside the module's normal executable segment, so hiding the module's
// mappings also hides the trampoline (no extra anonymous RWX mapping).
__asm__(
    ".section .text.stealth_tramp,\"ax\",@progbits\n"
    ".balign 4096\n"
    ".global stealth_trampoline_pool\n"
    "stealth_trampoline_pool:\n"
    ".space 4096, 0\n"
    ".previous\n"
);
extern "C" unsigned char stealth_trampoline_pool[];
#endif

namespace {

struct Mapping {
    uintptr_t start;
    uintptr_t end;
    int prot;
};

static bool is_hidden_name(const char *name) {
    if (!name || !*name) return false;
    if (strstr(name, "/data/adb/")) return true;
    if (strstr(name, "/data/local/tmp/")) return true;
    if (strstr(name, "zygisk")) return true;
    if (strstr(name, "il2cppdumper")) return true;
    if (strstr(name, "magisk")) return true;
    return false;
}

static std::vector<Mapping> collect_mappings(bool libdl_only) {
    std::vector<Mapping> result;
    FILE *fp = fopen("/proc/self/maps", "re");
    if (!fp) return result;

    char line[1024];
    while (fgets(line, sizeof(line), fp)) {
        if (!strchr(line, '/')) continue;
        const bool is_libdl = strstr(line, "/libdl.so") != nullptr;
        if (libdl_only ? !is_libdl : !is_hidden_name(line)) continue;

        unsigned long start = 0, end = 0;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &start, &end, perms) != 3) continue;
        if (end <= start) continue;

        int prot = 0;
        if (strchr(perms, 'r')) prot |= PROT_READ;
        if (strchr(perms, 'w')) prot |= PROT_WRITE;
        if (strchr(perms, 'x')) prot |= PROT_EXEC;
        result.push_back({static_cast<uintptr_t>(start), static_cast<uintptr_t>(end), prot});
    }
    fclose(fp);
    return result;
}

static bool remap_one(const Mapping &m) {
    const size_t size = m.end - m.start;
    void *addr = reinterpret_cast<void *>(m.start);

    if (!(m.prot & PROT_READ)) {
        if (mprotect(addr, size, m.prot | PROT_READ) != 0) return false;
    }

    void *tmp = mmap(nullptr, size, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tmp == MAP_FAILED) {
        mprotect(addr, size, m.prot);
        return false;
    }

    memcpy(tmp, addr, size);
    if (mprotect(tmp, size, m.prot) != 0) {
        munmap(tmp, size);
        if (m.prot != (m.prot & ~PROT_READ)) mprotect(addr, size, m.prot);
        return false;
    }
    void *moved = mremap(tmp, size, size, MREMAP_MAYMOVE | MREMAP_FIXED, addr);
    if (moved == MAP_FAILED) {
        munmap(tmp, size);
        mprotect(addr, size, m.prot);
        return false;
    }

    __builtin___clear_cache(reinterpret_cast<char *>(m.start),
                            reinterpret_cast<char *>(m.end));
    return true;
}

#if defined(__aarch64__)
using IterAddrFn = int (*)(int (*)(struct dl_phdr_info *, size_t, void *), void *);

static IterAddrFn g_orig_iterate = nullptr;

struct IterFilter {
    int (*cb)(struct dl_phdr_info *, size_t, void *);
    void *data;
};

static int filtered_iter_cb(struct dl_phdr_info *info, size_t size, void *data) {
    auto *filter = static_cast<IterFilter *>(data);
    if (info && is_hidden_name(info->dlpi_name)) return 0;
    return filter->cb(info, size, filter->data);
}

static int stealth_iterate(int (*cb)(struct dl_phdr_info *, size_t, void *), void *data) {
    if (!g_orig_iterate) return -1;
    IterFilter filter{cb, data};
    return g_orig_iterate(filtered_iter_cb, &filter);
}

static bool install_iterate_hook() {
    if (g_orig_iterate) return true;

    void *sym = dlsym(RTLD_DEFAULT, "dl_iterate_phdr");
    if (!sym) {
        void *libdl = dlopen("libdl.so", RTLD_NOW | RTLD_NOLOAD);
        if (libdl) sym = dlsym(libdl, "dl_iterate_phdr");
    }
    if (!sym) return false;

    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) page_size = 16384;
    const size_t pool_size = 4096;
    uintptr_t pool_page = reinterpret_cast<uintptr_t>(stealth_trampoline_pool) &
                          ~static_cast<uintptr_t>(page_size - 1);
    void *pool = reinterpret_cast<void *>(pool_page);

    if (mprotect(pool, pool_size, PROT_READ | PROT_WRITE) != 0) return false;
    void *trampoline = A64HookFunctionV(
            sym, reinterpret_cast<void *>(stealth_iterate), pool, pool_size);
    mprotect(pool, pool_size, PROT_READ | PROT_EXEC);
    if (!trampoline) return false;

    g_orig_iterate = reinterpret_cast<IterAddrFn>(trampoline);
    return true;
}
#endif

} // namespace

void stealth_hide_injection() {
    // First replace all hidden module mappings (including our own code) with
    // anonymous copies.  libdl's text is remapped too so the inline hook below
    // does not run afoul of SELinux execmod on file-backed writable mappings.
    auto hidden_maps = collect_mappings(false);
    size_t hidden = 0;
    for (const auto &m : hidden_maps) {
        if (remap_one(m)) hidden++;
    }
    auto libdl_maps = collect_mappings(true);
    size_t libdl_remapped = 0;
    for (const auto &m : libdl_maps) {
        if (remap_one(m)) libdl_remapped++;
    }

    bool hooked = false;
#if defined(__aarch64__)
    hooked = install_iterate_hook();
#endif

    // Keep diagnostics neutral (tag comes from log.h).
    LOGI("init ok (hidden=%zu libdl=%zu hook=%d)", hidden, libdl_remapped, hooked ? 1 : 0);
}
