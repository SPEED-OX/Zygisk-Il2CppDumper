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
// Fallback trampoline pool for devices whose bionic soinfo layout is unknown.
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
// ---------------------------------------------------------------------------
// Bionic soinfo hiding
//
// Android 16 bionic stores shared objects in a singly-linked "solist" through
// soinfo+0x28.  Removing hidden soinfo nodes keeps dl_iterate_phdr(), dladdr()
// and debuggerd from seeing our module without patching libdl.so (patching
// libdl made the game's import-target verification fail).
// ---------------------------------------------------------------------------

struct SoinfoEntry {
    uintptr_t ptr;
    bool hidden;
    bool layout_ok;
    const char *name;
    uintptr_t info_base;
    uintptr_t so_base;
    uintptr_t info_phdr;
    uintptr_t so_phdr;
    uint16_t info_phnum;
    uint16_t so_phnum;
};

struct CaptureState {
    std::vector<SoinfoEntry> entries;
};

extern "C" int stealth_capture_cb_impl(struct dl_phdr_info *info,
                                       size_t, void *data, void *soinfo) {
    auto *state = static_cast<CaptureState *>(data);
    bool ok = false;
    if (info && soinfo) {
        auto *p = static_cast<unsigned char *>(soinfo);
        const auto phdr = *reinterpret_cast<const uintptr_t *>(p + 0x00);
        const auto phnum = *reinterpret_cast<const uint16_t *>(p + 0x08);
        const auto base = *reinterpret_cast<const uintptr_t *>(p + 0xd0);
        const auto name = *reinterpret_cast<const uintptr_t *>(p + 0xd8);
        ok = phdr == reinterpret_cast<uintptr_t>(info->dlpi_phdr) &&
             phnum == info->dlpi_phnum &&
             base == static_cast<uintptr_t>(info->dlpi_addr) &&
             name == reinterpret_cast<uintptr_t>(info->dlpi_name);
    }
    uintptr_t so_base = 0, so_phdr = 0;
    uint16_t so_phnum = 0;
    if (soinfo) {
        auto *p = static_cast<unsigned char *>(soinfo);
        so_phdr = *reinterpret_cast<const uintptr_t *>(p + 0x00);
        so_phnum = *reinterpret_cast<const uint16_t *>(p + 0x08);
        so_base = *reinterpret_cast<const uintptr_t *>(p + 0xd0);
    }
    state->entries.push_back({reinterpret_cast<uintptr_t>(soinfo),
                              info && is_hidden_name(info->dlpi_name), ok,
                              info ? info->dlpi_name : nullptr,
                              info ? static_cast<uintptr_t>(info->dlpi_addr) : 0,
                              so_base,
                              info ? reinterpret_cast<uintptr_t>(info->dlpi_phdr) : 0,
                              so_phdr,
                              static_cast<uint16_t>(info ? info->dlpi_phnum : 0),
                              so_phnum});
    return 0;
}

__attribute__((naked)) static int stealth_capture_cb(struct dl_phdr_info *info,
                                                     size_t size, void *data) {
    __asm__ volatile(
            "mov x3, x21\n"
            "b stealth_capture_cb_impl\n");
}

static uintptr_t find_solist_global(uintptr_t head, uintptr_t tail) {
    FILE *fp = fopen("/proc/self/maps", "re");
    if (!fp) return 0;

    uintptr_t found = 0;
    char line[1024];
    while (fgets(line, sizeof(line), fp)) {
        // solist_head/tail live in linker64's .bss, which bionic maps as
        // [anon:.bss] right after the file-backed data segment.
        if (!strstr(line, "linker64") && !strstr(line, "[anon:.bss]")) continue;
        unsigned long start = 0, end = 0;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &start, &end, perms) != 3) continue;
        if (!strchr(perms, 'r') || !strchr(perms, 'w')) continue;
        uintptr_t first = (start + 7) & ~uintptr_t(7);
        if (first < start + 8) first += 8;
        for (uintptr_t p = first; p + 16 <= end; p += 8) {
            auto *slot = reinterpret_cast<uintptr_t *>(p);
            if (slot[0] == head && slot[-1] == tail) {
                found = p;
                break;
            }
        }
        if (found) break;
    }
    fclose(fp);
    return found;
}

static bool hide_from_linker(size_t *removed) {
    CaptureState state;
    dl_iterate_phdr(stealth_capture_cb, &state);
    if (state.entries.empty()) {
        LOGW("linkmap probe: no entries");
        return false;
    }

    size_t hidden_count = 0;
    size_t bad_count = 0;
    for (const auto &e : state.entries) {
        if (!e.layout_ok || !e.ptr) bad_count++;
        if (e.hidden) hidden_count++;
    }
    if (bad_count) {
        LOGW("linkmap probe: n=%zu hidden=%zu bad=%zu first=%p last=%p",
             state.entries.size(), hidden_count, bad_count,
             reinterpret_cast<void *>(state.entries.front().ptr),
             reinterpret_cast<void *>(state.entries.back().ptr));
        for (size_t i = 0; i < state.entries.size(); ++i) {
            const auto &e = state.entries[i];
            if (e.layout_ok && e.ptr) continue;
            LOGW("linkmap bad[%zu] so=%p info_base=%p so_base=%p info_phdr=%p so_phdr=%p phnum=%u/%u name=%s",
                 i, reinterpret_cast<void *>(e.ptr),
                 reinterpret_cast<void *>(e.info_base), reinterpret_cast<void *>(e.so_base),
                 reinterpret_cast<void *>(e.info_phdr), reinterpret_cast<void *>(e.so_phdr),
                 e.info_phnum, e.so_phnum, e.name ? e.name : "(null)");
        }
        return false;
    }
    if (hidden_count == 0) {
        LOGI("linkmap probe: n=%zu no hidden entries", state.entries.size());
        *removed = 0;
        return true;
    }

    const uintptr_t old_head = state.entries.front().ptr;
    const uintptr_t old_tail = state.entries.back().ptr;

    uintptr_t prev_keep = 0;
    uintptr_t new_head = 0;
    for (const auto &e : state.entries) {
        if (e.hidden) continue;
        if (!new_head) new_head = e.ptr;
        if (prev_keep) {
            *reinterpret_cast<uintptr_t *>(prev_keep + 0x28) = e.ptr;
        }
        prev_keep = e.ptr;
    }
    if (!prev_keep || !new_head) return false;
    *reinterpret_cast<uintptr_t *>(prev_keep + 0x28) = 0;

    const uintptr_t head_global = find_solist_global(old_head, old_tail);
    if (!head_global) {
        LOGW("linkmap probe: solist global not found head=%p tail=%p hidden=%zu",
             reinterpret_cast<void *>(old_head), reinterpret_cast<void *>(old_tail),
             hidden_count);
        return false;
    }
    if (new_head != old_head) {
        *reinterpret_cast<uintptr_t *>(head_global) = new_head;
    }
    if (prev_keep != old_tail) {
        *reinterpret_cast<uintptr_t *>(head_global - 8) = prev_keep;
    }
    *removed = hidden_count;
    return true;
}

// ---------------------------------------------------------------------------
// Fallback dl_iterate_phdr hook for unknown bionic layouts
// ---------------------------------------------------------------------------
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
    // Replace hidden module mappings with anonymous copies first.
    auto hidden_maps = collect_mappings(false);
    size_t hidden = 0;
    for (const auto &m : hidden_maps) {
        if (remap_one(m)) hidden++;
    }

    size_t linkmap_hidden = 0;
    bool hooked = false;
#if defined(__aarch64__)
    bool linkmap_ok = hide_from_linker(&linkmap_hidden);
    if (!linkmap_ok) {
        // Unknown bionic layout: fall back to remapping libdl and hooking
        // dl_iterate_phdr.
        auto libdl_maps = collect_mappings(true);
        for (const auto &m : libdl_maps) {
            if (remap_one(m)) {}
        }
        hooked = install_iterate_hook();
    }
#endif

    LOGI("init ok (hidden=%zu linkmap=%zu hook=%d)",
         hidden, linkmap_hidden, hooked ? 1 : 0);
}
