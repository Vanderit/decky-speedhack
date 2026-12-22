#define _GNU_SOURCE
#include "speedhack_common.h"

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#if !defined(__x86_64__) && !defined(__i386__)
#error "speedhack.c targets x86_64 and i386 Linux only"
#endif

#if defined(__x86_64__)
#define SH_R_JUMP_SLOT R_X86_64_JUMP_SLOT
#define SH_R_GLOB_DAT  R_X86_64_GLOB_DAT
#define SH_R_SYM(i)    ELF64_R_SYM(i)
#define SH_R_TYPE(i)   ELF64_R_TYPE(i)
#else
#define SH_R_JUMP_SLOT R_386_JMP_SLOT
#define SH_R_GLOB_DAT  R_386_GLOB_DAT
#define SH_R_SYM(i)    ELF32_R_SYM(i)
#define SH_R_TYPE(i)   ELF32_R_TYPE(i)
#endif

typedef int (*clock_gettime_fn)(clockid_t clk_id, struct timespec *tp);
typedef int (*gettimeofday_fn)(struct timeval *tv, void *tz);
typedef time_t (*time_fn)(time_t *tloc);

typedef struct {
    volatile unsigned char lock;
    uint8_t  initialized;
    uint8_t  ever_scaled;
    uint8_t  pad;
    uint32_t last_mult_fp;
    uint64_t base_real_ns;
    uint64_t base_scaled_ns;
} TimeAnchor;

#define MAX_CLOCK_SLOTS 16

static clock_gettime_fn g_real_clock_gettime = NULL;
static gettimeofday_fn  g_real_gettimeofday  = NULL;
static time_fn          g_real_time          = NULL;

static SpeedhackState  *g_state              = NULL;
static uintptr_t        g_self_base          = 0;
static long             g_page_size          = 4096;
static uint32_t         g_hooks_linux        = 0;
static uint32_t         g_hooks_wine         = 0;
static uint32_t         g_is_wine            = 0;
static uint32_t         g_call_counter       = 0;

static _Thread_local int g_in_hook           = 0;

static TimeAnchor g_clock_anchors[MAX_CLOCK_SLOTS];
static TimeAnchor g_gtod_anchor;
static TimeAnchor g_time_anchor;

static inline void anchor_lock(TimeAnchor *a) {
    while (__atomic_test_and_set(&a->lock, __ATOMIC_ACQUIRE)) {
        __asm__ volatile("pause" ::: "memory");
    }
}

static inline void anchor_unlock(TimeAnchor *a) {
    __atomic_clear(&a->lock, __ATOMIC_RELEASE);
}

static inline uint64_t ts_to_ns(const struct timespec *ts) {
    return (uint64_t)ts->tv_sec * 1000000000ULL + (uint64_t)ts->tv_nsec;
}

static inline void ns_to_ts(uint64_t ns, struct timespec *ts) {
    ts->tv_sec  = (time_t)(ns / 1000000000ULL);
    ts->tv_nsec = (long)(ns % 1000000000ULL);
}

static inline int raw_clock_gettime(clockid_t clk_id, struct timespec *tp) {
    if (g_real_clock_gettime) {
        return g_real_clock_gettime(clk_id, tp);
    }
#if defined(SYS_clock_gettime)
    return (int)syscall(SYS_clock_gettime, clk_id, tp);
#else
    errno = ENOSYS;
    return -1;
#endif
}

/* Pure 64-bit integer fixed-point scaling (zero FPU/x87/SSE state touched) */
static inline uint64_t mul_scale_u64(uint64_t delta, uint32_t mult_fp) {
    if (mult_fp == SH_SCALE_ONE) {
        return delta;
    }
    uint64_t q = delta / (uint64_t)SH_SCALE_ONE;
    uint64_t r = delta % (uint64_t)SH_SCALE_ONE;
    return q * (uint64_t)mult_fp + (r * (uint64_t)mult_fp) / (uint64_t)SH_SCALE_ONE;
}

static inline uint32_t get_effective_mult_fp(int is_realtime) {
    SpeedhackState *st = __atomic_load_n(&g_state, __ATOMIC_ACQUIRE);
    if (!st) {
        return SH_SCALE_ONE;
    }
    if (__atomic_load_n(&st->magic, __ATOMIC_RELAXED) != SH_MAGIC) {
        return SH_SCALE_ONE;
    }
    if (!__atomic_load_n(&st->enabled, __ATOMIC_RELAXED)) {
        return SH_SCALE_ONE;
    }
    if (is_realtime && !__atomic_load_n(&st->scale_realtime, __ATOMIC_RELAXED)) {
        return SH_SCALE_ONE;
    }
    uint32_t m = __atomic_load_n(&st->mult_fp, __ATOMIC_RELAXED);
    if (m < SH_MIN_MULT_FP || m > SH_MAX_MULT_FP) {
        return SH_SCALE_ONE;
    }
    return m;
}

static uint64_t scale_ns(TimeAnchor *anchor, uint64_t real_ns, uint32_t mult_fp) {
    /* Lock-free fast path while speedhack has never been activated on this clock */
    if (!__atomic_load_n(&anchor->ever_scaled, __ATOMIC_RELAXED) && mult_fp == SH_SCALE_ONE) {
        return real_ns;
    }

    anchor_lock(anchor);
    if (mult_fp != SH_SCALE_ONE) {
        __atomic_store_n(&anchor->ever_scaled, 1u, __ATOMIC_RELAXED);
    }

    if (!anchor->initialized) {
        anchor->initialized    = 1;
        anchor->base_real_ns   = real_ns;
        anchor->base_scaled_ns = real_ns;
        anchor->last_mult_fp   = mult_fp;
        anchor_unlock(anchor);
        return real_ns;
    }

    if (real_ns < anchor->base_real_ns) {
        /* Clock stepped backwards externally: re-anchor cleanly */
        anchor->base_real_ns = real_ns;
        anchor->last_mult_fp = mult_fp;
        uint64_t out = anchor->base_scaled_ns;
        anchor_unlock(anchor);
        return out;
    }

    uint64_t delta_real = real_ns - anchor->base_real_ns;
    uint64_t scaled = anchor->base_scaled_ns + mul_scale_u64(delta_real, anchor->last_mult_fp);

    if (mult_fp != anchor->last_mult_fp) {
        /* Re-anchor so changing multiplier never causes time jumps */
        anchor->base_real_ns   = real_ns;
        anchor->base_scaled_ns = scaled;
        anchor->last_mult_fp   = mult_fp;
    }

    anchor_unlock(anchor);
    return scaled;
}

static inline void bump_heartbeat(void) {
    SpeedhackState *st = __atomic_load_n(&g_state, __ATOMIC_ACQUIRE);
    if (!st) return;
    uint32_t c = __atomic_add_fetch(&g_call_counter, 1u, __ATOMIC_RELAXED);
    if ((c & 0xFFu) == 0u) {
        __atomic_store_n(&st->heartbeat, c, __ATOMIC_RELAXED);
    }
}

/* --- Hooked functions --- */

static int hook_clock_gettime(clockid_t clk_id, struct timespec *tp) {
    if (!tp || g_in_hook) {
        return raw_clock_gettime(clk_id, tp);
    }
    g_in_hook = 1;
    int rc = raw_clock_gettime(clk_id, tp);
    if (rc == 0 && tp->tv_sec >= 0 && tp->tv_nsec >= 0 && tp->tv_nsec < 1000000000L) {
        int should_scale = 0;
        int is_realtime = 0;
        if (clk_id == CLOCK_MONOTONIC ||
            clk_id == CLOCK_MONOTONIC_RAW ||
            clk_id == CLOCK_MONOTONIC_COARSE ||
            clk_id == CLOCK_BOOTTIME) {
            should_scale = 1;
        } else if (clk_id == CLOCK_REALTIME ||
                   clk_id == CLOCK_REALTIME_COARSE) {
            should_scale = 1;
            is_realtime = 1;
        }

        if (should_scale) {
            int slot = (int)clk_id;
            if (slot >= 0 && slot < MAX_CLOCK_SLOTS) {
                uint32_t mult_fp = get_effective_mult_fp(is_realtime);
                uint64_t real_ns = ts_to_ns(tp);
                uint64_t scaled_ns = scale_ns(&g_clock_anchors[slot], real_ns, mult_fp);
                ns_to_ts(scaled_ns, tp);
                bump_heartbeat();
            }
        }
    }
    g_in_hook = 0;
    return rc;
}

static int hook_gettimeofday(struct timeval *tv, void *tz) {
    if (!g_real_gettimeofday) {
        return -1;
    }
    if (!tv || g_in_hook) {
        return g_real_gettimeofday(tv, tz);
    }
    g_in_hook = 1;
    int rc = g_real_gettimeofday(tv, tz);
    if (rc == 0 && tv->tv_sec >= 0 && tv->tv_usec >= 0 && tv->tv_usec < 1000000L) {
        uint32_t mult_fp = get_effective_mult_fp(1);
        uint64_t real_ns = (uint64_t)tv->tv_sec * 1000000000ULL + (uint64_t)tv->tv_usec * 1000ULL;
        uint64_t scaled_ns = scale_ns(&g_gtod_anchor, real_ns, mult_fp);
        tv->tv_sec  = (time_t)(scaled_ns / 1000000000ULL);
        tv->tv_usec = (suseconds_t)((scaled_ns % 1000000000ULL) / 1000ULL);
        bump_heartbeat();
    }
    g_in_hook = 0;
    return rc;
}

static time_t hook_time(time_t *tloc) {
    if (!g_real_time) {
        return (time_t)-1;
    }
    if (g_in_hook) {
        return g_real_time(tloc);
    }
    g_in_hook = 1;
    time_t real_t = g_real_time(NULL);
    time_t out_t = real_t;
    if (real_t >= 0) {
        uint32_t mult_fp = get_effective_mult_fp(1);
        uint64_t real_ns = (uint64_t)real_t * 1000000000ULL;
        uint64_t scaled_ns = scale_ns(&g_time_anchor, real_ns, mult_fp);
        out_t = (time_t)(scaled_ns / 1000000000ULL);
        if (tloc) {
            *tloc = out_t;
        }
        bump_heartbeat();
    } else if (tloc) {
        *tloc = real_t;
    }
    g_in_hook = 0;
    return out_t;
}

/* --- GOT/PLT patching across loaded ELF modules --- */

static int should_skip_module(const char *name) {
    if (!name || !name[0]) {
        return 0; /* main executable — DO patch */
    }
    if (strstr(name, "decky_speedhack") != NULL ||
        strstr(name, "libspeedhack") != NULL ||
        strstr(name, "linux-vdso") != NULL ||
        strstr(name, "linux-gate") != NULL ||
        strstr(name, "ld-linux") != NULL ||
        strstr(name, "libc.so") != NULL ||
        strstr(name, "libpthread.so") != NULL ||
        strstr(name, "libdl.so") != NULL ||
        strstr(name, "librt.so") != NULL) {
        return 1;
    }
    return 0;
}

static int is_wine_module(const char *name) {
    if (!name) return 0;
    if (strstr(name, "wine") != NULL ||
        strstr(name, "proton") != NULL ||
        strstr(name, "ntdll.so") != NULL ||
        strstr(name, "win32u.so") != NULL ||
        strstr(name, "kernelbase") != NULL ||
        strstr(name, "kernel32") != NULL ||
        strstr(name, "winmm") != NULL) {
        return 1;
    }
    return 0;
}

static int patch_got_slot(void **slot, void *replacement) {
    if (!slot) {
        return 0;
    }
    if (__atomic_load_n(slot, __ATOMIC_RELAXED) == replacement) {
        return 0;
    }
    uintptr_t ps = (uintptr_t)g_page_size;
    uintptr_t page = (uintptr_t)slot & ~(ps - 1u);

    if (mprotect((void *)page, (size_t)ps, PROT_READ | PROT_WRITE) != 0) {
        return 0;
    }
    __atomic_store_n(slot, replacement, __ATOMIC_RELEASE);
    return 1;
}

static void *lookup_hook_for_symbol(const char *sym_name) {
    if (!sym_name || !sym_name[0]) {
        return NULL;
    }
    if (strcmp(sym_name, "clock_gettime") == 0) {
        return (void *)hook_clock_gettime;
    }
    if (strcmp(sym_name, "gettimeofday") == 0) {
        return (void *)hook_gettimeofday;
    }
    if (strcmp(sym_name, "time") == 0) {
        return (void *)hook_time;
    }
    return NULL;
}

static void process_rela_table(
    const ElfW(Rela) *rela,
    size_t rela_size,
    const ElfW(Sym) *dynsym,
    const char *dynstr,
    ElfW(Addr) load_base,
    int is_wine
) {
    if (!rela || !dynsym || !dynstr || rela_size == 0) {
        return;
    }
    size_t count = rela_size / sizeof(ElfW(Rela));
    for (size_t i = 0; i < count; i++) {
        uint32_t r_type = (uint32_t)SH_R_TYPE(rela[i].r_info);
        if (r_type != SH_R_JUMP_SLOT && r_type != SH_R_GLOB_DAT) {
            continue;
        }
        uint32_t sym_idx = (uint32_t)SH_R_SYM(rela[i].r_info);
        void *replacement = lookup_hook_for_symbol(dynstr + dynsym[sym_idx].st_name);
        if (!replacement) {
            continue;
        }
        void **got_slot = (void **)(load_base + rela[i].r_offset);
        if (patch_got_slot(got_slot, replacement)) {
            g_hooks_linux++;
            if (is_wine) {
                g_hooks_wine++;
            }
        }
    }
}

static void process_rel_table(
    const ElfW(Rel) *rel,
    size_t rel_size,
    const ElfW(Sym) *dynsym,
    const char *dynstr,
    ElfW(Addr) load_base,
    int is_wine
) {
    if (!rel || !dynsym || !dynstr || rel_size == 0) {
        return;
    }
    size_t count = rel_size / sizeof(ElfW(Rel));
    for (size_t i = 0; i < count; i++) {
        uint32_t r_type = (uint32_t)SH_R_TYPE(rel[i].r_info);
        if (r_type != SH_R_JUMP_SLOT && r_type != SH_R_GLOB_DAT) {
            continue;
        }
        uint32_t sym_idx = (uint32_t)SH_R_SYM(rel[i].r_info);
        void *replacement = lookup_hook_for_symbol(dynstr + dynsym[sym_idx].st_name);
        if (!replacement) {
            continue;
        }
        void **got_slot = (void **)(load_base + rel[i].r_offset);
        if (patch_got_slot(got_slot, replacement)) {
            g_hooks_linux++;
            if (is_wine) {
                g_hooks_wine++;
            }
        }
    }
}

static int iter_phdr_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    (void)data;

    if (info->dlpi_addr == g_self_base && g_self_base != 0) {
        return 0;
    }

    int wine_mod = is_wine_module(info->dlpi_name);
    if (wine_mod) {
        g_is_wine = 1;
    }

    if (should_skip_module(info->dlpi_name)) {
        return 0;
    }

    const ElfW(Dyn) *dyn = NULL;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn = (const ElfW(Dyn) *)(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
            break;
        }
    }
    if (!dyn) {
        return 0;
    }

    const ElfW(Sym)  *dynsym   = NULL;
    const char       *dynstr   = NULL;
    uintptr_t         jmprel   = 0;
    size_t            jmprelsz = 0;
    ElfW(Sword)       pltrel   = 0;
    const ElfW(Rela) *rela     = NULL;
    size_t            relasz   = 0;
    const ElfW(Rel)  *rel      = NULL;
    size_t            relsz    = 0;

    for (const ElfW(Dyn) *d = dyn; d->d_tag != DT_NULL; d++) {
        switch (d->d_tag) {
            case DT_SYMTAB:
                dynsym = (const ElfW(Sym) *)d->d_un.d_ptr;
                break;
            case DT_STRTAB:
                dynstr = (const char *)d->d_un.d_ptr;
                break;
            case DT_JMPREL:
                jmprel = (uintptr_t)d->d_un.d_ptr;
                break;
            case DT_PLTRELSZ:
                jmprelsz = (size_t)d->d_un.d_val;
                break;
            case DT_PLTREL:
                pltrel = (ElfW(Sword))d->d_un.d_val;
                break;
            case DT_RELA:
                rela = (const ElfW(Rela) *)d->d_un.d_ptr;
                break;
            case DT_RELASZ:
                relasz = (size_t)d->d_un.d_val;
                break;
            case DT_REL:
                rel = (const ElfW(Rel) *)d->d_un.d_ptr;
                break;
            case DT_RELSZ:
                relsz = (size_t)d->d_un.d_val;
                break;
            default:
                break;
        }
    }

    if (!dynsym || !dynstr) {
        return 0;
    }

    /* Fix relative addresses on older loaders where dynamic pointers are offsets */
    if ((uintptr_t)dynsym < info->dlpi_addr) {
        dynsym = (const ElfW(Sym) *)(info->dlpi_addr + (uintptr_t)dynsym);
    }
    if ((uintptr_t)dynstr < info->dlpi_addr) {
        dynstr = (const char *)(info->dlpi_addr + (uintptr_t)dynstr);
    }
    if (jmprel && jmprel < info->dlpi_addr) {
        jmprel = info->dlpi_addr + jmprel;
    }
    if (rela && (uintptr_t)rela < info->dlpi_addr) {
        rela = (const ElfW(Rela) *)(info->dlpi_addr + (uintptr_t)rela);
    }
    if (rel && (uintptr_t)rel < info->dlpi_addr) {
        rel = (const ElfW(Rel) *)(info->dlpi_addr + (uintptr_t)rel);
    }

    if (jmprel && jmprelsz > 0) {
        if (pltrel == DT_REL) {
            process_rel_table((const ElfW(Rel) *)jmprel, jmprelsz, dynsym, dynstr, info->dlpi_addr, wine_mod);
        } else if (pltrel == DT_RELA) {
            process_rela_table((const ElfW(Rela) *)jmprel, jmprelsz, dynsym, dynstr, info->dlpi_addr, wine_mod);
        } else {
#if defined(__i386__)
            process_rel_table((const ElfW(Rel) *)jmprel, jmprelsz, dynsym, dynstr, info->dlpi_addr, wine_mod);
#else
            process_rela_table((const ElfW(Rela) *)jmprel, jmprelsz, dynsym, dynstr, info->dlpi_addr, wine_mod);
#endif
        }
    }

    process_rela_table(rela, relasz, dynsym, dynstr, info->dlpi_addr, wine_mod);
    process_rel_table(rel, relsz, dynsym, dynstr, info->dlpi_addr, wine_mod);
    return 0;
}

static void init_shared_state(void) {
    char path[128];
    snprintf(path, sizeof(path), "/tmp/decky_speedhack_%d.shm", (int)getpid());

    int fd = open(path, O_RDWR | O_CREAT, 0666);
    if (fd < 0) {
        return;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(SpeedhackState)) {
        if (ftruncate(fd, (off_t)sizeof(SpeedhackState)) != 0) {
            close(fd);
            return;
        }
    }

    void *ptr = mmap(NULL, sizeof(SpeedhackState), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (ptr == MAP_FAILED) {
        return;
    }

    SpeedhackState *s = (SpeedhackState *)ptr;
    if (__atomic_load_n(&s->magic, __ATOMIC_RELAXED) != SH_MAGIC ||
        __atomic_load_n(&s->version, __ATOMIC_RELAXED) != SH_VERSION) {
        memset(s, 0, sizeof(SpeedhackState));
        __atomic_store_n(&s->magic, SH_MAGIC, __ATOMIC_RELAXED);
        __atomic_store_n(&s->version, SH_VERSION, __ATOMIC_RELAXED);
        __atomic_store_n(&s->enabled, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&s->mult_fp, SH_SCALE_ONE, __ATOMIC_RELAXED);
    }

    __atomic_store_n(&g_state, s, __ATOMIC_RELEASE);
}

__attribute__((visibility("default")))
void decky_speedhack_rescan(void) {
    dl_iterate_phdr(iter_phdr_cb, NULL);
    SpeedhackState *s = __atomic_load_n(&g_state, __ATOMIC_ACQUIRE);
    if (s) {
        __atomic_store_n(&s->hooks_linux, g_hooks_linux, __ATOMIC_RELAXED);
        __atomic_store_n(&s->hooks_wine, g_hooks_wine, __ATOMIC_RELAXED);
        uint32_t flags = __atomic_load_n(&s->flags, __ATOMIC_RELAXED);
        if (g_is_wine) {
            flags |= SH_FLAG_IS_WINE;
        }
#if defined(__i386__)
        flags |= SH_FLAG_IS_32BIT;
#endif
        __atomic_store_n(&s->flags, flags, __ATOMIC_RELAXED);
    }
}

__attribute__((constructor))
static void speedhack_init(void) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps > 0) {
        g_page_size = ps;
    }

    Dl_info dli;
    if (dladdr((void *)speedhack_init, &dli) && dli.dli_fbase) {
        g_self_base = (uintptr_t)dli.dli_fbase;
    }

    g_real_clock_gettime = (clock_gettime_fn)dlsym(RTLD_NEXT, "clock_gettime");
    g_real_gettimeofday  = (gettimeofday_fn)dlsym(RTLD_NEXT, "gettimeofday");
    g_real_time          = (time_fn)dlsym(RTLD_NEXT, "time");

    /* Fallback to libc directly if RTLD_NEXT didn't resolve */
    if (!g_real_clock_gettime || !g_real_gettimeofday || !g_real_time) {
        void *libc = dlopen("libc.so.6", RTLD_LAZY | RTLD_NOLOAD);
        if (libc) {
            if (!g_real_clock_gettime) g_real_clock_gettime = (clock_gettime_fn)dlsym(libc, "clock_gettime");
            if (!g_real_gettimeofday)  g_real_gettimeofday  = (gettimeofday_fn)dlsym(libc, "gettimeofday");
            if (!g_real_time)          g_real_time          = (time_fn)dlsym(libc, "time");
        }
    }

    init_shared_state();
    decky_speedhack_rescan();

    SpeedhackState *s = __atomic_load_n(&g_state, __ATOMIC_ACQUIRE);
    if (s) {
        __atomic_store_n(&s->active, 1u, __ATOMIC_RELEASE);
    }
}
