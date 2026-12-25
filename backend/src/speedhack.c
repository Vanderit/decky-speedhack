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
#define PE_CALL        __attribute__((ms_abi))
#define PE_EXPECTED_MACHINE   0x8664u /* IMAGE_FILE_MACHINE_AMD64 */
#define PE_EXPECTED_OPT_MAGIC 0x020Bu /* PE32+ */
#else
#define SH_R_JUMP_SLOT R_386_JMP_SLOT
#define SH_R_GLOB_DAT  R_386_GLOB_DAT
#define SH_R_SYM(i)    ELF32_R_SYM(i)
#define SH_R_TYPE(i)   ELF32_R_TYPE(i)
#define PE_CALL        __attribute__((stdcall, force_align_arg_pointer))
#define PE_EXPECTED_MACHINE   0x014Cu /* IMAGE_FILE_MACHINE_I386 */
#define PE_EXPECTED_OPT_MAGIC 0x010Bu /* PE32 */
#endif

typedef int (*clock_gettime_fn)(clockid_t clk_id, struct timespec *tp);
typedef int (*gettimeofday_fn)(struct timeval *tv, void *tz);
typedef time_t (*time_fn)(time_t *tloc);

#if defined(__i386__)
typedef struct {
    int64_t tv_sec;
    int64_t tv_nsec;
} sh_timespec64;
_Static_assert(sizeof(sh_timespec64) == 16, "sh_timespec64 must be 16 bytes");
typedef int (*clock_gettime64_fn)(clockid_t clk_id, sh_timespec64 *tp);
#endif

/* Windows PE API function pointer types (matching Windows ABI) */
typedef int      (PE_CALL *pe_qpc_fn)(int64_t *counter);
typedef uint32_t (PE_CALL *pe_gtc_fn)(void);
typedef uint64_t (PE_CALL *pe_gtc64_fn)(void);
typedef uint32_t (PE_CALL *pe_tgt_fn)(void);

/*
 * Cache-line aligned TimeAnchor using a 32-bit-atomic Seqlock.
 * Splitting 64-bit timestamps into lo/hi uint32_t pairs avoids 64-bit atomic
 * intrinsics (no libatomic dependency on i386) while staying C11 data-race free.
 */
typedef struct __attribute__((aligned(64))) {
    volatile unsigned char write_lock;
    uint8_t  initialized;
    uint8_t  ever_scaled;
    uint8_t  pad;
    uint32_t seq;
    uint32_t last_mult_fp;
    uint32_t base_real_lo;
    uint32_t base_real_hi;
    uint32_t base_scaled_lo;
    uint32_t base_scaled_hi;
} TimeAnchor;

#define MAX_CLOCK_SLOTS   16
#define SH_SKEW_CLAMP_NS  1000000000ULL /* 1s tolerance for ns clocks */
#define SH_SKEW_CLAMP_QPC 10000000ULL   /* ~1s tolerance at 10 MHz QPC */
#define SH_SKEW_CLAMP_MS  1000ULL       /* 1s tolerance for ms clocks */

static clock_gettime_fn   g_real_clock_gettime   = NULL;
#if defined(__i386__)
static clock_gettime64_fn g_real_clock_gettime64 = NULL;
#endif
static gettimeofday_fn    g_real_gettimeofday    = NULL;
static time_fn            g_real_time            = NULL;

static pe_qpc_fn          g_real_pe_qpc          = NULL;
static pe_gtc_fn          g_real_pe_gtc          = NULL;
static pe_gtc64_fn        g_real_pe_gtc64        = NULL;
static pe_tgt_fn          g_real_pe_tgt          = NULL;

static SpeedhackState    *g_state                = NULL;
static uintptr_t          g_self_base            = 0;
static long               g_page_size            = 4096;
static uint32_t           g_hooks_linux          = 0;
static uint32_t           g_hooks_wine           = 0;
static uint32_t           g_hooks_pe             = 0;
static uint32_t           g_is_wine              = 0;
static int                g_skip_wine_elf        = 0;

/* Single TLS slot combines recursion guard and batched call counter */
static _Thread_local struct {
    int      in_hook;
    uint32_t calls;
} g_tls = { 0, 0 };

static TimeAnchor g_clock_anchors[MAX_CLOCK_SLOTS];
static TimeAnchor g_gtod_anchor;
static TimeAnchor g_time_anchor;

static TimeAnchor g_pe_qpc_anchor;
static TimeAnchor g_pe_gtc_anchor;
static TimeAnchor g_pe_gtc64_anchor;
static TimeAnchor g_pe_tgt_anchor;

static inline void anchor_lock(TimeAnchor *a) {
    while (__atomic_test_and_set(&a->write_lock, __ATOMIC_ACQUIRE)) {
        __asm__ volatile("pause" ::: "memory");
    }
}

static inline void anchor_unlock(TimeAnchor *a) {
    __atomic_clear(&a->write_lock, __ATOMIC_RELEASE);
}

static inline uint64_t load_u64_pair(const uint32_t *lo_p, const uint32_t *hi_p) {
    uint32_t lo = __atomic_load_n(lo_p, __ATOMIC_RELAXED);
    uint32_t hi = __atomic_load_n(hi_p, __ATOMIC_RELAXED);
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static inline void store_u64_pair(uint32_t *lo_p, uint32_t *hi_p, uint64_t v) {
    __atomic_store_n(lo_p, (uint32_t)(v & 0xFFFFFFFFULL), __ATOMIC_RELAXED);
    __atomic_store_n(hi_p, (uint32_t)(v >> 32), __ATOMIC_RELAXED);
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

/* Pure integer power-of-two fixed-point scaling (>> 16, zero division, zero FPU/SSE) */
static inline uint64_t mul_scale_u64(uint64_t delta, uint32_t mult_fp) {
    if (mult_fp == SH_SCALE_ONE) {
        return delta;
    }
#if defined(__SIZEOF_INT128__)
    return (uint64_t)(((__uint128_t)delta * (uint64_t)mult_fp) >> SH_SCALE_SHIFT);
#else
    uint64_t hi = delta >> SH_SCALE_SHIFT;
    uint64_t lo = delta & ((1ULL << SH_SCALE_SHIFT) - 1ULL);
    return hi * (uint64_t)mult_fp + ((lo * (uint64_t)mult_fp) >> SH_SCALE_SHIFT);
#endif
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

static uint64_t scale_u64(TimeAnchor *anchor, uint64_t real_val, uint32_t mult_fp, uint64_t skew_clamp) {
    /* Ultra-fast lock-free bypass until speedhack is first activated on this clock */
    if (!__atomic_load_n(&anchor->ever_scaled, __ATOMIC_RELAXED) && mult_fp == SH_SCALE_ONE) {
        return real_val;
    }

    /* Lock-free Seqlock reader fast path (zero atomic writes in steady state) */
    for (;;) {
        uint32_t s1 = __atomic_load_n(&anchor->seq, __ATOMIC_ACQUIRE);
        if (s1 & 1u) {
            __asm__ volatile("pause" ::: "memory");
            continue;
        }

        uint8_t  init = __atomic_load_n(&anchor->initialized, __ATOMIC_RELAXED);
        uint32_t lm   = __atomic_load_n(&anchor->last_mult_fp, __ATOMIC_RELAXED);
        uint64_t br   = load_u64_pair(&anchor->base_real_lo, &anchor->base_real_hi);
        uint64_t bs   = load_u64_pair(&anchor->base_scaled_lo, &anchor->base_scaled_hi);

        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t s2 = __atomic_load_n(&anchor->seq, __ATOMIC_RELAXED);
        if (s1 != s2) {
            continue;
        }

        if (init && mult_fp == lm) {
            if (real_val >= br) {
                return bs + mul_scale_u64(real_val - br, lm);
            }
            if (br - real_val < skew_clamp) {
                /* Small cross-thread skew: clamp monotonically without mutating anchor */
                return bs;
            }
        }
        break;
    }

    /* Writer slow path: initialize, change multiplier, or handle large backwards step */
    anchor_lock(anchor);

    uint8_t  init = __atomic_load_n(&anchor->initialized, __ATOMIC_RELAXED);
    uint32_t lm   = __atomic_load_n(&anchor->last_mult_fp, __ATOMIC_RELAXED);
    uint64_t br   = load_u64_pair(&anchor->base_real_lo, &anchor->base_real_hi);
    uint64_t bs   = load_u64_pair(&anchor->base_scaled_lo, &anchor->base_scaled_hi);

    if (init && mult_fp == lm) {
        if (real_val >= br) {
            uint64_t out = bs + mul_scale_u64(real_val - br, lm);
            anchor_unlock(anchor);
            return out;
        }
        if (br - real_val < skew_clamp) {
            anchor_unlock(anchor);
            return bs;
        }
    }

    uint32_t s = __atomic_load_n(&anchor->seq, __ATOMIC_RELAXED);
    __atomic_store_n(&anchor->seq, s + 1u, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_RELEASE);

    uint64_t new_br;
    uint64_t new_bs;
    if (!init) {
        new_br = real_val;
        new_bs = real_val;
    } else if (real_val < br) {
        if (br - real_val < skew_clamp) {
            new_br = br;
            new_bs = bs;
        } else {
            /* External backwards jump / wraparound: re-anchor monotonically */
            new_br = real_val;
            new_bs = bs;
        }
    } else {
        new_bs = bs + mul_scale_u64(real_val - br, lm);
        new_br = real_val;
    }

    if (mult_fp != SH_SCALE_ONE) {
        __atomic_store_n(&anchor->ever_scaled, 1u, __ATOMIC_RELAXED);
    }
    store_u64_pair(&anchor->base_real_lo, &anchor->base_real_hi, new_br);
    store_u64_pair(&anchor->base_scaled_lo, &anchor->base_scaled_hi, new_bs);
    __atomic_store_n(&anchor->last_mult_fp, mult_fp, __ATOMIC_RELAXED);
    __atomic_store_n(&anchor->initialized, 1u, __ATOMIC_RELAXED);

    __atomic_store_n(&anchor->seq, s + 2u, __ATOMIC_RELEASE);
    anchor_unlock(anchor);
    return new_bs;
}

static inline void bump_heartbeat(void) {
    uint32_t c = ++g_tls.calls;
    if ((c & 0xFFFu) == 0u) {
        SpeedhackState *st = __atomic_load_n(&g_state, __ATOMIC_ACQUIRE);
        if (st) {
            __atomic_add_fetch(&st->heartbeat, 4096u, __ATOMIC_RELAXED);
        }
    }
}

/* --- Linux ELF hooked functions --- */

static int hook_clock_gettime(clockid_t clk_id, struct timespec *tp) {
    if (!tp || g_tls.in_hook) {
        return raw_clock_gettime(clk_id, tp);
    }
    g_tls.in_hook = 1;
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
                uint64_t scaled_ns = scale_u64(&g_clock_anchors[slot], real_ns, mult_fp, SH_SKEW_CLAMP_NS);
                ns_to_ts(scaled_ns, tp);
                bump_heartbeat();
            }
        }
    }
    g_tls.in_hook = 0;
    return rc;
}

#if defined(__i386__)
static int hook_clock_gettime64(clockid_t clk_id, sh_timespec64 *tp) {
    if (!g_real_clock_gettime64) {
        errno = ENOSYS;
        return -1;
    }
    if (!tp || g_tls.in_hook) {
        return g_real_clock_gettime64(clk_id, tp);
    }
    g_tls.in_hook = 1;
    int rc = g_real_clock_gettime64(clk_id, tp);
    if (rc == 0 && tp->tv_sec >= 0 && tp->tv_nsec >= 0 && tp->tv_nsec < 1000000000LL) {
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
                uint64_t real_ns = (uint64_t)tp->tv_sec * 1000000000ULL + (uint64_t)tp->tv_nsec;
                uint64_t scaled_ns = scale_u64(&g_clock_anchors[slot], real_ns, mult_fp, SH_SKEW_CLAMP_NS);
                tp->tv_sec  = (int64_t)(scaled_ns / 1000000000ULL);
                tp->tv_nsec = (int64_t)(scaled_ns % 1000000000ULL);
                bump_heartbeat();
            }
        }
    }
    g_tls.in_hook = 0;
    return rc;
}
#endif

static int hook_gettimeofday(struct timeval *tv, void *tz) {
    if (!g_real_gettimeofday) {
        return -1;
    }
    if (!tv || g_tls.in_hook) {
        return g_real_gettimeofday(tv, tz);
    }
    g_tls.in_hook = 1;
    int rc = g_real_gettimeofday(tv, tz);
    if (rc == 0 && tv->tv_sec >= 0 && tv->tv_usec >= 0 && tv->tv_usec < 1000000L) {
        uint32_t mult_fp = get_effective_mult_fp(1);
        uint64_t real_ns = (uint64_t)tv->tv_sec * 1000000000ULL + (uint64_t)tv->tv_usec * 1000ULL;
        uint64_t scaled_ns = scale_u64(&g_gtod_anchor, real_ns, mult_fp, SH_SKEW_CLAMP_NS);
        tv->tv_sec  = (time_t)(scaled_ns / 1000000000ULL);
        tv->tv_usec = (suseconds_t)((scaled_ns % 1000000000ULL) / 1000ULL);
        bump_heartbeat();
    }
    g_tls.in_hook = 0;
    return rc;
}

static time_t hook_time(time_t *tloc) {
    if (!g_real_time) {
        return (time_t)-1;
    }
    if (g_tls.in_hook) {
        return g_real_time(tloc);
    }
    g_tls.in_hook = 1;
    time_t real_t = g_real_time(NULL);
    time_t out_t = real_t;
    if (real_t >= 0) {
        uint32_t mult_fp = get_effective_mult_fp(1);
        uint64_t real_ns = (uint64_t)real_t * 1000000000ULL;
        uint64_t scaled_ns = scale_u64(&g_time_anchor, real_ns, mult_fp, SH_SKEW_CLAMP_NS);
        out_t = (time_t)(scaled_ns / 1000000000ULL);
        if (tloc) {
            *tloc = out_t;
        }
        bump_heartbeat();
    } else if (tloc) {
        *tloc = real_t;
    }
    g_tls.in_hook = 0;
    return out_t;
}

/* --- Windows PE (Proton/Wine) hooked functions --- */

static int PE_CALL hook_pe_qpc(int64_t *counter) {
    pe_qpc_fn real_fn = __atomic_load_n(&g_real_pe_qpc, __ATOMIC_ACQUIRE);
    if (!real_fn) {
        return 0;
    }
    if (!counter || g_tls.in_hook) {
        return real_fn(counter);
    }
    g_tls.in_hook = 1;
    int ok = real_fn(counter);
    if (ok && *counter >= 0) {
        uint32_t mult_fp = get_effective_mult_fp(0);
        uint64_t scaled = scale_u64(&g_pe_qpc_anchor, (uint64_t)*counter, mult_fp, SH_SKEW_CLAMP_QPC);
        *counter = (int64_t)scaled;
        bump_heartbeat();
    }
    g_tls.in_hook = 0;
    return ok;
}

static uint32_t PE_CALL hook_pe_gtc(void) {
    pe_gtc_fn real_fn = __atomic_load_n(&g_real_pe_gtc, __ATOMIC_ACQUIRE);
    if (!real_fn) {
        return 0u;
    }
    if (g_tls.in_hook) {
        return real_fn();
    }
    g_tls.in_hook = 1;
    uint32_t raw = real_fn();
    uint32_t mult_fp = get_effective_mult_fp(0);
    uint64_t scaled = scale_u64(&g_pe_gtc_anchor, (uint64_t)raw, mult_fp, SH_SKEW_CLAMP_MS);
    bump_heartbeat();
    g_tls.in_hook = 0;
    return (uint32_t)scaled;
}

static uint64_t PE_CALL hook_pe_gtc64(void) {
    pe_gtc64_fn real_fn = __atomic_load_n(&g_real_pe_gtc64, __ATOMIC_ACQUIRE);
    if (!real_fn) {
        return 0ULL;
    }
    if (g_tls.in_hook) {
        return real_fn();
    }
    g_tls.in_hook = 1;
    uint64_t raw = real_fn();
    uint32_t mult_fp = get_effective_mult_fp(0);
    uint64_t scaled = scale_u64(&g_pe_gtc64_anchor, raw, mult_fp, SH_SKEW_CLAMP_MS);
    bump_heartbeat();
    g_tls.in_hook = 0;
    return scaled;
}

static uint32_t PE_CALL hook_pe_tgt(void) {
    pe_tgt_fn real_fn = __atomic_load_n(&g_real_pe_tgt, __ATOMIC_ACQUIRE);
    if (!real_fn) {
        return 0u;
    }
    if (g_tls.in_hook) {
        return real_fn();
    }
    g_tls.in_hook = 1;
    uint32_t raw = real_fn();
    uint32_t mult_fp = get_effective_mult_fp(0);
    uint64_t scaled = scale_u64(&g_pe_tgt_anchor, (uint64_t)raw, mult_fp, SH_SKEW_CLAMP_MS);
    bump_heartbeat();
    g_tls.in_hook = 0;
    return (uint32_t)scaled;
}

/* --- ASCII case-insensitive helpers (locale-independent) --- */

static inline char ascii_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static int str_eq_ci(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (ascii_lower(*a) != ascii_lower(*b)) return 0;
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static int str_starts_with_ci(const char *s, const char *prefix) {
    if (!s || !prefix) return 0;
    while (*prefix) {
        if (ascii_lower(*s) != ascii_lower(*prefix)) return 0;
        s++;
        prefix++;
    }
    return 1;
}

static int str_ends_with_ci(const char *s, const char *suffix) {
    if (!s || !suffix) return 0;
    size_t slen = strlen(s);
    size_t xlen = strlen(suffix);
    if (slen < xlen) return 0;
    return str_eq_ci(s + slen - xlen, suffix);
}

static int str_contains_ci(const char *s, const char *needle) {
    if (!s || !needle || !needle[0]) return 0;
    size_t nlen = strlen(needle);
    for (; *s; s++) {
        size_t i = 0;
        while (i < nlen && s[i] && ascii_lower(s[i]) == ascii_lower(needle[i])) {
            i++;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

static const char *path_basename(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? (slash + 1) : path;
}

/* --- Shared memory slot patching --- */

static int patch_slot_with_prot(void **slot, void *replacement, int cur_prot) {
    if (!slot) {
        return 0;
    }
    if (__atomic_load_n(slot, __ATOMIC_RELAXED) == replacement) {
        return 0;
    }
    if (cur_prot >= 0 && (cur_prot & PROT_WRITE)) {
        __atomic_store_n(slot, replacement, __ATOMIC_RELEASE);
        return 1;
    }

    uintptr_t ps = (uintptr_t)g_page_size;
    uintptr_t page = (uintptr_t)slot & ~(ps - 1u);
    uintptr_t off = (uintptr_t)slot & (ps - 1u);
    size_t span = (off + sizeof(void *) > ps) ? (size_t)(2u * ps) : (size_t)ps;
    int target_prot = (cur_prot >= 0) ? (cur_prot | PROT_READ | PROT_WRITE) : (PROT_READ | PROT_WRITE);

    if (mprotect((void *)page, span, target_prot) != 0) {
        return 0;
    }
    __atomic_store_n(slot, replacement, __ATOMIC_RELEASE);
    return 1;
}

static int patch_got_slot(void **slot, void *replacement) {
    return patch_slot_with_prot(slot, replacement, -1);
}

/* --- Safe PE IAT patching (Proton / Wine) --- */

typedef struct {
    uintptr_t start;
    uintptr_t end;
    int       prot;
} ProcMapRange;

#define INIT_MAP_RANGES     1024u
#define MAX_MAP_RANGES      131072u
#define INIT_PE_CANDIDATES  256u
#define MAX_PE_CANDIDATES   2048u
#define MAX_PE_DESCRIPTORS  512u
#define MAX_PE_THUNKS       4096u

static int get_mem_prot(const ProcMapRange *ranges, size_t n, uintptr_t addr) {
    if (addr == 0) return -1;
    for (size_t i = 0; i < n; i++) {
        if (addr >= ranges[i].start && addr < ranges[i].end) {
            return ranges[i].prot;
        }
    }
    return -1;
}

static int is_mem_executable(const ProcMapRange *ranges, size_t n, uintptr_t addr) {
    int prot = get_mem_prot(ranges, n, addr);
    return (prot >= 0 && (prot & PROT_EXEC)) ? 1 : 0;
}

static int has_exec_in_range(const ProcMapRange *ranges, size_t n, uintptr_t start, uintptr_t end) {
    if (start >= end) return 0;
    for (size_t i = 0; i < n; i++) {
        if ((ranges[i].prot & PROT_EXEC) &&
            ranges[i].end > start &&
            ranges[i].start < end) {
            return 1;
        }
    }
    return 0;
}

static int is_mem_readable(const ProcMapRange *ranges, size_t n, uintptr_t addr, size_t len) {
    if (addr == 0 || len == 0) return 0;
    uintptr_t end_addr = addr + len;
    if (end_addr < addr) return 0;

    uintptr_t cur = addr;
    while (cur < end_addr) {
        int advanced = 0;
        for (size_t i = 0; i < n; i++) {
            if (cur >= ranges[i].start && cur < ranges[i].end) {
                if (!(ranges[i].prot & PROT_READ)) {
                    return 0;
                }
                cur = ranges[i].end;
                advanced = 1;
                break;
            }
        }
        if (!advanced) {
            return 0;
        }
    }
    return 1;
}

static int is_mem_cstr_readable(const ProcMapRange *ranges, size_t n, uintptr_t addr, size_t max_len) {
    if (addr == 0 || max_len == 0) return 0;
    uintptr_t cur = addr;
    size_t remaining = max_len;

    while (remaining > 0) {
        int found = 0;
        for (size_t i = 0; i < n; i++) {
            if (cur >= ranges[i].start && cur < ranges[i].end) {
                if (!(ranges[i].prot & PROT_READ)) {
                    return 0;
                }
                size_t avail = ranges[i].end - cur;
                size_t lim = (avail < remaining) ? avail : remaining;
                if (memchr((const char *)cur, '\0', lim) != NULL) {
                    return 1;
                }
                if (ranges[i].end < cur) {
                    return 0;
                }
                cur = ranges[i].end;
                remaining -= lim;
                found = 1;
                break;
            }
        }
        if (!found) {
            return 0;
        }
    }
    return 0;
}

static int is_steam_proton_dir(const char *path) {
    static const char prefix[] = "/steamapps/common/proton";
    const size_t plen = sizeof(prefix) - 1;
    for (const char *s = path; *s; s++) {
        size_t i = 0;
        while (i < plen && s[i] && ascii_lower(s[i]) == prefix[i]) {
            i++;
        }
        if (i == plen) {
            const char *after = s + plen;
            if (*after == '/' || *after == '-') return 1;
            if (*after == ' ') {
                if ((after[1] >= '0' && after[1] <= '9') || after[1] == '-') return 1;
                if (str_starts_with_ci(after + 1, "experimental") ||
                    str_starts_with_ci(after + 1, "hotfix")) {
                    return 1;
                }
            }
        }
    }
    return 0;
}

static int is_wine_system_pe(const char *path) {
    if (!path || !path[0]) return 1;
    if (str_contains_ci(path, "/system32/") ||
        str_contains_ci(path, "/syswow64/") ||
        str_contains_ci(path, "/fakedlls/") ||
        str_contains_ci(path, "/windows/") ||
        str_contains_ci(path, "/wine/") ||
        str_contains_ci(path, "/compatibilitytools.d/") ||
        str_contains_ci(path, "/proton-") ||
        str_contains_ci(path, "/proton experimental") ||
        is_steam_proton_dir(path)) {
        return 1;
    }
    const char *base = path_basename(path);
    static const char *const sys_dlls[] = {
        "ntdll.dll", "kernel32.dll", "kernelbase.dll", "winmm.dll",
        "user32.dll", "gdi32.dll", "advapi32.dll", "ucrtbase.dll",
        "msvcrt.dll", "rpcrt4.dll", "sechost.dll", "ole32.dll",
        "oleaut32.dll", "combase.dll", "ws2_32.dll", "win32u.dll",
        "dxgi.dll", "steamclient.dll", "steamclient64.dll",
        "steam_api.dll", "steam_api64.dll",
        "eosovh-win64-shipping.dll", "eosovh-win32-shipping.dll",
        "crashhandler.dll", "crashhandler64.dll",
        "gameoverlayrenderer.dll", "gameoverlayrenderer64.dll",
    };
    for (size_t i = 0; i < sizeof(sys_dlls) / sizeof(sys_dlls[0]); i++) {
        if (str_eq_ci(base, sys_dlls[i])) return 1;
    }
    if (str_starts_with_ci(base, "d3d") ||
        str_starts_with_ci(base, "vulkan") ||
        str_starts_with_ci(base, "api-ms-win-")) {
        return 1;
    }
    return 0;
}

static int is_target_pe_dll(const char *dll_name) {
    return str_eq_ci(dll_name, "kernel32.dll") ||
           str_eq_ci(dll_name, "kernelbase.dll") ||
           str_eq_ci(dll_name, "winmm.dll") ||
           str_eq_ci(dll_name, "ntdll.dll") ||
           str_starts_with_ci(dll_name, "api-ms-win-core-profile-") ||
           str_starts_with_ci(dll_name, "api-ms-win-core-sysinfo-");
}

static int patch_pe_iat_slot(const char *fn_name, void **iat_slot,
                             const ProcMapRange *ranges, size_t n_ranges) {
    void *hook_fn = NULL;
    enum { PE_FN_NONE = 0, PE_FN_QPC, PE_FN_GTC, PE_FN_GTC64, PE_FN_TGT } kind = PE_FN_NONE;

    if (strcmp(fn_name, "QueryPerformanceCounter") == 0) {
        hook_fn = (void *)hook_pe_qpc;
        kind = PE_FN_QPC;
    } else if (strcmp(fn_name, "GetTickCount") == 0) {
        hook_fn = (void *)hook_pe_gtc;
        kind = PE_FN_GTC;
    } else if (strcmp(fn_name, "GetTickCount64") == 0) {
        hook_fn = (void *)hook_pe_gtc64;
        kind = PE_FN_GTC64;
    } else if (strcmp(fn_name, "timeGetTime") == 0) {
        hook_fn = (void *)hook_pe_tgt;
        kind = PE_FN_TGT;
    } else {
        return 0;
    }

    void *cur = __atomic_load_n(iat_slot, __ATOMIC_RELAXED);
    if (!cur || cur == hook_fn) return 0;

    /* Reject unresolved RVAs (e.g., LOAD_LIBRARY_AS_IMAGE_RESOURCE) before caching target fn */
    if (!is_mem_executable(ranges, n_ranges, (uintptr_t)cur)) {
        return 0;
    }

    switch (kind) {
        case PE_FN_QPC:
            if (!__atomic_load_n(&g_real_pe_qpc, __ATOMIC_RELAXED)) {
                __atomic_store_n(&g_real_pe_qpc, (pe_qpc_fn)cur, __ATOMIC_RELEASE);
            }
            break;
        case PE_FN_GTC:
            if (!__atomic_load_n(&g_real_pe_gtc, __ATOMIC_RELAXED)) {
                __atomic_store_n(&g_real_pe_gtc, (pe_gtc_fn)cur, __ATOMIC_RELEASE);
            }
            break;
        case PE_FN_GTC64:
            if (!__atomic_load_n(&g_real_pe_gtc64, __ATOMIC_RELAXED)) {
                __atomic_store_n(&g_real_pe_gtc64, (pe_gtc64_fn)cur, __ATOMIC_RELEASE);
            }
            break;
        case PE_FN_TGT:
            if (!__atomic_load_n(&g_real_pe_tgt, __ATOMIC_RELAXED)) {
                __atomic_store_n(&g_real_pe_tgt, (pe_tgt_fn)cur, __ATOMIC_RELEASE);
            }
            break;
        default:
            return 0;
    }

    int slot_prot = get_mem_prot(ranges, n_ranges, (uintptr_t)iat_slot);
    return patch_slot_with_prot(iat_slot, hook_fn, slot_prot);
}

static uint32_t patch_pe_image_at(uintptr_t base, const ProcMapRange *ranges, size_t n_ranges) {
    if (!is_mem_readable(ranges, n_ranges, base, 64)) return 0;

    uint16_t e_magic = 0;
    uint32_t e_lfanew = 0;
    memcpy(&e_magic, (const void *)base, sizeof(e_magic));
    memcpy(&e_lfanew, (const void *)(base + 0x3C), sizeof(e_lfanew));
    if (e_magic != 0x5A4Du || e_lfanew < 0x40u || e_lfanew > 0x4000u) {
        return 0;
    }

    if (base + e_lfanew < base) return 0;
    uintptr_t nt = base + e_lfanew;
    if (!is_mem_readable(ranges, n_ranges, nt, 24 + 2)) return 0;

    uint32_t pe_sig = 0;
    uint16_t machine = 0;
    uint16_t opt_size = 0;
    uint16_t opt_magic = 0;
    memcpy(&pe_sig, (const void *)nt, sizeof(pe_sig));
    memcpy(&machine, (const void *)(nt + 4), sizeof(machine));
    memcpy(&opt_size, (const void *)(nt + 20), sizeof(opt_size));
    uintptr_t opt = nt + 24;
    memcpy(&opt_magic, (const void *)opt, sizeof(opt_magic));

    /* Strict bitness match — skips WoW64 PE32 inside 64-bit Wine automatically */
    if (pe_sig != 0x00004550u || machine != PE_EXPECTED_MACHINE || opt_magic != PE_EXPECTED_OPT_MAGIC) {
        return 0;
    }

#if defined(__x86_64__)
    const size_t min_opt_size = 128; /* through DataDirectory[1] (Import) */
    const size_t size_of_image_off = 56;
    const size_t num_rva_off = 108;
    const size_t import_dir_off = 112 + 8; /* DataDirectory[1] */
#else
    const size_t min_opt_size = 112;
    const size_t size_of_image_off = 56;
    const size_t num_rva_off = 92;
    const size_t import_dir_off = 96 + 8;  /* DataDirectory[1] */
#endif
    if (opt_size < min_opt_size || !is_mem_readable(ranges, n_ranges, opt, min_opt_size)) {
        return 0;
    }

    uint32_t size_of_image = 0;
    uint32_t num_rva = 0;
    uint32_t imp_rva = 0;
    uint32_t imp_size = 0;
    memcpy(&size_of_image, (const void *)(opt + size_of_image_off), sizeof(size_of_image));
    memcpy(&num_rva, (const void *)(opt + num_rva_off), sizeof(num_rva));
    memcpy(&imp_rva, (const void *)(opt + import_dir_off), sizeof(imp_rva));
    memcpy(&imp_size, (const void *)(opt + import_dir_off + 4), sizeof(imp_size));

    if (size_of_image < 0x1000u || base + (uintptr_t)size_of_image <= base) {
        return 0;
    }
    if (num_rva <= 1u || imp_rva == 0u || imp_size < 20u) {
        return 0;
    }
    if (imp_rva >= size_of_image || imp_size > size_of_image - imp_rva) {
        return 0;
    }

    /* Skip resource/data-only PE mappings that have no executable pages */
    if (!has_exec_in_range(ranges, n_ranges, base, base + (uintptr_t)size_of_image)) {
        return 0;
    }

    uint32_t patched = 0;
    for (uint32_t d = 0; d < MAX_PE_DESCRIPTORS; d++) {
        if ((uintptr_t)d * 20u > (uintptr_t)size_of_image - imp_rva) break;
        uintptr_t desc_off = (uintptr_t)imp_rva + (uintptr_t)d * 20u;
        if (20u > (uintptr_t)size_of_image - desc_off) break;
        uintptr_t desc = base + desc_off;
        if (!is_mem_readable(ranges, n_ranges, desc, 20u)) break;

        uint32_t orig_first_thunk = 0;
        uint32_t name_rva = 0;
        uint32_t first_thunk = 0;
        memcpy(&orig_first_thunk, (const void *)(desc + 0), 4);
        memcpy(&name_rva, (const void *)(desc + 12), 4);
        memcpy(&first_thunk, (const void *)(desc + 16), 4);

        if (orig_first_thunk == 0u && name_rva == 0u && first_thunk == 0u) {
            break;
        }
        /* Without OriginalFirstThunk (ILT), in-memory FirstThunk holds resolved addresses, not name RVAs */
        if (orig_first_thunk == 0u) {
            continue;
        }
        if (name_rva == 0u || name_rva >= size_of_image ||
            first_thunk == 0u || first_thunk >= size_of_image ||
            orig_first_thunk >= size_of_image) {
            continue;
        }
        if (!is_mem_cstr_readable(ranges, n_ranges, base + name_rva, 128)) {
            continue;
        }
        const char *dll_name = (const char *)(base + name_rva);
        if (!is_target_pe_dll(dll_name)) {
            continue;
        }

        uint32_t ilt_rva = orig_first_thunk;
        for (uint32_t t = 0; t < MAX_PE_THUNKS; t++) {
            uintptr_t step = (uintptr_t)t * sizeof(uintptr_t);
            if (step > (uintptr_t)size_of_image - ilt_rva ||
                step > (uintptr_t)size_of_image - first_thunk) {
                break;
            }
            uintptr_t ilt_off = (uintptr_t)ilt_rva + step;
            uintptr_t iat_off = (uintptr_t)first_thunk + step;
            if (sizeof(uintptr_t) > (uintptr_t)size_of_image - ilt_off ||
                sizeof(uintptr_t) > (uintptr_t)size_of_image - iat_off) {
                break;
            }
            if (!is_mem_readable(ranges, n_ranges, base + ilt_off, sizeof(uintptr_t)) ||
                !is_mem_readable(ranges, n_ranges, base + iat_off, sizeof(uintptr_t))) {
                break;
            }

            uintptr_t entry = 0;
            memcpy(&entry, (const void *)(base + ilt_off), sizeof(entry));
            if (entry == 0u) {
                break;
            }
#if defined(__x86_64__)
            if (entry & (1ULL << 63)) continue; /* import by ordinal */
#else
            if (entry & (1u << 31)) continue;   /* import by ordinal */
#endif
            if (entry >= (uintptr_t)size_of_image || 3u > (uintptr_t)size_of_image - entry) {
                continue;
            }
            uintptr_t name_addr = base + entry + 2u; /* skip 2-byte Hint */
            if (!is_mem_cstr_readable(ranges, n_ranges, name_addr, 128)) {
                continue;
            }
            const char *fn_name = (const char *)name_addr;
            if (patch_pe_iat_slot(fn_name, (void **)(base + iat_off), ranges, n_ranges)) {
                patched++;
            }
        }
    }

    return patched;
}

static void patch_pe_modules(void) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return;

    size_t cap_ranges = INIT_MAP_RANGES;
    size_t cap_cands = INIT_PE_CANDIDATES;
    ProcMapRange *ranges = (ProcMapRange *)malloc(sizeof(ProcMapRange) * cap_ranges);
    uintptr_t *candidates = (uintptr_t *)malloc(sizeof(uintptr_t) * cap_cands);
    if (!ranges || !candidates) {
        free(ranges);
        free(candidates);
        fclose(f);
        return;
    }

    size_t n_ranges = 0;
    size_t n_cands = 0;
    char line[1024];

    while (fgets(line, sizeof(line), f)) {
        unsigned long long start = 0, end = 0, offset = 0;
        char perms[16] = {0};
        char mapped[512] = {0};
        int n = sscanf(line, "%llx-%llx %15s %llx %*s %*s %511[^\n]", &start, &end, perms, &offset, mapped);
        if (n < 4 || end <= start) continue;

        int prot = 0;
        if (perms[0] == 'r') prot |= PROT_READ;
        if (perms[1] == 'w') prot |= PROT_WRITE;
        if (perms[2] == 'x') prot |= PROT_EXEC;

        if (prot != 0) {
            if (n_ranges > 0 &&
                ranges[n_ranges - 1].end == (uintptr_t)start &&
                ranges[n_ranges - 1].prot == prot) {
                ranges[n_ranges - 1].end = (uintptr_t)end;
            } else {
                if (n_ranges == cap_ranges && cap_ranges < MAX_MAP_RANGES) {
                    size_t next_cap = cap_ranges * 2u;
                    if (next_cap > MAX_MAP_RANGES) next_cap = MAX_MAP_RANGES;
                    ProcMapRange *tmp = (ProcMapRange *)realloc(ranges, sizeof(ProcMapRange) * next_cap);
                    if (tmp) {
                        ranges = tmp;
                        cap_ranges = next_cap;
                    }
                }
                if (n_ranges < cap_ranges) {
                    ranges[n_ranges].start = (uintptr_t)start;
                    ranges[n_ranges].end   = (uintptr_t)end;
                    ranges[n_ranges].prot  = prot;
                    n_ranges++;
                }
            }
        }

        if (n >= 5 && (prot & PROT_READ) && offset == 0) {
            char *p = mapped;
            while (*p == ' ') p++;
            if ((str_ends_with_ci(p, ".exe") || str_ends_with_ci(p, ".dll")) && !is_wine_system_pe(p)) {
                if (n_cands == cap_cands && cap_cands < MAX_PE_CANDIDATES) {
                    size_t next_cap = cap_cands * 2u;
                    if (next_cap > MAX_PE_CANDIDATES) next_cap = MAX_PE_CANDIDATES;
                    uintptr_t *tmp = (uintptr_t *)realloc(candidates, sizeof(uintptr_t) * next_cap);
                    if (tmp) {
                        candidates = tmp;
                        cap_cands = next_cap;
                    }
                }
                if (n_cands < cap_cands) {
                    candidates[n_cands++] = (uintptr_t)start;
                }
            }
        }
    }
    fclose(f);

    for (size_t i = 0; i < n_cands; i++) {
        g_hooks_pe += patch_pe_image_at(candidates[i], ranges, n_ranges);
    }

    free(candidates);
    free(ranges);
}

/* --- ELF GOT/PLT patching across loaded shared objects --- */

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

static int detect_wine_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    (void)data;
    if (is_wine_module(info->dlpi_name)) {
        g_is_wine = 1;
        return 1;
    }
    return 0;
}

static void *lookup_hook_for_symbol(const char *sym_name) {
    if (!sym_name || !sym_name[0]) {
        return NULL;
    }
    if (strcmp(sym_name, "clock_gettime") == 0) {
        return (void *)hook_clock_gettime;
    }
#if defined(__i386__)
    if (strcmp(sym_name, "__clock_gettime64") == 0 && g_real_clock_gettime64) {
        return (void *)hook_clock_gettime64;
    }
#endif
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
        /* Mutual exclusion: avoid double scaling (2x * 2x = 4x) when PE IAT hooks are active */
        if (g_skip_wine_elf) {
            return 0;
        }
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
    if (!g_is_wine) {
        dl_iterate_phdr(detect_wine_cb, NULL);
    }

    SpeedhackState *s = __atomic_load_n(&g_state, __ATOMIC_ACQUIRE);
    int want_pe = (s && (__atomic_load_n(&s->cfg_flags, __ATOMIC_RELAXED) & SH_CFG_PROTON_PE));

    if (g_is_wine && want_pe) {
        patch_pe_modules();
    }

    /* Skip all ELF GOT patching (Wine + Linux libs) when PE IAT hooks succeeded to prevent double-scaling */
    g_skip_wine_elf = (g_hooks_pe > 0) ? 1 : 0;

    if (!g_skip_wine_elf) {
        dl_iterate_phdr(iter_phdr_cb, NULL);
    }

    if (s) {
        __atomic_store_n(&s->hooks_linux, g_hooks_linux, __ATOMIC_RELAXED);
        __atomic_store_n(&s->hooks_wine, g_hooks_wine, __ATOMIC_RELAXED);
        __atomic_store_n(&s->hooks_pe, g_hooks_pe, __ATOMIC_RELAXED);
        uint32_t flags = __atomic_load_n(&s->flags, __ATOMIC_RELAXED);
        if (g_is_wine) {
            flags |= SH_FLAG_IS_WINE;
        }
#if defined(__i386__)
        flags |= SH_FLAG_IS_32BIT;
#endif
        if (g_hooks_pe > 0) {
            flags |= SH_FLAG_PE_MODE;
        }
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

    g_real_clock_gettime   = (clock_gettime_fn)dlsym(RTLD_NEXT, "clock_gettime");
#if defined(__i386__)
    g_real_clock_gettime64 = (clock_gettime64_fn)dlsym(RTLD_NEXT, "__clock_gettime64");
#endif
    g_real_gettimeofday    = (gettimeofday_fn)dlsym(RTLD_NEXT, "gettimeofday");
    g_real_time            = (time_fn)dlsym(RTLD_NEXT, "time");

    /* Fallback to libc directly if RTLD_NEXT didn't resolve */
    if (!g_real_clock_gettime || !g_real_gettimeofday || !g_real_time
#if defined(__i386__)
        || !g_real_clock_gettime64
#endif
    ) {
        void *libc = dlopen("libc.so.6", RTLD_LAZY | RTLD_NOLOAD);
        if (libc) {
            if (!g_real_clock_gettime)   g_real_clock_gettime   = (clock_gettime_fn)dlsym(libc, "clock_gettime");
#if defined(__i386__)
            if (!g_real_clock_gettime64) g_real_clock_gettime64 = (clock_gettime64_fn)dlsym(libc, "__clock_gettime64");
#endif
            if (!g_real_gettimeofday)    g_real_gettimeofday    = (gettimeofday_fn)dlsym(libc, "gettimeofday");
            if (!g_real_time)            g_real_time            = (time_fn)dlsym(libc, "time");
        }
    }

    init_shared_state();
    decky_speedhack_rescan();

    SpeedhackState *s = __atomic_load_n(&g_state, __ATOMIC_ACQUIRE);
    if (s) {
        __atomic_store_n(&s->active, 1u, __ATOMIC_RELEASE);
    }
}
