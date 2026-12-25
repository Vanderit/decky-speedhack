#ifndef DECKY_SPEEDHACK_COMMON_H
#define DECKY_SPEEDHACK_COMMON_H

#include <stddef.h>
#include <stdint.h>

#define SH_MAGIC       0x44534834u /* "DSH4" */
#define SH_VERSION     4u

/* Fixed-point power-of-two scale: 65536 (1 << 16) == 1.0x (zero division on hot path) */
#define SH_SCALE_SHIFT 16u
#define SH_SCALE_ONE   (1u << SH_SCALE_SHIFT)  /* 65536 */
#define SH_MIN_MULT_FP 3277u                   /* ~0.05x */
#define SH_MAX_MULT_FP 3276800u                /* 50.0x */

/* Config flags inside SpeedhackState.cfg_flags (Python -> C) */
#define SH_CFG_PROTON_PE 0x01u

/* Telemetry flags inside SpeedhackState.flags (C -> Python) */
#define SH_FLAG_IS_WINE  0x01u
#define SH_FLAG_IS_32BIT 0x02u
#define SH_FLAG_PE_MODE  0x04u

/*
 * Shared memory layout mapped at /tmp/decky_speedhack_<pid>.shm
 * (accessed from host/Decky root as /proc/<pid>/root/tmp/decky_speedhack_<pid>.shm).
 *
 * Strictly 32-bit fields for lock-free atomic access on both i386 and x86_64
 * without requiring libatomic or tearing values.
 *
 * Config section (bytes 0..27): written ONLY by Python via pwrite, read atomically by C.
 * Telemetry section (bytes 28..63): written ONLY by C library, read by Python.
 *
 * Python struct formats:
 *   Config header: "<7I"  (28 bytes)
 *   Full struct:   "<16I" (64 bytes)
 */
typedef struct __attribute__((aligned(8))) {
    /* --- Config (bytes 0..27, Python -> C) --- */
    uint32_t magic;            /* SH_MAGIC */
    uint32_t version;          /* SH_VERSION */
    uint32_t enabled;          /* 0 = pass-through (1.0x), 1 = active scaling */
    uint32_t scale_realtime;   /* 0 = keep CLOCK_REALTIME unscaled, 1 = scale too */
    uint32_t mult_fp;          /* speed multiplier * SH_SCALE_ONE */
    uint32_t seq;              /* bumped by Python backend on every config write */
    uint32_t cfg_flags;        /* SH_CFG_* */

    /* --- Telemetry (bytes 28..63, C -> Python) --- */
    uint32_t hooks_linux;      /* count of patched Linux ELF GOT slots */
    uint32_t hooks_wine;       /* count of patched slots inside Wine/Proton ELF modules */
    uint32_t active;           /* set to 1 once libspeedhack constructor finishes */
    uint32_t heartbeat;        /* batched call counter (for diagnostics) */
    uint32_t flags;            /* SH_FLAG_* */
    uint32_t hooks_pe;         /* count of patched Windows PE IAT slots */
    uint32_t reserved[3];
} SpeedhackState;

_Static_assert(sizeof(SpeedhackState) == 64, "SpeedhackState must be 64 bytes");
_Static_assert(offsetof(SpeedhackState, hooks_linux) == 28, "Telemetry must start at offset 28");

#endif /* DECKY_SPEEDHACK_COMMON_H */
