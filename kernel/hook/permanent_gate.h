/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __KSU_H_PERMANENT_GATE
#define __KSU_H_PERMANENT_GATE

#include <linux/types.h>

/*
 * Permanent Gate infrastructure.
 *
 * A Gate is a small assembly trampoline copied into a permanently retained
 * executable page.  The page is RX and is never freed or part of module
 * core_layout/init_layout.  Its per-gate state/handler page stays RW and its
 * metadata page is set read-only before the Gate is returned to a caller.
 *
 * state word layout (one 8-byte aligned atomic64_t):
 *   bit 63       KSU_GATE_CLOSED
 *   bits 32..62  reserved (must stay zero)
 *   bits 0..31   in-flight count (saturating: admission rejects overflow)
 *
 * The assembly admission loop and the C close path operate on the same
 * atomic64_t object with LL/SC and atomic64_cmpxchg().  Closing sets bit 63
 * with cmpxchg preserving the current count; admission increments only when
 * bit 63 is clear via ldxr/stlxr.  Once close returns, no later admission can
 * succeed; a caller that incremented before close is counted until its handler
 * returns and decrements.
 */
#define KSU_GATE_STATE_CLOSED (1ULL << 63)
#define KSU_GATE_STATE_INFLIGHT_MASK 0xffffffffULL
#define KSU_GATE_STATE_MAX_INFLIGHT KSU_GATE_STATE_INFLIGHT_MASK
#define KSU_GATE_MAGIC 0x4c554d45U /* "LUME" */
#define KSU_GATE_VERSION 1U

enum ksu_gate_type {
    KSU_GATE_SHOW = 1,
    KSU_GATE_OPEN = 2,
    KSU_GATE_SYSCALL = 3,
};

/* Syscall Gate meta flags */
#define KSU_GATE_SYSCALL_F_TRANSPARENT (1ULL << 0)

struct ksu_gate_identity {
    u32 magic;
    u32 version;
    u32 gate_type;
    u32 generation;
};

struct ksu_gate_create_params {
    enum ksu_gate_type type;
    void *module_handler;
    /* Original kernel function for show/open/direct syscall gates. */
    void *orig_fn;
    /* Syscall gate only. */
    void *orig_sys_call_table;
    void *orig_slot_handler;
    u64 dispatcher_nr;
    u64 nr_syscalls;
    u64 syscallno_offset;
    u64 orig_syscall_offset;
    u64 flags;
};

struct ksu_permanent_gate {
    struct ksu_gate_rw *rw;
    struct ksu_gate_meta *meta;
    void *code;
    unsigned long code_page;
    unsigned int code_size;
    enum ksu_gate_type type;
    u32 generation;
    bool handler_cleared;
};

struct ksu_permanent_gate_stats {
    u32 gates_created;
    u32 exec_pages;
    u32 state_pages;
    u32 meta_pages;
    u32 alloc_failures;
};

/*
 * Allocate and initialize one permanent Gate.  On success the caller receives
 * its code address and must publish it only into a pointer that is safe to
 * call after module unload (the Gate remains valid forever and falls back to
 * orig_fn when closed).
 */
int ksu_permanent_gate_create(const struct ksu_gate_create_params *params,
                              struct ksu_permanent_gate **out);

/*
 * Wrap a callback whose ABI preserves x0..x7 and returns a value in x0
 * (kprobe/kretprobe pre/entry/ret handlers, task_work callbacks, read/read_iter
 * proxies).  If orig_fn is non-NULL a closed Gate calls orig_fn; otherwise a
 * closed Gate returns 0.  The returned Gate code is what must be registered
 * with the kernel, never the module function pointer directly.
 */
int ksu_permanent_gate_wrap_callback(void *module_handler, void *orig_fn,
                                     struct ksu_permanent_gate **out);
int ksu_permanent_gate_wrap_callback_raw(void *module_handler, void *orig_fn,
                                         u64 flags, struct ksu_permanent_gate **out);

/*
 * Close the Gate (bit 63) and wait for in-flight module calls to drain.  On
 * success, clears the module handler pointer and returns 0.  On timeout the
 * Gate stays closed, handler is retained, and -ETIMEDOUT is returned so the
 * caller can retry while keeping the module reference.  Once closed a Gate can
 * never be reopened.
 */
int ksu_permanent_gate_close_and_drain(struct ksu_permanent_gate *gate,
                                       unsigned long timeout_ms);

u64 ksu_permanent_gate_inflight(const struct ksu_permanent_gate *gate);
bool ksu_permanent_gate_is_closed(const struct ksu_permanent_gate *gate);
void *ksu_permanent_gate_code(const struct ksu_permanent_gate *gate);

/*
 * Safe identity recognition: only function pointers allocated by this module
 * instance are recognized.  Unknown pointers are never dereferenced, and the
 * caller must refuse to replace an unknown pointer.  A Gate left behind by a
 * previous module generation is unknown to the new instance and is therefore
 * not chained or overwritten.
 */
bool ksu_permanent_gate_identify(void *code, struct ksu_gate_identity *out);

/*
 * Validate that @fn is a kernel-text-origin handler and not a Gate from this
 * or another module generation.  Returns 0 only when this can be proven;
 * unknown pointers are refused (fail closed).
 */
int ksu_permanent_gate_validate_orig(void *fn);
void ksu_permanent_gate_get_stats(struct ksu_permanent_gate_stats *out);

#endif /* __KSU_H_PERMANENT_GATE */
