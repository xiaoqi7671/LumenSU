// SPDX-License-Identifier: GPL-2.0-only
#ifdef __aarch64__
#include <linux/atomic.h>
#include <linux/compiler.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/gfp.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/types.h>
#include <linux/vmalloc.h>
#include <asm/cacheflush.h>

#include "../permanent_gate.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep

#define KSU_MAX_PERMANENT_GATES 128
#define KSU_GATE_DEFAULT_DRAIN_TIMEOUT_MS 30000

/* Keep in sync with gate_asm.S field offsets. */
struct ksu_gate_rw {
    atomic64_t state; /* offset 0: bit63 CLOSED, bits0..31 inflight */
    void *handler; /* offset 8: module handler, cleared after drain */
};

struct ksu_gate_meta {
    void *orig_fn;              /* 0 */
    void *orig_sys_call_table;  /* 8 */
    void *orig_slot_handler;    /* 16 */
    u64 dispatcher_nr;          /* 24 */
    u64 nr_syscalls;            /* 32 */
    u64 syscallno_offset;       /* 40 */
    u64 orig_syscall_offset;    /* 48 */
    u64 flags;                  /* 56 */
    u32 magic;                  /* 64 */
    u16 version;                /* 68 */
    u16 gate_type;              /* 70 */
    u32 generation;             /* 72 */
    u64 reserved;               /* 80 */
};

static DEFINE_MUTEX(ksu_gate_lock);
static struct ksu_permanent_gate *ksu_gates[KSU_MAX_PERMANENT_GATES];
static u32 ksu_gate_count;
static u32 ksu_gate_generation;
static struct ksu_permanent_gate_stats ksu_gate_stats;

typedef void *(*ksu_module_alloc_fn)(unsigned long size);
typedef int (*ksu_set_memory_fn)(unsigned long addr, int numpages);
typedef bool (*ksu_is_module_text_fn)(unsigned long addr);

static ksu_module_alloc_fn ksu_module_alloc;
static ksu_is_module_text_fn ksu_is_module_text_address;
static ksu_set_memory_fn ksu_set_memory_ro;
static ksu_set_memory_fn ksu_set_memory_x;
/* Resolved lazily; only needed to restore permissions on an unpublished Gate
 * cleanup path. */
static ksu_set_memory_fn ksu_set_memory_rw;

static int __nocfi ksu_gate_resolve_allocators(void)
{
    unsigned long addr;

    if (ksu_module_alloc && ksu_set_memory_ro && ksu_set_memory_x)
        return 0;

    addr = find_kernel_symbol_exact("module_alloc");
    if (!addr) {
        pr_err("permanent_gate: module_alloc unresolved, refusing to allocate RWX\n");
        return -ENOSYS;
    }
    ksu_module_alloc = (ksu_module_alloc_fn)addr;

    addr = find_kernel_symbol_exact("set_memory_ro");
    if (!addr) {
        pr_err("permanent_gate: set_memory_ro unresolved, refusing to allocate RWX\n");
        return -ENOSYS;
    }
    ksu_set_memory_ro = (ksu_set_memory_fn)addr;

    addr = find_kernel_symbol_exact("set_memory_x");
    if (!addr) {
        pr_err("permanent_gate: set_memory_x unresolved, refusing to allocate RWX\n");
        return -ENOSYS;
    }
    ksu_set_memory_x = (ksu_set_memory_fn)addr;
    return 0;
}

static void __nocfi *ksu_gate_alloc_code(unsigned long size)
{
    return ksu_module_alloc(size);
}

static int __nocfi ksu_gate_make_code_rx(unsigned long addr)
{
    int ret;

    /* module_alloc() returns a writable, non-executable module-region page on
     * strict-RWX arm64.  Make it R+X in two explicit steps, never long-term
     * RWX.  If either step fails the caller must not publish the Gate. */
    ret = ksu_set_memory_ro(addr, 1);
    if (ret) {
        pr_err("permanent_gate: set_memory_ro(0x%lx) failed: %d\n", addr, ret);
        return ret;
    }
    ret = ksu_set_memory_x(addr, 1);
    if (ret) {
        pr_err("permanent_gate: set_memory_x(0x%lx) failed: %d\n", addr, ret);
        return ret;
    }
    return 0;
}

static int __nocfi ksu_gate_make_page_ro(unsigned long addr)
{
    return ksu_set_memory_ro ? ksu_set_memory_ro(addr, 1) : -ENOSYS;
}

static int __nocfi ksu_gate_make_page_rw(unsigned long addr)
{
    if (!ksu_set_memory_rw) {
        unsigned long sym = find_kernel_symbol_exact("set_memory_rw");

        if (!sym)
            return -ENOSYS;
        ksu_set_memory_rw = (ksu_set_memory_fn)sym;
    }
    return ksu_set_memory_rw(addr, 1);
}

static void ksu_gate_flush_icache(void *start, size_t size)
{
    unsigned long s = (unsigned long)start;
    unsigned long e = s + size;

#if KSU_NEW_DCACHE_FLUSH
    caches_clean_inval_pou(s, e);
#else
    __flush_icache_range(s, e);
#endif
    isb();
}

extern const char ksu_gate_template_show_start[];
extern const char ksu_gate_template_show_end[];
extern const char ksu_gate_template_show_rw_literal[];
extern const char ksu_gate_template_show_meta_literal[];
extern const char ksu_gate_template_open_start[];
extern const char ksu_gate_template_open_end[];
extern const char ksu_gate_template_open_rw_literal[];
extern const char ksu_gate_template_open_meta_literal[];
extern const char ksu_gate_template_syscall_start[];
extern const char ksu_gate_template_syscall_end[];
extern const char ksu_gate_template_syscall_rw_literal[];
extern const char ksu_gate_template_syscall_meta_literal[];

struct ksu_gate_template {
    const char *start;
    const char *end;
    const char *rw_literal;
    const char *meta_literal;
};

static const struct ksu_gate_template *ksu_gate_template_for(enum ksu_gate_type type)
{
    static const struct ksu_gate_template show = {
        .start = ksu_gate_template_show_start,
        .end = ksu_gate_template_show_end,
        .rw_literal = ksu_gate_template_show_rw_literal,
        .meta_literal = ksu_gate_template_show_meta_literal,
    };
    static const struct ksu_gate_template open_gate = {
        .start = ksu_gate_template_open_start,
        .end = ksu_gate_template_open_end,
        .rw_literal = ksu_gate_template_open_rw_literal,
        .meta_literal = ksu_gate_template_open_meta_literal,
    };
    static const struct ksu_gate_template syscall_gate = {
        .start = ksu_gate_template_syscall_start,
        .end = ksu_gate_template_syscall_end,
        .rw_literal = ksu_gate_template_syscall_rw_literal,
        .meta_literal = ksu_gate_template_syscall_meta_literal,
    };

    switch (type) {
    case KSU_GATE_SHOW:
        return &show;
    case KSU_GATE_OPEN:
        return &open_gate;
    case KSU_GATE_SYSCALL:
        return &syscall_gate;
    default:
        return NULL;
    }
}

int ksu_permanent_gate_create(const struct ksu_gate_create_params *params,
                              struct ksu_permanent_gate **out)
{
    const struct ksu_gate_template *tmpl;
    struct ksu_permanent_gate *gate;
    struct ksu_gate_rw *rw;
    struct ksu_gate_meta *meta;
    unsigned long rw_page, meta_page, code_page;
    void *code;
    size_t size;
    bool meta_perm_touched = false;
    bool code_perm_touched = false;
    int ret;

    if (!params || !out || !params->module_handler)
        return -EINVAL;
    tmpl = ksu_gate_template_for(params->type);
    if (!tmpl)
        return -EINVAL;
    if (params->type == KSU_GATE_SYSCALL && !params->orig_fn &&
        !params->orig_slot_handler && !params->orig_sys_call_table)
        return -EINVAL;

    ret = ksu_gate_resolve_allocators();
    if (ret)
        return ret;

    size = tmpl->end - tmpl->start;
    if (!size || size > PAGE_SIZE)
        return -EINVAL;

    rw_page = __get_free_page(GFP_KERNEL | __GFP_ZERO);
    if (!rw_page) {
        ksu_gate_stats.alloc_failures++;
        return -ENOMEM;
    }
    meta_page = __get_free_page(GFP_KERNEL | __GFP_ZERO);
    if (!meta_page) {
        ksu_gate_stats.alloc_failures++;
        free_page(rw_page);
        return -ENOMEM;
    }
    code_page = (unsigned long)ksu_gate_alloc_code(PAGE_SIZE);
    if (!code_page) {
        ksu_gate_stats.alloc_failures++;
        free_page(meta_page);
        free_page(rw_page);
        return -ENOMEM;
    }

    gate = kzalloc(sizeof(*gate), GFP_KERNEL);
    if (!gate) {
        /* The pages are not published yet; safe to release. */
        vfree((void *)code_page);
        free_page(meta_page);
        free_page(rw_page);
        ksu_gate_stats.alloc_failures++;
        return -ENOMEM;
    }

    mutex_lock(&ksu_gate_lock);
    if (ksu_gate_count >= KSU_MAX_PERMANENT_GATES) {
        mutex_unlock(&ksu_gate_lock);
        kfree(gate);
        vfree((void *)code_page);
        free_page(meta_page);
        free_page(rw_page);
        return -ENOSPC;
    }
    ksu_gate_generation++;
    if (!ksu_gate_generation)
        ksu_gate_generation = 1;
    gate->generation = ksu_gate_generation;
    mutex_unlock(&ksu_gate_lock);

    rw = (struct ksu_gate_rw *)rw_page;
    atomic64_set(&rw->state, 0);
    WRITE_ONCE(rw->handler, params->module_handler);

    meta = (struct ksu_gate_meta *)meta_page;
    meta->orig_fn = params->orig_fn;
    meta->orig_sys_call_table = params->orig_sys_call_table;
    meta->orig_slot_handler = params->orig_slot_handler;
    meta->dispatcher_nr = params->dispatcher_nr;
    meta->nr_syscalls = params->nr_syscalls;
    meta->syscallno_offset = params->syscallno_offset;
    meta->orig_syscall_offset = params->orig_syscall_offset;
    meta->flags = params->flags;
    meta->magic = KSU_GATE_MAGIC;
    meta->version = KSU_GATE_VERSION;
    meta->gate_type = (u16)params->type;
    meta->generation = gate->generation;

    /* Struct field offsets are hard-coded in gate_asm.S; fail closed if the
     * compiler produced any unexpected layout. */
    if (offsetof(struct ksu_gate_rw, state) != 0 ||
        offsetof(struct ksu_gate_rw, handler) != 8 ||
        offsetof(struct ksu_gate_meta, orig_fn) != 0 ||
        offsetof(struct ksu_gate_meta, orig_sys_call_table) != 8 ||
        offsetof(struct ksu_gate_meta, orig_slot_handler) != 16 ||
        offsetof(struct ksu_gate_meta, dispatcher_nr) != 24 ||
        offsetof(struct ksu_gate_meta, nr_syscalls) != 32 ||
        offsetof(struct ksu_gate_meta, syscallno_offset) != 40 ||
        offsetof(struct ksu_gate_meta, orig_syscall_offset) != 48 ||
        offsetof(struct ksu_gate_meta, flags) != 56 ||
        offsetof(struct ksu_gate_meta, magic) != 64 ||
        offsetof(struct ksu_gate_meta, gate_type) != 70 ||
        offsetof(struct ksu_gate_meta, generation) != 72) {
        pr_err("permanent_gate: struct layout mismatch, refusing Gate\n");
        ret = -EINVAL;
        goto fail_unpublished;
    }

    /* From this point on the page permissions may have changed, so cleanup
     * must restore them before freeing the page. */
    meta_perm_touched = true;
    ret = ksu_gate_make_page_ro(meta_page);
    if (ret) {
        pr_err("permanent_gate: metadata set_memory_ro failed: %d\n", ret);
        goto fail_unpublished;
    }

    code = (void *)code_page;
    memcpy(code, tmpl->start, size);
    *(void **)((char *)code + (tmpl->rw_literal - tmpl->start)) = rw;
    *(void **)((char *)code + (tmpl->meta_literal - tmpl->start)) = meta;
    ksu_gate_flush_icache(code, size);

    code_perm_touched = true;
    ret = ksu_gate_make_code_rx(code_page);
    if (ret)
        goto fail_unpublished;

    gate->rw = rw;
    gate->meta = meta;
    gate->code = code;
    gate->code_page = code_page;
    gate->code_size = (unsigned int)size;
    gate->type = params->type;
    gate->handler_cleared = false;

    mutex_lock(&ksu_gate_lock);
    ksu_gates[ksu_gate_count++] = gate;
    ksu_gate_stats.gates_created++;
    ksu_gate_stats.exec_pages++;
    ksu_gate_stats.state_pages++;
    ksu_gate_stats.meta_pages++;
    mutex_unlock(&ksu_gate_lock);

    pr_info("permanent_gate: created type=%u gen=%u code=0x%px rw=0x%px meta=0x%px size=%u\n",
            gate->type, gate->generation, gate->code, gate->rw, gate->meta, gate->code_size);
    *out = gate;
    return 0;

fail_unpublished:
    /*
     * Never published to any external slot and not in the registry.  The
     * rw page was never permission-modified and can always be freed.  The
     * metadata/code pages are freed only after successfully restoring their
     * writable permission; if a page's permission cannot be restored, keep
     * only that page and log the exact leak instead of freeing a page whose
     * mapping state is unknown.
     */
    {
        bool free_meta = true;
        bool free_code = true;

        if (meta_perm_touched) {
            int r = ksu_gate_make_page_rw(meta_page);
            if (r) {
                pr_err("permanent_gate: cannot restore metadata page 0x%lx for cleanup: %d; keeping page\n",
                       meta_page, r);
                free_meta = false;
            }
        }
        if (code_perm_touched) {
            int r = ksu_gate_make_page_rw(code_page);
            if (r) {
                pr_err("permanent_gate: cannot restore code page 0x%lx for cleanup: %d; keeping page\n",
                       code_page, r);
                free_code = false;
            }
        }

        free_page(rw_page);
        if (free_meta)
            free_page(meta_page);
        if (free_code)
            vfree((void *)code_page);
        kfree(gate);
    }
    return ret;
}

int ksu_permanent_gate_wrap_callback_raw(void *module_handler, void *orig_fn,
                                         u64 flags, struct ksu_permanent_gate **out)
{
    struct ksu_gate_create_params params;

    memset(&params, 0, sizeof(params));
    params.type = KSU_GATE_SHOW;
    params.module_handler = module_handler;
    params.orig_fn = orig_fn;
    params.flags = flags;
    return ksu_permanent_gate_create(&params, out);
}

int ksu_permanent_gate_wrap_callback(void *module_handler, void *orig_fn,
                                     struct ksu_permanent_gate **out)
{
    /* bit0: closed fallback returns 0 for no-orig callback gates (kprobe,
     * task_work, tracepoint entry callbacks). */
    return ksu_permanent_gate_wrap_callback_raw(module_handler, orig_fn,
                                                orig_fn ? 0 : 1, out);
}

static bool ksu_gate_state_closed(u64 state)
{
    return (state & KSU_GATE_STATE_CLOSED) != 0;
}

bool ksu_permanent_gate_is_closed(const struct ksu_permanent_gate *gate)
{
    if (!gate || !gate->rw)
        return true;
    return ksu_gate_state_closed(atomic64_read(&gate->rw->state));
}

u64 ksu_permanent_gate_inflight(const struct ksu_permanent_gate *gate)
{
    if (!gate || !gate->rw)
        return 0;
    return atomic64_read(&gate->rw->state) & KSU_GATE_STATE_INFLIGHT_MASK;
}

void *ksu_permanent_gate_code(const struct ksu_permanent_gate *gate)
{
    return gate ? gate->code : NULL;
}

int ksu_permanent_gate_close_and_drain(struct ksu_permanent_gate *gate,
                                       unsigned long timeout_ms)
{
    struct ksu_gate_rw *rw;
    u64 old, next, prev;
    unsigned long deadline;

    if (!gate || !gate->rw)
        return -EINVAL;
    rw = gate->rw;

    if (!timeout_ms)
        timeout_ms = KSU_GATE_DEFAULT_DRAIN_TIMEOUT_MS;

    /* Close with cmpxchg loop: if an admission incremented concurrently, the
     * cmpxchg fails and we retry with the new count, preserving it. */
    old = atomic64_read(&rw->state);
    for (;;) {
        if (ksu_gate_state_closed(old))
            break;
        next = old | KSU_GATE_STATE_CLOSED;
        prev = atomic64_cmpxchg(&rw->state, old, next);
        if (prev == old)
            break;
        old = prev;
    }
    smp_mb();

    deadline = jiffies + msecs_to_jiffies(timeout_ms);
    while ((atomic64_read(&rw->state) & KSU_GATE_STATE_INFLIGHT_MASK) != 0) {
        if (time_after_eq(jiffies, deadline)) {
            pr_err("permanent_gate: drain timeout type=%u gen=%u inflight=%llu\n",
                   gate->type, gate->generation,
                   atomic64_read(&rw->state) & KSU_GATE_STATE_INFLIGHT_MASK);
            return -ETIMEDOUT;
        }
        msleep(2);
    }
    smp_mb();

    /* No new admission can succeed (CLOSED) and all prior admitted calls have
     * returned.  Clear the module handler pointer from permanent RW storage. */
    WRITE_ONCE(rw->handler, NULL);
    smp_wmb();
    gate->handler_cleared = true;
    pr_info("permanent_gate: closed and drained type=%u gen=%u\n", gate->type, gate->generation);
    return 0;
}

int ksu_permanent_gate_validate_orig(void *fn)
{
    unsigned long sym;

    if (!fn)
        return -EINVAL;
    if (ksu_permanent_gate_identify(fn, NULL)) {
        pr_err("permanent_gate: refusing to replace known Gate pointer 0x%px\n", fn);
        return -EBUSY;
    }
    if (!ksu_is_module_text_address) {
        sym = find_kernel_symbol_exact("is_module_text_address");
        if (sym)
            ksu_is_module_text_address = (ksu_is_module_text_fn)sym;
    }
    if (!ksu_is_module_text_address) {
        pr_err("permanent_gate: is_module_text_address unresolved; cannot prove 0x%px is kernel text\n", fn);
        return -ENOSYS;
    }
    if (ksu_is_module_text_address((unsigned long)fn)) {
        pr_err("permanent_gate: pointer 0x%px lies in module text (unknown/old Gate); refusing to chain\n", fn);
        return -EACCES;
    }
    return 0;
}

bool ksu_permanent_gate_identify(void *code, struct ksu_gate_identity *out)
{
    u32 i;
    bool found = false;

    if (!code)
        return false;
    mutex_lock(&ksu_gate_lock);
    for (i = 0; i < ksu_gate_count; i++) {
        struct ksu_permanent_gate *gate = ksu_gates[i];

        if (!gate || gate->code != code)
            continue;
        if (gate->meta) {
            /* meta is RO and owned by this permanent Gate. */
            if (gate->meta->magic == KSU_GATE_MAGIC &&
                gate->meta->version == KSU_GATE_VERSION) {
                if (out) {
                    out->magic = gate->meta->magic;
                    out->version = gate->meta->version;
                    out->gate_type = gate->meta->gate_type;
                    out->generation = gate->meta->generation;
                }
                found = true;
            }
        }
        break;
    }
    mutex_unlock(&ksu_gate_lock);
    return found;
}

void ksu_permanent_gate_get_stats(struct ksu_permanent_gate_stats *out)
{
    if (!out)
        return;
    mutex_lock(&ksu_gate_lock);
    *out = ksu_gate_stats;
    mutex_unlock(&ksu_gate_lock);
}

#endif /* __aarch64__ */
