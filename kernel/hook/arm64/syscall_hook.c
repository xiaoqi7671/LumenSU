#ifdef __aarch64__

#include "../syscall_hook.h"

#include <linux/kallsyms.h>
#include <linux/atomic.h>
#include <linux/mutex.h>
#include <linux/ptrace.h>
#include <linux/stddef.h>
#include <asm/cacheflush.h>
#include "infra/symbol_resolver.h"
#include "../patch_memory.h"
#include "../permanent_gate.h"
#include "arch.h"
#include "klog.h" // IWYU pragma: keep

syscall_fn_t *ksu_syscall_table = NULL;
int ksu_dispatcher_nr = -1;

static ksu_syscall_hook_fn syscall_hooks[__NR_syscalls];
static bool ksu_syscall_quiesced;

/* Track all patched syscall entries for restoration.
 * Each entry owns one permanent Gate; the syscall table always points at the
 * Gate, never directly at module code. */
struct syscall_hook_entry {
    int nr;
    syscall_fn_t orig;
    struct ksu_permanent_gate *gate;
    bool gate_closed;
};

static DEFINE_MUTEX(hooked_entries_lock);
static struct syscall_hook_entry hooked_entries[16];
static int hooked_count = 0;
static int ksu_detach_incomplete;

typedef int (*ksu_kernel_text_fn)(unsigned long addr);
static ksu_kernel_text_fn ksu_kernel_text_address;

/* Raw kernel-text helper is the only CFI-exempt leaf here; it never calls
 * back into module code. */
static int __nocfi ksu_raw_call_kernel_text_address(unsigned long addr)
{
    return ksu_kernel_text_address(addr);
}

static int ksu_gate_validate_kernel_handler(unsigned long addr)
{
    unsigned long sym;

    if (!addr)
        return -EINVAL;
    if (!ksu_kernel_text_address) {
        sym = find_kernel_symbol_exact("kernel_text_address");
        if (sym)
            ksu_kernel_text_address = (ksu_kernel_text_fn)sym;
    }
    if (!ksu_kernel_text_address) {
        pr_err("syscall_hook: kernel_text_address unresolved; refusing to fallback to 0x%lx\n", addr);
        return -ENOSYS;
    }
    if (!ksu_raw_call_kernel_text_address(addr)) {
        pr_err("syscall_hook: original handler 0x%lx is not kernel text; refusing fallback\n", addr);
        return -EINVAL;
    }
    return 0;
}

static int ksu_patch_syscall_slot(int nr, syscall_fn_t fn)
{
    if (ksu_syscall_table == NULL)
        return -ENOENT;
    if (nr < 0 || nr >= __NR_syscalls)
        return -EINVAL;
    return ksu_patch_text(&ksu_syscall_table[nr], &fn, sizeof(fn), KSU_PATCH_TEXT_FLUSH_DCACHE);
}

static struct syscall_hook_entry *ksu_find_entry_locked(int nr)
{
    int i;

    for (i = 0; i < hooked_count; i++) {
        if (hooked_entries[i].nr == nr)
            return &hooked_entries[i];
    }
    return NULL;
}

/*
 * Install one permanent syscall Gate for @nr.  @transparent is set for the
 * dispatcher slot (the original slot is ni_syscall; a closed Gate must route
 * redirected calls to their original kernel syscall handler).  Direct hooks
 * use transparent=false and fall back to the original slot handler.
 */
static int ksu_install_syscall_gate_locked(int nr, void *fn, bool transparent,
                                           syscall_fn_t orig, struct ksu_permanent_gate **gate_out)
{
    struct ksu_gate_create_params params;
    struct ksu_permanent_gate *gate;
    void *code;
    int ret;

    memset(&params, 0, sizeof(params));
    params.type = KSU_GATE_SYSCALL;
    params.module_handler = fn;
    params.orig_fn = (void *)orig;
    params.orig_sys_call_table = ksu_syscall_table;
    params.orig_slot_handler = (void *)orig;
    params.dispatcher_nr = (u64)nr;
    params.nr_syscalls = __NR_syscalls;
    params.syscallno_offset = offsetof(struct pt_regs, syscallno);
    params.orig_syscall_offset = offsetof(struct pt_regs, regs[8]);
    params.flags = transparent ? KSU_GATE_SYSCALL_F_TRANSPARENT : 0;

    ret = ksu_permanent_gate_create(&params, &gate);
    if (ret) {
        pr_err("syscall_hook: permanent Gate create for nr=%d failed: %d\n", nr, ret);
        return ret;
    }
    code = ksu_permanent_gate_code(gate);
    if (!code) {
        ksu_permanent_gate_close_and_drain(gate, 1000);
        return -EIO;
    }

    ret = ksu_patch_syscall_slot(nr, (syscall_fn_t)code);
    if (ret) {
        pr_err("syscall_hook: patch nr=%d to permanent Gate failed: %d\n", nr, ret);
        ksu_permanent_gate_close_and_drain(gate, 1000);
        return ret;
    }
    *gate_out = gate;
    return 0;
}

static int ksu_add_syscall_hook_locked(int nr, void *fn, bool transparent,
                                       syscall_fn_t *old)
{
    struct ksu_permanent_gate *gate = NULL;
    syscall_fn_t orig;
    int ret;

    if (!ksu_syscall_table)
        return -ENOENT;
    if (nr < 0 || nr >= __NR_syscalls)
        return -EINVAL;
    if (ksu_find_entry_locked(nr)) {
        pr_warn("syscall_hook: nr=%d already hooked; refusing to replace\n", nr);
        return -EEXIST;
    }
    if (hooked_count >= (int)ARRAY_SIZE(hooked_entries))
        return -ENOSPC;

    orig = READ_ONCE(ksu_syscall_table[nr]);
    ret = ksu_gate_validate_kernel_handler((unsigned long)orig);
    if (ret)
        return ret;
    /* Never overwrite an unknown function pointer (including a Gate from a
     * previous module generation).  Only a validated kernel handler or one of
     * this module instance's own Gates is acceptable. */
    ret = ksu_permanent_gate_validate_orig((void *)orig);
    if (ret)
        return ret;

    ret = ksu_install_syscall_gate_locked(nr, fn, transparent, orig, &gate);
    if (ret)
        return ret;

    hooked_entries[hooked_count].nr = nr;
    hooked_entries[hooked_count].orig = orig;
    hooked_entries[hooked_count].gate = gate;
    hooked_entries[hooked_count].gate_closed = false;

    /* Force Gate fallback's direct-slot meta to the exact original. */
    if (old)
        *old = orig;
    pr_info("syscall_hook: nr=%d hooked through permanent Gate 0x%px\n", nr,
            ksu_permanent_gate_code(gate));
    return 0;
}

int ksu_syscall_table_hook(int nr, syscall_fn_t fn, syscall_fn_t *old)
{
    int ret;

    mutex_lock(&hooked_entries_lock);
    ret = ksu_add_syscall_hook_locked(nr, (void *)fn, false, old);
    if (!ret) {
        if (old)
            *old = hooked_entries[hooked_count].orig;
        hooked_count++;
    }
    mutex_unlock(&hooked_entries_lock);
    return ret;
}

/*
 * Restore one syscall table slot.  The Gate is already closed and drained
 * before this runs; if patch_text fails the slot still points at the permanent
 * closed Gate, never at module code, so this is DETACH_INCOMPLETE and the
 * tracking entry is retained for diagnostics/retry.
 */
static int ksu_restore_syscall_entry_locked(struct syscall_hook_entry *entry)
{
    int ret;

    ret = ksu_patch_syscall_slot(entry->nr, entry->orig);
    if (ret) {
        ksu_detach_incomplete++;
        pr_err("syscall_hook: DETACH_INCOMPLETE nr=%d restore failed: %d (slot stays on closed permanent Gate)\n",
               entry->nr, ret);
        return ret;
    }
    return 0;
}

int ksu_syscall_table_unhook(int nr)
{
    struct syscall_hook_entry *entry;
    int ret = 0;

    mutex_lock(&hooked_entries_lock);
    entry = ksu_find_entry_locked(nr);
    if (!entry) {
        mutex_unlock(&hooked_entries_lock);
        return -ENOENT;
    }
    if (entry->gate && !entry->gate_closed) {
        ret = ksu_permanent_gate_close_and_drain(entry->gate, 30000);
        if (ret) {
            mutex_unlock(&hooked_entries_lock);
            return ret;
        }
        entry->gate_closed = true;
    }
    if (ksu_restore_syscall_entry_locked(entry)) {
        mutex_unlock(&hooked_entries_lock);
        return -EIO;
    }
    /* Remove by swapping with last. */
    *entry = hooked_entries[--hooked_count];
    mutex_unlock(&hooked_entries_lock);
    pr_info("syscall_hook: unhooked nr=%d\n", nr);
    return 0;
}

static int __init ksu_find_ni_syscall_slots(int *out_slots, int max_slots)
{
    unsigned long ni_syscall;
    int i, count = 0;

    if (!ksu_syscall_table || max_slots <= 0)
        return 0;

    ni_syscall = (unsigned long)ksu_resolve_symbol_for_functable_hook("__arm64_sys_ni_syscall");
    pr_info("sys_ni_syscall: 0x%lx\n", ni_syscall);
    if (!ni_syscall)
        return 0;

    for (i = 0; i < __NR_syscalls && count < max_slots; i++) {
        if ((unsigned long)ksu_syscall_table[i] == ni_syscall) {
            out_slots[count++] = i;
            pr_info("ni_syscall %d: %d\n", count, i);
        }
    }
    return count;
}

/* Unified dispatcher: reads original NR from regs[8], dispatches to handler.
 * Only entered through an OPEN permanent syscall Gate. */
static long ksu_syscall_dispatcher_inner(const struct pt_regs *regs)
{
    int orig_nr;

    if (regs->syscallno != ksu_dispatcher_nr)
        return -ENOSYS;

    orig_nr = (int)PT_REGS_ORIG_SYSCALL(regs);
    if (regs->syscallno == orig_nr)
        return -ENOSYS;

    ((struct pt_regs *)regs)->syscallno = orig_nr;
    PT_REGS_ORIG_SYSCALL((struct pt_regs *)regs) = orig_nr;

    if (likely(orig_nr >= 0 && orig_nr < __NR_syscalls)) {
        ksu_syscall_hook_fn fn = READ_ONCE(syscall_hooks[orig_nr]);
        if (likely(fn))
            return fn(orig_nr, regs);
    }
    return -ENOSYS;
}

static long ksu_syscall_dispatcher(const struct pt_regs *regs)
{
    return ksu_syscall_dispatcher_inner(regs);
}

int ksu_register_syscall_hook(int nr, ksu_syscall_hook_fn fn)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return -EINVAL;
    if (READ_ONCE(syscall_hooks[nr])) {
        pr_warn("syscall hook for nr=%d already registered, skip\n", nr);
        return -EEXIST;
    }
    WRITE_ONCE(syscall_hooks[nr], fn);
    pr_info("registered syscall hook for nr=%d\n", nr);
    return 0;
}

void ksu_unregister_syscall_hook(int nr)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return;
    WRITE_ONCE(syscall_hooks[nr], NULL);
}

bool ksu_has_syscall_hook(int nr)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return false;
    return READ_ONCE(syscall_hooks[nr]) != NULL;
}

int __init ksu_syscall_hook_init(void)
{
    int ni_slot, ret;
    syscall_fn_t orig;

    memset(syscall_hooks, 0, sizeof(syscall_hooks));
    ksu_syscall_quiesced = false;
    ksu_detach_incomplete = 0;
    ksu_dispatcher_nr = -1;

    ksu_syscall_table = (syscall_fn_t *)ksu_resolve_symbol_for_functable_hook("sys_call_table");
    pr_info("sys_call_table=0x%lx", (unsigned long)ksu_syscall_table);
    if (!ksu_syscall_table) {
        pr_err("syscall_hook: sys_call_table unresolved\n");
        return -ENOENT;
    }

    if (ksu_find_ni_syscall_slots(&ni_slot, 1) < 1) {
        pr_err("failed to find ni_syscall slot for dispatcher\n");
        return -ENOENT;
    }

    mutex_lock(&hooked_entries_lock);
    orig = READ_ONCE(ksu_syscall_table[ni_slot]);
    ret = ksu_gate_validate_kernel_handler((unsigned long)orig);
    if (ret) {
        mutex_unlock(&hooked_entries_lock);
        pr_err("syscall_hook: ni_slot original validation failed: %d\n", ret);
        return ret;
    }
    ret = ksu_add_syscall_hook_locked(ni_slot, (void *)ksu_syscall_dispatcher, true, NULL);
    if (ret) {
        mutex_unlock(&hooked_entries_lock);
        pr_err("syscall_hook: permanent dispatcher Gate install failed: %d\n", ret);
        return ret;
    }
    hooked_count++;
    mutex_unlock(&hooked_entries_lock);

    ksu_dispatcher_nr = ni_slot;
    pr_info("dispatcher installed at slot %d behind permanent Gate\n", ksu_dispatcher_nr);
    return 0;
}

/*
 * Quiesce the syscall subsystem:
 *  1. close every permanent Gate and drain already-admitted module calls;
 *  2. only after all gates are closed/drained, clear routing table and
 *     dispatcher slot number (no module dispatcher can run anymore);
 *  3. attempt slot restoration.  Failure leaves the slot on the closed
 *     permanent Gate and is reported as DETACH_INCOMPLETE, never as module code
 *     still reachable.
 * The caller must have stopped and synchronized the sys_enter tracepoint first.
 */
int ksu_syscall_hook_quiesce(void)
{
    int i, errors = 0;

    if (ksu_syscall_quiesced)
        return 0;

    mutex_lock(&hooked_entries_lock);
    for (i = 0; i < hooked_count; i++) {
        struct syscall_hook_entry *e = &hooked_entries[i];
        int ret;

        if (!e->gate || e->gate_closed)
            continue;
        ret = ksu_permanent_gate_close_and_drain(e->gate, 30000);
        if (ret) {
            pr_err("syscall_hook: drain failed nr=%d: %d; keeping dispatcher/routing\n",
                   e->nr, ret);
            errors++;
            continue;
        }
        e->gate_closed = true;
    }
    if (errors) {
        /* Skip any not-yet-closed entries on retry?  They remain open but
         * tracepoint is already stopped; retry closes them again. */
        mutex_unlock(&hooked_entries_lock);
        return -ETIMEDOUT;
    }

    /* All gates closed + drained: no module dispatcher can execute. */
    memset(syscall_hooks, 0, sizeof(syscall_hooks));
    ksu_dispatcher_nr = -1;

    for (i = 0; i < hooked_count;) {
        struct syscall_hook_entry *e = &hooked_entries[i];

        if (ksu_restore_syscall_entry_locked(e)) {
            /* Keep tracking entry; slot is on permanent closed Gate. */
            i++;
            continue;
        }
        *e = hooked_entries[--hooked_count];
    }
    mutex_unlock(&hooked_entries_lock);

    ksu_syscall_quiesced = true;
    if (ksu_detach_incomplete)
        pr_warn("syscall_hook: quiesced with %d DETACH_INCOMPLETE slot(s); permanent fallback active\n",
                ksu_detach_incomplete);
    else
        pr_info("syscall_hook: quiesced, all slots restored\n");
    return 0;
}

/* Compatibility wrapper; lifecycle calls ksu_syscall_hook_quiesce directly. */
int ksu_syscall_hook_exit(void)
{
    return ksu_syscall_hook_quiesce();
}

#endif /* __aarch64__ */
