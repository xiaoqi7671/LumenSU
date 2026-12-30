#ifdef __aarch64__

#include "../syscall_hook.h"

#include <linux/kallsyms.h>
#include <linux/mutex.h>
#include <linux/ptrace.h>
#include <linux/stddef.h>
#include <asm/cacheflush.h>
#include "infra/symbol_resolver.h"
#include "infra/kernel_text.h"
#include "../patch_memory.h"
#include "arch.h"
#include "klog.h" // IWYU pragma: keep

syscall_fn_t *ksu_syscall_table = NULL;
int ksu_dispatcher_nr = -1;

static ksu_syscall_hook_fn syscall_hooks[__NR_syscalls];
static bool ksu_syscall_quiesced;

/* Track all patched syscall entries for restoration.  The table points at
 * normally compiled static C callbacks (compiler-generated CFI/KCFI metadata);
 * it never points at runtime-allocated executable pages. */
struct syscall_hook_entry {
    int nr;
    syscall_fn_t orig;
};

static DEFINE_MUTEX(hooked_entries_lock);
static struct syscall_hook_entry hooked_entries[16];
static int hooked_count = 0;
static int ksu_detach_incomplete;

static int ksu_validate_syscall_orig(unsigned long addr)
{
    return ksu_validate_kernel_text_pointer(addr, "syscall_hook");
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

static int ksu_add_syscall_hook_locked(int nr, syscall_fn_t fn, syscall_fn_t *old)
{
    syscall_fn_t orig;
    int ret;

    if (!ksu_syscall_table)
        return -ENOENT;
    if (nr < 0 || nr >= __NR_syscalls)
        return -EINVAL;
    if (!fn)
        return -EINVAL;
    if (ksu_find_entry_locked(nr)) {
        pr_warn("syscall_hook: nr=%d already hooked; refusing to replace\n", nr);
        return -EEXIST;
    }
    if (hooked_count >= (int)ARRAY_SIZE(hooked_entries))
        return -ENOSPC;

    orig = READ_ONCE(ksu_syscall_table[nr]);
    ret = ksu_validate_syscall_orig((unsigned long)orig);
    if (ret)
        return ret;

    ret = ksu_patch_syscall_slot(nr, fn);
    if (ret) {
        pr_err("syscall_hook: patch nr=%d to static callback failed: %d\n", nr, ret);
        return ret;
    }

    hooked_entries[hooked_count].nr = nr;
    hooked_entries[hooked_count].orig = orig;

    if (old)
        *old = orig;
    pr_info("syscall_hook: nr=%d hooked with static callback 0x%px\n", nr, (void *)fn);
    return 0;
}

int ksu_syscall_table_hook(int nr, syscall_fn_t fn, syscall_fn_t *old)
{
    int ret;

    mutex_lock(&hooked_entries_lock);
    ret = ksu_add_syscall_hook_locked(nr, fn, old);
    if (!ret)
        hooked_count++;
    mutex_unlock(&hooked_entries_lock);
    return ret;
}

/*
 * Restore one syscall table slot.  Callers run while the module is still
 * loaded; if patch_text fails, keep the tracking entry so quiesce can stay
 * fail-closed instead of pretending the slot was restored.
 */
static int ksu_restore_syscall_entry_locked(struct syscall_hook_entry *entry)
{
    int ret;

    ret = ksu_patch_syscall_slot(entry->nr, entry->orig);
    if (ret) {
        ksu_detach_incomplete++;
        pr_err("syscall_hook: DETACH_INCOMPLETE nr=%d restore failed: %d\n", entry->nr, ret);
        return ret;
    }
    return 0;
}

int ksu_syscall_table_unhook(int nr)
{
    struct syscall_hook_entry *entry;

    mutex_lock(&hooked_entries_lock);
    entry = ksu_find_entry_locked(nr);
    if (!entry) {
        mutex_unlock(&hooked_entries_lock);
        return -ENOENT;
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

/* Unified static dispatcher: reads original NR from regs[8], dispatches to the
 * registered handler.  This function is normally compiled so its CFI/KCFI
 * type metadata matches syscall_fn_t. */
static long ksu_syscall_dispatcher_inner(const struct pt_regs *regs)
{
    int orig_nr;

    if (ksu_dispatcher_nr < 0 || regs->syscallno != ksu_dispatcher_nr)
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
        /* Retrying restore after a partial rollback must be idempotent for
         * the exact same callback, but must still reject a different one. */
        if (READ_ONCE(syscall_hooks[nr]) == fn) {
            pr_info("syscall hook for nr=%d already registered with same callback\n", nr);
            return 0;
        }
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
    ret = ksu_add_syscall_hook_locked(ni_slot, ksu_syscall_dispatcher, NULL);
    if (ret) {
        mutex_unlock(&hooked_entries_lock);
        pr_err("syscall_hook: static dispatcher install failed: %d\n", ret);
        return ret;
    }
    hooked_count++;
    mutex_unlock(&hooked_entries_lock);

    ksu_dispatcher_nr = ni_slot;
    pr_info("dispatcher installed at slot %d with static C callback\n", ksu_dispatcher_nr);
    return 0;
}

/*
 * Quiesce the syscall subsystem.
 *
 * The syscall table now contains normally compiled module function pointers.
 * Restoring a table slot does not wait for a CPU that already loaded the old
 * slot and was preempted before blr, and an inflight counter only starts after
 * entering the callback.  In addition, the sys_enter redirect can have changed
 * regs->syscallno before tracepoint unregistration while the task has not yet
 * fetched sys_call_table[nr].  There is no approved synchronous replacement
 * for that window (the sys_enter -> ni_syscall -> task_work design was
 * explicitly rejected).  Therefore, while any static callback is published in
 * sys_call_table, refuse quiesce and keep the module reference alive.  This is
 * deliberate fail-closed behavior, not a claim that unload is safe.
 */
int ksu_syscall_hook_precheck(void)
{
    bool busy;

    if (ksu_syscall_quiesced)
        return 0;
    mutex_lock(&hooked_entries_lock);
    busy = hooked_count > 0 || ksu_dispatcher_nr >= 0;
    mutex_unlock(&hooked_entries_lock);
    if (busy) {
        pr_emerg("syscall_hook: refusing quiesce: static sys_call_table callbacks cannot cover the pre-entry window; keeping module and routing alive\n");
        return -EOPNOTSUPP;
    }
    return 0;
}

int ksu_syscall_hook_quiesce(void)
{
    bool busy;

    if (ksu_syscall_quiesced)
        return 0;

    mutex_lock(&hooked_entries_lock);
    busy = hooked_count > 0 || ksu_dispatcher_nr >= 0;
    if (busy) {
        pr_emerg("syscall_hook: refusing quiesce: static sys_call_table callbacks cannot cover the pre-entry window; keeping module and routing alive\n");
        mutex_unlock(&hooked_entries_lock);
        return -EOPNOTSUPP;
    }
    memset(syscall_hooks, 0, sizeof(syscall_hooks));
    ksu_dispatcher_nr = -1;
    ksu_syscall_quiesced = true;
    mutex_unlock(&hooked_entries_lock);

    pr_info("syscall_hook: quiesced with no published sys_call_table callbacks\n");
    return 0;
}

int ksu_syscall_hook_resume(void)
{
    if (ksu_syscall_quiesced) {
        mutex_lock(&hooked_entries_lock);
        ksu_syscall_quiesced = false;
        mutex_unlock(&hooked_entries_lock);
        pr_info("syscall_hook: resumed routing table admission\n");
    }
    return 0;
}

/* Compatibility wrapper; lifecycle calls ksu_syscall_hook_quiesce directly. */
int ksu_syscall_hook_exit(void)
{
    return ksu_syscall_hook_quiesce();
}

#endif /* __aarch64__ */
