/* SPDX-License-Identifier: GPL-2.0-only */
#if defined(__riscv)

#include "../syscall_hook.h"

#include <linux/kallsyms.h>
#include <linux/atomic.h>
#include <linux/wait.h>
#include <linux/mutex.h>
#include <asm/cacheflush.h>
#include <asm/unistd.h>
#include "infra/symbol_resolver.h"
#include "../patch_memory.h"
#include "arch.h"
#include "klog.h" // IWYU pragma: keep
#include "syscall_regs.h"

syscall_fn_t *ksu_syscall_table = NULL;
int ksu_dispatcher_nr = -1;

// Hook registration table: read with READ_ONCE from tracepoint/dispatcher
// context, written with WRITE_ONCE from init/exit context.
static ksu_syscall_hook_fn syscall_hooks[__NR_syscalls];

/* In-flight dispatcher count: ksu_syscall_hook_exit waits for this to drain
 * before clearing syscall_hooks, because handlers may sleep. */
static atomic_t ksu_dispatcher_active = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(ksu_dispatcher_wq);

// Track all hooked syscall entries for restoration.
// Protected by hooked_entries_lock.
struct syscall_hook_entry {
    int nr;
    syscall_fn_t orig;
};

static DEFINE_MUTEX(hooked_entries_lock);
static struct syscall_hook_entry hooked_entries[16];
static int hooked_count = 0;

static int patch_syscall_table(int nr, syscall_fn_t fn)
{
    if (ksu_syscall_table == NULL)
        return -ENOENT;
    if (nr < 0 || nr >= __NR_syscalls)
        return -EINVAL;

    pr_info("patch syscall %d, 0x%lx -> 0x%lx\n", nr, (unsigned long)READ_ONCE(ksu_syscall_table[nr]),
            (unsigned long)fn);

    if (ksu_patch_text(&ksu_syscall_table[nr], &fn, sizeof(fn), KSU_PATCH_TEXT_FLUSH_DCACHE)) {
        pr_err("patch syscall %d failed\n", nr);
        return -EIO;
    }

    return 0;
}

// Direct syscall table patching: overwrite syscall_table[nr] with fn,
// save original to *old, and record for restoration at module exit.
int ksu_syscall_table_hook(int nr, syscall_fn_t fn, syscall_fn_t *old)
{
    int ret, i;
    bool found = false;

    if (ksu_syscall_table == NULL)
        return -ENOENT;
    if (nr < 0 || nr >= __NR_syscalls) {
        pr_info("invalid nr: %d\n", nr);
        return -EINVAL;
    }

    mutex_lock(&hooked_entries_lock);

    syscall_fn_t orig = READ_ONCE(ksu_syscall_table[nr]);

    for (i = 0; i < hooked_count; i++) {
        if (hooked_entries[i].nr == nr) {
            found = true;
            break;
        }
    }
    if (!found && hooked_count >= ARRAY_SIZE(hooked_entries)) {
        pr_err("hooked_entries full, cannot hook syscall %d\n", nr);
        mutex_unlock(&hooked_entries_lock);
        return -ENOSPC;
    }

    ret = patch_syscall_table(nr, fn);
    if (ret) {
        mutex_unlock(&hooked_entries_lock);
        return ret;
    }

    if (!found) {
        hooked_entries[hooked_count].nr = nr;
        hooked_entries[hooked_count].orig = orig;
        hooked_count++;
    }
    if (old)
        *old = orig;

    mutex_unlock(&hooked_entries_lock);
    return 0;
}

// Restore syscall_table[nr] to its original value.  Returns 0 only when the
// table entry was actually restored and removed from the tracking list.
int ksu_syscall_table_unhook(int nr)
{
    int i, ret;

    if (ksu_syscall_table == NULL)
        return -ENOENT;
    if (nr < 0 || nr >= __NR_syscalls)
        return -EINVAL;

    mutex_lock(&hooked_entries_lock);

    for (i = 0; i < hooked_count; i++) {
        if (hooked_entries[i].nr == nr) {
            syscall_fn_t orig = hooked_entries[i].orig;

            ret = patch_syscall_table(nr, orig);
            if (ret) {
                pr_err("unhook syscall %d failed: %d; keeping tracking entry\n", nr, ret);
                mutex_unlock(&hooked_entries_lock);
                return ret;
            }
            // Remove entry by swapping with last
            hooked_entries[i] = hooked_entries[--hooked_count];
            mutex_unlock(&hooked_entries_lock);
            pr_info("unhooked syscall %d\n", nr);
            return 0;
        }
    }

    mutex_unlock(&hooked_entries_lock);
    pr_warn("syscall %d not found in hooked entries\n", nr);
    return -ENOENT;
}
}

static int __init ksu_find_ni_syscall_slots(int *out_slots, int max_slots)
{
    unsigned long ni_syscall;
    int i, count = 0;

    if (!ksu_syscall_table || max_slots <= 0)
        return 0;

    ni_syscall = (unsigned long)ksu_resolve_symbol_for_functable_hook("__riscv_sys_ni_syscall");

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

/* The tracepoint saves the original NR in the return slot a0 and redirects
 * a7. Argument zero remains in orig_a0, just as for a normal RISC-V syscall.
 */
static long __nocfi ksu_syscall_dispatcher_inner(const struct pt_regs *regs)
{
    /* Restore the trap state before the real handler (and signal restart)
     * sees it. Do not use a user argument register as scratch storage.
     */
    int orig_nr = ksu_riscv_restore_syscall((struct pt_regs *)regs, ksu_dispatcher_nr, __NR_syscalls);
    if (orig_nr < 0)
        return orig_nr;

    if (likely(orig_nr >= 0 && orig_nr < __NR_syscalls)) {
        ksu_syscall_hook_fn fn = READ_ONCE(syscall_hooks[orig_nr]);
        if (likely(fn))
            return fn(orig_nr, regs);
    }

    /* A hook may have been removed after sys_enter selected this dispatcher. */
    return ksu_syscall_table[orig_nr](regs);
}

static long __nocfi ksu_syscall_dispatcher(const struct pt_regs *regs)
{
    long ret;

    atomic_inc(&ksu_dispatcher_active);
    ret = ksu_syscall_dispatcher_inner(regs);
    if (atomic_dec_and_test(&ksu_dispatcher_active))
        wake_up_all(&ksu_dispatcher_wq);
    return ret;
}

// Register a handler into the dispatcher's routing table.
// Does not modify the syscall table; the dispatcher slot is shared by all hooks.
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

// Remove a handler from the dispatcher's routing table.
// The syscall table is not touched — only the dispatcher stops routing this nr.
void ksu_unregister_syscall_hook(int nr)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return;
    WRITE_ONCE(syscall_hooks[nr], NULL);
    pr_info("unregistered syscall hook for nr=%d\n", nr);
}

bool ksu_has_syscall_hook(int nr)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return false;
    return READ_ONCE(syscall_hooks[nr]) != NULL;
}

void __init ksu_syscall_hook_init(void)
{
    int ni_slot, ret;

    memset(syscall_hooks, 0, sizeof(syscall_hooks));

    ksu_syscall_table = (syscall_fn_t *)ksu_resolve_symbol_for_functable_hook("sys_call_table");
    pr_info("sys_call_table=0x%lx", (unsigned long)ksu_syscall_table);

    if (!ksu_syscall_table)
        return;

    // Find one ni_syscall slot for the dispatcher
    if (ksu_find_ni_syscall_slots(&ni_slot, 1) < 1) {
        pr_err("failed to find ni_syscall slot for dispatcher\n");
        return;
    }

    ret = ksu_syscall_table_hook(ni_slot, ksu_syscall_dispatcher, NULL);
    if (ret) {
        pr_err("failed to install syscall dispatcher at slot %d: %d\n", ni_slot, ret);
        ksu_dispatcher_nr = -1;
        return;
    }
    ksu_dispatcher_nr = ni_slot;
    pr_info("dispatcher installed at slot %d\n", ksu_dispatcher_nr);
}

int __exit ksu_syscall_hook_exit(void)
{
    int i, failed = 0;

    if (!ksu_syscall_table)
        goto clear_state;

    // Restore all patched syscall table entries while the dispatcher and hook
    // table remain intact.  Failed entries stay in the tracking list and the
    // dispatcher state is NOT cleared: a syscall table slot may still point at
    // module code, so callers must see that the teardown is incomplete.
    mutex_lock(&hooked_entries_lock);
    for (i = 0; i < hooked_count;) {
        int nr = hooked_entries[i].nr;
        syscall_fn_t orig = hooked_entries[i].orig;

        pr_info("restore syscall %d to 0x%lx\n", nr, (unsigned long)orig);
        if (ksu_patch_text(&ksu_syscall_table[nr], &orig, sizeof(orig), KSU_PATCH_TEXT_FLUSH_DCACHE)) {
            pr_err("restore syscall %d failed; keeping tracking entry\n", nr);
            failed++;
            i++;
            continue;
        }
        // Remove this restored entry by swapping with the last pending one.
        hooked_entries[i] = hooked_entries[--hooked_count];
    }
    mutex_unlock(&hooked_entries_lock);

    if (failed) {
        pr_emerg("syscall_hook: %d syscall table hook(s) could not be restored; keeping dispatcher state\n",
                 failed);
        return failed;
    }

clear_state:
    // All table entries that pointed into this module have been restored.  The
    // tracepoint was unregistered and synchronized by the caller, so no new
    // redirection reaches the dispatcher.  Wait for dispatchers already inside
    // the function (handlers may sleep) before invalidating syscall_hooks.
    // NOTE: this count cannot cover a CPU that already loaded the dispatcher
    // function pointer before table restoration but has not yet entered it;
    // stop_machine() does not provide that guarantee.  Do not treat this wait
    // as proof that all post-restore callers are gone.
    wait_event(ksu_dispatcher_wq, atomic_read(&ksu_dispatcher_active) == 0);
    memset(syscall_hooks, 0, sizeof(syscall_hooks));
    ksu_dispatcher_nr = -1;

    pr_info("all syscall hooks restored\n");
    return 0;
}

#endif /* __riscv */