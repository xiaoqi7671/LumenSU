#include "linux/printk.h"
#include <linux/kprobes.h>
#include <linux/tracepoint.h>
#include <asm/syscall.h>
#include <linux/ptrace.h>
#include <linux/slab.h>
#include <trace/events/syscalls.h>

#include <linux/version.h>
#include <linux/sched/task_stack.h>
#include <linux/compat.h>

#include "arch.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep
#include "hook/syscall_hook_manager.h"
#include "hook/tp_marker.h"
#include "feature/sucompat.h"
#include "feature/kernel_umount.h"
#include "hook/setuid_hook.h"
#include "hook/syscall_hook.h"
#include "hook/syscall_event_bridge.h"
#include "core/lifecycle.h"
#include "ksu.h"
#if defined(__riscv)
#include "hook/riscv64/syscall_regs.h"
#endif

/* Keep acceptance gate defined even on kernels without syscall tracepoints:
 * quiesce/rollback and the failed-init cleanup reference it unconditionally. */
static bool ksu_hook_manager_accepting;

#if defined(CONFIG_HAVE_SYSCALL_TRACEPOINTS) && defined(CONFIG_TRACEPOINTS)

// sys_enter handler: redirect hooked syscalls to the dispatcher
static void ksu_sys_enter_handler(void *data, struct pt_regs *regs, long id)
{
    if (!READ_ONCE(ksu_hook_manager_accepting))
        return;
    if (!ksu_task_marked(current))
        return;

#if defined(__x86_64__)
    if (unlikely(in_compat_syscall()))
#elif defined(__aarch64__) || defined(__riscv)
    if (unlikely(is_compat_task()))
#endif
        return;

    if (ksu_dispatcher_nr < 0)
        return;

    if (ksu_has_syscall_hook(id)) {
        struct pt_regs *current_regs = task_pt_regs(current);

#if defined(__x86_64__)
        // Stash the original syscall number in ax.
        // We use ax because it currently just holds -ENOSYS and is safe to overwrite.
        current_regs->ax = id;
        current_regs->orig_ax = ksu_dispatcher_nr;
#elif defined(__aarch64__)
        PT_REGS_ORIG_SYSCALL(current_regs) = id;
        current_regs->syscallno = ksu_dispatcher_nr;
#elif defined(__riscv)
        /* orig_a0 retains argument zero; a0 is the -ENOSYS return slot. */
        ksu_riscv_redirect_syscall(current_regs, id, ksu_dispatcher_nr);
#endif
    }
}

static bool sys_enter_registered;

#ifdef CONFIG_KRETPROBES
enum {
    TP_ADD_PROBE,
    TP_REMOVE_PROBE,
    TP_PROBE_COUNT,
};

static struct kretprobe *tp_probes;
static bool tp_probes_attached;
static unsigned int pending_changes;
static bool tracking;

static void update_marker_mode_locked(void)
{
    struct tracepoint_func *enter;
    bool ksu_only_listener;

    if (!tracking || pending_changes)
        return;

    // Both events share one syscall flag, even when only sys_exit has another listener
    rcu_read_lock();
    enter = rcu_dereference(__tracepoint_sys_enter.funcs);
    // func_add() reserves one extra slot for a NULL function
    // https://android.googlesource.com/kernel/common/+/1db959352f7b544304ad8dd38caa13a75cde388d/kernel/tracepoint.c#204
    // Check that enter[0].func is ours, then use the same test as nr_func_state()
    // A NULL enter[1].func means there is no second callback
    // https://android.googlesource.com/kernel/common/+/1db959352f7b544304ad8dd38caa13a75cde388d/kernel/tracepoint.c#301
    ksu_only_listener = false;
    if (enter && READ_ONCE(enter[0].func) == (void *)ksu_sys_enter_handler) {
        ksu_only_listener = !READ_ONCE(enter[1].func) && !rcu_access_pointer(__tracepoint_sys_exit.funcs);
    }
    rcu_read_unlock();

    ksu_set_only_listener_locked(ksu_only_listener);
}

static int tp_change_begin(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct tracepoint *tp = (struct tracepoint *)PT_REGS_PARM1(regs);
    unsigned long flags;

    if (tp != &__tracepoint_sys_enter && tp != &__tracepoint_sys_exit)
        return 1;

    // Restore all threads before the kernel publishes a new probe
    ksu_tp_marker_lock(&flags);
    pending_changes++;
    ksu_set_only_listener_locked(false);
    ksu_tp_marker_unlock(&flags);
    return 0;
}

static int tp_change_end(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    unsigned long flags;

    ksu_tp_marker_lock(&flags);
    pending_changes--;
    update_marker_mode_locked();
    ksu_tp_marker_unlock(&flags);
    return 0;
}

static void free_tp_probes(void)
{
    if (!tp_probes)
        return;
    if (tp_probes_attached) {
        unsigned int count = TP_PROBE_COUNT;

        while (count)
            unregister_kretprobe(&tp_probes[--count]);
        tp_probes_attached = false;
    }
    kfree(tp_probes);
    tp_probes = NULL;
}

static int remove_tp_probes(void)
{
    unsigned long flags;

    if (!tp_probes)
        return 0;

    ksu_tp_marker_lock(&flags);
    tracking = false;
    ksu_set_only_listener_locked(false);
    ksu_tp_marker_unlock(&flags);

    free_tp_probes();
    return 0;
}

/* Detach probes without freeing their allocation so a later rollback can
 * re-register the same kretprobe descriptors. */
static int detach_tp_probes(void)
{
    unsigned long flags;
    unsigned int count;

    if (!tp_probes || !tp_probes_attached)
        return 0;

    ksu_tp_marker_lock(&flags);
    tracking = false;
    ksu_set_only_listener_locked(false);
    ksu_tp_marker_unlock(&flags);

    count = TP_PROBE_COUNT;
    while (count)
        unregister_kretprobe(&tp_probes[--count]);
    tp_probes_attached = false;
    return 0;
}

static void __init init_tp_probes(void)
{
    const char *add_name = "tracepoint_add_func";
    unsigned int i;
    int ret;

    // LTO can inline the public registration functions into ftrace and BPF
    // GKI 5.10.43 instead inlines tracepoint_add_func into its only caller
    // https://android.googlesource.com/kernel/common/+/142d4b0ce255c0faeee56eb76cd789e9ebcd9365/kernel/tracepoint.c#390
    if (!find_kernel_symbol_exact(add_name)) {
        // The prio probe alone would miss BPF when it uses the may_exist path
        if (find_kernel_symbol_exact("tracepoint_probe_register_prio_may_exist"))
            goto shared;
        add_name = "tracepoint_probe_register_prio";
    }

    tp_probes = kcalloc(TP_PROBE_COUNT, sizeof(*tp_probes), GFP_KERNEL);
    if (!tp_probes)
        goto shared;

    tp_probes[TP_ADD_PROBE].kp.symbol_name = add_name;
    tp_probes[TP_REMOVE_PROBE].kp.symbol_name = "tracepoint_probe_unregister";

    // syscall_regfunc misses additional probes on an already enabled event
    for (i = 0; i < TP_PROBE_COUNT; i++) {
        struct kretprobe *rp = &tp_probes[i];

        rp->entry_handler = tp_change_begin;
        rp->handler = tp_change_end;
        ret = register_kretprobe(rp);
        if (ret) {
            pr_warn("hook_manager: cannot track %s: %d\n", rp->kp.symbol_name, ret);
            while (i)
                unregister_kretprobe(&tp_probes[--i]);
            kfree(tp_probes);
            tp_probes = NULL;
            goto shared;
        }
    }
    tp_probes_attached = true;
    return;

shared:
    pr_warn("hook_manager: cannot track syscall probes, keeping syscall tracing enabled for all tasks\n");
}

static void start_tp_tracking(void)
{
    unsigned long flags;

    if (!tp_probes)
        return;

    ksu_tp_marker_lock(&flags);
    tracking = true;
    update_marker_mode_locked();
    ksu_tp_marker_unlock(&flags);
}

static int resume_tp_probes(void)
{
    unsigned int i;
    int ret;

    if (!tp_probes)
        return 0;
    if (tp_probes_attached) {
        start_tp_tracking();
        return 0;
    }
    for (i = 0; i < TP_PROBE_COUNT; i++) {
        ret = register_kretprobe(&tp_probes[i]);
        if (ret) {
            pr_emerg("hook_manager: failed to restore kretprobe %u: %d\n", i, ret);
            while (i)
                unregister_kretprobe(&tp_probes[--i]);
            return ret;
        }
    }
    tp_probes_attached = true;
    start_tp_tracking();
    return 0;
}
#else
static void __init init_tp_probes(void)
{
    pr_warn("hook_manager: no kretprobes, keeping syscall tracing enabled for all tasks\n");
}

static inline void start_tp_tracking(void)
{
}
static inline int remove_tp_probes(void)
{
    return 0;
}
static inline int detach_tp_probes(void)
{
    return 0;
}
static inline int resume_tp_probes(void)
{
    return 0;
}
#endif

static int __init ksu_register_sys_enter(void)
{
    int ret;
    int cleanup_ret;

    init_tp_probes();
    ksu_mark_running_process();
    ret = register_trace_prio_sys_enter(ksu_sys_enter_handler, NULL, INT_MIN);
    if (ret) {
        pr_err("hook_manager: failed to register sys_enter tracepoint: %d\n", ret);
        cleanup_ret = remove_tp_probes();
        ksu_unmark_all_process();
        return cleanup_ret ? cleanup_ret : ret;
    }

    sys_enter_registered = true;
    start_tp_tracking();
    pr_info("hook_manager: sys_enter tracepoint registered\n");
    return 0;
}
#endif


static void ksu_syscall_hook_manager_cleanup_failed_init(void)
{
    int dispatcher_nr = READ_ONCE(ksu_dispatcher_nr);
    int ret;

    WRITE_ONCE(ksu_hook_manager_accepting, false);
    smp_mb();
#if defined(CONFIG_HAVE_SYSCALL_TRACEPOINTS) && defined(CONFIG_TRACEPOINTS)
    if (sys_enter_registered) {
        unregister_trace_sys_enter(ksu_sys_enter_handler, NULL);
        tracepoint_synchronize_unregister();
        sys_enter_registered = false;
        remove_tp_probes();
        ksu_unmark_all_process();
    }
#endif
    ksu_unregister_syscall_hook(__NR_setresuid);
    ksu_unregister_syscall_hook(__NR_execve);
    ksu_unregister_syscall_hook(__NR_execveat);
    ksu_unregister_syscall_hook(__NR_newfstatat);
    ksu_unregister_syscall_hook(__NR_faccessat);

    if (dispatcher_nr < 0)
        return;
    ret = ksu_syscall_table_unhook(dispatcher_nr);
    if (!ret) {
        WRITE_ONCE(ksu_dispatcher_nr, -1);
        return;
    }
    /*
     * The dispatcher entry is still in sys_call_table.  Keep
     * ksu_dispatcher_nr visible so lifecycle rollback / unload stays
     * fail-closed instead of releasing module text still reachable from the
     * table.
     */
    pr_emerg("hook_manager: failed to roll back dispatcher slot %d: %d; keeping module fail-closed\n",
             dispatcher_nr, ret);
}

static bool ksu_hook_manager_quiesced;
#if defined(CONFIG_HAVE_SYSCALL_TRACEPOINTS) && defined(CONFIG_TRACEPOINTS)
static bool ksu_quiesce_saved_tracepoint;
#endif

static int ksu_syscall_hook_manager_quiesce(void)
{
#if defined(__aarch64__)
    int ret;
#endif

    if (ksu_hook_manager_quiesced)
        return 0;

    /*
     * Every refusal check must happen before the first live change.  Once
     * accepting is cleared or the tracepoint is detached, this function must
     * either finish the quiesce or restore everything through resume().
     */
#if defined(__aarch64__)
    if (READ_ONCE(ksu_dispatcher_nr) >= 0) {
        pr_emerg("hook_manager: refusing quiesce: static sys_call_table dispatcher cannot cover CPUs that already fetched the old slot\n");
        return -EOPNOTSUPP;
    }
    ret = ksu_syscall_hook_precheck();
    if (ret) {
        pr_emerg("hook_manager: refusing quiesce: syscall routing table still has active hooks (%d)\n", ret);
        return ret;
    }
#else
    pr_emerg("hook_manager: no permanent syscall Gate on this architecture; refusing quiesce\n");
    return -EOPNOTSUPP;
#endif

    pr_info("hook_manager: quiesce\n");

    WRITE_ONCE(ksu_hook_manager_accepting, false);
    smp_mb();

#if defined(__aarch64__)
    ret = ksu_syscall_hook_quiesce();
    if (ret) {
        pr_emerg("hook_manager: syscall routing quiesce failed: %d; restoring acceptance\n", ret);
        WRITE_ONCE(ksu_hook_manager_accepting, true);
        smp_mb();
        return ret;
    }
#endif

#if defined(CONFIG_HAVE_SYSCALL_TRACEPOINTS) && defined(CONFIG_TRACEPOINTS)
    {
        bool had_sys_enter = sys_enter_registered;

        if (sys_enter_registered) {
            unregister_trace_sys_enter(ksu_sys_enter_handler, NULL);
            tracepoint_synchronize_unregister();
            sys_enter_registered = false;
            pr_info("hook_manager: sys_enter tracepoint unregistered\n");
        }
        detach_tp_probes();
        if (had_sys_enter)
            ksu_unmark_all_process();
        ksu_quiesce_saved_tracepoint = had_sys_enter;
    }
#endif

    /* No module dispatcher can execute now; drop routing and hook deps. */
    ksu_unregister_syscall_hook(__NR_setresuid);
    ksu_unregister_syscall_hook(__NR_execve);
    ksu_unregister_syscall_hook(__NR_execveat);
    ksu_unregister_syscall_hook(__NR_newfstatat);
    ksu_unregister_syscall_hook(__NR_faccessat);

    ksu_sucompat_exit();
    ksu_setuid_hook_exit();

    ksu_hook_manager_quiesced = true;
    pr_info("hook_manager: QUIESCED\n");
    return 0;
}

static int ksu_syscall_hook_manager_resume(void)
{
    int ret = 0;
    int rc;

    if (!ksu_hook_manager_quiesced)
        return 0;

#if defined(CONFIG_HAVE_SYSCALL_TRACEPOINTS) && defined(CONFIG_TRACEPOINTS)
    if (ksu_quiesce_saved_tracepoint) {
        ret = resume_tp_probes();
        if (ret)
            return ret;
        ksu_mark_running_process();
        ret = register_trace_prio_sys_enter(ksu_sys_enter_handler, NULL, INT_MIN);
        if (ret) {
            pr_emerg("hook_manager: failed to restore sys_enter tracepoint: %d\n", ret);
            return ret;
        }
        sys_enter_registered = true;
        ksu_quiesce_saved_tracepoint = false;
    }
#endif

#if defined(__aarch64__)
    ksu_syscall_hook_resume();
#endif

    rc = ksu_sucompat_init();
    if (rc) {
        pr_emerg("hook_manager: failed to restore sucompat feature handler: %d\n", rc);
        return rc;
    }
    rc = ksu_kernel_umount_init();
    if (rc) {
        pr_emerg("hook_manager: failed to restore kernel_umount feature handler: %d\n", rc);
        return rc;
    }

    rc = ksu_register_syscall_hook(__NR_setresuid, ksu_hook_setresuid);
    if (!rc)
        rc = ksu_register_syscall_hook(__NR_execve, ksu_hook_execve);
    if (!rc)
        rc = ksu_register_syscall_hook(__NR_execveat, ksu_hook_execveat);
    if (!rc)
        rc = ksu_register_syscall_hook(__NR_newfstatat, ksu_hook_newfstatat);
    if (!rc)
        rc = ksu_register_syscall_hook(__NR_faccessat, ksu_hook_faccessat);
    if (rc) {
        pr_emerg("hook_manager: failed to restore syscall routing hooks: %d\n", rc);
        return rc;
    }

    WRITE_ONCE(ksu_hook_manager_accepting, true);
    smp_mb();
    ksu_hook_manager_quiesced = false;
    pr_info("hook_manager: resumed routing, tracepoint and dependency entries\n");
    return 0;
}

static void ksu_syscall_hook_manager_release(void)
{
#if defined(CONFIG_HAVE_SYSCALL_TRACEPOINTS) && defined(CONFIG_TRACEPOINTS) && defined(CONFIG_KRETPROBES)
    free_tp_probes();
#endif
}

/* Normal boot: ksu_hook_execve_common() calls ksud and preinit handlers, so
 * syscall must be quiesced (drained) before either provider. */
static const char *const ksu_syscall_manager_deps_normal[] = {
    "mount_hide", "supercall", "feature", "extension", "allowlist",
    "sulog", "selinux_hide", "avc_spoof", "lsm_hook", "ksud", "preinit",
};

/* Late-load never initializes the ksud or preinit subsystems and disables
 * the ksud execve key; depending on them would make the dependency graph
 * reject an unknown subsystem. */
static const char *const ksu_syscall_manager_deps_late[] = {
    "mount_hide", "supercall", "feature", "extension", "allowlist",
    "sulog", "selinux_hide", "avc_spoof", "lsm_hook",
};

static struct ksu_subsystem ksu_syscall_manager_subsystem = {
    .name = "syscall",
    .deps = ksu_syscall_manager_deps_late,
    .nr_deps = ARRAY_SIZE(ksu_syscall_manager_deps_late),
    .quiesce = ksu_syscall_hook_manager_quiesce,
    .resume = ksu_syscall_hook_manager_resume,
    .release = ksu_syscall_hook_manager_release,
};

int __init ksu_syscall_hook_manager_init(void)
{
    int ret;

    pr_info("hook_manager: ksu_hook_manager_init called\n");

    /*
     * Register the lifecycle descriptor before publishing any syscall hook,
     * tracepoint or Gate.  A failed registration is sticky and must prevent
     * the rest of this initializer from exposing module entry points.
     */
    if (ksu_late_loaded) {
        ksu_syscall_manager_subsystem.deps = ksu_syscall_manager_deps_late;
        ksu_syscall_manager_subsystem.nr_deps = ARRAY_SIZE(ksu_syscall_manager_deps_late);
    } else {
        ksu_syscall_manager_subsystem.deps = ksu_syscall_manager_deps_normal;
        ksu_syscall_manager_subsystem.nr_deps = ARRAY_SIZE(ksu_syscall_manager_deps_normal);
    }
    /*
     * mount_hide is initialized (and registers its own subsystem) before any
     * syscall Hook is published; if it fails its sticky registration failure
     * stops this initializer before syscall hooks exist.
     */
    ksu_setuid_hook_init();
    if (ksu_lifecycle_registration_failed()) {
        pr_emerg("hook_manager: dependency registration failed; refusing syscall hooks\n");
        return -EAGAIN;
    }

    ret = ksu_lifecycle_register(&ksu_syscall_manager_subsystem);
    if (ret) {
        pr_emerg("hook_manager: lifecycle registration failed: %d; refusing hooks\n", ret);
        return ret;
    }

    /*
     * Install the permanent dispatcher Gate only after the syscall lifecycle
     * descriptor is registered.  A failure here must abort before any routing
     * handler or tracepoint is published.
     */
    ret = ksu_syscall_hook_init();
    if (ret) {
        pr_emerg("hook_manager: syscall dispatcher init failed: %d; refusing hooks\n", ret);
        return ret;
    }

    // Register syscall hooks via dispatcher
    ksu_register_syscall_hook(__NR_setresuid, ksu_hook_setresuid);
    ksu_register_syscall_hook(__NR_execve, ksu_hook_execve);
    ksu_register_syscall_hook(__NR_execveat, ksu_hook_execveat);
    ksu_register_syscall_hook(__NR_newfstatat, ksu_hook_newfstatat);
    ksu_register_syscall_hook(__NR_faccessat, ksu_hook_faccessat);

#if defined(CONFIG_HAVE_SYSCALL_TRACEPOINTS) && defined(CONFIG_TRACEPOINTS)
    WRITE_ONCE(ksu_hook_manager_accepting, true);
    smp_mb();
    ret = ksu_register_sys_enter();
    if (ret) {
        pr_emerg("hook_manager: sys_enter registration failed: %d; rolling back syscall hooks\n", ret);
        ksu_syscall_hook_manager_cleanup_failed_init();
        return ret;
    }
#endif

    ret = ksu_sucompat_init();
    if (ret) {
        pr_err("hook_manager: failed to register sucompat feature handler: %d; rolling back syscall hooks\n", ret);
        ksu_syscall_hook_manager_cleanup_failed_init();
        return ret;
    }
    return 0;
}

int __exit ksu_syscall_hook_manager_exit(void)
{
    return ksu_syscall_hook_manager_quiesce();
}
