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
#include "hook/setuid_hook.h"
#include "hook/syscall_hook.h"
#include "hook/syscall_event_bridge.h"
#include "core/lifecycle.h"
#include "ksu.h"
#include "hook/permanent_gate.h"
#if defined(__riscv)
#include "hook/riscv64/syscall_regs.h"
#endif

#if defined(CONFIG_HAVE_SYSCALL_TRACEPOINTS) && defined(CONFIG_TRACEPOINTS)
static bool ksu_hook_manager_accepting;
static struct ksu_permanent_gate *ksu_sys_enter_gate;
static void *ksu_sys_enter_callback;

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
static struct ksu_permanent_gate *tp_begin_gate;
static struct ksu_permanent_gate *tp_end_gate;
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
    if (enter && READ_ONCE(enter[0].func) == ksu_sys_enter_callback) {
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

static void free_tp_probes(unsigned int count)
{
    while (count)
        unregister_kretprobe(&tp_probes[--count]);
    kfree(tp_probes);
    tp_probes = NULL;
}

static int remove_tp_probes(void)
{
    unsigned long flags;
    int ret;

    if (!tp_probes)
        return 0;

    ksu_tp_marker_lock(&flags);
    tracking = false;
    ksu_set_only_listener_locked(false);
    ksu_tp_marker_unlock(&flags);

    if (tp_begin_gate) {
        ret = ksu_permanent_gate_close_and_drain(tp_begin_gate, 30000);
        if (ret) {
            pr_err("hook_manager: tp begin gate drain failed: %d\n", ret);
            return ret;
        }
    }
    if (tp_end_gate) {
        ret = ksu_permanent_gate_close_and_drain(tp_end_gate, 30000);
        if (ret) {
            pr_err("hook_manager: tp end gate drain failed: %d\n", ret);
            return ret;
        }
    }

    free_tp_probes(TP_PROBE_COUNT);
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

    ret = ksu_permanent_gate_wrap_callback((void *)tp_change_begin, NULL, &tp_begin_gate);
    if (ret) {
        pr_warn("hook_manager: tp begin gate create failed: %d\n", ret);
        kfree(tp_probes);
        tp_probes = NULL;
        goto shared;
    }
    ret = ksu_permanent_gate_wrap_callback((void *)tp_change_end, NULL, &tp_end_gate);
    if (ret) {
        pr_warn("hook_manager: tp end gate create failed: %d\n", ret);
        kfree(tp_probes);
        tp_probes = NULL;
        goto shared;
    }

    // syscall_regfunc misses additional probes on an already enabled event
    for (i = 0; i < TP_PROBE_COUNT; i++) {
        struct kretprobe *rp = &tp_probes[i];

        rp->entry_handler = (kretprobe_entry_handler_t)ksu_permanent_gate_code(tp_begin_gate);
        rp->handler = (kretprobe_handler_t)ksu_permanent_gate_code(tp_end_gate);
        ret = register_kretprobe(rp);
        if (ret) {
            pr_warn("hook_manager: cannot track %s: %d\n", rp->kp.symbol_name, ret);
            free_tp_probes(i);
            goto shared;
        }
    }
    return;

shared:
    pr_warn("hook_manager: cannot track syscall probes, keeping syscall tracing enabled for all tasks\n");
}

static void __init start_tp_tracking(void)
{
    unsigned long flags;

    if (!tp_probes)
        return;

    ksu_tp_marker_lock(&flags);
    tracking = true;
    update_marker_mode_locked();
    ksu_tp_marker_unlock(&flags);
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
#endif

static int __init ksu_register_sys_enter(void)
{
    int ret;
    int cleanup_ret;

    init_tp_probes();
    ksu_mark_running_process();
    ret = ksu_permanent_gate_wrap_callback((void *)ksu_sys_enter_handler, NULL, &ksu_sys_enter_gate);
    if (ret) {
        pr_err("hook_manager: failed to create sys_enter gate: %d\n", ret);
        cleanup_ret = remove_tp_probes();
        ksu_unmark_all_process();
        return cleanup_ret ? cleanup_ret : ret;
    }
    ksu_sys_enter_callback = ksu_permanent_gate_code(ksu_sys_enter_gate);
    ret = register_trace_prio_sys_enter(ksu_sys_enter_callback, NULL, INT_MIN);
    if (ret) {
        pr_err("hook_manager: failed to register sys_enter tracepoint: %d\n", ret);
        /*
         * The Gate was created but never published to the tracepoint.  Close
         * and drain it so its handler no longer points at module code; the
         * permanent Gate page itself remains owned by permanent_gate (it is
         * never freed).  The registered lifecycle descriptor owns any further
         * cleanup through quiesce on rollback.
         */
        cleanup_ret = ksu_permanent_gate_close_and_drain(ksu_sys_enter_gate, 30000);
        if (cleanup_ret) {
            pr_emerg("hook_manager: failed to close unpublished sys_enter gate: %d\n",
                     cleanup_ret);
        } else {
            ksu_sys_enter_callback = NULL;
        }
        {
            int tp_ret = remove_tp_probes();
            if (!cleanup_ret)
                cleanup_ret = tp_ret;
        }
        ksu_unmark_all_process();
        return cleanup_ret ? cleanup_ret : ret;
    }

    sys_enter_registered = true;
    start_tp_tracking();
    pr_info("hook_manager: sys_enter tracepoint registered\n");
    return 0;
}
#endif

static bool ksu_hook_manager_quiesced;

static int ksu_syscall_hook_manager_quiesce(void)
{
    int failures = 0;

    if (ksu_hook_manager_quiesced)
        return 0;

    pr_info("hook_manager: quiesce\n");

    /*
     * 1. Stop new redirection and synchronize the tracepoint callback so no
     *    CPU can be inside ksu_sys_enter_handler after this point.
     */
    WRITE_ONCE(ksu_hook_manager_accepting, false);
    smp_mb();
#if defined(CONFIG_HAVE_SYSCALL_TRACEPOINTS) && defined(CONFIG_TRACEPOINTS)
    if (ksu_sys_enter_gate) {
        int ret = ksu_permanent_gate_close_and_drain(ksu_sys_enter_gate, 30000);
        if (ret) {
            pr_emerg("hook_manager: sys_enter gate drain failed: %d\n", ret);
            return ret;
        }
    }
    if (sys_enter_registered) {
        unregister_trace_sys_enter(ksu_sys_enter_callback, NULL);
        tracepoint_synchronize_unregister();
        sys_enter_registered = false;
        pr_info("hook_manager: sys_enter tracepoint unregistered\n");
    }
    {
        int ret = remove_tp_probes();
        if (ret) {
            pr_emerg("hook_manager: tp probe gate drain failed: %d\n", ret);
            return ret;
        }
        if (ksu_sys_enter_gate)
            ksu_unmark_all_process();
    }
#endif

    /*
     * 2. Close permanent syscall Gates and drain admitted dispatcher calls.
     *    A CPU that passed the tracepoint before unregister but has not yet
     *    entered the dispatcher slot is handled by the Gate's permanent
     *    fallback after close (or is counted if it entered before close).
     *    Routing table/sucompat dependencies stay alive until this succeeds.
     */
#if defined(__aarch64__)
    failures += ksu_syscall_hook_quiesce() ? 1 : 0;
    if (failures) {
        pr_emerg("hook_manager: syscall Gate drain failed; keeping routing and dependencies\n");
        return failures;
    }
#else
    /*
     * x86_64/RISC-V still use the legacy module-text syscall dispatcher.  The
     * active counter there cannot cover a CPU that already fetched the
     * dispatcher pointer before table restoration, so never claim a safe
     * quiesce on those architectures.  Keep all routing, handlers and
     * dependency resources alive; the long-term module reference stays held.
     */
    pr_emerg("hook_manager: no permanent syscall Gate on this architecture; refusing quiesce\n");
    return -EOPNOTSUPP;
#endif

    /* 3. No module dispatcher can execute now; drop routing and hook deps. */
    ksu_unregister_syscall_hook(__NR_setresuid);
    ksu_unregister_syscall_hook(__NR_execve);
    ksu_unregister_syscall_hook(__NR_execveat);
    ksu_unregister_syscall_hook(__NR_newfstatat);
    ksu_unregister_syscall_hook(__NR_faccessat);

    ksu_sucompat_exit();
    failures += ksu_setuid_hook_exit();
    if (failures) {
        pr_emerg("hook_manager: %d dependency quiesce failure(s); keeping module reference path failed\n",
                 failures);
        return failures;
    }
    ksu_hook_manager_quiesced = true;
    pr_info("hook_manager: QUIESCED\n");
    return 0;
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
        pr_emerg("hook_manager: sys_enter registration failed: %d; aborting syscall hooks\n", ret);
        return ret;
    }
#endif

    ksu_sucompat_init();
    return 0;
}

int __exit ksu_syscall_hook_manager_exit(void)
{
    return ksu_syscall_hook_manager_quiesce();
}
