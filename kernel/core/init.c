#include <linux/export.h>
#include <linux/fs.h>
#include <linux/kobject.h>
#include <linux/module.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sizes.h>
#include <linux/workqueue.h>
#include <linux/moduleparam.h>

#include "policy/allowlist.h"
#include "policy/app_profile.h"
#include "policy/feature.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_observer.h"
#include "manager/throne_tracker.h"
#include "hook/syscall_event_bridge.h"
#include "hook/syscall_hook_manager.h"
#include "hook/lsm_hook.h"
#include "runtime/ksud.h"
#include "runtime/ksud_boot.h"
#include "feature/sulog.h"
#include "feature/mount_hide.h"
#include "supercall/supercall.h"
#include "ksu.h"
#include "infra/file_wrapper.h"
#include "selinux/selinux.h"
#include "hook/syscall_hook.h"
#include "feature/adb_root.h"
#include "feature/selinux_hide.h"
#include "feature/avc_spoof.h"
#include "feature/uts_spoof.h"
#include "feature/shell_su_adb_only.h"
#include "feature/module_blacklist.h"
#include "infra/symbol_resolver.h"
#include "preinit/preinit.h"
#include "extension/extension.h"
#include "lifecycle.h"

#ifdef CONFIG_ARM64
#include <asm/memory.h>
#include <asm/sysreg.h>
/* TCR_EL1.TG1 and TCR_EL1.T1SZ: kernel address granule and top-level size. */
#define KSU_TCR_TG1(tcr) (((tcr) >> 30) & 3)
#define KSU_TCR_T1SZ(tcr) (((tcr) >> 16) & 0x3f)
#define KSU_EXPECTED_TG1 (PAGE_SIZE == SZ_16K ? 1 : PAGE_SIZE == SZ_4K ? 2 : 3)
#endif

#if defined(__x86_64__) && !defined(CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER)
#include <asm/cpufeature.h>
#include <linux/version.h>
#ifndef X86_FEATURE_INDIRECT_SAFE
#error "FATAL: Your kernel is missing the indirect syscall bypass patches!"
#endif
#endif

// workaround for A12-5.10 kernel
// Some third-party kernel (e.g. linegaeOS) uses wrong toolchain, which supports
// CC_HAVE_STACKPROTECTOR_SYSREG while gki's toolchain doesn't.
// Therefore, ksu lkm, which uses gki toolchain, requires this __stack_chk_guard,
// while those third-party kernel can't provide.
// Thus, we manually provide it instead of using kernel's
#if defined(CONFIG_STACKPROTECTOR) &&                                                                                  \
    (defined(CONFIG_ARM64) && defined(MODULE) && !defined(CONFIG_STACKPROTECTOR_PER_TASK))
#include <linux/stackprotector.h>
#include <linux/random.h>
unsigned long __stack_chk_guard __ro_after_init __attribute__((visibility("hidden")));

__attribute__((no_stack_protector)) void __init ksu_setup_stack_chk_guard()
{
    unsigned long canary;

    /* Try to get a semi random initial value. */
    get_random_bytes(&canary, sizeof(canary));
    canary ^= LINUX_VERSION_CODE;
    canary &= CANARY_MASK;
    __stack_chk_guard = canary;
}

__attribute__((naked)) int __init kernelsu_init_early(void)
{
    asm("mov x19, x30;\n"
        "bl ksu_setup_stack_chk_guard;\n"
        "mov x30, x19;\n"
        "b kernelsu_init;\n");
}
#define NEED_OWN_STACKPROTECTOR 1
#else
#define NEED_OWN_STACKPROTECTOR 0
#endif

struct cred *ksu_cred;
bool ksu_late_loaded;

#ifdef CONFIG_KSU_DEBUG
bool allow_shell = true;
#else
bool allow_shell = false;
#endif
module_param(allow_shell, bool, 0);

bool ksu_no_custom_rc = false;
module_param_named(norc, ksu_no_custom_rc, bool, 0);

#ifdef MODULE
bool ksu_bundled = false;
module_param_named(bundled, ksu_bundled, bool, 0);
#endif

static char *spoof_release = NULL;
module_param(spoof_release, charp, 0);

static char *spoof_version = NULL;
module_param(spoof_version, charp, 0);

static int ksu_abort_partial_init(int init_error)
{
    struct ksu_lifecycle_status rollback_status;
    int rollback_ret = ksu_lifecycle_rollback_init(&rollback_status);

    if (rollback_ret) {
        /*
         * The failed registration/dispatcher state is preserved and the
         * long-term module reference is still held.  Returning success keeps
         * the module resident (ordinary rmmod returns EBUSY) instead of
         * letting the loader free a module that may still have live entries.
         */
        pr_emerg("lifecycle: rollback quiesce failed: %d; keeping module loaded fail-closed\n",
                 rollback_ret);
        return 0;
    }
    /*
     * Every registered subsystem is quiesced and no unregistered subsystem
     * published any hook before its registration.  Release private resources
     * and let the loader unload a clean module.
     */
    ksu_lifecycle_release_all();
    put_cred(ksu_cred);
    ksu_cred = NULL;
    ksu_lifecycle_abort_init();
    return init_error ?: -EINVAL;
}

int __init kernelsu_init(void)
{
    int ret;

    pr_info("welcome to KernelSU version " __stringify(KERNEL_SU_VERSION) ", package name " KSU_PACKAGE_NAME "\n");
#if defined(__x86_64__) && !defined(CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER)
    // If the kernel has the hardening patch, X86_FEATURE_INDIRECT_SAFE must be set
    if (!boot_cpu_has(X86_FEATURE_INDIRECT_SAFE)) {
        pr_alert("*************************************************************");
        pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
        pr_alert("**                                                         **");
        pr_alert("**        X86_FEATURE_INDIRECT_SAFE is not enabled!        **");
        pr_alert("**      KernelSU will abort initialization to prevent      **");
        pr_alert("**                     kernel panic.                       **");
        pr_alert("**                                                         **");
        pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
        pr_alert("*************************************************************");
        return -ENOSYS;
    }
#endif

#ifdef CONFIG_ARM64
    /*
     * vermagic does not cover the page size and ksuinit overrides it anyway.
     * If the module was built for a different granule, page table walks fail
     * and partially installed hooks can panic during init. Reject before
     * lifecycle init, symbol resolution, or any hook registration runs.
     */
    {
        unsigned long tcr = read_sysreg(tcr_el1);
        unsigned int tg1 = KSU_TCR_TG1(tcr);
        unsigned long t1sz = KSU_TCR_T1SZ(tcr);
        int expected_t1sz = VA_BITS <= 48 ? 64 - VA_BITS : -1;

        if (tg1 != KSU_EXPECTED_TG1 || (expected_t1sz >= 0 && t1sz != expected_t1sz)) {
            pr_alert("kernelsu: page table mismatch: built for %lu-byte pages, %d-bit VA (expected TG1=%u T1SZ=%d); kernel TCR_EL1=0x%lx has TG1=%u T1SZ=%lu, abort!\n",
                     PAGE_SIZE, VA_BITS, KSU_EXPECTED_TG1, expected_t1sz,
                     tcr, tg1, t1sz);
            return -EINVAL;
        }
    }
#endif

#ifdef MODULE
    ksu_late_loaded = (current->pid != 1);
#else
    ksu_late_loaded = false;
#endif

#ifdef CONFIG_KSU_DEBUG
    pr_alert("*************************************************************");
    pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
    pr_alert("**                                                         **");
    pr_alert("**         You are running KernelSU in DEBUG mode          **");
    pr_alert("**                                                         **");
    pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
    pr_alert("*************************************************************");
#endif
    if (allow_shell) {
        pr_alert("shell is allowed at init!");
    }

    ret = ksu_lifecycle_init();
    if (ret)
        return ret;

    ksu_cred = prepare_creds();
    if (!ksu_cred) {
        pr_err("prepare cred failed!\n");
        ksu_lifecycle_abort_init();
        return -ENOSYS;
    }

    pr_info("initializing symbol resolver\n");
    ksu_init_symbol_resolver();

    ret = ksu_selinux_inode_init();
    if (ret) {
        put_cred(ksu_cred);
        ksu_cred = NULL;
        ksu_lifecycle_abort_init();
        return ret;
    }

    if (spoof_release || spoof_version) {
        ksu_spoof_version(spoof_release, spoof_version);
    }

    ksu_feature_init();
    if (ksu_lifecycle_registration_failed())
        goto init_registration_failed;
    ksu_sulog_init();
    if (ksu_lifecycle_registration_failed())
        goto init_registration_failed;
    ksu_adb_root_init();
    ksu_lsm_hook_init();
    if (ksu_lifecycle_registration_failed())
        goto init_registration_failed;
    ksu_selinux_hide_init();
    if (ksu_lifecycle_registration_failed())
        goto init_registration_failed;
    ksu_avc_spoof_init();
    if (ksu_lifecycle_registration_failed())
        goto init_registration_failed;
    ksu_shell_su_adb_only_init();

    ksu_supercalls_init();
    if (ksu_lifecycle_registration_failed())
        goto init_registration_failed;
    ksu_app_profile_init();
    ksu_extension_init();
    if (ksu_lifecycle_registration_failed())
        goto init_registration_failed;
    ksu_extension_register_all();

    if (ksu_late_loaded) {
        pr_info("late load mode, skipping kprobe hooks\n");

        apply_kernelsu_rules();
        cache_sid();
        setup_ksu_cred();

        // Grant current process (ksud late-load) root
        // with KSU SELinux domain before enforcing SELinux, so it
        // can continue to access /data/app etc. after enforcement.
        escape_to_root_for_init();

        ksu_allowlist_init();
        if (ksu_lifecycle_registration_failed())
            goto init_registration_failed;
        ksu_load_allow_list();
        ksu_dynamic_manager_load();

        ksu_stop_ksud_execve_hook();
        ret = ksu_syscall_hook_manager_init();
        if (ret) {
            pr_emerg("lifecycle: syscall hook manager init failed: %d; aborting initialization\n", ret);
            return ksu_abort_partial_init(ret);
        }
        if (ksu_lifecycle_registration_failed())
            goto init_registration_failed;

        ksu_throne_tracker_init();
        if (ksu_lifecycle_registration_failed())
            goto init_registration_failed;
        if (ksu_observer_init()) {
            if (ksu_lifecycle_registration_failed())
                goto init_registration_failed;
            pr_warn("late-load: observer init failed; delayed retry scheduled\n");
        }
        ksu_file_wrapper_init();
        if (ksu_lifecycle_registration_failed())
            goto init_registration_failed;

        ksu_boot_completed = true;
        track_throne(false);

        ksu_avc_spoof_late_init();
        ksu_feature_apply_forced();
        ksu_extension_apply_forced();

        if (!getenforce()) {
            pr_info("Permissive SELinux, enforcing\n");
            setenforce(true);
        }

    } else {
        ret = ksu_syscall_hook_manager_init();
        if (ret) {
            pr_emerg("lifecycle: syscall hook manager init failed: %d; aborting initialization\n", ret);
            return ksu_abort_partial_init(ret);
        }
        if (ksu_lifecycle_registration_failed())
            goto init_registration_failed;

        ksu_allowlist_init();
        if (ksu_lifecycle_registration_failed())
            goto init_registration_failed;

        ksu_throne_tracker_init();
        if (ksu_lifecycle_registration_failed())
            goto init_registration_failed;

        ksu_ksud_init();
        if (ksu_lifecycle_registration_failed())
            goto init_registration_failed;

        ksu_preinit_init();
        if (ksu_lifecycle_registration_failed())
            goto init_registration_failed;

        ksu_file_wrapper_init();
        if (ksu_lifecycle_registration_failed())
            goto init_registration_failed;
    }

    ksu_mount_hide_start();

#ifdef MODULE
#ifndef CONFIG_KSU_DEBUG
    kobject_del(&THIS_MODULE->mkobj.kobj);
#endif
#endif
    return 0;

init_registration_failed:
    pr_emerg("lifecycle: registration failed for %s (%d); aborting initialization\n",
             ksu_lifecycle_registration_failed_name() ?: "<unknown>",
             ksu_lifecycle_registration_error());
    return ksu_abort_partial_init(ksu_lifecycle_registration_error() ?: -EINVAL);
}

void __exit kernelsu_exit(void)
{
    /*
     * module_exit() is not abortable.  Normal rmmod must never reach here
     * before PREPARE_UNLOAD made the state QUIESCED; the long-term module
     * reference enforces that.  If a forced unload bypasses module references,
     * refuse to run unsafe hook teardown and make the bypass visible.
     */
    if (!ksu_lifecycle_is_quiesced()) {
        pr_emerg("lifecycle: module_exit entered before QUIESCED; refusing unsafe cleanup\n");
        return;
    }

    /* Every subsystem was quiesced before the long-term reference was dropped.
     * This phase only releases already-stopped private/shared data and does not
     * perform un-cancellable hook restoration. */
    ksu_lifecycle_release_all();

    put_cred(ksu_cred);
}

#if NEED_OWN_STACKPROTECTOR
module_init(kernelsu_init_early);
#else
module_init(kernelsu_init);
#endif
module_exit(kernelsu_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("weishu");
MODULE_DESCRIPTION("Android KernelSU");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
MODULE_IMPORT_NS("ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#else
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
