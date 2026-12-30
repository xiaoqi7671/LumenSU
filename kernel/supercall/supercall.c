#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/err.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/slab.h>
#include <linux/syscalls.h>
#include <linux/task_work.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "uapi/supercall.h"
#include "extension/extension.h"
#include "supercall/internal.h"
#include "arch.h"
#include "util.h"
#include "core/lifecycle.h"
#include "klog.h" // IWYU pragma: keep

#define KSU_DRIVER_PERMISSION_SU_SESSION (1UL << 0)

struct ksu_driver_context {
    unsigned long permissions;
};

struct ksu_install_fd_tw {
    struct callback_head cb;
    int __user *outp;
};

static atomic_t ksu_supercall_tw_ever_queued = ATOMIC_INIT(0);
static atomic_t ksu_supercall_tw_pending = ATOMIC_INIT(0);
static DEFINE_SPINLOCK(ksu_supercall_tw_lock);
static bool ksu_supercall_accepting = true;
static bool ksu_supercall_quiescing;
static bool ksu_supercall_reboot_registered;
static bool ksu_supercall_resume_kprobe;
static bool ksu_supercall_subsystem_registered;

static int anon_ksu_release(struct inode *inode, struct file *filp)
{
    kfree(filp->private_data);
    pr_info("ksu fd released\n");
    return 0;
}

static long anon_ksu_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
    long ret;

    if (READ_ONCE(ksu_supercall_quiescing) &&
        cmd != KSU_IOCTL_PREPARE_UNLOAD && cmd != KSU_IOCTL_GET_LIFECYCLE)
        return -ESHUTDOWN;

    if (cmd != KSU_IOCTL_PREPARE_UNLOAD)
        return ksu_supercall_handle_ioctl(filp, cmd, (void __user *)arg);

    /*
     * Temporary module reference for the control callback.  The open anon fd
     * already owns a reference through anon_ksu_fops.owner; that reference is
     * only dropped by fdput()/__fput() after this callback returns to VFS, so
     * ksu_lifecycle_prepare_unload() dropping the long-term reference inside
     * the callback cannot release the last reference in module text.
     * This temporary reference is paired strictly after the handler returns.
     */
    if (!try_module_get(THIS_MODULE))
        return -ENODEV;
    ret = ksu_supercall_handle_ioctl(filp, cmd, (void __user *)arg);
    module_put(THIS_MODULE);
    return ret;
}

static const struct file_operations anon_ksu_fops = {
    .owner = THIS_MODULE,
    .unlocked_ioctl = anon_ksu_ioctl,
    .compat_ioctl = anon_ksu_ioctl,
    .release = anon_ksu_release,
};

static int ksu_install_fd_with_permissions(unsigned int fd_flags, unsigned long permissions)
{
    struct ksu_driver_context *context;
    struct file *filp;
    const char *name;
    int fd;

    context = kzalloc(sizeof(*context), GFP_KERNEL);
    if (!context)
        return -ENOMEM;

    context->permissions = permissions;
    name = permissions & KSU_DRIVER_PERMISSION_SU_SESSION ? "[ksu_driver_su]" : "[ksu_driver]";

    fd = get_unused_fd_flags(fd_flags);
    if (fd < 0) {
        pr_err("ksu_install_fd: failed to get unused fd\n");
        kfree(context);
        return fd;
    }

    filp = anon_inode_getfile(name, &anon_ksu_fops, context, O_RDWR);
    if (IS_ERR(filp)) {
        pr_err("ksu_install_fd: failed to create anon inode file\n");
        put_unused_fd(fd);
        kfree(context);
        return PTR_ERR(filp);
    }

    fd_install(fd, filp);
    pr_info("ksu fd installed: %d for pid %d\n", fd, current->pid);
    return fd;
}

int ksu_install_fd(void)
{
    return ksu_install_fd_with_permissions(O_CLOEXEC, 0);
}

int ksu_install_su_fd(void)
{
    // This descriptor must be installed after the exec into ksud.
    return ksu_install_fd_with_permissions(O_CLOEXEC, KSU_DRIVER_PERMISSION_SU_SESSION);
}

bool ksu_is_su_session_fd(const struct file *filp)
{
    const struct ksu_driver_context *context = filp->private_data;

    return context && (context->permissions & KSU_DRIVER_PERMISSION_SU_SESSION);
}

static void ksu_install_fd_tw_func(struct callback_head *cb)
{
    struct ksu_install_fd_tw *tw = container_of(cb, struct ksu_install_fd_tw, cb);
    int fd = ksu_install_fd();

    pr_info("[%d] install ksu fd: %d\n", current->pid, fd);
    if (copy_to_user(tw->outp, &fd, sizeof(fd))) {
        pr_err("install ksu fd reply err\n");
        ksu_close_fd(fd);
    }

    kfree(tw);
    atomic_dec(&ksu_supercall_tw_pending);
}

static int reboot_handler_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct pt_regs *real_regs = PT_REAL_REGS(regs);
    int magic1 = (int)PT_REGS_SYSCALL_PARM1(real_regs);
    int magic2 = (int)PT_REGS_PARM2(real_regs);

    if (magic1 == KSU_INSTALL_MAGIC1 && magic2 == KSU_INSTALL_MAGIC2) {
        struct ksu_install_fd_tw *tw;
        unsigned long arg4 = (unsigned long)PT_REGS_SYSCALL_PARM4(real_regs);
        unsigned long flags;

        tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
        if (!tw)
            return 0;

        tw->outp = (int __user *)arg4;
        tw->cb.func = ksu_install_fd_tw_func;
        /*
         * Remember that a task_work callback pointing at module text was ever
         * published, and count pending callbacks for diagnostics.  Quiesce
         * refuses unload once this flag is set because a task may not return
         * to userspace (or may already have dequeued the work before entering
         * the callback), which no inflight counter can cover.  Publication is
         * serialized with quiesce so a failed task_work_add cannot leave a
         * stale marker and quiesce cannot miss a successful publication.
         */
        spin_lock_irqsave(&ksu_supercall_tw_lock, flags);
        if (!READ_ONCE(ksu_supercall_accepting)) {
            spin_unlock_irqrestore(&ksu_supercall_tw_lock, flags);
            kfree(tw);
            return 0;
        }
        atomic_inc(&ksu_supercall_tw_pending);
        if (task_work_add(current, &tw->cb, TWA_RESUME)) {
            atomic_dec(&ksu_supercall_tw_pending);
            spin_unlock_irqrestore(&ksu_supercall_tw_lock, flags);
            kfree(tw);
            pr_warn("install fd add task_work failed\n");
        } else {
            atomic_set(&ksu_supercall_tw_ever_queued, 1);
            spin_unlock_irqrestore(&ksu_supercall_tw_lock, flags);
        }
    }

    return 0;
}

static struct kprobe reboot_kp = {
    .symbol_name = REBOOT_SYMBOL,
    .pre_handler = reboot_handler_pre,
};

static int ksu_supercall_quiesce(void)
{
    unsigned long flags;
    bool ever_queued;

    spin_lock_irqsave(&ksu_supercall_tw_lock, flags);
    ever_queued = atomic_read(&ksu_supercall_tw_ever_queued);
    if (!ever_queued) {
        WRITE_ONCE(ksu_supercall_accepting, false);
        WRITE_ONCE(ksu_supercall_quiescing, true);
    }
    spin_unlock_irqrestore(&ksu_supercall_tw_lock, flags);

    if (ever_queued) {
        int pending = atomic_read(&ksu_supercall_tw_pending);

        /* Keep accepting/ioctl state untouched: the module stays resident. */
        pr_emerg("supercall: refusing quiesce: install_fd task_work was queued (pending=%d); queued/dequeued callbacks may still reference module text\n",
                 pending);
        return -EOPNOTSUPP;
    }

    smp_mb();
    if (ksu_supercall_reboot_registered) {
        /* unregister_kprobe() synchronizes with any in-flight handler. */
        unregister_kprobe(&reboot_kp);
        ksu_supercall_reboot_registered = false;
        ksu_supercall_resume_kprobe = true;
    }
    return 0;
}

static int ksu_supercall_resume(void)
{
    unsigned long flags;
    bool need_kprobe;
    int rc;

    spin_lock_irqsave(&ksu_supercall_tw_lock, flags);
    need_kprobe = ksu_supercall_resume_kprobe;
    spin_unlock_irqrestore(&ksu_supercall_tw_lock, flags);

    if (need_kprobe) {
        rc = register_kprobe(&reboot_kp);
        if (rc) {
            pr_emerg("supercall: failed to restore reboot kprobe: %d\n", rc);
            return rc;
        }
        spin_lock_irqsave(&ksu_supercall_tw_lock, flags);
        ksu_supercall_reboot_registered = true;
        ksu_supercall_resume_kprobe = false;
        spin_unlock_irqrestore(&ksu_supercall_tw_lock, flags);
    }

    spin_lock_irqsave(&ksu_supercall_tw_lock, flags);
    WRITE_ONCE(ksu_supercall_accepting, true);
    WRITE_ONCE(ksu_supercall_quiescing, false);
    spin_unlock_irqrestore(&ksu_supercall_tw_lock, flags);
    smp_mb();
    pr_info("supercall: resumed ioctl/task_work admission\n");
    return 0;
}

static void ksu_supercall_release_state(void)
{
    ksu_supercall_cleanup_state();
}

/*
 * The supercall ioctl path can mutate the in-memory allowlist (profile
 * updates, post-fs-data load, boot-completed prune).  It therefore depends on
 * both allowlist and throne_tracker so lifecycle stops supercall before either
 * provider enters quiesce.
 */
static const char *const ksu_supercall_deps[] = {
    "allowlist", "feature", "extension", "sulog", "selinux_hide",
    "avc_spoof", "file_wrapper", "throne_tracker",
};

static const struct ksu_subsystem ksu_supercall_subsystem = {
    .name = "supercall",
    .deps = ksu_supercall_deps,
    .nr_deps = ARRAY_SIZE(ksu_supercall_deps),
    .quiesce = ksu_supercall_quiesce,
    .resume = ksu_supercall_resume,
    .release = ksu_supercall_release_state,
};

void __init ksu_supercalls_init(void)
{
    int rc;

    if (!ksu_supercall_subsystem_registered) {
        rc = ksu_lifecycle_register(&ksu_supercall_subsystem);
        if (rc) {
            pr_emerg("supercall: register lifecycle subsystem failed: %d; refusing hooks\n", rc);
            return;
        }
        ksu_supercall_subsystem_registered = true;
    }

    ksu_supercall_dump_commands();

    rc = register_kprobe(&reboot_kp);
    if (rc) {
        pr_err("reboot kprobe failed: %d\n", rc);
    } else {
        ksu_supercall_reboot_registered = true;
        pr_info("reboot kprobe registered successfully\n");
    }

}

void ksu_supercalls_exit(void)
{
    int ret = ksu_supercall_quiesce();
    if (ret)
        pr_err("supercall: exit quiesce failed: %d\n", ret);
}
