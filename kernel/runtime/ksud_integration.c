#include "feature/selinux_hide.h"
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <asm/current.h>
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/version.h>
#include <linux/input-event-codes.h>
#include <linux/kprobes.h>
#include <linux/printk.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/namei.h>
#include <linux/workqueue.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/gfp.h>
#include "core/lifecycle.h"
#include <linux/uio.h>
#include <linux/stat.h>

#include "arch.h"
#include "klog.h" // IWYU pragma: keep
#include "ksu.h"
#include "runtime/ksud.h"
#include "runtime/ksud_boot.h"
#include "policy/feature.h"
#include "feature/module_blacklist.h"
#include "selinux/selinux.h"
#include "hook/syscall_hook.h"
#include "hook/syscall_event_bridge.h"
#include "preinit/preinit.h"

// clang-format off
static const char KERNEL_SU_RC[] =
    "\n"
    "on post-fs-data\n"
    "    start logd\n"
    // We should wait for the post-fs-data finish
    "    exec u:r:" KERNEL_SU_DOMAIN ":s0 root -- " KSUD_PATH " post-fs-data\n"
    "\n"
    "on nonencrypted\n"
    "    exec u:r:" KERNEL_SU_DOMAIN ":s0 root -- " KSUD_PATH " services\n"
    "\n"
    "on property:vold.decrypt=trigger_restart_framework\n"
    "    exec u:r:" KERNEL_SU_DOMAIN ":s0 root -- " KSUD_PATH " services\n"
    "\n"
    "on property:sys.boot_completed=1\n"
    "    exec u:r:" KERNEL_SU_DOMAIN ":s0 root -- " KSUD_PATH " boot-completed\n"
    "\n"
    "\n";
// clang-format on

static void stop_init_rc_hook();
static void stop_execve_hook();

static struct work_struct stop_input_hook_work;

#define MAX_ARG_STRINGS 0x7FFFFFFF
struct user_arg_ptr {
#ifdef CONFIG_COMPAT
    bool is_compat;
#endif
    union {
        const char __user *const __user *native;
#ifdef CONFIG_COMPAT
        const compat_uptr_t __user *compat;
#endif
    } ptr;
};

static const char __user *get_user_arg_ptr(struct user_arg_ptr argv, int nr)
{
    const char __user *native;

#ifdef CONFIG_COMPAT
    if (unlikely(argv.is_compat)) {
        compat_uptr_t compat;

        if (get_user(compat, argv.ptr.compat + nr))
            return ERR_PTR(-EFAULT);

        return compat_ptr(compat);
    }
#endif

    if (get_user(native, argv.ptr.native + nr))
        return ERR_PTR(-EFAULT);

    return native;
}

/*
 * count() counts the number of strings in array ARGV.
 */

/*
 * Make sure old GCC compiler can use __maybe_unused,
 * Test passed in 4.4.x ~ 4.9.x when use GCC.
 */

static int __maybe_unused count(struct user_arg_ptr argv, int max)
{
    int i = 0;

    if (argv.ptr.native != NULL) {
        for (;;) {
            const char __user *p = get_user_arg_ptr(argv, i);

            if (!p)
                break;

            if (IS_ERR(p))
                return -EFAULT;

            if (i >= max)
                return -E2BIG;
            ++i;

            if (fatal_signal_pending(current))
                return -ERESTARTNOHAND;
        }
    }
    return i;
}

static bool check_argv(struct user_arg_ptr argv, int index, const char *expected, char *buf, size_t buf_len)
{
    const char __user *p;
    int argc;

    argc = count(argv, MAX_ARG_STRINGS);
    if (argc <= index)
        return false;

    p = get_user_arg_ptr(argv, index);
    if (!p || IS_ERR(p))
        goto fail;

    if (strncpy_from_user_nofault(buf, p, buf_len) <= 0)
        goto fail;

    buf[buf_len - 1] = '\0';
    return !strcmp(buf, expected);

fail:
    pr_err("check_argv failed\n");
    return false;
}

void ksu_handle_execveat_ksud(const char *path, struct user_arg_ptr *argv)
{
    static const char app_process[] = "/system/bin/app_process";
    static bool first_zygote = true;

    /* This applies to versions Android 10+ */
    static const char system_bin_init[] = "/system/bin/init";
    static bool init_second_stage_executed = false;

    // https://cs.android.com/android/platform/superproject/+/android-16.0.0_r2:system/core/init/main.cpp;l=77
    if (unlikely(!memcmp(path, system_bin_init, sizeof(system_bin_init) - 1) && argv)) {
        char buf[16];
        if (!init_second_stage_executed && check_argv(*argv, 1, "second_stage", buf, sizeof(buf))) {
            pr_info("/system/bin/init second_stage executed\n");
            ksu_preinit_release();
            ksu_selinux_hide_handle_second_stage();
            apply_kernelsu_rules();
            cache_sid();
            setup_ksu_cred();
            // after apply_kernelsu_rules, so that selinux_hide has its sepolicy backup
            ksu_feature_apply_forced();
            // Not earlier: a blocked module failing to load in first stage
            // init is fatal, ksuinit uses modules.blocklist for that instead.
            ksu_module_blacklist_apply();
            init_second_stage_executed = true;
        }
    }

    if (unlikely(first_zygote && !memcmp(path, app_process, sizeof(app_process) - 1) && argv)) {
        char buf[16];
        if (check_argv(*argv, 1, "-Xzygote", buf, sizeof(buf))) {
            pr_info("exec zygote, /data prepared, second_stage: %d\n", init_second_stage_executed);
            ksu_preinit_release();
            on_post_fs_data();
            first_zygote = false;
            ksu_stop_ksud_execve_hook();
        }
    }
}

static ssize_t (*orig_read)(struct file *, char __user *, size_t, loff_t *);
static ssize_t (*orig_read_iter)(struct kiocb *, struct iov_iter *);
static struct file_operations *fops_proxy;
static bool input_event_registered;
static bool stop_input_hook_work_inited;
static bool ksud_subsystem_registered;
static bool ksud_subsystem_init_done;
static DEFINE_MUTEX(ksud_input_lock);
static DEFINE_SPINLOCK(ksud_stop_lock);
static bool ksud_quiescing;
static bool input_hook_stopped;
static bool ksud_quiesce_active;
static bool ksud_resume_input_hook;
static bool ksud_resume_read_hook;
static bool ksud_resume_fstat_hook;
static ssize_t ksu_rc_pos = 0;
const size_t ksu_rc_len = sizeof(KERNEL_SU_RC) - 1;

// Prefer /metadata/vold, else /metadata/watchdog, else /metadata.
#define MODULE_RC_PATH_VOLD "/metadata/vold/ksu/modules.rc"
#define MODULE_RC_PATH_WATCHDOG "/metadata/watchdog/ksu/modules.rc"
#define MODULE_RC_PATH_DEFAULT "/metadata/ksu/modules.rc"
static char *module_rc_buf;
static size_t module_rc_len;
static ssize_t module_rc_pos;

static struct file *open_module_rc(const char **chosen_path)
{
    struct file *f = filp_open(MODULE_RC_PATH_VOLD, O_RDONLY, 0);
    if (!IS_ERR(f)) {
        *chosen_path = MODULE_RC_PATH_VOLD;
        return f;
    }
    f = filp_open(MODULE_RC_PATH_WATCHDOG, O_RDONLY, 0);
    if (!IS_ERR(f)) {
        *chosen_path = MODULE_RC_PATH_WATCHDOG;
        return f;
    }
    f = filp_open(MODULE_RC_PATH_DEFAULT, O_RDONLY, 0);
    if (!IS_ERR(f)) {
        *chosen_path = MODULE_RC_PATH_DEFAULT;
        return f;
    }
    *chosen_path = MODULE_RC_PATH_DEFAULT;
    return f;
}

static void load_module_rc_once(void)
{
    static bool loaded = false;
    struct file *f;
    const char *path = NULL;
    loff_t pos = 0;
    ssize_t r;
    size_t fsize;
    const struct cred *old_cred;

    if (loaded)
        return;
    loaded = true;
    if (ksu_no_custom_rc) {
        pr_info("custom rc is disabled\n");
        return;
    }

    old_cred = override_creds(ksu_cred);

    f = open_module_rc(&path);
    if (IS_ERR(f)) {
        pr_info("module rc: open %s failed: %ld\n", path, PTR_ERR(f));
        goto out_revert_creds;
    }

    if (!S_ISREG(file_inode(f)->i_mode)) {
        pr_warn("module rc: %s is not a regular file\n", path);
        goto out_close_file;
    }

    fsize = i_size_read(file_inode(f));
    if (fsize == 0) {
        pr_warn("module rc: skip empty module rc\n");
        goto out_close_file;
    }

    module_rc_buf = kvmalloc(fsize, GFP_KERNEL);
    if (!module_rc_buf) {
        pr_err("module rc: alloc %zu failed\n", fsize);
        goto out_close_file;
    }

    r = kernel_read(f, module_rc_buf, fsize, &pos);

    if (r <= 0) {
        pr_err("module rc: read failed: %zd\n", r);
        kvfree(module_rc_buf);
        module_rc_buf = NULL;
        goto out_close_file;
    }

    module_rc_len = r;
    pr_info("module rc: loaded %zu bytes from %s\n", module_rc_len, path);

out_close_file:
    filp_close(f, NULL);

out_revert_creds:
    revert_creds(old_cred);
}

static void free_module_rc(void)
{
    kvfree(module_rc_buf);
    module_rc_buf = NULL;
    module_rc_len = 0;
}

// https://cs.android.com/android/platform/superproject/main/+/main:system/core/init/parser.cpp;l=144;drc=61197364367c9e404c7da6900658f1b16c42d0da
// https://cs.android.com/android/platform/superproject/main/+/main:system/libbase/file.cpp;l=241-243;drc=61197364367c9e404c7da6900658f1b16c42d0da
// The system will read init.rc file until EOF, whenever read() returns 0,
// so we begin append ksu rc when we meet EOF.

static ssize_t read_proxy(struct file *file, char __user *buf, size_t count, loff_t *pos)
{
    ssize_t ret = 0;
    size_t append_count;
    if (ksu_rc_pos && ksu_rc_pos < ksu_rc_len)
        goto append_ksu_rc;
    if (ksu_rc_pos >= ksu_rc_len && module_rc_pos < module_rc_len)
        goto append_module_rc;

    ret = orig_read(file, buf, count, pos);
    if (ret != 0) {
        return ret;
    }
    if (ksu_rc_pos >= ksu_rc_len && module_rc_pos >= module_rc_len) {
        return ret;
    }
    pr_info("read_proxy: orig read finished, start append rc\n");

append_ksu_rc:
    if (ksu_rc_pos < ksu_rc_len) {
        append_count = ksu_rc_len - ksu_rc_pos;
        if (append_count > count - ret)
            append_count = count - ret;
        // copy_to_user returns the number of bytes that could not be copied
        if (copy_to_user(buf + ret, KERNEL_SU_RC + ksu_rc_pos, append_count)) {
            pr_info("read_proxy: append error, totally appended %ld\n", ksu_rc_pos);
            return ret;
        }
        pr_info("read_proxy: append static %zu\n", append_count);
        ksu_rc_pos += append_count;
        ret += append_count;
        if (ksu_rc_pos == ksu_rc_len)
            pr_info("read_proxy: static append done\n");
    }

append_module_rc:
    if (module_rc_pos < module_rc_len && (size_t)ret < count) {
        append_count = module_rc_len - module_rc_pos;
        if (append_count > count - ret)
            append_count = count - ret;
        if (copy_to_user(buf + ret, module_rc_buf + module_rc_pos, append_count)) {
            pr_info("read_proxy: module append error, totally appended %zd\n", module_rc_pos);
            return ret;
        }
        pr_info("read_proxy: append module %zu\n", append_count);
        module_rc_pos += append_count;
        ret += append_count;
        if (module_rc_pos == (ssize_t)module_rc_len) {
            pr_info("read_proxy: module append done\n");
            free_module_rc();
        }
    }

    return ret;
}

static ssize_t read_iter_proxy(struct kiocb *iocb, struct iov_iter *to)
{
    ssize_t ret = 0;
    size_t append_count;
    if (ksu_rc_pos && ksu_rc_pos < ksu_rc_len)
        goto append_ksu_rc;
    if (ksu_rc_pos >= ksu_rc_len && module_rc_pos < module_rc_len)
        goto append_module_rc;

    ret = orig_read_iter(iocb, to);
    if (ret != 0) {
        return ret;
    }
    if (ksu_rc_pos >= ksu_rc_len && module_rc_pos >= module_rc_len) {
        return ret;
    }
    pr_info("read_iter_proxy: orig read finished, start append rc\n");

append_ksu_rc:
    if (ksu_rc_pos < ksu_rc_len) {
        // copy_to_iter returns the number of bytes successfully copied
        append_count = copy_to_iter(KERNEL_SU_RC + ksu_rc_pos, ksu_rc_len - ksu_rc_pos, to);
        if (!append_count) {
            pr_info("read_iter_proxy: append error, totally appended %ld\n", ksu_rc_pos);
            return ret;
        }
        pr_info("read_iter_proxy: append static %zu\n", append_count);
        ksu_rc_pos += append_count;
        ret += append_count;
        if (ksu_rc_pos == ksu_rc_len) {
            pr_info("read_iter_proxy: static append done\n");
        }
    }

append_module_rc:
    if (module_rc_pos < module_rc_len) {
        append_count = copy_to_iter(module_rc_buf + module_rc_pos, module_rc_len - module_rc_pos, to);
        if (!append_count) {
            pr_info("read_iter_proxy: module append error, appended %zd\n", module_rc_pos);
            return ret;
        }
        pr_info("read_iter_proxy: append module %zu\n", append_count);
        module_rc_pos += append_count;
        ret += append_count;
        if (module_rc_pos == (ssize_t)module_rc_len) {
            pr_info("read_iter_proxy: module append done\n");
            free_module_rc();
        }
    }
    return ret;
}

static bool is_init_rc(struct file *fp)
{
    if (strcmp(current->comm, "init")) {
        // we are only interest in `init` process
        return false;
    }

    if (!d_is_reg(fp->f_path.dentry)) {
        return false;
    }

    // Bind mounts retain the source dentry name, so match the mounted path.
    char path[256];
    char *dpath = d_path(&fp->f_path, path, sizeof(path));

    if (IS_ERR(dpath)) {
        return false;
    }

    if (strcmp(dpath, "/system/etc/init/hw/init.rc")) {
        return false;
    }

    return true;
}

static void ksu_install_rc_hook(struct file *file)
{
    if (READ_ONCE(ksud_quiescing))
        return;
    if (!is_init_rc(file)) {
        return;
    }

    // we only process the first read
    static bool rc_hooked = false;
    if (rc_hooked) {
        // we don't need these hooks, unregister it!

        return;
    }
    rc_hooked = true;
    stop_init_rc_hook();

    // now we can sure that the init process is reading
    // `/system/etc/init/init.rc`

    load_module_rc_once();

    pr_info("read init.rc, comm: %s, rc_count: %zu, module_rc: %zu\n", current->comm, ksu_rc_len, module_rc_len);

    // Now we need to proxy the read and modify the result!
    // We can not modify the source file_operations directly (read-only memory).
    // Install a copied fops with normally compiled static C read/read_iter
    // callbacks and this module as its owner.  replace_fops() takes the owner
    // reference for this open file; closing the file drops it from kernel VFS
    // code, so the wrapper file itself keeps module text resident even after
    // quiesce.  The copy page is intentionally never freed (as before).
    orig_read = READ_ONCE(file->f_op->read);
    orig_read_iter = READ_ONCE(file->f_op->read_iter);
    if (!fops_proxy) {
        fops_proxy = (struct file_operations *)__get_free_page(GFP_KERNEL);
        if (!fops_proxy) {
            pr_err("ksud: allocate permanent fops proxy failed\n");
            return;
        }
    }
    memcpy(fops_proxy, file->f_op, sizeof(struct file_operations));
    fops_proxy->owner = THIS_MODULE;
    if (orig_read)
        fops_proxy->read = read_proxy;
    if (orig_read_iter)
        fops_proxy->read_iter = read_iter_proxy;
    smp_wmb();
    replace_fops(file, fops_proxy);
}

static void ksu_handle_sys_read(unsigned int fd, char __user **buf_ptr, size_t *count_ptr)
{
    struct file *file = fget(fd);
    if (!file) {
        return;
    }
    ksu_install_rc_hook(file);
    fput(file);
}

static unsigned int volumedown_pressed_count = 0;
static unsigned int volumeup_pressed_count = 0;

static bool is_volumedown_enough(unsigned int count)
{
    return count >= 3;
}

static bool is_volumeup_enough(unsigned int count)
{
    return count >= 3;
}

int ksu_handle_input_handle_event(unsigned int *type, unsigned int *code, int *value)
{
    if (*type == EV_KEY && *code == KEY_VOLUMEDOWN) {
        int val = *value;
        if (val) {
            // key pressed, count it
            volumedown_pressed_count += 1;
            if (is_volumedown_enough(volumedown_pressed_count)) {
                ksu_stop_input_hook_runtime();
            }
        }
    }

    if (*type == EV_KEY && *code == KEY_VOLUMEUP) {
        int val = *value;
        if (val) {
            // key pressed, count it
            volumeup_pressed_count += 1;
            if (is_volumeup_enough(volumeup_pressed_count)) {
                ksu_stop_input_hook_runtime();
            }
        }
    }

    return 0;
}

bool ksu_is_fastbootd_requested(void)
{
    return !ksu_boot_completed && is_volumeup_enough(volumeup_pressed_count);
}

bool ksu_is_safe_mode()
{
    static bool safe_mode = false;
    if (safe_mode) {
        // don't need to check again, userspace may call multiple times
        return true;
    }

    if (ksu_late_loaded) {
        return false;
    }

    // stop hook first!
    ksu_stop_input_hook_runtime();

    pr_info("volumedown_pressed_count: %d\n", volumedown_pressed_count);
    if (is_volumedown_enough(volumedown_pressed_count)) {
        // pressed over 3 times
        pr_info("KEY_VOLUMEDOWN pressed max times, safe mode detected!\n");
        safe_mode = true;
        return true;
    }

    return false;
}

static void ksu_execve_hook_ksud_common(const char __user *filename_user, const char __user *const __user *argv_user)
{
    struct user_arg_ptr argv = { .ptr.native = argv_user };
    char path[32];
    long ret;
    unsigned long addr;
    const char __user *fn;

    if (!filename_user)
        return;

    addr = untagged_addr((unsigned long)filename_user);
    fn = (const char __user *)addr;

    memset(path, 0, sizeof(path));
    ret = strncpy_from_user(path, fn, 32);
    if (ret < 0) {
        pr_err("Access filename failed for execve_handler_pre\n");
        return;
    }

    ksu_handle_execveat_ksud(path, &argv);
}

void ksu_execve_hook_ksud(const struct pt_regs *regs)
{
    const char __user *filename_user = (const char __user *)PT_REGS_SYSCALL_PARM1(regs);
    const char __user *const __user *argv_user = (const char __user *const __user *)PT_REGS_PARM2(regs);

    ksu_execve_hook_ksud_common(filename_user, argv_user);
}

void ksu_execveat_hook_ksud(const struct pt_regs *regs)
{
    const char __user *filename_user = (const char __user *)PT_REGS_PARM2(regs);
    const char __user *const __user *argv_user = (const char __user *const __user *)PT_REGS_PARM3(regs);

    ksu_execve_hook_ksud_common(filename_user, argv_user);
}

static long (*orig_sys_read)(const struct pt_regs *regs);
static long ksu_sys_read(const struct pt_regs *regs)
{
    unsigned int fd = PT_REGS_SYSCALL_PARM1(regs);
    char __user **buf_ptr = (char __user **)&PT_REGS_PARM2(regs);
    size_t *count_ptr = (size_t *)&PT_REGS_PARM3(regs);

    ksu_handle_sys_read(fd, buf_ptr, count_ptr);
    return orig_sys_read(regs);
}

static long (*orig_sys_fstat)(const struct pt_regs *regs);
static long ksu_sys_fstat(const struct pt_regs *regs)
{
    unsigned int fd = PT_REGS_SYSCALL_PARM1(regs);
    void __user *statbuf = (void __user *)PT_REGS_PARM2(regs);
    bool is_rc = false;
    long ret;

    struct file *file = fget(fd);
    if (file) {
        if (is_init_rc(file)) {
            pr_info("stat init.rc");
            is_rc = true;
            load_module_rc_once();
        }
        fput(file);
    }

    ret = orig_sys_fstat(regs);

    if (is_rc) {
        void __user *st_size_ptr = statbuf + offsetof(struct stat, st_size);
        long size, new_size;
        size_t extra = ksu_rc_len + module_rc_len;
        if (!copy_from_user_nofault(&size, st_size_ptr, sizeof(long))) {
            new_size = size + extra;
            pr_info("adding rc len: %ld -> %ld (static=%zu module=%zu)", size, new_size, ksu_rc_len, module_rc_len);
            if (!copy_to_user_nofault(st_size_ptr, &new_size, sizeof(long))) {
                pr_info("added rc len");
            } else {
                pr_err("add rc len failed: statbuf 0x%lx", (unsigned long)st_size_ptr);
            }
        } else {
            pr_err("read statbuf 0x%lx failed", (unsigned long)st_size_ptr);
        }
    }

    return ret;
}

static int input_handle_event_handler_pre(struct kprobe *p, struct pt_regs *regs)
{
    unsigned int *type = (unsigned int *)&PT_REGS_PARM2(regs);
    unsigned int *code = (unsigned int *)&PT_REGS_PARM3(regs);
    int *value = (int *)&PT_REGS_CCALL_PARM4(regs);
    return ksu_handle_input_handle_event(type, code, value);
}

static struct kprobe input_event_kp = {
    .symbol_name = "input_event",
    .pre_handler = input_handle_event_handler_pre,
};

static void do_stop_input_hook(struct work_struct *work)
{
    mutex_lock(&ksud_input_lock);
    if (input_event_registered) {
        unregister_kprobe(&input_event_kp);
        input_event_registered = false;
        /*
         * This is a runtime permanent stop request, not a lifecycle quiesce.
         * Do not set ksud_resume_input_hook here: if a lifecycle quiesce
         * drains this work item while rolling back, it must restore only
         * resources that the quiesce itself removed, not resurrect a hook
         * that the runtime intentionally stopped.
         */
    }
    mutex_unlock(&ksud_input_lock);
}

static void stop_init_rc_hook()
{
    int ret;

    ret = ksu_syscall_table_unhook(__NR_read);
    if (ret)
        pr_err("ksud: failed to unhook __NR_read: %d\n", ret);
    ret = ksu_syscall_table_unhook(__NR_fstat);
    if (ret)
        pr_err("ksud: failed to unhook __NR_fstat: %d\n", ret);
    pr_info("unregister init_rc syscall hook\n");
}

void ksu_stop_input_hook_runtime(void)
{
    unsigned long flags;
    bool scheduled = false;

    /*
     * Serialize the "quiesce started" publication with queuing the stop work.
     * schedule_work() runs while holding ksud_stop_lock, so once quiesce has
     * taken the lock and set ksud_quiescing, no caller can queue a new work
     * item after cancel_work_sync() finishes.
     */
    spin_lock_irqsave(&ksud_stop_lock, flags);
    if (!ksud_quiescing && !input_hook_stopped) {
        input_hook_stopped = true;
        if (READ_ONCE(stop_input_hook_work_inited)) {
            schedule_work(&stop_input_hook_work);
            scheduled = true;
        }
    }
    spin_unlock_irqrestore(&ksud_stop_lock, flags);
    if (scheduled)
        pr_info("ksud: queued runtime input hook stop\n");
}

// ksud: module support
static int ksu_ksud_quiesce(void)
{
    unsigned long flags;
    int ret;

    /*
     * Publish quiescing before touching the gate.  After this point no
     * callback or external caller can queue stop_input_hook_work.
     */
    spin_lock_irqsave(&ksud_stop_lock, flags);
    ksud_quiescing = true;
    spin_unlock_irqrestore(&ksud_stop_lock, flags);
    if (!ksud_quiesce_active) {
        ksud_resume_input_hook = false;
        ksud_resume_read_hook = false;
        ksud_resume_fstat_hook = false;
        ksud_quiesce_active = true;
    }

    if (!READ_ONCE(ksud_subsystem_init_done))
        return 0;

    /* 1. No new work can be queued once ksud_quiescing is set.  Wait for any
     *    work queued earlier; the worker may itself unregister the kprobe. */
    if (READ_ONCE(stop_input_hook_work_inited))
        cancel_work_sync(&stop_input_hook_work);

    /* 2. Re-check under the same lock as the worker and unregister if needed.
     *    unregister_kprobe() synchronizes with any in-flight handler. */
    mutex_lock(&ksud_input_lock);
    if (input_event_registered) {
        bool stopped_runtime = READ_ONCE(input_hook_stopped);

        unregister_kprobe(&input_event_kp);
        input_event_registered = false;
        /*
         * Record only a kprobe actually removed by this quiesce pass, and
         * only when it was not already permanently stopped at runtime.  If
         * cancel_work_sync() cancelled a pending runtime-stop work item, the
         * request still stands: unregister it here but never resurrect it on
         * rollback/resume.
         */
        if (!stopped_runtime)
            ksud_resume_input_hook = true;
    }
    mutex_unlock(&ksud_input_lock);

    /*
     * read_proxy/read_iter_proxy are normally compiled static callbacks in
     * fops_proxy, whose owner is THIS_MODULE.  Every open file using that fops
     * holds a module reference through replace_fops()/fops_get() until VFS
     * fops_put() runs after ->release, so an open init.rc file pins module text
     * with no Gate or inflight counter needed.
     */

    /*
     * Direct syscall-table hooks must actually be restored.  -ENOENT means
     * this hook was never installed (or the table is unavailable), which is
     * safe; -EIO means the slot still points into module text and the slot
     * tracking entry was kept, so quiesce must fail and stay retryable.
     */
    ret = ksu_syscall_table_unhook(__NR_read);
    if (ret == 0) {
        ksud_resume_read_hook = true;
    } else if (ret == -ENOENT) {
        /* Already absent (normally never hooked, or removed by an earlier
         * quiesce pass).  Preserve any prior resume flag so repeated quiesce
         * before resume stays idempotent and does not lose restoration. */
    } else {
        /* The slot still references module text; it remains active and the
         * module stays resident.  Resume must not install a duplicate hook. */
        pr_err("ksud: unhook __NR_read failed: %d\n", ret);
        return ret;
    }
    ret = ksu_syscall_table_unhook(__NR_fstat);
    if (ret == 0) {
        ksud_resume_fstat_hook = true;
    } else if (ret == -ENOENT) {
        /* Preserve the earlier pass's resume state; see __NR_read above. */
    } else {
        pr_err("ksud: unhook __NR_fstat failed: %d\n", ret);
        return ret;
    }
    return 0;
}

static int ksu_ksud_resume(void)
{
    unsigned long flags;
    int ret;

    if (ksud_resume_input_hook) {
        ret = register_kprobe(&input_event_kp);
        if (ret) {
            pr_emerg("ksud: failed to restore input_event kprobe: %d\n", ret);
            return ret;
        }
        mutex_lock(&ksud_input_lock);
        input_event_registered = true;
        ksud_resume_input_hook = false;
        mutex_unlock(&ksud_input_lock);
    }
    if (ksud_resume_read_hook) {
        ret = ksu_syscall_table_hook(__NR_read, ksu_sys_read, &orig_sys_read);
        if (ret) {
            pr_emerg("ksud: failed to restore __NR_read hook: %d\n", ret);
            return ret;
        }
        ksud_resume_read_hook = false;
    }
    if (ksud_resume_fstat_hook) {
        ret = ksu_syscall_table_hook(__NR_fstat, ksu_sys_fstat, &orig_sys_fstat);
        if (ret) {
            pr_emerg("ksud: failed to restore __NR_fstat hook: %d\n", ret);
            return ret;
        }
        ksud_resume_fstat_hook = false;
    }

    spin_lock_irqsave(&ksud_stop_lock, flags);
    ksud_quiescing = false;
    ksud_quiesce_active = false;
    spin_unlock_irqrestore(&ksud_stop_lock, flags);
    pr_info("ksud: resumed syscall/input hooks and admission\n");
    return 0;
}

static void ksu_ksud_release(void)
{
    if (module_rc_buf)
        free_module_rc();
}

void ksu_ksud_exit(void);

/*
 * The ksud execve path can call on_post_fs_data(), which loads the allowlist
 * and may initialize the observer/tracker.  Stop ksud before allowlist and
 * throne_tracker quiesce.
 */
static const char *const ksu_ksud_deps[] = {
    "allowlist", "throne_tracker", "feature", "selinux_hide",
};

static const struct ksu_subsystem ksu_ksud_subsystem = {
    .name = "ksud",
    .deps = ksu_ksud_deps,
    .nr_deps = ARRAY_SIZE(ksu_ksud_deps),
    .quiesce = ksu_ksud_quiesce,
    .resume = ksu_ksud_resume,
    .release = ksu_ksud_release,
};

void __init ksu_ksud_init()
{
    int ret;

    if (!ksud_subsystem_registered) {
        ret = ksu_lifecycle_register(&ksu_ksud_subsystem);
        if (ret) {
            pr_emerg("ksud: register lifecycle subsystem failed: %d; refusing hooks\n", ret);
            return;
        }
        ksud_subsystem_registered = true;
    }

    ret = ksu_syscall_table_hook(__NR_read, ksu_sys_read, &orig_sys_read);
    if (ret)
        pr_err("ksud: hook __NR_read failed: %d\n", ret);
    ret = ksu_syscall_table_hook(__NR_fstat, ksu_sys_fstat, &orig_sys_fstat);
    if (ret)
        pr_err("ksud: hook __NR_fstat failed: %d\n", ret);

    ret = register_kprobe(&input_event_kp);
    pr_info("ksud: input_event_kp: %d\n", ret);
    mutex_lock(&ksud_input_lock);
    input_event_registered = (ret == 0);
    mutex_unlock(&ksud_input_lock);

    INIT_WORK(&stop_input_hook_work, do_stop_input_hook);
    WRITE_ONCE(stop_input_hook_work_inited, true);
    WRITE_ONCE(ksud_subsystem_init_done, true);
}

void ksu_ksud_exit(void)
{
    int ret = ksu_ksud_quiesce();
    if (ret)
        pr_err("ksud: exit quiesce failed: %d\n", ret);
}
