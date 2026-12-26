// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/fsnotify_backend.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/rculist.h>
#include <linux/task_work.h>
#include <linux/workqueue.h>
#include <linux/errno.h>
#include <linux/jiffies.h>
#include <linux/mutex.h>
#include <linux/version.h>
#include "klog.h" // IWYU pragma: keep
#include "manager/throne_tracker.h"
#include "manager/manager_observer.h"
#include "core/lifecycle.h"
#include "hook/permanent_gate.h"

// Older kernels use a boolean task_work notification argument.
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0) && !defined(TWA_RESUME)
#define TWA_RESUME true
#endif

#define MASK_SYSTEM (FS_CREATE | FS_MOVE | FS_EVENT_ON_CHILD)

struct watch_dir {
    const char *path;
    u32 mask;
    struct path kpath;
    struct inode *inode;
    struct fsnotify_mark *mark;
};

static struct fsnotify_group *g;
static DEFINE_MUTEX(ksu_observer_lock);
static bool ksu_observer_ready;
static bool ksu_observer_had_failure;
static bool ksu_observer_exiting;
static unsigned int ksu_observer_retries;
static struct ksu_permanent_gate *ksu_track_throne_gate;
static bool ksu_observer_subsystem_registered;

#define KSU_OBSERVER_MAX_RETRIES 6
#define KSU_OBSERVER_RETRY_DELAY (2 * HZ)

static void ksu_observer_retry_work_fn(struct work_struct *work);
static void ksu_observer_register_subsystem(void);
static DECLARE_DELAYED_WORK(ksu_observer_retry_work, ksu_observer_retry_work_fn);

static void ksu_track_throne_tw_func(struct callback_head *cb)
{
    kfree(cb);
    // Runs after exit_fs() if the task is exiting; path lookups would oops
    if (current->flags & PF_EXITING)
        return;
    track_throne(false);
}

// Never scan from the fsnotify handler: fsnotify_mark_srcu and the rename's dir
// locks would be held for the whole scan. Defer with task_work, not a kthread
// or kworker: the scan must finish before the rename returns, or the manager
// can be opened before it is crowned, and it must run in the renamer's
// (Android's) namespaces, which differ from init_task's on WSA/Waydroid.
static void ksu_defer_track_throne(void)
{
    struct callback_head *cb;
    void *gate_code;

    if (current->flags & PF_KTHREAD)
        goto skipped;

    gate_code = ksu_permanent_gate_code(ksu_track_throne_gate);
    if (!gate_code) {
        pr_warn("track_throne gate not ready, skipping scan\n");
        return;
    }

    cb = kzalloc(sizeof(*cb), GFP_KERNEL);
    if (!cb)
        goto skipped;

    cb->func = gate_code;
    if (!task_work_add(current, cb, TWA_RESUME))
        return;

    kfree(cb);
skipped:
    pr_warn("defer track_throne failed, skipping scan\n");
}

static int ksu_handle_inode_event(struct fsnotify_mark *mark, u32 mask, struct inode *inode, struct inode *dir,
                                  const struct qstr *file_name, u32 cookie)
{
    if (!file_name)
        return 0;
    if (mask & FS_ISDIR)
        return 0;
    if (file_name->len == 13 && !memcmp(file_name->name, "packages.list", 13)) {
        pr_info("packages.list detected: %d\n", mask);
        ksu_defer_track_throne();
    }
    return 0;
}

static void ksu_free_mark(struct fsnotify_mark *mark)
{
    kfree(mark);
}

static const struct fsnotify_ops ksu_ops = {
    .handle_inode_event = ksu_handle_inode_event,
    .free_mark = ksu_free_mark,
};

static int add_mark_on_inode(struct inode *inode, u32 mask, struct fsnotify_mark **out)
{
    struct fsnotify_mark *m;

    m = kzalloc(sizeof(*m), GFP_KERNEL);
    if (!m)
        return -ENOMEM;

    fsnotify_init_mark(m, g);
    m->mask = mask;

    if (fsnotify_add_inode_mark(m, inode, 0)) {
        fsnotify_put_mark(m);
        return -EINVAL;
    }
    *out = m;
    return 0;
}

static int watch_one_dir(struct watch_dir *wd)
{
    int ret = kern_path(wd->path, LOOKUP_FOLLOW, &wd->kpath);
    if (ret) {
        pr_info("path not ready: %s (%d)\n", wd->path, ret);
        return ret;
    }
    wd->inode = d_inode(wd->kpath.dentry);
    ihold(wd->inode);

    ret = add_mark_on_inode(wd->inode, wd->mask, &wd->mark);
    if (ret) {
        pr_err("Add mark failed for %s (%d)\n", wd->path, ret);
        path_put(&wd->kpath);
        memset(&wd->kpath, 0, sizeof(wd->kpath));
        iput(wd->inode);
        wd->inode = NULL;
        return ret;
    }
    pr_info("watching %s\n", wd->path);
    return 0;
}

static void unwatch_one_dir(struct watch_dir *wd)
{
    if (wd->mark) {
        fsnotify_destroy_mark(wd->mark, g);
        fsnotify_put_mark(wd->mark);
        wd->mark = NULL;
    }
    if (wd->inode) {
        iput(wd->inode);
        wd->inode = NULL;
    }
    if (wd->kpath.dentry) {
        path_put(&wd->kpath);
        memset(&wd->kpath, 0, sizeof(wd->kpath));
    }
}

static struct watch_dir g_watch = { .path = "/data/system", .mask = MASK_SYSTEM };

static void ksu_observer_retry_work_fn(struct work_struct *work)
{
    int ret = ksu_observer_init();

    if (ret)
        pr_warn("observer retry failed: %d\n", ret);
}

int ksu_observer_init(void)
{
    int ret = 0;

    ret = ksu_observer_register_subsystem();
    if (ret)
        return ret;

    mutex_lock(&ksu_observer_lock);
    if (ksu_observer_ready) {
        mutex_unlock(&ksu_observer_lock);
        return 0;
    }
    if (ksu_observer_exiting) {
        mutex_unlock(&ksu_observer_lock);
        return -ESHUTDOWN;
    }

    if (!ksu_track_throne_gate) {
        ret = ksu_permanent_gate_wrap_callback((void *)ksu_track_throne_tw_func, (void *)kfree,
                                               &ksu_track_throne_gate);
        if (ret) {
            pr_err("observer: failed to create track_throne gate: %d\n", ret);
            goto fail_unlock;
        }
    }

    /* A previous attempt may have left an empty group on a retry path. */
    if (g) {
        fsnotify_destroy_group(g);
        g = NULL;
    }

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
    g = fsnotify_alloc_group(&ksu_ops, 0);
#else
    g = fsnotify_alloc_group(&ksu_ops);
#endif
    if (IS_ERR(g)) {
        ret = PTR_ERR(g);
        g = NULL;
        goto fail;
    }

    ret = watch_one_dir(&g_watch);
    if (ret) {
        pr_err("observer init failed: watch %s: %d\n", g_watch.path, ret);
        fsnotify_destroy_group(g);
        g = NULL;
        goto fail;
    }

    ksu_observer_ready = true;
    if (ksu_observer_had_failure) {
        ksu_observer_had_failure = false;
        ksu_observer_retries = 0;
        mutex_unlock(&ksu_observer_lock);
        /* Reconcile manager identity for events missed while watching was down. */
        pr_info("observer recovered; refreshing manager identity\n");
        track_throne(false);
        return 0;
    }
    mutex_unlock(&ksu_observer_lock);
    pr_info("observer init done\n");
    return 0;

fail:
    ksu_observer_had_failure = true;
    if (ksu_observer_retries < KSU_OBSERVER_MAX_RETRIES) {
        ksu_observer_retries++;
        pr_warn("observer retry %u/%u scheduled in %u ms\n", ksu_observer_retries,
                KSU_OBSERVER_MAX_RETRIES, jiffies_to_msecs(KSU_OBSERVER_RETRY_DELAY));
        schedule_delayed_work(&ksu_observer_retry_work, KSU_OBSERVER_RETRY_DELAY);
    } else {
        pr_err("observer init failed after %u retries; manager UID events will not be observed\n",
               KSU_OBSERVER_MAX_RETRIES);
    }
    mutex_unlock(&ksu_observer_lock);
    return ret;

fail_unlock:
    mutex_unlock(&ksu_observer_lock);
    return ret;
}

static int ksu_observer_quiesce(void)
{
    int ret = 0;

    mutex_lock(&ksu_observer_lock);
    ksu_observer_exiting = true;
    mutex_unlock(&ksu_observer_lock);

    cancel_delayed_work_sync(&ksu_observer_retry_work);

    /*
     * Close the permanent task_work Gate before destroying the fsnotify
     * group.  Any task_work queued after this point still points at the
     * permanent Gate, whose closed fallback is kfree(cb) in kernel text; it
     * never enters module code.  Drain waits for the module handler that was
     * already admitted before the close to return.
     */
    if (ksu_track_throne_gate) {
        ret = ksu_permanent_gate_close_and_drain(ksu_track_throne_gate, 30000);
        if (ret) {
            pr_err("observer: track_throne gate drain failed: %d\n", ret);
            return ret;
        }
    }

    mutex_lock(&ksu_observer_lock);
    if (ksu_observer_ready) {
        unwatch_one_dir(&g_watch);
        if (g) {
            fsnotify_destroy_group(g);
            g = NULL;
        }
        ksu_observer_ready = false;
    } else if (g) {
        fsnotify_destroy_group(g);
        g = NULL;
    }
    mutex_unlock(&ksu_observer_lock);
    return 0;
}

static const char *const ksu_observer_deps[] = { "throne_tracker" };

static const struct ksu_subsystem ksu_observer_subsystem = {
    .name = "observer",
    .deps = ksu_observer_deps,
    .nr_deps = ARRAY_SIZE(ksu_observer_deps),
    .quiesce = ksu_observer_quiesce,
};

static int ksu_observer_register_subsystem(void)
{
    int ret;

    if (ksu_observer_subsystem_registered)
        return 0;
    ret = ksu_lifecycle_register(&ksu_observer_subsystem);
    if (ret) {
        pr_emerg("observer: register lifecycle subsystem failed: %d\n", ret);
        return ret;
    }
    ksu_observer_subsystem_registered = true;
    return 0;
}

void ksu_observer_exit(void)
{
    int ret = ksu_observer_quiesce();
    if (ret)
        pr_err("observer exit quiesce failed: %d\n", ret);
}
