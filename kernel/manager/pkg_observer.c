// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/atomic.h>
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
static atomic_t ksu_observer_tw_ever_queued = ATOMIC_INIT(0);
static atomic_t ksu_observer_tw_pending = ATOMIC_INIT(0);
static DEFINE_MUTEX(ksu_observer_tw_lock);
static bool ksu_observer_group_created;
static bool ksu_observer_subsystem_registered;

#define KSU_OBSERVER_MAX_RETRIES 6
#define KSU_OBSERVER_RETRY_DELAY (2 * HZ)

static void ksu_observer_retry_work_fn(struct work_struct *work);
static int ksu_observer_register_subsystem(void);
static DECLARE_DELAYED_WORK(ksu_observer_retry_work, ksu_observer_retry_work_fn);

static void ksu_track_throne_tw_func(struct callback_head *cb)
{
    kfree(cb);
    // Runs after exit_fs() if the task is exiting; path lookups would oops
    if (current->flags & PF_EXITING) {
        atomic_dec(&ksu_observer_tw_pending);
        return;
    }
    track_throne(false);
    atomic_dec(&ksu_observer_tw_pending);
}

// Never scan from the fsnotify handler: fsnotify_mark_srcu and the rename's dir
// locks would be held for the whole scan. Defer with task_work, not a kthread
// or kworker: the scan must finish before the rename returns, or the manager
// can be opened before it is crowned, and it must run in the renamer's
// (Android's) namespaces, which differ from init_task's on WSA/Waydroid.
static void ksu_defer_track_throne(void)
{
    struct callback_head *cb;

    if (current->flags & PF_KTHREAD)
        goto skipped;

    cb = kzalloc(sizeof(*cb), GFP_KERNEL);
    if (!cb)
        goto skipped;

    cb->func = ksu_track_throne_tw_func;
    /*
     * The rename task may be stopped or never return to userspace; once a
     * callback pointing at module text is queued, do not claim unload safety.
     * Serialize publication with quiesce so either quiesce sees ever_queued
     * or this path observes exiting and does not queue a new callback.
     */
    mutex_lock(&ksu_observer_tw_lock);
    if (READ_ONCE(ksu_observer_exiting)) {
        mutex_unlock(&ksu_observer_tw_lock);
        kfree(cb);
        goto skipped;
    }
    atomic_inc(&ksu_observer_tw_pending);
    if (task_work_add(current, cb, TWA_RESUME)) {
        atomic_dec(&ksu_observer_tw_pending);
        mutex_unlock(&ksu_observer_tw_lock);
        kfree(cb);
        goto skipped;
    }
    atomic_set(&ksu_observer_tw_ever_queued, 1);
    mutex_unlock(&ksu_observer_tw_lock);
    return;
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

    /* A previous attempt may have left an empty group on a retry path. */
    if (g) {
        fsnotify_destroy_group(g);
        g = NULL;
        ksu_observer_group_created = false;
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
    ksu_observer_group_created = true;

    ret = watch_one_dir(&g_watch);
    if (ret) {
        pr_err("observer init failed: watch %s: %d\n", g_watch.path, ret);
        fsnotify_destroy_group(g);
        g = NULL;
        ksu_observer_group_created = false;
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
}

static int ksu_observer_quiesce(void)
{
    bool group_created;
    bool ever_queued;
    int pending;
    int retries;
    bool had_failure;

    mutex_lock(&ksu_observer_lock);
    mutex_lock(&ksu_observer_tw_lock);
    ksu_observer_exiting = true;
    mutex_unlock(&ksu_observer_tw_lock);
    mutex_unlock(&ksu_observer_lock);

    cancel_delayed_work_sync(&ksu_observer_retry_work);

    /*
     * The task_work callback is now a normally compiled module function.  A
     * queued callback can remain on any renamer task (or have been dequeued
     * just before entry), and the fsnotify group stores module ops pointers in
     * kernel memory.  We have not proven fsnotify_destroy_group() waits for
     * every in-flight inode-event callback across all supported KMI, so keep
     * both fail-closed: refuse unload once either external pointer exists.
     */
    mutex_lock(&ksu_observer_lock);
    mutex_lock(&ksu_observer_tw_lock);
    group_created = ksu_observer_group_created;
    ever_queued = atomic_read(&ksu_observer_tw_ever_queued);
    pending = atomic_read(&ksu_observer_tw_pending);
    if (!group_created && !ever_queued) {
        mutex_unlock(&ksu_observer_tw_lock);
        mutex_unlock(&ksu_observer_lock);
        return 0;
    }
    /*
     * A refused unload leaves the module resident, so restore live observer
     * processing and its pending retry work instead of silently disabling the
     * feature for the rest of this boot.
     */
    ksu_observer_exiting = false;
    had_failure = ksu_observer_had_failure;
    retries = (int)ksu_observer_retries;
    mutex_unlock(&ksu_observer_tw_lock);
    mutex_unlock(&ksu_observer_lock);

    if (had_failure && retries < (int)KSU_OBSERVER_MAX_RETRIES)
        schedule_delayed_work(&ksu_observer_retry_work, KSU_OBSERVER_RETRY_DELAY);

    pr_emerg("observer: refusing quiesce: fsnotify group=%d task_work_queued=%d pending=%d; callbacks may still reference module text\n",
             group_created, ever_queued, pending);
    return -EOPNOTSUPP;
}

static int ksu_observer_resume(void)
{
    bool reschedule = false;

    mutex_lock(&ksu_observer_lock);
    mutex_lock(&ksu_observer_tw_lock);
    if (ksu_observer_exiting) {
        ksu_observer_exiting = false;
        reschedule = ksu_observer_had_failure &&
                     ksu_observer_retries < KSU_OBSERVER_MAX_RETRIES;
    }
    mutex_unlock(&ksu_observer_tw_lock);
    mutex_unlock(&ksu_observer_lock);

    if (reschedule) {
        schedule_delayed_work(&ksu_observer_retry_work, KSU_OBSERVER_RETRY_DELAY);
        pr_info("observer: resumed pending retry work\n");
    }
    return 0;
}

static const char *const ksu_observer_deps[] = { "throne_tracker", "allowlist" };

static const struct ksu_subsystem ksu_observer_subsystem = {
    .name = "observer",
    .deps = ksu_observer_deps,
    .nr_deps = ARRAY_SIZE(ksu_observer_deps),
    .quiesce = ksu_observer_quiesce,
    .resume = ksu_observer_resume,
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
