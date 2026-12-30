#include <linux/kernel.h>
#include <linux/cache.h>
#include <linux/compiler_types.h>

#include "feature/sulog.h"
#include "klog.h" // IWYU pragma: keep
#include "policy/feature.h"
#include "core/lifecycle.h"
#include <linux/compiler.h>
#include <linux/errno.h>
#include "sulog/event.h"
#include "sulog/fd.h"

static bool ksu_sulog_enabled __read_mostly = false;
static bool ksu_sulog_quiescing __read_mostly;
static bool ksu_sulog_quiesce_active;
static bool ksu_sulog_saved_enabled;

static int sulog_feature_get(u64 *value)
{
    *value = ksu_sulog_enabled ? 1 : 0;
    return 0;
}

static int sulog_feature_set(u64 value)
{
    bool enable = value != 0;

    ksu_sulog_enabled = enable;
    pr_info("sulog: set to %d\n", enable);
    return 0;
}

static const struct ksu_feature_handler sulog_handler = {
    .feature_id = KSU_FEATURE_SULOG,
    .name = "sulog",
    .get_handler = sulog_feature_get,
    .set_handler = sulog_feature_set,
};

bool ksu_sulog_is_enabled(void)
{
    return READ_ONCE(ksu_sulog_enabled) && !READ_ONCE(ksu_sulog_quiescing);
}

bool ksu_sulog_is_quiescing(void)
{
    return READ_ONCE(ksu_sulog_quiescing);
}

static const char *const ksu_sulog_deps[] = { "feature" };

static int ksu_sulog_quiesce(void)
{
    if (!ksu_sulog_quiesce_active) {
        ksu_sulog_saved_enabled = READ_ONCE(ksu_sulog_enabled);
        ksu_sulog_quiesce_active = true;
    }
    /* Close event capture and new sulog fd installation before the feature
     * subsystem removes its handler table.  Existing open fds stay valid and
     * keep the module pinned through fops.owner until release. */
    WRITE_ONCE(ksu_sulog_quiescing, true);
    smp_wmb();
    WRITE_ONCE(ksu_sulog_enabled, false);
    return 0;
}

static int ksu_sulog_resume(void)
{
    if (ksu_sulog_quiesce_active) {
        WRITE_ONCE(ksu_sulog_enabled, ksu_sulog_saved_enabled);
        ksu_sulog_quiesce_active = false;
    }
    WRITE_ONCE(ksu_sulog_quiescing, false);
    pr_info("sulog: resumed event capture (enabled=%d)\n", READ_ONCE(ksu_sulog_enabled));
    return 0;
}

void ksu_sulog_exit(void);

static const struct ksu_subsystem ksu_sulog_subsystem = {
    .name = "sulog",
    .deps = ksu_sulog_deps,
    .nr_deps = ARRAY_SIZE(ksu_sulog_deps),
    .quiesce = ksu_sulog_quiesce,
    .resume = ksu_sulog_resume,
    .release = ksu_sulog_exit,
};
static bool ksu_sulog_subsystem_registered;

void __init ksu_sulog_init(void)
{
    int ret;

    if (!ksu_sulog_subsystem_registered) {
        ret = ksu_lifecycle_register(&ksu_sulog_subsystem);
        if (ret) {
            pr_emerg("sulog: register lifecycle subsystem failed: %d\n", ret);
            return;
        }
        ksu_sulog_subsystem_registered = true;
    }

    ksu_sulog_enabled = false;

    ret = ksu_register_feature_handler(&sulog_handler);
    if (ret) {
        pr_err("Failed to register sulog feature handler\n");
        return;
    }

    ret = ksu_sulog_events_init();
    if (ret) {
        pr_err("Failed to initialize sulog events: %d\n", ret);
        ksu_unregister_feature_handler(KSU_FEATURE_SULOG);
        return;
    }

    ksu_sulog_fd_init();
}

void ksu_sulog_exit(void)
{
    ksu_sulog_fd_exit();
    ksu_sulog_events_exit();
    ksu_unregister_feature_handler(KSU_FEATURE_SULOG);
}
