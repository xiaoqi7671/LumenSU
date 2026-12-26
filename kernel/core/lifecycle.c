// SPDX-License-Identifier: GPL-2.0-only
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/string.h>

#include "lifecycle.h"
#include "klog.h" // IWYU pragma: keep

#define KSU_MAX_SUBSYSTEMS 48

static DEFINE_MUTEX(ksu_lifecycle_mutex);

static enum ksu_lifecycle_state ksu_global_state = KSU_LIFECYCLE_RUNNING;
static enum ksu_subsystem_state ksu_sub_state[KSU_MAX_SUBSYSTEMS];
static const struct ksu_subsystem *ksu_subsystems[KSU_MAX_SUBSYSTEMS];
static unsigned int ksu_subsystem_count;
static unsigned int ksu_failed_subsystem;
static int ksu_last_error;
static bool ksu_long_ref_held;
static bool ksu_initialized;
static bool ksu_released;

static int ksu_find_subsystem_locked(const char *name)
{
    unsigned int i;

    if (!name)
        return -1;
    for (i = 0; i < ksu_subsystem_count; i++) {
        if (ksu_subsystems[i]->name && !strcmp(ksu_subsystems[i]->name, name))
            return (int)i;
    }
    return -1;
}

static void ksu_fill_status_locked(struct ksu_lifecycle_status *status)
{
    if (!status)
        return;
    status->state = ksu_global_state;
    status->failed_subsystem = ksu_failed_subsystem;
    status->error = ksu_last_error;
    status->subsystem_count = ksu_subsystem_count;
    status->long_ref_held = ksu_long_ref_held;
}

/*
 * Quiesce order is computed from the registered dependency graph.  A subsystem
 * with no unmet dependencies can run; a subsystem that depends on another one
 * runs first.  Unknown dependency or a cycle is a hard failure: the lifecycle
 * manager never guesses an order.
 */
static int ksu_lifecycle_order_locked(unsigned int *order, unsigned int *order_count)
{
    bool done[KSU_MAX_SUBSYSTEMS] = {};
    unsigned int i, j, produced = 0;

    for (i = 0; i < ksu_subsystem_count; i++) {
        const struct ksu_subsystem *sub = ksu_subsystems[i];

        for (j = 0; j < sub->nr_deps; j++) {
            if (ksu_find_subsystem_locked(sub->deps[j]) < 0) {
                pr_err("lifecycle: %s depends on unknown subsystem %s\n", sub->name, sub->deps[j]);
                return -EINVAL;
            }
        }
    }

    /*
     * Reverse-topological order: emit a subsystem only when no remaining
     * subsystem depends on it.  Thus every dependent is quiesced (and later
     * released) before the subsystem it depends on.
     */
    while (produced < ksu_subsystem_count) {
        bool progress = false;

        for (i = 0; i < ksu_subsystem_count; i++) {
            bool depended_on_by_remaining = false;

            if (done[i])
                continue;
            for (j = 0; j < ksu_subsystem_count; j++) {
                const struct ksu_subsystem *other = ksu_subsystems[j];
                unsigned int k;

                if (done[j])
                    continue;
                for (k = 0; k < other->nr_deps; k++) {
                    if (!strcmp(other->deps[k], ksu_subsystems[i]->name)) {
                        depended_on_by_remaining = true;
                        break;
                    }
                }
                if (depended_on_by_remaining)
                    break;
            }
            if (depended_on_by_remaining)
                continue;
            order[produced++] = i;
            done[i] = true;
            progress = true;
        }
        if (!progress) {
            pr_err("lifecycle: dependency cycle in subsystem graph\n");
            return -ELOOP;
        }
    }
    *order_count = produced;
    return 0;
}

int ksu_lifecycle_init(void)
{
    unsigned int i;

    mutex_lock(&ksu_lifecycle_mutex);
    for (i = 0; i < KSU_MAX_SUBSYSTEMS; i++)
        ksu_sub_state[i] = KSU_SUBSYSTEM_UNINIT;
    ksu_subsystem_count = 0;
    ksu_global_state = KSU_LIFECYCLE_RUNNING;
    ksu_failed_subsystem = 0xffffffffU;
    ksu_last_error = 0;
    ksu_initialized = false;
    ksu_released = false;
    ksu_long_ref_held = false;

    if (!try_module_get(THIS_MODULE)) {
        pr_err("lifecycle: failed to take long-term module reference\n");
        mutex_unlock(&ksu_lifecycle_mutex);
        return -ENODEV;
    }
    ksu_long_ref_held = true;
    ksu_initialized = true;
    mutex_unlock(&ksu_lifecycle_mutex);
    pr_info("lifecycle: RUNNING, long-term module reference held\n");
    return 0;
}

void ksu_lifecycle_abort_init(void)
{
    mutex_lock(&ksu_lifecycle_mutex);
    if (ksu_long_ref_held) {
        ksu_long_ref_held = false;
        module_put(THIS_MODULE);
    }
    ksu_initialized = false;
    ksu_global_state = KSU_LIFECYCLE_RUNNING;
    mutex_unlock(&ksu_lifecycle_mutex);
    pr_warn("lifecycle: initialization aborted, long-term reference released\n");
}

int ksu_lifecycle_register(const struct ksu_subsystem *subsystem)
{
    int ret = 0;

    if (!subsystem || !subsystem->name || !subsystem->quiesce)
        return -EINVAL;

    mutex_lock(&ksu_lifecycle_mutex);
    if (!ksu_initialized) {
        ret = -ENODEV;
    } else if (ksu_global_state != KSU_LIFECYCLE_RUNNING) {
        ret = -EBUSY;
    } else if (ksu_subsystem_count >= KSU_MAX_SUBSYSTEMS) {
        ret = -ENOSPC;
    } else if (ksu_find_subsystem_locked(subsystem->name) >= 0) {
        ret = -EEXIST;
    } else {
        ksu_subsystems[ksu_subsystem_count] = subsystem;
        ksu_sub_state[ksu_subsystem_count] = KSU_SUBSYSTEM_RUNNING;
        ksu_subsystem_count++;
    }
    mutex_unlock(&ksu_lifecycle_mutex);
    return ret;
}

int ksu_lifecycle_prepare_unload(struct ksu_lifecycle_status *status)
{
    unsigned int order[KSU_MAX_SUBSYSTEMS];
    unsigned int order_count = 0;
    unsigned int i;
    int ret = 0;

    mutex_lock(&ksu_lifecycle_mutex);

    if (!ksu_initialized) {
        ksu_last_error = -ENODEV;
        ksu_fill_status_locked(status);
        mutex_unlock(&ksu_lifecycle_mutex);
        return -ENODEV;
    }

    if (ksu_global_state == KSU_LIFECYCLE_QUIESCED || ksu_global_state == KSU_LIFECYCLE_RELEASING) {
        ksu_fill_status_locked(status);
        mutex_unlock(&ksu_lifecycle_mutex);
        return 0;
    }

    /* Fail closed: with no registered quiesce providers we cannot prove any
     * external entry is gone. */
    if (!ksu_subsystem_count) {
        ksu_global_state = KSU_LIFECYCLE_QUIESCE_FAILED;
        ksu_failed_subsystem = 0xffffffffU;
        ksu_last_error = -EOPNOTSUPP;
        ksu_fill_status_locked(status);
        mutex_unlock(&ksu_lifecycle_mutex);
        pr_err("lifecycle: quiesce failed: no subsystem is registered\n");
        return -EOPNOTSUPP;
    }

    ret = ksu_lifecycle_order_locked(order, &order_count);
    if (ret) {
        ksu_global_state = KSU_LIFECYCLE_QUIESCE_FAILED;
        ksu_failed_subsystem = 0xffffffffU;
        ksu_last_error = ret;
        ksu_fill_status_locked(status);
        mutex_unlock(&ksu_lifecycle_mutex);
        return ret;
    }

    ksu_global_state = KSU_LIFECYCLE_QUIESCING;
    ksu_last_error = 0;

    for (i = 0; i < order_count; i++) {
        unsigned int idx = order[i];
        const struct ksu_subsystem *sub = ksu_subsystems[idx];

        /* Already quiesced in an earlier attempt: skip irreversible work. */
        if (ksu_sub_state[idx] == KSU_SUBSYSTEM_QUIESCED || ksu_sub_state[idx] == KSU_SUBSYSTEM_RELEASED)
            continue;

        ksu_sub_state[idx] = KSU_SUBSYSTEM_QUIESCING;
        ret = sub->quiesce();
        if (ret) {
            ksu_sub_state[idx] = KSU_SUBSYSTEM_FAILED;
            ksu_global_state = KSU_LIFECYCLE_QUIESCE_FAILED;
            ksu_failed_subsystem = idx;
            ksu_last_error = ret;
            /* Do NOT release any subsystem, do NOT drop the long-term
             * reference.  Previously closed gates stay closed. */
            pr_err("lifecycle: quiesce failed at %s: %d\n", sub->name, ret);
            ksu_fill_status_locked(status);
            mutex_unlock(&ksu_lifecycle_mutex);
            return ret;
        }
        ksu_sub_state[idx] = KSU_SUBSYSTEM_QUIESCED;
    }

    ksu_global_state = KSU_LIFECYCLE_QUIESCED;
    ksu_failed_subsystem = 0xffffffffU;
    ksu_last_error = 0;

    /*
     * Only now may ordinary rmmod enter module_exit().  The current control
     * ioctl holds a temporary module reference, and the open anon fd holds its
     * owner reference until fdput() outside this module, so this put cannot
     * drop the last reference while module code is still executing.
     */
    if (ksu_long_ref_held) {
        ksu_long_ref_held = false;
        module_put(THIS_MODULE);
    }
    ksu_fill_status_locked(status);
    mutex_unlock(&ksu_lifecycle_mutex);
    pr_info("lifecycle: QUIESCED; long-term module reference released\n");
    return 0;
}

void ksu_lifecycle_get_status(struct ksu_lifecycle_status *status)
{
    mutex_lock(&ksu_lifecycle_mutex);
    ksu_fill_status_locked(status);
    mutex_unlock(&ksu_lifecycle_mutex);
}

bool ksu_lifecycle_is_quiesced(void)
{
    bool quiesced;

    mutex_lock(&ksu_lifecycle_mutex);
    quiesced = (ksu_global_state == KSU_LIFECYCLE_QUIESCED ||
                ksu_global_state == KSU_LIFECYCLE_RELEASING);
    mutex_unlock(&ksu_lifecycle_mutex);
    return quiesced;
}

void ksu_lifecycle_release_all(void)
{
    unsigned int order[KSU_MAX_SUBSYSTEMS];
    unsigned int order_count = 0;
    unsigned int i;
    int ret;

    mutex_lock(&ksu_lifecycle_mutex);
    if (!ksu_initialized || ksu_released) {
        mutex_unlock(&ksu_lifecycle_mutex);
        return;
    }
    if (ksu_global_state != KSU_LIFECYCLE_QUIESCED) {
        pr_emerg("lifecycle: release refused, state is not QUIESCED (%u)\n", ksu_global_state);
        mutex_unlock(&ksu_lifecycle_mutex);
        return;
    }

    ksu_global_state = KSU_LIFECYCLE_RELEASING;
    ret = ksu_lifecycle_order_locked(order, &order_count);
    if (ret) {
        pr_emerg("lifecycle: release order failed: %d\n", ret);
        mutex_unlock(&ksu_lifecycle_mutex);
        return;
    }

    /* Dependents release before their dependencies, so a dependency stays
     * alive until every subsystem that can still reference it is released. */
    for (i = 0; i < order_count; i++) {
        unsigned int idx = order[i];
        const struct ksu_subsystem *sub = ksu_subsystems[idx];

        if (ksu_sub_state[idx] == KSU_SUBSYSTEM_RELEASED)
            continue;
        /* Release is only legal after this subsystem itself quiesced. */
        if (ksu_sub_state[idx] != KSU_SUBSYSTEM_QUIESCED) {
            pr_emerg("lifecycle: refusing to release %s in state %u\n",
                     sub->name, ksu_sub_state[idx]);
            continue;
        }
        if (sub->release)
            sub->release();
        ksu_sub_state[idx] = KSU_SUBSYSTEM_RELEASED;
    }
    ksu_released = true;
    /* Keep QUIESCED as the externally visible terminal state. */
    ksu_global_state = KSU_LIFECYCLE_QUIESCED;
    mutex_unlock(&ksu_lifecycle_mutex);
    pr_info("lifecycle: release phase completed\n");
}
