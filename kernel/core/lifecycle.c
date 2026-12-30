// SPDX-License-Identifier: GPL-2.0-only
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/string.h>

#include "lifecycle.h"
#include "klog.h" // IWYU pragma: keep

#define KSU_MAX_SUBSYSTEMS 48

/*
 * State lock protects only the lifecycle state, the registration table and
 * status fields.  It is never held while a subsystem callback runs.
 */
static DEFINE_MUTEX(ksu_lifecycle_mutex);
/*
 * Transaction lock serializes prepare_unload() and release_all().  It is held
 * across callbacks so two teardown transactions cannot interleave, but it is
 * not the state lock: callbacks may call read-only lifecycle APIs without
 * deadlocking on ksu_lifecycle_mutex.
 */
static DEFINE_MUTEX(ksu_lifecycle_txn_mutex);

static enum ksu_lifecycle_state ksu_global_state = KSU_LIFECYCLE_RUNNING;
static enum ksu_subsystem_state ksu_sub_state[KSU_MAX_SUBSYSTEMS];
static const struct ksu_subsystem *ksu_subsystems[KSU_MAX_SUBSYSTEMS];
static unsigned int ksu_subsystem_count;
static unsigned int ksu_failed_subsystem;
static int ksu_last_error;
static bool ksu_long_ref_held;
static bool ksu_initialized;
static bool ksu_released;
/* Diagnostics and ordering context preserved across a failed rollback so
 * recovery can be safely retried without losing the original quiesce error. */
static unsigned int ksu_rollback_origin_subsystem = 0xffffffffU;
static int ksu_rollback_origin_error;
static bool ksu_rollback_allow_missing_deps;

/*
 * Sticky registration failure.  If any subsystem could not be registered, the
 * dependency graph is incomplete and can never be treated as safe to unload,
 * even if a later registration retry succeeds.  Only a full
 * ksu_lifecycle_init() reinitialization clears these fields.
 */
static bool ksu_registration_failed;
static int ksu_registration_error;
static const char *ksu_registration_failed_name;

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
static int ksu_lifecycle_order_locked(unsigned int *order, unsigned int *order_count,
                                      bool allow_missing_deps)
{
    bool done[KSU_MAX_SUBSYSTEMS] = {};
    unsigned int i, j, produced = 0;

    for (i = 0; i < ksu_subsystem_count; i++) {
        const struct ksu_subsystem *sub = ksu_subsystems[i];

        for (j = 0; j < sub->nr_deps; j++) {
            if (ksu_find_subsystem_locked(sub->deps[j]) < 0) {
                if (allow_missing_deps)
                    continue;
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
    for (i = 0; i < KSU_MAX_SUBSYSTEMS; i++) {
        ksu_sub_state[i] = KSU_SUBSYSTEM_UNINIT;
        ksu_subsystems[i] = NULL;
    }
    ksu_subsystem_count = 0;
    ksu_global_state = KSU_LIFECYCLE_RUNNING;
    ksu_failed_subsystem = 0xffffffffU;
    ksu_last_error = 0;
    ksu_initialized = false;
    ksu_released = false;
    ksu_long_ref_held = false;
    ksu_registration_failed = false;
    ksu_registration_error = 0;
    ksu_registration_failed_name = NULL;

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

bool ksu_lifecycle_registration_failed(void)
{
    bool failed;

    mutex_lock(&ksu_lifecycle_mutex);
    failed = ksu_registration_failed;
    mutex_unlock(&ksu_lifecycle_mutex);
    return failed;
}

int ksu_lifecycle_registration_error(void)
{
    int error;

    mutex_lock(&ksu_lifecycle_mutex);
    error = ksu_registration_error;
    mutex_unlock(&ksu_lifecycle_mutex);
    return error;
}

const char *ksu_lifecycle_registration_failed_name(void)
{
    const char *name;

    mutex_lock(&ksu_lifecycle_mutex);
    name = ksu_registration_failed_name;
    mutex_unlock(&ksu_lifecycle_mutex);
    return name;
}

int ksu_lifecycle_register(const struct ksu_subsystem *subsystem)
{
    const char *name;
    int ret = 0;

    /*
     * Serialize registration with prepare/release/rollback transactions.
     * Lock order is always:
     *     ksu_lifecycle_txn_mutex -> ksu_lifecycle_mutex
     * A registration arriving during release waits for the whole release
     * transaction to finish and then observes its final state; it can never
     * change the lifecycle state while release callbacks are running.
     * No lifecycle callback calls ksu_lifecycle_register().
     */
    mutex_lock(&ksu_lifecycle_txn_mutex);
    mutex_lock(&ksu_lifecycle_mutex);
    name = (subsystem && subsystem->name) ? subsystem->name : "<invalid>";

    if (!subsystem || !subsystem->name || !subsystem->quiesce || !subsystem->resume) {
        ret = -EINVAL;
    } else if (!ksu_initialized) {
        ret = -ENODEV;
    } else if (ksu_global_state == KSU_LIFECYCLE_QUIESCED ||
               ksu_global_state == KSU_LIFECYCLE_RELEASING) {
        /*
         * Subsystem registration after quiesce/release is forbidden: any
         * newly published entry would have no remaining quiesce phase.
         *
         * The long-term module reference was normally dropped when we entered
         * QUIESCED.  This rejection immediately creates a sticky failure, so
         * re-acquire the reference here (under the same state lock that owns
         * ksu_long_ref_held) instead of waiting for the next prepare_unload
         * call; there must be no window with sticky failure set but no
         * protection against module unload.
         */
        pr_emerg("lifecycle: refusing registration for %s after quiesce (state %u)\n",
                 name, ksu_global_state);
        ret = -ESHUTDOWN;
        if (!ksu_long_ref_held) {
            if (try_module_get(THIS_MODULE)) {
                ksu_long_ref_held = true;
                pr_emerg("lifecycle: re-acquired long-term module reference immediately after post-quiesce registration rejection\n");
            } else {
                pr_emerg("lifecycle: CRITICAL: failed to re-acquire long-term module reference after post-quiesce registration rejection\n");
            }
        }
        /*
         * Never let a late sticky failure be masked by the previously
         * QUIESCED state.  Even if try_module_get failed above, later checks
         * must not report this module as safely quiesced/unloadable.
         */
        ksu_global_state = KSU_LIFECYCLE_QUIESCE_FAILED;
        ksu_last_error = ret;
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

    if (ret) {
        if (!ksu_registration_failed) {
            ksu_registration_failed = true;
            ksu_registration_error = ret;
            ksu_registration_failed_name = name;
        }
        pr_emerg("lifecycle: registration failed for %s: %d (sticky, unload will fail-closed)\n",
                 name, ret);
    }
    mutex_unlock(&ksu_lifecycle_mutex);
    mutex_unlock(&ksu_lifecycle_txn_mutex);
    return ret;
}


/*
 * Roll one subsystem back to RUNNING.  The state lock is never held while the
 * subsystem callback runs.  Returns 0 when the subsystem is proven RUNNING;
 * otherwise records the subsystem that could not be restored.
 */
static int ksu_lifecycle_resume_one(unsigned int idx, unsigned int *resume_failed_idx)
{
    const struct ksu_subsystem *sub;
    int ret;

    mutex_lock(&ksu_lifecycle_mutex);
    sub = ksu_subsystems[idx];
    if (!sub || !sub->resume) {
        ksu_sub_state[idx] = KSU_SUBSYSTEM_FAILED;
        mutex_unlock(&ksu_lifecycle_mutex);
        *resume_failed_idx = idx;
        return -EOPNOTSUPP;
    }
    if (ksu_sub_state[idx] == KSU_SUBSYSTEM_RUNNING) {
        mutex_unlock(&ksu_lifecycle_mutex);
        return 0;
    }
    if (ksu_sub_state[idx] == KSU_SUBSYSTEM_RELEASED) {
        mutex_unlock(&ksu_lifecycle_mutex);
        *resume_failed_idx = idx;
        pr_emerg("lifecycle: cannot resume already released subsystem %s\n", sub->name);
        return -EUCLEAN;
    }
    ksu_sub_state[idx] = KSU_SUBSYSTEM_ROLLING_BACK;
    mutex_unlock(&ksu_lifecycle_mutex);

    ret = sub->resume();

    mutex_lock(&ksu_lifecycle_mutex);
    if (ret) {
        ksu_sub_state[idx] = KSU_SUBSYSTEM_FAILED;
        *resume_failed_idx = idx;
        pr_emerg("lifecycle: resume failed at %s: %d\n", sub->name, ret);
    } else {
        ksu_sub_state[idx] = KSU_SUBSYSTEM_RUNNING;
    }
    mutex_unlock(&ksu_lifecycle_mutex);
    return ret;
}

/*
 * A quiesce callback failed.  First undo any partial stop performed by that
 * callback, then restore previously quiesced subsystems in reverse quiesce
 * order, i.e. dependencies before the callers that depend on them.
 */
static int ksu_lifecycle_rollback_after_failure(const unsigned int *order,
                                                unsigned int failed_pos,
                                                unsigned int failed_idx,
                                                int quiesce_ret,
                                                bool allow_missing_deps,
                                                struct ksu_lifecycle_status *status)
{
    unsigned int p;
    unsigned int resume_failed_idx = 0xffffffffU;
    int ret;

    mutex_lock(&ksu_lifecycle_mutex);
    ksu_global_state = KSU_LIFECYCLE_ROLLING_BACK;
    ksu_failed_subsystem = failed_idx;
    ksu_last_error = quiesce_ret;
    ksu_rollback_origin_subsystem = failed_idx;
    ksu_rollback_origin_error = quiesce_ret;
    ksu_rollback_allow_missing_deps = allow_missing_deps;
    mutex_unlock(&ksu_lifecycle_mutex);

    ret = ksu_lifecycle_resume_one(failed_idx, &resume_failed_idx);
    if (ret)
        goto rollback_failed;

    for (p = failed_pos; p > 0; p--) {
        unsigned int idx = order[p - 1];
        enum ksu_subsystem_state state;

        mutex_lock(&ksu_lifecycle_mutex);
        state = ksu_sub_state[idx];
        mutex_unlock(&ksu_lifecycle_mutex);
        if (state == KSU_SUBSYSTEM_RUNNING)
            continue;
        if (state != KSU_SUBSYSTEM_QUIESCED) {
            resume_failed_idx = idx;
            ret = -EUCLEAN;
            pr_emerg("lifecycle: internal rollback state mismatch for %s (%u)\n",
                     ksu_subsystems[idx]->name, state);
            goto rollback_failed;
        }
        ret = ksu_lifecycle_resume_one(idx, &resume_failed_idx);
        if (ret)
            goto rollback_failed;
    }

    mutex_lock(&ksu_lifecycle_mutex);
    ksu_global_state = KSU_LIFECYCLE_QUIESCE_FAILED;
    ksu_failed_subsystem = failed_idx;
    ksu_last_error = quiesce_ret;
    ksu_fill_status_locked(status);
    mutex_unlock(&ksu_lifecycle_mutex);
    pr_warn("lifecycle: quiesce failed at %s (%d); rollback restored all subsystems to RUNNING\n",
            ksu_subsystems[failed_idx]->name, quiesce_ret);
    return quiesce_ret ? quiesce_ret : -EUCLEAN;

rollback_failed:
    mutex_lock(&ksu_lifecycle_mutex);
    ksu_global_state = KSU_LIFECYCLE_ROLLBACK_FAILED;
    ksu_failed_subsystem = resume_failed_idx;
    ksu_last_error = ret;
    ksu_fill_status_locked(status);
    mutex_unlock(&ksu_lifecycle_mutex);
    pr_emerg("lifecycle: rollback failed at %s: %d (original quiesce error %d); module is in ROLLBACK_FAILED\n",
             (resume_failed_idx < ksu_subsystem_count) ? ksu_subsystems[resume_failed_idx]->name : "<unknown>",
             ret, quiesce_ret);
    return ret;
}

/*
 * Quiesce every registered subsystem in dependency order.  Assumes the caller
 * holds ksu_lifecycle_txn_mutex, has computed a valid order and holds no
 * ksu_lifecycle_mutex.  On failure this function performs the transactional
 * rollback and returns a non-zero error; the global state is QUIESCE_FAILED
 * (rollback succeeded) or ROLLBACK_FAILED (rollback failed).
 */
static int ksu_lifecycle_quiesce_registered(const unsigned int *order,
                                            unsigned int order_count,
                                            bool allow_missing_deps,
                                            struct ksu_lifecycle_status *status)
{
    unsigned int i;
    int ret;

    mutex_lock(&ksu_lifecycle_mutex);
    ksu_global_state = KSU_LIFECYCLE_QUIESCING;
    ksu_failed_subsystem = 0xffffffffU;
    ksu_last_error = 0;
    mutex_unlock(&ksu_lifecycle_mutex);

    for (i = 0; i < order_count; i++) {
        unsigned int idx = order[i];
        const struct ksu_subsystem *sub;
        enum ksu_subsystem_state state;

        mutex_lock(&ksu_lifecycle_mutex);
        sub = ksu_subsystems[idx];
        state = ksu_sub_state[idx];
        if (state == KSU_SUBSYSTEM_QUIESCED || state == KSU_SUBSYSTEM_RELEASED) {
            mutex_unlock(&ksu_lifecycle_mutex);
            continue;
        }
        if (state != KSU_SUBSYSTEM_RUNNING) {
            ksu_sub_state[idx] = KSU_SUBSYSTEM_FAILED;
            mutex_unlock(&ksu_lifecycle_mutex);
            pr_emerg("lifecycle: subsystem %s entered quiesce in unexpected state %u\n",
                     sub->name, state);
            return ksu_lifecycle_rollback_after_failure(order, i, idx, -EUCLEAN, allow_missing_deps, status);
        }
        ksu_sub_state[idx] = KSU_SUBSYSTEM_QUIESCING;
        mutex_unlock(&ksu_lifecycle_mutex);

        ret = sub->quiesce();

        mutex_lock(&ksu_lifecycle_mutex);
        if (ret) {
            ksu_sub_state[idx] = KSU_SUBSYSTEM_FAILED;
            mutex_unlock(&ksu_lifecycle_mutex);
            pr_err("lifecycle: quiesce failed at %s: %d; rolling back\n", sub->name, ret);
            return ksu_lifecycle_rollback_after_failure(order, i, idx, ret, allow_missing_deps, status);
        }
        ksu_sub_state[idx] = KSU_SUBSYSTEM_QUIESCED;
        mutex_unlock(&ksu_lifecycle_mutex);
    }
    return 0;
}

/*
 * Retry restoration after a failed rollback.  The transaction lock must be
 * held; the state lock is acquired here.  Subsystems already restored to
 * RUNNING are skipped, the remaining QUIESCED/FAILED subsystems are resumed
 * from dependencies to dependents (reverse quiesce order), and a still-failing
 * resume keeps ROLLBACK_FAILED and blocks release.  On full recovery the
 * original quiesce failure diagnostics are restored and the lifecycle returns
 * to QUIESCE_FAILED (all subsystems RUNNING, safe to retry unload later).
 */
static int ksu_lifecycle_retry_rollback_locked(struct ksu_lifecycle_status *status)
{
    unsigned int order[KSU_MAX_SUBSYSTEMS];
    unsigned int order_count = 0;
    unsigned int i;
    unsigned int resume_failed_idx = 0xffffffffU;
    int ret;

    mutex_lock(&ksu_lifecycle_mutex);
    if (ksu_global_state != KSU_LIFECYCLE_ROLLBACK_FAILED) {
        ret = -EINVAL;
        ksu_fill_status_locked(status);
        mutex_unlock(&ksu_lifecycle_mutex);
        return ret;
    }
    ret = ksu_lifecycle_order_locked(order, &order_count,
                                     ksu_rollback_allow_missing_deps);
    if (ret) {
        ksu_last_error = ret;
        ksu_fill_status_locked(status);
        mutex_unlock(&ksu_lifecycle_mutex);
        return ret;
    }
    ksu_global_state = KSU_LIFECYCLE_ROLLING_BACK;
    mutex_unlock(&ksu_lifecycle_mutex);

    for (i = order_count; i > 0; i--) {
        unsigned int idx = order[i - 1];
        enum ksu_subsystem_state state;

        mutex_lock(&ksu_lifecycle_mutex);
        state = ksu_sub_state[idx];
        mutex_unlock(&ksu_lifecycle_mutex);
        if (state == KSU_SUBSYSTEM_RUNNING)
            continue;
        if (state == KSU_SUBSYSTEM_RELEASED || state == KSU_SUBSYSTEM_UNINIT) {
            resume_failed_idx = idx;
            ret = -EUCLEAN;
            goto failed;
        }
        ret = ksu_lifecycle_resume_one(idx, &resume_failed_idx);
        if (ret)
            goto failed;
    }

    mutex_lock(&ksu_lifecycle_mutex);
    ksu_global_state = KSU_LIFECYCLE_QUIESCE_FAILED;
    ksu_failed_subsystem = ksu_rollback_origin_subsystem;
    ksu_last_error = ksu_rollback_origin_error;
    ksu_fill_status_locked(status);
    mutex_unlock(&ksu_lifecycle_mutex);
    pr_warn("lifecycle: rollback recovery completed; all subsystems RUNNING\n");
    return 0;

failed:
    mutex_lock(&ksu_lifecycle_mutex);
    ksu_global_state = KSU_LIFECYCLE_ROLLBACK_FAILED;
    ksu_failed_subsystem = resume_failed_idx;
    ksu_last_error = ret;
    ksu_fill_status_locked(status);
    mutex_unlock(&ksu_lifecycle_mutex);
    pr_emerg("lifecycle: retry rollback failed at %s: %d; keeping ROLLBACK_FAILED\n",
             (resume_failed_idx < ksu_subsystem_count) ?
                 ksu_subsystems[resume_failed_idx]->name : "<unknown>", ret);
    return ret;
}

int ksu_lifecycle_retry_rollback(struct ksu_lifecycle_status *status)
{
    int ret;

    mutex_lock(&ksu_lifecycle_txn_mutex);
    mutex_lock(&ksu_lifecycle_mutex);
    if (!ksu_initialized) {
        ksu_last_error = -ENODEV;
        ksu_fill_status_locked(status);
        mutex_unlock(&ksu_lifecycle_mutex);
        mutex_unlock(&ksu_lifecycle_txn_mutex);
        return -ENODEV;
    }
    mutex_unlock(&ksu_lifecycle_mutex);

    ret = ksu_lifecycle_retry_rollback_locked(status);
    mutex_unlock(&ksu_lifecycle_txn_mutex);
    return ret;
}

int ksu_lifecycle_prepare_unload(struct ksu_lifecycle_status *status)
{
    unsigned int order[KSU_MAX_SUBSYSTEMS];
    unsigned int order_count = 0;
    int ret = 0;

    mutex_lock(&ksu_lifecycle_txn_mutex);
    mutex_lock(&ksu_lifecycle_mutex);

    if (!ksu_initialized) {
        ksu_last_error = -ENODEV;
        ksu_fill_status_locked(status);
        mutex_unlock(&ksu_lifecycle_mutex);
        mutex_unlock(&ksu_lifecycle_txn_mutex);
        return -ENODEV;
    }

    /*
     * A failed rollback leaves an unsafe state but recovery is retryable.
     * First retry restoring every non-RUNNING subsystem; on failure the state
     * stays ROLLBACK_FAILED and release remains impossible.  Only after full
     * recovery may the normal unload transaction proceed.
     */
    if (ksu_global_state == KSU_LIFECYCLE_ROLLBACK_FAILED) {
        mutex_unlock(&ksu_lifecycle_mutex);
        ret = ksu_lifecycle_retry_rollback_locked(status);
        if (ret) {
            mutex_unlock(&ksu_lifecycle_txn_mutex);
            return ret;
        }
        mutex_lock(&ksu_lifecycle_mutex);
    }

    /*
     * Sticky registration failure takes precedence over the already-QUIESCED
     * fast path.  A post-quiesce registration attempt can set that sticky bit;
     * it must never be masked by returning success just because an earlier
     * attempt reached QUIESCED.
     */
    if (ksu_registration_failed) {
        ret = ksu_registration_error ? ksu_registration_error : -EOPNOTSUPP;
        ksu_global_state = KSU_LIFECYCLE_QUIESCE_FAILED;
        ksu_failed_subsystem = 0xffffffffU;
        ksu_last_error = ret;
        pr_emerg("lifecycle: refusing unload: registration failed for %s (%d)\n",
                 ksu_registration_failed_name ?: "<unknown>", ret);
        if (!ksu_long_ref_held && ksu_initialized) {
            /*
             * A rejected post-quiesce registration means an entry may have
             * been intended after the long-term reference was dropped.
             * Re-acquire it when possible so ordinary rmmod cannot free the
             * module while the sticky failure is unresolved.
             */
            if (try_module_get(THIS_MODULE)) {
                ksu_long_ref_held = true;
                pr_emerg("lifecycle: re-acquired long-term module reference after late sticky failure\n");
            } else {
                pr_emerg("lifecycle: failed to re-acquire long-term module reference after late sticky failure\n");
            }
        }
        ksu_fill_status_locked(status);
        mutex_unlock(&ksu_lifecycle_mutex);
        mutex_unlock(&ksu_lifecycle_txn_mutex);
        return ret;
    }

    if (ksu_global_state == KSU_LIFECYCLE_QUIESCED || ksu_global_state == KSU_LIFECYCLE_RELEASING) {
        ksu_fill_status_locked(status);
        mutex_unlock(&ksu_lifecycle_mutex);
        mutex_unlock(&ksu_lifecycle_txn_mutex);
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
        mutex_unlock(&ksu_lifecycle_txn_mutex);
        pr_err("lifecycle: quiesce failed: no subsystem is registered\n");
        return -EOPNOTSUPP;
    }

    ret = ksu_lifecycle_order_locked(order, &order_count, false);
    if (ret) {
        ksu_global_state = KSU_LIFECYCLE_QUIESCE_FAILED;
        ksu_failed_subsystem = 0xffffffffU;
        ksu_last_error = ret;
        ksu_fill_status_locked(status);
        mutex_unlock(&ksu_lifecycle_mutex);
        mutex_unlock(&ksu_lifecycle_txn_mutex);
        return ret;
    }

    /* The transaction lock keeps the registered table stable for the whole
     * callback sequence; the state lock is dropped around callbacks. */
    mutex_unlock(&ksu_lifecycle_mutex);

    ret = ksu_lifecycle_quiesce_registered(order, order_count, false, status);
    if (ret) {
        mutex_unlock(&ksu_lifecycle_txn_mutex);
        return ret;
    }

    mutex_lock(&ksu_lifecycle_mutex);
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
    mutex_unlock(&ksu_lifecycle_txn_mutex);
    pr_info("lifecycle: QUIESCED; long-term module reference released\n");
    return 0;
}

/*
 * Initialization rollback path.  This is distinct from PREPARE_UNLOAD: a
 * sticky registration failure still forbids normal unload, but during module
 * init every subsystem registers before publishing an external entry.  A
 * missing dependency therefore means that provider never registered (and
 * therefore never published anything), so it is safe to quiesce and release
 * all subsystems that did register.  If every registered subsystem quiesces,
 * the incomplete graph is proven stopped and the sticky failure may be cleared
 * before the loader aborts the module.  If any subsystem quiesce fails, the
 * sticky failure and long-term reference are retained.
 */
int ksu_lifecycle_rollback_init(struct ksu_lifecycle_status *status)
{
    unsigned int order[KSU_MAX_SUBSYSTEMS];
    unsigned int order_count = 0;
    int ret;

    mutex_lock(&ksu_lifecycle_txn_mutex);
    mutex_lock(&ksu_lifecycle_mutex);
    if (!ksu_initialized) {
        ksu_last_error = -ENODEV;
        ksu_fill_status_locked(status);
        mutex_unlock(&ksu_lifecycle_mutex);
        mutex_unlock(&ksu_lifecycle_txn_mutex);
        return -ENODEV;
    }
    if (ksu_global_state == KSU_LIFECYCLE_ROLLBACK_FAILED) {
        mutex_unlock(&ksu_lifecycle_mutex);
        ret = ksu_lifecycle_retry_rollback_locked(status);
        if (ret) {
            mutex_unlock(&ksu_lifecycle_txn_mutex);
            return ret;
        }
        mutex_lock(&ksu_lifecycle_mutex);
    }

    ret = ksu_lifecycle_order_locked(order, &order_count, true);
    if (ret) {
        ksu_global_state = KSU_LIFECYCLE_QUIESCE_FAILED;
        ksu_last_error = ret;
        ksu_fill_status_locked(status);
        mutex_unlock(&ksu_lifecycle_mutex);
        mutex_unlock(&ksu_lifecycle_txn_mutex);
        return ret;
    }

    mutex_unlock(&ksu_lifecycle_mutex);

    ret = ksu_lifecycle_quiesce_registered(order, order_count, true, status);
    if (ret) {
        mutex_unlock(&ksu_lifecycle_txn_mutex);
        return ret;
    }

    mutex_lock(&ksu_lifecycle_mutex);
    ksu_global_state = KSU_LIFECYCLE_QUIESCED;
    ksu_failed_subsystem = 0xffffffffU;
    ksu_last_error = 0;
    /* Proven rollback: clear sticky failure only after every registered
     * subsystem returned success from quiesce(). */
    ksu_registration_failed = false;
    ksu_registration_error = 0;
    ksu_registration_failed_name = NULL;
    ksu_fill_status_locked(status);
    mutex_unlock(&ksu_lifecycle_mutex);
    mutex_unlock(&ksu_lifecycle_txn_mutex);
    pr_info("lifecycle: init rollback quiesced all registered subsystems\n");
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

    mutex_lock(&ksu_lifecycle_txn_mutex);
    mutex_lock(&ksu_lifecycle_mutex);
    if (!ksu_initialized || ksu_released) {
        mutex_unlock(&ksu_lifecycle_mutex);
        mutex_unlock(&ksu_lifecycle_txn_mutex);
        return;
    }
    if (ksu_global_state != KSU_LIFECYCLE_QUIESCED) {
        pr_emerg("lifecycle: release refused, state is not QUIESCED (%u)\n", ksu_global_state);
        mutex_unlock(&ksu_lifecycle_mutex);
        mutex_unlock(&ksu_lifecycle_txn_mutex);
        return;
    }

    /*
     * Precheck the complete table before releasing anything.  A release must
     * never partially run and then discover a subsystem that is not QUIESCED.
     */
    for (i = 0; i < ksu_subsystem_count; i++) {
        if (ksu_sub_state[i] != KSU_SUBSYSTEM_QUIESCED &&
            ksu_sub_state[i] != KSU_SUBSYSTEM_RELEASED) {
            pr_emerg("lifecycle: release refused: %s is in state %u, not QUIESCED\n",
                     ksu_subsystems[i]->name, ksu_sub_state[i]);
            mutex_unlock(&ksu_lifecycle_mutex);
            mutex_unlock(&ksu_lifecycle_txn_mutex);
            return;
        }
    }

    /*
     * Missing dependencies are allowed here only because release_all() runs
     * after every registered subsystem is QUIESCED.  The only path that can
     * reach QUIESCED with an incomplete graph is the proven init rollback,
     * where a missing provider never registered and never published an entry.
     */
    ret = ksu_lifecycle_order_locked(order, &order_count, true);
    if (ret) {
        pr_emerg("lifecycle: release order failed: %d\n", ret);
        mutex_unlock(&ksu_lifecycle_mutex);
        mutex_unlock(&ksu_lifecycle_txn_mutex);
        return;
    }

    ksu_global_state = KSU_LIFECYCLE_RELEASING;
    mutex_unlock(&ksu_lifecycle_mutex);

    /* Dependents release before their dependencies, so a dependency stays
     * alive until every subsystem that can still reference it is released.
     * The state lock is dropped around each callback. */
    for (i = 0; i < order_count; i++) {
        unsigned int idx = order[i];
        const struct ksu_subsystem *sub;

        mutex_lock(&ksu_lifecycle_mutex);
        sub = ksu_subsystems[idx];
        if (ksu_sub_state[idx] == KSU_SUBSYSTEM_RELEASED) {
            mutex_unlock(&ksu_lifecycle_mutex);
            continue;
        }
        if (ksu_sub_state[idx] != KSU_SUBSYSTEM_QUIESCED) {
            pr_emerg("lifecycle: internal release state mismatch for %s (%u)\n",
                     sub->name, ksu_sub_state[idx]);
            mutex_unlock(&ksu_lifecycle_mutex);
            continue;
        }
        mutex_unlock(&ksu_lifecycle_mutex);

        if (sub->release)
            sub->release();

        mutex_lock(&ksu_lifecycle_mutex);
        ksu_sub_state[idx] = KSU_SUBSYSTEM_RELEASED;
        mutex_unlock(&ksu_lifecycle_mutex);
    }

    mutex_lock(&ksu_lifecycle_mutex);
    /*
     * Defensive final commit: registration is serialized by the transaction
     * lock, but never overwrite a failure state if some other path changed
     * it while release callbacks ran.  Only commit QUIESCED from RELEASING
     * with no sticky registration failure.
     */
    if (ksu_registration_failed || ksu_global_state != KSU_LIFECYCLE_RELEASING) {
        pr_emerg("lifecycle: release final state changed (state=%u sticky=%d); refusing QUIESCED commit\n",
                 ksu_global_state, ksu_registration_failed);
        if (ksu_registration_failed && ksu_global_state == KSU_LIFECYCLE_RELEASING)
            ksu_global_state = KSU_LIFECYCLE_QUIESCE_FAILED;
        ksu_released = true;
        mutex_unlock(&ksu_lifecycle_mutex);
        mutex_unlock(&ksu_lifecycle_txn_mutex);
        return;
    }
    ksu_released = true;
    /* Keep QUIESCED as the externally visible terminal state. */
    ksu_global_state = KSU_LIFECYCLE_QUIESCED;
    mutex_unlock(&ksu_lifecycle_mutex);
    mutex_unlock(&ksu_lifecycle_txn_mutex);
    pr_info("lifecycle: release phase completed\n");
}
