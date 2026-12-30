/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __KSU_H_LIFECYCLE
#define __KSU_H_LIFECYCLE

#include <linux/types.h>

/*
 * Unified module lifecycle.
 *
 * A module may only enter module_exit() after this manager has reached
 * KSU_LIFECYCLE_QUIESCED.  While the state is RUNNING, QUIESCING or
 * QUIESCE_FAILED the long-term module reference acquired by
 * ksu_lifecycle_init() keeps delete_module() from entering module_exit().
 *
 * QUIESCE and RELEASE are two global phases:
 *
 *   QUIESCE: stop new entries, revoke external registration, close gates and
 *            drain calls.  It never releases shared resources.
 *   RELEASE: only after ALL subsystems are QUIESCED, module_exit() calls
 *            ksu_lifecycle_release_all().  No release runs if any quiesce
 *            failed.
 */
enum ksu_lifecycle_state {
    KSU_LIFECYCLE_RUNNING = 0,
    KSU_LIFECYCLE_QUIESCING,
    KSU_LIFECYCLE_QUIESCE_FAILED,
    KSU_LIFECYCLE_QUIESCED,
    KSU_LIFECYCLE_RELEASING,
    /* Quiesce failed and lifecycle is rolling already-quiesced subsystems
     * back to RUNNING. */
    KSU_LIFECYCLE_ROLLING_BACK,
    /* A quiesce failed and at least one resume callback failed.  The module
     * remains loaded with the long-term reference held; it is unsafe to retry
     * unload or claim that all services are running. */
    KSU_LIFECYCLE_ROLLBACK_FAILED,
};

enum ksu_subsystem_state {
    KSU_SUBSYSTEM_UNINIT = 0,
    KSU_SUBSYSTEM_RUNNING,
    KSU_SUBSYSTEM_QUIESCING,
    KSU_SUBSYSTEM_QUIESCED,
    KSU_SUBSYSTEM_FAILED,
    KSU_SUBSYSTEM_RELEASED,
    KSU_SUBSYSTEM_ROLLING_BACK,
};

struct ksu_lifecycle_status {
    u32 state;
    u32 failed_subsystem;
    s32 error;
    u32 subsystem_count;
    bool long_ref_held;
};

struct ksu_subsystem {
    const char *name;
    /* Names of subsystems this subsystem depends on.  Quiesce runs the
     * dependent before its dependencies; release uses the same order. */
    const char *const *deps;
    unsigned int nr_deps;
    /* Must be idempotent and resumable: retry after a failure continues from
     * saved slot/original/gate state.  A failed quiesce may have partially
     * stopped the subsystem; lifecycle calls resume() on the failed subsystem
     * itself and then on every previously quiesced subsystem in reverse
     * quiesce order. */
    int (*quiesce)(void);
    /* Mandatory rollback callback.  Must restore every hook, work item, gate
     * and handler that quiesce() removed, be idempotent, and return an error
     * if it cannot prove the subsystem is fully running again. */
    int (*resume)(void);
    /* Only called after every registered subsystem returned 0 from quiesce. */
    void (*release)(void);
};

int ksu_lifecycle_init(void);
void ksu_lifecycle_abort_init(void);
int ksu_lifecycle_register(const struct ksu_subsystem *subsystem);
bool ksu_lifecycle_registration_failed(void);
int ksu_lifecycle_registration_error(void);
const char *ksu_lifecycle_registration_failed_name(void);

int ksu_lifecycle_prepare_unload(struct ksu_lifecycle_status *status);
int ksu_lifecycle_rollback_init(struct ksu_lifecycle_status *status);
/* Retry recovery from ROLLBACK_FAILED without releasing anything. */
int ksu_lifecycle_retry_rollback(struct ksu_lifecycle_status *status);
void ksu_lifecycle_get_status(struct ksu_lifecycle_status *status);
bool ksu_lifecycle_is_quiesced(void);
void ksu_lifecycle_release_all(void);

#endif /* __KSU_H_LIFECYCLE */
