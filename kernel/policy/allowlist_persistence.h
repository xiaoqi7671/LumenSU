#ifndef __KSU_ALLOWLIST_PERSISTENCE_H
#define __KSU_ALLOWLIST_PERSISTENCE_H

#include <linux/types.h>

struct app_profile;
struct file;

/* Fixed directory used by the current Android 5.10/F2FS backend. */
#define KSU_ALLOWLIST_SLOT_DIR_PATH "/data/adb/ksu/allowlist"

/* Backend capability flags reported to the allowlist core. */
#define KSU_ALLOWLIST_PERSIST_CAP_DUAL_SLOT       (1U << 0)
#define KSU_ALLOWLIST_PERSIST_CAP_FIXED_CAPACITY  (1U << 1)
#define KSU_ALLOWLIST_PERSIST_CAP_NO_DIR_FSYNC    (1U << 2)
#define KSU_ALLOWLIST_PERSIST_CAP_SYNC_RESULT     (1U << 3)
#define KSU_ALLOWLIST_PERSIST_CAP_SYNC_MAY_CHECKPOINT (1U << 4)

struct ksu_allowlist_persistence_info {
    const char *name;
    u32 capabilities;
    /* Conservative statement: ordinary file fsync may still fall back to a
     * filesystem-global checkpoint depending on F2FS state. */
    bool sync_may_trigger_checkpoint;
    const char *sync_note;
};

enum ksu_allowlist_load_state {
    KSU_ALLOWLIST_LOAD_FRESH = 0,          /* no valid slot, fresh/empty layout */
    KSU_ALLOWLIST_LOAD_VALID = 1,          /* selected highest valid generation */
    KSU_ALLOWLIST_LOAD_FALLBACK_OLD = 2,   /* one slot invalid; valid slot used */
    KSU_ALLOWLIST_LOAD_BOTH_INVALID = 3,   /* no slot passed validation */
    KSU_ALLOWLIST_LOAD_MIGRATED = 4,       /* legacy .allowlist migrated to slot */
    KSU_ALLOWLIST_LOAD_MIGRATION_FAILED = 5, /* legacy exists but cannot load */
};

struct ksu_allowlist_load_result {
    enum ksu_allowlist_load_state state;
    struct app_profile *profiles; /* kvmalloc'ed copy owned by caller */
    size_t count;
    u64 generation;
    unsigned int selected_slot; /* 0 or 1; 2 when no slot selected */
    unsigned int valid_mask;
    int slot_error[2];
    u64 slot_generation[2];
    bool same_generation_tie;
    bool recovered_older_generation;
    bool both_slots_invalid;
    bool slots_created;
    bool migrated_from_legacy;
    bool migration_failed;
    int migration_error;
};

struct ksu_allowlist_save_result {
    int write_status;       /* 0 or negative kernel error from write path */
    int sync_status;        /* 0 or negative kernel error from vfs_fsync() */
    bool sync_attempted;    /* true once vfs_fsync() was actually called */
    bool sync_succeeded;    /* true only when vfs_fsync() returned 0 */
    bool durable;           /* true only when full write + fsync succeeded */
    bool state_uncertain;   /* write hit storage but durability not confirmed */
    unsigned int written_slot;
    u64 generation;
};

/*
 * Minimal stable persistence interface.  Generation, snapshot, coalescing,
 * writer admission, quiesce/resume and rollback stay in allowlist.c.  A new
 * backend only supplies these operations and selection in
 * ksu_allowlist_persistence_get().
 */
struct ksu_allowlist_persistence_ops {
    const char *name;
    u32 capabilities;
    int (*init)(void);
    const struct ksu_allowlist_persistence_info *(*info)(void);
    int (*load)(struct ksu_allowlist_load_result *result);
    int (*save)(struct file *dir_file,
                const struct app_profile *profiles, size_t count,
                u64 generation, struct ksu_allowlist_save_result *result);
    void (*exit)(void);
};

const struct ksu_allowlist_persistence_ops *ksu_allowlist_persistence_get(void);

#endif
