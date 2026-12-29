#include <linux/version.h>
#include <linux/rcupdate.h>
#include <linux/atomic.h>
#include <linux/limits.h>
#include <linux/rculist.h>
#include <linux/mutex.h>
#include <linux/task_work.h>
#include "core/lifecycle.h"
#include <linux/capability.h>
#include <linux/compiler.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/user_namespace.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
#include <linux/mnt_idmapping.h>
#endif
#include <linux/gfp.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/types.h>
#include <linux/compiler_types.h>
#include <linux/hashtable.h>
#include <linux/kref.h>
#include <linux/workqueue.h>
#include <linux/wait.h>
#include <linux/delay.h>
#include <linux/mm.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/module.h>
#include <linux/jiffies.h>
#include <linux/lockdep.h>

#include "klog.h" // IWYU pragma: keep
#include "ksu.h"
#include "runtime/ksud_boot.h"
#include "selinux/selinux.h"
#include "policy/allowlist.h"
#include "policy/uid_policy.h"
#include "uapi/supercall.h"
#include "manager/manager_identity.h"
#include "infra/su_mount_ns.h"
#include "feature/shell_su_adb_only.h"

#define FILE_MAGIC 0x7f4b5355 // ' KSU', u32
#define FILE_FORMAT_VERSION 4 // u32
#define KERNEL_SU_ALLOWLIST_NAME ".allowlist"

#define KSU_APP_PROFILE_PRESERVE_UID 9999 // NOBODY_UID
#define KSU_DEFAULT_SELINUX_DOMAIN "u:r:" KERNEL_SU_DOMAIN ":s0"

// default profiles, these may be used frequently, so we cache it
static struct root_profile default_root_profile;
// This means that we will umount modules by default!
static struct non_root_profile default_non_root_profile = { .umount_modules = true };
#define KSU_ALLOWLIST_RETRY_BASE_MS 100U
#define KSU_ALLOWLIST_RETRY_MAX_MS 30000U
#define KSU_ALLOWLIST_QUIESCE_TIMEOUT_MS 10000U

struct allowlist_bridge {
    struct callback_head cb;
    struct task_struct *task;
};

static atomic64_t ksu_allowlist_requested_generation = ATOMIC64_INIT(0);
static u64 ksu_allowlist_persisted_generation;
static DEFINE_MUTEX(ksu_allowlist_state_lock);
static DECLARE_WAIT_QUEUE_HEAD(ksu_allowlist_state_wait);
static bool ksu_allowlist_quiescing;
static bool ksu_allowlist_bridge_inflight;
static bool ksu_allowlist_bridge_running;
static bool ksu_allowlist_worker_active;
static bool ksu_allowlist_worker_running;
static unsigned int ksu_allowlist_active_writers;
static struct file *ksu_allowlist_dir_file;
static struct allowlist_bridge ksu_allowlist_bridge;
static struct delayed_work ksu_allowlist_work;
static struct workqueue_struct *ksu_allowlist_wq;
static unsigned int ksu_allowlist_retry_attempt;
static int ksu_allowlist_last_error;
static bool ksu_allowlist_state_uncertain;
static bool ksu_allowlist_subsystem_registered;

static void __init init_default_profiles()
{
    kernel_cap_t full_cap = CAP_FULL_SET;

    default_root_profile.uid = 0;
    default_root_profile.gid = 0;
    default_root_profile.groups_count = 1;
    default_root_profile.groups[0] = 0;
    memcpy(&default_root_profile.capabilities.effective, &full_cap,
           sizeof(default_root_profile.capabilities.effective));
    default_root_profile.namespaces = KSU_NS_INHERITED;
    strcpy(default_root_profile.selinux_domain, KSU_DEFAULT_SELINUX_DOMAIN);

    default_root_profile.flags = 0;
}

struct perm_data {
    struct hlist_node list;
    struct rcu_head rcu;
    struct kref ref;
    struct app_profile profile;
};

// protected by rcu
#define ALLOW_LIST_BITS 8
static DEFINE_HASHTABLE(allow_list, ALLOW_LIST_BITS);
static u16 allow_list_count = 0;

#define KERNEL_SU_ALLOWLIST_DIR "/data/adb/ksu"
#define KERNEL_SU_ALLOWLIST KERNEL_SU_ALLOWLIST_DIR "/.allowlist"

void ksu_persistent_allow_list(void);

struct app_profile *ksu_get_app_profile(uid_t uid)
{
    struct perm_data *p = NULL;
    bool found;

retry:
    found = false;
    hash_for_each_possible_rcu (allow_list, p, list, uid) {
        if (uid == p->profile.curr_uid) {
            // found it, override it with ours
            found = true;
            break;
        }
    }

    if (!found)
        return NULL;

    if (!kref_get_unless_zero(&p->ref)) {
        goto retry;
    }

    return &p->profile;
}

static inline bool forbid_system_uid(uid_t uid)
{
#define SHELL_UID 2000
#define SYSTEM_UID 1000
    return uid < SHELL_UID && uid != SYSTEM_UID;
}

static bool uid_policy_allow_su(uid_t uid, const struct app_profile *profile)
{
    if (forbid_system_uid(uid))
        return false;

    if (unlikely(is_uid_manager(uid))) {
        // manager is always allowed!
        return true;
    }

    if (unlikely(allow_shell) && uid == SHELL_UID)
        return true;

    return profile && profile->allow_su;
}

static bool uid_policy_should_umount(uid_t uid, const struct app_profile *profile)
{
    if (likely(ksu_is_manager_appid_valid()) && unlikely(ksu_get_manager_appid() == uid % PER_USER_RANGE)) {
        // we should not umount on manager!
        return false;
    }
#ifdef CONFIG_KSU_DISABLE_POLICY
    return !uid_policy_allow_su(uid, profile);
#else
    if (!profile) {
        // no app profile found, it must be non root app
        return READ_ONCE(default_non_root_profile.umount_modules);
    }
    if (profile->allow_su) {
        // if found and it is granted to su, we shouldn't umount for it
        return false;
    }
    // found an app profile
    if (profile->nrp_config.use_default)
        return READ_ONCE(default_non_root_profile.umount_modules);
    return profile->nrp_config.profile.umount_modules;
#endif
}

static bool default_uid_policy_umount(void)
{
#ifdef CONFIG_KSU_DISABLE_POLICY
    return true;
#else
    return READ_ONCE(default_non_root_profile.umount_modules);
#endif
}

static bool uid_policy_equal(const struct app_profile *old, const struct app_profile *new)
{
    uid_t uid = new->curr_uid;

    return uid_policy_allow_su(uid, old) == uid_policy_allow_su(uid, new) &&
           uid_policy_should_umount(uid, old) == uid_policy_should_umount(uid, new);
}

static bool profile_valid(struct app_profile *profile)
{
    if (!profile) {
        return false;
    }

    if (strnlen(profile->key, sizeof(profile->key)) >= sizeof(profile->key)) {
        pr_err("invalid app_profile key\n");
        return false;
    }

    if (profile->version != KSU_APP_PROFILE_VER) {
        pr_info("Unsupported profile version: %d\n", profile->version);
        return false;
    }

    if (profile->allow_su) {
#ifndef CONFIG_KSU_DISABLE_POLICY
        if (profile->rp_config.profile.groups_count > KSU_MAX_GROUPS) {
            pr_err("invalid groups_count in app_profile: %s\n", profile->key);
            return false;
        }

        static const size_t domain_len = sizeof(profile->rp_config.profile.selinux_domain);
        size_t len = strnlen(profile->rp_config.profile.selinux_domain, domain_len);

        if (len == 0 || len >= domain_len) {
            pr_err("invalid selinux_domain in app_profile: %s\n", profile->key);
            return false;
        }
#endif
    }

    return true;
}

static void release_perm_data(struct kref *ref)
{
    struct perm_data *p = container_of(ref, struct perm_data, ref);
    kfree_rcu(p, rcu);
}

static void put_perm_data(struct perm_data *data)
{
    kref_put(&data->ref, release_perm_data);
}

static void profile_normalize(const struct app_profile *src, struct app_profile *dst)
{
    size_t len;

    memset(dst, 0, sizeof(*dst));
    dst->version = src->version;
    len = strnlen(src->key, sizeof(src->key));
    if (len > sizeof(dst->key))
        len = sizeof(dst->key);
    memcpy(dst->key, src->key, len);
    dst->curr_uid = src->curr_uid;
    dst->allow_su = src->allow_su ? true : false;

    if (dst->allow_su) {
        dst->rp_config.use_default = src->rp_config.use_default ? true : false;
        len = strnlen(src->rp_config.template_name, sizeof(src->rp_config.template_name));
        if (len > sizeof(dst->rp_config.template_name))
            len = sizeof(dst->rp_config.template_name);
        memcpy(dst->rp_config.template_name, src->rp_config.template_name, len);

        dst->rp_config.profile.uid = src->rp_config.profile.uid;
        dst->rp_config.profile.gid = src->rp_config.profile.gid;
        dst->rp_config.profile.groups_count = src->rp_config.profile.groups_count;
        if (dst->rp_config.profile.groups_count <= KSU_MAX_GROUPS)
            memcpy(dst->rp_config.profile.groups, src->rp_config.profile.groups,
                   dst->rp_config.profile.groups_count * sizeof(dst->rp_config.profile.groups[0]));
        memcpy(&dst->rp_config.profile.capabilities,
               &src->rp_config.profile.capabilities,
               sizeof(dst->rp_config.profile.capabilities));
        len = strnlen(src->rp_config.profile.selinux_domain,
                      sizeof(src->rp_config.profile.selinux_domain));
        if (len > sizeof(dst->rp_config.profile.selinux_domain))
            len = sizeof(dst->rp_config.profile.selinux_domain);
        memcpy(dst->rp_config.profile.selinux_domain,
               src->rp_config.profile.selinux_domain, len);
        dst->rp_config.profile.namespaces = src->rp_config.profile.namespaces;
        dst->rp_config.profile.flags = src->rp_config.profile.flags;
    } else {
        dst->nrp_config.use_default = src->nrp_config.use_default ? true : false;
        dst->nrp_config.profile.umount_modules =
            src->nrp_config.profile.umount_modules ? true : false;
    }
}

static void allowlist_note_persist_locked(void)
{
    lockdep_assert_held(&ksu_uid_policy_mutex);
    atomic64_inc(&ksu_allowlist_requested_generation);
}

/*
 * Every allowlist hash mutation must pass this gate.  Once lifecycle quiesce
 * starts, no new writer may enter and quiesce waits for already-admitted
 * writers to finish before it can declare the subsystem drained.  This keeps
 * the quiesce reversible even if an external caller's own stop path is only
 * best-effort.
 */
static bool allowlist_writer_begin(void)
{
    bool allowed = false;

    mutex_lock(&ksu_allowlist_state_lock);
    if (!ksu_allowlist_quiescing) {
        ksu_allowlist_active_writers++;
        allowed = true;
    }
    mutex_unlock(&ksu_allowlist_state_lock);
    return allowed;
}

static void allowlist_writer_end(void)
{
    mutex_lock(&ksu_allowlist_state_lock);
    if (unlikely(!ksu_allowlist_active_writers)) {
        pr_err("allowlist: writer_end without active writer\n");
        mutex_unlock(&ksu_allowlist_state_lock);
        return;
    }
    ksu_allowlist_active_writers--;
    wake_up_all(&ksu_allowlist_state_wait);
    mutex_unlock(&ksu_allowlist_state_lock);
}

static int __ksu_set_app_profile(struct app_profile *profile, bool allow_persist)
{
    struct app_profile normalized;
    struct perm_data *p, *np;
    int result = 0;
    bool policy_changed = false;
    bool persist_changed = false;
    bool notify = false;

    if (!profile_valid(profile)) {
        pr_err("Failed to set app profile: invalid profile!\n");
        return -EINVAL;
    }

#ifdef CONFIG_KSU_DISABLE_POLICY
    if (profile->allow_su) {
        profile->rp_config.use_default = true;
        memset(profile->rp_config.template_name, 0, sizeof(profile->rp_config.template_name));
        memset(&profile->rp_config.profile, 0, sizeof(profile->rp_config.profile));
    } else {
        profile->nrp_config.use_default = true;
        memset(&profile->nrp_config.profile, 0, sizeof(profile->nrp_config.profile));
    }
#endif

    // only allow default non root profile
    if (unlikely(profile->curr_uid == KSU_APP_PROFILE_PRESERVE_UID && strcmp(profile->key, "$") != 0)) {
        return -EINVAL;
    }

    profile_normalize(profile, &normalized);

    mutex_lock(&ksu_uid_policy_mutex);

    hash_for_each_possible (allow_list, p, list, profile->curr_uid) {
        if (profile->curr_uid == p->profile.curr_uid) {
            if (strcmp(profile->key, p->profile.key) != 0) {
                pr_warn("ksu_set_app_profile: key changed: uid=%d orig=%s new=%s\n",
                        profile->curr_uid, p->profile.key, profile->key);
            }
            persist_changed = memcmp(&p->profile, &normalized, sizeof(normalized)) != 0;
            if (profile->curr_uid != KSU_APP_PROFILE_PRESERVE_UID)
                policy_changed = !uid_policy_equal(&p->profile, &normalized);

            // found it, just override it all!
            np = (struct perm_data *)kzalloc(sizeof(struct perm_data), GFP_KERNEL);
            if (!np) {
                result = -ENOMEM;
                goto out_unlock;
            }
            kref_init(&np->ref);
            memcpy(&np->profile, &normalized, sizeof(normalized));
            hlist_replace_rcu(&p->list, &np->list);
            put_perm_data(p);
            goto out;
        }
    }

    if (unlikely(allow_list_count == U16_MAX)) {
        pr_err("too many app profile\n");
        result = -E2BIG;
        goto out_unlock;
    }

    // not found, alloc a new node!
    np = (struct perm_data *)kzalloc(sizeof(struct perm_data), GFP_KERNEL);
    if (!np) {
        pr_err("ksu_set_app_profile alloc failed\n");
        result = -ENOMEM;
        goto out_unlock;
    }

    kref_init(&np->ref);
    memcpy(&np->profile, &normalized, sizeof(normalized));
    persist_changed = true;
    if (normalized.allow_su) {
        pr_info("set root profile, key: %s, uid: %d, gid: %d, context: %s\n",
                normalized.key, normalized.curr_uid, normalized.rp_config.profile.gid,
                normalized.rp_config.profile.selinux_domain);
    } else {
        pr_info("set app profile, key: %s, uid: %d, umount modules: %d\n",
                normalized.key, normalized.curr_uid,
                normalized.nrp_config.profile.umount_modules);
    }

    hash_add_rcu(allow_list, &np->list, np->profile.curr_uid);
    ++allow_list_count;
    policy_changed = normalized.curr_uid != KSU_APP_PROFILE_PRESERVE_UID;

out:
    result = 0;

    if (unlikely(normalized.curr_uid == KSU_APP_PROFILE_PRESERVE_UID)) {
        // set default non root profile
        bool old_umount = default_uid_policy_umount();

        WRITE_ONCE(default_non_root_profile.umount_modules,
                   normalized.nrp_config.profile.umount_modules);
        policy_changed = old_umount != default_uid_policy_umount();
    }

    if (policy_changed) {
        ksu_uid_policy_changed();
        notify = true;
    }
    if (persist_changed && allow_persist)
        allowlist_note_persist_locked();

out_unlock:
    mutex_unlock(&ksu_uid_policy_mutex);
    if (notify)
        ksu_uid_policy_notify();
    if (persist_changed && allow_persist && result == 0)
        ksu_persistent_allow_list();
    return result;
}

int ksu_set_app_profile(struct app_profile *profile)
{
    int ret;

    if (!allowlist_writer_begin()) {
        pr_warn("set_app_profile rejected while allowlist is quiescing\n");
        return -ESHUTDOWN;
    }
    ret = __ksu_set_app_profile(profile, true);
    allowlist_writer_end();
    return ret;
}

bool __ksu_is_allow_uid(uid_t uid)
{
    struct perm_data *p;

    if (forbid_system_uid(uid)) {
        // do not bother going through the list if it's system
        return false;
    }

    if (uid_policy_allow_su(uid, NULL)) {
        return true;
    }

    rcu_read_lock();
    hash_for_each_possible_rcu (allow_list, p, list, uid) {
        if (uid == p->profile.curr_uid && p->profile.allow_su) {
            rcu_read_unlock();
            return true;
        }
    }
    rcu_read_unlock();

    return false;
}

bool ksu_is_uid_granted_root(uid_t uid)
{
    if (unlikely(uid == 0)) {
        // already root, but only allow our domain.
        return is_ksu_domain();
    }
    return __ksu_is_allow_uid(uid);
}

bool __ksu_is_allow_uid_for_current(uid_t uid)
{
    if (unlikely(uid == SHELL_UID) && !ksu_shell_su_allowed_for_current()) {
        return false;
    }
    return ksu_is_uid_granted_root(uid);
}

bool ksu_uid_should_umount(uid_t uid)
{
    if (likely(ksu_is_manager_appid_valid()) && unlikely(ksu_get_manager_appid() == uid % PER_USER_RANGE)) {
        // we should not umount on manager!
        return false;
    }
#ifdef CONFIG_KSU_DISABLE_POLICY
    return !__ksu_is_allow_uid(uid);
#else
    struct app_profile *profile;
    bool res;

    rcu_read_lock();
    profile = ksu_get_app_profile(uid);
    res = uid_policy_should_umount(uid, profile);
    rcu_read_unlock();

    if (profile)
        ksu_put_app_profile(profile);
    return res;
#endif
}

int ksu_get_uid_policy_snapshot(struct ksu_get_uid_policy_snapshot_cmd *cmd, struct ksu_uid_policy *entries)
{
    struct perm_data *p;
    u32 count = 0;
    int bucket;

    mutex_lock(&ksu_uid_policy_mutex);
    hash_for_each (allow_list, bucket, p, list) {
        uid_t uid = p->profile.curr_uid;

        if (uid == KSU_APP_PROFILE_PRESERVE_UID)
            continue;
        if (count < cmd->capacity) {
            entries[count] = (struct ksu_uid_policy){
                .uid = uid,
                .allow_su = uid_policy_allow_su(uid, &p->profile),
                .umount_modules = uid_policy_should_umount(uid, &p->profile),
            };
        }
        count++;
    }
    cmd->generation = ksu_uid_policy_generation();
    cmd->count = count;
    cmd->manager_appid = ksu_get_manager_appid();
    cmd->default_umount_modules = default_uid_policy_umount();
    mutex_unlock(&ksu_uid_policy_mutex);

    return count > cmd->capacity ? -ENOSPC : 0;
}

void ksu_put_app_profile(struct app_profile *profile)
{
    struct perm_data *p = container_of(profile, struct perm_data, profile);
    put_perm_data(p);
}

struct root_profile *ksu_get_root_profile(uid_t uid)
{
#ifdef CONFIG_KSU_DISABLE_POLICY
    (void)uid;
    return &default_root_profile;
#else
    struct perm_data *p = NULL;
    struct root_profile *res;

    rcu_read_lock();
    if (is_uid_manager(uid)) {
        goto use_default;
    }

    if (unlikely(allow_shell && uid == SHELL_UID)) {
        goto use_default;
    }

retry:
    res = NULL;
    hash_for_each_possible_rcu (allow_list, p, list, uid) {
        if (uid == p->profile.curr_uid && p->profile.allow_su) {
            if (!p->profile.rp_config.use_default) {
                if (!kref_get_unless_zero(&p->ref)) {
                    goto retry;
                }
                res = &p->profile.rp_config.profile;
            }
            break;
        }
    }

    if (unlikely(!res)) {
    use_default:
        res = &default_root_profile;
    }

    rcu_read_unlock();
    return res;
#endif
}

void ksu_put_root_profile(struct root_profile *profile)
{
    if (likely(profile == &default_root_profile))
        return;
    struct perm_data *p = container_of(profile, struct perm_data, profile.rp_config.profile);
    put_perm_data(p);
}

bool ksu_get_allow_list(int *array, u16 length, u16 *out_length, u16 *out_total, bool allow)
{
    struct perm_data *p = NULL;
    u16 i = 0, j = 0;
    int iter;
    rcu_read_lock();
    hash_for_each_rcu (allow_list, iter, p, list) {
        if (p->profile.allow_su == allow && !is_uid_manager(p->profile.curr_uid)) {
            if (j < length) {
                array[j++] = p->profile.curr_uid;
            }
            ++i;
        }
    }
    rcu_read_unlock();
    if (out_length) {
        *out_length = j;
    }
    if (out_total) {
        *out_total = i;
    }

    return true;
}

#define KERNEL_SU_ALLOWLIST_TMP ".allowlist.tmp"

static struct file *allowlist_open_in_dir(struct file *dir_file, const char *name,
                                          int flags, umode_t mode)
{
    if (IS_ERR_OR_NULL(dir_file))
        return ERR_PTR(-ENOENT);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
    return file_open_root(&dir_file->f_path, name, flags, mode);
#else
    return file_open_root(dir_file->f_path.dentry, dir_file->f_path.mnt,
                          name, flags, mode);
#endif
}

static int write_allow_list(struct file *fp, const struct app_profile *profiles,
                            size_t count)
{
    u32 magic = FILE_MAGIC;
    u32 version = FILE_FORMAT_VERSION;
    loff_t off = 0;
    size_t i;
    ssize_t written;

    // store magic and version
    written = kernel_write(fp, &magic, sizeof(magic), &off);
    if (written != sizeof(magic)) {
        pr_err("save_allow_list write magic failed: %zd\n", written);
        return written < 0 ? (int)written : -EIO;
    }

    written = kernel_write(fp, &version, sizeof(version), &off);
    if (written != sizeof(version)) {
        pr_err("save_allow_list write version failed: %zd\n", written);
        return written < 0 ? (int)written : -EIO;
    }

    for (i = 0; i < count; i++) {
        written = kernel_write(fp, &profiles[i], sizeof(profiles[i]), &off);
        if (written != sizeof(profiles[i])) {
            int ret = written < 0 ? (int)written : -EIO;
            pr_err("save_allow_list write profile uid=%u failed: %zd\n",
                   profiles[i].curr_uid, written);
            return ret;
        }
    }

    return vfs_fsync(fp, 0);
}

static int unlink_allow_list_tmp(struct file *fp, struct file *dir_file)
{
    struct dentry *tmp = fp->f_path.dentry;
    struct dentry *dir = dget_parent(tmp);
    int ret;

    if (fp->f_path.mnt != dir_file->f_path.mnt || dir != dir_file->f_path.dentry) {
        dput(dir);
        return -EXDEV;
    }

    ret = mnt_want_write(fp->f_path.mnt);
    if (ret)
        goto out_dput_dir;

    inode_lock_nested(d_inode(dir), I_MUTEX_PARENT);
    if (d_unhashed(tmp) || tmp->d_parent != dir) {
        ret = -ESTALE;
        goto out_unlock;
    }
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
    ret = vfs_unlink(&nop_mnt_idmap, d_inode(dir), tmp, NULL);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
    ret = vfs_unlink(&init_user_ns, d_inode(dir), tmp, NULL);
#else
    ret = vfs_unlink(d_inode(dir), tmp, NULL);
#endif
out_unlock:
    inode_unlock(d_inode(dir));
    mnt_drop_write(fp->f_path.mnt);
out_dput_dir:
    dput(dir);
    return ret;
}

static int replace_allow_list(struct file *fp, struct file *dir_file)
{
    struct dentry *tmp = fp->f_path.dentry;
    struct dentry *dir = dget_parent(tmp);
    struct dentry *target = NULL;
    const char *name = KERNEL_SU_ALLOWLIST_NAME;
    int ret;

    if (fp->f_path.mnt != dir_file->f_path.mnt || dir != dir_file->f_path.dentry) {
        dput(dir);
        return -EXDEV;
    }

    ret = mnt_want_write(fp->f_path.mnt);
    if (ret)
        goto out_dput_dir;

    inode_lock_nested(d_inode(dir), I_MUTEX_PARENT);
    if (d_unhashed(tmp) || tmp->d_parent != dir) {
        ret = -ESTALE;
        goto out_unlock;
    }

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
    /*
     * lookup_noperm() is a filesystem-internal helper and must not be used by
     * generic code. lookup_one() is the exported interface for this context;
     * since 6.16 it takes a qstr and the mount idmap explicitly.
     */
    target = lookup_one(&nop_mnt_idmap, &QSTR(name), dir);
#else
    target = lookup_one_len(name, dir, strlen(name));
#endif
    if (IS_ERR(target)) {
        ret = PTR_ERR(target);
        target = NULL;
        goto out_unlock;
    }

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
    {
        struct renamedata rd = {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
            .mnt_idmap = &nop_mnt_idmap,
            .old_parent = dir,
            .new_parent = dir,
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
            .old_mnt_idmap = &nop_mnt_idmap,
            .new_mnt_idmap = &nop_mnt_idmap,
            .old_parent = dir,
            .new_parent = dir,
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
            .old_mnt_idmap = &nop_mnt_idmap,
            .new_mnt_idmap = &nop_mnt_idmap,
            .old_dir = d_inode(dir),
            .new_dir = d_inode(dir),
#else
            .old_mnt_userns = &init_user_ns,
            .new_mnt_userns = &init_user_ns,
            .old_dir = d_inode(dir),
            .new_dir = d_inode(dir),
#endif
            .old_dentry = tmp,
            .new_dentry = target,
        };

        ret = vfs_rename(&rd);
    }
#else
    ret = vfs_rename(d_inode(dir), tmp, d_inode(dir), target, NULL, 0);
#endif
    if (ret)
        pr_err("save_allow_list rename failed: %d\n", ret);

out_unlock:
    inode_unlock(d_inode(dir));
    mnt_drop_write(fp->f_path.mnt);
out_dput_dir:
    dput(target);
    dput(dir);
    return ret;
}

static int persist_allow_list_batch(struct file *dir_file,
                                    const struct app_profile *profiles,
                                    size_t count, bool *state_uncertain)
{
    struct file *fp;
    int ret, unlink_ret;

    *state_uncertain = false;
    fp = allowlist_open_in_dir(dir_file, KERNEL_SU_ALLOWLIST_TMP,
                               O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
    if (IS_ERR(fp)) {
        ret = PTR_ERR(fp);
        pr_err("save_allow_list create temp file failed: %d\n", ret);
        return ret;
    }

    ret = write_allow_list(fp, profiles, count);
    if (!ret)
        ret = replace_allow_list(fp, dir_file);
    if (ret) {
        unlink_ret = unlink_allow_list_tmp(fp, dir_file);
        filp_close(fp, NULL);
        if (unlink_ret && unlink_ret != -ENOENT)
            pr_err("save_allow_list cleanup temp file failed: %d\n", unlink_ret);
        pr_err("save_allow_list failed: %d, keeping existing allowlist\n", ret);
        return ret;
    }

    filp_close(fp, NULL);
    /*
     * The rename has already published the new allowlist. A failure here only
     * means the directory entry sync was not confirmed; the old file is no
     * longer guaranteed to be preserved or visible after a crash, so callers
     * must NOT advance persisted_generation.
     */
    ret = vfs_fsync(dir_file, 0);
    if (ret) {
        *state_uncertain = true;
        pr_err("save_allow_list sync directory failed after rename: %d; persisted state is uncertain\n",
               ret);
    }
    return ret;
}

static struct app_profile *allowlist_take_snapshot(u64 *generation, size_t *count_out)
{
    struct app_profile *snapshot = NULL;
    size_t capacity = 0;

    for (;;) {
        struct perm_data *p;
        size_t count, i = 0;
        int bucket;

        mutex_lock(&ksu_uid_policy_mutex);
        *generation = atomic64_read(&ksu_allowlist_requested_generation);
        count = allow_list_count;
        if (count <= capacity) {
            hash_for_each (allow_list, bucket, p, list) {
                if (i < count)
                    snapshot[i++] = p->profile;
            }
            mutex_unlock(&ksu_uid_policy_mutex);
            *count_out = i;
            return snapshot;
        }
        mutex_unlock(&ksu_uid_policy_mutex);

        if (snapshot)
            kvfree(snapshot);
        capacity = count;
        snapshot = kvmalloc_array(capacity, sizeof(*snapshot), GFP_KERNEL);
        if (!snapshot)
            return ERR_PTR(-ENOMEM);
    }
}

static void ksu_allowlist_worker(struct work_struct *work);
static void ksu_allowlist_bridge_cb(struct callback_head *cb);

static unsigned int allowlist_retry_delay_ms_locked(void)
{
    unsigned int shift = min_t(unsigned int, ksu_allowlist_retry_attempt, 9);
    unsigned int delay = KSU_ALLOWLIST_RETRY_BASE_MS << shift;

    if (delay > KSU_ALLOWLIST_RETRY_MAX_MS)
        delay = KSU_ALLOWLIST_RETRY_MAX_MS;
    if (ksu_allowlist_retry_attempt < 9)
        ksu_allowlist_retry_attempt++;
    return delay;
}

static void allowlist_kick_pending_retry_locked(void)
{
    if (ksu_allowlist_worker_active && !ksu_allowlist_worker_running &&
        cancel_delayed_work(&ksu_allowlist_work))
        ksu_allowlist_worker_active = false;
}

static void allowlist_schedule_retry_locked(void)
{
    unsigned int delay_ms;

    if (!ksu_allowlist_wq || ksu_allowlist_worker_active)
        return;

    delay_ms = allowlist_retry_delay_ms_locked();
    ksu_allowlist_worker_active = true;
    if (!queue_delayed_work(ksu_allowlist_wq, &ksu_allowlist_work,
                            msecs_to_jiffies(delay_ms)))
        pr_warn("save_allow_list retry work was already queued\n");
    wake_up_all(&ksu_allowlist_state_wait);
}

static void allowlist_schedule_locked(void)
{
    if (!ksu_allowlist_wq)
        return;
    if (atomic64_read(&ksu_allowlist_requested_generation) <=
        ksu_allowlist_persisted_generation)
        return;
    if (ksu_allowlist_bridge_inflight || ksu_allowlist_worker_active)
        return;

    if (ksu_allowlist_dir_file) {
        ksu_allowlist_worker_active = true;
        if (!queue_delayed_work(ksu_allowlist_wq, &ksu_allowlist_work, 0))
            pr_warn("save_allow_list worker was already queued\n");
        wake_up_all(&ksu_allowlist_state_wait);
        return;
    }

    {
        struct allowlist_bridge *bridge = &ksu_allowlist_bridge;
        struct task_struct *tsk;
        int ret;

        rcu_read_lock();
        tsk = get_pid_task(find_vpid(1), PIDTYPE_PID);
        rcu_read_unlock();
        if (!tsk) {
            ksu_allowlist_last_error = -ESRCH;
            pr_err("save_allow_list find init task err\n");
            allowlist_schedule_retry_locked();
            return;
        }
        if (!try_module_get(THIS_MODULE)) {
            put_task_struct(tsk);
            ksu_allowlist_last_error = -ENODEV;
            allowlist_schedule_retry_locked();
            return;
        }

        memset(bridge, 0, sizeof(*bridge));
        bridge->task = tsk;
        init_task_work(&bridge->cb, ksu_allowlist_bridge_cb);
        ksu_allowlist_bridge_inflight = true;
        ksu_allowlist_bridge_running = false;
        ret = task_work_add(tsk, &bridge->cb, TWA_RESUME);
        if (ret) {
            ksu_allowlist_bridge_inflight = false;
            bridge->task = NULL;
            ksu_allowlist_last_error = ret;
            pr_warn("save_allow_list add task_work failed: %d\n", ret);
            put_task_struct(tsk);
            module_put(THIS_MODULE);
            allowlist_schedule_retry_locked();
            return;
        }
        wake_up_all(&ksu_allowlist_state_wait);
    }
}

static void ksu_allowlist_bridge_cb(struct callback_head *cb)
{
    struct allowlist_bridge *bridge =
        container_of(cb, struct allowlist_bridge, cb);
    struct task_struct *task = NULL;
    struct file *dir_fp = NULL;
    const struct cred *saved;

    mutex_lock(&ksu_allowlist_state_lock);
    ksu_allowlist_bridge_running = true;
    mutex_unlock(&ksu_allowlist_state_lock);

    /*
     * Quiesce keeps the bridge path alive until requested_generation has
     * actually reached disk.  The writer gate prevents new mutations; this
     * callback only serves a request that already existed before quiesce.
     */
    saved = override_creds(ksu_cred);
    dir_fp = filp_open(KERNEL_SU_ALLOWLIST_DIR, O_RDONLY | O_DIRECTORY, 0);
    revert_creds(saved);

    mutex_lock(&ksu_allowlist_state_lock);
    ksu_allowlist_bridge_running = false;
    ksu_allowlist_bridge_inflight = false;
    task = bridge->task;
    bridge->task = NULL;
    if (IS_ERR_OR_NULL(dir_fp)) {
        int err = IS_ERR(dir_fp) ? PTR_ERR(dir_fp) : -EIO;

        ksu_allowlist_last_error = err;
        pr_err("save_allow_list open dir failed: %d\n", err);
        dir_fp = NULL;
        allowlist_schedule_retry_locked();
    } else {
        if (unlikely(ksu_allowlist_dir_file)) {
            /* Should be impossible: scheduling excludes a second bridge. */
            pr_err("save_allow_list bridge found unexpected pending dir_file\n");
            allowlist_schedule_retry_locked();
        } else {
            ksu_allowlist_dir_file = dir_fp;
            dir_fp = NULL;
            allowlist_schedule_locked();
        }
    }
    wake_up_all(&ksu_allowlist_state_wait);
    mutex_unlock(&ksu_allowlist_state_lock);

    if (dir_fp)
        filp_close(dir_fp, NULL);
    if (task)
        put_task_struct(task);
    module_put(THIS_MODULE);
}

static void ksu_allowlist_worker(struct work_struct *work)
{
    struct file *dir_file;
    struct app_profile *snapshot = NULL;
    u64 snapshot_gen = 0;
    size_t snapshot_count = 0;
    int err = 0;
    bool failed = false;
    bool uncertain = false;

    (void)work;
    mutex_lock(&ksu_allowlist_state_lock);
    ksu_allowlist_worker_running = true;
    dir_file = ksu_allowlist_dir_file;
    ksu_allowlist_dir_file = NULL;
    if (!dir_file) {
        /* A delayed retry slot: hand control back to the PID1 bridge. */
        ksu_allowlist_worker_running = false;
        ksu_allowlist_worker_active = false;
        allowlist_schedule_locked();
        wake_up_all(&ksu_allowlist_state_wait);
        mutex_unlock(&ksu_allowlist_state_lock);
        return;
    }
    mutex_unlock(&ksu_allowlist_state_lock);

    while (true) {
        bool continue_work;

        mutex_lock(&ksu_allowlist_state_lock);
        continue_work = atomic64_read(&ksu_allowlist_requested_generation) >
                        ksu_allowlist_persisted_generation;
        mutex_unlock(&ksu_allowlist_state_lock);
        if (!continue_work)
            break;

        snapshot = allowlist_take_snapshot(&snapshot_gen, &snapshot_count);
        if (IS_ERR(snapshot)) {
            err = PTR_ERR(snapshot);
            snapshot = NULL;
            failed = true;
            break;
        }

        mutex_lock(&ksu_allowlist_state_lock);
        if (snapshot_gen <= ksu_allowlist_persisted_generation) {
            mutex_unlock(&ksu_allowlist_state_lock);
            kvfree(snapshot);
            snapshot = NULL;
            break;
        }
        mutex_unlock(&ksu_allowlist_state_lock);

        {
            const struct cred *saved = override_creds(ksu_cred);

            err = persist_allow_list_batch(dir_file, snapshot,
                                           snapshot_count, &uncertain);
            revert_creds(saved);
        }
        kvfree(snapshot);
        snapshot = NULL;
        if (err) {
            failed = true;
            break;
        }

        mutex_lock(&ksu_allowlist_state_lock);
        if (snapshot_gen > ksu_allowlist_persisted_generation)
            ksu_allowlist_persisted_generation = snapshot_gen;
        ksu_allowlist_retry_attempt = 0;
        ksu_allowlist_last_error = 0;
        ksu_allowlist_state_uncertain = false;
        wake_up_all(&ksu_allowlist_state_wait);
        mutex_unlock(&ksu_allowlist_state_lock);
        cond_resched();
    }

    if (dir_file)
        filp_close(dir_file, NULL);

    mutex_lock(&ksu_allowlist_state_lock);
    ksu_allowlist_worker_running = false;
    ksu_allowlist_worker_active = false;
    if (failed) {
        ksu_allowlist_last_error = err;
        ksu_allowlist_state_uncertain =
            ksu_allowlist_state_uncertain || uncertain;
        pr_err("save_allow_list worker failed: %d (requested=%llu persisted=%llu uncertain=%d)\n",
               err,
               (unsigned long long)atomic64_read(&ksu_allowlist_requested_generation),
               (unsigned long long)ksu_allowlist_persisted_generation,
               uncertain);
        allowlist_schedule_retry_locked();
    } else {
        /* A newer generation may have arrived while the last batch ran. */
        allowlist_schedule_locked();
    }
    wake_up_all(&ksu_allowlist_state_wait);
    mutex_unlock(&ksu_allowlist_state_lock);
}

static void allowlist_ensure_workqueue(void)
{
    struct workqueue_struct *wq;

    if (likely(READ_ONCE(ksu_allowlist_wq)))
        return;

    wq = alloc_ordered_workqueue("ksu_allowlist", WQ_MEM_RECLAIM);
    if (!wq) {
        pr_err("save_allow_list allocate workqueue failed\n");
        return;
    }

    mutex_lock(&ksu_allowlist_state_lock);
    if (!ksu_allowlist_wq) {
        WRITE_ONCE(ksu_allowlist_wq, wq);
        wq = NULL;
    }
    mutex_unlock(&ksu_allowlist_state_lock);
    if (wq)
        destroy_workqueue(wq);
}

void ksu_persistent_allow_list(void)
{
    allowlist_ensure_workqueue();
    mutex_lock(&ksu_allowlist_state_lock);
    if (!ksu_allowlist_wq) {
        mutex_unlock(&ksu_allowlist_state_lock);
        return;
    }
    if (atomic64_read(&ksu_allowlist_requested_generation) <=
        ksu_allowlist_persisted_generation) {
        mutex_unlock(&ksu_allowlist_state_lock);
        return;
    }
    /* A new generation must not sit behind an old retry backoff timer. */
    allowlist_kick_pending_retry_locked();
    allowlist_schedule_locked();
    mutex_unlock(&ksu_allowlist_state_lock);
}

static void migrate_profile(u32 version, struct app_profile *profile)
{
    char *domain;
    static const size_t domain_len = sizeof(profile->rp_config.profile.selinux_domain);

    switch (version) {
    case 2:
        if (profile->allow_su) {
            domain = profile->rp_config.profile.selinux_domain;
            if (strncmp(domain, "u:r:su:s0", domain_len) == 0) {
                strscpy_pad(domain, KSU_DEFAULT_SELINUX_DOMAIN, domain_len);
                pr_info("migrated domain of profile: %s\n", profile->key);
            }
        }
        fallthrough;
    case 3:
        if (profile->allow_su) {
            profile->rp_config.profile.flags = FLAG_KSU_NO_NEW_PRIVS;
        }
        break;
    }

    profile->version = KSU_APP_PROFILE_VER;
}

void ksu_load_allow_list()
{
#ifdef CONFIG_KSU_DISABLE_POLICY
    pr_info("allowlist load skipped because policy is disabled\n");
    return;
#endif

    loff_t off = 0;
    ssize_t ret = 0;
    struct file *fp = NULL;
    u32 magic;
    u32 version;
    size_t app_profile_size;

    if (!allowlist_writer_begin()) {
        pr_warn("load_allow_list rejected while allowlist is quiescing\n");
        return;
    }

    // load allowlist now!
    fp = filp_open(KERNEL_SU_ALLOWLIST, O_RDONLY, 0);
    if (IS_ERR(fp)) {
        pr_err("load_allow_list open file failed: %ld\n", PTR_ERR(fp));
        allowlist_writer_end();
        return;
    }

    // verify magic
    if (kernel_read(fp, &magic, sizeof(magic), &off) != sizeof(magic) || magic != FILE_MAGIC) {
        pr_err("allowlist file invalid: %d!\n", magic);
        goto exit;
    }

    // get file version
    if (kernel_read(fp, &version, sizeof(version), &off) != sizeof(version)) {
        pr_err("allowlist read version: %d failed\n", version);
        goto exit;
    }

    if (version < 2 || version > KSU_APP_PROFILE_VER) {
        pr_err("invalid allowlist version: %d\n", version);
        goto exit;
    }

    pr_info("allowlist version: %d\n", version);

    static const size_t kAppProfileSizePreV4 = 776;
    app_profile_size = version < KSU_APP_PROFILE_VER ? kAppProfileSizePreV4 : sizeof(struct app_profile);

    while (true) {
        struct app_profile profile;

        ret = kernel_read(fp, &profile, app_profile_size, &off);

        if (ret != app_profile_size) {
            if (ret != 0)
                pr_info("load_allow_list read err: %zd\n", ret);
            break;
        }

        migrate_profile(version, &profile);

        pr_info("load_allow_uid, name: %s, uid: %d, allow: %d\n", profile.key, profile.curr_uid, profile.allow_su);
        __ksu_set_app_profile(&profile, false);
    }
    filp_close(fp, 0);
    if (version < KSU_APP_PROFILE_VER) {
        mutex_lock(&ksu_uid_policy_mutex);
        allowlist_note_persist_locked();
        mutex_unlock(&ksu_uid_policy_mutex);
        ksu_persistent_allow_list();
    }
    allowlist_writer_end();
    return;

exit:
    filp_close(fp, 0);
    allowlist_writer_end();
}

void ksu_prune_allowlist(bool (*is_uid_valid)(uid_t, char *, void *), void *data)
{
    struct perm_data *np = NULL;
    struct hlist_node *tmp;
    int i;

    if (!ksu_boot_completed) {
        pr_info("boot not completed, skip prune\n");
        return;
    }

    if (!allowlist_writer_begin()) {
        pr_warn("prune_allowlist rejected while allowlist is quiescing\n");
        return;
    }

    bool modified = false;
    mutex_lock(&ksu_uid_policy_mutex);
    hash_for_each_safe (allow_list, i, tmp, np, list) {
        uid_t uid = np->profile.curr_uid;
        char *package = np->profile.key;
        // we use this uid for special cases, don't prune it!
        bool is_preserved_uid = uid == KSU_APP_PROFILE_PRESERVE_UID || uid == WEBVIEW_ZYGOTE_UID;
        if (!is_preserved_uid && !is_uid_valid(uid, package, data)) {
            modified = true;
            hlist_del_rcu(&np->list);
            put_perm_data(np);
            --allow_list_count;
        }
    }
    if (modified) {
        ksu_uid_policy_changed();
        allowlist_note_persist_locked();
    }
    mutex_unlock(&ksu_uid_policy_mutex);

    if (modified) {
        ksu_uid_policy_notify();
        ksu_persistent_allow_list();
    }
    allowlist_writer_end();
}

static bool allowlist_drained_locked(void)
{
    return !ksu_allowlist_active_writers &&
           !ksu_allowlist_bridge_inflight && !ksu_allowlist_bridge_running &&
           !ksu_allowlist_worker_active && !ksu_allowlist_worker_running &&
           !ksu_allowlist_dir_file &&
           atomic64_read(&ksu_allowlist_requested_generation) ==
               ksu_allowlist_persisted_generation &&
           !ksu_allowlist_state_uncertain;
}

static bool allowlist_quiesce_drained(void)
{
    bool drained;

    mutex_lock(&ksu_allowlist_state_lock);
    drained = allowlist_drained_locked();
    mutex_unlock(&ksu_allowlist_state_lock);
    return drained;
}

static int ksu_allowlist_quiesce(void)
{
    unsigned long deadline;
    u64 requested, persisted;

    /*
     * The workqueue may still be missing only after an allocation failure.
     * Quiesce must drain dirty data, so make one bounded lazy allocation
     * attempt before entering the drain loop.
     */
    allowlist_ensure_workqueue();

    mutex_lock(&ksu_allowlist_state_lock);
    /*
     * quiescing is the writer admission gate, not a cancellation flag:
     * already admitted writers, the PID 1 bridge, the worker and pending
     * retries must all continue until requested_generation has been persisted.
     * Cancel a pending delayed retry slot (not a running worker) so drain does
     * not unnecessarily wait for the full exponential backoff; any still-dirty
     * generation is then immediately rescheduled.
     */
    ksu_allowlist_quiescing = true;
    allowlist_kick_pending_retry_locked();
    /*
     * Forced drain starts a fresh bounded backoff sequence; a previous high
     * retry count must not make a transient error exhaust the 10s drain
     * window.  Failure still keeps dirty state and rolls back on timeout.
     */
    if (atomic64_read(&ksu_allowlist_requested_generation) >
        ksu_allowlist_persisted_generation)
        ksu_allowlist_retry_attempt = 0;
    allowlist_schedule_locked();
    wake_up_all(&ksu_allowlist_state_wait);
    mutex_unlock(&ksu_allowlist_state_lock);

    deadline = jiffies + msecs_to_jiffies(KSU_ALLOWLIST_QUIESCE_TIMEOUT_MS);
    while (!allowlist_quiesce_drained()) {
        long remaining = deadline - jiffies;

        if (remaining <= 0)
            break;
        wait_event_timeout(ksu_allowlist_state_wait,
                           allowlist_quiesce_drained(), remaining);
    }

    if (allowlist_quiesce_drained()) {
        requested = atomic64_read(&ksu_allowlist_requested_generation);
        mutex_lock(&ksu_allowlist_state_lock);
        persisted = ksu_allowlist_persisted_generation;
        mutex_unlock(&ksu_allowlist_state_lock);
        pr_info("allowlist: quiesced and drained (requested=%llu persisted=%llu)\n",
                (unsigned long long)requested,
                (unsigned long long)persisted);
        return 0;
    }

    mutex_lock(&ksu_allowlist_state_lock);
    requested = atomic64_read(&ksu_allowlist_requested_generation);
    persisted = ksu_allowlist_persisted_generation;
    pr_emerg("allowlist: refusing quiesce: requested=%llu persisted=%llu active_writers=%u bridge_inflight=%d bridge_running=%d worker_active=%d worker_running=%d dir_file=%d uncertain=%d\n",
             (unsigned long long)requested,
             (unsigned long long)persisted,
             ksu_allowlist_active_writers,
             ksu_allowlist_bridge_inflight, ksu_allowlist_bridge_running,
             ksu_allowlist_worker_active, ksu_allowlist_worker_running,
             ksu_allowlist_dir_file != NULL, ksu_allowlist_state_uncertain);
    /*
     * A refused quiesce keeps the module resident.  Reopen the writer gate
     * and reschedule any dirty generation so normal persistence resumes
     * instead of discarding the last updates or leaving the feature stopped.
     */
    ksu_allowlist_quiescing = false;
    allowlist_schedule_locked();
    wake_up_all(&ksu_allowlist_state_wait);
    mutex_unlock(&ksu_allowlist_state_lock);
    return -EBUSY;
}

static int ksu_allowlist_resume(void)
{
    mutex_lock(&ksu_allowlist_state_lock);
    if (ksu_allowlist_quiescing) {
        ksu_allowlist_quiescing = false;
        if (atomic64_read(&ksu_allowlist_requested_generation) >
            ksu_allowlist_persisted_generation) {
            ksu_allowlist_retry_attempt = 0;
            allowlist_schedule_locked();
        }
        wake_up_all(&ksu_allowlist_state_wait);
        pr_info("allowlist: resumed writer admission and persistence service\n");
    }
    mutex_unlock(&ksu_allowlist_state_lock);
    return 0;
}

void ksu_allowlist_exit(void);

static const struct ksu_subsystem ksu_allowlist_subsystem = {
    .name = "allowlist",
    .quiesce = ksu_allowlist_quiesce,
    .resume = ksu_allowlist_resume,
    .release = ksu_allowlist_exit,
};

void __init ksu_allowlist_init(void)
{
    int ret;

    if (!ksu_allowlist_subsystem_registered) {
        ret = ksu_lifecycle_register(&ksu_allowlist_subsystem);
        if (ret) {
            pr_emerg("allowlist: register lifecycle subsystem failed: %d\n", ret);
            return;
        }
        ksu_allowlist_subsystem_registered = true;
    }

    if (!ksu_allowlist_wq) {
        INIT_DELAYED_WORK(&ksu_allowlist_work, ksu_allowlist_worker);
        ksu_allowlist_wq = alloc_ordered_workqueue("ksu_allowlist", WQ_MEM_RECLAIM);
        if (!ksu_allowlist_wq)
            pr_emerg("allowlist: failed to allocate persistence workqueue\n");
    }

    init_default_profiles();
}

void ksu_allowlist_exit(void)
{
    struct perm_data *np = NULL;
    struct hlist_node *tmp;
    struct file *dir_file;
    int i;

    cancel_delayed_work_sync(&ksu_allowlist_work);
    if (ksu_allowlist_wq) {
        destroy_workqueue(ksu_allowlist_wq);
        ksu_allowlist_wq = NULL;
    }

    mutex_lock(&ksu_allowlist_state_lock);
    dir_file = ksu_allowlist_dir_file;
    ksu_allowlist_dir_file = NULL;
    ksu_allowlist_worker_active = false;
    ksu_allowlist_worker_running = false;
    mutex_unlock(&ksu_allowlist_state_lock);
    if (dir_file)
        filp_close(dir_file, NULL);

    // free allowlist
    mutex_lock(&ksu_uid_policy_mutex);
    hash_for_each_safe (allow_list, i, tmp, np, list) {
        hlist_del(&np->list);
        put_perm_data(np);
    }
    allow_list_count = 0;
    mutex_unlock(&ksu_uid_policy_mutex);
}
