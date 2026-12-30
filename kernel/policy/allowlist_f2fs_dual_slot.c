#include <linux/version.h>
#include <linux/types.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/dcache.h>
#include <linux/mount.h>
#include <linux/user_namespace.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
#include <linux/mnt_idmapping.h>
#endif
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/err.h>
#include <linux/string.h>
#include <linux/printk.h>
#include <linux/cred.h>
#include <linux/byteorder/generic.h>
#include <linux/limits.h>
#include <linux/stat.h>

#include "klog.h"
#include "ksu.h"
#include "selinux/selinux.h"
#include "policy/app_profile.h"
#include "policy/allowlist_persistence.h"

#define KSU_ALLOWLIST_PARENT_DIR_PATH "/data/adb/ksu"
#define KSU_ALLOWLIST_DIR_NAME "allowlist"
#define KSU_ALLOWLIST_SLOT_A_NAME "slot_a"
#define KSU_ALLOWLIST_SLOT_B_NAME "slot_b"

/* Legacy single-file format: /data/adb/ksu/.allowlist */
#define KSU_LEGACY_ALLOWLIST_PATH "/data/adb/ksu/.allowlist"
#define KSU_LEGACY_ALLOWLIST_MAGIC 0x7f4b5355U
#define KSU_LEGACY_ALLOWLIST_MIN_VERSION 2U
#define KSU_LEGACY_ALLOWLIST_MAX_VERSION 4U
#define KSU_LEGACY_ALLOWLIST_PRE_V4_PROFILE_SIZE 776U
#define KSU_LEGACY_DEFAULT_SELINUX_DOMAIN "u:r:" KERNEL_SU_DOMAIN ":s0"
#define KSU_LEGACY_OLD_SELINUX_DOMAIN "u:r:su:s0"

#define KSU_ALLOWLIST_SLOT_MAGIC 0x4b53554cU /* 'KSUL' */
#define KSU_ALLOWLIST_SLOT_FORMAT_VERSION 1U
/* Fixed capacity for this format version; 4096 profiles is far above normal
 * device policy size while keeping both slots bounded and preallocated. */
#define KSU_ALLOWLIST_MAX_PROFILES 4096U
#define KSU_ALLOWLIST_SLOT_CAPACITY \
    (sizeof(struct ksu_allowlist_slot_header) + \
     (size_t)KSU_ALLOWLIST_MAX_PROFILES * sizeof(struct app_profile))

#define KSU_ALLOWLIST_FNV_OFFSET 0xcbf29ce484222325ULL
#define KSU_ALLOWLIST_FNV_PRIME 0x100000001b3ULL

struct ksu_allowlist_slot_header {
    __le32 magic;
    __le32 format_version;
    __le64 generation;
    __le32 payload_length;
    __le32 profile_size;
    __le64 checksum;
} __packed;

/*
 * Exact v2/v3 legacy profile layout.  It is the current app_profile layout
 * without the trailing root_profile.flags field added in v4 (784 -> 776).
 */
struct ksu_legacy_root_profile_pre_v4 {
    __s32 uid;
    __s32 gid;
    __u32 groups_count;
    __s32 groups[KSU_MAX_GROUPS];
    struct {
        __u64 effective;
        __u64 permitted;
        __u64 inheritable;
    } capabilities;
    char selinux_domain[KSU_SELINUX_DOMAIN];
    __s32 namespaces;
};

struct ksu_legacy_app_profile_pre_v4 {
    __u32 version;
    char key[KSU_MAX_PACKAGE_NAME];
    __s32 curr_uid;
    bool allow_su;
    union {
        struct {
            bool use_default;
            char template_name[KSU_MAX_PACKAGE_NAME];
            struct ksu_legacy_root_profile_pre_v4 profile;
        } rp_config;
        struct {
            bool use_default;
            struct non_root_profile profile;
        } nrp_config;
    };
};

typedef char ksu_legacy_profile_size_check[
    sizeof(struct ksu_legacy_app_profile_pre_v4) ==
            KSU_LEGACY_ALLOWLIST_PRE_V4_PROFILE_SIZE ? 1 : -1];

static const char *const ksu_allowlist_slot_names[2] = {
    KSU_ALLOWLIST_SLOT_A_NAME,
    KSU_ALLOWLIST_SLOT_B_NAME,
};

static int ksu_allowlist_active_slot = -1;
static u64 ksu_allowlist_active_generation;
static bool ksu_allowlist_layout_ready;
static bool ksu_allowlist_fresh_layout;

static const struct ksu_allowlist_persistence_info ksu_allowed_info = {
    .name = "android-5.10-f2fs-dual-slot",
    .capabilities = KSU_ALLOWLIST_PERSIST_CAP_DUAL_SLOT |
                    KSU_ALLOWLIST_PERSIST_CAP_FIXED_CAPACITY |
                    KSU_ALLOWLIST_PERSIST_CAP_NO_DIR_FSYNC |
                    KSU_ALLOWLIST_PERSIST_CAP_SYNC_RESULT |
                    KSU_ALLOWLIST_PERSIST_CAP_SYNC_MAY_CHECKPOINT,
    .sync_may_trigger_checkpoint = true,
    .sync_note = "vfs_fsync() on a regular file may fall back to an F2FS global checkpoint when roll-forward conditions are not met",
};

static u64 ksu_allowlist_fnv_update(u64 hash, const void *data, size_t len)
{
    const u8 *p = data;

    while (len--) {
        hash ^= *p++;
        hash *= KSU_ALLOWLIST_FNV_PRIME;
    }
    return hash;
}

static u64 ksu_allowlist_slot_checksum(
    const struct ksu_allowlist_slot_header *header,
    const void *payload, size_t payload_len)
{
    struct ksu_allowlist_slot_header zero = *header;
    u64 hash = KSU_ALLOWLIST_FNV_OFFSET;

    zero.checksum = 0;
    hash = ksu_allowlist_fnv_update(hash, &zero, sizeof(zero));
    if (payload_len)
        hash = ksu_allowlist_fnv_update(hash, payload, payload_len);
    return hash;
}

static ssize_t ksu_slot_write_exact(struct file *fp, loff_t *off,
                                    const void *buf, size_t len)
{
    const u8 *p = buf;
    size_t done = 0;

    while (done < len) {
        ssize_t n = kernel_write(fp, p + done, len - done, off);

        if (n <= 0) {
            if (n == 0)
                return -EIO;
            return n;
        }
        done += n;
    }
    return 0;
}

static ssize_t ksu_slot_read_exact(struct file *fp, loff_t *off,
                                   void *buf, size_t len)
{
    u8 *p = buf;
    size_t done = 0;

    while (done < len) {
        ssize_t n = kernel_read(fp, p + done, len - done, off);

        if (n <= 0) {
            if (n == 0)
                return -EIO;
            return n;
        }
        done += n;
    }
    return 0;
}

static struct file *ksu_slot_open_dir(void)
{
    const struct cred *saved = NULL;
    struct file *dir_file;

    if (ksu_cred)
        saved = override_creds(ksu_cred);
    dir_file = filp_open(KSU_ALLOWLIST_SLOT_DIR_PATH,
                         O_RDONLY | O_DIRECTORY, 0);
    if (saved)
        revert_creds(saved);
    return dir_file;
}

static struct file *ksu_slot_open_in_dir(struct file *dir_file,
                                         const char *name, int flags,
                                         umode_t mode)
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

static int ksu_slot_create_dir(void)
{
    struct path parent;
    struct dentry *dentry = NULL;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
    struct qstr qname = QSTR_INIT(KSU_ALLOWLIST_DIR_NAME,
                                  sizeof(KSU_ALLOWLIST_DIR_NAME) - 1);
#endif
    int ret;

    ret = kern_path(KSU_ALLOWLIST_PARENT_DIR_PATH, 0, &parent);
    if (ret)
        return ret;
    if (!d_is_dir(parent.dentry)) {
        path_put(&parent);
        return -ENOTDIR;
    }

    ret = mnt_want_write(parent.mnt);
    if (ret) {
        path_put(&parent);
        return ret;
    }
    inode_lock_nested(d_inode(parent.dentry), I_MUTEX_PARENT);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
    dentry = lookup_one(&nop_mnt_idmap, &qname, parent.dentry);
#else
    dentry = lookup_one_len(KSU_ALLOWLIST_DIR_NAME, parent.dentry,
                            strlen(KSU_ALLOWLIST_DIR_NAME));
#endif
    if (IS_ERR(dentry)) {
        ret = PTR_ERR(dentry);
        dentry = NULL;
        goto out_unlock;
    }
    if (d_really_is_positive(dentry)) {
        ret = d_is_dir(dentry) ? 0 : -ENOTDIR;
        goto out_dput;
    }

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
    ret = vfs_mkdir(&nop_mnt_idmap, d_inode(parent.dentry), dentry, 0755);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
    ret = vfs_mkdir(&init_user_ns, d_inode(parent.dentry), dentry, 0755);
#else
    ret = vfs_mkdir(d_inode(parent.dentry), dentry, 0755);
#endif
    if (ret == -EEXIST)
        ret = 0;

out_dput:
    dput(dentry);
out_unlock:
    inode_unlock(d_inode(parent.dentry));
    mnt_drop_write(parent.mnt);
    path_put(&parent);
    return ret;
}

static int ksu_slot_ensure_file(struct file *dir_file, unsigned int idx,
                                bool *created)
{
    struct file *fp;
    size_t size;
    int ret = 0;

    fp = ksu_slot_open_in_dir(dir_file, ksu_allowlist_slot_names[idx],
                              O_RDWR | O_CREAT | O_NOFOLLOW, 0644);
    if (IS_ERR(fp))
        return PTR_ERR(fp);

    size = (size_t)i_size_read(file_inode(fp));
    if (size == 0) {
        /*
         * Create only a fixed-length sparse placeholder.  No policy bytes
         * are written or synced here: a zero/placeholder slot fails magic
         * validation and is never treated as valid.  Durability is established
         * only when a complete slot record is written and fsynced later.
         */
        ret = vfs_truncate(&fp->f_path, KSU_ALLOWLIST_SLOT_CAPACITY);
        if (!ret)
            *created = true;
    } else {
        /* Leave existing (including short/partial) files untouched here;
         * validation decides whether they are usable or corrupt. */
        ret = 0;
    }
    filp_close(fp, NULL);
    return ret;
}

static int ksu_slot_ensure_layout(unsigned int *created_mask)
{
    struct file *dir_file;
    unsigned int i;
    int ret = 0;

    *created_mask = 0;
    if (!ksu_allowlist_layout_ready) {
        ret = ksu_slot_create_dir();
        if (ret) {
            pr_warn("allowlist persistence: ensure directory failed: %d\n", ret);
            return ret;
        }
        ksu_allowlist_layout_ready = true;
    }

    dir_file = ksu_slot_open_dir();
    if (IS_ERR(dir_file)) {
        ret = PTR_ERR(dir_file);
        pr_warn("allowlist persistence: open slot directory failed: %d\n", ret);
        ksu_allowlist_layout_ready = false;
        return ret;
    }

    for (i = 0; i < 2; i++) {
        bool created = false;

        ret = ksu_slot_ensure_file(dir_file, i, &created);
        if (created)
            *created_mask |= (1U << i);
        if (ret) {
            pr_err("allowlist persistence: initialize slot %u failed: %d\n",
                   i, ret);
            break;
        }
    }
    filp_close(dir_file, NULL);
    if (!ret && (*created_mask & 0x3) == 0x3)
        ksu_allowlist_fresh_layout = true;
    return ret;
}

static int ksu_slot_validate(struct file *dir_file, unsigned int idx,
                             struct ksu_allowlist_load_result *result,
                             struct app_profile **out_profiles,
                             size_t *out_count, u64 *out_generation)
{
    struct file *fp;
    struct ksu_allowlist_slot_header header;
    struct app_profile *profiles = NULL;
    loff_t off = 0;
    size_t payload_len, count;
    u64 expected, actual;
    int ret;

    *out_profiles = NULL;
    *out_count = 0;
    *out_generation = 0;

    fp = ksu_slot_open_in_dir(dir_file, ksu_allowlist_slot_names[idx],
                              O_RDONLY | O_NOFOLLOW, 0);
    if (IS_ERR(fp)) {
        ret = PTR_ERR(fp);
        result->slot_error[idx] = ret;
        return ret;
    }

    if ((size_t)i_size_read(file_inode(fp)) != KSU_ALLOWLIST_SLOT_CAPACITY) {
        ret = -EUCLEAN;
        result->slot_error[idx] = ret;
        pr_warn("allowlist persistence: slot %u has invalid size %lld\n",
                idx, (long long)i_size_read(file_inode(fp)));
        goto out_close;
    }

    ret = (int)ksu_slot_read_exact(fp, &off, &header, sizeof(header));
    if (ret) {
        result->slot_error[idx] = ret;
        goto out_close;
    }

    result->slot_generation[idx] = le64_to_cpu(header.generation);
    {
        struct ksu_allowlist_slot_header zero_header;

        memset(&zero_header, 0, sizeof(zero_header));
        if (memcmp(&header, &zero_header, sizeof(header)) == 0) {
            /* Pristine sparse placeholder created by init/load: not valid,
             * but not a corrupted record either. */
            ret = -ENODATA;
            result->slot_error[idx] = ret;
            goto out_close;
        }
    }
    if (le32_to_cpu(header.magic) != KSU_ALLOWLIST_SLOT_MAGIC ||
        le32_to_cpu(header.format_version) != KSU_ALLOWLIST_SLOT_FORMAT_VERSION ||
        le32_to_cpu(header.profile_size) != sizeof(struct app_profile)) {
        ret = -EINVAL;
        result->slot_error[idx] = ret;
        pr_warn("allowlist persistence: slot %u header invalid (magic=%08x ver=%u profile_size=%u)\n",
                idx, le32_to_cpu(header.magic),
                le32_to_cpu(header.format_version),
                le32_to_cpu(header.profile_size));
        goto out_close;
    }

    payload_len = le32_to_cpu(header.payload_length);
    if (payload_len > KSU_ALLOWLIST_MAX_PROFILES * sizeof(struct app_profile) ||
        payload_len % sizeof(struct app_profile) != 0) {
        ret = -EINVAL;
        result->slot_error[idx] = ret;
        pr_warn("allowlist persistence: slot %u invalid payload length %zu\n",
                idx, payload_len);
        goto out_close;
    }
    count = payload_len / sizeof(struct app_profile);

    if (payload_len) {
        profiles = kvmalloc(payload_len, GFP_KERNEL);
        if (!profiles) {
            ret = -ENOMEM;
            result->slot_error[idx] = ret;
            goto out_close;
        }
        ret = (int)ksu_slot_read_exact(fp, &off, profiles, payload_len);
        if (ret) {
            result->slot_error[idx] = ret;
            goto out_free;
        }
    }

    expected = ksu_allowlist_slot_checksum(&header, profiles, payload_len);
    actual = le64_to_cpu(header.checksum);
    if (expected != actual) {
        ret = -EBADMSG;
        result->slot_error[idx] = ret;
        pr_err("allowlist persistence: slot %u checksum mismatch (expected=%llx actual=%llx)\n",
               idx, (unsigned long long)expected,
               (unsigned long long)actual);
        goto out_free;
    }

    filp_close(fp, NULL);
    *out_profiles = profiles;
    *out_count = count;
    *out_generation = result->slot_generation[idx];
    return 0;

out_free:
    kvfree(profiles);
out_close:
    filp_close(fp, NULL);
    return ret;
}

static bool ksu_legacy_profile_boundary_valid(const struct app_profile *profile,
                                              u32 file_version)
{
    size_t len;

    if (profile->version != file_version) {
        pr_err("allowlist legacy: profile embedded version %u != file version %u\n",
               profile->version, file_version);
        return false;
    }
    len = strnlen(profile->key, sizeof(profile->key));
    if (len >= sizeof(profile->key)) {
        pr_err("allowlist legacy: profile key is not NUL-terminated\n");
        return false;
    }
    if (profile->allow_su) {
        if (profile->rp_config.profile.groups_count > KSU_MAX_GROUPS) {
            pr_err("allowlist legacy: invalid groups_count in profile %s\n",
                   profile->key);
            return false;
        }
        len = strnlen(profile->rp_config.profile.selinux_domain,
                      sizeof(profile->rp_config.profile.selinux_domain));
        if (len == 0 ||
            len >= sizeof(profile->rp_config.profile.selinux_domain)) {
            pr_err("allowlist legacy: invalid selinux_domain in profile %s\n",
                   profile->key);
            return false;
        }
    }
    return true;
}

static void ksu_legacy_migrate_profile(u32 file_version,
                                       struct app_profile *profile)
{
    char *domain;
    size_t domain_len =
        sizeof(profile->rp_config.profile.selinux_domain);

    if (file_version == 2 && profile->allow_su) {
        domain = profile->rp_config.profile.selinux_domain;
        if (strcmp(domain, KSU_LEGACY_OLD_SELINUX_DOMAIN) == 0) {
            strscpy_pad(domain, KSU_LEGACY_DEFAULT_SELINUX_DOMAIN,
                        domain_len);
            pr_info("allowlist legacy: migrated domain for profile %s\n",
                    profile->key);
        }
    }
    if (file_version < KSU_APP_PROFILE_VER && profile->allow_su)
        profile->rp_config.profile.flags = FLAG_KSU_NO_NEW_PRIVS;

    profile->version = KSU_APP_PROFILE_VER;
}

static int ksu_legacy_read_all(struct app_profile **out_profiles,
                               size_t *out_count)
{
    struct file *fp;
    loff_t off = 0;
    loff_t file_size;
    __le32 magic_le, version_le;
    u32 magic, version;
    size_t record_size, count, payload_len, i;
    u64 max_file_size;
    struct app_profile *profiles = NULL;
    int ret;

    *out_profiles = NULL;
    *out_count = 0;

    fp = filp_open(KSU_LEGACY_ALLOWLIST_PATH, O_RDONLY | O_NOFOLLOW, 0);
    if (IS_ERR(fp)) {
        ret = PTR_ERR(fp);
        if (ret != -ENOENT)
            pr_err("allowlist legacy: open %s failed: %d\n",
                   KSU_LEGACY_ALLOWLIST_PATH, ret);
        return ret;
    }
    if (!S_ISREG(file_inode(fp)->i_mode)) {
        ret = -EINVAL;
        pr_err("allowlist legacy: %s is not a regular file\n",
               KSU_LEGACY_ALLOWLIST_PATH);
        goto out_close;
    }

    file_size = i_size_read(file_inode(fp));
    max_file_size = sizeof(u32) * 2 +
        (u64)KSU_ALLOWLIST_MAX_PROFILES * sizeof(struct app_profile);
    if (file_size < (loff_t)(sizeof(u32) * 2) ||
        (u64)file_size > max_file_size) {
        ret = -EUCLEAN;
        pr_err("allowlist legacy: invalid file size %lld\n",
               (long long)file_size);
        goto out_close;
    }

    ret = (int)ksu_slot_read_exact(fp, &off, &magic_le, sizeof(magic_le));
    if (!ret)
        ret = (int)ksu_slot_read_exact(fp, &off, &version_le,
                                       sizeof(version_le));
    if (ret)
        goto out_close;
    magic = le32_to_cpu(magic_le);
    version = le32_to_cpu(version_le);
    if (magic != KSU_LEGACY_ALLOWLIST_MAGIC) {
        ret = -EINVAL;
        pr_err("allowlist legacy: bad magic %08x\n", magic);
        goto out_close;
    }
    if (version < KSU_LEGACY_ALLOWLIST_MIN_VERSION ||
        version > KSU_LEGACY_ALLOWLIST_MAX_VERSION) {
        ret = -EOPNOTSUPP;
        pr_err("allowlist legacy: unsupported version %u\n", version);
        goto out_close;
    }

    record_size = (version < KSU_APP_PROFILE_VER) ?
        KSU_LEGACY_ALLOWLIST_PRE_V4_PROFILE_SIZE :
        sizeof(struct app_profile);
    if ((file_size - (loff_t)(sizeof(u32) * 2)) % (loff_t)record_size != 0) {
        ret = -EUCLEAN;
        pr_err("allowlist legacy: trailing partial record (size=%lld record=%zu)\n",
               (long long)file_size, record_size);
        goto out_close;
    }
    count = (size_t)((file_size - (loff_t)(sizeof(u32) * 2)) /
                     (loff_t)record_size);
    if (count > KSU_ALLOWLIST_MAX_PROFILES) {
        ret = -E2BIG;
        pr_err("allowlist legacy: too many profiles %zu\n", count);
        goto out_close;
    }
    payload_len = count * sizeof(struct app_profile);
    if (count) {
        profiles = kvmalloc(payload_len, GFP_KERNEL);
        if (!profiles) {
            ret = -ENOMEM;
            goto out_close;
        }
        memset(profiles, 0, payload_len);
    }

    for (i = 0; i < count; i++) {
        struct app_profile *profile = &profiles[i];

        if (version == KSU_APP_PROFILE_VER) {
            ret = (int)ksu_slot_read_exact(fp, &off, profile,
                                           sizeof(*profile));
        } else {
            struct ksu_legacy_app_profile_pre_v4 legacy;

            memset(&legacy, 0, sizeof(legacy));
            ret = (int)ksu_slot_read_exact(fp, &off, &legacy,
                                           sizeof(legacy));
            if (!ret) {
                memset(profile, 0, sizeof(*profile));
                memcpy(profile->key, legacy.key, sizeof(profile->key));
                profile->curr_uid = legacy.curr_uid;
                profile->allow_su = legacy.allow_su;
                profile->version = legacy.version;
                memcpy(&profile->rp_config, &legacy.rp_config,
                       sizeof(legacy.rp_config));
            }
        }
        if (ret)
            goto out_free;
        if (!ksu_legacy_profile_boundary_valid(profile, version)) {
            ret = -EUCLEAN;
            goto out_free;
        }
        ksu_legacy_migrate_profile(version, profile);
    }
    filp_close(fp, NULL);
    *out_profiles = profiles;
    *out_count = count;
    return 0;

out_free:
    kvfree(profiles);
out_close:
    filp_close(fp, NULL);
    return ret;
}

static int ksu_f2fs_dual_slot_save(struct file *dir_file,
                                   const struct app_profile *profiles,
                                   size_t count, u64 generation,
                                   struct ksu_allowlist_save_result *result);

static int ksu_f2fs_try_migrate_legacy(struct file *dir_file,
                                       struct ksu_allowlist_load_result *result)
{
    struct app_profile *legacy_profiles = NULL;
    size_t legacy_count = 0;
    struct ksu_allowlist_save_result save_result;
    struct app_profile *validated = NULL;
    size_t validated_count = 0;
    u64 validated_generation = 0;
    int ret;

    ret = ksu_legacy_read_all(&legacy_profiles, &legacy_count);
    if (ret == -ENOENT)
        return -ENOENT;
    if (ret) {
        result->state = KSU_ALLOWLIST_LOAD_MIGRATION_FAILED;
        result->migration_failed = true;
        result->migration_error = ret;
        pr_emerg("allowlist legacy: cannot parse legacy file (%d); preserving it unchanged and refusing to treat this as a normal empty policy\n",
                 ret);
        return ret;
    }

    ret = ksu_f2fs_dual_slot_save(dir_file, legacy_profiles, legacy_count,
                                  1, &save_result);
    if (ret || !save_result.durable) {
        if (!ret)
            ret = save_result.sync_status ? save_result.sync_status :
                  save_result.write_status ? save_result.write_status : -EIO;
        result->state = KSU_ALLOWLIST_LOAD_MIGRATION_FAILED;
        result->migration_failed = true;
        result->migration_error = ret;
        pr_emerg("allowlist legacy: migration write/fsync failed (%d, write=%d sync=%d durable=%d); preserving legacy file and refusing empty-policy fallback\n",
                 ret, save_result.write_status, save_result.sync_status,
                 save_result.durable);
        kvfree(legacy_profiles);
        return ret;
    }

    kvfree(legacy_profiles);
    legacy_profiles = NULL;

    ret = ksu_slot_validate(dir_file, (unsigned int)ksu_allowlist_active_slot,
                            result, &validated, &validated_count,
                            &validated_generation);
    if (ret) {
        result->state = KSU_ALLOWLIST_LOAD_MIGRATION_FAILED;
        result->migration_failed = true;
        result->migration_error = ret;
        ksu_allowlist_active_slot = -1;
        ksu_allowlist_active_generation = 0;
        pr_emerg("allowlist legacy: migrated slot failed read-back validation (%d); preserving legacy file and refusing empty-policy fallback\n",
                 ret);
        return ret;
    }

    result->profiles = validated;
    result->count = validated_count;
    result->generation = validated_generation;
    result->selected_slot = (unsigned int)ksu_allowlist_active_slot;
    result->valid_mask = 1U << result->selected_slot;
    result->slot_error[result->selected_slot] = 0;
    result->slot_generation[result->selected_slot] = validated_generation;
    result->state = KSU_ALLOWLIST_LOAD_MIGRATED;
    result->migrated_from_legacy = true;
    result->migration_failed = false;
    result->migration_error = 0;
    result->both_slots_invalid = false;
    result->recovered_older_generation = false;
    pr_info("allowlist legacy: migrated %zu profiles to slot %u generation=%llu; legacy file retained\n",
            validated_count, result->selected_slot,
            (unsigned long long)validated_generation);
    return 0;
}

static int ksu_f2fs_dual_slot_init(void)
{
    const struct cred *saved = NULL;
    unsigned int created_mask = 0;
    int ret;

    if (ksu_cred)
        saved = override_creds(ksu_cred);
    ret = ksu_slot_ensure_layout(&created_mask);
    if (saved)
        revert_creds(saved);
    return ret;
}

static const struct ksu_allowlist_persistence_info *ksu_f2fs_dual_slot_info(void)
{
    return &ksu_allowed_info;
}

static int ksu_f2fs_dual_slot_load(struct ksu_allowlist_load_result *result)
{
    struct file *dir_file;
    struct app_profile *best_profiles = NULL;
    size_t best_count = 0;
    u64 best_generation = 0;
    unsigned int best_slot = 2;
    unsigned int valid_mask = 0;
    unsigned int empty_mask = 0;
    unsigned int i;
    unsigned int created_mask = 0;
    int ret;

    memset(result, 0, sizeof(*result));
    result->selected_slot = 2;
    result->slot_error[0] = -EINVAL;
    result->slot_error[1] = -EINVAL;

    ret = ksu_slot_ensure_layout(&created_mask);
    result->slots_created = created_mask != 0;
    if (ret)
        return ret;

    dir_file = ksu_slot_open_dir();
    if (IS_ERR(dir_file))
        return PTR_ERR(dir_file);

    for (i = 0; i < 2; i++) {
        struct app_profile *profiles = NULL;
        size_t count = 0;
        u64 generation = 0;

        ret = ksu_slot_validate(dir_file, i, result, &profiles, &count,
                                &generation);
        if (ret) {
            if (ret == -ENODATA)
                empty_mask |= (1U << i);
            continue;
        }

        valid_mask |= (1U << i);
        result->slot_error[i] = 0;
        if (best_slot == 2 || generation > best_generation) {
            if (best_profiles)
                kvfree(best_profiles);
            best_profiles = profiles;
            best_count = count;
            best_generation = generation;
            best_slot = i;
        } else {
            if (generation == best_generation)
                result->same_generation_tie = true;
            kvfree(profiles);
        }
    }
    result->valid_mask = valid_mask;
    result->generation = best_generation;
    result->count = best_count;
    result->profiles = best_profiles;
    if (best_slot == 2) {
        result->selected_slot = 2;
        result->recovered_older_generation = false;
        ksu_allowlist_active_slot = -1;
        ksu_allowlist_active_generation = 0;
        ret = ksu_f2fs_try_migrate_legacy(dir_file, result);
        filp_close(dir_file, NULL);
        if (ret == 0)
            return 0;
        if (ret != -ENOENT)
            return ret;
        if (ksu_allowlist_fresh_layout || empty_mask == 0x3) {
            result->state = KSU_ALLOWLIST_LOAD_FRESH;
            result->both_slots_invalid = false;
            pr_info("allowlist persistence: initialized fresh empty slots\n");
        } else {
            result->state = KSU_ALLOWLIST_LOAD_BOTH_INVALID;
            result->both_slots_invalid = true;
            pr_emerg("allowlist persistence: no valid slot (error a=%d b=%d); starting with empty policy\n",
                     result->slot_error[0], result->slot_error[1]);
        }
        return 0;
    }
    filp_close(dir_file, NULL);

    result->selected_slot = best_slot;
    {
        unsigned int other_slot = best_slot ? 0U : 1U;
        bool other_empty = !(valid_mask & (1U << other_slot)) &&
                           (empty_mask & (1U << other_slot));

        result->state = (valid_mask == 0x3 || other_empty) ?
            KSU_ALLOWLIST_LOAD_VALID : KSU_ALLOWLIST_LOAD_FALLBACK_OLD;
        result->recovered_older_generation = (valid_mask != 0x3) && !other_empty;
    }
    ksu_allowlist_active_slot = (int)best_slot;
    ksu_allowlist_active_generation = best_generation;

    if (result->recovered_older_generation) {
        pr_warn("allowlist persistence: slot %u invalid; loaded valid slot %u generation=%llu (possible older-generation recovery)\n",
                best_slot ? 0 : 1, best_slot,
                (unsigned long long)best_generation);
    } else {
        pr_info("allowlist persistence: loaded slot %u generation=%llu count=%zu%s\n",
                best_slot, (unsigned long long)best_generation, best_count,
                result->same_generation_tie ? " (same-generation tie, slot 0 preferred)" : "");
    }
    return 0;
}

static int ksu_f2fs_dual_slot_save(struct file *dir_file,
                                   const struct app_profile *profiles,
                                   size_t count, u64 generation,
                                   struct ksu_allowlist_save_result *result)
{
    struct file *fp;
    struct ksu_allowlist_slot_header header;
    loff_t off = 0;
    size_t payload_len;
    unsigned int target;
    size_t size;
    u64 checksum;
    int ret;

    memset(result, 0, sizeof(*result));
    result->generation = generation;
    result->written_slot = 2;

    if (IS_ERR_OR_NULL(dir_file))
        return -ENOENT;
    if (count > KSU_ALLOWLIST_MAX_PROFILES)
        return -E2BIG;
    if (count && !profiles)
        return -EINVAL;
    if (generation <= ksu_allowlist_active_generation) {
        pr_err("allowlist persistence: refusing non-monotonic generation %llu (active=%llu)\n",
               (unsigned long long)generation,
               (unsigned long long)ksu_allowlist_active_generation);
        return -EINVAL;
    }

    target = (ksu_allowlist_active_slot == 0) ? 1U : 0U;
    result->written_slot = target;
    payload_len = count * sizeof(struct app_profile);
    if (payload_len > KSU_ALLOWLIST_MAX_PROFILES * sizeof(struct app_profile))
        return -E2BIG;

    /* Normal updates only overwrite the existing inactive slot.  O_CREAT is
     * deliberately absent: slot creation belongs exclusively to init/load. */
    fp = ksu_slot_open_in_dir(dir_file, ksu_allowlist_slot_names[target],
                              O_RDWR | O_NOFOLLOW, 0);
    if (IS_ERR(fp)) {
        ret = PTR_ERR(fp);
        result->write_status = ret;
        pr_err("allowlist persistence: open slot %u failed: %d\n", target, ret);
        return ret;
    }

    size = (size_t)i_size_read(file_inode(fp));
    if (size > KSU_ALLOWLIST_SLOT_CAPACITY) {
        ret = -EUCLEAN;
        result->write_status = ret;
        pr_err("allowlist persistence: slot %u size %zu exceeds capacity\n",
               target, size);
        goto out_close;
    }

    memset(&header, 0, sizeof(header));
    header.magic = cpu_to_le32(KSU_ALLOWLIST_SLOT_MAGIC);
    header.format_version = cpu_to_le32(KSU_ALLOWLIST_SLOT_FORMAT_VERSION);
    header.generation = cpu_to_le64(generation);
    header.payload_length = cpu_to_le32((u32)payload_len);
    header.profile_size = cpu_to_le32((u32)sizeof(struct app_profile));
    checksum = ksu_allowlist_slot_checksum(&header, profiles, payload_len);
    header.checksum = cpu_to_le64(checksum);

    ret = (int)ksu_slot_write_exact(fp, &off, &header, sizeof(header));
    if (!ret && payload_len)
        ret = (int)ksu_slot_write_exact(fp, &off, profiles, payload_len);
    /* Restore the fixed logical length only when overwriting a short or
     * uninitialized file.  Extending via truncate keeps the tail sparse: no
     * full-capacity zero write is issued, and the already fixed-capacity
     * normal-update path does not change file length at all. */
    if (!ret && size != KSU_ALLOWLIST_SLOT_CAPACITY)
        ret = vfs_truncate(&fp->f_path, KSU_ALLOWLIST_SLOT_CAPACITY);
    if (ret) {
        result->write_status = ret;
        result->durable = false;
        result->state_uncertain = false;
        pr_err("allowlist persistence: write slot %u gen=%llu failed: %d; keeping previous slot valid\n",
               target, (unsigned long long)generation, ret);
        goto out_close;
    }
    result->write_status = 0;

    result->sync_attempted = true;
    ret = vfs_fsync(fp, 0);
    result->sync_status = ret;
    result->sync_succeeded = (ret == 0);
    if (ret) {
        result->durable = false;
        result->state_uncertain = true;
        pr_err("allowlist persistence: fsync slot %u gen=%llu failed: %d; persisted_generation must not advance\n",
               target, (unsigned long long)generation, ret);
        goto out_close;
    }

    result->durable = true;
    result->state_uncertain = false;
    ksu_allowlist_fresh_layout = false;
    ksu_allowlist_active_slot = (int)target;
    ksu_allowlist_active_generation = generation;
    filp_close(fp, NULL);
    return 0;

out_close:
    filp_close(fp, NULL);
    return ret;
}

static void ksu_f2fs_dual_slot_exit(void)
{
    ksu_allowlist_active_slot = -1;
    ksu_allowlist_active_generation = 0;
    ksu_allowlist_layout_ready = false;
    ksu_allowlist_fresh_layout = false;
}

static const struct ksu_allowlist_persistence_ops ksu_allowlist_persistence_ops_f2fs = {
    .name = "android-5.10-f2fs-dual-slot",
    .capabilities = KSU_ALLOWLIST_PERSIST_CAP_DUAL_SLOT |
                    KSU_ALLOWLIST_PERSIST_CAP_FIXED_CAPACITY |
                    KSU_ALLOWLIST_PERSIST_CAP_NO_DIR_FSYNC |
                    KSU_ALLOWLIST_PERSIST_CAP_SYNC_RESULT |
                    KSU_ALLOWLIST_PERSIST_CAP_SYNC_MAY_CHECKPOINT,
    .init = ksu_f2fs_dual_slot_init,
    .info = ksu_f2fs_dual_slot_info,
    .load = ksu_f2fs_dual_slot_load,
    .save = ksu_f2fs_dual_slot_save,
    .exit = ksu_f2fs_dual_slot_exit,
};

const struct ksu_allowlist_persistence_ops *ksu_allowlist_persistence_get(void)
{
    return &ksu_allowlist_persistence_ops_f2fs;
}
