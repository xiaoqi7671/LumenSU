#include <linux/version.h>
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/gfp.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/path.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/types.h>

#include "feature/mount_hide.h"
#include "feature/kernel_umount.h"
#include "infra/symbol_resolver.h"
#include "hook/patch_memory.h"
#include "hook/permanent_gate.h"
#include "core/lifecycle.h"
#include "policy/allowlist.h"
#include "policy/feature.h"
#include "runtime/ksud_boot.h"
#include "klog.h" // IWYU pragma: keep

/*
 * Mount-view hiding.
 *
 * Two mount-based root probes are defeated here:
 *   1. A classic isolated process that inherits AID_READPROC (gid 3009) and reads
 *      every process's /proc/<pid>/{mountinfo,mounts,mountstats} - it flags module
 *      marker substrings AND a differential (distinct mount views vs propagation
 *      classes).
 *   2. An Android 17 zygote_next native isolated process that reads its OWN
 *      /proc/self/mountinfo but from init's GLOBAL namespace, where the module
 *      mounts are still present.
 *
 * We do NOT strip AID_READPROC, do NOT unmount in a shared namespace, and do NOT
 * spoof the Groups line - any of those is itself a non-stock deviation. Instead we
 * filter the per-record 'show' output of the three mount files, keyed on the READER
 * (current), applied uniformly to its own file and every pid it reads. Because the
 * same set of records is removed from every view, views never diverge and the
 * differential probe cannot fire; because it works by filtering (not unmounting) it
 * is safe in the global namespace too. procfs reports st_size == 0 for these files,
 * so removing records leaves no size tell.
 *
 * The kernel-side umount path (feature/kernel_umount.c) is kept as-is for classic
 * private-namespace apps; this filter is complementary.
 *
 * HIDE DECISION - three complementary matchers.
 * ---------------------------------------------------------
 * Both probes parse the WHOLE rendered mountinfo line and match markers anywhere in
 * it - crucially in the mount-root field (field 4, e.g. "/adb/modules/...") and in
 * the super-/mount-options (overlay "lowerdir=/data/adb/..."), not just the
 * mountpoint. So the primary matcher lets the ORIGINAL show function render the record
 * into the seq_file buffer, then scans exactly those bytes; on a marker hit we rewind
 * m->count to erase the record. This mirrors the probes byte-for-byte on the mountinfo
 * format.
 *
 * The text scan alone is NOT enough for /proc/pid/mounts and mountstats: those formats
 * omit the mount-root field, so a module bind mount (e.g. bindhosts binding
 * /adb/modules/.../system/etc/hosts onto /system/etc/hosts) renders with only a
 * block-device source and no visible marker. Two format-independent backstops cover it:
 *   (a) a match of the record text against the registered umount list
 *       (feature/kernel_umount.h) - the mountpoint appears in every format; note this
 *       list is empty when kernel_umount is disabled, so it cannot be relied on alone;
 *   (b) inspection of the mount's real root dentry path (ksu_mnt_root_hidden), which
 *       reveals /adb/modules/... regardless of the printed format and needs no umount
 *       list. It allocates a page and computes a dentry path, but only for a non-fs-root
 *       mount (IS_ROOT short-circuits the common whole-filesystem case).
 * To avoid over-hiding stock submounts, coarse/stock ancestors are never used for the
 * umount-list match (see ksu_region_has_mount_list()).
 */

/*
 * View of the kernel's `struct proc_mounts` (fs/mount.h, private header).
 *
 * Only the first three members - ns, root, show - are touched here, and their
 * order/type is ABI-stable across every GKI version this fork targets
 * (5.10 / 5.15 / 6.1 / 6.6 / 6.12). We never allocate one of these, never index
 * past ->show, and only ever dereference ->show on a kernel-allocated object.
 *
 * The `struct mount cursor;` tail was added in commit 9f6c61f96f2d (v5.8-rc1), so
 * ALL supported targets (>=5.8) carry the cursor layout; the older
 * `void *cached_mount; u64 cached_event; loff_t cached_index;` tail existed only
 * before 5.8, which this fork does not target. Either way the head (ns/root/show)
 * is identical and the tail is never accessed, so we deliberately omit it - it
 * embeds `struct mount` by value, whose layout is __randomize_layout and whose
 * header (fs/mount.h) is kernel-private.
 */
struct ksu_proc_mounts {
    struct mnt_namespace *ns;
    struct path root;
    int (*show)(struct seq_file *, struct vfsmount *);
    /* kernel-private tail intentionally omitted - see comment above */
};

typedef int (*ksu_proc_open_fn)(struct inode *, struct file *);
typedef int (*ksu_show_fn)(struct seq_file *, struct vfsmount *);

static DEFINE_MUTEX(ksu_mount_hide_mutex);
static bool ksu_mount_hide_enabled __read_mostly = true;
static bool ksu_mount_hide_running __read_mostly = false;
static bool ksu_mount_hide_accepting __read_mostly = false;

/*
 * Per-file permanent Gate state.
 *
 * We deliberately do NOT touch fops->owner or fops->release and install NO
 * release shim:
 *  - .open points at a permanent Open Gate.  When closed, the Gate calls the
 *    original kernel open and never enters module code.
 *  - successful hide-target opens replace p->show with a permanent Show Gate.
 *    When closed, the Gate calls the original kernel show function and never
 *    enters module code.  Historical fds keep pointing at this permanent Gate,
 *    so their lifetime no longer depends on the module image or fops->owner.
 * The only counters needed for unload safety are the two Gate inflight counts:
 * open calls admitted before close are drained by the Open Gate, show calls by
 * the Show Gate.  There is no fd owner/release handoff to restore.
 */
struct ksu_mount_file_hooks {
    const char *name;
    struct file_operations *ops;
    ksu_proc_open_fn orig_open;
    ksu_proc_open_fn *open_slot;
    bool open_slot_patched;
    ksu_show_fn orig_show;
    struct ksu_permanent_gate *open_gate;
    struct ksu_permanent_gate *show_gate;
    bool open_gate_closed;
    bool show_gate_closed;
};

static struct ksu_mount_file_hooks ksu_mount_files[3];
static int ksu_mount_detach_incomplete;

/*
 * High-confidence markers - substrings that only appear in a rendered mount record
 * because of a root solution, never on a stock device. Matched case-insensitively
 * to mirror both probes (ZygoteNextProbe uses contains_ignore_case; Privisolated's
 * "/adb/" / "magisk" checks land here too). "/adb/" is the fs-relative form seen in
 * the mount-root field and overlay lowerdir; "/data/adb" additionally covers a bare
 * "/data/adb" mountpoint (no trailing slash).
 */
static const char *const ksu_mount_markers[] = {
    "/adb/", "/data/adb", "kernelsu", "magisk", "zygisk", "/debug_ramdisk",
};

/*
 * Stock ancestors that must NEVER drive a mount_list subtree match: a coarse umount
 * entry (ksud may register these for the recursive-detach path) would otherwise
 * over-hide genuine stock submounts, and removing a stock mount is as detectable as
 * leaving a module one (it can collapse two propagation-class views into one and
 * fire Privisolated's set.size() != popcount differential).
 */
static const char *const ksu_stock_ancestors[] = {
    "/",    "/system", "/system_ext", "/vendor", "/product",  "/odm",   "/data",        "/mnt",         "/storage",
    "/dev", "/proc",   "/sys",        "/apex",   "/metadata", "/cache", "/system_dlkm", "/vendor_dlkm", "/odm_dlkm",
};

/* case-insensitive substring search over a non-NUL-terminated region */
static bool ksu_region_contains(const char *hay, size_t hlen, const char *needle, size_t nlen)
{
    size_t i, j;

    if (!nlen)
        return true;
    if (!hay || nlen > hlen)
        return false;
    for (i = 0; i + nlen <= hlen; i++) {
        for (j = 0; j < nlen; j++) {
            char a = hay[i + j];
            char b = needle[j];

            if (a >= 'A' && a <= 'Z')
                a += 'a' - 'A';
            if (b >= 'A' && b <= 'Z')
                b += 'a' - 'A';
            if (a != b)
                break;
        }
        if (j == nlen)
            return true;
    }
    return false;
}

static bool ksu_region_has_marker(const char *buf, size_t len)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(ksu_mount_markers); i++) {
        if (ksu_region_contains(buf, len, ksu_mount_markers[i], strlen(ksu_mount_markers[i])))
            return true;
    }
    return false;
}

static bool ksu_path_is_stock_ancestor(const char *s)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(ksu_stock_ancestors); i++) {
        if (!strcmp(s, ksu_stock_ancestors[i]))
            return true;
    }
    return false;
}

/* number of non-empty '/'-separated components ("/system/app/foo" -> 3) */
static int ksu_path_depth(const char *s)
{
    int d = 0;

    if (!s)
        return 0;
    while (*s) {
        while (*s == '/')
            s++;
        if (!*s)
            break;
        d++;
        while (*s && *s != '/')
            s++;
    }
    return d;
}

/*
 * Backstop match against the registered umount list. The mountpoint path appears in
 * every one of the three formats (mounts/mountinfo/mountstats), so a substring hit
 * here hides the record consistently across all of them.
 *
 * Guards against over-hiding (see ksu_stock_ancestors above):
 *   - never match on a stock ancestor entry;
 *   - require at least two path components, so a coarse top-level entry cannot
 *     swallow stock submounts (deep module mountpoints are unique enough that a
 *     substring hit is unambiguous).
 *
 * Lock order: this runs inside the seq ->show callback, which the mounts iterator
 * invokes with namespace_sem held for read (m_start). The umount path takes
 * mount_list_lock(R) -> namespace_sem(W); taking mount_list_lock(R) here under
 * namespace_sem(R) would invert that and, with a queued mount_list_lock writer,
 * deadlock. We therefore use down_read_trylock and simply skip the backstop on
 * contention (the intrinsic marker scan still applies) - correctness of the hide
 * never depends on winning a racing writer.
 */
static bool ksu_region_has_mount_list(const char *buf, size_t len)
{
    struct mount_entry *entry;
    bool hidden = false;

    if (!down_read_trylock(&mount_list_lock))
        return false;

    list_for_each_entry (entry, &mount_list, list) {
        const char *e = entry->umountable;
        size_t elen;

        if (!e)
            continue;
        if (ksu_path_is_stock_ancestor(e))
            continue;
        if (ksu_path_depth(e) < 2)
            continue;
        elen = strlen(e);
        if (elen && ksu_region_contains(buf, len, e, elen)) {
            hidden = true;
            break;
        }
    }
    up_read(&mount_list_lock);
    return hidden;
}

/*
 * Format-independent module check: look at the mount's real root DENTRY path rather
 * than the rendered text. A module is a bind mount whose source subtree lives under
 * /data/adb (shown as /adb/... relative to the data superblock), e.g. bindhosts binds
 * /adb/modules/bindhosts/system/etc/hosts onto /system/etc/hosts. Only /proc/pid/
 * mountinfo prints that root field; /proc/pid/mounts and mountstats do not, so a
 * text scan misses such records there. Inspecting mnt_root catches them everywhere
 * and needs no populated umount list (which is empty when kernel_umount is off).
 *
 * A whole-filesystem mount has mnt_root == the fs root (IS_ROOT), never a module
 * bind, so we skip the path computation for those - the common case.
 */
static bool ksu_mnt_root_hidden(struct vfsmount *mnt)
{
    char *buf, *p;
    bool hit = false;

    if (!mnt || !mnt->mnt_root || IS_ROOT(mnt->mnt_root))
        return false;

    buf = (char *)__get_free_page(GFP_KERNEL);
    if (!buf)
        return false;

    p = dentry_path_raw(mnt->mnt_root, buf, PAGE_SIZE);
    if (!IS_ERR(p))
        hit = ksu_region_has_marker(p, strlen(p));

    free_page((unsigned long)buf);
    return hit;
}

/*
 * Decide whether the CURRENT task's mount views should be filtered at all. This is
 * evaluated once, at open() time, so the reader identity is fixed for the file.
 *
 * Predicate (per design):
 *   (is_appuid || is_isolated) && (is_isolated || ksu_uid_should_umount)
 *
 * ksu_uid_should_umount already excludes the manager, su-granted apps and the
 * webview zygote, so those keep the real view. Isolated processes are always
 * filtered (they can never legitimately need the module view, and this is what
 * defeats the zygote_next global-namespace probe). We intentionally do NOT require
 * is_zygote() here (unlike the umount path): the zygote_next probe reads from the
 * global namespace and is not necessarily zygote-descended in that sense.
 *
 * "Isolated" means both ranges an isolated process can land in: the app-zygote
 * range [90000, 98999] and the regular one [99000, 99999]. is_isolated_process()
 * in policy/allowlist.h spans both, so the umount path and this filter agree on
 * who counts as isolated.
 */
static bool ksu_should_hide_mount_for_current(void)
{
    uid_t uid;
    bool isolated;

    /*
     * Intentionally independent of ksu_module_mounted: module mounts may be
     * established outside KernelSU's own path (e.g. NeoZygisk), so that flag does
     * not reflect whether an isolated view contains module records. The filter only
     * ever removes lines that match a marker or the umount list, so running it for
     * every hide target is safe (no module mounts => nothing removed).
     */
    if (!ksu_mount_hide_enabled)
        return false;

    uid = current_uid().val;
    isolated = is_isolated_process(uid);
    if (!is_appuid(uid) && !isolated)
        return false;
    if (!isolated && !ksu_uid_should_umount(uid))
        return false;

    return true;
}

/*
 * Core filter. Let the original show render the record into the seq buffer, then scan
 * those bytes AND inspect the mount's real root dentry path; on a match from either, we
 * rewind m->count so the record leaves zero output (the seq iterator simply skips a
 * zero-length element). The dentry-path check is what catches module bind mounts in
 * /proc/pid/mounts and mountstats, whose text carries no marker.
 *
 * On overflow the record did not fully fit; the seq layer restores the pre-record
 * offset, doubles the buffer and re-invokes ->show, so we pass through untouched and
 * do the scan on the full retry. On a nonzero return (SEQ_SKIP / error) the seq layer
 * discards the bytes itself, so we pass the code through unchanged.
 *
 * Called through the seq iterator's function pointer; only the original
 * kernel show/open pointers are invoked via the raw CFI-exempt leaves below.
 */
/* Raw kernel show/open calls are the only CFI-exempt leaves; they never call
 * back into module code. */
static int __nocfi ksu_raw_call_orig_show(struct seq_file *m, struct vfsmount *mnt, ksu_show_fn orig)
{
    return orig(m, mnt);
}

static int __nocfi ksu_raw_call_orig_open(struct inode *inode, struct file *file, ksu_proc_open_fn orig)
{
    return orig(inode, file);
}

static int ksu_filter_show(struct seq_file *m, struct vfsmount *mnt, ksu_show_fn orig)
{
    size_t start;
    int ret;

    if (!m)
        return ksu_raw_call_orig_show(m, mnt, orig);

    start = m->count;
    ret = ksu_raw_call_orig_show(m, mnt, orig);
    if (ret)
        return ret; /* SEQ_SKIP / error: seq layer handles the bytes */
    if (seq_has_overflowed(m))
        return 0; /* record truncated; seq will realloc and retry */
    if (m->count <= start)
        return 0; /* nothing emitted */

    if (ksu_region_has_marker(m->buf + start, m->count - start) ||
        ksu_region_has_mount_list(m->buf + start, m->count - start) || ksu_mnt_root_hidden(mnt))
        m->count = start; /* erase the record */

    return 0;
}

static int ksu_show_vfsmnt(struct seq_file *m, struct vfsmount *mnt)
{
    return ksu_filter_show(m, mnt, ksu_mount_files[0].orig_show);
}

static int ksu_show_mountinfo(struct seq_file *m, struct vfsmount *mnt)
{
    return ksu_filter_show(m, mnt, ksu_mount_files[1].orig_show);
}

static int ksu_show_vfsstat(struct seq_file *m, struct vfsmount *mnt)
{
    return ksu_filter_show(m, mnt, ksu_mount_files[2].orig_show);
}

static bool ksu_install_show_gate(struct file *file, struct ksu_mount_file_hooks *hooks)
{
    struct seq_file *m = file->private_data;
    struct ksu_proc_mounts *p;
    void *gate_code;

    if (!m || !m->private)
        return false;
    p = (struct ksu_proc_mounts *)m->private;
    gate_code = ksu_permanent_gate_code(hooks->show_gate);
    if (!gate_code) {
        pr_warn_once("mount_hide: show Gate missing for %s\n", hooks->name);
        return false;
    }
    /*
     * Only replace the original kernel show function that we resolved and
     * verified.  If proc_mounts layout ever differs, leave the file unfiltered
     * instead of writing into a wrong field.
     */
    if (READ_ONCE(p->show) != hooks->orig_show) {
        pr_warn_once("mount_hide: proc_mounts layout mismatch for %s, not filtering\n",
                     hooks->name);
        return false;
    }
    WRITE_ONCE(p->show, (ksu_show_fn)gate_code);
    return true;
}

static int ksu_open_filtered(struct inode *inode, struct file *file,
                             struct ksu_mount_file_hooks *hooks)
{
    int ret;

    if (!hooks->orig_open)
        return -EIO;
    ret = ksu_raw_call_orig_open(inode, file, hooks->orig_open);
    /*
     * accepting is cleared at the start of quiesce.  A race that already read
     * true installs the permanent Show Gate; if that Gate is closed it falls
     * back to orig_show by itself, so no module code is reached after unload.
     */
    if (!ret && READ_ONCE(ksu_mount_hide_accepting) &&
        ksu_should_hide_mount_for_current())
        ksu_install_show_gate(file, hooks);
    return ret;
}

static int ksu_mounts_open(struct inode *inode, struct file *file)
{
    return ksu_open_filtered(inode, file, &ksu_mount_files[0]);
}

static int ksu_mountinfo_open(struct inode *inode, struct file *file)
{
    return ksu_open_filtered(inode, file, &ksu_mount_files[1]);
}

static int ksu_mountstats_open(struct inode *inode, struct file *file)
{
    return ksu_open_filtered(inode, file, &ksu_mount_files[2]);
}

static bool ksu_mount_valid_orig_fn(void *fn, const char *name)
{
    int ret = ksu_permanent_gate_validate_orig(fn);

    if (ret) {
        pr_err("mount_hide: %s original handler 0x%px rejected: %d\n", name, fn, ret);
        return false;
    }
    return true;
}

static int ksu_mount_create_gates(struct ksu_mount_file_hooks *hooks,
                                  enum ksu_gate_type type, void *handler,
                                  void *orig_fn, struct ksu_permanent_gate **out)
{
    struct ksu_gate_create_params params;
    int ret;

    memset(&params, 0, sizeof(params));
    params.type = type;
    params.module_handler = handler;
    params.orig_fn = orig_fn;
    ret = ksu_permanent_gate_create(&params, out);
    if (ret)
        pr_err("mount_hide: create %s type=%u Gate failed: %d\n", hooks->name, type, ret);
    return ret;
}

static void ksu_mount_close_unpublished_gates(void)
{
    int i;

    for (i = 0; i < ARRAY_SIZE(ksu_mount_files); i++) {
        struct ksu_mount_file_hooks *h = &ksu_mount_files[i];

        if (h->open_gate && !h->open_gate_closed) {
            if (!ksu_permanent_gate_close_and_drain(h->open_gate, 30000))
                h->open_gate_closed = true;
        }
        if (h->show_gate && !h->show_gate_closed) {
            if (!ksu_permanent_gate_close_and_drain(h->show_gate, 30000))
                h->show_gate_closed = true;
        }
    }
}

static int ksu_mount_restore_open_slot(struct ksu_mount_file_hooks *h)
{
    ksu_proc_open_fn orig;
    int ret;

    if (!h->open_slot_patched || !h->open_slot)
        return 0;
    orig = h->orig_open;
    ret = ksu_patch_text(h->open_slot, &orig, sizeof(orig), KSU_PATCH_TEXT_FLUSH_DCACHE);
    if (ret) {
        ksu_mount_detach_incomplete++;
        pr_err("mount_hide: DETACH_INCOMPLETE restore %s.open failed: %d (slot stays on closed permanent Open Gate)\n",
               h->name, ret);
        return ret;
    }
    h->open_slot_patched = false;
    return 0;
}

static int ksu_mount_hide_enable(void)
{
    static const char *const names[] = {
        "show_vfsmnt",
        "show_mountinfo",
        "show_vfsstat",
        "proc_mounts_operations",
        "proc_mountinfo_operations",
        "proc_mountstats_operations",
    };
    static const char *const file_names[] = {
        "proc_mounts_operations",
        "proc_mountinfo_operations",
        "proc_mountstats_operations",
    };
    static ksu_proc_open_fn const open_handlers[] = {
        ksu_mounts_open, ksu_mountinfo_open, ksu_mountstats_open,
    };
    static ksu_show_fn const show_handlers[] = {
        ksu_show_vfsmnt, ksu_show_mountinfo, ksu_show_vfsstat,
    };
    unsigned long addrs[ARRAY_SIZE(names)] = {};
    int i, j, ret;

    pr_info("mount_hide: init mount hide (permanent open/show gates)\n");

    ret = ksu_lookup_kernel_symbols(names, addrs, ARRAY_SIZE(names));
    if (ret < 0) {
        pr_err("mount_hide: symbol lookup failed: %d\n", ret);
        return ret;
    }
    for (i = 0; i < 3; i++) {
        if (!addrs[i] || !addrs[i + 3]) {
            pr_err("mount_hide: symbol %d/%d unresolved, refusing partial hook\n",
                   i, i + 3);
            return -ENOSYS;
        }
    }

    memset(ksu_mount_files, 0, sizeof(ksu_mount_files));
    ksu_mount_detach_incomplete = 0;

    for (i = 0; i < 3; i++) {
        struct ksu_mount_file_hooks *h = &ksu_mount_files[i];

        h->name = file_names[i];
        h->ops = (struct file_operations *)addrs[i + 3];
        h->show_gate = NULL;
        h->open_gate = NULL;
        h->open_slot = &h->ops->open;
        h->orig_open = READ_ONCE(h->ops->open);
        h->orig_show = (ksu_show_fn)addrs[i];

        if (!ksu_mount_valid_orig_fn((void *)h->orig_open, h->name) ||
            !ksu_mount_valid_orig_fn((void *)h->orig_show, h->name))
            return -EBUSY;

        ret = ksu_mount_create_gates(h, KSU_GATE_SHOW, (void *)show_handlers[i],
                                     (void *)h->orig_show, &h->show_gate);
        if (ret)
            goto fail_create;
        ret = ksu_mount_create_gates(h, KSU_GATE_OPEN, (void *)open_handlers[i],
                                     (void *)h->orig_open, &h->open_gate);
        if (ret)
            goto fail_create;
    }

    /*
     * Publish the Open Gates only after every Gate exists.  Owner and release
     * are intentionally untouched.  A racing open sees accepting=false until
     * all three slots are installed, so it passes through without installing
     * a Show Gate.
     */
    WRITE_ONCE(ksu_mount_hide_accepting, false);
    smp_mb();
    for (i = 0; i < 3; i++) {
        struct ksu_mount_file_hooks *h = &ksu_mount_files[i];
        ksu_proc_open_fn gate_fn = (ksu_proc_open_fn)ksu_permanent_gate_code(h->open_gate);

        if (!gate_fn) {
            ret = -EIO;
            goto fail_publish;
        }
        ret = ksu_patch_text(h->open_slot, &gate_fn, sizeof(gate_fn), KSU_PATCH_TEXT_FLUSH_DCACHE);
        if (ret) {
            pr_err("mount_hide: patch %s.open to Open Gate failed: %d\n", h->name, ret);
            goto fail_publish;
        }
        h->open_slot_patched = true;
    }

    WRITE_ONCE(ksu_mount_hide_accepting, true);
    smp_mb();
    pr_info("mount_hide: enabled (3/3 open gates + 3/3 show gates; owner/release untouched)\n");
    return 0;

fail_publish:
    /* Stop new module entries, drain admitted open calls, restore any slots
     * already patched, and leave failed slots on closed permanent Gates. */
    WRITE_ONCE(ksu_mount_hide_accepting, false);
    smp_mb();
    ksu_mount_close_unpublished_gates();
    for (j = 0; j < i; j++)
        ksu_mount_restore_open_slot(&ksu_mount_files[j]);
    return ret;

fail_create:
    ksu_mount_close_unpublished_gates();
    return ret;
}

static int mount_hide_feature_get(u64 *value)
{
    *value = ksu_mount_hide_enabled ? 1 : 0;
    return 0;
}

static int mount_hide_feature_set(u64 value)
{
    bool enable = value != 0;
    int ret = 0;

    pr_info("mount_hide: set to %d\n", enable);
    mutex_lock(&ksu_mount_hide_mutex);
    ksu_mount_hide_enabled = enable;
    if (enable) {
        if (!ksu_mount_hide_running) {
            ret = ksu_mount_hide_enable();
            if (!ret)
                ksu_mount_hide_running = true;
        }
    } else {
        /* Keep permanent gates installed; enabled=false makes opens pass
         * through and show filters inert without repeated text patching. */
    }
    mutex_unlock(&ksu_mount_hide_mutex);
    return ret;
}

static const struct ksu_feature_handler mount_hide_handler = {
    .feature_id = KSU_FEATURE_MOUNT_HIDE,
    .name = "mount_hide",
    .get_handler = mount_hide_feature_get,
    .set_handler = mount_hide_feature_set,
};

/*
 * Quiesce order:
 *  1. unregister feature callback (waits for an in-flight set_handler via
 *     feature_mutex), clear accepting;
 *  2. close/drain Open Gates first, so no in-flight open can install a new
 *     Show Gate after we move on;
 *  3. close/drain Show Gates; historical fds keep pointing at permanent closed
 *     Show Gates -> original kernel show;
 *  4. try to restore fops->open.  Failure is DETACH_INCOMPLETE (slot stays on
 *     closed permanent Open Gate), never a hazard.  No fops->owner/release
 *     restore exists because they were never modified.
 */
static int ksu_mount_hide_quiesce(void)
{
    int i, ret, failures = 0;

    pr_info("mount_hide: quiesce\n");
    ret = ksu_unregister_feature_handler(KSU_FEATURE_MOUNT_HIDE);
    if (ret && ret != -ENOENT) {
        pr_err("mount_hide: unregister feature handler failed: %d\n", ret);
        return ret;
    }
    WRITE_ONCE(ksu_mount_hide_accepting, false);
    smp_mb();

    mutex_lock(&ksu_mount_hide_mutex);
    for (i = 0; i < ARRAY_SIZE(ksu_mount_files); i++) {
        struct ksu_mount_file_hooks *h = &ksu_mount_files[i];

        if (h->open_gate && !h->open_gate_closed) {
            ret = ksu_permanent_gate_close_and_drain(h->open_gate, 30000);
            if (ret) {
                pr_err("mount_hide: %s Open Gate drain failed: %d\n", h->name, ret);
                failures++;
                goto out;
            }
            h->open_gate_closed = true;
        }
    }
    for (i = 0; i < ARRAY_SIZE(ksu_mount_files); i++) {
        struct ksu_mount_file_hooks *h = &ksu_mount_files[i];

        if (h->show_gate && !h->show_gate_closed) {
            ret = ksu_permanent_gate_close_and_drain(h->show_gate, 30000);
            if (ret) {
                pr_err("mount_hide: %s Show Gate drain failed: %d\n", h->name, ret);
                failures++;
                goto out;
            }
            h->show_gate_closed = true;
        }
    }
    for (i = 0; i < ARRAY_SIZE(ksu_mount_files); i++)
        ksu_mount_restore_open_slot(&ksu_mount_files[i]);
    ksu_mount_hide_running = false;
    failures = 0; /* DETACH_INCOMPLETE is safe and tracked separately. */
    if (ksu_mount_detach_incomplete)
        pr_warn("mount_hide: quiesced with %d DETACH_INCOMPLETE open slot(s)\n",
                ksu_mount_detach_incomplete);
    mutex_unlock(&ksu_mount_hide_mutex);
    return 0;
out:
    mutex_unlock(&ksu_mount_hide_mutex);
    return failures ? -EBUSY : 0;
}

static const struct ksu_subsystem ksu_mount_hide_subsystem = {
    .name = "mount_hide",
    .quiesce = ksu_mount_hide_quiesce,
};
static bool ksu_mount_hide_subsystem_registered;

void __init ksu_mount_hide_init(void)
{
    int ret;

    /* Register before publishing the feature handler or enabling the Gates. */
    if (!ksu_mount_hide_subsystem_registered) {
        ret = ksu_lifecycle_register(&ksu_mount_hide_subsystem);
        if (ret) {
            pr_emerg("mount_hide: lifecycle registration failed: %d; refusing hooks\n", ret);
            return;
        }
        ksu_mount_hide_subsystem_registered = true;
    }

    if (ksu_register_feature_handler(&mount_hide_handler))
        pr_err("Failed to register mount_hide feature handler\n");

    mutex_lock(&ksu_mount_hide_mutex);
    if (ksu_mount_hide_enabled && !ksu_mount_hide_running) {
        if (!ksu_mount_hide_enable())
            ksu_mount_hide_running = true;
    }
    mutex_unlock(&ksu_mount_hide_mutex);
}

int __exit ksu_mount_hide_exit(void)
{
    int ret = ksu_mount_hide_quiesce();

    if (ret)
        pr_emerg("mount_hide: quiesce failed at module exit: %d\n", ret);
    return ret;
}
