// SPDX-License-Identifier: GPL-3.0-only
/*
 * LumenSU built-in SELinux hiding (method B, GKI 5.10–6.18).
 *
 * The policy diff is computed in-kernel: the stock policy backup saved by
 * KernelSU rules is compared against the live policy whenever the feature is
 * enabled or module rules change.  Probes only alter the SELinuxfs write/attr
 * path for ordinary application UIDs, so native SELinux keeps making every
 * decision and the stock behaviour stays intact for system components.
 *
 * This is a clean-room implementation; only the general technique of
 * suppressing policy additions for app UIDs is shared with external modules.
 */
#include "selinux_hide.h"
#include "linux/rcupdate.h"
#include "linux/version.h"
#include "selinux/sepolicy.h"
#include "selinux/selinux.h"
#include "ss/policydb.h"
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/printk.h>
#include <linux/smp.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>
#include <security.h>
#include <ss/conditional.h>
#include <ss/context.h>
#include <ss/services.h>
#include "arch.h"
#include "klog.h" // IWYU pragma: keep
#include "policy/feature.h"
#include "core/lifecycle.h"
#include "hook/permanent_gate.h"

extern struct selinux_policy *backup_sepolicy;

#define SH_MAX_TYPES 256
#define SH_NAME_MAX 64
#define SH_BUF_MAX 4096

struct sh_type_rule {
    char tok[SH_NAME_MAX];
    char rep[SH_NAME_MAX];
    u8 len;
};

struct sh_rule_table {
    u32 count;
    struct sh_type_rule rules[SH_MAX_TYPES];
};

static struct sh_rule_table sh_tables[2];
static int sh_active_table;
static DEFINE_MUTEX(sh_mutex);
static bool sh_enabled;
static bool sh_running;
static struct page *sh_status_page;
static bool sh_access_rp_registered;
static bool sh_status_rp_registered;

static bool sh_is_app_uid(void)
{
    u32 uid = from_kuid(&init_user_ns, current_uid());

    return (uid % 100000) >= 10000;
}

static bool sh_is_delim(char c)
{
    return c == ':' || c == '\0' || c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static bool sh_sanitize_one(char *buf, size_t len, const struct sh_type_rule *rule)
{
    size_t i;
    bool changed = false;

    if (rule->len < 2 || rule->len >= SH_NAME_MAX || len < rule->len + 1)
        return false;

    for (i = 0; i + rule->len < len; i++) {
        if (buf[i] != ':')
            continue;
        if (memcmp(buf + i + 1, rule->tok, rule->len) != 0)
            continue;
        if (i + 1 + rule->len < len && !sh_is_delim(buf[i + 1 + rule->len]))
            continue;
        /* Preserve the type length so offsets and surrounding fields do not move. */
        memcpy(buf + i + 1, rule->rep, rule->len);
        changed = true;
    }
    return changed;
}

static bool sh_sanitize_buf(char *buf, size_t size)
{
    size_t len, i;
    int idx;
    const struct sh_rule_table *tbl;
    bool changed = false;

    if (!buf || size < 4)
        return false;
    if (size > SH_BUF_MAX)
        size = SH_BUF_MAX;
    len = strnlen(buf, size);
    if (len < 4)
        return false;

    rcu_read_lock();
    idx = READ_ONCE(sh_active_table);
    smp_rmb();
    tbl = &sh_tables[idx];
    for (i = 0; i < tbl->count; i++) {
        if (sh_sanitize_one(buf, len, &tbl->rules[i]))
            changed = true;
    }
    rcu_read_unlock();
    return changed;
}

static int sh_make_replacement(struct policydb *live_db, struct policydb *stock_db,
                               const char *tok, size_t len, char *out)
{
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    u32 h = 5381;
    size_t i;
    int attempt;

    if (len < 2 || len >= SH_NAME_MAX)
        return -EINVAL;

    for (i = 0; i < len; i++)
        h = ((h << 5) + h) ^ (u8)tok[i];

    for (attempt = 0; attempt < 64; attempt++) {
        out[0] = 'z';
        out[1] = 'q';
        for (i = 2; i < len; i++) {
            u32 v = h + (u32)attempt * 131u + (u32)i * 17u;
            v ^= (u32)tok[i] * 31u;
            out[i] = alphabet[v % (sizeof(alphabet) - 1)];
        }
        if (len == 2)
            out[1] = 'a' + (attempt % 26);
        out[len] = '\0';

        if (strncmp(out, tok, len) == 0)
            continue;
        if (symtab_search(&live_db->p_types, out) != NULL)
            continue;
        if (symtab_search(&stock_db->p_types, out) != NULL)
            continue;
        return 0;
    }
    return -ENOSPC;
}

static int sh_build_rules(void)
{
    struct sh_rule_table *dst;
    struct selinux_policy *live;
    struct policydb *live_db, *stock_db;
    struct hashtab_node *node;
    u32 i;
    int next;
    bool truncated = false;

    if (!backup_sepolicy)
        return -EAGAIN;

    next = 1 - READ_ONCE(sh_active_table);
    dst = &sh_tables[next];
    memset(dst, 0, sizeof(*dst));

    rcu_read_lock();
    live = rcu_dereference(selinux_state.policy);
    if (!live) {
        rcu_read_unlock();
        return -EAGAIN;
    }
    live_db = &live->policydb;
    stock_db = &backup_sepolicy->policydb;

    for (i = 0; i < live_db->p_types.table.size; i++) {
        for (node = live_db->p_types.table.htable[i]; node; node = node->next) {
            const char *name = (const char *)node->key;
            struct type_datum *td = (struct type_datum *)node->datum;
            size_t len;
            struct sh_type_rule *rule;

            if (!name || !td || td->attribute)
                continue;
            if (symtab_search(&stock_db->p_types, name) != NULL)
                continue;

            len = strlen(name);
            if (len < 2 || len >= SH_NAME_MAX)
                continue;

            if (dst->count >= SH_MAX_TYPES) {
                truncated = true;
                continue;
            }

            rule = &dst->rules[dst->count];
            memcpy(rule->tok, name, len + 1);
            rule->len = (u8)len;
            if (sh_make_replacement(live_db, stock_db, name, len, rule->rep) != 0)
                continue;
            dst->count++;
        }
    }
    rcu_read_unlock();

    smp_wmb();
    WRITE_ONCE(sh_active_table, next);
    /* Wait for readers that may still be traversing the now-inactive table. */
    synchronize_rcu();
    if (truncated)
        pr_warn("selinux_hide: type rule table full at %u entries; newer added types are ignored\n",
                SH_MAX_TYPES);
    pr_info("selinux_hide: tracking %u added type(s)\n", dst->count);
    return 0;
}

static void sh_status_page_init(void)
{
    struct selinux_kernel_status *status;
    struct page *page;

    if (READ_ONCE(sh_status_page))
        return;

    page = alloc_page(GFP_KERNEL | __GFP_ZERO);
    if (!page) {
        pr_warn("selinux_hide: failed to allocate fake status page\n");
        return;
    }
    status = (struct selinux_kernel_status *)page_address(page);
    status->version = SELINUX_KERNEL_STATUS_VERSION;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
    status->sequence = 4;
    status->policyload = 1;
#else
    /* Match a stock device that has loaded its initial policy once. */
    status->sequence = 0;
    status->policyload = 0;
#endif
    status->enforcing = 1;
    status->deny_unknown = 1;

    if (READ_ONCE(sh_status_page)) {
        __free_page(page);
        return;
    }
    WRITE_ONCE(sh_status_page, page);
}

static int sh_copy_ctx_type(char *dst, size_t dstsz, const char *ctx, size_t len)
{
    size_t i, c1 = (size_t)-1, c2 = (size_t)-1, start, end;

    if (!ctx || len == 0 || len > 255)
        return -EINVAL;
    for (i = 0; i < len; i++) {
        if (ctx[i] == ':') {
            if (c1 == (size_t)-1)
                c1 = i;
            else {
                c2 = i;
                break;
            }
        }
    }
    if (c1 == (size_t)-1 || c2 == (size_t)-1)
        return -EINVAL;
    start = c2 + 1;
    end = start;
    while (end < len && ctx[end] != ':')
        end++;
    if (end == start || end - start >= dstsz)
        return -EINVAL;
    memcpy(dst, ctx + start, end - start);
    dst[end - start] = '\0';
    return 0;
}

static int sh_parse_access_query(char *buf, size_t size, char *stype, char *ttype, u16 *tclass)
{
    const char *p = buf;
    const char *end = buf + strnlen(buf, size);
    const char *tok;
    size_t len;
    unsigned long val;
    int i;

    for (i = 0; i < 2; i++) {
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\n'))
            p++;
        tok = p;
        while (p < end && *p != ' ' && *p != '\t' && *p != '\n')
            p++;
        len = (size_t)(p - tok);
        if (i == 0) {
            if (sh_copy_ctx_type(stype, SH_NAME_MAX, tok, len) != 0)
                return -EINVAL;
        } else {
            if (sh_copy_ctx_type(ttype, SH_NAME_MAX, tok, len) != 0)
                return -EINVAL;
        }
    }
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\n'))
        p++;
    if (p >= end || *p < '0' || *p > '9')
        return -EINVAL;
    val = 0;
    while (p < end && *p >= '0' && *p <= '9') {
        val = val * 10 + (unsigned long)(*p - '0');
        if (val > 0xffff)
            return -EINVAL;
        p++;
    }
    *tclass = (u16)val;
    return 0;
}

static u32 sh_stock_allowed(const char *stype, const char *ttype, u16 tclass)
{
    struct policydb *db;
    struct type_datum *sd, *td;
    struct ebitmap_node *sn, *tn;
    struct avtab_key key;
    struct avtab_node *node;
    u32 allowed = 0;
    unsigned int i, j;

    if (!backup_sepolicy)
        return 0xffffffffU;
    if (!stype || !ttype || !tclass)
        return 0xffffffffU;
    db = &backup_sepolicy->policydb;
    if (tclass > db->p_classes.nprim || !db->type_attr_map_array)
        return 0xffffffffU;
    sd = symtab_search(&db->p_types, stype);
    td = symtab_search(&db->p_types, ttype);
    if (!sd || !td || sd->attribute || td->attribute)
        return 0;
    if (sd->value == 0 || td->value == 0 || sd->value > db->p_types.nprim ||
        td->value > db->p_types.nprim)
        return 0;

    memset(&key, 0, sizeof(key));
    key.target_class = tclass;
    key.specified = AVTAB_ALLOWED;

    ebitmap_for_each_positive_bit(&db->type_attr_map_array[sd->value - 1], sn, i) {
        ebitmap_for_each_positive_bit(&db->type_attr_map_array[td->value - 1], tn, j) {
            key.source_type = i + 1;
            key.target_type = j + 1;
            for (node = avtab_search_node(&db->te_avtab, &key); node;
                 node = avtab_search_node_next(node, key.specified)) {
                if (node->key.specified == AVTAB_ALLOWED)
                    allowed |= node->datum.u.data;
            }
            {
                struct av_decision cav;
                struct avtab_key ckey = key;
                memset(&cav, 0, sizeof(cav));
                ckey.specified = AVTAB_AV | AVTAB_XPERMS;
                cond_compute_av(&db->te_cond_avtab, &ckey, &cav, NULL);
                allowed |= cav.allowed;
            }
        }
    }
    return allowed;
}

static size_t sh_normalize_seqno(char *buf, size_t rv)
{
    size_t i, spaces = 0, tok_start = 0, tok_end = 0, old_len, diff;

    for (i = 0; i < rv; i++) {
        if (buf[i] == ' ') {
            spaces++;
            if (spaces == 4)
                tok_start = i + 1;
            else if (spaces == 5) {
                tok_end = i;
                break;
            }
        }
    }
    if (spaces < 5 || tok_end <= tok_start)
        return rv;
    old_len = tok_end - tok_start;
    if (old_len == 1 && buf[tok_start] == '1')
        return rv;
    buf[tok_start] = '1';
    diff = old_len - 1;
    if (diff > 0) {
        for (i = tok_end; i < rv; i++)
            buf[i - diff] = buf[i];
        rv -= diff;
        buf[rv] = '\0';
    }
    return rv;
}

static int sh_mask_access_output(char *buf, size_t rv, u32 stock_allowed)
{
    size_t hex_end = 0, i, new_len, diff;
    u32 allowed = 0, new_allowed;
    char hex_tmp[16];

    if (!buf || rv < 2 || rv >= SH_BUF_MAX)
        return -EINVAL;
    while (hex_end < rv && buf[hex_end] != ' ') {
        char c = buf[hex_end];
        u32 d;
        if (c >= '0' && c <= '9')
            d = (u32)(c - '0');
        else if (c >= 'a' && c <= 'f')
            d = (u32)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            d = (u32)(c - 'A' + 10);
        else
            return -EINVAL;
        allowed = (allowed << 4) | d;
        hex_end++;
        if (hex_end > 8)
            return -EINVAL;
    }
    if (hex_end == 0 || hex_end >= rv || buf[hex_end] != ' ')
        return -EINVAL;
    new_allowed = allowed & stock_allowed;
    if (new_allowed != allowed) {
        if (new_allowed == 0) {
            hex_tmp[0] = '0';
            new_len = 1;
        } else {
            char rev[16];
            size_t n = 0;
            u32 v = new_allowed;
            while (v > 0) {
                u32 nib = v & 0xfU;
                rev[n++] = (char)(nib < 10U ? ('0' + nib) : ('a' + (nib - 10U)));
                v >>= 4;
            }
            for (i = 0; i < n; i++)
                hex_tmp[i] = rev[n - 1 - i];
            new_len = n;
        }
        if (new_len <= hex_end) {
            diff = hex_end - new_len;
            memcpy(buf, hex_tmp, new_len);
            if (diff > 0) {
                for (i = hex_end; i < rv; i++)
                    buf[i - diff] = buf[i];
                rv -= diff;
                buf[rv] = '\0';
            }
        }
    }
    rv = sh_normalize_seqno(buf, rv);
    return (int)rv;
}

struct sh_access_ctx {
    char stype[SH_NAME_MAX];
    char ttype[SH_NAME_MAX];
    char *buf;
    u16 tclass;
    bool valid;
};

static int sh_access_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sh_access_ctx *ctx = (struct sh_access_ctx *)ri->data;
    char *buf;
    u64 size;

    ctx->valid = false;
    ctx->buf = NULL;
    if (!READ_ONCE(sh_enabled) || !sh_is_app_uid())
        return 1;

    buf = (char *)PT_REGS_PARM2(regs);
    size = PT_REGS_PARM3(regs);
    if (!buf || size < 2)
        return 1;
    if (size > SH_BUF_MAX)
        size = SH_BUF_MAX;

    /* If an added type was normalized, let native SELinux return -EINVAL. */
    if (sh_sanitize_buf(buf, (size_t)size))
        return 1;

    if (sh_parse_access_query(buf, (size_t)size, ctx->stype, ctx->ttype, &ctx->tclass) == 0) {
        ctx->buf = buf;
        ctx->valid = true;
    }
    return 0;
}

static int sh_access_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sh_access_ctx *ctx = (struct sh_access_ctx *)ri->data;
    long rv;
    u32 stock;
    int new_len;

    if (!READ_ONCE(sh_enabled) || !ctx->valid || !ctx->buf)
        return 0;
    rv = (long)PT_REGS_RC(regs);
    if (rv <= 0 || rv >= SH_BUF_MAX)
        return 0;

    stock = sh_stock_allowed(ctx->stype, ctx->ttype, ctx->tclass);
    new_len = sh_mask_access_output(ctx->buf, (size_t)rv, stock);
    if (new_len >= 0)
        PT_REGS_RC(regs) = new_len;
    return 0;
}

struct sh_status_ctx {
    struct file *filp;
};

static int sh_status_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sh_status_ctx *ctx = (struct sh_status_ctx *)ri->data;

    ctx->filp = NULL;
    if (!READ_ONCE(sh_enabled) || !READ_ONCE(sh_status_page) || !sh_is_app_uid())
        return 1;
    ctx->filp = (struct file *)PT_REGS_PARM2(regs);
    return ctx->filp ? 0 : 1;
}

static int sh_status_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sh_status_ctx *ctx = (struct sh_status_ctx *)ri->data;

    if (!READ_ONCE(sh_enabled) || !ctx->filp || (long)PT_REGS_RC(regs) != 0)
        return 0;
    /*
     * Only the app's file handle is redirected; global SELinux status tracking
     * stays untouched and the fake page is read-only to userspace.
     */
    ctx->filp->private_data = READ_ONCE(sh_status_page);
    return 0;
}

static int sh_write_buffer_pre(struct kprobe *p, struct pt_regs *regs)
{
    char *buf;
    u64 size;

    (void)p;
    if (!READ_ONCE(sh_enabled) || !sh_is_app_uid())
        return 0;
    buf = (char *)PT_REGS_PARM2(regs);
    size = PT_REGS_PARM3(regs);
    if (!buf || size < 2)
        return 0;
    sh_sanitize_buf(buf, size > SH_BUF_MAX ? SH_BUF_MAX : (size_t)size);
    return 0;
}

static int sh_procattr_pre(struct kprobe *p, struct pt_regs *regs)
{
    char *buf;
    u64 size;

    (void)p;
    if (!READ_ONCE(sh_enabled) || !sh_is_app_uid())
        return 0;
    buf = (char *)PT_REGS_PARM2(regs);
    size = PT_REGS_PARM3(regs);
    if (!buf || size < 2)
        return 0;
    sh_sanitize_buf(buf, size > SH_BUF_MAX ? SH_BUF_MAX : (size_t)size);
    return 0;
}

static int sh_xattr_pre(struct kprobe *p, struct pt_regs *regs)
{
    const char *name;
    char *buf;
    u64 size;

    (void)p;
    if (!READ_ONCE(sh_enabled) || !sh_is_app_uid())
        return 0;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
    name = (const char *)PT_REGS_PARM3(regs);
    buf = (char *)PT_REGS_CCALL_PARM4(regs);
    size = PT_REGS_PARM5(regs);
#else
    name = (const char *)PT_REGS_PARM2(regs);
    buf = (char *)PT_REGS_PARM3(regs);
    size = PT_REGS_CCALL_PARM4(regs);
#endif
    if (!name || !buf || size < 2)
        return 0;
    if (strcmp(name, "security.selinux") != 0)
        return 0;
    sh_sanitize_buf(buf, size > SH_BUF_MAX ? SH_BUF_MAX : (size_t)size);
    return 0;
}

static struct kprobe sh_write_probes[] = {
    { .symbol_name = "sel_write_context", .pre_handler = sh_write_buffer_pre },
    { .symbol_name = "sel_write_create", .pre_handler = sh_write_buffer_pre },
    { .symbol_name = "sel_write_relabel", .pre_handler = sh_write_buffer_pre },
    { .symbol_name = "sel_write_user", .pre_handler = sh_write_buffer_pre },
    { .symbol_name = "sel_write_member", .pre_handler = sh_write_buffer_pre },
    { .symbol_name = "selinux_setprocattr", .pre_handler = sh_procattr_pre },
    { .symbol_name = "selinux_inode_setxattr", .pre_handler = sh_xattr_pre },
};
static const kprobe_pre_handler_t sh_write_orig_pre[] = {
    sh_write_buffer_pre, sh_write_buffer_pre, sh_write_buffer_pre,
    sh_write_buffer_pre, sh_write_buffer_pre, sh_procattr_pre, sh_xattr_pre,
};
static bool sh_write_probe_ok[ARRAY_SIZE(sh_write_probes)];
static struct ksu_permanent_gate *sh_write_gates[ARRAY_SIZE(sh_write_probes)];
static struct ksu_permanent_gate *sh_access_entry_gate;
static struct ksu_permanent_gate *sh_access_ret_gate;
static struct ksu_permanent_gate *sh_status_entry_gate;
static struct ksu_permanent_gate *sh_status_ret_gate;
static bool sh_probes_installed;
static bool sh_subsystem_registered;

static struct kretprobe sh_access_rp = {
    .kp.symbol_name = "sel_write_access",
    .entry_handler = sh_access_entry,
    .handler = sh_access_ret,
    .data_size = sizeof(struct sh_access_ctx),
    .maxactive = 64,
};

static struct kretprobe sh_status_rp = {
    .kp.symbol_name = "sel_open_handle_status",
    .entry_handler = sh_status_entry,
    .handler = sh_status_ret,
    .data_size = sizeof(struct sh_status_ctx),
    .maxactive = 32,
};

static int sh_close_probe_gates(void)
{
    size_t i;
    int ret;

    if (sh_status_ret_gate) {
        ret = ksu_permanent_gate_close_and_drain(sh_status_ret_gate, 30000);
        if (ret) {
            pr_err("selinux_hide: status ret gate drain failed: %d\n", ret);
            return ret;
        }
        sh_status_ret_gate = NULL;
    }
    if (sh_status_entry_gate) {
        ret = ksu_permanent_gate_close_and_drain(sh_status_entry_gate, 30000);
        if (ret) {
            pr_err("selinux_hide: status entry gate drain failed: %d\n", ret);
            return ret;
        }
        sh_status_entry_gate = NULL;
    }
    if (sh_access_ret_gate) {
        ret = ksu_permanent_gate_close_and_drain(sh_access_ret_gate, 30000);
        if (ret) {
            pr_err("selinux_hide: access ret gate drain failed: %d\n", ret);
            return ret;
        }
        sh_access_ret_gate = NULL;
    }
    if (sh_access_entry_gate) {
        ret = ksu_permanent_gate_close_and_drain(sh_access_entry_gate, 30000);
        if (ret) {
            pr_err("selinux_hide: access entry gate drain failed: %d\n", ret);
            return ret;
        }
        sh_access_entry_gate = NULL;
    }
    for (i = 0; i < ARRAY_SIZE(sh_write_probes); i++) {
        if (sh_write_gates[i]) {
            ret = ksu_permanent_gate_close_and_drain(sh_write_gates[i], 30000);
            if (ret) {
                pr_err("selinux_hide: write probe %zu gate drain failed: %d\n", i, ret);
                return ret;
            }
            sh_write_gates[i] = NULL;
        }
    }
    return 0;
}

static int sh_unregister_probes(void)
{
    size_t i;
    int ret;

    if (!sh_probes_installed)
        return 0;

    ret = sh_close_probe_gates();
    if (ret)
        return ret;

    if (sh_status_rp_registered) {
        unregister_kretprobe(&sh_status_rp);
        sh_status_rp_registered = false;
    }
    if (sh_access_rp_registered) {
        unregister_kretprobe(&sh_access_rp);
        sh_access_rp_registered = false;
    }
    for (i = 0; i < ARRAY_SIZE(sh_write_probes); i++) {
        if (sh_write_probe_ok[i]) {
            unregister_kprobe(&sh_write_probes[i]);
            sh_write_probe_ok[i] = false;
        }
    }
    sh_probes_installed = false;
    return 0;
}

static int sh_register_probes(void)
{
    size_t i;
    int ret;

    if (sh_probes_installed) {
        ret = sh_unregister_probes();
        if (ret)
            return ret;
    }

    memset(sh_write_probe_ok, 0, sizeof(sh_write_probe_ok));
    for (i = 0; i < ARRAY_SIZE(sh_write_probes); i++) {
        ret = ksu_permanent_gate_wrap_callback((void *)sh_write_orig_pre[i], NULL,
                                               &sh_write_gates[i]);
        if (ret) {
            pr_err("selinux_hide: create gate %zu failed: %d\n", i, ret);
            goto fail;
        }
        sh_write_probes[i].pre_handler = (kprobe_pre_handler_t)ksu_permanent_gate_code(sh_write_gates[i]);
        ret = register_kprobe(&sh_write_probes[i]);
        if (ret) {
            pr_err("selinux_hide: register %s failed: %d\n", sh_write_probes[i].symbol_name, ret);
            goto fail;
        }
        sh_write_probe_ok[i] = true;
    }

    ret = ksu_permanent_gate_wrap_callback((void *)sh_access_entry, NULL,
                                           &sh_access_entry_gate);
    if (ret)
        goto fail;
    ret = ksu_permanent_gate_wrap_callback((void *)sh_access_ret, NULL,
                                           &sh_access_ret_gate);
    if (ret)
        goto fail;
    sh_access_rp.entry_handler = (kretprobe_entry_handler_t)ksu_permanent_gate_code(sh_access_entry_gate);
    sh_access_rp.handler = (kretprobe_handler_t)ksu_permanent_gate_code(sh_access_ret_gate);
    ret = register_kretprobe(&sh_access_rp);
    if (ret) {
        pr_err("selinux_hide: register sel_write_access kretprobe failed: %d\n", ret);
        goto fail;
    }
    sh_access_rp_registered = true;

    ret = ksu_permanent_gate_wrap_callback((void *)sh_status_entry, NULL,
                                           &sh_status_entry_gate);
    if (ret)
        goto fail;
    ret = ksu_permanent_gate_wrap_callback((void *)sh_status_ret, NULL,
                                           &sh_status_ret_gate);
    if (ret)
        goto fail;
    sh_status_rp.entry_handler = (kretprobe_entry_handler_t)ksu_permanent_gate_code(sh_status_entry_gate);
    sh_status_rp.handler = (kretprobe_handler_t)ksu_permanent_gate_code(sh_status_ret_gate);
    ret = register_kretprobe(&sh_status_rp);
    if (ret) {
        pr_err("selinux_hide: register sel_open_handle_status kretprobe failed: %d\n", ret);
        goto fail;
    }
    sh_status_rp_registered = true;
    sh_probes_installed = true;
    return 0;

fail:
    sh_probes_installed = true;
    sh_unregister_probes();
    return ret;
}

static int sh_enable_locked(void)
{
    int ret;

    if (sh_enabled)
        return 0;
    if (!backup_sepolicy)
        return -EAGAIN;

    sh_status_page_init();
    if (!READ_ONCE(sh_status_page))
        return -ENOMEM;

    ret = sh_build_rules();
    if (ret != 0)
        return ret;

    ret = sh_register_probes();
    if (ret != 0)
        return ret;

    WRITE_ONCE(sh_enabled, true);
    sh_running = true;
    pr_info("selinux_hide: enabled\n");
    return 0;
}

static int sh_disable_locked(void)
{
    int ret;

    if (!sh_enabled && !sh_probes_installed)
        return 0;
    WRITE_ONCE(sh_enabled, false);
    ret = sh_unregister_probes();
    if (ret) {
        pr_err("selinux_hide: disable unregister failed: %d\n", ret);
        return ret;
    }
    sh_running = false;
    pr_info("selinux_hide: disabled\n");
    return 0;
}

static int selinux_hide_feature_get(u64 *value)
{
    *value = (sh_enabled && sh_running) ? 1 : 0;
    return 0;
}

static int selinux_hide_feature_set(u64 value)
{
    int ret = 0;

    if (value > 1)
        return -EINVAL;

    mutex_lock(&sh_mutex);
    if (value)
        ret = sh_enable_locked();
    else
        ret = sh_disable_locked();
    mutex_unlock(&sh_mutex);

    pr_info("selinux_hide: set to %llu, ret=%d\n", value, ret);
    return ret;
}

static const struct ksu_feature_handler selinux_hide_handler = {
    .feature_id = KSU_FEATURE_SELINUX_HIDE,
    .name = "selinux_hide",
    .get_handler = selinux_hide_feature_get,
    .set_handler = selinux_hide_feature_set,
};

void ksu_selinux_hide_refresh_rules(void)
{
    int ret;

    mutex_lock(&sh_mutex);
    if (sh_enabled) {
        ret = sh_build_rules();
        if (ret != 0)
            pr_warn("selinux_hide: refresh rules failed: %d\n", ret);
    }
    mutex_unlock(&sh_mutex);
}

void ksu_selinux_hide_handle_second_stage(void)
{
    ksu_selinux_hide_refresh_rules();
}

void ksu_selinux_hide_handle_post_fs_data(void)
{
    ksu_selinux_hide_refresh_rules();
}

/*
 * Method B diffs against the backup inside the kernel, and the manager may
 * toggle the feature after boot, so the stock policy backup must stay alive
 * for the lifetime of the module.
 */
void ksu_selinux_hide_drop_backup_if_unused(void)
{
}

static int ksu_selinux_hide_quiesce(void)
{
    int ret;

    mutex_lock(&sh_mutex);
    ret = sh_disable_locked();
    mutex_unlock(&sh_mutex);
    if (ret)
        return ret;

    ksu_unregister_feature_handler(KSU_FEATURE_SELINUX_HIDE);
    return 0;
}

static void ksu_selinux_hide_release(void)
{
    WRITE_ONCE(sh_status_page, NULL);
}

static const struct ksu_subsystem ksu_selinux_hide_subsystem = {
    .name = "selinux_hide",
    .quiesce = ksu_selinux_hide_quiesce,
    .release = ksu_selinux_hide_release,
};

void __init ksu_selinux_hide_init(void)
{
    int ret;
    int lret;

    if (!sh_subsystem_registered) {
        lret = ksu_lifecycle_register(&ksu_selinux_hide_subsystem);
        if (lret) {
            pr_emerg("selinux_hide: register lifecycle subsystem failed: %d; refusing hooks\n", lret);
            return;
        }
        sh_subsystem_registered = true;
    }

    ret = ksu_register_feature_handler(&selinux_hide_handler);
    pr_info("selinux_hide: feature handler register: %d\n", ret);
}

void ksu_selinux_hide_exit(void)
{
    int ret = ksu_selinux_hide_quiesce();
    if (ret)
        pr_err("selinux_hide: exit quiesce failed: %d\n", ret);
    WRITE_ONCE(sh_status_page, NULL);
}
