// SPDX-License-Identifier: GPL-2.0-only
#include <linux/kernel.h>
#include <linux/types.h>
#include <linux/version.h>

#include "infra/kernel_text.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
/* KCFI: call each runtime-resolved predicate with its exact kernel prototype
 * so the compiler-emitted type hash matches the kernel symbol. */
typedef int (*ksu_kernel_text_pred_fn)(unsigned long addr);
typedef bool (*ksu_module_text_pred_fn)(unsigned long addr);

static ksu_kernel_text_pred_fn ksu_kernel_text_address_fn;
static ksu_module_text_pred_fn ksu_is_module_text_address_fn;

static noinline int ksu_call_kernel_text_pred(ksu_kernel_text_pred_fn fn, unsigned long addr)
{
    return fn(addr);
}

static noinline bool ksu_call_module_text_pred(ksu_module_text_pred_fn fn, unsigned long addr)
{
    return fn(addr);
}
#else
/* Legacy shadow CFI has no per-target KCFI hash; these raw leaves only call
 * runtime-resolved kernel text predicates and must stay CFI-exempt. */
typedef int (*ksu_text_pred_fn)(unsigned long addr);

static ksu_text_pred_fn ksu_kernel_text_address_fn;
static ksu_text_pred_fn ksu_is_module_text_address_fn;

static noinline int __nocfi ksu_raw_call_text_pred(ksu_text_pred_fn fn, unsigned long addr)
{
    return fn(addr);
}
#endif

int ksu_validate_kernel_text_pointer(unsigned long addr, const char *who)
{
    if (!addr) {
        pr_err("%s: refusing NULL kernel handler\n", who ?: "kernel_text");
        return -EINVAL;
    }

    if (!ksu_kernel_text_address_fn) {
        unsigned long sym = find_kernel_symbol_exact("kernel_text_address");

        if (sym)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
            ksu_kernel_text_address_fn = (ksu_kernel_text_pred_fn)sym;
#else
            ksu_kernel_text_address_fn = (ksu_text_pred_fn)sym;
#endif
    }
    if (!ksu_kernel_text_address_fn) {
        pr_err("%s: kernel_text_address unresolved; refusing 0x%lx\n", who ?: "kernel_text", addr);
        return -ENOSYS;
    }
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
    if (!ksu_call_kernel_text_pred(ksu_kernel_text_address_fn, addr)) {
#else
    if (!ksu_raw_call_text_pred(ksu_kernel_text_address_fn, addr)) {
#endif
        pr_err("%s: handler 0x%lx is not kernel text\n", who ?: "kernel_text", addr);
        return -EINVAL;
    }

    if (!ksu_is_module_text_address_fn) {
        unsigned long sym = find_kernel_symbol_exact("is_module_text_address");

        if (sym)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
            ksu_is_module_text_address_fn = (ksu_module_text_pred_fn)sym;
#else
            ksu_is_module_text_address_fn = (ksu_text_pred_fn)sym;
#endif
    }
    if (!ksu_is_module_text_address_fn) {
        pr_err("%s: is_module_text_address unresolved; cannot prove 0x%lx is core kernel text\n",
               who ?: "kernel_text", addr);
        return -ENOSYS;
    }
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
    if (ksu_call_module_text_pred(ksu_is_module_text_address_fn, addr)) {
#else
    if (ksu_raw_call_text_pred(ksu_is_module_text_address_fn, addr)) {
#endif
        pr_err("%s: handler 0x%lx lies in module text; refusing to chain\n", who ?: "kernel_text", addr);
        return -EACCES;
    }
    return 0;
}
