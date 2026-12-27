// SPDX-License-Identifier: GPL-2.0-only
#include <linux/kernel.h>
#include <linux/types.h>

#include "infra/kernel_text.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep

typedef int (*ksu_text_pred_fn)(unsigned long addr);

static ksu_text_pred_fn ksu_kernel_text_address_fn;
static ksu_text_pred_fn ksu_is_module_text_address_fn;

/* Raw leaves only call runtime-resolved kernel text predicates.  They never
 * call any module callback and must stay CFI-exempt. */
static noinline int __nocfi ksu_raw_call_text_pred(ksu_text_pred_fn fn, unsigned long addr)
{
    return fn(addr);
}

int ksu_validate_kernel_text_pointer(unsigned long addr, const char *who)
{
    if (!addr) {
        pr_err("%s: refusing NULL kernel handler\n", who ?: "kernel_text");
        return -EINVAL;
    }

    if (!ksu_kernel_text_address_fn) {
        unsigned long sym = find_kernel_symbol_exact("kernel_text_address");

        if (sym)
            ksu_kernel_text_address_fn = (ksu_text_pred_fn)sym;
    }
    if (!ksu_kernel_text_address_fn) {
        pr_err("%s: kernel_text_address unresolved; refusing 0x%lx\n", who ?: "kernel_text", addr);
        return -ENOSYS;
    }
    if (!ksu_raw_call_text_pred(ksu_kernel_text_address_fn, addr)) {
        pr_err("%s: handler 0x%lx is not kernel text\n", who ?: "kernel_text", addr);
        return -EINVAL;
    }

    if (!ksu_is_module_text_address_fn) {
        unsigned long sym = find_kernel_symbol_exact("is_module_text_address");

        if (sym)
            ksu_is_module_text_address_fn = (ksu_text_pred_fn)sym;
    }
    if (!ksu_is_module_text_address_fn) {
        pr_err("%s: is_module_text_address unresolved; cannot prove 0x%lx is core kernel text\n",
               who ?: "kernel_text", addr);
        return -ENOSYS;
    }
    if (ksu_raw_call_text_pred(ksu_is_module_text_address_fn, addr)) {
        pr_err("%s: handler 0x%lx lies in module text; refusing to chain\n", who ?: "kernel_text", addr);
        return -EACCES;
    }
    return 0;
}
