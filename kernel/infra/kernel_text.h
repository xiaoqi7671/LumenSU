/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef KSU_INFRA_KERNEL_TEXT_H
#define KSU_INFRA_KERNEL_TEXT_H

/*
 * Validate that @addr is a core-kernel text address (not module text).
 * Returns 0 when the address is safe to call as an original kernel handler.
 */
int ksu_validate_kernel_text_pointer(unsigned long addr, const char *who);

#endif /* KSU_INFRA_KERNEL_TEXT_H */
