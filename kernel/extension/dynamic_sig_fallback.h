// SPDX-License-Identifier: GPL-2.0
#ifndef __KSU_H_DYNAMIC_SIG_FALLBACK
#define __KSU_H_DYNAMIC_SIG_FALLBACK

#include <linux/compiler.h>
#include <linux/init.h>
#include <linux/list.h>

#include "manager/throne_tracker.h"

/* Statically compiled fallback; no function pointer or static key. */
bool ksu_sig_fallback_run(struct list_head *uid_data);
void ksu_sig_fallback_unregister(void);
void ksu_sig_fallback_resume(void);
bool ksu_sig_fallback_registered(void);

void __init ksu_sig_fallback_init(void);
void __exit ksu_sig_fallback_exit(void);

#endif /* __KSU_H_DYNAMIC_SIG_FALLBACK */
