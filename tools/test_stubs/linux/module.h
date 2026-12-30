#ifndef KSU_TEST_LINUX_MODULE_H
#define KSU_TEST_LINUX_MODULE_H
#include <stdbool.h>
#define THIS_MODULE ((void *)0)
extern int mock_module_refs;
static inline bool try_module_get(void *m) { (void)m; mock_module_refs++; return true; }
static inline void module_put(void *m) { (void)m; if (mock_module_refs > 0) mock_module_refs--; }
#endif
