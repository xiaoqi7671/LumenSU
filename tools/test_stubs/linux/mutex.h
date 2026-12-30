#ifndef KSU_TEST_LINUX_MUTEX_H
#define KSU_TEST_LINUX_MUTEX_H
#include <pthread.h>
#define DEFINE_MUTEX(name) pthread_mutex_t name = PTHREAD_MUTEX_INITIALIZER
static inline void mutex_lock(pthread_mutex_t *m) { pthread_mutex_lock(m); }
static inline void mutex_unlock(pthread_mutex_t *m) { pthread_mutex_unlock(m); }
static inline int mutex_trylock(pthread_mutex_t *m) { return pthread_mutex_trylock(m) == 0; }
#endif
