/* Host-side executable test for kernel/core/lifecycle.c transaction rollback.
 * Compile with tools/test_stubs ahead of system includes.  It links the real
 * lifecycle.c so state transitions, lock discipline, order rollback, retry and
 * fatal rollback handling are tested rather than a Python-only mock.
 */
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "lifecycle.h"

int mock_module_refs;

void mock_log(const char *level, const char *fmt, ...)
{
	(void)level;
	(void)fmt;
	va_list ap;
	va_start(ap, fmt);
	va_end(ap);
}

static char event_log[256];
static int event_count;

static void record_event(char c)
{
	assert(event_count + 2 < (int)sizeof(event_log));
	event_log[event_count++] = c;
	event_log[event_count] = '\0';
}

static int next_seq;
static int seq_for_quiesce[4];
static int seq_for_resume[4];
static int seq_for_release[4];

struct fake_sub {
	char tag;
	int qfail;
	int rfail;
	int qcalls;
	int rcalls;
	int relcalls;
	int expected_lifecycle_error;
};

static struct fake_sub fa = { 'A', 0, 0, 0, 0, 0, 0 };
static struct fake_sub fb = { 'B', 0, 0, 0, 0, 0, 0 };
static struct fake_sub fc = { 'C', 0, 0, 0, 0, 0, 0 };

static int fake_quiesce(struct fake_sub *s)
{
	struct ksu_lifecycle_status st;
	/* The state lock must not be held across callbacks: this call would
	 * otherwise deadlock on the non-recursive host mutex. */
	ksu_lifecycle_get_status(&st);
	assert(ksu_lifecycle_is_quiesced() == 0);
	s->qcalls++;
	record_event((char)(s->tag - 'A' + 'a')); /* lower-case = quiesce */
	seq_for_quiesce[s->tag - 'A'] = ++next_seq;
	return s->qfail;
}

static int fake_resume(struct fake_sub *s)
{
	struct ksu_lifecycle_status st;
	ksu_lifecycle_get_status(&st);
	s->rcalls++;
	record_event((char)(s->tag - 'A' + 'A')); /* upper-case = resume */
	seq_for_resume[s->tag - 'A'] = ++next_seq;
	return s->rfail;
}

static void fake_release(struct fake_sub *s)
{
	s->relcalls++;
	record_event((char)(s->tag - 'A' + '0')); /* digit = release */
	seq_for_release[s->tag - 'A'] = ++next_seq;
}

static int qa(void) { return fake_quiesce(&fa); }
static int qb(void) { return fake_quiesce(&fb); }
static int qc(void) { return fake_quiesce(&fc); }
static int ra(void) { return fake_resume(&fa); }
static int rb(void) { return fake_resume(&fb); }
static int rc(void) { return fake_resume(&fc); }
static void la(void) { fake_release(&fa); }
static void lb(void) { fake_release(&fb); }
static void lc(void) { fake_release(&fc); }

static const char *deps_a[] = { NULL };
static const char *deps_b[] = { "A", NULL };
static const char *deps_c[] = { "B", NULL };

static const struct ksu_subsystem sub_a = {
	.name = "A", .deps = deps_a, .nr_deps = 0, .quiesce = qa, .resume = ra, .release = la,
};
static const struct ksu_subsystem sub_b = {
	.name = "B", .deps = deps_b, .nr_deps = 1, .quiesce = qb, .resume = rb, .release = lb,
};
static const struct ksu_subsystem sub_c = {
	.name = "C", .deps = deps_c, .nr_deps = 1, .quiesce = qc, .resume = rc, .release = lc,
};
static const struct ksu_subsystem sub_no_resume = {
	.name = "BAD", .deps = deps_a, .nr_deps = 0, .quiesce = qa, .resume = NULL, .release = la,
};

static void reset_fakes(void)
{
	memset(&fa, 0, sizeof(fa)); fa.tag = 'A';
	memset(&fb, 0, sizeof(fb)); fb.tag = 'B';
	memset(&fc, 0, sizeof(fc)); fc.tag = 'C';
	event_log[0] = '\0';
	event_count = 0;
	next_seq = 0;
	memset(seq_for_quiesce, 0, sizeof(seq_for_quiesce));
	memset(seq_for_resume, 0, sizeof(seq_for_resume));
	memset(seq_for_release, 0, sizeof(seq_for_release));
}

static void setup_abc(void)
{
	reset_fakes();
	ksu_lifecycle_init();
	assert(ksu_lifecycle_register(&sub_a) == 0);
	assert(ksu_lifecycle_register(&sub_b) == 0);
	assert(ksu_lifecycle_register(&sub_c) == 0);
}

static void test_register_requires_resume(void)
{
	ksu_lifecycle_init();
	assert(ksu_lifecycle_register(&sub_no_resume) == -EINVAL);
	assert(ksu_lifecycle_registration_failed() == true);
	assert(ksu_lifecycle_register(&sub_a) == 0);
	/* Sticky failure cannot be cleared by a later successful registration. */
	assert(ksu_lifecycle_registration_failed() == true);
	/* Only a fresh full init clears the sticky failure. */
	ksu_lifecycle_init();
	assert(ksu_lifecycle_registration_failed() == false);
}

static void test_success_then_release_order(void)
{
	struct ksu_lifecycle_status st;
	int refs;
	setup_abc();
	refs = mock_module_refs;
	assert(ksu_lifecycle_prepare_unload(&st) == 0);
	assert(st.state == KSU_LIFECYCLE_QUIESCED);
	assert(st.error == 0 && st.failed_subsystem == 0xffffffffU);
	assert(ksu_lifecycle_is_quiesced() == 1);
	assert(fc.qcalls == 1 && fb.qcalls == 1 && fa.qcalls == 1);
	/* C requested first, then B, then A. */
	assert(seq_for_quiesce[2] < seq_for_quiesce[1]);
	assert(seq_for_quiesce[1] < seq_for_quiesce[0]);
	assert(fa.rcalls == 0 && fb.rcalls == 0 && fc.rcalls == 0);
	assert(mock_module_refs == refs - 1);
	ksu_lifecycle_release_all();
	/* QUIESCED remains the externally visible terminal state after release. */
	assert(ksu_lifecycle_is_quiesced() == 1);
	assert(st.state == KSU_LIFECYCLE_QUIESCED);
	assert(fc.relcalls == 1 && fb.relcalls == 1 && fa.relcalls == 1);
	/* Release must run in reverse quiesce order (C, B, A). */
	assert(seq_for_release[2] < seq_for_release[1]);
	assert(seq_for_release[1] < seq_for_release[0]);
	/* release_all is single-shot and idempotent. */
	ksu_lifecycle_release_all();
	assert(fc.relcalls == 1 && fb.relcalls == 1 && fa.relcalls == 1);
}

static void test_failed_quiesce_self_resume_and_retry(void)
{
	struct ksu_lifecycle_status st;
	int refs;
	setup_abc();
	fc.qfail = -EOPNOTSUPP;
	refs = mock_module_refs;
	assert(ksu_lifecycle_prepare_unload(&st) == -EOPNOTSUPP);
	assert(st.state == KSU_LIFECYCLE_QUIESCE_FAILED);
	assert(st.error == -EOPNOTSUPP);
	assert(st.failed_subsystem == 2);
	assert(ksu_lifecycle_is_quiesced() == 0);
	assert(fc.qcalls == 1 && fb.qcalls == 0 && fa.qcalls == 0);
	assert(fc.rcalls == 1 && fb.rcalls == 0 && fa.rcalls == 0);
	assert(mock_module_refs == refs); /* rollback success keeps module ref */
	/* Rolled back to all running: a second prepare must execute all three. */
	fc.qfail = 0;
	assert(ksu_lifecycle_prepare_unload(&st) == 0);
	assert(st.state == KSU_LIFECYCLE_QUIESCED);
	assert(fc.qcalls == 2 && fb.qcalls == 1 && fa.qcalls == 1);
	assert(fc.rcalls == 1 && fb.rcalls == 0 && fa.rcalls == 0);
	ksu_lifecycle_release_all();
}

static void test_mid_failure_rolls_back_in_reverse_quiesce_order(void)
{
	struct ksu_lifecycle_status st;
	setup_abc();
	fb.qfail = -EIO;
	/* C quiesces, B fails, B's own partial state resumes, then C resumes. */
	assert(ksu_lifecycle_prepare_unload(&st) == -EIO);
	assert(st.state == KSU_LIFECYCLE_QUIESCE_FAILED);
	assert(st.failed_subsystem == 1);
	assert(fc.qcalls == 1 && fb.qcalls == 1 && fa.qcalls == 0);
	assert(fb.rcalls == 1 && fc.rcalls == 1 && fa.rcalls == 0);
	/* Failed subsystem's own resume must happen before earlier quiesced. */
	assert(strcmp(event_log, "cbBC") == 0);
	/* Retry succeeds. */
	fb.qfail = 0;
	assert(ksu_lifecycle_prepare_unload(&st) == 0);
	assert(st.state == KSU_LIFECYCLE_QUIESCED);
	assert(fc.qcalls == 2 && fb.qcalls == 2 && fa.qcalls == 1);
	ksu_lifecycle_release_all();
}


static void test_last_failure_restores_dependencies_before_dependents(void)
{
	struct ksu_lifecycle_status st;
	setup_abc();
	fa.qfail = -EBUSY;
	assert(ksu_lifecycle_prepare_unload(&st) == -EBUSY);
	assert(st.state == KSU_LIFECYCLE_QUIESCE_FAILED);
	assert(st.failed_subsystem == 0);
	assert(fc.qcalls == 1 && fb.qcalls == 1 && fa.qcalls == 1);
	/* Failed A resumes first, then reverse quiesce order B, then C:
	 * dependencies are restored before their dependents. */
	assert(strcmp(event_log, "cbaABC") == 0);
	assert(fa.rcalls == 1 && fb.rcalls == 1 && fc.rcalls == 1);
	assert(seq_for_resume[0] < seq_for_resume[1]);
	assert(seq_for_resume[1] < seq_for_resume[2]);
	fa.qfail = 0;
	assert(ksu_lifecycle_prepare_unload(&st) == 0);
	assert(st.state == KSU_LIFECYCLE_QUIESCED);
	assert(fc.qcalls == 2 && fb.qcalls == 2 && fa.qcalls == 2);
	ksu_lifecycle_release_all();
}

static void test_rollback_failure_blocks_release_until_recovery(void)
{
	struct ksu_lifecycle_status st;
	struct ksu_lifecycle_status st2;
	setup_abc();
	fb.qfail = -EIO;
	fc.rfail = -ENOMEM;
	assert(ksu_lifecycle_prepare_unload(&st) == -ENOMEM);
	assert(st.state == KSU_LIFECYCLE_ROLLBACK_FAILED);
	assert(st.error == -ENOMEM);
	assert(st.failed_subsystem == 2); /* C's resume failed */
	/* Order: C quiesce, B fail, B resume, C resume (fails) */
	assert(strcmp(event_log, "cbBC") == 0);
	assert(ksu_lifecycle_is_quiesced() == 0);
	/* A second attempt safely retries only C, fails again, stays fatal. */
	assert(ksu_lifecycle_prepare_unload(&st2) == -ENOMEM);
	assert(st2.state == KSU_LIFECYCLE_ROLLBACK_FAILED);
	assert(st2.error == -ENOMEM);
	assert(fc.qcalls == 1 && fb.qcalls == 1 && fa.qcalls == 0);
	assert(fc.rcalls == 2 && fb.rcalls == 1 && fa.rcalls == 0);
	/* Release and registration remain forbidden while rollback is failed. */
	ksu_lifecycle_release_all();
	assert(fa.relcalls == 0 && fb.relcalls == 0 && fc.relcalls == 0);
	assert(ksu_lifecycle_register(&sub_a) == -EBUSY);
	assert(ksu_lifecycle_registration_failed() == true);
}

static void test_rollback_failure_recovery_is_retryable(void)
{
	struct ksu_lifecycle_status st;
	setup_abc();
	fb.qfail = -EIO;
	fc.rfail = -ENOMEM;
	assert(ksu_lifecycle_prepare_unload(&st) == -ENOMEM);
	assert(st.state == KSU_LIFECYCLE_ROLLBACK_FAILED);
	/* Clear the transient failure: explicit recovery restores C only, since
	 * A and B were already restored by the first rollback pass. */
	fc.rfail = 0;
	assert(ksu_lifecycle_retry_rollback(&st) == 0);
	assert(st.state == KSU_LIFECYCLE_QUIESCE_FAILED);
	assert(st.failed_subsystem == 1); /* original B quiesce failure */
	assert(st.error == -EIO);
	assert(fc.rcalls == 2 && fb.rcalls == 1 && fa.rcalls == 0);
	ksu_lifecycle_get_status(&st);
	assert(st.state == KSU_LIFECYCLE_QUIESCE_FAILED);
	/* Recovery does not release; a normal retry can now quiesce cleanly. */
	fb.qfail = 0;
	assert(ksu_lifecycle_prepare_unload(&st) == 0);
	ksu_lifecycle_get_status(&st);
	assert(st.state == KSU_LIFECYCLE_QUIESCED);
	ksu_lifecycle_release_all();
}

static void test_prepare_unload_retries_failed_rollback(void)
{
	struct ksu_lifecycle_status st;
	setup_abc();
	fb.qfail = -EIO;
	fc.rfail = -ENOMEM;
	assert(ksu_lifecycle_prepare_unload(&st) == -ENOMEM);
	assert(st.state == KSU_LIFECYCLE_ROLLBACK_FAILED);
	fc.rfail = 0;
	fb.qfail = 0;
	/* prepare_unload first recovers the failed rollback, then performs a
	 * fresh quiesce transaction; it must not release prematurely. */
	assert(ksu_lifecycle_prepare_unload(&st) == 0);
	ksu_lifecycle_get_status(&st);
	assert(st.state == KSU_LIFECYCLE_QUIESCED);
	assert(fa.qcalls == 1 && fb.qcalls == 2 && fc.qcalls == 2);
	ksu_lifecycle_release_all();
}

static void test_failed_subsystem_self_resume_failure_is_fatal(void)
{
	struct ksu_lifecycle_status st;
	setup_abc();
	fc.qfail = -EOPNOTSUPP;
	fc.rfail = -EBUSY;
	assert(ksu_lifecycle_prepare_unload(&st) == -EBUSY);
	assert(st.state == KSU_LIFECYCLE_ROLLBACK_FAILED);
	assert(st.failed_subsystem == 2);
	assert(fc.qcalls == 1 && fc.rcalls == 1);
	assert(fb.qcalls == 0 && fa.qcalls == 0);
	assert(fb.rcalls == 0 && fa.rcalls == 0);
	/* Rollback stopped at the first resume failure; A/B stay quiesced. */
}

static void test_init_rollback_path_and_retry(void)
{
	struct ksu_lifecycle_status st;
	int refs;
	setup_abc();
	fb.qfail = -EIO;
	refs = mock_module_refs;
	assert(ksu_lifecycle_rollback_init(&st) == -EIO);
	ksu_lifecycle_get_status(&st);
	assert(st.state == KSU_LIFECYCLE_QUIESCE_FAILED);
	assert(st.failed_subsystem == 1);
	assert(strcmp(event_log, "cbBC") == 0);
	assert(mock_module_refs == refs);
	/* init abort retry is allowed after a successful rollback. */
	fb.qfail = 0;
	assert(ksu_lifecycle_rollback_init(&st) == 0);
	ksu_lifecycle_get_status(&st);
	assert(st.state == KSU_LIFECYCLE_QUIESCED);
	ksu_lifecycle_release_all();
}

static void test_init_rollback_failure_recovers_on_retry(void)
{
	struct ksu_lifecycle_status st;
	setup_abc();
	fb.qfail = -EIO;
	fc.rfail = -ENOMEM;
	assert(ksu_lifecycle_rollback_init(&st) == -ENOMEM);
	ksu_lifecycle_get_status(&st);
	assert(st.state == KSU_LIFECYCLE_ROLLBACK_FAILED);
	assert(ksu_lifecycle_rollback_init(&st) == -ENOMEM);
	/* Once the transient resume failure clears, init rollback can retry and
	 * finish quiescing all registered subsystems. */
	fc.rfail = 0;
	fb.qfail = 0;
	assert(ksu_lifecycle_rollback_init(&st) == 0);
	ksu_lifecycle_get_status(&st);
	assert(st.state == KSU_LIFECYCLE_QUIESCED);
	ksu_lifecycle_release_all();
}

int main(void)
{
	test_register_requires_resume();
	test_success_then_release_order();
	test_failed_quiesce_self_resume_and_retry();
	test_mid_failure_rolls_back_in_reverse_quiesce_order();
	test_last_failure_restores_dependencies_before_dependents();
	test_rollback_failure_blocks_release_until_recovery();
	test_failed_subsystem_self_resume_failure_is_fatal();
	test_rollback_failure_recovery_is_retryable();
	test_prepare_unload_retries_failed_rollback();
	test_init_rollback_path_and_retry();
	test_init_rollback_failure_recovers_on_retry();
	printf("lifecycle C rollback tests: PASS (%d checks)\n", 12);
	return 0;
}
