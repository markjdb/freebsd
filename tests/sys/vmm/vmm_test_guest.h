/*
 * Copyright (c) 2026 Hayzam Sherif <hayzam@FreeBSD.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Guest-side interface of the vmm(4) test harness.  See vmm_test.h for an
 * overview, including the rules guest code must follow.
 */

#ifndef _VMM_TEST_GUEST_H_
#define	_VMM_TEST_GUEST_H_

#include "vmm_test.h"
#include "vmm_test_guest_machdep.h"

void	vmm_guest_ucall(struct vmm_ucall *);
void	vmm_guest_halt(void) __dead2;

#define	GUEST_UCALL(...)						\
	vmm_guest_ucall(&(struct vmm_ucall){ .file = __FILE__,		\
	    .line = __LINE__, __VA_ARGS__ })

/* Stop and let the host inspect state; the guest resumes on the next run. */
#define	GUEST_SYNC(stage)						\
	GUEST_UCALL(.cmd = UCALL_SYNC, .args = { (stage) })

/* Fail the test case. */
#define	GUEST_FAIL(m) do {						\
	GUEST_UCALL(.cmd = UCALL_ABORT, .msg = (m));			\
	vmm_guest_halt();						\
} while (0)

#define	GUEST_ASSERT_EQ(a, b) do {					\
	uint64_t _ga = (a), _gb = (b);					\
									\
	if (_ga != _gb) {						\
		GUEST_UCALL(.cmd = UCALL_ABORT, .msg = #a " == " #b,	\
		    .args = { _ga, _gb, 1 });				\
		vmm_guest_halt();					\
	}								\
} while (0)

/*
 * Capture exceptions with the given vector, numbered as described in
 * vmm_test_guest_machdep.h: record the frame in vmm_guest_captured, stop
 * with a CAPTURE ucall, and when the host runs the vCPU again, return with
 * the recorded frame, which the host may have changed, for example to resume
 * after the faulting instruction.  The registers and the program counter are
 * restored from the frame, except the stack pointer on arm64.  See
 * vmm_test_run_expect_exception().
 */
struct vmm_guest_capture {
	struct trapframe frame;
	uint64_t	count;		/* exceptions captured so far */
};

extern struct vmm_guest_capture vmm_guest_captured;

void	vmm_guest_capture_exception(int);

/*
 * Called by the machine-dependent trap code with the exception's vector, or
 * -1 if it cannot be captured, and its UCALL_EXCEPTION arguments: capture
 * the exception and return, or report it and stop.
 */
void	vmm_guest_exception(struct trapframe *, int, const uint64_t *);

#endif /* !_VMM_TEST_GUEST_H_ */
