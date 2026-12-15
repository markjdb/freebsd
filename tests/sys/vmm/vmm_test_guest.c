/*
 * Copyright (c) 2026 Hayzam Sherif <hayzam@FreeBSD.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/* Machine-independent guest-side support. */

#include <sys/param.h>

#include "vmm_test_guest.h"

/*
 * Entry point of the vCPU, called by the machine-dependent startup code with
 * the test's guest function.
 */
void
vmm_guest_start(vmm_test_guest_fn_t *fn)
{

	fn();
	GUEST_UCALL(.cmd = UCALL_DONE);
	vmm_guest_halt();
}

/* Stop for good: running the vCPU again fails the test case. */
void
vmm_guest_halt(void)
{

	for (;;)
		GUEST_UCALL(.cmd = UCALL_ABORT,
		    .msg = "the vCPU was run again after the guest stopped");
}
