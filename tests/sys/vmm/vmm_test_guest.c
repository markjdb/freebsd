/*
 * Copyright (c) 2026 Hayzam Sherif <hayzam@FreeBSD.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/* Machine-independent guest-side support. */

#include <sys/param.h>

#include "vmm_test_guest.h"

static bool vmm_guest_capturing[VMM_GUEST_NVECTORS];

/* The host finds this through its address in the test binary. */
struct vmm_guest_capture vmm_guest_captured;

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

void
vmm_guest_exception(struct trapframe *tf, int vector, const uint64_t *args)
{

	if (vector >= 0 && vector < VMM_GUEST_NVECTORS &&
	    vmm_guest_capturing[vector]) {
		vmm_guest_captured.frame = *tf;
		vmm_guest_captured.count++;
		GUEST_UCALL(.cmd = UCALL_CAPTURE, .args = { args[0], args[1],
		    args[2], args[3] });
		*tf = vmm_guest_captured.frame;
		return;
	}
	GUEST_UCALL(.cmd = UCALL_EXCEPTION, .args = { args[0], args[1],
	    args[2], args[3] });
	vmm_guest_halt();
}

void
vmm_guest_capture_exception(int vector)
{

	if (vector < 0 || vector >= VMM_GUEST_NVECTORS)
		GUEST_FAIL("capturing an exception vector out of range");
	vmm_guest_capturing[vector] = true;
}
