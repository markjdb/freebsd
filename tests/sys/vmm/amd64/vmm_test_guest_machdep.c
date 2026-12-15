/*
 * Copyright (c) 2026 Hayzam Sherif <hayzam@FreeBSD.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/* Guest-side amd64 support. */

#include <sys/param.h>

#include <stddef.h>
#include <string.h>

#include "vmm_test_guest.h"

/*
 * The compiler may implement structure initialization and copies with calls
 * to memset() and memcpy(), which guest code cannot make into libc.  Define
 * them in the test binary instead.  They are hidden so that shared libraries
 * keep using libc's versions; code in the test binary, host or guest, uses
 * these.
 */
__hidden void *
memset(void *dst, int c, size_t len)
{
	void *p;

	p = dst;
	__asm __volatile("rep stosb"
	    : "+D" (p), "+c" (len) : "a" (c) : "memory");
	return (dst);
}

__hidden void *
memcpy(void * __restrict dst, const void * __restrict src, size_t len)
{
	void *p;

	p = dst;
	__asm __volatile("rep movsb"
	    : "+D" (p), "+S" (src), "+c" (len) : : "memory");
	return (dst);
}

_Static_assert(sizeof(struct trapframe) == 192 &&
    offsetof(struct trapframe, tf_trapno) == 120 &&
    offsetof(struct trapframe, tf_addr) == 128 &&
    offsetof(struct trapframe, tf_err) == 144 &&
    offsetof(struct trapframe, tf_rip) == 152,
    "vmm_test_exception.S does not match struct trapframe");

void
vmm_guest_trap(struct trapframe *tf)
{
	uint64_t args[4];

	if (tf->tf_trapno == IDT_PF)
		tf->tf_addr = rcr2();
	args[0] = tf->tf_trapno;
	args[1] = tf->tf_err;
	args[2] = tf->tf_rip;
	args[3] = tf->tf_addr;
	vmm_guest_exception(tf, tf->tf_trapno, args);
}

/* A ucall is a 4-byte OUT to the ucall port with %rdi pointing at it. */
void
vmm_guest_ucall(struct vmm_ucall *uc)
{

	__asm __volatile("outl %%eax, %%dx"
	    : : "a" (0), "d" (VMM_TEST_UCALL_PORT), "D" (uc) : "memory");
}
