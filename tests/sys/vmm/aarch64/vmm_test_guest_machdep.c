/*
 * Copyright (c) 2026 Hayzam Sherif <hayzam@FreeBSD.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/* Guest-side arm64 support. */

#include <sys/param.h>

#include <stddef.h>
#include <string.h>

#include "vmm_test_guest.h"

/*
 * Keep compiler-generated copies in the test image, as on amd64.  Volatile
 * stores prevent the compiler from turning these loops into libc calls.
 */
__hidden void *
memset(void *dst, int c, size_t len)
{
	volatile unsigned char *d;

	d = dst;
	while (len-- != 0)
		*d++ = c;
	return (dst);
}

__hidden void *
memcpy(void * __restrict dst, const void * __restrict src, size_t len)
{
	volatile unsigned char *d;
	const unsigned char *s;

	d = dst;
	s = src;
	while (len-- != 0)
		*d++ = *s++;
	return (dst);
}

_Static_assert(sizeof(struct trapframe) == 288 &&
    offsetof(struct trapframe, tf_sp) == 0 &&
    offsetof(struct trapframe, tf_lr) == 8 &&
    offsetof(struct trapframe, tf_elr) == 16 &&
    offsetof(struct trapframe, tf_esr) == 32 &&
    offsetof(struct trapframe, tf_x) == 48,
    "vmm_test_exception.S does not match struct trapframe");

/* 'index' is the VBAR_EL1 entry: its offset divided by 0x80. */
void
vmm_guest_trap(struct trapframe *tf, uint64_t index)
{
	uint64_t args[4];
	int vector;

	args[0] = index;
	args[1] = tf->tf_esr;
	args[2] = tf->tf_elr;
	args[3] = tf->tf_far;
	/* Only synchronous exceptions from the current EL with SPx. */
	vector = index == 4 ? (int)ESR_ELx_EXCEPTION(tf->tf_esr) : -1;
	vmm_guest_exception(tf, vector, args);
}

void
vmm_guest_ucall(struct vmm_ucall *uc)
{
	register uint64_t x0 __asm("x0") = VMM_TEST_UCALL_ID;
	register struct vmm_ucall *x1 __asm("x1") = uc;

	__asm __volatile("hvc #0" : "+r" (x0), "+r" (x1) : : "memory");
}
