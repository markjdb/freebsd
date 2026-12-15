/*
 * Copyright (c) 2026 Hayzam Sherif <hayzam@FreeBSD.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _VMM_TEST_MACHDEP_H_
#define	_VMM_TEST_MACHDEP_H_

/*
 * Guest memory layout.  The test image is mapped at its host addresses in the
 * lower half of the address space, and all of guest-physical memory is
 * mapped with 2MB pages at VMM_TEST_DMAP_BASE in the upper half, so the two
 * never collide.  Page tables, stacks and descriptor tables are allocated
 * from guest-physical memory and accessed through the direct map.
 */
#define	VMM_TEST_DMAP_BASE	0xffff800000000000UL
#define	VMM_TEST_PHYS_TO_DMAP(pa) (VMM_TEST_DMAP_BASE + (pa))

/* I/O port used for ucalls. */
#define	VMM_TEST_UCALL_PORT	0xef00

/* The program counter. */
#define	VMM_TEST_REG_PC		VM_REG_GUEST_RIP

struct vmm_test_vm_md {
	vm_paddr_t	pml4;		/* root of the guest page tables */
	vm_paddr_t	idt;		/* interrupt descriptor table */
};

/* IDT entry points, referenced by the host-side VM setup. */
extern const char vmm_guest_trap_stubs[];	/* 16 bytes per vector */

#endif /* !_VMM_TEST_MACHDEP_H_ */
