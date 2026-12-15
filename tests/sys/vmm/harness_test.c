/*
 * Copyright (c) 2026 Hayzam Sherif <hayzam@FreeBSD.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Tests of the test harness itself: mostly that it fails a test case when the
 * guest or the host does something other than expected, so that a broken
 * test cannot pass.
 */

#include <sys/param.h>
#include <sys/wait.h>

#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#include "vmm_test.h"
#include "vmm_test_guest.h"

/* Never mapped: the test binary is loaded far above it. */
#define	UNMAPPED_VA	0x1000UL

#if defined(__amd64__)
#define	UNDEF_INSN	"ud2"
#define	UNDEF_VECTOR	IDT_UD
#define	SKIP_UNDEF(tf)	((tf)->tf_rip += 2)
#define	FAULT_VECTOR	IDT_PF
#elif defined(__aarch64__)
#define	UNDEF_INSN	"udf #0"
#define	UNDEF_VECTOR	EXCP_UNKNOWN
#define	SKIP_UNDEF(tf)	((tf)->tf_elr += 4)
#define	FAULT_VECTOR	EXCP_DATA_ABORT
#endif

typedef void host_fn_t(struct vmm_test_vcpu *);

static int failure_fd = -1;

/* Pass the message to the parent instead of failing the child. */
static void
send_failure(const char *msg)
{

	(void)write(failure_fd, msg, strlen(msg));
	_exit(0);
}

/*
 * In a child process, create a VM with a vCPU running 'guest', then call
 * 'host' with the vCPU, or run the guest to completion if 'host' is NULL.
 * Expect the harness to fail the test case, and check that its message
 * contains each string in the NULL-terminated array 'expected'.
 */
static void
expect_failure(vmm_test_guest_fn_t *guest, host_fn_t *host,
    const char *const *expected)
{
	struct vmm_test_vcpu *vcpu;
	char msg[512];
	size_t len;
	ssize_t n;
	pid_t pid;
	int fds[2], status;

	ATF_REQUIRE(pipe(fds) == 0);
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		(void)close(fds[0]);
		failure_fd = fds[1];
		vmm_test_fail_hook = send_failure;
		(void)vmm_test_vm_create_with_vcpu(guest, &vcpu);
		if (host != NULL)
			host(vcpu);
		else
			vmm_test_run_until_done(vcpu);
		_exit(1);
	}
	(void)close(fds[1]);
	for (len = 0; len < sizeof(msg) - 1; len += n) {
		n = read(fds[0], msg + len, sizeof(msg) - 1 - len);
		ATF_REQUIRE(n != -1);
		if (n == 0)
			break;
	}
	msg[len] = '\0';
	(void)close(fds[0]);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "the harness did not report a failure (status %#x)", status);
	for (; *expected != NULL; expected++)
		ATF_CHECK_MSG(strstr(msg, *expected) != NULL,
		    "\"%s\" not found in \"%s\"", *expected, msg);
}

static uint64_t guest_value;

static void
guest_assert_eq(void)
{

	GUEST_ASSERT_EQ(guest_value, 1);
}

/* A failed GUEST_ASSERT_EQ() fails the test case with its location. */
ATF_TC_WITHOUT_HEAD(guest_assert_eq);
ATF_TC_BODY(guest_assert_eq, tc)
{

	expect_failure(guest_assert_eq, NULL, (const char *const []){
	    "guest assertion failed at harness_test.c:",
	    ": guest_value == 1 (0 != 0x1)", NULL });
}

static void
guest_unexpected_exit(void)
{
#if defined(__amd64__)

	/* Neither vmm(4) nor the harness handles this I/O port. */
	outb(0x80, 0);
#elif defined(__aarch64__)
	/* An SMCCC call other than a ucall exits to the host. */
	register uint64_t x0 __asm("x0") = VMM_TEST_UCALL_ID + 1;

	__asm __volatile("hvc #0" : "+r" (x0) : : "memory");
#endif
}

/* An unexpected exit fails the test case with a description of the exit. */
ATF_TC_WITHOUT_HEAD(unexpected_exit);
ATF_TC_BODY(unexpected_exit, tc)
{

#if defined(__amd64__)
	expect_failure(guest_unexpected_exit, NULL, (const char *const []){
	    "expected DONE ucall, got INOUT exit",
	    ": out port 0x80, 1 bytes", NULL });
#elif defined(__aarch64__)
	expect_failure(guest_unexpected_exit, NULL, (const char *const []){
	    "expected DONE ucall, got SMCCC exit",
	    ": function 0xc600ff01", NULL });
#endif
}

static void
guest_sync_once(void)
{

	GUEST_SYNC(1);
}

/* An unexpected ucall fails the test case with the ucall's location. */
ATF_TC_WITHOUT_HEAD(unexpected_ucall);
ATF_TC_BODY(unexpected_ucall, tc)
{

	expect_failure(guest_sync_once, NULL, (const char *const []){
	    "expected DONE ucall, got SYNC ucall from harness_test.c:", NULL });
}

static void
guest_page_fault(void)
{

	*(volatile uint64_t *)UNMAPPED_VA = 1;
}

/* An unhandled exception fails the test case with its details. */
ATF_TC_WITHOUT_HEAD(exception_unhandled);
ATF_TC_BODY(exception_unhandled, tc)
{

#if defined(__amd64__)
	expect_failure(guest_page_fault, NULL, (const char *const []){
	    "unhandled guest exception #PF(0x2) at rip 0x",
	    ", address 0x1000", NULL });
#elif defined(__aarch64__)
	expect_failure(guest_page_fault, NULL, (const char *const []){
	    "unhandled guest exception data abort (EC 0x25, ESR 0x",
	    ": write, translation fault, level ", ", address 0x1000", NULL });
#endif
}

static void
guest_capture_undef(void)
{

	vmm_guest_capture_exception(UNDEF_VECTOR);
	__asm __volatile(UNDEF_INSN);
	GUEST_ASSERT_EQ(vmm_guest_captured.count, 1);
}

/*
 * The host can change a captured exception's frame, here to skip the
 * faulting instruction, and the guest returns from the exception with it.
 */
ATF_TC_WITHOUT_HEAD(capture_resume);
ATF_TC_BODY(capture_resume, tc)
{
	struct vmm_test_vcpu *vcpu;
	struct trapframe *tf;

	(void)vmm_test_vm_create_with_vcpu(guest_capture_undef, &vcpu);
	tf = vmm_test_run_expect_exception(vcpu, UNDEF_VECTOR);
	SKIP_UNDEF(tf);
	vmm_test_run_until_done(vcpu);
}

static void
guest_capture_nothing(void)
{

	vmm_guest_capture_exception(UNDEF_VECTOR);
}

static void
host_expect_fault(struct vmm_test_vcpu *vcpu)
{

	(void)vmm_test_run_expect_exception(vcpu, FAULT_VECTOR);
}

static void
host_expect_undef(struct vmm_test_vcpu *vcpu)
{

	(void)vmm_test_run_expect_exception(vcpu, UNDEF_VECTOR);
}

/* Capturing another exception, or none, fails the test case. */
ATF_TC_WITHOUT_HEAD(capture_unexpected);
ATF_TC_BODY(capture_unexpected, tc)
{

#if defined(__amd64__)
	expect_failure(guest_capture_undef, host_expect_fault,
	    (const char *const []){
	    "expected captured #PF, got captured exception #UD at rip 0x",
	    NULL });
	expect_failure(guest_capture_nothing, host_expect_undef,
	    (const char *const []){
	    "expected captured #UD, got DONE ucall from ", NULL });
#elif defined(__aarch64__)
	expect_failure(guest_capture_undef, host_expect_fault,
	    (const char *const []){ "expected captured data abort, got "
	    "captured exception undefined instruction (EC 0, ESR 0x2000000) "
	    "at pc 0x", NULL });
	expect_failure(guest_capture_nothing, host_expect_undef,
	    (const char *const []){ "expected captured undefined "
	    "instruction, got DONE ucall from ", NULL });
#endif
}

static uint64_t shared_value;
static uint8_t shared_pages[2 * PAGE_SIZE] __aligned(PAGE_SIZE);

static uint8_t
shared_byte(size_t i)
{

	return (i * 7 + (i >> 8));
}

static void
guest_shared(void)
{
	size_t i;

	GUEST_ASSERT_EQ(shared_value, 0x1234);
	for (i = 0; i < sizeof(shared_pages); i++)
		GUEST_ASSERT_EQ(shared_pages[i], shared_byte(i));
	shared_value = 0x5678;
	GUEST_SYNC(1);
}

/*
 * The host reaches the guest's copy of a global, including one that spans
 * pages, and the two copies are independent.
 */
ATF_TC_WITHOUT_HEAD(guest_var);
ATF_TC_BODY(guest_var, tc)
{
	struct vmm_test_vcpu *vcpu;
	struct vmm_test_vm *vm;
	uint8_t *pages;
	size_t i;

	vm = vmm_test_vm_create_with_vcpu(guest_shared, &vcpu);
	*VMM_TEST_GUEST_VAR(vm, shared_value) = 0x1234;
	pages = *VMM_TEST_GUEST_VAR(vm, shared_pages);
	for (i = 0; i < sizeof(shared_pages); i++)
		pages[i] = shared_byte(i);
	vmm_test_run_expect_ucall(vcpu, UCALL_SYNC, NULL);
	ATF_CHECK_EQ(*VMM_TEST_GUEST_VAR(vm, shared_value), 0x5678);
	ATF_CHECK_EQ(shared_value, 0);
	vmm_test_run_until_done(vcpu);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, guest_assert_eq);
	ATF_TP_ADD_TC(tp, unexpected_exit);
	ATF_TP_ADD_TC(tp, unexpected_ucall);
	ATF_TP_ADD_TC(tp, exception_unhandled);
	ATF_TP_ADD_TC(tp, capture_resume);
	ATF_TP_ADD_TC(tp, capture_unexpected);
	ATF_TP_ADD_TC(tp, guest_var);
	return (atf_no_error());
}
