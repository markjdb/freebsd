/*
 * Copyright (c) 2026 Hayzam Sherif <hayzam@FreeBSD.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Tests of the host interfaces for guest memory: creating and querying memory
 * segments; mapping, remapping and unmapping them in the guest-physical
 * address space; the limit on the number of mappings; setting up a VM's
 * system memory, alone or over memory that already exists; and the host's
 * views of guest memory.
 */

#include <sys/param.h>
#include <sys/domainset.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/user.h>

#include <machine/vmm.h>
#include <machine/vmm_dev.h>

#include <dev/vmm/vmm_mem.h>

#include <errno.h>
#include <fcntl.h>
#include <libutil.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <vmmapi.h>

#include <atf-c.h>

#include "vmm_test.h"

/* Above the harness's own guest memory on both architectures. */
#define	TEST_GPA	(8UL << 30)

#define	PAGES(n)	((size_t)(n) * PAGE_SIZE)
#define	PROT_RW		(PROT_READ | PROT_WRITE)
#define	PROT_RWX	(PROT_READ | PROT_WRITE | PROT_EXEC)

/* Segments beside the harness's system memory segment, VM_SYSMEM. */
#define	SEG_A		(VM_SYSMEM + 1)
#define	SEG_B		(VM_SYSMEM + 2)
#define	SEG_DEV		VM_BOOTROM
#define	DEV_NAME	"vmm-test-dev"
/* A segment name of VM_MAX_SUFFIXLEN characters. */
#define	LONG_NAME	"vmm-test-device"

struct mapping {
	vm_paddr_t	gpa;
	int		segid;
	vm_ooffset_t	segoff;
	size_t		len;
	int		prot;
	int		flags;
};

/* A VM and the mappings it should have, in guest-physical order. */
struct fixture {
	struct vmm_test_vm *vm;
	struct mapping	maps[VM_MAX_MEMMAPS];
	u_int		nmaps;
};

static const char *
error_name(int error)
{

	return (error == 0 ? "success" : strerror(error));
}

static void
describe(char *buf, size_t size, const struct mapping *m)
{

	if (m == NULL)
		(void)snprintf(buf, size, "none");
	else
		(void)snprintf(buf, size,
		    "%#jx+%#zx (segment %d+%#jx, prot %#x, flags %#x)",
		    (uintmax_t)m->gpa, m->len, m->segid, (uintmax_t)m->segoff,
		    m->prot, m->flags);
}

/* Fill 'maps' with the VM's mappings and return how many there are. */
static u_int
get_mappings(struct vmctx *ctx, struct mapping *maps)
{
	struct mapping m;
	u_int n;

	m.gpa = 0;
	for (n = 0; vm_mmap_getnext(ctx, &m.gpa, &m.segid, &m.segoff,
	    &m.len, &m.prot, &m.flags) == 0; n++) {
		ATF_REQUIRE_MSG(n < VM_MAX_MEMMAPS,
		    "more than VM_MAX_MEMMAPS (%d) mappings", VM_MAX_MEMMAPS);
		maps[n] = m;
		m.gpa += m.len;
	}
	ATF_REQUIRE_MSG(errno == ENOENT,
	    "listing mappings after %#jx: %s, expected %s", (uintmax_t)m.gpa,
	    strerror(errno), strerror(ENOENT));
	return (n);
}

static bool
same_mapping(const struct mapping *a, const struct mapping *b)
{

	return (a->gpa == b->gpa && a->segid == b->segid &&
	    a->segoff == b->segoff && a->len == b->len && a->prot == b->prot &&
	    a->flags == b->flags);
}

/*
 * Report the first difference between the VM's mappings and the 'n'
 * mappings in 'want', and return whether there was none.
 */
static bool
compare_mappings(struct vmctx *ctx, const struct mapping *want, u_int n,
    const char *when)
{
	struct mapping maps[VM_MAX_MEMMAPS];
	char gotbuf[128], wantbuf[128];
	u_int i, ngot;

	ngot = get_mappings(ctx, maps);
	for (i = 0; i < MAX(ngot, n); i++) {
		if (i < ngot && i < n && same_mapping(&maps[i], &want[i]))
			continue;
		describe(gotbuf, sizeof(gotbuf), i < ngot ? &maps[i] : NULL);
		describe(wantbuf, sizeof(wantbuf), i < n ? &want[i] : NULL);
		atf_tc_fail_nonfatal("after %s: mapping %u is %s, expected %s",
		    when, i, gotbuf, wantbuf);
		return (false);
	}
	return (true);
}

/* Fail unless the VM has exactly the expected mappings. */
static void
check_mappings(struct fixture *f, const char *when)
{

	if (!compare_mappings(f->vm->ctx, f->maps, f->nmaps, when))
		atf_tc_fail("the mappings changed unexpectedly");
}

static void
fixture_init(struct fixture *f)
{
	const struct mapping *last;

	f->vm = vmm_test_vm_create();
	f->nmaps = get_mappings(f->vm->ctx, f->maps);
	ATF_REQUIRE_MSG(f->nmaps > 0, "the harness's memory is not mapped");
	last = &f->maps[f->nmaps - 1];
	ATF_REQUIRE(last->gpa + last->len <= TEST_GPA);
}

static void
expect_map(struct fixture *f, vm_paddr_t gpa, int segid, vm_ooffset_t segoff,
    size_t len, int prot)
{
	u_int i;

	ATF_REQUIRE(f->nmaps < VM_MAX_MEMMAPS);
	for (i = f->nmaps; i > 0 && f->maps[i - 1].gpa > gpa; i--)
		f->maps[i] = f->maps[i - 1];
	f->maps[i] = (struct mapping){ .gpa = gpa, .segid = segid,
	    .segoff = segoff, .len = len, .prot = prot, .flags = 0 };
	f->nmaps++;
}

static void
expect_unmap(struct fixture *f, vm_paddr_t gpa)
{
	u_int i;

	for (i = 0; i < f->nmaps && f->maps[i].gpa != gpa; i++)
		;
	ATF_REQUIRE(i < f->nmaps);
	for (f->nmaps--; i < f->nmaps; i++)
		f->maps[i] = f->maps[i + 1];
}

static void
map_ok(struct fixture *f, vm_paddr_t gpa, int segid, vm_ooffset_t segoff,
    size_t len, int prot)
{

	ATF_REQUIRE_MSG(vm_mmap_memseg(f->vm->ctx, gpa, segid, segoff, len,
	    prot) == 0,
	    "mapping segment %d+%#jx at %#jx+%#zx with prot %#x: %s",
	    segid, (uintmax_t)segoff, (uintmax_t)gpa, len, prot,
	    strerror(errno));
	expect_map(f, gpa, segid, segoff, len, prot);
	check_mappings(f, "mapping");
}

/*
 * A mapping request that must fail, with 'error' if it is not 0, and leave
 * the mappings unchanged.
 */
static void
map_fails(struct fixture *f, int error, const char *what, vm_paddr_t gpa,
    int segid, vm_ooffset_t segoff, size_t len, int prot)
{
	int ret;

	ret = vm_mmap_memseg(f->vm->ctx, gpa, segid, segoff, len, prot) == 0 ?
	    0 : errno;
	ATF_CHECK_MSG(ret != 0 && (error == 0 || ret == error),
	    "mapping %s (segment %d+%#jx at %#jx+%#zx with prot %#x): %s, "
	    "expected %s", what, segid, (uintmax_t)segoff, (uintmax_t)gpa,
	    len, prot, error_name(ret),
	    error == 0 ? "failure" : strerror(error));
	check_mappings(f, what);
}

static void
unmap_ok(struct fixture *f, vm_paddr_t gpa, size_t len)
{

	ATF_REQUIRE_MSG(vm_munmap_memseg(f->vm->ctx, gpa, len) == 0,
	    "unmapping %#jx+%#zx: %s", (uintmax_t)gpa, len, strerror(errno));
	expect_unmap(f, gpa);
	check_mappings(f, "unmapping");
}

static void
unmap_fails(struct fixture *f, const char *what, vm_paddr_t gpa, size_t len)
{
	int ret;

	ret = vm_munmap_memseg(f->vm->ctx, gpa, len) == 0 ? 0 : errno;
	ATF_CHECK_MSG(ret != 0, "unmapping %s (%#jx+%#zx) succeeded", what,
	    (uintmax_t)gpa, len);
	check_mappings(f, what);
}

/*
 * Allocate a segment with VM_ALLOC_MEMSEG: libvmmapi creates system memory
 * only through vm_setup_memory().  A named segment is device memory.
 * Returns 0 or an error number.
 */
static int
alloc_memseg(struct vmm_test_vm *vm, int segid, size_t len, const char *name)
{
	struct vm_memseg seg;

	memset(&seg, 0, sizeof(seg));
	seg.segid = segid;
	seg.len = len;
	seg.ds_policy = DOMAINSET_POLICY_INVALID;
	if (name != NULL)
		(void)strlcpy(seg.name, name, sizeof(seg.name));
	return (ioctl(vm_get_device_fd(vm->ctx), VM_ALLOC_MEMSEG, &seg) == 0 ?
	    0 : errno);
}

static void
alloc_sysmem(struct vmm_test_vm *vm, int segid, size_t len)
{
	int error;

	error = alloc_memseg(vm, segid, len, NULL);
	ATF_REQUIRE_MSG(error == 0, "allocating segment %d: %s", segid,
	    strerror(error));
}

static void *
alloc_devmem(struct vmm_test_vm *vm, int segid, const char *name, size_t len)
{
	void *p;

	p = vm_create_devmem(vm->ctx, segid, name, len);
	ATF_REQUIRE_MSG(p != MAP_FAILED, "creating device memory %s: %s", name,
	    strerror(errno));
	return (p);
}

static void
alloc_fails(struct vmm_test_vm *vm, int error, const char *what, int segid,
    size_t len, const char *name)
{
	int ret;

	ret = alloc_memseg(vm, segid, len, name);
	ATF_CHECK_MSG(ret != 0 && (error == 0 || ret == error),
	    "allocating %s (segment %d, length %#zx): %s, expected %s", what,
	    segid, len, error_name(ret),
	    error == 0 ? "failure" : strerror(error));
}

static void
check_segment(struct vmctx *ctx, int segid, size_t len, const char *name)
{
	char buf[VM_MAX_SUFFIXLEN + 1];
	size_t seglen;

	ATF_REQUIRE_MSG(vm_get_memseg(ctx, segid, &seglen, buf,
	    sizeof(buf)) == 0, "querying segment %d: %s", segid,
	    strerror(errno));
	ATF_CHECK_MSG(seglen == len,
	    "segment %d has length %#zx, expected %#zx", segid, seglen, len);
	ATF_CHECK_MSG(strcmp(buf, name) == 0,
	    "segment %d is named \"%s\", expected \"%s\"", segid, buf, name);
}

static uint8_t
pattern(size_t i)
{

	return (i * 13 + (i >> 9) + 1);
}

static void
fill(volatile uint8_t *p, size_t len, size_t seed)
{
	size_t i;

	for (i = 0; i < len; i++)
		p[i] = pattern(seed + i);
}

/* Fail unless 'p' holds the pattern fill() wrote with 'seed'. */
static void
check_fill(const volatile uint8_t *p, size_t len, size_t seed,
    const char *what)
{
	size_t i;

	for (i = 0; i < len; i++)
		ATF_REQUIRE_MSG(p[i] == pattern(seed + i),
		    "%s: byte %#zx is %#x, expected %#x", what, i, p[i],
		    pattern(seed + i));
}

/* Map guest memory through the VM's device, as bhyve(8) maps system memory. */
static void *
host_map(struct vmm_test_vm *vm, vm_paddr_t gpa, size_t len, int prot)
{

	return (mmap(NULL, len, prot, MAP_SHARED, vm_get_device_fd(vm->ctx),
	    gpa));
}

#define	MB(n)		((size_t)(n) << 20)

/*
 * A VM without memory, as bhyveload(8) or bhyve(8) first opens it.  The VM
 * is destroyed when 'ctx' is closed or the test case exits.
 */
static struct vmctx *
bare_vm(char *name, size_t namesize)
{
	static u_int seq;
	struct vmctx *ctx;

	(void)snprintf(name, namesize, "mem-seg-test-%d-%u", (int)getpid(),
	    seq++);
	ctx = vm_openf(name,
	    VMMAPI_OPEN_CREATE | VMMAPI_OPEN_CREATE_DESTROY_ON_CLOSE);
	ATF_REQUIRE_MSG(ctx != NULL, "creating VM %s: %s", name,
	    strerror(errno));
	return (ctx);
}

/* Open another context for a VM, as bhyve(8) does after bhyveload(8). */
static struct vmctx *
reopen_vm(const char *name)
{
	struct vmctx *ctx;

	ctx = vm_open(name);
	ATF_REQUIRE_MSG(ctx != NULL, "opening VM %s: %s", name,
	    strerror(errno));
	return (ctx);
}

/*
 * Set up system memory with one domain of each of the given sizes and the
 * default domain policy.  Returns 0 or an error number.
 */
static int
setup_memory(struct vmctx *ctx, const size_t *sizes, int ndoms)
{
	struct vm_mem_domain doms[VM_MAXMEMDOM];
	int i;

	ATF_REQUIRE(ndoms > 0 && ndoms <= VM_MAXMEMDOM);
	memset(doms, 0, sizeof(doms));
	for (i = 0; i < ndoms; i++) {
		doms[i].size = sizes[i];
		doms[i].ds_policy = DOMAINSET_POLICY_INVALID;
	}
	return (vm_setup_memory_domains(ctx, VM_MMAP_ALL, doms, ndoms) == 0 ?
	    0 : errno);
}

/*
 * Fill 'maps' with the mappings that setting up memory with domains of the
 * given sizes should create, and return how many there are.  Each domain's
 * segment follows the previous one in guest-physical memory, skipping the
 * range between the low memory limit and the high memory base, and a domain
 * that crosses the limit is split across that range.
 */
static u_int
expected_layout(struct vmctx *ctx, const size_t *sizes, int ndoms, int flags,
    struct mapping *maps)
{
	vm_paddr_t gpa, hbase, limit;
	size_t low;
	u_int n;
	int i;

	limit = vm_get_lowmem_limit(ctx);
	hbase = vm_get_highmem_base(ctx);
	gpa = limit > 0 ? 0 : hbase;
	n = 0;
	for (i = 0; i < ndoms; i++) {
		if (gpa >= limit && gpa < hbase)
			gpa = hbase;
		low = gpa < limit ? MIN(sizes[i], limit - gpa) : 0;
		if (low > 0) {
			maps[n++] = (struct mapping){ .gpa = gpa,
			    .segid = VM_SYSMEM + i, .segoff = 0, .len = low,
			    .prot = PROT_RWX, .flags = flags };
			gpa += low;
		}
		if (low < sizes[i]) {
			if (low > 0)
				gpa = hbase;
			maps[n++] = (struct mapping){ .gpa = gpa,
			    .segid = VM_SYSMEM + i, .segoff = low,
			    .len = sizes[i] - low, .prot = PROT_RWX,
			    .flags = flags };
			gpa += sizes[i] - low;
		}
	}
	return (n);
}

/*
 * Fail unless the host's view of guest memory, [start, end), has a guard
 * region on each side, as vm_setup_memory_domains() reserves.
 */
static void
check_guards(const char *start, const char *end, const char *what)
{
	struct kinfo_vmentry *map;
	bool below, above;
	int i, n;

	map = kinfo_getvmmap(getpid(), &n);
	ATF_REQUIRE_MSG(map != NULL, "kinfo_getvmmap: %s", strerror(errno));
	below = above = false;
	for (i = 0; i < n; i++) {
		if (map[i].kve_type != KVME_TYPE_GUARD)
			continue;
		if (map[i].kve_end == (uintptr_t)start)
			below = true;
		if (map[i].kve_start == (uintptr_t)end)
			above = true;
	}
	free(map);
	ATF_CHECK_MSG(below, "%s: no guard region below the host's view of "
	    "guest memory, which starts at %p", what, start);
	ATF_CHECK_MSG(above, "%s: no guard region above the host's view of "
	    "guest memory, which ends at %p", what, end);
}

/* The host address of the first byte of guest memory set up through 'ctx'. */
static char *
host_view_start(struct vmctx *ctx)
{
	char *base;
	size_t high, low;

	ATF_REQUIRE(vm_get_guestmem_from_ctx(ctx, &base, &low, &high) == 0);
	return (base + (low > 0 ? 0 : vm_get_highmem_base(ctx)));
}

/*
 * Check the host's view of the guest memory set up through 'ctx': each
 * region converts to host addresses with vm_map_gpa() and back with
 * vm_rev_map_gpa(), guest addresses just outside it do not convert, and
 * guard regions surround the whole.
 */
static void
check_host_view(struct vmctx *ctx, const char *what)
{
	vm_paddr_t end, gpa[2], rev;
	size_t high, len[2], low;
	char *base;
	int i, nr;

	ATF_REQUIRE(vm_get_guestmem_from_ctx(ctx, &base, &low, &high) == 0);
	nr = 0;
	if (low > 0) {
		gpa[nr] = 0;
		len[nr++] = low;
	}
	if (high > 0) {
		gpa[nr] = vm_get_highmem_base(ctx);
		len[nr++] = high;
	}
	ATF_REQUIRE_MSG(nr > 0, "%s: no guest memory", what);
	for (i = 0; i < nr; i++) {
		end = gpa[i] + len[i];
		ATF_CHECK_MSG(vm_map_gpa(ctx, gpa[i], len[i]) == base + gpa[i],
		    "%s: vm_map_gpa() of %#jx+%#zx", what, (uintmax_t)gpa[i],
		    len[i]);
		ATF_CHECK_MSG(vm_map_gpa(ctx, end - 1, 1) == base + end - 1,
		    "%s: vm_map_gpa() of the last byte, %#jx", what,
		    (uintmax_t)(end - 1));
		ATF_CHECK_MSG(vm_map_gpa(ctx, end - 1, 2) == NULL,
		    "%s: vm_map_gpa() of two bytes from %#jx returned memory",
		    what, (uintmax_t)(end - 1));
		ATF_CHECK_MSG(vm_map_gpa(ctx, end, 1) == NULL,
		    "%s: vm_map_gpa() of %#jx, past guest memory, returned "
		    "memory", what, (uintmax_t)end);
		if (gpa[i] > 0)
			ATF_CHECK_MSG(vm_map_gpa(ctx, gpa[i] - 1, 1) == NULL,
			    "%s: vm_map_gpa() of %#jx, before guest memory, "
			    "returned memory", what, (uintmax_t)(gpa[i] - 1));
		rev = vm_rev_map_gpa(ctx, base + gpa[i]);
		ATF_CHECK_MSG(rev == gpa[i],
		    "%s: vm_rev_map_gpa() of the view of %#jx returned %#jx",
		    what, (uintmax_t)gpa[i], (uintmax_t)rev);
		rev = vm_rev_map_gpa(ctx, base + end - 1);
		ATF_CHECK_MSG(rev == end - 1,
		    "%s: vm_rev_map_gpa() of the view of %#jx returned %#jx",
		    what, (uintmax_t)(end - 1), (uintmax_t)rev);
	}
	check_guards(base + gpa[0], base + gpa[nr - 1] + len[nr - 1], what);
}

/* Fail unless two contexts for one VM see the same guest memory. */
static void
check_shared(struct vmctx *a, struct vmctx *b, const char *what)
{
	volatile uint8_t *pa, *pb;

	pa = (volatile uint8_t *)host_view_start(a);
	pb = (volatile uint8_t *)host_view_start(b);
	*pa = 0x5a;
	ATF_CHECK_MSG(*pb == 0x5a,
	    "%s: a write through one context is not seen through the other",
	    what);
	*pb = 0xa5;
	ATF_CHECK_MSG(*pa == 0xa5,
	    "%s: a write through the other context is not seen through the "
	    "first", what);
}

/*
 * Segments report their length and, for device memory, their name.  Unused
 * segment identifiers report a length of zero.
 */
ATF_TC_WITHOUT_HEAD(segment_query);
ATF_TC_BODY(segment_query, tc)
{
	struct vmm_test_vm *vm;
	int segid;

	vm = vmm_test_vm_create();
	check_segment(vm->ctx, VM_SYSMEM, VMM_TEST_MEMSIZE, "");
	for (segid = VM_SYSMEM + 1; segid < VM_MAX_MEMSEGS; segid++)
		check_segment(vm->ctx, segid, 0, "");

	alloc_sysmem(vm, SEG_A, PAGES(2));
	(void)alloc_devmem(vm, SEG_DEV, LONG_NAME, PAGES(3));
	check_segment(vm->ctx, SEG_A, PAGES(2), "");
	check_segment(vm->ctx, SEG_DEV, PAGES(3), LONG_NAME);
	check_segment(vm->ctx, SEG_B, 0, "");
}

/*
 * Segment allocation and queries refuse identifiers outside the segment
 * table, empty or partial-page lengths and over-long names, and allocation
 * does not change a segment that already exists.
 */
ATF_TC_WITHOUT_HEAD(segment_args);
ATF_TC_BODY(segment_args, tc)
{
	struct vmm_test_vm *vm;
	size_t len;
	char name[VM_MAX_SUFFIXLEN + 1];

	vm = vmm_test_vm_create();
	alloc_fails(vm, 0, "a negative identifier", -1, PAGES(1), NULL);
	alloc_fails(vm, 0, "an identifier past the last", VM_MAX_MEMSEGS,
	    PAGES(1), NULL);
	alloc_fails(vm, 0, "an empty segment", SEG_A, 0, NULL);
	alloc_fails(vm, 0, "a partial page", SEG_A, PAGE_SIZE + 1, NULL);
	check_segment(vm->ctx, SEG_A, 0, "");

	alloc_sysmem(vm, SEG_A, PAGES(2));
	alloc_fails(vm, 0, "the same segment again", SEG_A, PAGES(2),
	    NULL);
	alloc_fails(vm, 0, "a longer segment over it", SEG_A, PAGES(3),
	    NULL);
	alloc_fails(vm, 0, "device memory over it", SEG_A, PAGES(2),
	    DEV_NAME);
	check_segment(vm->ctx, SEG_A, PAGES(2), "");

	ATF_CHECK_MSG(vm_create_devmem(vm->ctx, SEG_B, LONG_NAME "x",
	    PAGES(1)) == MAP_FAILED,
	    "a device memory name longer than %d characters was accepted",
	    VM_MAX_SUFFIXLEN);
	check_segment(vm->ctx, SEG_B, 0, "");

	ATF_CHECK_MSG(vm_get_memseg(vm->ctx, -1, &len, name,
	    sizeof(name)) == -1, "querying a negative segment identifier "
	    "succeeded");
	ATF_CHECK_MSG(vm_get_memseg(vm->ctx, VM_MAX_MEMSEGS, &len, name,
	    sizeof(name)) == -1, "querying a segment identifier past the last "
	    "succeeded");
}

/*
 * Mappings are listed in guest-physical order with the segment, offset,
 * length and protection they were created with.  A query finds the first
 * mapping that starts at or above the given address.
 */
ATF_TC_WITHOUT_HEAD(map_query);
ATF_TC_BODY(map_query, tc)
{
	struct fixture f;
	struct mapping m;

	fixture_init(&f);
	alloc_sysmem(f.vm, SEG_A, PAGES(4));
	(void)alloc_devmem(f.vm, SEG_DEV, DEV_NAME, PAGES(2));
	map_ok(&f, TEST_GPA + PAGES(16), SEG_A, 0, PAGES(1), PROT_RW);
	map_ok(&f, TEST_GPA, SEG_A, PAGES(2), PAGES(2), PROT_READ);
	map_ok(&f, TEST_GPA + PAGES(32), SEG_DEV, 0, PAGES(2), PROT_RWX);

	m.gpa = TEST_GPA + PAGES(1);
	ATF_REQUIRE_MSG(vm_mmap_getnext(f.vm->ctx, &m.gpa, &m.segid, &m.segoff,
	    &m.len, &m.prot, &m.flags) == 0,
	    "querying from inside a mapping: %s", strerror(errno));
	ATF_CHECK_MSG(same_mapping(&m, &f.maps[f.nmaps - 2]),
	    "a query from %#jx found %#jx, expected %#jx",
	    (uintmax_t)(TEST_GPA + PAGES(1)), (uintmax_t)m.gpa,
	    (uintmax_t)f.maps[f.nmaps - 2].gpa);

	m.gpa = TEST_GPA + PAGES(33);
	ATF_CHECK_MSG(vm_mmap_getnext(f.vm->ctx, &m.gpa, &m.segid, &m.segoff,
	    &m.len, &m.prot, &m.flags) == -1 && errno == ENOENT,
	    "a query past the last mapping did not fail with %s",
	    strerror(ENOENT));
}

/*
 * Mapping requests outside the segment table, the segment or the address
 * space, or not in whole pages, fail and change nothing.
 */
ATF_TC_WITHOUT_HEAD(map_args);
ATF_TC_BODY(map_args, tc)
{
	struct fixture f;

	fixture_init(&f);
	alloc_sysmem(f.vm, SEG_A, PAGES(4));

	map_fails(&f, 0, "a negative segment", TEST_GPA, -1, 0, PAGES(1),
	    PROT_RW);
	map_fails(&f, 0, "a segment past the last", TEST_GPA,
	    VM_MAX_MEMSEGS, 0, PAGES(1), PROT_RW);
	map_fails(&f, 0, "an unallocated segment", TEST_GPA, SEG_B, 0,
	    PAGES(1), PROT_RW);
	map_fails(&f, 0, "at an unaligned address", TEST_GPA + 1, SEG_A,
	    0, PAGES(1), PROT_RW);
	map_fails(&f, 0, "from an unaligned offset", TEST_GPA, SEG_A, 1,
	    PAGES(1), PROT_RW);
	map_fails(&f, 0, "a partial page", TEST_GPA, SEG_A, 0,
	    PAGE_SIZE + 1, PROT_RW);
	map_fails(&f, 0, "nothing", TEST_GPA, SEG_A, 0, 0, PROT_RW);
	map_fails(&f, 0, "past the end of the segment", TEST_GPA, SEG_A,
	    PAGES(2), PAGES(3), PROT_RW);
	map_fails(&f, 0, "an offset past the end of the segment",
	    TEST_GPA, SEG_A, PAGES(4), PAGES(1), PROT_RW);
	map_fails(&f, 0, "across the top of the address space",
	    -PAGES(1), SEG_A, 0, PAGES(2), PROT_RW);
	map_fails(&f, 0, "with a wrapping offset", TEST_GPA, SEG_A,
	    -PAGES(1), PAGES(2), PROT_RW);
}

/*
 * Repeating a mapping exactly succeeds without change.  A request at the
 * address of an existing mapping that differs from it in any way fails with
 * EEXIST, and a request that overlaps one fails, without changing it.
 */
ATF_TC_WITHOUT_HEAD(map_existing);
ATF_TC_BODY(map_existing, tc)
{
	struct fixture f;

	fixture_init(&f);
	alloc_sysmem(f.vm, SEG_A, PAGES(4));
	alloc_sysmem(f.vm, SEG_B, PAGES(4));
	map_ok(&f, TEST_GPA, SEG_A, 0, PAGES(2), PROT_RW);

	ATF_CHECK_MSG(vm_mmap_memseg(f.vm->ctx, TEST_GPA, SEG_A, 0, PAGES(2),
	    PROT_RW) == 0, "repeating a mapping: %s", strerror(errno));
	check_mappings(&f, "repeating a mapping");

	map_fails(&f, EEXIST, "another segment over it", TEST_GPA, SEG_B, 0,
	    PAGES(2), PROT_RW);
	map_fails(&f, EEXIST, "another offset over it", TEST_GPA, SEG_A,
	    PAGES(1), PAGES(2), PROT_RW);
	map_fails(&f, EEXIST, "another protection over it", TEST_GPA, SEG_A, 0,
	    PAGES(2), PROT_READ);
	map_fails(&f, EEXIST, "a shorter range over it", TEST_GPA, SEG_A, 0,
	    PAGES(1), PROT_RW);
	map_fails(&f, EEXIST, "a longer range over it", TEST_GPA, SEG_A, 0,
	    PAGES(3), PROT_RW);
	map_fails(&f, 0, "over its end", TEST_GPA + PAGES(1), SEG_A, 0,
	    PAGES(2), PROT_RW);
	map_fails(&f, 0, "over its start", TEST_GPA - PAGES(1), SEG_A, 0,
	    PAGES(2), PROT_RW);
}

/*
 * Unmapping removes exactly the mapping named by its address and length,
 * leaving adjacent mappings intact.  Any other range fails and changes
 * nothing.
 */
ATF_TC_WITHOUT_HEAD(unmap);
ATF_TC_BODY(unmap, tc)
{
	struct fixture f;

	fixture_init(&f);
	alloc_sysmem(f.vm, SEG_A, PAGES(4));
	map_ok(&f, TEST_GPA, SEG_A, 0, PAGES(1), PROT_RW);
	map_ok(&f, TEST_GPA + PAGES(1), SEG_A, PAGES(1), PAGES(1), PROT_RW);
	map_ok(&f, TEST_GPA + PAGES(2), SEG_A, PAGES(2), PAGES(2), PROT_RW);

	unmap_fails(&f, "two mappings at once", TEST_GPA, PAGES(2));
	unmap_fails(&f, "the start of a mapping", TEST_GPA + PAGES(2),
	    PAGES(1));
	unmap_fails(&f, "the end of a mapping", TEST_GPA + PAGES(3), PAGES(1));
	unmap_fails(&f, "more than a mapping", TEST_GPA + PAGES(2), PAGES(3));
	unmap_fails(&f, "unmapped memory", TEST_GPA + PAGES(8), PAGES(1));

	unmap_ok(&f, TEST_GPA + PAGES(1), PAGES(1));
	unmap_fails(&f, "a removed mapping", TEST_GPA + PAGES(1), PAGES(1));
	map_ok(&f, TEST_GPA + PAGES(1), SEG_A, PAGES(1), PAGES(1), PROT_READ);
}

/*
 * A VM has room for VM_MAX_MEMMAPS mappings.  A request beyond that fails
 * and changes nothing, and unmapping makes room again.
 */
ATF_TC_WITHOUT_HEAD(map_slots);
ATF_TC_BODY(map_slots, tc)
{
	struct fixture f;
	vm_paddr_t gpa;
	u_int i, nfree;
	int ret;

	fixture_init(&f);
	alloc_sysmem(f.vm, SEG_A, PAGES(1));
	nfree = VM_MAX_MEMMAPS - f.nmaps;
	for (i = 0; i < nfree; i++)
		map_ok(&f, TEST_GPA + PAGES(2 * i), SEG_A, 0, PAGES(1),
		    PROT_RW);

	gpa = TEST_GPA + PAGES(2 * nfree);
	ret = vm_mmap_memseg(f.vm->ctx, gpa, SEG_A, 0, PAGES(1), PROT_RW) ==
	    0 ? 0 : errno;
	ATF_CHECK_MSG(ret != 0,
	    "mapping beyond VM_MAX_MEMMAPS (%d) mappings succeeded",
	    VM_MAX_MEMMAPS);
	check_mappings(&f, "exceeding VM_MAX_MEMMAPS");

	unmap_ok(&f, TEST_GPA, PAGES(1));
	map_ok(&f, gpa, SEG_A, 0, PAGES(1), PROT_RW);
}

/*
 * The host maps system memory through the VM's device at its guest-physical
 * address.  Views of the same segment offset share contents, whether through
 * one guest mapping or two.  Ranges outside a single system memory mapping
 * are refused.
 */
ATF_TC_WITHOUT_HEAD(host_sysmem);
ATF_TC_BODY(host_sysmem, tc)
{
	struct fixture f;
	uint8_t *whole, *alias, *page;
	const vm_paddr_t alias_gpa = TEST_GPA + PAGES(8);

	fixture_init(&f);
	alloc_sysmem(f.vm, SEG_A, PAGES(2));
	(void)alloc_devmem(f.vm, SEG_DEV, DEV_NAME, PAGES(1));
	map_ok(&f, TEST_GPA, SEG_A, 0, PAGES(2), PROT_RW);
	map_ok(&f, alias_gpa, SEG_A, PAGES(1), PAGES(1), PROT_RW);
	map_ok(&f, TEST_GPA + PAGES(16), SEG_DEV, 0, PAGES(1), PROT_RW);

	whole = host_map(f.vm, TEST_GPA, PAGES(2), PROT_RW);
	ATF_REQUIRE_MSG(whole != MAP_FAILED, "mapping %#jx+%#zx: %s",
	    (uintmax_t)TEST_GPA, PAGES(2), strerror(errno));
	alias = host_map(f.vm, alias_gpa, PAGES(1), PROT_RW);
	ATF_REQUIRE_MSG(alias != MAP_FAILED, "mapping %#jx+%#zx: %s",
	    (uintmax_t)alias_gpa, PAGES(1), strerror(errno));
	page = host_map(f.vm, TEST_GPA + PAGES(1), PAGES(1), PROT_READ);
	ATF_REQUIRE_MSG(page != MAP_FAILED, "mapping %#jx+%#zx: %s",
	    (uintmax_t)(TEST_GPA + PAGES(1)), PAGES(1), strerror(errno));

	fill(whole, PAGES(2), 0);
	check_fill(alias, PAGES(1), PAGES(1), "the alias of the second page");
	check_fill(page, PAGES(1), PAGES(1), "a view of the second page");
	fill(alias, PAGES(1), 7);
	check_fill(whole + PAGES(1), PAGES(1), 7,
	    "the second page after writing its alias");
	check_fill(whole, PAGES(1), 0,
	    "the first page after writing the alias");

	ATF_CHECK_MSG(host_map(f.vm, TEST_GPA + PAGES(1), PAGES(2), PROT_RW) ==
	    MAP_FAILED, "a view past the end of a mapping was allowed");
	ATF_CHECK_MSG(host_map(f.vm, TEST_GPA + PAGES(4), PAGES(1), PROT_RW) ==
	    MAP_FAILED, "a view of unmapped memory was allowed");
	ATF_CHECK_MSG(host_map(f.vm, TEST_GPA + PAGES(16), PAGES(1), PROT_RW) ==
	    MAP_FAILED, "a view of device memory through the VM was allowed");
	ATF_CHECK_MSG(vm_map_gpa(f.vm->ctx, TEST_GPA, PAGES(1)) == NULL,
	    "vm_map_gpa() returned memory outside the VM's main memory");
}

/*
 * Device memory is shared between the mapping vm_create_devmem() returns
 * and further views through its device.  Views past the segment's end are
 * refused.
 */
ATF_TC_WITHOUT_HEAD(host_devmem);
ATF_TC_BODY(host_devmem, tc)
{
	struct fixture f;
	char path[MAXPATHLEN];
	uint8_t *base, *view;
	int fd;

	fixture_init(&f);
	base = alloc_devmem(f.vm, SEG_DEV, DEV_NAME, PAGES(2));
	map_ok(&f, TEST_GPA, SEG_DEV, 0, PAGES(2), PROT_RW);

	(void)snprintf(path, sizeof(path), "/dev/vmm.io/%s.%s", f.vm->name,
	    DEV_NAME);
	fd = open(path, O_RDWR);
	ATF_REQUIRE_MSG(fd >= 0, "opening %s: %s", path, strerror(errno));
	view = mmap(NULL, PAGES(1), PROT_RW, MAP_SHARED, fd, PAGES(1));
	ATF_REQUIRE_MSG(view != MAP_FAILED, "mapping %s at %#zx: %s", path,
	    PAGES(1), strerror(errno));

	fill(base, PAGES(2), 3);
	check_fill(view, PAGES(1), 3 + PAGES(1),
	    "a view of the second page of device memory");
	fill(view, PAGES(1), 11);
	check_fill(base + PAGES(1), PAGES(1), 11,
	    "device memory after writing a view of it");

	ATF_CHECK_MSG(mmap(NULL, PAGES(2), PROT_RW, MAP_SHARED, fd,
	    PAGES(1)) == MAP_FAILED,
	    "a view past the end of device memory was allowed");
}

/*
 * Setting up system memory maps each domain's segment after the previous
 * one, skipping the range between the low memory limit and the high memory
 * base, and gives the host a view of it with guard regions on both sides.
 * A domain policy for the memory is accepted.
 */
ATF_TC_WITHOUT_HEAD(setup_layout);
ATF_TC_BODY(setup_layout, tc)
{
	struct layout {
		const char	*what;
		size_t		sizes[2];
		int		ndoms;
	} layouts[5];
	struct mapping want[4];
	char name[VM_MAX_NAMELEN + 1];
	struct vm_mem_domain dom;
	const struct layout *l;
	struct vmctx *ctx;
	domainset_t mask;
	vm_paddr_t hbase;
	size_t high, limit, low;
	u_int i, j, n, nlayouts;
	int error, k;

	ctx = bare_vm(name, sizeof(name));
	limit = vm_get_lowmem_limit(ctx);
	vm_close(ctx);

	nlayouts = 0;
	layouts[nlayouts++] = (struct layout){ "one domain", { MB(16) }, 1 };
	layouts[nlayouts++] = (struct layout){ "two domains",
	    { MB(16), MB(8) }, 2 };
	if (limit > 0) {
		layouts[nlayouts++] = (struct layout){
		    "one domain across the low memory limit",
		    { limit + MB(16) }, 1 };
		layouts[nlayouts++] = (struct layout){
		    "a domain ending at the low memory limit",
		    { limit, MB(16) }, 2 };
		layouts[nlayouts++] = (struct layout){
		    "a second domain across the low memory limit",
		    { limit - MB(8), MB(16) }, 2 };
	}

	for (i = 0; i < nlayouts; i++) {
		l = &layouts[i];
		ctx = bare_vm(name, sizeof(name));
		if (l->ndoms == 2 && l->sizes[0] == limit)
			atf_tc_expect_fail("a domain ending at the low memory "
			    "limit fails to set up (D61918)");
		error = setup_memory(ctx, l->sizes, l->ndoms);
		ATF_CHECK_MSG(error == 0, "%s: setting up memory: %s", l->what,
		    strerror(error));
		if (l->ndoms == 2 && l->sizes[0] == limit)
			atf_tc_expect_pass();
		if (error == 0) {
			n = expected_layout(ctx, l->sizes, l->ndoms, 0, want);
			(void)compare_mappings(ctx, want, n, l->what);
			for (k = 0; k < l->ndoms; k++)
				check_segment(ctx, VM_SYSMEM + k, l->sizes[k],
				    "");
			hbase = vm_get_highmem_base(ctx);
			low = high = 0;
			for (j = 0; j < n; j++) {
				if (want[j].gpa < hbase)
					low += want[j].len;
				else
					high += want[j].len;
			}
			ATF_CHECK_MSG(vm_get_lowmem_size(ctx) == low &&
			    vm_get_highmem_size(ctx) == high,
			    "%s: low and high memory are %#zx and %#zx, "
			    "expected %#zx and %#zx", l->what,
			    vm_get_lowmem_size(ctx), vm_get_highmem_size(ctx),
			    low, high);
			check_host_view(ctx, l->what);
		}
		vm_close(ctx);
	}

	DOMAINSET_ZERO(&mask);
	DOMAINSET_SET(0, &mask);
	memset(&dom, 0, sizeof(dom));
	dom.size = MB(16);
	dom.ds_policy = DOMAINSET_POLICY_ROUNDROBIN;
	dom.ds_mask = &mask;
	dom.ds_size = sizeof(mask);
	ctx = bare_vm(name, sizeof(name));
	ATF_CHECK_MSG(vm_setup_memory_domains(ctx, VM_MMAP_ALL, &dom, 1) == 0,
	    "setting up memory with a round-robin policy over domain 0: %s",
	    strerror(errno));
	vm_close(ctx);
}

/*
 * Setting up memory again through another context for the same VM, as
 * bhyve(8) does after bhyveload(8), uses the existing memory.  A request for
 * a different size either fails or also uses the existing memory, without
 * changing the mappings and with guard regions around the host's view.
 * More than one domain over existing memory fails with EEXIST.
 */
ATF_TC_WITHOUT_HEAD(setup_existing);
ATF_TC_BODY(setup_existing, tc)
{
	static const struct {
		const char	*what;
		size_t		size;
	} again[] = {
		{ "the same size again", MB(16) },
		{ "a smaller size over existing memory", MB(8) },
		{ "a larger size over existing memory", MB(32) },
	};
	struct mapping want[VM_MAX_MEMMAPS];
	char name[VM_MAX_NAMELEN + 1];
	struct vmctx *ctx, *ctx2;
	size_t sizes[2];
	u_int i, n;
	int error;

	ctx = bare_vm(name, sizeof(name));
	sizes[0] = MB(16);
	error = setup_memory(ctx, sizes, 1);
	ATF_REQUIRE_MSG(error == 0, "setting up memory: %s", strerror(error));
	n = get_mappings(ctx, want);

	for (i = 0; i < nitems(again); i++) {
		ctx2 = reopen_vm(name);
		sizes[0] = again[i].size;
		error = setup_memory(ctx2, sizes, 1);
		if (i == 0)
			ATF_CHECK_MSG(error == 0, "setting up %s: %s",
			    again[i].what, strerror(error));
		if (error == 0) {
			ATF_CHECK_MSG(vm_get_lowmem_size(ctx2) ==
			    vm_get_lowmem_size(ctx) &&
			    vm_get_highmem_size(ctx2) ==
			    vm_get_highmem_size(ctx),
			    "setting up %s: low and high memory are %#zx and "
			    "%#zx, expected the existing %#zx and %#zx",
			    again[i].what, vm_get_lowmem_size(ctx2),
			    vm_get_highmem_size(ctx2), vm_get_lowmem_size(ctx),
			    vm_get_highmem_size(ctx));
			check_host_view(ctx2, again[i].what);
			check_shared(ctx, ctx2, again[i].what);
		}
		(void)compare_mappings(ctx, want, n, again[i].what);
		vm_close(ctx2);
	}

	ctx2 = reopen_vm(name);
	sizes[0] = sizes[1] = MB(8);
	error = setup_memory(ctx2, sizes, 2);
	ATF_CHECK_MSG(error == EEXIST,
	    "setting up two domains over existing memory: %s, expected %s",
	    error_name(error), strerror(EEXIST));
	(void)compare_mappings(ctx, want, n,
	    "setting up two domains over existing memory");
	vm_close(ctx2);
}

/*
 * Memory set up as wired is mapped wired, and setting it up again must ask
 * for the same wiring.
 */
ATF_TC_WITHOUT_HEAD(setup_flags);
ATF_TC_BODY(setup_flags, tc)
{
	struct mapping want[4];
	char name[VM_MAX_NAMELEN + 1];
	struct vmctx *ctx, *ctx2;
	size_t size;
	u_int n;
	int error;

	size = MB(16);
	ctx = bare_vm(name, sizeof(name));
	vm_set_memflags(ctx, VM_MEM_F_WIRED);
	error = setup_memory(ctx, &size, 1);
	ATF_REQUIRE_MSG(error == 0, "setting up wired memory: %s",
	    strerror(error));
	n = expected_layout(ctx, &size, 1, VM_MEMMAP_F_WIRED, want);
	(void)compare_mappings(ctx, want, n, "setting up wired memory");

	ctx2 = reopen_vm(name);
	error = setup_memory(ctx2, &size, 1);
	ATF_CHECK_MSG(error == EEXIST,
	    "setting up unwired memory over wired memory: %s, expected %s",
	    error_name(error), strerror(EEXIST));
	vm_close(ctx2);
	ctx2 = reopen_vm(name);
	vm_set_memflags(ctx2, VM_MEM_F_WIRED);
	error = setup_memory(ctx2, &size, 1);
	ATF_CHECK_MSG(error == 0, "setting up wired memory again: %s",
	    strerror(error));
	vm_close(ctx2);
	(void)compare_mappings(ctx, want, n, "setting up memory again");
	vm_close(ctx);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, segment_query);
	ATF_TP_ADD_TC(tp, segment_args);
	ATF_TP_ADD_TC(tp, map_query);
	ATF_TP_ADD_TC(tp, map_args);
	ATF_TP_ADD_TC(tp, map_existing);
	ATF_TP_ADD_TC(tp, unmap);
	ATF_TP_ADD_TC(tp, map_slots);
	ATF_TP_ADD_TC(tp, host_sysmem);
	ATF_TP_ADD_TC(tp, host_devmem);
	ATF_TP_ADD_TC(tp, setup_layout);
	ATF_TP_ADD_TC(tp, setup_existing);
	ATF_TP_ADD_TC(tp, setup_flags);
	return (atf_no_error());
}
