/*
 * Copyright (c) 2026 The FreeBSD Foundation
 *
 * This software was developed by Mark Johnston under sponsorship of the
 * FreeBSD Foundation.
 */

#include <sys/param.h>
#include <sys/bitset.h>
#include <sys/ck.h>
#include <sys/counter.h>
#include <sys/coverage.h>
#include <sys/eventhandler.h>
#include <sys/kernel.h>
#include <sys/linker.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/pcpu.h>
#include <sys/queue.h>
#include <sys/smp.h>
#include <sys/sx.h>
#include <sys/syscov.h>
#include <sys/sysctl.h>

#include <machine/atomic.h>
#include <machine/cpu.h>

#ifdef __amd64__
#define	INST_SIZE	1
#else
#define	INST_SIZE	4
#endif

#define	SYSCOV_BITSET_SIZE(n)	\
	roundup2(BITSET_SIZE(n), _Alignof(struct syscov_header))

static eventhandler_tag syscov_kld_load_tag, syscov_kld_unload_tag;

struct syscov_linker_file {
	CK_STAILQ_ENTRY(syscov_linker_file) entry;
	const char *path;
	size_t nbits;
	vm_offset_t start;
	vm_offset_t end;
	BITSET_DEFINE_VAR() bitset;
};

static struct sx syscov_sx;
SX_SYSINIT(syscov_lock, &syscov_sx, "syscov lock");
static CK_STAILQ_HEAD(, syscov_linker_file) files =
    CK_STAILQ_HEAD_INITIALIZER(files);
static MALLOC_DEFINE(M_SYSCOV, "syscov", "syscov bitsets");

DPCPU_DEFINE_STATIC(struct syscov_linker_file *, syscov_last);
static struct syscov_linker_file *syscov_kernel;

static SYSCTL_NODE(_kern, OID_AUTO, syscov, CTLFLAG_RD | CTLFLAG_MPSAFE,
    0, "code coverage tracing");

static SYSCTL_NODE(_kern_syscov, OID_AUTO, stats, CTLFLAG_RD | CTLFLAG_MPSAFE,
    0, "code coverage stats");
static COUNTER_U64_DEFINE_EARLY(cache_hits);
SYSCTL_COUNTER_U64(_kern_syscov, OID_AUTO, cache_hits, CTLFLAG_RD,
    &cache_hits, "");
static COUNTER_U64_DEFINE_EARLY(cache_misses);
SYSCTL_COUNTER_U64(_kern_syscov, OID_AUTO, cache_misses, CTLFLAG_RD,
    &cache_misses, "");
static COUNTER_U64_DEFINE_EARLY(unknown_pcs);
SYSCTL_COUNTER_U64(_kern_syscov, OID_AUTO, unknown_pcs, CTLFLAG_RD,
    &unknown_pcs, "");

FEATURE(syscov, "Kernel code coverage collection");

static bool
syscov_visit_pc(struct syscov_linker_file *slf, uint64_t pc)
{
	if (pc >= slf->start && pc < slf->end) {
		size_t bit;

		bit = (pc - slf->start) / INST_SIZE;
		if (!BIT_ISSET(slf->nbits, bit, &slf->bitset))
			BIT_SET_ATOMIC(slf->nbits, bit, &slf->bitset);
		return (true);
	} else {
		return (false);
	}
}

/*
 * Observe a PC value and record it in the bitmap.  This routine must be
 * reentrant.
 */
static void
syscov_trace_pc(uint64_t pc)
{
	struct syscov_linker_file *slf, **slfp;

	slfp = DPCPU_PTR(syscov_last);
	if ((slf = atomic_load_ptr(slfp)) != NULL && syscov_visit_pc(slf, pc)) {
		counter_u64_add(cache_hits, 1);
		return;
	}
	if (syscov_visit_pc(syscov_kernel, pc)) {
		counter_u64_add(cache_hits, 1);
		return;
	}
	counter_u64_add(cache_misses, 1);

	CK_STAILQ_FOREACH(slf, &files, entry) {
		if (slf == syscov_kernel)
			continue;
		if (syscov_visit_pc(slf, pc)) {
			atomic_store_ptr(slfp, slf);
			return;
		}
	}

	/* This can happen for modules loaded after we're finalized. */
	counter_u64_add(unknown_pcs, 1);
}

/*
 * Export the bitmaps.  It's up to userspace to translate this into something
 * useful.
 */
static int
syscov_sysctl_bitmap(SYSCTL_HANDLER_ARGS)
{
	struct syscov_linker_file *slf;
	size_t size;
	int error;

	if (req->oldptr == NULL) {
		/* Just compute the size. */
		size = 0;
		sx_slock(&syscov_sx);
		CK_STAILQ_FOREACH(slf, &files, entry) {
			size += sizeof(struct syscov_header);
			size += SYSCOV_BITSET_SIZE(slf->nbits);
		}
		sx_sunlock(&syscov_sx);
		req->oldidx = size;
		return (0);
	}

	sx_slock(&syscov_sx);
	CK_STAILQ_FOREACH(slf, &files, entry) {
		struct syscov_header hdr;

		memset(&hdr, 0, sizeof(hdr));
		hdr.sch_version = SYSCOV_VERSION;
		hdr.sch_bpb = INST_SIZE;
		hdr.sch_start = slf->start;
		hdr.sch_end = slf->end;
		if (strlcpy(hdr.sch_path, slf->path, sizeof(hdr.sch_path)) >=
		    sizeof(hdr.sch_path)) {
			error = ENOSPC;
			break;
		}
		error = SYSCTL_OUT(req, &hdr, sizeof(hdr));
		if (error != 0)
			break;
		error = SYSCTL_OUT(req, &slf->bitset,
		    SYSCOV_BITSET_SIZE(slf->nbits));
		if (error != 0)
			break;
	}
	sx_sunlock(&syscov_sx);
	return (error);
}
SYSCTL_PROC(_kern_syscov, OID_AUTO, bitmap,
    CTLFLAG_RD | CTLFLAG_MPSAFE | CTLFLAG_SKIP | CTLTYPE_OPAQUE, NULL, 0,
    syscov_sysctl_bitmap, "S,syscov_header",
    "Export bitmaps");

/*
 * Clear all bitmaps.  This is racy, but there isn't really a way around that.
 */
static int
syscov_sysctl_clear(SYSCTL_HANDLER_ARGS)
{
	struct syscov_linker_file *slf;
	int error, val;

	val = 0;
	error = sysctl_handle_int(oidp, &val, 0, req);
	if (error != 0 || val == 0)
		return (error);

	sx_xlock(&syscov_sx);
	CK_STAILQ_FOREACH(slf, &files, entry)
		memset(&slf->bitset, 0, BITSET_SIZE(slf->nbits));
	sx_xunlock(&syscov_sx);

	return (0);
}
SYSCTL_PROC(_kern_syscov, OID_AUTO, clear,
    CTLFLAG_RW | CTLFLAG_MPSAFE | CTLTYPE_INT, NULL, 0, syscov_sysctl_clear,
    "I", "Clear all collected coverage data");

static void
syscov_add_linker_file(linker_file_t lf)
{
	struct syscov_linker_file *slf;
	size_t nbits;

	nbits = howmany(lf->size, INST_SIZE);
	slf = malloc(sizeof(*slf) + SYSCOV_BITSET_SIZE(nbits), M_SYSCOV,
	    M_WAITOK | M_ZERO);
	slf->path = strdup(lf->pathname, M_SYSCOV);
	slf->nbits = nbits;
	slf->start = (uintptr_t)lf->address;
	slf->end = slf->start + lf->size;
	sx_xlock(&syscov_sx);
	if (lf == linker_kernel_file)
		syscov_kernel = slf;
	CK_STAILQ_INSERT_TAIL(&files, slf, entry);
	sx_xunlock(&syscov_sx);
}

static void
syscov_kld_load(void *arg __unused, linker_file_t lf)
{
	syscov_add_linker_file(lf);
}

static void
syscov_kld_unload(void *arg __unused, const char *filename, caddr_t address,
    size_t size)
{
	struct syscov_linker_file *slf;

	sx_xlock(&syscov_sx);
	CK_STAILQ_FOREACH(slf, &files, entry) {
		if (slf->start == (uintptr_t)address &&
		    slf->end == (uintptr_t)address + size) {
			CK_STAILQ_REMOVE(&files, slf, syscov_linker_file,
			    entry);
			break;
		}
	}
	sx_xunlock(&syscov_sx);

	/*
	 * We might fail to match if the module failed to load and the kld_load
	 * handler didn't fire.
	 */
}

static int
syscov_linker_file_foreach_cb(linker_file_t lf, void *arg __unused)
{
	syscov_add_linker_file(lf);
	return (0);
}

static void
syscov_init(void *arg __unused)
{
	syscov_kld_load_tag = EVENTHANDLER_REGISTER(kld_load,
	    syscov_kld_load, NULL, EVENTHANDLER_PRI_ANY);
	syscov_kld_unload_tag = EVENTHANDLER_REGISTER(kld_unload,
	    syscov_kld_unload, NULL, EVENTHANDLER_PRI_ANY);

	linker_file_foreach(syscov_linker_file_foreach_cb, NULL);

	cov_register_pc(syscov_trace_pc);
}
SYSINIT(syscovinit, SI_SUB_LAST, SI_ORDER_ANY, syscov_init, NULL);
