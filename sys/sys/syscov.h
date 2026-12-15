/*
 * Copyright (c) 2026 The FreeBSD Foundation
 *
 * This software was developed by Mark Johnston under sponsorship of the
 * FreeBSD Foundation.
 */

#ifndef _SYS_SYSCOV_H_
#define	_SYS_SYSCOV_H_

#include <sys/_types.h>

#define	SYSCOV_VERSION	1

struct syscov_header {
	__uint32_t sch_version;
	__uint32_t sch_bpb;		/* bytes per bit */
	__vm_offset_t sch_start;
	__vm_offset_t sch_end;
	char sch_path[1024];
};

#endif
