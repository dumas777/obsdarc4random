/*
 * Copyright (c) 1996, David Mazieres <dm@uun.org>
 * Copyright (c) 2008, Damien Miller <djm@openbsd.org>
 * Copyright (c) 2013, Markus Friedl <markus@openbsd.org>
 * Copyright (c) 2014, Theo de Raadt <deraadt@openbsd.org>
 * Copyright (c) 2026 The arc4random-musl authors
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * Linux replacement for OpenBSD's lib/libc/crypt/arc4random.h (rev 1.4,
 * kept as upstream/arc4random.h.openbsd): the OS glue that
 * upstream/arc4random.c includes after declaring its state.
 *
 * Fork safety.  OpenBSD marks the state mapping MAP_INHERIT_ZERO, so a
 * fork child finds it zeroed (rs_count == 0) and reseeds from getentropy
 * on its next call instead of repeating the parent's stream.  Linux 4.14+
 * has the same thing as madvise(MADV_WIPEONFORK), and it also covers forks
 * that bypass libc (a raw clone syscall).  On older kernels the madvise
 * fails: the pthread_atfork child handler zeroes the state (A4 FIX #5),
 * and _rs_forkdetect() does when getpid() changes (a raw clone).
 *
 * Locking.  One mutex, as OpenBSD's _ARC4_LOCK.  A fork child must not
 * inherit it held by a thread that does not exist there, so the atfork
 * child handler reinitialises it.  There is deliberately no prepare
 * handler: taking the lock before fork would deadlock against a program
 * whose own prepare handler needs a lock that a thread holds while calling
 * arc4random.  The child never uses whatever the parent's threads left
 * half-written, because the state is zeroed (kernel, child handler or
 * _rs_forkdetect) before its first use there.
 */
#include <sys/mman.h>

#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>

#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK		18	/* Linux 4.14 */
#endif
#ifndef MADV_DONTDUMP
#define MADV_DONTDUMP		16	/* Linux 3.4 */
#endif

static pthread_mutex_t arc4random_mtx = PTHREAD_MUTEX_INITIALIZER;
#define _ARC4_LOCK()		pthread_mutex_lock(&arc4random_mtx)
#define _ARC4_UNLOCK()		pthread_mutex_unlock(&arc4random_mtx)

static int	rs_wipeonfork;		/* the kernel zeroes state in children */
static pid_t	rs_pid;			/* fallback: owner of the state */
static volatile sig_atomic_t rs_forked;	/* fallback: atfork child ran */

static void
_rs_atfork_child(void)
{
	rs_forked = 1;
	/*
	 * A4 FIX (#1): if another thread was setting the state up when we
	 * forked, the child may see rs without rsx (the stores are not
	 * ordered).  Forget the half-made state; the next call maps a new
	 * one.  The orphaned page is not freed: this child may not own it.
	 */
	if (rs == NULL || rsx == NULL) {
		rs = NULL;
		rsx = NULL;
	} else {
		/*
		 * A4 FIX (#5), hardening: zero a whole state here and now, as
		 * MADV_WIPEONFORK would have, not at the child's first draw
		 * (_rs_forkdetect(), which still runs, for raw clones).  On
		 * kernels without it, every fork child used to hold the
		 * parent's key and buffered keystream until then, from which
		 * the parent's next output follows.
		 */
		memset(rs, 0, sizeof(*rs));
		memset(rsx, 0, sizeof(*rsx));
	}
	/* reinitialise rather than unlock: the owner is not in this process */
	pthread_mutex_init(&arc4random_mtx, NULL);
}

/*
 * Registered at load, so (handlers run in reverse order of registration)
 * it runs after the child handlers the program registers later.
 */
__attribute__((constructor))
static void
_rs_register_atfork(void)
{
	pthread_atfork(NULL, NULL, _rs_atfork_child);
}

static inline void
_getentropy_fail(void)
{
	raise(SIGKILL);
	/*
	 * A4 FIX (#4): Linux drops a SIGKILL that PID 1 of a PID namespace (a
	 * container's first process, unshare -p -f) sends itself, so raise()
	 * returned, and upstream's _rs_stir() keyed ChaCha from an
	 * uninitialised buffer.  abort() never returns: where SIGABRT is
	 * dropped too, the C library ends with a fault, which the kernel
	 * always delivers.
	 */
	abort();
}

static inline int
_rs_allocate(struct _rs **rsp, struct _rsx **rsxp)
{
	struct {
		struct _rs rs;
		struct _rsx rsx;
	} *p;

	if ((p = mmap(NULL, sizeof(*p), PROT_READ|PROT_WRITE,
	    MAP_ANON|MAP_PRIVATE, -1, 0)) == MAP_FAILED)
		return (-1);
	/*
	 * A4 FIX (#2), hardening: keep the key out of core dumps.  Best
	 * effort: an error only means the kernel predates Linux 3.4.
	 */
	(void)madvise(p, sizeof(*p), MADV_DONTDUMP);
#ifndef ARC4RANDOM_NO_WIPEONFORK	/* test builds of the fallback */
	if (madvise(p, sizeof(*p), MADV_WIPEONFORK) == 0)
		rs_wipeonfork = 1;
#endif
	rs_pid = getpid();
	rs_forked = 0;

	*rsxp = &p->rsx;
	*rsp = &p->rs;
	return (0);
}

static inline void
_rs_forkdetect(void)
{
	pid_t pid;

	if (rs_wipeonfork || rs == NULL)
		return;
	pid = getpid();
	if (rs_forked || pid != rs_pid) {
		rs_forked = 0;
		rs_pid = pid;
		/* what MAP_INHERIT_ZERO / MADV_WIPEONFORK would have done */
		memset(rs, 0, sizeof(*rs));
		memset(rsx, 0, sizeof(*rsx));
	}
}

#ifdef ARC4RANDOM_TEST_HOOKS
/*
 * For the tests only.  A4 FIX (#3): compiled only into the test builds.
 * Hidden visibility kept them out of the shared library's exports, but in
 * libarc4random.a they were ordinary global symbols, which any object in
 * the program could call (arc4random_port_rsx() returns the key state).
 *
 * The fork detection mode, 1 = MADV_WIPEONFORK, 0 = fallback, -1 = no
 * state yet; and the keystream state, for the backtracking tests.
 */
int	arc4random_port_wipeonfork(void);
const void *arc4random_port_rsx(size_t *);

int
arc4random_port_wipeonfork(void)
{
	return rs == NULL ? -1 : rs_wipeonfork;
}

const void *
arc4random_port_rsx(size_t *lenp)
{
	*lenp = sizeof(*rsx);
	return rsx;
}

/* For the tests: replace rsx (to fake a half set-up state); returns it. */
void	*arc4random_port_set_rsx(void *);

void *
arc4random_port_set_rsx(void *p)
{
	void *old = rsx;

	rsx = p;
	return old;
}

/* For the fuzzer: leave the state as a fork child finds it. */
void	arc4random_port_wipe(void);

void
arc4random_port_wipe(void)
{
	_ARC4_LOCK();
	if (rs != NULL) {
		memset(rs, 0, sizeof(*rs));
		memset(rsx, 0, sizeof(*rsx));
	}
	_ARC4_UNLOCK();
}
#endif /* ARC4RANDOM_TEST_HOOKS */
