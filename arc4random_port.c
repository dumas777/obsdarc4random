/*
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
 * The whole library is this one translation unit: OpenBSD's arc4random.c
 * (with one fix, A4 FIX #9) and arc4random_uniform.c, built for Linux.
 *
 * upstream/arc4random.c does #include "arc4random.h" for its OS glue (on
 * OpenBSD: minherit(MAP_INHERIT_ZERO) and libc's thread locks).  That
 * header is deliberately not in upstream/ (it is kept there as
 * arc4random.h.openbsd), so the include finds compat/arc4random.h, the
 * Linux version, through -Icompat.
 */

#if !defined(__linux__)
#error "arc4random-musl targets Linux; other systems have arc4random(3)"
#endif

#define _GNU_SOURCE		/* getentropy, explicit_bzero, u_char */

#include <sys/types.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* the public declarations, exported (default visibility) */
#define ARC4RANDOM_BUILD
#include "include/arc4random.h"

/*
 * OpenBSD libc's symbol-binding macro; meaningless here.  It expands to a
 * declaration so that the semicolon after each use is not a stray one.
 */
#define DEF_WEAK(x)	extern int arc4random_def_weak_##x

#include "upstream/arc4random.c"
#include "upstream/arc4random_uniform.c"
