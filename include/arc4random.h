/*
 * arc4random(3) from OpenBSD, for C libraries that lack it (musl).
 * See arc4random.3.
 */
#ifndef ARC4RANDOM_MUSL_H
#define ARC4RANDOM_MUSL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(ARC4RANDOM_BUILD) && defined(__GNUC__)
#pragma GCC visibility push(default)
#endif

uint32_t	arc4random(void);
void		arc4random_buf(void *, size_t);
uint32_t	arc4random_uniform(uint32_t);

#if defined(ARC4RANDOM_BUILD) && defined(__GNUC__)
#pragma GCC visibility pop
#endif

#ifdef __cplusplus
}
#endif

#endif /* ARC4RANDOM_MUSL_H */
