# arc4random-musl

OpenBSD's current `arc4random(3)`, `arc4random_buf(3)` and `arc4random_uniform(3)`, as a small library for Linux C libraries that lack them: musl (for example Alpine Linux), and glibc before 2.36.

The generator is OpenBSD's own code, with one fix (`A4 FIX (#9)`, see below): ChaCha20 keystream, reseeded from `getentropy()` after 1 to 2 MiB of output (the interval is randomised), with the key replaced after every 1 KiB block for backtracking resistance. Only the OS glue is new.

| File | Upstream (openbsd/src `lib/libc/crypt/`) |
|------|------|
| `upstream/arc4random.c` | rev 1.58 (2022-07-31), with `A4 FIX (#9)` |
| `upstream/arc4random_uniform.c` | rev 1.3 (2019-01-20), unmodified |
| `upstream/chacha_private.h` | rev 1.3 (2022-02-28), unmodified |
| `upstream/arc4random.3` | rev 1.37, unmodified (installed as the man page) |
| `upstream/arc4random.h.openbsd` | rev 1.4: OpenBSD's OS glue, for reference only; not compiled |
| `compat/arc4random.h` | the Linux replacement for that glue |
| `arc4random_port.c` | the single translation unit that includes the above |

These were the latest revisions on the openbsd/src master mirror on 2026-11-29.

## Build and use

```sh
make            # libarc4random.a, libarc4random.so(.0)
make test       # the test suite
make install PREFIX=/usr/local      # header, libraries, man pages; DESTDIR works
```

GCC and Clang are supported equally, and so are the GNU and LLVM binutils. `CC`, `AR`, `NM` and `LDFLAGS` can be overridden, and two targets build and test with a single toolchain only:

```sh
make gnu-test   # gcc, ld.bfd, ar, nm
make llvm-test  # clang, ld.lld, llvm-ar, llvm-nm
```

```c
#include <arc4random.h>
```
```sh
cc prog.c -larc4random
```

You need Linux, a C11 compiler, `getentropy()` in libc (musl 1.1.20+, glibc 2.25+) and kernel `getrandom(2)` (Linux 3.17+). The shared library exports exactly the three functions.

## What the port does

- **Fork safety.** OpenBSD maps the generator state `MAP_INHERIT_ZERO`, so a fork child finds it zeroed and reseeds instead of repeating the parent's numbers. On Linux 4.14+ the port uses the equivalent, `madvise(MADV_WIPEONFORK)`. That also covers children created by a raw `clone` syscall, which skip `pthread_atfork` handlers (unless another thread was in a call at that moment: such a child hangs at its first call). On older kernels the `pthread_atfork` child handler zeroes the state itself, and a `getpid()` check covers raw clones.
- **Locking.** One pthread mutex, like OpenBSD's `_ARC4_LOCK`. A fork child reinitialises it, so a lock held by a thread that does not exist in the child cannot deadlock it. The port takes no lock before fork, so it cannot deadlock against your own `pthread_atfork` handlers.
- **No entropy.** If `getentropy()` fails, the process is killed with `SIGKILL`, as upstream does, and where that signal is dropped (Linux does not let a PID namespace's init, such as a container's first process, kill itself that way) with `abort()`. There is no weak fallback.
- **Same limits as upstream.** These functions are not async-signal-safe. Do not call them from a signal handler, or in a `vfork()` child.

Security review: [SECURITY_REVIEW.md](SECURITY_REVIEW.md). In the port's glue, a fork child no longer crashes when another thread was setting the state up at the moment of the fork (`A4 FIX (#1)`), the key is kept out of core dumps (`A4 FIX (#2)`), the test hooks are compiled only into the test builds (`A4 FIX (#3)`), a process with no entropy no longer gets numbers when it is PID 1 of a PID namespace (`A4 FIX (#4)`), and on kernels without `MADV_WIPEONFORK` a fork child no longer keeps its parent's key until its first call (`A4 FIX (#5)`). The key no longer stays on the stack (`A4 FIX (#7)`), the state has guard pages (`A4 FIX (#8)`), and a child that a signal handler forks in the middle of a call no longer repeats its parent's random bytes (`A4 FIX (#9)`, a gap in OpenBSD's code too). A signal while a new child clears the state no longer makes the child's random numbers predictable (`A4 FIX (#10)`), and one during the very first call no longer crashes a child (`A4 FIX (#11)`). With musl, a child without entropy that was made past the C library's `fork()` no longer ends its parent (`A4 FIX (#12)`).

On glibc 2.36 and later, libc has its own `arc4random`. Linking this library there replaces it in your program, which is useful only for testing.

## Tests

`make test` runs `tests/arc4random_test.c` twice: once normally, and once built with `-DARC4RANDOM_NO_WIPEONFORK` to force the old-kernel fallback. It also runs a link test against the shared library and checks its exports. The suite covers:

- ChaCha20 known-answer vectors;
- buffer lengths and their bounds, bit balance, and `arc4random_uniform` range and modulo bias;
- the reseed interval, with getentropy calls counted through a test hook;
- reseeding after `fork`, a raw `clone`, and nested forks;
- threads never receiving the same bytes, and `fork` while other threads are inside `arc4random` (no deadlock);
- the fork-detection mode, getentropy failure (`SIGKILL`; and as PID 1 of new user and PID namespaces, skipped where they cannot be made), and backtracking resistance: delivered output is erased from the buffer, and the key changes on every refill;
- a fork child that sees half-initialised state, and keeping the key out of core dumps;
- a `fork` or raw `clone` in a signal handler that interrupts a call, at two exact points of it, or the clearing of the state in a new child;
- the guard pages, a spoiled state, and no key left on the stack.

`make test` also runs the differential fuzzer (`tests/fuzz_model.c`) for 3 seconds and replays `tests/regressions/*.bin`. The fuzzer compares every output byte, and the internal state after every call, with an independent model whose ChaCha20 is written from RFC 8439. Longer runs:

```sh
make fuzz                       # ASan+UBSan, FUZZ_SECS=60, gcc or clang
make fuzz FUZZ_SAN="-fsanitize=undefined -fsanitize-trap=undefined"  # without ASan
make tsan                       # thread and fork tests under TSan, gcc or clang (not on Void's musl)
make fuzz-libfuzzer CC=clang    # coverage-guided; clang only (gcc has no libFuzzer)
make fuzz-msan CC=clang         # MemorySanitizer; clang only (gcc has no MSan)
```

Mutation testing confirmed that each protection has a test that fails when it is broken. These were checked:

- no `MADV_WIPEONFORK`;
- no state wipe in the fallback;
- no pid check;
- no atfork handler, or no mutex reinit in it;
- no lock;
- `SIGKILL` removed;
- `abort()` after it replaced by `raise(SIGABRT)`;
- the rejection loop removed from `arc4random_uniform`;
- the reseed counter never decremented;
- 18 instead of 20 ChaCha rounds;
- the default visibility dropped;
- keystream not erased after use (both paths);
- no rekey after a refill;
- each `A4 FIX` removed.

`make sanitize` runs the suite under ASan+UBSan: on glibc, and on musl with clang and its compiler-rt (on Void Linux, gcc has no sanitizer runtimes).

The suite has been run on x86_64, on Linux 6.12, under:
- Alpine Linux 3.24: musl 1.2.6, with gcc 15.2 and with clang 22.1 + lld;
- Debian 13: glibc 2.41, with gcc 14.2 and with clang 19.1 + lld.

And on aarch64 (2026-12-03), on Linux 6.18: Alpine Linux (musl) with gcc 15.2 and with clang + lld; Debian (glibc) with gcc 16.2 and with clang 23 + lld. Again on 2026-12-27, with every `A4 FIX` up to #5, on Linux 7.2: Alpine Linux 3.25 (musl 1.2.6) with gcc 15.2 and with clang 23.1 + lld; Debian sid (glibc 2.44) with gcc 16.2 and with clang 23.1 + lld.

With `A4 FIX (#4)` (2026-12-17), on x86_64:
- Void Linux, Linux 6.18: musl 1.2.6, with gcc 14.2.1 and with clang 21.1.8 + lld;
- Rocky Linux 10.3, Linux 6.12: glibc 2.39, with gcc 14.4.1 and with clang 22.1.8 + lld;
- Debian 13 under WSL2, Linux 6.18: glibc 2.41, with gcc 14.2.

## Updating from OpenBSD

Copy the new `arc4random.c`, `arc4random_uniform.c`, `chacha_private.h` and `arc4random.3` into `upstream/`, and `arc4random.h` as `upstream/arc4random.h.openbsd`. Put `A4 FIX (#9)` back into `arc4random.c` (the tests `fork_in_draw*` fail without it). Diff the old and new `arc4random.h.openbsd` for glue changes that `compat/arc4random.h` must follow, then run `make test`. Never put a file named `arc4random.h` in `upstream/`: `#include "arc4random.h"` would pick it up instead of `compat/arc4random.h`.

## License

ISC, the license of the OpenBSD code it is built from: see [LICENSE](LICENSE). The copyright holders of the OpenBSD code are David Mazieres, Damien Miller, Markus Friedl and Theo de Raadt.

Two files in `upstream/` have other terms, stated at the top of each: `chacha_private.h` is D. J. Bernstein's public-domain reference code, and the man page `arc4random.3` is under Niels Provos' 4-clause BSD license.
