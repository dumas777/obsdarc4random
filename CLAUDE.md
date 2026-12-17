# arc4random-musl: project context

- A standalone port of OpenBSD's arc4random to Linux libcs without it (musl first). It is **separate from ottomalloc** (~/dev/Malloc-Implementations-Ottomalloc): no shared code and no cross-references.
- `upstream/` holds unmodified OpenBSD files; all porting code is in `compat/arc4random.h` and `arc4random_port.c`. Fix porting problems there, not in `upstream/`. The README has the revisions and how to update.
- It exports the standard names (`arc4random`, `arc4random_buf`, `arc4random_uniform`) and nothing else: `-fvisibility=hidden`, with `include/arc4random.h` switching visibility to default when `ARC4RANDOM_BUILD` is defined.
- Test hooks (`arc4random_port_wipeonfork`, `arc4random_port_rsx`, `arc4random_port_set_rsx`, `arc4random_port_wipe`) exist only with `-DARC4RANDOM_TEST_HOOKS`, which `TEST_DEFS` and `FUZZ_DEFS` pass (A4 FIX #3; `tests/check_no_hooks.sh` checks the release libraries). New hooks go inside that `#ifdef`. The suite links the object statically, built with `-Dgetentropy=arc4test_getentropy` (the fuzzer uses `arc4fuzz_getentropy`).
- Support gcc and clang (GNU and LLVM tools) equally; `make gnu-test` and `make llvm-test` must both pass on the host and in Alpine. Clang-only targets (libFuzzer, MSan) are clang-only because gcc lacks them.
- Port fixes are marked `A4 FIX (#n)` and listed in SECURITY_REVIEW.md. Each has a test. `upstream/` stays unmodified unless an upstream bug is found; fix it here, never send anything upstream.
- Use **TDD**: write the test first, see it fail, implement, then mutation-check (break the code and confirm the test fails).
- Test in Alpine without sudo: `unshare -r chroot /home/dumas777/alpine-chroot /bin/sh -c '. /etc/profile; cd <dir>; make clean test'`. Run `make clean` when switching between the host and the chroot, because their binaries are not interchangeable.
- Tested on aarch64 on 2026-12-03 (a Chromebook: Alpine and Debian chroots, both toolchains).
- `entropy_fail_pid1` (A4 FIX #4) needs a child that makes new user and PID namespaces, so that its own child is PID 1; the test process keeps its namespaces (LeakSanitizer cannot run at exit in the new user namespace). It skips with a note where `unshare()` fails: no unprivileged user namespaces, or under TSan (its runtime thread gives EINVAL).
- Also tested on 2026-12-17 on a Void Linux musl VM (gcc 14.2.1, clang 21.1.8): its gcc has no sanitizer runtimes, and clang's TSan crashes at start there, so `make sanitize` and `make fuzz` need `CC=clang`, and `make tsan` cannot run.
