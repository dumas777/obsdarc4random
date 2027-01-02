# Security review

Date: 2026-11-29. Scope: everything that is compiled into the library.

- **Upstream OpenBSD code**, in `upstream/`, unmodified except for `A4 FIX (#9)` in the first:
  - `arc4random.c` rev 1.58
  - `arc4random_uniform.c` rev 1.3
  - `chacha_private.h` rev 1.3
- **Port code**: `compat/arc4random.h`, `arc4random_port.c` and `include/arc4random.h`.

Result: the port had five bugs (#1, #4, #10, #11, #12), now fixed, and gained six hardening changes (#2, #3, #5 to #8). **One bug was found in the upstream code** (#9, on 2026-12-29), and is fixed here; the first review had missed it. Fixes are marked `A4 FIX (#n)` in the source, and each has a test that fails without it. Nothing was sent to OpenBSD.

## Findings

| # | Where | Severity | Status | Finding |
|---|-------|----------|--------|---------|
| 1 | port (`_rs_atfork_child`) | low (crash) | fixed | **A fork child could crash on half-initialised state.** A thread forks while another thread is inside its first arc4random call. `_rs_allocate()` stores `rsx` and then `rs`, but neither the compiler nor the CPU (aarch64 is weakly ordered) guarantees that order. So the child can see `rs` set and `rsx` still NULL, and its first call then dereferences NULL. The fix: the atfork child handler discards a half-made state, and the child maps a new one. Test: `fork_torn_init`. |
| 2 | port (`_rs_allocate`) | low (hardening) | fixed | **The key state went into core dumps.** A core dump (a crash, or `gcore` of a live process) contained the current ChaCha key, from which every later output of that process can be computed. OpenBSD has no equivalent flag here. The fix is `madvise(MADV_DONTDUMP)` on the state mapping. Test: `not_in_core_dumps`, which checks the `dd` VmFlag. |
| 3 | port (test hooks) | low (hardening) | fixed | **The test hooks were in the release libraries.** `arc4random_port_rsx()` (returns the key state), `arc4random_port_set_rsx()`, `arc4random_port_wipe()` and `arc4random_port_wipeonfork()` were compiled into every build. Hidden visibility kept them out of the shared library's exports, but in `libarc4random.a` they were ordinary global symbols that any object in a statically linked program could call, or clash with. Code in the same process can already read its memory, so this is hardening, not an exploitable bug. The fix: they are compiled only with `-DARC4RANDOM_TEST_HOOKS`, which only the test builds pass. Test: `check_no_hooks` (red with GNU `nm` and `llvm-nm` before the fix). Found in the review of 2026-12-03. |
| 4 | port (`_getentropy_fail`) | medium (predictable output) | fixed | **With no entropy, PID 1 of a PID namespace still got numbers.** When `getentropy()` fails, the port's `_getentropy_fail()` only did `raise(SIGKILL)`. Linux drops a SIGKILL that the init process of a PID namespace (a container's first process, `unshare -p -f`, a sandbox) sends itself, so the call returned, and upstream's `_rs_stir()` went on to key ChaCha from its uninitialised seed buffer: stack leftovers. With ASLR off, three runs printed the same numbers. It needs both a failing `getentropy()` (no `getrandom(2)`: a kernel before 3.17, or a seccomp filter that refuses it) and PID 1. The fix: `abort()` after the `raise()`, which never returns (where SIGABRT is dropped too, the C library ends with a fault, which the kernel always delivers). Test: `entropy_fail_pid1`, which makes new user and PID namespaces and skips, with a note, where it cannot (red before the fix with glibc and musl, both builds; also red with `raise(SIGABRT)` in place of `abort()`). The existing `entropy_fail` passed throughout: its runner forks, so it never ran as PID 1. Found in the review of 2026-12-17. |
| 5 | port (`_rs_atfork_child`) | low (hardening) | fixed | **Without `MADV_WIPEONFORK`, every fork child kept its parent's key until its first draw.** On kernels before 4.14 the atfork child handler only marked the state for replacement, and `_rs_forkdetect()` zeroed it at the child's first call. Until then the child held the parent's ChaCha key and buffered keystream, from which the parent's next output can be computed, readable in the child's memory or its core dump. The handler now zeroes the state at once, as the kernel's wipe would; the check at the first call stays, for raw clones. Found while porting the same fix from obsdmalloc (its OBM FIX #26, 2026-12-22, red on Solaris). Test `fork_state_cleared` (red in the `_nowipe` build before). |
| 6 | build | low (hardening) | fixed | **The library was built without the CPU's branch protection.** OpenBSD builds its libc, arc4random included, with landing pads for indirect branches and checked return addresses. The build now adds the nearest that gcc and clang offer, where they accept it: `-fcf-protection=full` on x86_64, `-mbranch-protection=standard` on aarch64 (`make HARDEN=0` builds without). Processors without support ignore it. A program gets x86_64's shadow stack only if every library it loads is built for it, so this one could have kept it off. Test: `check_branch_protection` (`tests/check_branch.sh`). |
| 7 | upstream (`chacha_encrypt_bytes`) | low (hardening) | fixed | **The key stayed on the stack.** ChaCha's function leaves the key words in its dead stack frame, where a later disclosure of stack memory in the same thread, a fork child or a core dump could show them, and with them the output up to the next refill. The first reviews had only noted this. The stack below is now cleared after every run. Taken over from obsdmalloc (its OBM FIX #51). Test: `no_key_on_stack` (96 words found by 20 draws before). |
| 8 | port (`_rs_allocate`), upstream (`rs_have`) | low (hardening) | fixed | **The state had no guard pages, and its count was not checked.** OpenBSD's kernel places every mapping at random; Linux puts the program's next one right below the last, so an overflow or over-read of the program's own buffer could reach the key, or the count `rs_have`, which says where the next bytes are read and then cleared: overwritten, it made the next call clear memory at an address of the attacker's choice. The state now lies between two inaccessible pages, and a count that cannot be right kills the process. Taken over from obsdmalloc (its OBM FIX #52). Tests: `state_guarded`, `state_spoiled`, `state_spoiled_buf`. |
| 9 | upstream (`arc4random`, `arc4random_buf`) | medium (repeated or predictable output) | fixed | **A child forked by a signal handler in the middle of a call could repeat its parent's random bytes, or worse.** The handler interrupts `arc4random()`, calls `fork()`, and the child returns from the handler into the interrupted call. If that was just taking a new seed, the child put its parent's seed into its own state: parent and child then drew the same bytes (reproduced: identical output). If it was handing out bytes, the child went on with a state that the kernel had zeroed meanwhile: the rest of the call came from a known key, `rs_have` wrapped below zero, so that memory after the buffer was handed out and cleared (reproduced: a crash), and `rs_count` could wrap too, by reading, so that the child would never have taken a seed of its own. A child that execs, exits, or stays in the handler was never affected, and a signal must arrive within microseconds. OpenBSD's code has the same gap (`MAP_INHERIT_ZERO` clears the state, not what the interrupted code holds); by reading, not tried there. Now each call notices at its end that it is running in a new child, throws the state and the bytes away, and draws again. Tests: `fork_in_seed`, `fork_in_reseed`, `fork_in_draw`, each also with a raw `clone` (`_raw`), and with a handler that draws itself (`_nested`). Found on 2026-12-29 while looking at OBM FIX #75 of obsdmalloc, which refuses such a `fork()`. |
| 10 | port (`_rs_atfork_child`, `a4_draw_end`, `_rs_forkdetect`, `a4_draw_begin`) | medium (predictable output) | fixed | **A signal at the wrong moment in a new child could make its random numbers predictable.** The state was cleared counts first and key last. A signal handler that comes in between and draws (which it must not), or that calls `fork()` in a program whose own child handler (`pthread_atfork()`) draws, which is allowed, puts a new key and new counts there; then the rest was cleared. The counts now vouched for a key of zeros: the next calls returned zeros, then output that anyone can compute, for 1 to 2 MiB. The signal must arrive within some 25 instructions. Reproduced with a signal at every instruction of the child handler, with the code from before #9 too. Now the key and the bytes are cleared first, the counts last. Also: the state is mapped before the first seed is fetched, not after it, so that a child which is PID 1 of its namespace, like its parent, still finds something wiped (reproduced: the same two numbers in both); and the check of #8 also refuses counts that are only a little too large. Tests: `clearing_interrupted`, `fork_while_clearing`, `first_draw_pid1`, `state_spoiled_little`, `state_spoiled_count`. Found by the check of #7 to #9 on 2026-12-30. |
| 11 | port (`_rs_allocate`) | low (crash) | fixed | **A child forked during the very first call could crash.** The pointer to the counts says that the state is there, and was meant to be stored last, but nothing kept the compiler from storing it first, as gcc does with `-O3` and `-Os`, and for ppc64 with `-O2`. If a signal handler called `fork()` between the two stores, and the program's own fork handler drew in the child, the child used the other pointer, which was not set yet. The window is a few instructions, once in a process; no output was repeated or predictable. Older than #10, whose earlier mapping brought it to more builds. Test: `state_stored_last`, which steps through the machine code (red with gcc in the `nowipe` build before). Found by the check of #10. |
| 12 | port (`_getentropy_fail`) | low (availability) | fixed | **With musl, a child without random bytes ended its healthy parent.** When `getentropy()` fails, the process ends itself with `raise(SIGKILL)`. musl's `raise()` signals the thread ID that it remembers. In a child made by a bare `clone(2)`, past the C library's `fork()`, that is the parent's thread, and `SIGKILL` ends all of the parent. Now `kill(getpid(), SIGKILL)`. No number was handed out: the child ended in `abort()` after that. Test: `entropy_fail_raw_child` (red with musl before). The same flaw was found in obsdmalloc by a review. |
| — | tests only | — | fixed | A data race on the stop flag in `fork_threads` (`volatile` replaced with `atomic_int`), found by TSan. A file and memory leak on an error path of the fuzzer's replay, found by scan-build. `link_test` (2026-12-17) checked the functions' addresses, which in a program not built as PIE (Rocky Linux's default) are stubs in the program, so it failed there with the library working; it now checks where the calls bind (`dlsym(RTLD_NEXT)`). |

## Upstream code: reviewed

These items were checked by hand, then confirmed by fuzzing against an independent model (see Methods). They hold for a call that runs from its start to its end in one process; for one that a `fork()` cuts in two see #9.

- **Keystream accounting** (`rs_have`, `rs_count`, `_rs_random_buf`, `_rs_random_u32`): no out-of-bounds access, and no reuse of keystream. Every returned byte equals the specification's ChaCha20 keystream, and the state matches the model after every call.
- **Backtracking resistance**: returned keystream is zeroed at once. The key is replaced (`_rs_init` from fresh keystream) on every 1 KiB refill, and the seed is erased with `explicit_bzero`. Both are covered by tests.
- **Reseeding**: after `REKEY_BASE` plus a random fuzz (1–2 MiB) of output, the generator reseeds from `getentropy`. The fuzz is drawn from the new keystream, so the reseed point can't be predicted. `rs_count` arithmetic cannot underflow (`<=` checks before subtracting).
- **`arc4random_uniform`**: correct rejection sampling. `-upper_bound % upper_bound` is defined unsigned arithmetic equal to 2^32 mod bound. There is no modulo bias, and the loop ends with probability greater than 1/2 per try.
- **`chacha_private.h`**: correct 64-bit block counter carry; byte-wise little-endian loads and stores, so no unaligned access. gcc `-fanalyzer` reports a NULL dereference of `ctarget` (line 210). This is a **false positive**: `ctarget` is set whenever `bytes < 64` at the top of the same iteration, and it is only dereferenced when `bytes < 64`.
- **Integer sanitizer** (`-fsanitize=integer`): it reports the additions, rotations and negation in ChaCha and `arc4random_uniform`. These are deliberate, well-defined unsigned wraparound, not bugs.
- **Failures fail closed**. If `getentropy` fails, the process gets `SIGKILL`, and where a PID namespace's init drops that, `abort()` (#4): no weak fallback. If the state cannot be mapped, the process calls `_exit(1)`. This is upstream behaviour, kept on purpose: a library must not return predictable numbers. It is, though, a silent exit.
- **Informational**: after a reseed, the 4 keystream bytes used for the reseed interval stay on the stack (`rekey_fuzz`). They come from a keystream block that is thrown away and reveal nothing about any output.

## Port code: other points checked

- **Fork safety.** The kernel wipes the state in every child, including a raw `clone` (`MADV_WIPEONFORK`, the counterpart of OpenBSD's `MAP_INHERIT_ZERO`). The fallback (pid check plus atfork flag, which zeroes state as the kernel would) is tested in a separate build.
- **Fork while locked.** The child reinitialises the mutex, and the port takes no lock before fork, so it cannot deadlock against the program's own atfork handlers. In the child, state written mid-update by another thread is always discarded before use.
- **Thread cancellation.** No lock is left held: the only call made under the lock that could be a cancellation point is `getentropy`. musl 1.2.6 disables cancellation around `getrandom` (checked in its disassembly), and glibc 2.41 issues the syscall inline without a cancellation point. glibc before 2.36 was not checked here.
- **Exports.** Exactly the three public functions; the test hooks are hidden. `check_exports.sh` checks this with GNU `nm` and with `llvm-nm`.

## Residual risks (documented, not fixed)

- **Kernels older than 4.14, raw `clone`, and pid reuse.** In the fallback mode, a child created by a raw `clone` (which skips atfork handlers) is detected only by its pid. If the state's recorded pid belongs to an exited process and a new child happens to receive that pid, the child could repeat the old process's later output. This needs a pre-4.14 kernel, raw clone and pid reuse together. A new PID namespace does the same without pid reuse: a raw `clone` with `CLONE_NEWPID` made by a namespace's PID 1 gives a child that is PID 1 too.
- **A `fork()` in the last instructions of a call.** Each call looks at its end whether it is running in a new child (#9). If a signal handler forks after that look, but before the caller has its number, parent and child both get that number, as if the `fork()` had come right after the call. Later calls differ.
- **`_Fork()` or a raw `clone` while another thread is in a call.** No fork handler runs in such a child, so the lock stays held there, and the child hangs at its first call. The same as upstream. `fork()` is not affected.
- **A prepare or parent handler that draws, when the `fork()` interrupted a call.** It waits for the lock that its own thread holds: a hang. As with any call from a signal handler, which this is; a child handler may draw.
- **A few bytes in registers.** After a call, up to three words of output that was not handed out yet can remain in processor registers, and the dynamic linker may store them on the stack when it binds a function for the first time. No key material was found there.
- **Atfork registration failure.** If `pthread_atfork` fails (out of memory at load time), a child forked while another thread holds the lock can deadlock. This is a hang, not a predictable output.
- **Same as upstream.** The functions are not async-signal-safe: a call from a signal handler can deadlock. They must not be used in a `vfork()` or `CLONE_VM` child.
- **`getentropy` needs `getrandom(2)`** (Linux 3.17+). On older kernels every first call kills the process.

## Review of 2026-12-03 (aarch64)

The first run on aarch64 (an 8-core Chromebook, Linux, 4K pages, 48-bit addresses): `make gnu-test` and `make llvm-test` in Alpine (musl, gcc 15.2, clang) and Debian (glibc, gcc 16.2, clang 23 + lld) all passed. The code was reviewed again by hand. gcc 16 `-fanalyzer`, clang 23 `-Weverything` and clang 23's analyzer found nothing new: the same `ctarget` false positive and unterminated ChaCha constant as above, the `memset`/`memcpy` "insecure API" notes, and C++-only notes. One finding, #3 (hardening).

Also noted, not changed:

- **Key material left on the stack** (fixed since, #7). `chacha_encrypt_bytes()` keeps the key words in local variables (`j4`..`j11`) that it does not clear, so a later stack disclosure in the same thread could reveal a recent key, and with it the output until the next refill (at most 1 KiB, as the key changes on every refill). The same as upstream and as OpenBSD's own libc.
- **Snapshots and clones of a whole process or VM** (CRIU, VM snapshot restore) repeat the stream, since nothing tells the generator. The same as upstream. Linux 6.11+'s vDSO `getrandom()` handles VM forks; this library does not use it.
- **Not locked in memory.** The state is not `mlock`ed and can be swapped out, as on OpenBSD.

## Review of 2026-12-17 (PID namespaces)

One finding, #4: with no entropy, `_getentropy_fail()` returned in a PID namespace's init. It was reproduced on Debian 13 under WSL2 (glibc 2.41, Linux 6.18) by running a program whose `getentropy` fails as PID 1 (`unshare -r -p -f`), and the new test was red before the fix there and on Void Linux (musl 1.2.6, Linux 6.18). After the fix, as PID 1, the process dies of SIGSEGV on both (each C library's last resort once SIGABRT is dropped too).

Run after the fix, on x86_64:

- Void Linux, musl 1.2.6, gcc 14.2.1 and clang 21.1.8 + lld: `make gnu-test`, `make llvm-test`, `make sanitize CC=clang`, and `make fuzz CC=clang` for 20 s all passed. Void's gcc has no sanitizer runtimes (no `libasan`, `libubsan` or `libtsan`), and clang's TSan crashes at start on musl, the old code too, so `make tsan` cannot run there.
- Rocky Linux 10.3, glibc 2.39, Linux 6.12, gcc 14.4.1 and clang 22.1.8 + lld: `make gnu-test`, `make llvm-test`, and `make tsan` and `make sanitize` with each compiler (ASLR on) all passed, and `make fuzz CC=gcc` for 20 s. `link_test` had failed there with both compilers, the old code too: they build programs that are not PIE by default (see "tests only" above).
- Debian 13 under WSL2, glibc 2.41, gcc 14.2.0: `make gnu-test` and `make sanitize` passed; `make tsan` passed with ASLR off (`setarch -R`). With ASLR on, gcc 14's TSan stops at start under this kernel ("unexpected memory mapping"), the old code too. Under TSan `entropy_fail_pid1` skips: the runtime's thread makes `unshare(CLONE_NEWUSER)` fail with EINVAL. No clang there.
- Not run this time: Alpine, aarch64.

## Runs of 2026-12-27 (aarch64)

Tests only, no new review: the first recorded run of #4 and #5 on aarch64, at 914e49c on the same Chromebook as above (Linux 7.2, 4K pages), in Debian sid (glibc 2.44, gcc 16.2, clang 23.1.8 + lld) and Alpine 3.25 (musl 1.2.6, gcc 15.2, clang 23.1.6 + lld).

- `make gnu-test` and `make llvm-test` passed in both. `entropy_fail_pid1` (#4) skips in a chroot, where the kernel allows no new user namespaces, so it was run apart, outside a chroot: it passes in both builds, with both compilers, on both C libraries.
- The suite under ASan+UBSan (`make sanitize`) and under TSan (`make tsan`), with ASLR on, passed with both compilers on Debian and with clang on Alpine, where clang's TSan does run, unlike on Void. Alpine's gcc has no sanitizer runtimes.
- The differential fuzzer found nothing, 60 s for each run: the built-in driver under ASan+UBSan (gcc and clang on Debian, clang on Alpine) and under trapping UBSan (gcc on Alpine); libFuzzer with ASan+UBSan and with MemorySanitizer (clang, on both). On Alpine, libFuzzer ends with a LeakSanitizer report of 56 bytes from its own memory-watching thread (`fuzzer::StartRssThread`), which was suppressed by name.

## Review of 2026-12-29

Three findings, #7 to #9, from comparing this code with the review of obsdmalloc's generator. Checked and not needed here: the lock cannot fail on Linux (a default mutex); Linux passes `MADV_DONTDUMP` on to fork children, which Solaris does not. Not done: sealing the state's mapping with `mseal(2)`, as obsdmalloc does. A sandbox set up before the first call may kill the process for a system call it does not know, and a library for any program must not risk that.

Cost: `arc4random()` takes 16 ns instead of 10, `arc4random_buf()` of 32 bytes 60 ns instead of 55 (i5-12400 under VirtualBox, gcc and clang).

Run on Debian 13 (glibc 2.41) and Alpine 3.25 (musl 1.2.6), x86_64: `make gnu-test` and `make llvm-test` on both, `make sanitize` with gcc and `make tsan` with clang on Debian. Under TSan the three `fork_in_draw` tests are skipped: TSan reports a `fork()` in a signal handler. Each fix was broken on purpose (eight changes), with and without the kernel's wipe: all were caught.

## Check of these fixes, 2026-12-30

A reader who had not written them went through #7 to #9, with a signal at every instruction of a call (inside ChaCha's rounds, at every 211th in some runs): each kind of call, a first, an ordinary and a reseeding one, `fork()`, `_Fork()` and `clone`, 20 builds of gcc and clang, glibc and musl, with and without the kernel's wipe. In about 1.67 million children no byte was repeated, and none crashed or hung; the code from before #9 failed in 62 of 64 settings. Two forks within one call, one in the other's child, showed #10, which was then seen to be older than that. With its fix, the same programs find nothing, but for a crash in the first call that led to #11; with that fixed too, nothing. The order in which the state is cleared was checked in the machine code of 28 builds. The limits it noted are under "Residual risks".

Run with the code up to #11, gcc and clang each: `make test` on x86_64 (Debian 13 and Alpine 3.25), on a Raspberry Pi 4 (aarch64, Debian 13) and on a riscv64 board (Debian 13 and Alpine 3.25); `make sanitize` with gcc and `make tsan` with clang on x86_64. Everything passed. Thirteen changes that break the fixes were all caught. On the boards `no_key_on_stack` first failed with clang: the test found its own copy of the key, which clang keeps in registers there. It now holds the key in a changed form only.

## Runs of 2026-12-30 (ppc64 and aarch64)

Tests only, with the final code (up to #12), gcc and clang each: `make test` with `-O2`, `-O3` and `-Os`, `make sanitize` and `make tsan` (with musl the last two with clang only). Everything passed.

- The first runs on ppc64 (big-endian, ELFv1): a T1040 board (e5500, Linux 6.18), with Debian sid (glibc 2.44, gcc 16.2, clang 23.1.8) and Gentoo (musl 1.2.6, gcc 16.2.1, clang 23.1.8). `state_stored_last` (#11) first failed there: this kernel accepts `PTRACE_SINGLESTEP`, but does not stop the program, with or without this library. The test skips there now. The order of the two stores was read in the machine code instead: right with gcc and clang at `-O1`, `-O2`, `-O3` and `-Os`; without the fix, wrong with gcc at `-O2` and `-O3`.
- aarch64: the Chromebook of 2026-12-27, with the same systems and compilers. `state_stored_last` passes there, and still fails with the two stores swapped.
- Again with #12, `make test`, gcc and clang: x86_64 (Debian 13 and Alpine 3.25), the Raspberry Pi 4 (Debian 13) and the riscv64 board (Debian 13 and Alpine 3.25). Everything passed. `state_stored_last` skips on the riscv64 board, whose kernel cannot step through a program.
- aarch64 with 64 KiB pages (Ubuntu 26.04, Linux 7.0, glibc 2.43, gcc 15.2, clang 21.1) and with 16 KiB pages (Debian 13, Linux 6.12, glibc 2.41, gcc 14.2, clang 19.1), in VMs, each also with Alpine 3.25 (musl 1.2.6, gcc 15.2, clang 23.1) in a chroot: everything passed, `state_stored_last` (#11) and `entropy_fail_raw_child` (#12) 25 more times in each of the eight builds. Broken on purpose, both were caught: with the two stores swapped in all eight builds, with `raise()` in the four with musl. Without the barrier of #11 gcc stored them the wrong way round with 64 KiB pages too (glibc `-O2` and `-Os`, musl `-O3` and `-Os`), and with 16 KiB (`-O3` and `-Os`, both). With 16 KiB pages these kernels have 47-bit addresses, which ThreadSanitizer supports only since clang 24: `make tsan` ran there with clang 24 and glibc only.
- `entropy_fail_pid1` ran on the T1040 board with glibc, and passed. In the chroots (musl on that board, both on the Chromebook) no new PID namespace can be made, and it skips.

## Runs of 2027-01-02 (aarch64)

Tests only, at a50f1e1 (the code up to #12), on the same Chromebook (Linux 7.2, 4K pages), in Debian sid (glibc 2.44, gcc 16.2, clang 23.1.8 + lld) and Alpine 3.25 (musl 1.2.6, gcc 15.2, clang 23.1.6 + lld), gcc and clang each. Everything passed.

- `make test` with `-O2`, `-O3` and `-Os` in all four builds; `make sanitize` and `make tsan` in all but musl with gcc, which has no sanitizer runtimes.
- The fuzzers found nothing, 60 s for each run: the built-in driver under ASan+UBSan (with musl and gcc under trapping UBSan), and with clang libFuzzer with ASan+UBSan and with MemorySanitizer. libFuzzer's own 56 bytes on Alpine were suppressed by name again.
- `state_stored_last` (#11) and `entropy_fail_raw_child` (#12) passed 25 more times in each build. Broken on purpose, both were caught: with the two stores swapped in all four builds, with `raise()` in the two with musl (glibc's `raise()` does not have the flaw). Without the barrier of #11, gcc stored them the wrong way round with glibc at `-O2`, `-O3` and `-Os`, and with musl at `-O3` and `-Os`; clang never did.
- The chroots allow no new PID namespace, so the suite, linked statically, also ran outside them, in all four builds, with and without the kernel's wipe: `entropy_fail_pid1` (#4) and `first_draw_pid1` (#10) passed, the latter with the wipe only (without it, it skips: see the residual risks).

## Runs of 2027-01-02 (amd64)

Tests only, at a50f1e1 (the code up to #12), on Debian 13 x86_64 (Linux 6.12, glibc 2.41, gcc 14.2, clang 19.1), gcc and clang each. Everything passed.

- `make gnu-test` and `make llvm-test`; `make sanitize` and `make tsan` with clang.
- The fuzzers found nothing: the built-in driver under ASan+UBSan for 30 s, and with clang libFuzzer for 60 s and its MemorySanitizer build for 30 s.
- `first_draw_pid1` (#10) skipped in the build without the wipe, as it should (see the residual risks).
- Not on FreeBSD: the library is for Linux only and stops with `#error` elsewhere, where libc has arc4random of its own.

## Methods

- **Manual review** of all compiled code.
- **Static analysis**:
  - clang 19 scan-build with the `security`, `alpha.security`, `alpha.core`, `alpha.unix`, `optin.portability` and `alpha.deadcode` checkers. Apart from #1's test-code leak, only `memset`/`memcpy` "insecure API" notes, which are noise.
  - gcc 14 `-fanalyzer`: one false positive (above).
  - clang `-Weverything` and gcc `-Wall -Wextra`: clean, apart from gcc 15's `-Wunterminated-string-initialization` on ChaCha's intentionally unterminated 16-byte constant in upstream.
- **Differential fuzzing** (`tests/fuzz_model.c`). Inputs are sequences of `arc4random_buf` (0 bytes to 3 MiB, crossing reseeds), `arc4random`, `arc4random_uniform` and fork-style state wipes. Each output and the full internal state are compared with a model whose ChaCha20 is written from RFC 8439. Mutation-checked: four planted accounting bugs were each caught within seconds. Two equivalent mutants survive: the counter carry, which needs 2^32 blocks while the key changes every 16, and `>=` vs `>` in the rejection test, which differs only with probability 2^-32.
  - libFuzzer with ASan+UBSan, 15 min (clang 19, glibc).
  - libFuzzer with MemorySanitizer, 15 min (clang 19, glibc).
  - The built-in driver with trapping UBSan on Alpine (musl 1.2.6), 10 min each, under gcc 15.2 and under clang 22 + lld.
  - After the fixes, 2 more minutes each on the final code.
- **Dynamic testing**: the unit suite under ASan+UBSan, and under TSan with both gcc and clang. `make gnu-test` and `make llvm-test` run on the host and in Alpine.
