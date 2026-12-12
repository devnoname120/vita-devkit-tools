# Profile-guided optimization on PS Vita

Use this when CPU cost is spread across many functions built with Clang.
Profile-guided optimization (PGO) can change compiled code in the title,
loader, renderer or statically recompiled game. Unchanged guest binaries
and precompiled GPU programs are outside its scope. P2PF samples and Razor
traces help choose the workload. Clang needs separate instrumentation counts.

## Build the runtime

Run from this repository's root. Set `VITASDK` to the SDK root and
`LLVM_SRC` to the matching llvm-project source tree containing
`compiler-rt/lib/profile`. Put one LLVM release's `clang`, `llvm-ar` and
`llvm-profdata` on PATH. The Vita platform file was adapted from LLVM 21.1.8.
Check [missing newlib declarations](#missing-newlib-declarations) if your
SDK lacks `sys/mman.h`.

```sh
mkdir -p build/pgo
CC=clang AR=llvm-ar pgo/build-profile-rt.sh "$LLVM_SRC" "$PWD/build/pgo/libclang_rt.profile-vita.a"
```

[The build script](build-profile-rt.sh) targets Thumb, Cortex-A9, NEON
and hard-float. Check the toolchain and ABI of the rest of your build.
An enum-size warning at link time means objects disagree on enum layout.
If your SDK uses short enums, compile both the app and runtime with
`-fshort-enums`. For the script, replace `CC=clang` with a path to a
compiler wrapper that passes that flag. `CC` must name one executable.
The archive supplies the runtime. The application controls when to dump it.

## Train on the device

1. Preserve a **baseline release** with its unstripped ELF, revision,
   compiler flags, clocks and route. Disable any default profile in this
   baseline. Keep ThinLTO and other release settings equal between the two
   builds you will time.
2. In a fresh **training build**, compile the relevant C/C++ translation
   units with `-fprofile-instr-generate` and the same source and release
   defines. Link the archive after the instrumented objects and retain
   `__llvm_profile_runtime` with `-Wl,-u,__llvm_profile_runtime`. Use the
   normal Vita libraries and packaging steps. Check the ELF for
   `__llvm_prf_data`, `__llvm_prf_cnts` and `__llvm_prf_names` before launch.
3. Choose a small set of repeatable scenes, including a CPU-heavy scene
   and an ordinary one. Keep another route for independent verification.
   Log scene entry and a separate timeout outcome. A timeout before scene
   readiness does not qualify as a successful gameplay run.
4. By default the counts include startup. Waiting for scene readiness
   before starting a timer only delays the dump. For gameplay-only counts,
   call `__llvm_profile_reset_counters()` at a safe boundary after warm-up.
   Coordinate the instrumented threads around reset and dump. If startup
   matters, collect it deliberately as a separate workload.
5. **Dump explicitly before termination.** The [Vita shims](vita_profile_shims.c)
   omit the normal exit writer and do not support file-backed mapping.
   The app can use the following compiler-rt entry points with C linkage.

```c
#include <stdint.h>
void __llvm_profile_reset_counters(void);
uint64_t __llvm_profile_get_size_for_buffer(void);
int __llvm_profile_write_buffer(char *buffer);
```

Allocate a buffer for the reported size. Reject zero, allocation failure
or a size that would overflow the allocation after page rounding. Require
`__llvm_profile_write_buffer` to return zero. Write **exactly the reported
byte count** with `sceIoWrite`, handling partial writes and checking close.
Use a new path per run, such as `host0:/scene-a.profraw`. Wait for completion
before ending the session. Check the received size against the title log.
Keep short writes, failed launches and timeout profiles out of the merge.

[MH3's Vita writer](https://github.com/Grarak/mh3-wii/blob/919c8f75182e37fe22aae83a03e537aa55f60860/runtime/vita/platform.cpp#L57-L147)
illustrates memory blocks, chunked output and a readiness timer. Its launch
options are specific to that port.

## Merge and rebuild

From the host directory containing the two successful runs, check each
input, merge an explicit list and inspect the result.

```sh
llvm-profdata show scene-a.profraw
llvm-profdata show scene-b.profraw
llvm-profdata merge -o game.profdata scene-a.profraw scene-b.profraw
llvm-profdata show game.profdata
```

Check that counts are nonzero and the expected functions ran. Use
`llvm-profdata show --counts --function=NAME game.profdata` for a known
hot function. [LLVM sums counts by default](https://llvm.org/docs/CommandGuide/llvm-profdata.html).
A longer run or repeated startup can dominate the merge. Record scene
duration and any intentional weights.

Build a fresh **optimized release** from the same source. Remove generation
flags, dump code and the training runtime. Pass
`-fprofile-instr-use=/absolute/path/game.profdata` when compiling. Inspect
the actual compile commands and warnings about missing or stale profiles.
Recollect after substantial source or configuration changes. See the
[Clang instrumentation guide](https://clang.llvm.org/docs/UsersManual.html#profile-guided-optimization).

## Decide whether to keep it

[Alternate baseline and optimized releases](../docs/performance-cookbook.md#evaluate-an-optimization)
on the same Vita. Use the independent route as well as training scenes.
Report CPU ms per game step, render ms per packet, displayed intervals,
late frames, input latency and any regressions by scene. Exclude the
instrumented build from the timing comparison.

[MH3's earlier development-build comparison](https://github.com/Grarak/mh3-wii/blob/919c8f75182e37fe22aae83a03e537aa55f60860/docs/optimizations/cpu/pgo-and-thinlto.md#L33-L47)
reported 57.4 → 65.1 logical FPS but only 53.7 → 55.6 displayed FPS under
GPU pressure. Report recovered CPU headroom separately from display gains.
Those numbers do not establish the benefit of a different release profile.

## Missing newlib declarations

If compiler-rt 21.1.8 fails on a missing `sys/mman.h`, the implementation
in `vita_profile_shims.c` still needs declarations at compile time. For
this runtime alone, run the following from the repository root instead
of the first build command. The shim rejects file mappings and ignores
the protection and advice arguments. Keep these definitions local to
the profile build. Do not install them into the SDK or use them for the
application's own memory mapping.

```sh
mkdir -p build/pgo/compat/sys
cat > build/pgo/compat/sys/mman.h <<'EOF'
#include <stddef.h>
#include <sys/types.h>
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_SHARED 1
#define MAP_FIXED 0x10
#define MAP_FAILED ((void *)-1)
#define MADV_DONTNEED 4
void *mmap(void *, size_t, int, int, int, off_t);
int munmap(void *, size_t);
int madvise(void *, size_t, int);
EOF
C_INCLUDE_PATH="$PWD/build/pgo/compat" CC=clang AR=llvm-ar \
    pgo/build-profile-rt.sh "$LLVM_SRC" "$PWD/build/pgo/libclang_rt.profile-vita.a"
```
