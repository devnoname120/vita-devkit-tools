# Retail hardware verification

See [tested retail workflows](RETAIL.md#status) and the separate
[DevKit inventory](razor/parity/README.md). Check each item on the actual
retail target. Record model, firmware, build, loaded services, workload,
capture settings, loss counts and the evidence path. State which modes
passed and leave the others open.

- [ ] **OLED PCH-1000, firmware 3.65.** Check USB enumeration and service
  startup, application launch, VCP, panel sleep and wake, reset, profiling
  and return to normal retail operation. Keep these results separate from
  the PCH-2000 results.
- [ ] **Retail doctor.** Compare `vita-retail doctor --device --json` with
  the same boot's report, announced protocols and actual capture results.
- [ ] **Live GDB.** Verify attach, symbols, threads, stepping, resume and
  clean detach with a debuggable homebrew fixture.
- [ ] **Process and synchronization objects.** Compare thread IDs, owners
  and waiters with a known mutex and semaphore workload.
- [ ] **PMU counters.** Check per-thread event configuration, valid periods,
  drops and refusals using contrasting cache and compute workloads.
- [ ] **Wait profiling.** Verify sampled states and named wait objects
  against a controlled workload. Check PCLK timing across a clock rollover.
- [ ] **Controller recording and playback.** Match the title's observed
  button, analog and touch sequence to the recording and its timestamps.
- [ ] **Full GPU trace groups.** Check each of the 54 groups for counter
  activity, buffer fit, completeness and usable frame coverage.
- [ ] **GPU replay.** Verify scene selection and surface readback against
  a known capture within retail memory limits.
- [ ] **CPU PAMP/PTM.** Establish which paths can start, stop and return
  decodable scheduler and instruction records. Validate against known
  functions and the exact executable.
- [ ] **Sulpha audio.** Check target agents, event and PCM capture, timing
  and offline readback with a known audio fixture.
- [ ] **Native Razor HUD.** Verify module availability, metric selection
  and trace retrieval separately from the embedded pamgr recorder.
