## Porting log (code-level)

This records how the chain reached its current state, including the actual
mechanism changed at each stage rather than only commit titles. `tool/patch.py`
is the generator: it reads the pristine 5.15 reference in
`upstream/CVE-2026-99491/` and applies asserted substitutions (`count(...) !=
1` fails the build) to produce `tool/src/*`. `tool/build.sh` re-runs it before
every build, so exploit/tool edits belong in `tool/patch.py`, not only in the
generated `tool/src/` copies. Commit ids below follow the working history from
the initial release through the current `feat/trace-verified-reclaim-avc` tip
(`b18a8e2`, based on `fix/avc-hybrid-fallback` `ed07bc5`); existing branch
tips were kept unchanged.

### 1. diting baseline (`e99fdc6`)

Ported the public 5.15 wacom/uhid chain to the 5.10.246 build (released under the initial diting name; the 5.10.246 offsets and symbol addresses were derived from the garnet `vmlinux.elf`):

- KASLR leak through the forged ToolSerial usage array (`CVE-2026-98499`);
  indices 2288/2289 read the two halves of
  `uhid_device_add_worker.cfi_jt`.
- Credential discovery through the writable `kmem/rss_stat/trigger` and the
  per-CPU raw trace ring, matching `prepare_creds`/`security_prepare_creds`
  allocation sizes and call-site low bits.
- Direct UAF write through the freed sibling `input_dev` and the kmalloc-2048
  skb reclaim, with the SYN zero-word and switch-word variants.
- `avc_node` flag patch to let the child write `enforce`, then the in-process
  rootserver; KernelSU v3.3.1 was initially loaded with the 226+1 symbol table.
- Shizuku-based Android front end and the shell runner. The 2026-12-12 retail
  logs in this repository (success and failure) were produced on a garnet device;
  diting has no recorded on-device run.

### 2. Garnet target gate and artifact split (`1c2e93e`, `82f37c6`, `4a6b153`)

- `MainActivity` preflight and `tool/run.sh` now accept only
  `ro.product.device` `diting` or `garnet` and reject any other product; the
  app label was renamed to Diting/Garnet Root (`82f37c6`). This is a gate
  change, not by itself a device port verification.
- `4a6b153` added `port/garnet-5.10.246.kallsyms.txt` from the garnet
  `vmlinux.elf` (143,274 symbols, base `0xffffffc008000000`), and
  `scripts/update-manager.py` resolves new manager symbols against that dump.
- `port/garnet-5.10.246.profile.json` is a separate profile with `verified: 1`
  and a `garnet_evidence` block: all 13 `sym_*` addresses and all 275 entries
  of the shared symbol table resolve at the same addresses in the garnet dump;
  `cred_jar` size `0xa8`, the `prepare_creds` return site `0x18585c`, the LSM
  blob return site `0xbc868` (stored at cred `+0x78`), and the `avc_alloc_node`
  return site `0xc44e0` were checked in the garnet ELF disassembly. The ELF
  has no DWARF/BTF, so structure field offsets remain the shared 5.10.246
  layout rather than an independent garnet type derivation; the 2026-12-12
  garnet device run confirms the chain works with those values.
- `ksu/ko_syms_5.10.246-garnet-diting.txt` is the single symbol-table asset
  (renamed to include the garnet target for explicit provenance), with
  `app/build.sh`, the app asset name, `scripts/fetch-assets.sh`,
  `scripts/update-manager.py`, `tool/run.sh`, and CI workflows updated together.
  Details and limits are in [`garnet-5.10.246.md`](garnet-5.10.246.md). The
  2026-12-12 on-device success and panic/reboot logs are all from garnet.

### 3. KernelSU-Next v3.4.2, symbol growth, loader and manager selection

- `5467eb9` moved the pinned downloads from official KernelSU v3.3.1 to
  KernelSU-Next v3.4.2 in `scripts/fetch-assets.sh` and `app/build.sh`, added
  four symbols (`ktime_get_with_offset`, `ns_to_timespec64`, `uts_sem`,
  `vfree`), and made `GRANT_ROOT` run before userspace install/late-load.
- `2411383` added 21 BakaSU symbols (252 total); `e76a9f8` made the
  manager-update CI inspect every manager `kernelsu.ko`, resolve missing
  undefined symbols from the checked-in kallsyms, append them, and refresh
  `SYMS_SHA`. Follow-up auto-add commits (`08a6079`, `f54c149`, `fede950`,
  `885a2fd`, `baa86c4`) brought the table to its current 275 entries. The
  build workflow repeats that completeness check for all bundled managers.
- `ksu_boot.c`/`ko_patch.c`: the LKM is patched in the parent before the
  child's fsuid becomes 0 (`ksu_preprepare_module`), because the child cannot
  create files in the 0771 `/data/local/tmp`; `ko_patch` resolves imports to
  absolute `link_addr + slide`, fixes vermagic, and appends `init_cred`.
- `f0125ef` added `--ksud-mode finit_module|late-load`; `872e84f` passes the
  mode through `/data/local/tmp/ksu.cfg` because the re-exec'd wait child does
  not inherit a later parent environment change; the child validates the token
  and sets `KSUD_MODE`. `finit_module` runs `ksud install`; `late-load` runs
  `ksud late-load --kmi <derived> --allow-shell`, deriving the KMI from
  `uname().release` rather than trusting a procfs file. `c90e51d` made the
  loader execute `ksud` directly with `execv`/`run_capture` instead of a
  shell/`su` loop, and checked `restore_enforcing()` and each user-space
  setup step (`10edb58`).
- `d4fec50` introduced dynamic manager package naming through
  `/data/local/tmp/ksu-pkg.txt`; `8fc16cb` and `ff31546` made the app choose a
  manager from `assets/manifest.json`, pass its package name to `ksu_boot`,
  and extract `libksud.so` from that installed manager APK at runtime (trying
  `lib/arm64-v8a/libksud.so` and `lib/arm64/libksud.so`). The app requires the
  manager to be installed, validates the package string, checks the installed
  version against the manifest, and pushes the extracted `libksud.so` through
  the verified byte-transfer path; `ensure_ksud()` copies it to `/data/adb/ksud`
  and relabels it. `find_manager_apk()` has a known-package fallback scan under
  `/data/app` for the no-pkg-file path.
- Device-owner confirmation: all manager updates on the `manager-update`
  branch work on garnet, including manager selection, extraction of the
  matching `libksud.so`, and module/userspace loading with all bundled
  managers (BakaSU, FinaSU, NovaSU/Nova, KernelSU, KernelSU-Next). The
  detailed log checked in here is KernelSU-Next v3.4.2 at commit `606471e`.

### 4. Heap spray, CPU affinity, and timing hardening

- `3cdb42d` drains the previous kmalloc-2048 skbs before the next UAF write
  and changed the app defaults to spray `16384` over `1200` ms. `24c146d`
  initially released/recreated socketpairs for a full drain; `456e917` used
  the same idea in the AVC retry path, and `9ba1d50` settled the direct UAF on
  `spray_drain()` only. Final `spray_drain()` loops non-blocking `recv()` per
  socket until `EAGAIN`, freeing every queued skb; `c80af9a` removed the
  10-read cap from `62447a5`/`e9f6b6a` because it left about 480 KB per pair
  queued at the default 16384 spray, filled the socket and made the blocking
  `spray_fire()` write stall in allcand/percan loops. `c80af9a` also dropped
  the no-op AVC timeout check while keeping `avc_t0_ms` for the `[timing]`
  totals.
- `8ff171e` added `--cpu` range/list parsing (`0-7`, `0,2`, etc.) into the
  0..7 bitmask, set the parent affinity, verified the read-back mask, and let
  the re-exec'd child inherit it.
- `75d365a` and `fce4e8f` read cred trace data from all CPUs and deduplicated
  pending cred pointers; `e73e7ef` and `8d6ade8` first did all-CPU AVC trace
  reads. Later `5c86d80`/`b2cc9e5` narrowed child B to pin on one allowed CPU
  with exact read-back and read only that CPU's raw ring, because the trigger
  allocation and the ring read must be on the same per-CPU trace buffer. The
  child pre-warms the enforce-file open and tracefs writes outside the window,
  then brackets the `0` write with 1 ms guards.
- `81f7e1a` made `direct_uaf_write_ex()` pin and verify a CPU before
  `spray_drain()` and `uhid_destroy()`, so the target is freed on a known CPU
  after the old skbs are drained. `dba167e` fixed the follow-on mistake: the
  single-CPU pin is restored to the caller's saved mask immediately after
  `uhid_destroy()` and before `spray_spread()`, because `spray_fire()` spreads
  allocations only over CPUs in the current mask; leaving the pin active
  confined the reclaim spray to one CPU and could miss a slot freed on another
  CPU's slab.
- `spray_fire()` distributes writes across verified CPUs in that mask (single
  CPU fast path when only one bit remains); `spray_spread()` splits the spray
  into 384-message chunks scheduled against absolute `CLOCK_MONOTONIC`
  deadlines (`sleep_until_us()`/`nanosleep`), so earlier chunk latency does not
  accumulate and stretch the total spread.
- `b2cc9e5` added exact CPU pin read-back (`pin_cpu_exact` checks a singleton
  mask) with `pin_cpu_preferred()` fallback, EINTR-safe exact sleeps, and cut
  the post-trigger wait to a 1 ms `UAF_TRIGGER_GUARD_MS` guard (5.10.246's
  `uhid_char_write` reaches `hid_input_report()` synchronously). `0a420cc`
  made percan abort immediately on a failed UAF write instead of continuing
  on a possibly bad node. The preserved
  `feat/timing-affinity-hardening` tip is `0a420cc`.

### 5. AVC modes, per-stage schedule, and hybrid candidate lifecycle

The AVC endgame first zeroes fsuid via a SYN write at `R+0x1c`; the child opens
the root-owned enforce file through its owner DAC bits, and its denied write
under the kmem trace allocates a 72-byte `avc_node` at the checked call site.
The parent patches `node+28` (`AVD_FLAGS_PERMISSIVE`) with the switch word and
the child retries its own write to prove the decision is allowed.

- `f44377f` introduced the newest-candidate-only patch path (avoiding
  `file:write` xp_node risk) and four rounds; `b6e31de` exposed the four modes
  (`newest`, `allcand`, `percan`, `classic`) and attempts, and `9e1aa92`
  clamped/honored `--attempts` (1..16, default 4) for the non-hybrid round
  loop.
- `2501c35` added `--patch-delay` (default 30 ms); `8d729a7` allowed 0 ms and
  added per-round `[timing]` diagnostics; `e593b07` switched the delay to
  exact `nanosleep` and clamped the range (final clamp 0..500 ms).
- `316dcbf` added `--avc-schedule mode[:N][:delay],...` (default delay uses
  `--patch-delay`), `062e75b` added the per-entry delay, and `885286c`/
  `3f7bc69` exposed structured schedule rows in the UI. The schedule is
  expanded to at most 16 stage entries; each entry is one round. An empty
  hybrid field falls back to the single AVC-mode spinner. Four examples used
  to rotate stages across boots (stored in the UI schedule field / prefs):
  `newest:2:30,allcand:1:30,percan:1:30,classic:1:30` (Boot 1),
  `allcand:2:30,percan:1:30,classic:1:30,newest:1:30` (Boot 2),
  `percan:1:30,classic:1:30,newest:1:30,allcand:1:30` (Boot 3),
  `classic:2:30,newest:1:30,allcand:1:30,percan:1:30` (Boot 4).
- Mode behavior in the current code: `newest` patches the newest candidate
  only; non-hybrid rotates its index across rounds (`057118a`) and retries
  that node up to four times (`a7f2b1f`), while `9ffd6db` preserves immediate
  abort when the UAF write itself fails. `allcand` writes every collected
  candidate (up to 8), waits the stage delay, then checks enforce once.
  `percan` walks newest-first with two tries per candidate and aborts on a
  failed write (`0a420cc`). `classic` writes one node. A failed non-hybrid
  `allcand` round can see `candidates=0` on the next round (the AVC decision
  is cached and non-hybrid has no key invalidation); this was observed in the
  first 2026-12-25 `allcand` attempt (see verification limits below).
- Earlier hybrid revisions (`316dcbf`/`aaa1a65`) gave each scheduled entry one
  attempt and cached the last candidate list when a repeat trigger found no
  fresh allocation. `4069946` replaced the cache with a fresh candidate per
  stage: each failed stage invalidates the key word(s) of the candidate(s) it
  used with a SYN zero store, remembers up to 8 in `avc_pending`, and the next
  B trigger retries (up to 5 trigger attempts total) after invalidation until
  the tracer reports a candidate not already in `avc_used[128]`. If no fresh
  candidate appears, it stops rather than reusing a possibly stale node. On
  overall AVC failure the parent stops the child and exits without tearing down
  devices or spraying again, so a half-patched node is not triggered a second
  time. The empty-schedule path remains the non-hybrid modes and defaults.

### 6. App parameters, multi-manager UI, audit hardening, build identity

- `52e0ea3` and `7f8a7db` moved run parameters to spinners/custom fields
  persisted in `SharedPreferences`: current defaults are CPU `0-7`, spray/spread
  `16384 / 1200`, patch delay `30` ms, AVC mode `newest`, hybrid schedule empty
  (off), attempts `4`, ksud mode `finit_module` (`late-load`
  selectable). The Java and C validators agree on CPU 0..7 syntax, spray
  1..65536, spread 1..60000, delay and per-stage delay 0..500, schedule max
  16 total rounds, attempts 1..16, and allowed mode strings; stored params are
  revalidated before every run. The verified 2026-12-25 newest run used
  `--spread 16384 1200 --cpu 0-7 --patch-delay 30 --avc-mode newest
  --attempts 4 --ksud-mode late-load`; the same-day `allcand` success used
  `--spread 8192 600 --cpu 0-7 --patch-delay 30 --avc-mode allcand
  --attempts 8 --ksud-mode late-load` on the same boot after an earlier failed
  `allcand` attempt (`--spread 16384 1200 --attempts 4`). `f0a50a1`/`10edb58`
  pass the validated argv directly to `ShizukuShell.exec()` (no shell
  interpolation) and harden the proof/manager flow.
- `10edb58` hardened tool paths (varargs/OOB handling, module loaders, helper
  parsing); `f0a50a1` made asset pushes verify size and SHA-256, reset proof
  state per run, check Shizuku result status, push `ksu-pkg.txt`/`libksud.so`
  through verified byte transfer, bound the stdin writer/timing, cap root
  command length, and parse `manifest.json` with `org.json`. `7d435f8` made
  the stdin stream visible to the timeout path through `AtomicReference`;
  `6be26f4`/`9ffd6db` validated `leakgen` arguments with `strtol`/`strtoull`
  range checks and checked descriptor/`CREATE2` I/O; `582c484` keeps the proof
  files for the app to read; `54c2a88` fixed the leakgen usage/status text;
  `d028210` embeds the build commit in `BuildInfo` and logs it first; `c62a303`
  removed unused imports/variables.
- Redundant or superseded hardening experiments remain in branch history
  (`feat/avc-*`, `feat/ui-*`, `feat/multi-manager`, `feat/timing-no-81f7e1a`,
  etc.); current code is the linear `4069946` tip. Every generator edit was
  checked by re-running `python3 tool/patch.py` (idempotent), compiling with
  `gcc -fsyntax-only -std=gnu11`, and `git diff --check`.

### 7. Trace-confirmed reclaim and kprobe-verified AVC (`77e9324`..`b18a8e2`)

Extends the `fix/avc-hybrid-fallback` baseline (`ed07bc5`) with four commits
on `feat/trace-verified-reclaim-avc` plus the hybrid alignment/UI commits
`aceb0e0`, `0975f85`, and `b18a8e2`. The first credential/capability stage
keeps the baseline shared `direct_uaf_write_ex()` path; trace-confirmed
reclaim and kprobe verification apply only to AVC-stage writes.

- `77e9324` added the verification mechanism:
  - `trace_prepare()` requires both `enable_event:kmem:kmem_cache_alloc` and
    `enable_event:kmem:kmalloc` to succeed and fails closed otherwise.
  - The pad UHID device is created outside the touch capture window, so only
    the touch `input_dev` allocation is observed.
  - Touch capture scans all CPUs through per-CPU `trace_pipe_raw` without a
    parent-PID filter (the allocation runs asynchronously via
    `uhid_device_add_worker`), accepting only canonical pointers at
    `call_site low21 == 0x1619e0` with `bytes_req == 0x630`.
  - After `spray_drain()` and `uhid_destroy()`, a second trace window around
    the spray must observe a record for the same pointer, `bytes_req == 2048`,
    matching PID and capture CPU, and the accepted spray call-site before the
    pad MUTE report can fire; otherwise the path fails closed.
  - Three dynamic kprobes (group `irq`, comm tag `davcchk`) are installed for
    the child trigger: `davcins` on `avc_insert`, `davcnod` on
    `avc_alloc_node` (`$retval`), and `davcden` on `avc_denied` (`ssid`,
    `tsid`, `tclass`, `req`). The child's `/trace` text is correlated into
    `avc_insert -> avc_alloc_node` node set filtered by a `davcden` decision
    with `tclass == 1` and `requested == 128`, then intersected with raw
    `kmem_cache_alloc` nodes at `AVC_SITE_LOW21 == 0xc44e0`.
  - `probe_ok` is returned to the parent; the parent refuses to patch when it
    is zero, requires strict `pre=1` and `post=1`, and cleans up probes on
    every path. This commit placed verified reclaim in the shared
    `direct_uaf_write_ex()`, which affected stage 1 and was corrected next.
- `5dce49d` restored stage-1 isolation and touch selection:
  - `direct_uaf_write_ex()` was restored byte-identical to `ed07bc5`.
  - Added `avc_direct_uaf_write_verified_ex()`,
    `avc_direct_uaf_write()`, and `avc_direct_uaf_write_syn()`; only AVC
    writes (fsuid zero at `R+0x1c`, node flags at `node+28`, and hybrid
    candidate invalidation) use them.
  - Each wacom HID device unconditionally allocates three `input_dev` objects
    in order pen/touch/pad at the same site/size. Capture requires exactly
    three ordered unique candidates on one CPU and selects index 1
    (`touch_cands[1]`, matching the `wacom_parse_and_register` `+0x338`
    store to `shared->touch_input`); missing, extra, duplicate, or multi-CPU
    candidates fail closed.
  - The verified capture CPU is pinned (with read-back) for `spray_drain()`
    and `uhid_destroy()`, and the saved affinity mask is restored before the
    multi-CPU spray.
- `db8cc98` corrected the spray call-site from disassembly:
  `unix_stream_sendmsg -> sock_alloc_send_pskb -> alloc_skb_with_frags ->
  __alloc_skb -> __kmalloc_track_caller` passes the `alloc_skb_with_frags`
  return address in `x2`; the `bl __alloc_skb` return address is
  `0xffffffc0092d9730`, so the accepted spray site is
  `TRACE_SPRAY_SITE_LOW21 == 0xd9730` (replacing the earlier
  `0xd32c0`/`0xd3340` pair).
- `7a989aa` made spray verification overflow-proof:
  - A failed run on `db8cc98` (boot `177e37a0-64fd-46f5-8fbb-45a623681cdc`,
    uptime 106 s, `--cpu 0-7`) captured touch on CPU7 and then reported
    `reclaim unverified ptr=0xffffff899f984000 cpu=7 n=1449984`; 1449984
    bytes is 354 full 4096-byte pages, the entire 1410 KB per-CPU ring, so
    the record was overwritten before a post-spray read.
  - The verified path now resets trace, opens the capture CPU's
    `trace_pipe_raw` non-blocking, and enables tracing before
    `spray_drain()`/`uhid_destroy()`. `avc_spray_spread_verified()` keeps
    the 384-write chunk schedule and absolute deadlines of `spray_spread()`,
    but consumes and scans available full trace pages through
    `trace_spray_scan_fd()` after every chunk and performs a final drain
    after tracing is disabled. The same pointer, `bytes_req == 2048`, PID,
    CPU, and call-site checks remain enforced; unverified reclaim still
    prevents the pad MUTE report.
  - Failure diagnostics record `bytes`, `pidn`, `ptrn`, `preq/psite/plow`,
    `reqn`, and `siten/site/low` counters/samples without altering stage 1.
- `aceb0e0` aligns hybrid `--avc-schedule` stages with standalone mode logic:
  - `newest` in hybrid now uses the standalone four tries per stage and
    round-based candidate rotation; `percan` uses two tries per candidate;
    `classic` selects `cand[0]`. Fresh-candidate filtering and post-failure
    candidate-key invalidation remain, so each scheduled stage still receives
    fresh node(s) rather than reusing or caching a failed node.
  - Generator double-run is deterministic (generated `tool/src/exp.c` SHA-256
    `755d719879d888e28d5ceaf1187104d9516910263d9d25a71e8566b972d9fa6b`), both
    syntax-check variants pass, `git diff --check` is clean, and
    `direct_uaf_write_ex()` remains byte-identical to `ed07bc5`. No separate
    hybrid runtime log exists yet at `aceb0e0`.
- `0975f85` restores one try per hybrid stage by default and adds the
  controllable `--avc-tries N` option (0=auto, 1..16):
  - Unset/auto uses 4 tries for standalone `newest`, 2 for standalone
    `percan`, and 1 for hybrid stages. Explicit 1..16 overrides the
    per-candidate/stage try count for both standalone AVC modes and hybrid.
    The app exposes this as "AVC tries per candidate/stage" and passes
    `--avc-tries` to the exp binary; tries==1 omits the `try` label in logs.
  - `--attempts N` remains the maximum round count for standalone AVC modes
    (fresh B trigger per round). In hybrid, the expanded schedule entries
    define `max_rounds`; `--attempts` is still printed but not used for the
    round limit.
  - Validation: deterministic `tool/src/exp.c` SHA-256
    `69cb7489a695dfd3e5645a07466fb7bfaf472c38bc9d3ff604c35d72092f5090`,
    both syntax variants pass, `git diff --check` clean, and stage-1
    `direct_uaf_write_ex()` byte-identical to `ed07bc5`. No separate hybrid
    runtime log yet.
- `b18a8e2` adds manual AVC rounds control for normal/standalone (`--avc-mode`)
  runs:
  - `--avc-rounds N` is an explicit CLI alias of `--attempts N` (range 1..16,
    default 4). It limits standalone AVC rounds, each with a fresh B trigger;
    hybrid `--avc-schedule` rounds come from the expanded schedule and this
    value is ignored.
  - The app shows "AVC rounds (normal mode ...)" with preset/custom 1..16
    input, validates it, migrates the old `attempts` pref to the new
    `avc_rounds` pref while keeping the legacy key updated, and passes
    `--avc-rounds` to exp. `usage` documents both `--avc-rounds` and
    `--attempts`; the AVC start line prints `(hybrid schedule)` in hybrid or
    `(avc_rounds=N)` standalone.
  - Validation: deterministic `tool/src/exp.c` SHA-256
    `e32e54d1379462b2f31d0ab628255cf1b7ade8f21c0f1ec760e8c3c455b1f764`,
    both syntax variants pass, `git diff --check` clean, and stage-1
    `direct_uaf_write_ex()` byte-identical to `ed07bc5`. No separate runtime
    log yet.

Results achieved on garnet (the only device with runtime logs):

| Commit | Result achieved |
|---|---|
| `77e9324` | Implemented trace-confirmed reclaim, dynamic AVC kprobes, and strict fail-closed plumbing; no accepted end-to-end verified result before stage-1 isolation was corrected |
| `5dce49d` | Restored stage-1 behavior byte-identical to `ed07bc5` and added ordered trio selection (`candidates=3`). The earlier AVC run still failed closed at reclaim verification with `n=1036288` (253 pages), consistent with the then-wrong spray call-site; no AVC write, module load, or root proof resulted |
| `db8cc98` | Corrected spray call-site to `0xd9730`; fresh-boot run (106 s uptime, `--cpu 0-7`) passed touch capture and failed closed at `reclaim unverified ptr=0xffffff899f984000 cpu=7 n=1449984` (the full per-CPU ring), isolating ring overwrite as the blocker; no panic, no module |
| `7a989aa` | First complete verified successes on garnet in two fresh-boot runs: single-CPU run (uptime 211 s, `--cpu 0`, `--patch-delay 30`, `--attempts 2`) passed fsuid and node writes, round 1 succeeded in 214 ms (AVC total 3669 ms, 1 round); eight-CPU run (uptime 92 s, `--cpu 0-7`, `--patch-delay 5`, `--attempts 4`) verified six AVC-stage writes across capture CPUs 5/4/2/4/6/6, used four tries on node `0xffffff87ef9c33a8`, then opened a fresh node `0xffffff8954e1fb88` in round 2 and succeeded on try 1 in 48 ms (total 8146 ms, 2 rounds). Both runs used official KernelSU v3.3.2 (`me.weishu.kernelsu`), `--avc-mode newest`, `--ksud-mode late-load`, loaded the module, obtained `uid=0` in `u:r:ksu:s0` with SELinux still `Enforcing`, and exited 0 |
| `aceb0e0` | Aligned hybrid stages to standalone AVC mode behavior while keeping fresh-node invalidation; static/generator validation only, no separate hybrid runtime log yet |
| `0975f85` | Restored hybrid one-try default and added controllable `--avc-tries` in CLI and app UI; static/generator validation only, no separate hybrid runtime log yet |
| `b18a8e2` | Added manual standalone AVC rounds control (`--avc-rounds` alias and app field/pref) while hybrid keeps schedule-defined rounds; static/generator validation only, no runtime log yet |

Validation after the commits: `python3 tool/patch.py` generated
`tool/src/exp.c` deterministically (SHA-256
`048c665c43e9452468a2ace3780b0e97dcfcfc3c17e37168b78ca2a8f176176a` at
`7a989aa`, `755d719879d888e28d5ceaf1187104d9516910263d9d25a71e8566b972d9fa6b`
after `aceb0e0`, `69cb7489a695dfd3e5645a07466fb7bfaf472c38bc9d3ff604c35d72092f5090`
after `0975f85`, and
`e32e54d1379462b2f31d0ab628255cf1b7ade8f21c0f1ec760e8c3c455b1f764`
after `b18a8e2` on double run), both syntax-check variants passed,
`git diff --check` was clean, and `direct_uaf_write_ex()` remained
byte-identical to `ed07bc5`. No successful log exists for the earlier
wrong-call-site or full-ring-overwrite states; those are documented as
negative stages. Runtime limits: the 2026-12-26 verified runs exercised only
`--avc-mode newest` with official KernelSU v3.3.2 and `late-load`; `allcand`
has only the earlier 2026-12-25 KernelSU-Next log, and `percan`, `classic`,
hybrid `--avc-schedule`, and `finit_module` userspace install remain
unverified on-device at `7a989aa`/`b18a8e2`.

### Verification limits and resume notes

- All recorded end-to-end results are from garnet; no diting on-device log
  exists. The 2026-12-12 run (initial KernelSU v3.3.1 226-symbol asset) failed
  at ~90 s uptime with a panic and succeeded on a 633 s retry. The 2026-12-25
  run at commit `606471ef95be` verified the current KernelSU-Next v3.4.2
  path on garnet with manager `com.rifsxd.ksunext` selected by the app,
  `--avc-mode newest`, default exploit parameters, and `--ksud-mode late-load`;
  `ko_patch` reported `PATCHED=243 MISSING=0`, `finit_module=0`, module live,
  `GRANT_ROOT ioctl rc=0`, `ksud late-load --kmi android12-5.10`, `su` uid 0,
  and SELinux Enforcing. The device owner confirms all updates on the
  `manager-update` branch work on garnet with BakaSU, FinaSU, NovaSU/Nova, and
  KernelSU in addition to KernelSU-Next (no per-manager logs are stored here).
  A preceding app tap
  aborted at preflight solely
  because Shizuku permission had not been granted yet (no kernel touch); after
  permission was granted, the first kernel run succeeded.
- Same boot `fda1c353-aec3-4003-968a-db6a95f286d9`, 2026-12-25, commit
  `606471ef95be`: a first `--avc-mode allcand --spread 16384 1200
  --attempts 4` attempt failed at AVC (`round 1` one candidate `enforce=1`;
  `round 2` `candidates=0` -> `no candidate node`, exit 1, no module,
  Enforcing), and a second `allcand` attempt **without rebooting** succeeded
  (`--spread 8192 600 --attempts 8`, uptime 233 s): AVC round 1 `enforce=0`
  in 137 ms, module live, `GRANT_ROOT ioctl rc=0`, `ksud late-load --kmi
  android12-5.10`, `userspace failures=0`, `su` uid 0, Enforcing, exit 0.
  Both spray/spread and attempts changed between the two attempts, so the log
  does not isolate which factor mattered; the observed same-boot success is
  not a guarantee that retrying after any failure is safe.
- The 2026-12-26 commit-`7a989aa` runs verify trace-confirmed reclaim and
  kprobe-verified AVC on official KernelSU v3.3.2 with `--avc-mode newest`
  and `--ksud-mode late-load`, once on one CPU and once on eight CPUs (see
  section 7 and `garnet-5.10.246.md`).
- Still without a separate on-device log: `--avc-mode percan`, `--avc-mode
  classic`, multi-stage/hybrid `--avc-schedule` combinations (hybrid stages
  now mirror standalone mode logic; awaiting a device log), and the
  `--ksud-mode finit_module` userspace-install branch (the module itself is
  loaded via `finit_module` in both modes). Do not mark those specific paths
  as device-verified until a log is saved.
- For diting, still unverified on device: the boot KASAN/MTE state (a
  tag-faulting UAF would stop the chain), tracefs trigger write permission,
  evdev read access, SELinux policy around the enforce open, and KSU manager
  loading. `port/diting-5.10.246.profile.json` stays `verified: 0`.
  `port/garnet-5.10.246.profile.json` is `verified: 1` with the garnet runtime
  checks recorded from 2026-12-12, 2026-12-25, and 2026-12-26.
- To resume a tool change: edit `tool/patch.py`, run `python3 tool/patch.py`,
  confirm a second run makes no further diff, run
  `gcc -fsyntax-only -std=gnu11 -DNO_KSU -Itool/src tool/src/exp.c
  tool/src/ko_patch.c tool/src/ksu_boot.c`, and run `git diff --check`. For a
  device test follow the safety text below; do not modify phone firmware,
  boot, vendor, or persistent partitions.
- Existing branch tips were preserved: `fix/source-audit-fixes` at `81f7e1a`,
  `feat/timing-affinity-hardening` at `0a420cc`, `fix/uaf-spray-all-cpus` at
  `dba167e`, and the base work continues from `4069946`.
