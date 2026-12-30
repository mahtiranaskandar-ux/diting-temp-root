## Porting log (code-level)

This records how the chain reached its current state, including the actual
mechanism changed at each stage rather than only commit titles. `tool/patch.py`
is the generator: it reads the pristine 5.15 reference in
`upstream/CVE-2026-99491/` and applies asserted substitutions (`count(...) !=
1` fails the build) to produce `tool/src/*`. `tool/build.sh` re-runs it before
every build, so exploit/tool edits belong in `tool/patch.py`, not only in the
generated `tool/src/` copies. Commit ids below follow the working history from
the initial release through the `feat/avc-precision-guards` code state
recorded by the 2026-12-31 on-device build as `a8796eb` (which extends the earlier `feat/trace-verified-reclaim-avc` /
`feat/trace-verified-reclaim-avc-miuix` work based on
`fix/avc-hybrid-fallback` `ed07bc5`); existing branch tips were kept unchanged.
The 2026-12-30/31 device logs referenced below are in
`/data/local/tmp/cve99491log/` on the garnet device.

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

### 8. Precision hardening, 256 GiB KASLR range, hybrid continuation, dynamic symbols and retry (2026-12-30)

Commits after `b18a8e2` through the `a8796eb` code state (`feat/avc-precision-guards`; this and the documentation changes after it are folded into the same branch commit):

- `a8e2f62` (`feat(exp): harden UAF writes and fix hybrid AVC flow`) made the
  exploit fail closed across all stages and added the machine-readable stage
  logs used by the 2026-12-30 runs:
  - KASLR uses a shared `kaslr_leak_checked()`: up to four attempts, each
    requiring a complete two-read match plus canonical, `low21`, 2 MiB
    alignment and slide-range validation; logs
    `[kaslr] full worker=... canonical=... low21=... expected=...
    low_match=... slide=... align2m=... range=...` and
    `[+] kaslr: full accepted ... (two identical reads + 2MiB/canonical/range
    checks)`. A failed attempt logs `no evdev node for anchor index 2288/2289`,
    `kaslr: full attempt=N verify read failed` (or `read failed`), and after
    four failures `KASLR leak/validation failed (full)` with exit 1.
  - Stage 1b prepatches `ksu-patched.ko` before trace/spray/credential stages
    and before any UAF write. `ko_patch.c` removes a stale output before
    starting, logs `[ko_patch] start ...`, fails with `ERR=missing_symbols` when
    any symbol is missing, and publishes the patched module through an
    `O_EXCL|O_NOFOLLOW` temp file + `fsync` + `fchmod` + atomic `rename`.
  - Every direct UAF store (credential oracle, capabilities, AVC fsuid/node
    writes, candidate invalidation) now goes through the trace-verified
    `direct_uaf_write_verified_ex()` path; a failed reclaim returns before the
    pad MUTE trigger and logs `direct_uaf: reclaim unverified ...`,
    `[uaf] write FAILED target=... mode=... (no trigger issued unless reclaim
    was proven)` and, in the caps stage, `caps: UAF write failed`,
    `stage 5/9 FAILED: caps incomplete (eff=... bnd=...)`. Successful stores
    log `[uaf] write begin ...` / `[uaf] write OK ...`. Affinity/CPU problems
    log `[!] affinity read-back dropped N of 8 requested CPU(s): ...`,
    `[!] pin spray: set cpuX errno=...`, or `[-] spray: lost cpuX after
    read-back`. Credential candidates are accepted only from trace-confirmed
    cred->lsm-blob pairs (`cred: pairs=... accepted=... rejected_unpaired=...`).
  - Child exits restore Enforcing (`child_restore_enforcing`) on final-stage,
    parent-Q abort, go.flag timeout, command-pipe EOF/error, and the parent
    calls `stop_child_and_restore()` on stage failures (`[abort] final
    enforce=...`). Module loading opens the patched `.ko` with
    `O_NOFOLLOW` + regular-file/size checks, logs `module: loading ... size=...
    (regular/no-follow)`, calls `finit_module`, then restores Enforcing
    immediately before logging/userspace work (`[ksu] finit_module=...`,
    `[ksu] enforcing restored after finit_module: 1`). `ensure_ksud()` logs
    its copy/refresh/relabel result.
  - AVC proof is round-scoped (`avc_proof_reset`, `avc_proof_set`,
    `avc_candidate_guard`): the child cross-checks this round's fresh trace
    and the parent refuses a node absent from that round proof. The parent
    requires `pre=1` and `post=1`, `probe_ok=1`, and a successful probe cleanup;
    it rolls back/invalidates every patched candidate on a failed round,
    rejects stale candidates in hybrid mode, and aborts cleanly restoring
    Enforcing on AVC failure. Mode behavior: `newest` auto 4 tries per round
    (hybrid 1), `percan` auto 2 tries per candidate newest-first (hybrid 1),
    `classic` one node/one try, `allcand` patches every candidate then checks
    once; `--avc-tries 1..16` overrides the `newest`/`percan` try loops.
- KASLR slide bounds were widened in four steps because garnet KASLR slides
  exceed 1 GiB:
  - `5ce9e0f` 16 GiB (`slide <= 0x400000000`), `ee43eb1` 32 GiB
    (`<= 0x800000000`), `8018032` 128 GiB (`<= 0x2000000000`).
  - `bb0e845` validates the full 39-bit (`VA_BITS=39`) 256 GiB kernel VA span:
    `kernel_va_span = 0x4000000000`, canonical check
    `(worker >> 38) == 0x3ffffff`, and
    `worker >= SYM_UHID_WORKER && slide < kernel_va_span`. The 2026-12-30
    logs contain eleven distinct accepted slides from 66.18 GiB to 182.67 GiB,
    including `0x28c5a00000` (163.09 GiB) and `0x2dab200000` (182.67 GiB), so
    the earlier 128 GiB bound would have rejected valid boots.
- `6e7dc63` (`fix(avc): continue hybrid schedule after failed round`) makes
  hybrid round rollback invalidate every candidate seen in the failed round
  (`hybrid || patched[k]`), not only candidates whose patch store succeeded,
  logs `round=N failed; rollback patched=P candidates=C` and
  `rollback invalidated X/Y node(s)`, and in hybrid mode continues to the next
  scheduled round when the invalidation write fails instead of treating it as
  fatal (invalidation-count failures and non-hybrid write failures still stop
  the run). The 2026-12-30 logs at 18:45 and 21:22/21:23 still reached
  round 2 with `candidates=0` after a failed `newest`/`classic` stage and
  ended with `avc: no candidate node` / `setenforce grant failed`; the commit
  is therefore recorded as an attempted continuation fix, not proof that a
  second hybrid stage always gets a fresh node.
- Dynamic manager detection and runtime `ko_syms` (`f1243d3`,
  `feat(app): detect managers and build ko symbols at runtime`):
  The app's `ManagerScanner` detects installed managers and each candidate's
  KMI/libs; for the selected manager it extracts `<kmi>_kernelsu.ko` from that
  manager's installed `libksud.so` via `libksud.so debug extract-binary`,
  reads the extracted ELF, and `Ko_symsBuilder` resolves only the ELF's
  `SHN_UNDEF` symbols plus `init_cred` from the bundled
  `kallsyms/garnet-5.10.246.kallsyms.txt` asset (exact release match; live
  `/proc/kallsyms` is an additional source only if it exposes non-zero
  addresses). It writes `/data/local/tmp/ko-syms-dynamic.txt` and logs
  `[ko_syms] kmi=... undef=...`, `[ko_syms] source=... matched=...
  remaining=0`, `[ko_syms] needed=... resolved=... missing=0`, and
  `[ko_syms] added vs bundled static (N): ...`; any missing symbol fails the
  run, and only a builder exception falls back to the bundled static table.
  `5ec1647` handles Gradle/aapt2 gunzipping the tracked `.gz` kallsyms asset by
  checking the gzip magic and reading either `.txt.gz` or `.txt`.
  2026-12-30 logs show `missing=0` for KernelSU v3.3.2 (238 resolved),
  KernelSU-Next v3.4.2-412 (244), FinaSU v2.2.3 (260, 13 added vs static),
  BakaSU v1.0.0 (243), and KernelSU-Next v3.4.2-434 (248, 2 added).
- App/build/version housekeeping: `05d6c45` renamed the package to
  `com.hawks.cve99491`, `fe7995f` bumped the app to v2.0 (versionCode 3),
  `d5cc23d` renamed the APK artifact to `GarnetDitingTempRoot.apk`,
  `9e22957` added tag-triggered APK release publishing, `b826f17`/`v2.0.1`
  updated the release link, `5cf2761` renamed the shared symbol table to
  `ko_syms_5.10.246-garnet-diting.txt` (app asset
  `ko-syms-5.10.246-garnet-diting.txt`), and `abf0bfe` renamed the build macro
  to `NO_KSU`. `3131944`, `50f52d0`, and `75a259a` fixed manager-selection
  races and UI log noise/commit-line persistence; `146da3e` added full run
  log saving to `/data/local/tmp/cve99491log/`.
- Same-boot retry and logging (`a53faf2`, `2850612`):
  - `a53faf2` allows a manual same-boot retry only after a clean failure with
    SELinux still Enforcing: the marker is `DONE failed-clean <time>` when
    `post_enforce` remains Enforcing and `DONE failed-permissive` otherwise;
    aborted preflight/invalid parameter runs write `DONE aborted-preflight` /
    `DONE invalid-params`. A clean failure message says a manual retry on the
    same boot is allowed (there is no automatic retry); a non-clean `DONE`
    still requires reboot. There is no safety claim that a failed attempt
    cannot leave the kernel unstable.
  - `2850612` stores `boot=<boot_id>` in the failed-clean marker when boot_id
    is available and the boot matches, and at startup compares it with
    `/proc/sys/kernel/random/boot_id`: same boot -> retry allowed, different
    boot -> failure treated as historical, missing boot_id -> warning that the
    old marker cannot be verified. The actual Run preflight still checks the
    current boot_id, SELinux Enforcing, uptime and tracefs/uhid before any
    kernel action.
  - 2026-12-30 logs show repeated manual same-boot retries succeeding after
    clean failures (for example boot `4d236cfd`: failures at 92/159/189 s
    then standalone `percan` success at 214 s; boot `39a94504`: KASLR failure
    at 199 s then standalone `newest` success at 245 s; boot `aa7b14c6`:
    failures at 88/102/250/343/447 s then hybrid `newest` success at 494 s;
    boot `1e086b8f`: hybrid failure at 217 s then standalone `classic`
    success at 265 s). Logs before `2850612` show `DONE failed-clean` without
    a boot_id field. The 2026-12-31 01:05:05 log (app `a8796eb`, post-`2850612`)
    captures the first `failed-clean ... boot=` marker,
    `DONE failed-clean 2026-12-31 01:03:54
    boot=a6fb8ed4-12e5-4940-9d1e-4b5bb1dc7dfb`, then allows and completes a
    same-boot retry at uptime 262 s on the same boot id; the marker format
    and same-boot gating are therefore both log-verified.
- App UI and legacy shutdown (`626e2e1`, `a8796eb`):
  - `626e2e1` simplified the Root manager card; manager changes are logged as
    `Manager selected:` / `Manager changed:` (and `Opened manager:` after
    `a8796eb`).
  - `a8796eb` adds the **Open manager** button (opens the currently selected
    manager package via `openSelectedManager()`; the 2026-12-31 00:19 logs,
    built from `da385c1` — the same UI change on an earlier rebase, differing
    mainly by the later `ensureChannelFiles()` guard — show `Opened manager:
    KernelSU ...` and `Opened manager: KernelSU-Next ...` after switching
    selection) and disables the legacy non-KernelSU tools and in-process
    rootserver (`LEGACY_ROOT_TOOLS_ENABLED=false` in
    `MainActivity.kt`/`MainController.java`, `DITING_ENABLE_ROOT_SERVER 0` in
    `tool/patch.py`), skipping `ensureChannelFiles()` and writing the KSU final
    proof `CHILD_FINAL` to `/data/local/tmp/cve99491.sh.out` instead of
    entering the rootserver loop. `dumpProofs()` also omits the `###srvlog`
    section entirely while the legacy flag is false. See
    [`disabled-legacy-tools.md`](disabled-legacy-tools.md). The 2026-12-30
    exploit logs show the old rootserver pre-create/`ROOTSERVER` proof. The
    2026-12-31 00:50–01:05 runs built from `a8796eb` contain no
    `rootserver channel files pre-created`, `SRV start`, or `ROOTSERVER`
    lines; their `cve99491.sh.out` proof is the new `CHILD_FINAL` line.
    Historical logs at 00:50/00:51/00:56 still echo stale `###srvlog`
    `poll alive` lines from a pre-existing file in the proof section, while
    01:02–01:05 show `###srvlog` empty; the 2026-12-31 02:30:02 log on
    `8496118` confirms the `dumpProofs()` guard: its proof section ends with
    `###file .../cve99491.ksu.out` and contains no `###srvlog` line at all.

Results achieved on garnet (the only device with runtime logs):

| Commit | Result achieved |
|---|---|
| `77e9324` | Implemented trace-confirmed reclaim, dynamic AVC kprobes, and strict fail-closed plumbing; no accepted end-to-end verified result before stage-1 isolation was corrected |
| `5dce49d` | Restored stage-1 behavior byte-identical to `ed07bc5` and added ordered trio selection (`candidates=3`). The earlier AVC run still failed closed at reclaim verification with `n=1036288` (253 pages), consistent with the then-wrong spray call-site; no AVC write, module load, or root proof resulted |
| `db8cc98` | Corrected spray call-site to `0xd9730`; fresh-boot run (106 s uptime, `--cpu 0-7`) passed touch capture and failed closed at `reclaim unverified ptr=0xffffff899f984000 cpu=7 n=1449984` (the full per-CPU ring), isolating ring overwrite as the blocker; no panic, no module |
| `7a989aa` | First complete verified successes on garnet in two fresh-boot runs: single-CPU run (uptime 211 s, `--cpu 0`, `--patch-delay 30`, `--attempts 2`) passed fsuid and node writes, round 1 succeeded in 214 ms (AVC total 3669 ms, 1 round); eight-CPU run (uptime 92 s, `--cpu 0-7`, `--patch-delay 5`, `--attempts 4`) verified six AVC-stage writes across capture CPUs 5/4/2/4/6/6, used four tries on node `0xffffff87ef9c33a8`, then opened a fresh node `0xffffff8954e1fb88` in round 2 and succeeded on try 1 in 48 ms (total 8146 ms, 2 rounds). Both runs used official KernelSU v3.3.2 (`me.weishu.kernelsu`), `--avc-mode newest`, `--ksud-mode late-load`, loaded the module, obtained `uid=0` in `u:r:ksu:s0` with SELinux still `Enforcing`, and exited 0 |
| `aceb0e0` | Aligned hybrid stages to standalone AVC mode behavior while keeping fresh-node invalidation; static/generator validation at this commit, with later 2026-12-30 hybrid stage-1 logs but no multi-stage hybrid success |
| `0975f85` | Restored hybrid one-try default and added controllable `--avc-tries` in CLI and app UI; static/generator validation at this commit, later 2026-12-30 logs use `--avc-tries 1` |
| `b18a8e2` | Added manual standalone AVC rounds control (`--avc-rounds` alias and app field/pref) while hybrid keeps schedule-defined rounds; static/generator validation at this commit, later 2026-12-30 logs use `--avc-rounds` for standalone `percan`/`classic` and `newest` |

#### 2026-12-30/31 garnet results (new logs)

All below are `garnet` logs from `/data/local/tmp/cve99491log/` (53 files,
including three NUL-only unreadable files at 18:35:06, 19:14:51, and
00:59:49; 19:54:50 repeats the same 19:44:47 root run plus a later Check).
The successful end-to-end runs and the partial `finit_module` attempt:

| Log (2026-12-30/31) | App commit | Boot / uptime | Manager | Command summary | AVC result | KernelSU / exit |
|---|---|---|---|---|---|---|
| 12-30 17:20:47 | `9e22957af5e0` | `4d236cfd...` / 214 s | KernelSU v3.3.2 | standalone `percan`, spread 8192/600, delay 50, `--avc-rounds 4 --avc-tries 1 --ksud-mode late-load` | round 1 `enforce=1`, round 2 `enforce=0`; total 3396 ms, 2 rounds | `PATCHED=237`, `finit_module=0`, `late-load`, userspace failures=0, exit 0, SUCCESS |
| 12-30 17:48:01 | `a53faf2986ea` | `c953498e...` / 106 s | KernelSU-Next v3.4.2-412-g637c18ba | hybrid `percan:1:30,allcand:1:30,newest:1:30`, spread 12288/900, delay 30, `--ksud-mode finit_module` | round 1 `percan` `enforce=0`; total 2305 ms, 1 round | `PATCHED=243`, kernel `finit_module=0 errno=0`, but `/data/adb/ksud install` failed with `Error: No such file or directory (os error 2)`, userspace failures=1, `KSU_DONE rc=-1`, exp exit 0, app FAILED (no uid 0 proof) |
| 12-30 17:56:10 | `a53faf2986ea` | `39a94504...` / 245 s | KernelSU-Next v3.4.2-412 | standalone `newest`, spread 12288/900, delay 30, `--avc-rounds 4 --avc-tries 1 --ksud-mode late-load` | round 1 `enforce=0`, 152 ms; total 2408 ms, 1 round | `PATCHED=243`, `finit_module=0`, `late-load`, userspace failures=0, exit 0, SUCCESS (same log's earlier attempt at 199 s failed KASLR) |
| 12-30 18:47:54 | `a53faf2986ea` | `aa7b14c6...` / 494 s | FinaSU v2.2.3 | hybrid `newest:1:50,allcand:1:20`, spread 8192/600, delay 10, `--avc-mode classic --avc-rounds 1 --avc-tries 1 --ksud-mode late-load` | stage 1 `newest` `enforce=0`, 138 ms; total 1690 ms, 1 round | dynamic ko-syms resolved=260 (13 added), `PATCHED=259`, `finit_module=0`, `late-load`, exit 0, SUCCESS |
| 12-30 19:18:56 | `a53faf2986ea` | `5650abfc...` / 194 s | BakaSU v1.0.0 | hybrid `newest:1:20,allcand:1:0`, spread 8192/600, delay 10, `--ksud-mode late-load` | stage 1 `newest` `enforce=0`, 82 ms; total 1694 ms, 1 round | dynamic resolved=243, `PATCHED=242`, `finit_module=0`, `late-load`, exit 0, SUCCESS |
| 12-30 19:44:47 | `a53faf2986ea` | `29e42cf5...` / 1119 s | KernelSU-Next v3.4.2-434-g88b6b430 (selected BakaSU, changed) | hybrid `newest:1:20,allcand:1:0`, spread 8192/600, delay 10, `--ksud-mode late-load` | stage 1 `newest` `enforce=0`, 97 ms; total 1650 ms, 1 round | dynamic resolved=248 (2 added), `PATCHED=247`, `finit_module=0`, `late-load`, exit 0, SUCCESS |
| 12-30 20:09:40 | `28506125b105` | `08a83289...` / 217 s | KernelSU-Next v3.4.2-434 (selected KernelSU, changed) | hybrid `classic:1:30,newest:1:10,percan:1:15,allcand:1:25`, spread 16384/1200, delay 30, `--avc-rounds 1 --avc-tries 1 --ksud-mode late-load` | stage 1 `classic` `enforce=0`, 119 ms; total 2871 ms, 1 round | dynamic resolved=248, `PATCHED=247`, `finit_module=0`, `late-load`, exit 0, SUCCESS |
| 12-30 21:23:43 | `28506125b105` | `1e086b8f...` / 265 s | KernelSU-Next v3.4.2-434 | standalone `classic`, spread 16384/1200, delay 30, `--avc-rounds 3 --avc-tries 1 --ksud-mode late-load` | round 1 `classic` `enforce=0`, 155 ms; total 2965 ms, 1 round | dynamic resolved=248, `PATCHED=247`, `finit_module=0`, `late-load`, exit 0, SUCCESS (same log's earlier hybrid run at 217 s failed AVC round 2) |
| 12-31 00:56:49 | `a8796eb7bfd9` | `afc2a4bb...` / 347 s | KernelSU-Next v3.4.2-434-g88b6b430 | hybrid `newest:1:0,allcand:1:30,percan:1:30,classic:1:30`, spread 8192/600, delay 30, `--avc-rounds 1 --avc-tries 1 --ksud-mode late-load` | stage 1 `newest` `enforce=0`, 79 ms (`delay=0`); total 1645 ms, 1 round | dynamic resolved=248, `PATCHED=247`, `finit_module=0`, `late-load`, userspace failures=0, `KSU_DONE rc=0`, exit 0, SUCCESS (third run in this log after two failures at 152/251 s) |
| 12-31 01:05:05 | `a8796eb7bfd9` | `a6fb8ed4...` / 262 s | KernelSU-Next v3.4.2-434-g88b6b430 | hybrid `newest:1:80,allcand:1:0,percan:1:30,classic:1:30`, spread 12288/900, delay 30, `--avc-rounds 1 --avc-tries 1 --ksud-mode late-load` | stage 1 `newest` `enforce=0`, 161 ms (`delay=80`); total 2336 ms, 1 round | dynamic resolved=248, `PATCHED=247`, `finit_module=0`, `late-load`, userspace failures=0, `KSU_DONE rc=0`, exit 0, SUCCESS (same-boot retry after the 01:03:54 `failed-clean ... boot=` marker) |
| 12-31 02:30:02 | `84961181951e` | `70cf5f12...` / 170 s | KernelSU-Next v3.4.2-434-g88b6b430 (selected KernelSU, changed) | standalone `newest`, spread 16384/1200, delay 20, `--avc-rounds 4 --avc-tries 1 --ksud-mode late-load --syms /data/local/tmp/ko-syms-dynamic.txt` | round 1 `newest` `enforce=1` (rollback invalidated 1/1), round 2 `newest` `enforce=0`; total 6117 ms, 2 rounds | dynamic resolved=248 (2 added), `PATCHED=247`, `finit_module=0`, `late-load`, userspace failures=0, `KSU_DONE rc=0`, exit 0, SUCCESS; proof dump has no `###srvlog` |

Negative/attempt evidence from the same log set:

| Boot / logs | Manager / app | Failure observed |
|---|---|---|
| `4d236cfd`, 17:18:45 / 17:19:53 / 17:20:23 / 17:20:47 | KernelSU v3.3.2, `9e22957` | 17:18, 17:19, 17:20:23 failed in stage 5 (`caps: UAF write failed`, `stage 5/9 FAILED: caps incomplete`; `reclaim unverified` / `spray: lost cpu4` / `pin spray: set cpu6 errno=22`, with `affinity read-back dropped 2 of 8`); 17:20:47 succeeded same boot standalone `percan` |
| `39a94504`, 17:54:40 / 17:55:23 / 17:56:10 | KernelSU-Next v3.4.2-412, `a53faf2` | 17:54 caps failed (`spray: lost cpu7`); 17:55 and 17:56 first attempt failed KASLR (`no evdev node for anchor index 2288/2289`, `verify read failed` x4, `KASLR leak/validation failed (full)`); 17:56 second attempt succeeded standalone `newest` |
| `5801459d`, 18:37:40 | FinaSU v2.2.3, `a53faf2` | standalone `allcand` failed stage 5 before AVC (`reclaim unverified ... bytes=3317760`, `caps: UAF write failed`) |
| `aa7b14c6`, 18:41:08 / 18:41:22 / 18:43:50 / 18:45:24 / 18:47:07 / 18:47:54 | FinaSU v2.2.3, `a53faf2` | 18:41:08 preflight only (no manager selected exception); 18:41:22 first no-manager exception then FinaSU KASLR failed; 18:43/18:45 first/18:47 first attempts failed caps (`spray: lost cpu7`, `pin spray ... errno=22`, `reclaim unverified`); 18:45 second attempt hybrid `classic` (schedule `newest:1:30,percan:1:30`) round 1 `newest` `enforce=1`, rollback invalidated 1/1 node, round 2 `candidates=0` -> `avc: no candidate node`, exit 1; 18:47:54 second attempt succeeded hybrid `newest` |
| `1e086b8f`, 21:22:55 / 21:23:43 | KernelSU-Next v3.4.2-434, `2850612` | 21:22 and 21:23 first attempt hybrid `classic` round 1 `enforce=1`, invalidated node, round 2 `candidates=0` -> `no candidate node` / `setenforce grant failed`, exit 1, Enforcing restored; 21:23 second attempt succeeded standalone `classic` |
| `c953498e`, 17:48:01 | KernelSU-Next v3.4.2-412, `a53faf2` | AVC `percan` hybrid succeeded but `--ksud-mode finit_module` userspace `ksud install` failed (`Error: No such file or directory (os error 2)`, `userspace failures=1`, `KSU_DONE rc=-1`); app FAILED |
| `afc2a4bb`, 00:50:01 / 00:51:39 / 00:56:49 | KernelSU-Next v3.4.2-434, `a8796eb` | 00:50 hybrid `newest:1:30,...` at 152 s: round 1 `enforce=1`, rollback invalidated 1/1, round 2 `candidates=0` -> `no candidate node`, total 4633 ms / 2 rounds, exit 1; 00:51 at 251 s retry with `spread 8192 600` and `newest:1:0` schedule failed stage 5 (`uaf: write FAILED target=... mode=switch`, `caps incomplete (eff=0 bnd=0)`), exit 1; 00:56 347 s retry succeeded |
| `a6fb8ed4`, 01:02:43 / 01:03:40 / 01:05:05 | KernelSU-Next v3.4.2-434, `a8796eb` | 01:02 and 01:03 first run at 121 s failed stage 5 caps (`mode=zero`, `caps incomplete (eff=0x5000e0005000e bnd=0xe)`); 01:03 second run at 178 s with `spread 12288 900` failed stage 4 `no live cred` after repeated `uaf: write FAILED` (`reclaim unverified`), exit 1; 01:05 262 s same-boot retry succeeded |

Other 2026-12-30/31 logs: Shizuku permission requests/failures at 17:06
(`146da3e`, then Check PASS at uptime 1960 s), 17:16 (`9e22957`, Check PASS at
2599 s), 17:18:15 Check PASS at 61 s, 17:47 (`a53faf2`, preflight FAIL before
kernel touch), 19:56 (`2850612`, permission granted then Check PASS at
1819/1837 s), 20:08 (Check PASS at 118/137 s with manager KernelSU then
KernelSU-Next), 21:54 (Check PASS at 2099 s), 23:32 (`a6f9c59`, Check only,
permission not granted; manager scan showed KernelSU -> KernelSU-Next ->
SukiSU Nova `com.sukisu.nova`), 23:51 (`626e2e1`, permission granted then
Check PASS at 9156 s), 00:19 (`da385c1`, permission granted then Check PASS
at 10818 s after `Opened manager:` for KernelSU and KernelSU-Next), 00:48
(`a8796eb`, Check PASS at uptime 86 s, boot `afc2a4bb`), 00:56 (`a8796eb`,
also `Opened manager: KernelSU-Next` and Check PASS at 561 s after success).
The 02:30:02 log on `8496118` also confirms the `dumpProofs()` change: its
proof files section lists only `.out`, `.exec.out`, `.sh.out`, and `.ksu.out`,
with no `###srvlog` header or tail. The three NUL-only log files (18:35:06,
19:14:51, 00:59:49) have no readable output. Full per-file inventory is in
[`garnet-5.10.246.md`](garnet-5.10.246.md#2026-12-30-log-inventory).

Validation after the commits: `python3 tool/patch.py` generated
`tool/src/exp.c` deterministically (SHA-256
`048c665c43e9452468a2ace3780b0e97dcfcfc3c17e37168b78ca2a8f176176a` at
`7a989aa`, `755d719879d888e28d5ceaf1187104d9516910263d9d25a71e8566b972d9fa6b`
after `aceb0e0`, `69cb7489a695dfd3e5645a07466fb7bfaf472c38bc9d3ff604c35d72092f5090`
after `0975f85`, and
`e32e54d1379462b2f31d0ab628255cf1b7ade8f21c0f1ec760e8c3c455b1f764`
after `b18a8e2` on double run; later `a8e2f62`+ commits were also regenerated
deterministically and syntax-checked — see section 8 commits and the validation
note in `garnet-5.10.246.md`). Both syntax-check variants passed,
`git diff --check` was clean, and `direct_uaf_write_ex()` remained
byte-identical to `ed07bc5` at `b18a8e2`; `a8e2f62` then deliberately routed
all direct UAF stores through the verified helper. No successful log exists
for the earlier wrong-call-site or full-ring-overwrite states; those are
documented as negative stages. Runtime limits: the 2026-12-26 verified runs
exercised only `--avc-mode newest` with official KernelSU v3.3.2 and
`late-load`. The 2026-12-30/31 logs extend runtime coverage to standalone
`percan` (KernelSU v3.3.2, 2-round success), standalone `classic`
(KernelSU-Next v3.4.2-434, 1-round success), and hybrid stage-1 `newest`
(FinaSU, BakaSU, KernelSU-Next) and stage-1 `classic` (KernelSU-Next); all
loaded via `late-load` with dynamic `ko_syms` and `finit_module=0` kernel
loading. Still without a confirmed success log: standalone `allcand` after
`7a989aa` (the 2026-12-30 18:37 attempt failed before AVC), any hybrid stage
after stage 1 (multi-stage continuation reached round 2 with `candidates=0`
at 18:45, 21:22/21:23, and 00:50), and `--ksud-mode finit_module` userspace
install (17:48 failed at `ksud install` while kernel `finit_module()` itself
succeeded in every modern log).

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
- The 2026-12-30/31 logs (53 files) add `percan`, `classic`, hybrid
  stage-1, dynamic `ko_syms`, 256 GiB KASLR slides (up to 182.67 GiB), and
  same-boot retry evidence on six manager builds/versions:
  - Successes (10 runs): `percan` 17:20:47; `newest` 17:56:10 and 02:30:02
    (`8496118`, whose proof dump has no `###srvlog`); hybrid stage-1
    `newest` 18:47:54 (FinaSU), 19:18:56 (BakaSU), 19:44:47
    (KernelSU-Next-434), 00:56:49 (KernelSU-Next-434); hybrid stage-1
    `classic` 20:09:40 (KernelSU-Next-434); standalone `classic` 21:23:43
    (KernelSU-Next-434); `01:05:05` same-boot retry after the first captured
    `failed-clean ... boot=` marker (`a8796eb`).
  - `late-load` succeeded in every successful log and in the 18:45/21:22/
    21:23/00:50/00:51/01:02/01:03 failures. `--ksud-mode finit_module`
    (17:48:01) loaded the module via `finit_module=0 errno=0` but failed
    `/data/adb/ksud install` with `Error: No such file or directory (os error
    2)` (`KSU_DONE rc=-1`, no uid 0 proof).
  - Remaining gaps: standalone `allcand` has only the 2026-12-25
    `606471e` KernelSU-Next success; its 2026-12-30 18:37 attempt failed in
    stage 5 before AVC. No hybrid log confirms success beyond stage 1;
    attempted continuations reached round 2 with `candidates=0`. No diting
    log exists.
- Three logs are NUL-only/unreadable (`18:35:06`, `19:14:51`, `00:59:49`);
  `19:54:50` repeats the 19:44:47 run and appends a Check. Do not count
  duplicate log files as separate successes.
- For diting, still unverified on device: the boot KASAN/MTE state (a
  tag-faulting UAF would stop the chain), tracefs trigger write permission,
  evdev read access, SELinux policy around the enforce open, and KSU manager
  loading. `port/diting-5.10.246.profile.json` stays `verified: 0`.
  `port/garnet-5.10.246.profile.json` is `verified: 1` with the garnet runtime
  checks recorded from 2026-12-12, 2026-12-25, and 2026-12-26; the profile
  file itself was not regenerated, and the newer 2026-12-30/31 evidence is
  recorded in these docs and `/data/local/tmp/cve99491log/`.
- To resume a tool change: edit `tool/patch.py`, run `python3 tool/patch.py`,
  confirm a second run makes no further diff, run
  `gcc -fsyntax-only -std=gnu11 -DNO_KSU -Itool/src tool/src/exp.c
  tool/src/ko_patch.c tool/src/ksu_boot.c`, and run `git diff --check`. For a
  device test follow the safety text below; do not modify phone firmware,
  boot, vendor, or persistent partitions.
- Existing branch tips were preserved: `fix/source-audit-fixes` at `81f7e1a`,
  `feat/timing-affinity-hardening` at `0a420cc`, `fix/uaf-spray-all-cpus` at
  `dba167e`, and the base work continues from `4069946`.
