# Garnet (Redmi Note 13 Pro 5G) 5.10.246 port notes

This page records the `garnet` target alongside the existing diting target.
The app preflight and `tool/run.sh` accept `ro.product.device` `diting` or
`garnet`, and refuse any other product. The app and CLI still use the shared
kernel asset name `ko-syms-5.10.246-garnet-diting.txt` (the table was renamed
to make its garnet provenance explicit); see
[Shared symbol assets](#shared-symbol-assets) below.

**Status:** the garnet device gate is accepted, the checked-in garnet
kallsyms dump and a separate garnet offset profile are present, and the
profile's call sites were cross-checked against the garnet ELF. **All
recorded success/failure logs are from garnet** (Redmi Note 13 Pro 5G),
including the 2026-12-12 initial run, the 2026-12-25 KernelSU-Next v3.4.2
runs (`newest` and `allcand`) at commit `606471e`, the 2026-12-26
trace-confirmed-reclaim + kprobe-verified AVC runs at commit `7a989aa`
(official KernelSU v3.3.2, `newest`, single-CPU and eight-CPU), and the
2026-12-30/31 runs at `9e22957`..`8496118` (standalone `percan`/`classic`,
hybrid stage-1, five manager builds, dynamic `ko_syms`, 256 GiB KASLR slides,
same-boot retry); see the run records below. The garnet profile is therefore
`verified: 1` with these runtime records. Diting remains a static port with no
on-device log.

## Device identity

Values captured on the garnet device with `getprop` / `uname`:

| Property / command | Value |
|---|---|
| `ro.product.device` | `garnet` |
| `ro.product.model` | `2312DRA50G` |
| `ro.product.name` | `garnet_eea` |
| `ro.build.version.release` | `16` |
| `ro.build.display.id` | `OS3.0.303.0.WNREUXM` |
| `ro.build.version.incremental` | `BP2A.250605.031.A3` |
| `ro.build.fingerprint` | `Redmi/garnet_eea/garnet:16/BP2A.250605.031.A3/OS3.0.303.0.WNREUXM:user/release-keys` |
| `uname -r` | `5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348` |
| `uname -a` | `Linux localhost 5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348 #1 SMP PREEMPT Tue Jul 14 17:45:19 UTC 2026 aarch64 Android` |

The kernel release string is identical to the diting target.

## Kernel artifact

- File: [`garnet-5.10.246.kallsyms.txt`](../port/garnet-5.10.246.kallsyms.txt)
- Provenance: extracted by the garnet device owner from the garnet
  `vmlinux.elf` kernel ELF (commit `4a6b153`)
- Entries: 143,274 symbol lines
- Link base: `0xffffffc008000000` (`_text`)
- SHA-256: `16bf190b65f1f50f74ee2a057bb3bea6219f8b39c239385ec6e9765dcb2cbf80`

## Offset profile

Two profiles exist so neither device's status hides the other:

| Profile | Scope | `verified` |
|---|---|---|
| [`diting-5.10.246.profile.json`](../port/diting-5.10.246.profile.json) | Redmi K50 Ultra / diting target using the shared 5.10.246 layout derived from the garnet ELF; not independently verified on diting | `0` (no diting device log recorded) |
| [`garnet-5.10.246.profile.json`](../port/garnet-5.10.246.profile.json) | Redmi Note 13 Pro 5G / garnet shared 5.10.246 offsets with ELF evidence, 2026-12-12 and 2026-12-25 runtime checks (`newest`, `allcand` and one failed same-boot `allcand` attempt), and `garnet_evidence`; later 2026-12-26/30/31 logs are recorded in this page | `1` (device-verified on garnet) |

The garnet profile is the source of the shared 5.10.246 offset/constant
values, derived from the garnet `vmlinux.elf`; the diting profile is a static
alias for the same kernel release and was not independently verified on a
diting device. The garnet profile's `garnet_evidence` block records the checks
and the layout caveat; its `runtime_checks` block records the read-only
HWCAP2/MTE/KFENCE observations and the 2026-12-12 run outcome.

### CVE-2026-99490 static preparation (separate from 99491)

CVE-2026-99490 has its own Route 4 profile,
[`garnet-5.10.246-99490.profile`](../port/garnet-5.10.246-99490.profile), a
read-only validator, [`validate_garnet_99490_profile.py`](../port/validate_garnet_99490_profile.py),
and a port checklist/risk register,
[`cve-2026-99490-garnet-checklist.md`](cve-2026-99490-garnet-checklist.md).
The separate `com.hawks.cve99490` APK (`app99490/`) and Rust Route 4 engine
(`exploit99490/`) are implemented and statically checked, but no 99490
module/LKO has been loaded and Route 4 has not been executed on garnet. The
profile is also copied to `/sdcard/garnet-5.10.246-99490.profile`. Keep the
99490 package, binary, logs, manager LKO/ksud path, and state separate from
CVE-2026-99491.

### Symbol and disassembly cross-checks

Run against the checked-in garnet kallsyms dump and the garnet
`vmlinux.elf` (not checked in; disassembled directly with `objdump`):

| Check | Result |
|---|---|
| Symbol addresses in `diting-5.10.246.profile.json` (`sym_*`) found at the same address in the garnet dump | 13 / 13 |
| Entries in `ksu/ko_syms_5.10.246-garnet-diting.txt` found at the same address in the garnet dump | 275 / 275 |
| `cred_jar` symbol address (ELF and kallsyms) | `0xffffffc00a9a1f58` |
| `cred_init` cache creation size / `cred_jar` | `0xa8` bytes (168) |
| `prepare_creds` allocation call (`0xffffffc008185838`) -> return site | `0xffffffc00818585c`, low21 `0x18585c` = `cred_site_low21` |
| `security_prepare_creds` allocation call (`0xffffffc0088bc828`) -> return site | `0xffffffc0088bc868`, low21 `0xbc868` = `blob_site_low21`; blob pointer stored at cred `+0x78` (`cred_security_off` 120) |
| `avc_alloc_node` allocation call (`0xffffffc0088c44b0`) -> return site | `0xffffffc0088c44e0`, low21 `0xc44e0` = `avc_site_low21` |

Limits of this evidence:

- The kernel ELFs do not contain DWARF/BTF debug information. The structure
  field offsets (for example `input_dev`, `uhid_device`, `cred`, `avc_node`)
  are the shared 5.10.246 layout recorded in the garnet profile from the
  garnet ELF/disassembly analysis; they do not come from debug types.
- Address/site matches verify the binary code paths and symbol locations,
  not SELinux policy, tracefs write access, KASAN/MTE boot state, KSU LKM
  loading, or any heap-reclaim outcome on a garnet device. Those runtime
  questions are covered by the 2026-12-12 garnet logs and the
  `runtime_checks` block rather than by the static ELF checks.
- The 2026-12-12 success/panic logs used the initial KernelSU v3.3.1 path.
  The 2026-12-25 commit-`606471e` runs verified KernelSU-Next v3.4.2 with
  manager `com.rifsxd.ksunext`, `--avc-mode newest`, and `--avc-mode allcand`
  with `--ksud-mode late-load` (both runs used the same boot without a reboot
  for `allcand`, after one failed `allcand` attempt on that boot).
- The 2026-12-26 commit-`7a989aa` runs add trace-confirmed reclaim and
  kprobe-verified AVC on official KernelSU v3.3.2 (`me.weishu.kernelsu`) with
  `--avc-mode newest` and `--ksud-mode late-load`, once on one CPU and once
  across all eight CPUs; they are recorded below. Hybrid stages are aligned
  with standalone mode logic in `aceb0e0`, default to one try per stage with
  a `--avc-tries N` override in `0975f85`, and add manual standalone
  `--avc-rounds N` control in CLI/app UI in `b18a8e2`.
- The 2026-12-30/31 logs add runtime coverage for standalone `percan` and
  `classic`, hybrid stage-1 `newest`/`classic`, dynamic `ko_syms`, and
  256 GiB KASLR slides across KernelSU, KernelSU-Next, FinaSU, and BakaSU.
  Still without a confirmed success log: standalone `allcand` after
  `7a989aa`, any hybrid stage after stage 1, and `--ksud-mode finit_module`
  userspace install (one 2026-12-30 attempt failed at `ksud install` while
  kernel `finit_module()` loading succeeded). Details and all 53 log files
  are listed below.

## Trace-confirmed reclaim and kprobe-verified AVC (2026-12-26)

This work extends the `fix/avc-hybrid-fallback` baseline at `ed07bc5` with
four commits on `feat/trace-verified-reclaim-avc`, ending at `7a989aa`, plus
the hybrid commits `aceb0e0`, `0975f85`, and `b18a8e2`. All edits are in
`tool/patch.py` and its generated `tool/src/exp.c`, plus the app parameter
fields in `app/src/com/hawks/cve99491/MainActivity.java`; the existing AVC
modes/hybrid schedule logic are retained.

- `77e9324` — trace-confirmed UAF reclaim and kprobe-verified AVC node
  selection:
  - `trace_prepare()` now requires both
    `enable_event:kmem:kmem_cache_alloc` and `enable_event:kmem:kmalloc` to
    succeed; either failure aborts. `kmalloc` is needed for the cred/blob,
    touch `input_dev`, and spray records.
  - The pad UHID device is created and started **outside** the touch capture
    window, so its `input_dev` allocation cannot compete with the touch
    device's allocation.
  - Touch `input_dev` capture scans all CPUs from per-CPU `trace_pipe_raw`
    (no parent-PID filter, because `uhid_device_add_worker` runs
    asynchronously). It filters `call_site low21 == 0x1619e0`,
    `bytes_req == 0x630`, and a canonical pointer
    `(ptr >> 48) == 0xffff`.
  - The verified capture CPU is pinned with read-back before
    `spray_drain()` and `uhid_destroy(fd_t)`; the caller's saved affinity
    mask is restored before the multi-CPU spray. A second trace window around
    the spray must show a record with the captured pointer, `bytes_req ==
    2048`, matching current PID, capture CPU, and correct spray call-site
    before the pad MUTE report is allowed to fire. Otherwise the path fails
    closed.
  - Three dynamic kprobes are installed under event group `irq` using child
    comm tag `davcchk`:
    `p:irq/davcins` on `avc_insert` (`ssid`, `tsid`, `tclass`),
    `r:irq/davcnod` on `avc_alloc_node` (`$retval` = node), and
    `p:irq/davcden` on `avc_denied` (`ssid`, `tsid`, `tclass`, `req`).
    The child reads `/trace` text first, correlates
    `davcins -> davcnod` with a `davcden` decision filtered to
    `tclass == 1` and `requested == 128`, then intersects that node set with
    raw `kmem_cache_alloc` records at `AVC_SITE_LOW21 == 0xc44e0`.
  - `probe_ok` is passed from child to parent. The parent refuses to patch
    when `probe_ok` is zero, requires strict `pre=1` and `post=1`, and stops
    closed on setup/verification failure. Probes are disabled and deleted on
    every cleanup path.
- `5dce49d` — AVC-only scope and ordered wacom trio:
  - Restored shared `direct_uaf_write_ex()` byte-identical to `ed07bc5`, so
    the first credential/capability stage keeps baseline behavior.
  - Added `avc_direct_uaf_write_verified_ex()` plus
    `avc_direct_uaf_write()` / `avc_direct_uaf_write_syn()`; only AVC-stage
    writes use them: fsuid zero at `R + 0x1c`, node flags at `node + 28`, and
    hybrid candidate-key invalidation.
  - Each wacom HID device unconditionally allocates three `input_dev` objects
    in order pen/touch/pad at the same site/size (`0x1619e0` / `0x630`).
    Capture now requires exactly three ordered unique candidates on one CPU
    and selects index 1 (`touch_cands[1]`, matching
    `wacom_parse_and_register` +0x338 copied to `shared->touch_input`).
    Missing, extra, duplicate, or multi-CPU candidates fail closed.
- `db8cc98` — spray call-site correction:
  - Disassembly of the AF_UNIX stream path
    `unix_stream_sendmsg -> sock_alloc_send_pskb -> alloc_skb_with_frags ->
    __alloc_skb -> __kmalloc_track_caller` showed that `__alloc_skb` passes
    the `alloc_skb_with_frags` return address in `x2`. The `bl __alloc_skb`
    return address is `0xffffffc0092d9730`, so the only accepted spray
    call-site is `TRACE_SPRAY_SITE_LOW21 == 0xd9730` (replacing the earlier
    `0xd32c0`/`0xd3340` pair).
- `7a989aa` — overflow-proof incremental trace verification:
  - A failed run on `db8cc98` (boot `177e37a0-64fd-46f5-8fbb-45a623681cdc`,
    uptime 106 s, `--cpu 0-7`) captured touch on CPU7, then reported
    `reclaim unverified ... cpu=7 n=1449984`: 1449984 bytes is 354 full
    4096-byte pages, the complete 1410 KB per-CPU ring, so the reclaim record
    was overwritten before a post-spray read.
  - The AVC verified path now resets trace, opens the capture CPU's
    `trace_pipe_raw` non-blocking, and enables tracing **before**
    `spray_drain()`/`uhid_destroy()`, avoiding tracefs setup between the free
    and the spray. `avc_spray_spread_verified()` keeps the 384-write chunk
    schedule and absolute monotonic deadlines of `spray_spread()`, but after
    every chunk consumes and scans all currently available full trace pages
    through `trace_spray_scan_fd()`. It performs a final drain after tracing
    is disabled. The same pointer/`bytes_req == 2048`/PID/CPU/site checks are
    enforced; unverified reclaim still prevents the pad MUTE report.
  - Failure diagnostics record `bytes=pidn=ptrn=preq/psite/plow=reqn=siten=site/low`
    counters and samples without changing stage 1.
  - Validation: `python3 tool/patch.py` double-generation is deterministic
    (final generated `tool/src/exp.c` SHA-256
    `048c665c43e9452468a2ace3780b0e97dcfcfc3c17e37168b78ca2a8f176176a`), both
    `gcc -fsyntax-only -Wall -Wextra -Wno-unused-parameter` variants pass
    (only the two pre-existing unused warnings under `NO_KSU`),
    `git diff --check` is clean, and `direct_uaf_write_ex()` remains
    byte-identical to `ed07bc5`.
- `aceb0e0` — align hybrid stages with standalone AVC mode behavior:
  - In `--avc-schedule` hybrid mode, `newest` now runs the same four tries
    per stage and rotation as standalone `newest`, `percan` uses two tries
    per candidate, and `classic` selects `cand[0]` like standalone classic.
    Fresh-candidate filtering and post-failure candidate-key invalidation
    remain, so every scheduled stage still receives fresh node(s).
  - The generator double-run is deterministic (`tool/src/exp.c` SHA-256
    `755d719879d888e28d5ceaf1187104d9516910263d9d25a71e8566b972d9fa6b`),
    both syntax-check variants pass, `git diff --check` is clean, and
    `direct_uaf_write_ex()` remains byte-identical to `ed07bc5`. No separate
    hybrid on-device log exists yet at `aceb0e0`.
- `0975f85` — hybrid one-try default and controllable `--avc-tries`:
  - Hybrid `--avc-schedule` stages return to one try/pass per stage by
    default; standalone `newest` keeps 4 tries and `percan` keeps 2 when the
    new option is unset. `--avc-tries N` (0 = auto, 1..16 explicit) overrides
    the per-candidate/stage try count for both standalone and hybrid modes
    from the CLI and the app's "AVC tries per candidate/stage" field.
  - When tries == 1, AVC output omits the `try` field/label; when tries > 1,
    existing `try 1..N` diagnostics are emitted.
  - `--attempts N` remains the standalone AVC maximum round count (fresh B
    trigger per round); in hybrid the schedule entries define the rounds and
    `--attempts` is reported but not used for `max_rounds`.
  - Validation: deterministic `tool/src/exp.c` SHA-256
    `69cb7489a695dfd3e5645a07466fb7bfaf472c38bc9d3ff604c35d72092f5090`,
    both syntax variants pass, `git diff --check` is clean, and stage 1
    remains byte-identical to `ed07bc5`. No separate hybrid runtime log yet.
- `b18a8e2` — manual AVC rounds control for normal/standalone mode:
  - Adds `--avc-rounds N` as an explicit CLI alias of `--attempts N` (1..16,
    default 4); standalone `--avc-mode` runs up to N rounds with a fresh B
    trigger per round. Hybrid `--avc-schedule` still defines its own rounds
    and ignores this value.
  - The app exposes "AVC rounds (normal mode ...)" with preset/custom 1..16
    input, validates it, stores the new `avc_rounds` pref (migrating the
    legacy `attempts` pref on read), and passes `--avc-rounds` to exp. The
    AVC header now prints either `(avc_rounds=N)` or `(hybrid schedule)`.
  - Validation: deterministic `tool/src/exp.c` SHA-256
    `e32e54d1379462b2f31d0ab628255cf1b7ade8f21c0f1ec760e8c3c455b1f764`,
    both syntax variants pass, `git diff --check` is clean, and stage 1
    remains byte-identical to `ed07bc5`. No separate runtime log yet.

### What each addition achieved (incremental results)

| Commit | Addition | Result achieved / runtime evidence |
|---|---|---|
| `ed07bc5` (baseline, `fix/avc-hybrid-fallback`) | Existing cred/caps UAF writes, AVC modes/hybrid schedule, plain post-spray path | No trace-confirmed reclaim and no kprobes; prior garnet newest/allcand runs succeeded (2026-12-25) but AVC reclaim was not independently verified and a wrong spray call-site could not be ruled out |
| `77e9324` | Trace-confirmed UAF reclaim, dynamic AVC kprobes, `probe_ok` fail-closed plumbing, strict `pre=1`/`post=1` | Implemented the verification mechanism and AVC node correlation, but applied verified reclaim inside shared `direct_uaf_write_ex()`, which regressed first-stage behavior; no accepted end-to-end verified result before correction |
| `5dce49d` | Restored baseline `direct_uaf_write_ex()`; AVC-only verified helper; ordered pen/touch/pad capture selecting index 1 | First-stage helper became byte-identical to baseline; ordered touch capture produced `candidates=3` on the device path. That earlier AVC run still stopped at spray reclaim verification with `n=1036288` (253 pages, below the 354-page ring capacity), consistent with the then-wrong spray call-site; no AVC node write, module load, or root proof was achieved there |
| `db8cc98` | Corrected spray call-site to `0xd9730` from `alloc_skb_with_frags` disassembly | Fresh-boot garnet run at uptime 106 s (boot `177e37a0-...`, `--cpu 0-7`) passed touch capture and printed `touch input_dev=0xffffff899f984000 cpu=7 candidates=3`, then failed closed with `reclaim unverified ptr=0xffffff899f984000 cpu=7 n=1449984`. Because `n=1449984` is the full 354-page/1410 KB ring, the result isolated ring overwrite as the remaining blocker; exit 1, Enforcing, `ksu_loaded=false`, no panic |
| `7a989aa` | Incremental `trace_pipe_raw` drain/scan per 384-write chunk, second trace window opened before the free, failure diagnostics | First complete verified successes on garnet: run A (`--cpu 0`, fresh boot, uptime 211 s) passed fsuid and node writes and completed round 1 at 214 ms / total 3669 ms; run B (`--cpu 0-7`, fresh boot, uptime 92 s, `--patch-delay 5`) verified six UAF writes across capture CPUs 5/4/2/4/6/6, used 4 tries on node 1, then a fresh node in round 2 succeeded at 48 ms / total 8146 ms. Both loaded KernelSU v3.3.2, obtained uid 0 in `u:r:ksu:s0`, kept SELinux `Enforcing`, and exited 0 |
| `aceb0e0` | Align hybrid stages to standalone AVC mode behavior while keeping fresh-node invalidation between stages | Static/generator validation only: deterministic output, both syntax variants pass, stage-1 `direct_uaf_write_ex()` byte-identical to `ed07bc5`; no separate hybrid runtime log yet |
| `0975f85` | Restore hybrid one-try default, add `--avc-tries` (0=auto, 1..16) in CLI and app UI | Static/static-app/generator validation: deterministic `tool/src/exp.c`, both syntax variants pass, stage-1 byte-identical to `ed07bc5`; no separate hybrid runtime log yet |
| `b18a8e2` | Add manual `--avc-rounds N` / app AVC rounds field for standalone mode (hybrid keeps schedule-defined rounds) | Static/static-app/generator validation: deterministic `tool/src/exp.c`, both syntax variants pass, stage-1 byte-identical to `ed07bc5`; no separate runtime log yet |

Across those commits the generator was re-run twice with identical output,
both syntax-check variants passed, `git diff --check` stayed clean, and the
first-stage `direct_uaf_write_ex()` block was rechecked against `ed07bc5`.
No record exists of a successful on-device run of the earlier wrong-call-site
or wrong-ring-drain states; those were negative stages, documented above to
avoid claiming unverified success.

Runtime limits for this addition: the 2026-12-26 garnet runs below exercised
only `--avc-mode newest` with official KernelSU v3.3.2 and `late-load`. The
kprobes are temporary tracefs objects created and removed per child trigger,
not a persistent kernel modification; the kernel must expose writable
`kprobe_events` (confirmed on garnet, where `probe=1` was observed). At
`7a989aa`/`b18a8e2`, `percan`, `classic`, hybrid scheduling, and
`finit_module` userspace install had no separate device log; the later
2026-12-30/31 logs below supply `percan`, `classic`, and hybrid stage-1
evidence. Standalone `allcand` still has only the earlier 2026-12-25
`606471e` KernelSU-Next success, hybrid has no confirmed success past stage 1,
and `finit_module` userspace install failed in its 2026-12-30 attempt. All
fail-closed paths abort before any unverified write.

## Verified results

All success and failure logs in this repository were produced on the garnet
device (Redmi Note 13 Pro 5G); no diting device log exists.

### 2026-12-12 (initial KernelSU v3.3.1 path)

| Step | Result |
|---|---|
| `Check` at uptime 80 s | garnet, uid 2000, `u:r:shell:s0`, Enforcing, tracefs + uhid writable |
| First `Root + KernelSU` at ~90 s uptime | **panic/reboot** during the credential stage — the reclaim-miss risk is real |
| Retry at uptime 633 s, no other root apps | **SUCCESS** |
| Proof | `su -c id` → `uid=0(root) ... u:r:ksu:s0`; `getenforce` → `Enforcing`; `kernelsu` Live in `/proc/modules` |
| Root command | `/system/bin/id` through the live rootserver, `rc=0` |

Screenshot: [`docs/screenshot-success.png`](../docs/screenshot-success.png).

### 2026-12-25 (commit `606471e`, KernelSU-Next v3.4.2)

App commit `606471ef95be8327b2f806856f41b0fdc88d55a0`
(`[*] App commit: 606471ef95be`), manager `kernelsu-next`
(`com.rifsxd.ksunext`, installed version reported `v3.4.2-412-g637c18ba`).

| Step | Result |
|---|---|
| Manager / assets | App selected `com.rifsxd.ksunext`, extracted `lib/arm64-v8a/libksud.so` (8,924,688 bytes), and pushed `exp-ksu`, `ksu-a12.ko`, symbol table, `ksu-pkg.txt`, and `libksud.so` with SHA-256 checks passed |
| First tap | Preflight blocked with `Shizuku permission is not granted` — aborted before any kernel touch |
| Permission + preflight | `Check` requested Shizuku permission and got `GRANTED`; next preflight passed with boot `0743f9a8-eb8a-4bcd-8dbe-e331771e01ea`, uptime 127 s, SELinux Enforcing |
| Command | `exp-ksu --spread 16384 1200 --cpu 0-7 --patch-delay 30 --avc-mode newest --attempts 4 --ksud-mode late-load --syms /data/local/tmp/ko-syms-5.10.246-garnet-diting.txt` |
| Leak / credentials | `worker.func = 0xffffffd79d83eaf8`, slide `0x1794000000`; all-CPU trace produced 2 cred candidates; euid oracle hit candidate 1/2 on try 1 |
| AVC | `newest` mode with 1 candidate; round 1 succeeded after 77 ms (AVC total 2718 ms); shell `setenforce` granted |
| KernelSU LKM | `PATCHED=243 MISSING=0 VERMAGIC=5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348 SMP preempt mod_unload modversions aarch64`; `[ksu] finit_module=0 errno=0 enforce=1`; module live |
| KernelSU userspace | `GRANT_ROOT ioctl: rc=0`; `/data/adb/ksud late-load --kmi android12-5.10`; `userspace failures=0 module=1 enforce=1`; `KSU_DONE rc=0` |
| Proof | Child/rootserver `uid=0 euid=0 ctx=u:r:ksu:s0`; `su` → uid 0; `getenforce` → `Enforcing`; `kernelsu 507904 0 - Live ... (O)` in `/proc/modules`; `exp exit code=0`; app `SUCCESS`; `su_uid0=true su_enforce=true module_loaded=true` |

Notes:

- An initial tap stopped at preflight because Shizuku permission was not yet
  granted (before any kernel touch). `Check` requested permission, the dialog
  was granted, and the next preflight passed at uptime 127 s with boot
  `0743f9a8-eb8a-4bcd-8dbe-e331771e01ea` and SELinux Enforcing.
- Manager compatibility (device-owner confirmation): all manager updates on
  the `manager-update` branch work on garnet for all five bundled managers —
  BakaSU (`com.resukisu.resukisu`), FinaSU (`me.yuki.fina`), NovaSU/Nova
  (`com.sukisu.nova`), KernelSU (`me.weishu.kernelsu`), and KernelSU-Next
  (`com.rifsxd.ksunext`). Only the KernelSU-Next run above has a detailed log
  stored here.
- A same-boot retry after a failed `allcand` run is recorded in the next
  section; it succeeded without rebooting, but that is an observed case and
  does not remove the panic/reclaim-miss risk or replace the reboot advice.
- At the 2026-12-25 run there was still no separate on-device log for
  `--avc-mode percan`, `--avc-mode classic`, multi-stage/hybrid
  `--avc-schedule` combinations, or the `--ksud-mode finit_module`
  userspace-install branch. The 2026-12-30/31 logs below add standalone
  `percan`, standalone `classic`, and hybrid stage-1 evidence; multi-stage
  hybrid and `finit_module` userspace install still lack a success log.

### 2026-12-25 same boot (commit `606471e`, `--avc-mode allcand`)

App commit `606471ef95be8327b2f806856f41b0fdc88d55a0`
(`[*] App commit: 606471ef95be`), manager `kernelsu-next`
(`com.rifsxd.ksunext`, installed version reported `v3.4.2-412-g637c18ba`).
Both attempts below ran on the **same boot**
`fda1c353-aec3-4003-968a-db6a95f286d9` without a reboot between them (preflight
uptime 62 s, then 233 s), SELinux `Enforcing` on both.

| Attempt | Result |
|---|---|
| 1 — `--spread 16384 1200 --cpu 0-7 --patch-delay 30 --avc-mode allcand --attempts 4 --ksud-mode late-load` | **AVC failure**: round 1 received 1 candidate `0xffffff88c7e01a20`, allcand sweep returned `enforce=1`; round 2 received `candidates=0`, logged `[-] avc: no candidate node`, and AVC finished `total=2761ms rounds=2 result=fail`. `exp` exited 1, `post_enforce=Enforcing`, `ksu_loaded=false`, module `none` |
| 2 — `--spread 8192 600 --cpu 0-7 --patch-delay 30 --avc-mode allcand --attempts 8 --ksud-mode late-load` | **SUCCESS**: round 1 received 1 candidate `0xffffff88a9d48dc8`, allcand sweep returned `enforce=0` after 137 ms (AVC total 1524 ms); `exp` exit code 0 |

Attempt 2 details:

- Credential stage: leak slide `0x2bf8000000`; 2 cred candidates; euid oracle
  hit candidate 1/2 on try 1.
- KernelSU prepatch: `PATCHED=243 MISSING=0`, same vermagic as above.
- KernelSU load: `finit_module=0 errno=0`, module live, `GRANT_ROOT ioctl:
  rc=0`, `/data/adb/ksud late-load --kmi android12-5.10`,
  `userspace failures=0 module=1 enforce=1`, `KSU_DONE rc=0`.
- Proof: `kernelsu 507904 0 - Live` in `/proc/modules`; `###suid` → `0`;
  `###suenf` → `Enforcing`; `su_uid0=true su_enforce=true
  module_loaded=true`; app `[+] SUCCESS`.

Notes:

- The first attempt shows the non-hybrid `allcand` failure mode: after the
  single collected candidate was patched and `R` still returned `enforce=1`,
  the next B trigger found `candidates=0` because the decision was already
  cached, and non-hybrid `allcand` has no key-invalidation step to force a new
  `avc_node`. It therefore aborts with `no candidate node`.
- The retry changed both spray/spread (`16384 1200` → `8192 600`) and attempts
  (`4` → `8`), so this log alone does not isolate which change produced the
  fresh candidate and ready state. It is recorded as a same-boot successful
  `allcand` sequence, not as a claim that retrying after any failure is safe.

### 2026-12-26 (commit `7a989aa`, KernelSU v3.3.2, trace-confirmed AVC)

Both runs used app commit `7a989aa39aea7bb8854182b6ba241eac0aaea7b3`
(`[*] App commit: 7a989aa39aea`), official KernelSU manager
`me.weishu.kernelsu` installed at `v3.3.2`, `--avc-mode newest`,
`--ksud-mode late-load`, and `--syms /data/local/tmp/ko-syms-5.10.246-garnet-diting.txt`.
Both were fresh boots with SELinux `Enforcing`, and no panic/reboot occurred.
The `PATCHED=237 MISSING=0` count differs from the 243 symbols used with
KernelSU-Next v3.4.2; vermagic still matched and the module loaded live.

| Run | Boot / preflight | Command | AVC result |
|---|---|---|---|
| A — single CPU | `cc737993-4330-4f22-bdce-3f036a6910b6`, uptime 211 s, Enforcing | `--spread 16384 1200 --cpu 0 --patch-delay 30 --avc-mode newest --attempts 2 --ksud-mode late-load` | round 1 succeeded on try 1 (`enforce=0`, elapsed 214 ms); total 3669 ms, 1 round |
| B — eight CPUs | `be511415-6328-4abd-b0dd-31459585897d`, uptime 92 s, Enforcing | `--spread 16384 1200 --cpu 0-7 --patch-delay 5 --avc-mode newest --attempts 4 --ksud-mode late-load` | round 1 four tries all returned `enforce=1`; round 2 opened a fresh node and succeeded on try 1 (`enforce=0`, elapsed 48 ms); total 8146 ms, 2 rounds |

Shared credential and KernelSU prepatch facts:

- Run A: KASLR slide `0x1e5d200000`, 2 cred candidates on CPU0, euid oracle hit
  candidate 1/2 on try 1, caps stage reached
  `CapEff=0x0005000e0005000e`, `CapBnd=0xe`, `CapPrm=0x0005000e0005000e`,
  uid/gid 0. `PATCHED=237 MISSING=0`, vermagic
  `5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348 SMP preempt mod_unload
  modversions aarch64`.
- Run B: KASLR slide `0x24e1200000`, cred trace pairs on CPU4 (1) and CPU5 (2),
  2 candidates, euid oracle hit candidate 1/2 on try 1, same caps/ids result,
  `PATCHED=237 MISSING=0`, same vermagic.

Run A (`7a989aa`, single CPU, trace-verified AVC):

- First AVC-stage verified write (fsuid zero at `R+0x1c`):
  `touch input_dev=0xffffff8848dc8800 cpu=0 candidates=3`.
- Child B trigger: `pre=1 open=1 errno=0 fsuid=0 post=1 probe=1 candidates=1
  0xffffff800886e120`; parent verified the kprobe-correlated candidate.
- Node-flags write: `touch input_dev=0xffffff87dcd6c800 cpu=0 candidates=3`;
  child retry returned `enforce=0`; `round=1 mode=newest delay=30 elapsed=214ms
  try=1 enf=0 cand=0`; `avc total=3669ms rounds=1 result=ok`.
- KernelSU/userspace: `finit_module=0 errno=0`, `module live`,
  `GRANT_ROOT ioctl: rc=0 errno=0`,
  `/data/adb/ksud late-load --kmi android12-5.10`,
  `userspace failures=0 module=1 enforce=1`, `KSU_DONE rc=0`.
- Proof: `CHILD uid=0 euid=0 gid=0 pid=23353`, `ctx=u:r:ksu:s0`, rootserver
  `uid=0 euid=0 gid=0 ... enforce=1` with `Uid: 0 0 2000 0`; executable proof
  `Enforcing`; `kernelsu 249856 0 - Live`; `exp exit code=0`, same boot,
  `ksu_loaded=true`; `su_uid0=true su_enforce=true module_loaded=true`; app
  `[+] SUCCESS`.

Run B (`7a989aa`, eight CPUs, trace-verified AVC):

- First AVC-stage verified write (fsuid zero at `R+0x1c`):
  `touch input_dev=0xffffff88a25f6800 cpu=5 candidates=3`.
- Round 1 child B trigger: `pre=1 open=1 errno=0 fsuid=0 post=1 probe=1
  candidates=1 0xffffff87ef9c33a8`. Four verified node-flags attempts followed,
  all with `candidates=3`, and the child retry still returned `enforce=1`:

  | Round 1 try | Touch `input_dev` | CPU | Elapsed | Retry |
  |---|---|---|---|---|
  | 1 | `0xffffff88aa2e4000` | 4 | 45 ms | `enforce=1` |
  | 2 | `0xffffff894d4ad000` | 2 | 76 ms | `enforce=1` |
  | 3 | `0xffffff88245eb000` | 4 | 64 ms | `enforce=1` |
  | 4 | `0xffffff8822d05000` | 6 | 135 ms | `enforce=1` |

- Round 2 child B trigger opened a fresh node:
  `pre=1 open=1 errno=0 fsuid=0 post=1 probe=1 candidates=1
  0xffffff8954e1fb88`. Its first (and only) patch attempt used
  `touch input_dev=0xffffff8826561000 cpu=6 candidates=3`, and the child retry
  returned `enforce=0` at `elapsed=48ms`. AVC finished
  `total=8146ms rounds=2 result=ok`.
- `--attempts 4` is the maximum number of rounds, not the number of tries per
  node: round 1 used its four built-in tries on the first node, then round 2
  succeeded on its first try. Across AVC, all six UAF writes (fsuid zero, four
  failed node-1 attempts, one successful node-2 attempt) passed
  trace-confirmed reclaim without `reclaim unverified`. Both triggers printed
  `probe=1 candidates=1`, confirming kprobe correlation of the
  `tclass=1/requested=128` decision each time.
- KernelSU/userspace: `finit_module=0 errno=0`, `enforcing restored after
  finit_module: 1`, `module live`, `GRANT_ROOT ioctl: rc=0 errno=0`,
  `/data/adb/ksud late-load --kmi android12-5.10`,
  `userspace failures=0 module=1 enforce=1`, `KSU_DONE rc=0`.
- Proof: `CHILD uid=0 euid=0 gid=0 pid=16903`, `ctx=u:r:ksu:s0`, rootserver
  `uid=0 euid=0 gid=0 ... enforce=1` with `Uid: 0 0 2000 0`; executable proof
  `Enforcing`; `kernelsu 249856 0 - Live`; `exp exit code=0`, same boot,
  `ksu_loaded=true`; `su_uid0=true su_enforce=true module_loaded=true`; app
  `[+] SUCCESS`. The proof shell's `ls: /data/adb/ksud: Permission denied` is
  only the shell-domain listing restriction; the loader itself recorded
  `userspace failures=0` and `KSU_DONE rc=0`.

Why run B matters:

- It exercises `--cpu 0-7` with capture CPUs 5, 4, 2, 4, 6, 6 and six
  successful reclaim verifications across different per-CPU trace rings. This
  confirms the `7a989aa` incremental `trace_pipe_raw` drain works on the
  multi-CPU path that filled the 1410 KB ring on `db8cc98`.
- It verifies two separate AVC nodes (`0xffffff87ef9c33a8` then
  `0xffffff8954e1fb88`) and fresh-candidate selection after a failed round.
- It does not change the safety rules: 92 s uptime succeeded here, but a
  ~90 s attempt had panicked earlier, and a reclaim miss can still panic.

## 2026-12-30/31 hardening, dynamic symbols, retry and device logs

### Code changes after 2026-12-26

Commits from `a8e2f62` through the `feat/avc-precision-guards` code state
`a8796eb` recorded as the on-device app build (documentation changes after it
are folded into the same branch commit; code-level detail is in
[`porting-log.md`](porting-log.md#8-precision-hardening-256-gib-kaslr-range-hybrid-continuation-dynamic-symbols-and-retry-2026-12-30)):

- `a8e2f62` hardened all fail-closed stages:
  - shared `kaslr_leak_checked()` up to four attempts, requiring two identical
    reads, canonical/`low21`/2 MiB/slide-range checks, logging
    `[kaslr] full ...` and failing with
    `KASLR leak/validation failed (full)`.
  - stage 1b module prepatch before trace/spray/credentials and before any UAF
    write; `ko_patch.c` removes stale output, fails with
    `ERR=missing_symbols`, uses `O_EXCL|O_NOFOLLOW` temp + `fsync` +
    `fchmod` + atomic `rename`.
  - all direct UAF stores (cred oracle, caps, AVC fsuid/node, invalidation)
    route through trace-verified `direct_uaf_write_verified_ex()`; failed
    reclaim returns before the trigger and logs
    `direct_uaf: reclaim unverified ...` / `[uaf] write FAILED ...`;
    credential pairs are accepted only from trace-confirmed cred->lsm-blob
    pairs (`pairs=... accepted=... rejected_unpaired=...`).
  - child/abort paths restore Enforcing; module loading uses `O_NOFOLLOW` +
    regular-file/size checks, calls `finit_module`, restores Enforcing before
    userspace work, and logs `[ksu] finit_module=...`,
    `[ksu] enforcing restored after finit_module: 1`.
  - round-scoped AVC proof (`avc_proof_reset/set`, `avc_candidate_guard`):
    parent requires `pre=1`, `post=1`, `probe_ok=1`, successful probe cleanup,
    and rejects stale or unproven candidates; failed rounds roll back and
    invalidate patched candidates.
- KASLR range widened in four steps as garnet slides exceeded 1 GiB:
  `5ce9e0f` 16 GiB, `ee43eb1` 32 GiB, `8018032` 128 GiB, and `bb0e845` the
  full 39-bit (`VA_BITS=39`) 256 GiB span
  (`kernel_va_span = 0x4000000000`, canonical `(worker >> 38) == 0x3ffffff`,
  `worker >= SYM_UHID_WORKER && slide < kernel_va_span`). The 2026-12-30 logs
  include accepted slides such as `0x28c5a00000` (163.09 GiB) and
  `0x2dab200000` (182.67 GiB), beyond the old 128 GiB bound.
- `6e7dc63` continued a hybrid schedule after a failed round: rollback
  invalidates every candidate seen in the failed round
  (`hybrid || patched[k]`) and hybrid continues past an invalidation-write
  failure. The 2026-12-30/31 logs at 18:45, 21:22/21:23, and 00:50 still
  reached round 2 with `candidates=0` -> `no candidate node`, so this is an
  attempted continuation fix, not a verified multi-stage success.
- Dynamic manager detection and runtime `ko_syms` (`f1243d3`, `5ec1647`):
  `ManagerScanner` detects installed managers and their KMI/libs; for the
  selected manager the app extracts `<kmi>_kernelsu.ko` from the installed
  `libksud.so` (`debug extract-binary`), resolves the ELF's `SHN_UNDEF`
  symbols plus `init_cred` with `Ko_symsBuilder` against
  `kallsyms/garnet-5.10.246.kallsyms.txt` (and non-zero live
  `/proc/kallsyms` if available), writes `/data/local/tmp/ko-syms-dynamic.txt`,
  and fails the run if any required symbol is missing. Logs show `missing=0`:
  KernelSU v3.3.2 238 resolved / `PATCHED=237`; KernelSU-Next v3.4.2-412 244
  / `243`; FinaSU v2.2.3 260 (13 added) / `259`; BakaSU v1.0.0 243 / `242`;
  KernelSU-Next v3.4.2-434 248 (2 added) / `247`. `5ec1647` accepts either
  the `.txt.gz` or gunzipped `.txt` kallsyms asset via gzip-magic check.
- App/build housekeeping: `05d6c45` package `com.hawks.cve99491`; `fe7995f`
  v2.0 (versionCode 3); `d5cc23d` APK name `GarnetDitingTempRoot.apk`;
  `9e22957` tag-triggered APK release; `b826f17` v2.0.1 link; `5cf2761`
  symbol table name `ko_syms_5.10.246-garnet-diting.txt` (app asset
  `ko-syms-5.10.246-garnet-diting.txt`); `abf0bfe` macro
  `NO_KSU`; `3131944`/`50f52d0`/`75a259a` manager-selection and UI log
  fixes; `146da3e` full run logs to `/data/local/tmp/cve99491log/`.
- Same-boot retry (`a53faf2`, `2850612`): only a clean failure with SELinux
  still Enforcing writes `DONE failed-clean <time>`; otherwise
  `DONE failed-permissive`. `2850612` adds `boot=<boot_id>` when available;
  startup compares it with the current boot id so a clean same-boot retry is
  allowed, a different boot is treated as historical, and missing boot id
  warns that it cannot be verified. No automatic retry is added.
- App UI / legacy shutdown (`626e2e1`, `a8796eb`): Root manager card
  simplified and manager changes logged; `a8796eb` adds **Open manager**
  (`openSelectedManager()`, logs `Opened manager: ...`) and disables the three
  legacy non-KernelSU controls and in-process rootserver
  (`LEGACY_ROOT_TOOLS_ENABLED=false` in `MainActivity.kt` and
  `MainController.java`, `DITING_ENABLE_ROOT_SERVER 0` in `tool/patch.py`).
  `ensureChannelFiles()` is skipped while disabled; `child_final_stage()`
  writes `CHILD_FINAL` to `/data/local/tmp/cve99491.sh.out` and exits instead
  of entering `rootserver_main()`; `dumpProofs()` omits the `###srvlog`
  section entirely while disabled. See
  [`disabled-legacy-tools.md`](disabled-legacy-tools.md). The 2026-12-30
  exploit logs predate this and still show rootserver pre-create and
  `ROOTSERVER` proof; the 2026-12-31 00:50–01:05 runs on `a8796eb` have no
  pre-create/`SRV start`/`ROOTSERVER` lines and use `cve99491.sh.out`
  `CHILD_FINAL` (historical 00:50–00:56 proof sections still echo stale
  `###srvlog` `poll alive` lines from an old file; 01:02–01:05 show it empty;
  the 02:30:02 log on `8496118` confirms the `dumpProofs()` guard with no
  `###srvlog` line at all).
- Validation at `a8796eb`: `python3 -I tool/patch.py` produces deterministic
  `tool/src/exp.c` SHA-256
  `c51fcb39bd08a63503ec1ee06f95b793f80879f416c9aad94859391e67ca1502`;
  `gcc -fsyntax-only -std=gnu11 -DNO_KSU -Itool/src tool/src/exp.c
  tool/src/ko_patch.c tool/src/ksu_boot.c` passes and `git diff --check` is
  clean. At `8496118` (`dumpProofs()` guards `###srvlog` with the same legacy
  flag), `tool/src/exp.c` is unchanged and the 2026-12-31 02:30:02 device log
  confirms the proof dump no longer contains `###srvlog`.

### 2026-12-30/31 results

All logs are from `/data/local/tmp/cve99491log/` (53 files; three NUL-only
files at 18:35:06, 19:14:51, 00:59:49; 19:54:50 duplicates the 19:44:47 root
run plus a Check). Ten successful end-to-end runs and one partial
`finit_module` attempt:

| Log | App commit | Boot / uptime | Manager | Command summary | AVC result | KernelSU / exit |
|---|---|---|---|---|---|---|
| 12-30 17:20:47 | `9e22957af5e0` | `4d236cfd...` / 214 s | KernelSU v3.3.2 | standalone `percan`, spread 8192/600, delay 50, `--avc-rounds 4 --avc-tries 1 --ksud-mode late-load` | round 1 `enforce=1`, round 2 `enforce=0`; total 3396 ms, 2 rounds | `PATCHED=237`, `finit_module=0`, `late-load`, userspace failures=0, exit 0, SUCCESS |
| 12-30 17:48:01 | `a53faf2986ea` | `c953498e...` / 106 s | KernelSU-Next v3.4.2-412 | hybrid `percan:1:30,allcand:1:30,newest:1:30`, spread 12288/900, delay 30, `--ksud-mode finit_module` | round 1 `percan` `enforce=0`; total 2305 ms, 1 round | `PATCHED=243`, kernel `finit_module=0 errno=0`, but `/data/adb/ksud install` failed `Error: No such file or directory (os error 2)`, userspace failures=1, `KSU_DONE rc=-1`, exp exit 0, app FAILED (no uid 0 proof) |
| 12-30 17:56:10 | `a53faf2986ea` | `39a94504...` / 245 s | KernelSU-Next v3.4.2-412 | standalone `newest`, spread 12288/900, delay 30, `--avc-rounds 4 --avc-tries 1 --ksud-mode late-load` | round 1 `enforce=0`, 152 ms; total 2408 ms, 1 round | `PATCHED=243`, `finit_module=0`, `late-load`, userspace failures=0, exit 0, SUCCESS (earlier run at 199 s failed KASLR) |
| 12-30 18:47:54 | `a53faf2986ea` | `aa7b14c6...` / 494 s | FinaSU v2.2.3 | hybrid `newest:1:50,allcand:1:20`, spread 8192/600, delay 10, `--avc-mode classic --avc-rounds 1 --avc-tries 1 --ksud-mode late-load` | stage 1 `newest` `enforce=0`, 138 ms; total 1690 ms, 1 round | dynamic resolved=260 (13 added), `PATCHED=259`, `finit_module=0`, `late-load`, exit 0, SUCCESS |
| 12-30 19:18:56 | `a53faf2986ea` | `5650abfc...` / 194 s | BakaSU v1.0.0 | hybrid `newest:1:20,allcand:1:0`, spread 8192/600, delay 10, `--ksud-mode late-load` | stage 1 `newest` `enforce=0`, 82 ms; total 1694 ms, 1 round | dynamic resolved=243, `PATCHED=242`, `finit_module=0`, `late-load`, exit 0, SUCCESS |
| 12-30 19:44:47 | `a53faf2986ea` | `29e42cf5...` / 1119 s | KernelSU-Next v3.4.2-434 (selected BakaSU, changed) | hybrid `newest:1:20,allcand:1:0`, spread 8192/600, delay 10, `--ksud-mode late-load` | stage 1 `newest` `enforce=0`, 97 ms; total 1650 ms, 1 round | dynamic resolved=248 (2 added), `PATCHED=247`, `finit_module=0`, `late-load`, exit 0, SUCCESS |
| 12-30 20:09:40 | `28506125b105` | `08a83289...` / 217 s | KernelSU-Next v3.4.2-434 (selected KernelSU, changed) | hybrid `classic:1:30,newest:1:10,percan:1:15,allcand:1:25`, spread 16384/1200, delay 30, `--avc-rounds 1 --avc-tries 1 --ksud-mode late-load` | stage 1 `classic` `enforce=0`, 119 ms; total 2871 ms, 1 round | dynamic resolved=248, `PATCHED=247`, `finit_module=0`, `late-load`, exit 0, SUCCESS |
| 12-30 21:23:43 | `28506125b105` | `1e086b8f...` / 265 s | KernelSU-Next v3.4.2-434 | standalone `classic`, spread 16384/1200, delay 30, `--avc-rounds 3 --avc-tries 1 --ksud-mode late-load` | round 1 `classic` `enforce=0`, 155 ms; total 2965 ms, 1 round | dynamic resolved=248, `PATCHED=247`, `finit_module=0`, `late-load`, exit 0, SUCCESS (earlier hybrid run at 217 s failed AVC round 2) |
| 12-31 00:56:49 | `a8796eb7bfd9` | `afc2a4bb...` / 347 s | KernelSU-Next v3.4.2-434 | hybrid `newest:1:0,allcand:1:30,percan:1:30,classic:1:30`, spread 8192/600, delay 30, `--avc-rounds 1 --avc-tries 1 --ksud-mode late-load` | stage 1 `newest` `enforce=0`, 79 ms (`delay=0`); total 1645 ms, 1 round | dynamic resolved=248, `PATCHED=247`, `finit_module=0`, `late-load`, userspace failures=0, `KSU_DONE rc=0`, exit 0, SUCCESS (third run in the log after failures at 152/251 s) |
| 12-31 01:05:05 | `a8796eb7bfd9` | `a6fb8ed4...` / 262 s | KernelSU-Next v3.4.2-434 | hybrid `newest:1:80,allcand:1:0,percan:1:30,classic:1:30`, spread 12288/900, delay 30, `--avc-rounds 1 --avc-tries 1 --ksud-mode late-load` | stage 1 `newest` `enforce=0`, 161 ms (`delay=80`); total 2336 ms, 1 round | dynamic resolved=248, `PATCHED=247`, `finit_module=0`, `late-load`, userspace failures=0, `KSU_DONE rc=0`, exit 0, SUCCESS (same-boot retry after the 01:03:54 `failed-clean ... boot=` marker) |
| 12-31 02:30:02 | `84961181951e` | `70cf5f12...` / 170 s | KernelSU-Next v3.4.2-434 (selected KernelSU, changed) | standalone `newest`, spread 16384/1200, delay 20, `--avc-rounds 4 --avc-tries 1 --ksud-mode late-load --syms /data/local/tmp/ko-syms-dynamic.txt` | round 1 `newest` `enforce=1` (rollback invalidated 1/1), round 2 `newest` `enforce=0`; total 6117 ms, 2 rounds | dynamic resolved=248 (2 added), `PATCHED=247`, `finit_module=0`, `late-load`, userspace failures=0, `KSU_DONE rc=0`, exit 0, SUCCESS; proof dump has no `###srvlog` |

Negative/attempt evidence:

| Boot / logs | Manager / app | Failure observed |
|---|---|---|
| `4d236cfd`, 17:18:45 / 17:19:53 / 17:20:23 / 17:20:47 | KernelSU v3.3.2, `9e22957` | three stage-5 failures (`caps: UAF write failed`, `stage 5/9 FAILED: caps incomplete`; `reclaim unverified` / `spray: lost cpu4` / `pin spray: set cpu6 errno=22`, `affinity read-back dropped 2 of 8`); 17:20:47 succeeded same boot standalone `percan` |
| `39a94504`, 17:54:40 / 17:55:23 / 17:56:10 | KernelSU-Next v3.4.2-412, `a53faf2` | 17:54 caps failed (`spray: lost cpu7`); 17:55 and 17:56 first attempt failed KASLR (`no evdev node for anchor index 2288/2289`, `verify read failed` x4, `KASLR leak/validation failed (full)`); 17:56 second attempt succeeded standalone `newest` |
| `5801459d`, 18:37:40 | FinaSU v2.2.3, `a53faf2` | standalone `allcand` failed stage 5 before AVC (`reclaim unverified ... bytes=3317760`, `caps: UAF write failed`) |
| `aa7b14c6`, 18:41:08 / 18:41:22 / 18:43:50 / 18:45:24 / 18:47:07 / 18:47:54 | FinaSU v2.2.3, `a53faf2` | 18:41:08 no-manager exception; 18:41:22 first no-manager exception then FinaSU KASLR failure; 18:43/18:45 first/18:47 first attempts failed caps; 18:45 second attempt hybrid `classic` (schedule `newest:1:30,percan:1:30`) round 1 `newest` `enforce=1`, rollback invalidated 1/1, round 2 `candidates=0` -> `no candidate node`, exit 1; 18:47:54 second attempt succeeded hybrid `newest` |
| `1e086b8f`, 21:22:55 / 21:23:43 | KernelSU-Next v3.4.2-434, `2850612` | 21:22 and 21:23 first attempt hybrid `classic` round 1 `enforce=1`, invalidated node, round 2 `candidates=0` -> `no candidate node` / `setenforce grant failed`, exit 1, Enforcing restored; 21:23 second attempt succeeded standalone `classic` |
| `c953498e`, 17:48:01 | KernelSU-Next v3.4.2-412, `a53faf2` | AVC hybrid `percan` stage 1 succeeded; `--ksud-mode finit_module` userspace `ksud install` failed (`Error: No such file or directory (os error 2)`, userspace failures=1, `KSU_DONE rc=-1`); no uid 0 proof |
| `afc2a4bb`, 00:50:01 / 00:51:39 / 00:56:49 | KernelSU-Next v3.4.2-434, `a8796eb` | 00:50 hybrid `newest:1:30,...` at 152 s: round 1 `enforce=1`, invalidated 1/1, round 2 `candidates=0`, total 4633 ms / 2 rounds, exit 1; 00:51 retry at 251 s (`spread 8192 600`, `newest:1:0`) failed stage 5 (`uaf: write FAILED ... mode=switch`, `caps incomplete (eff=0 bnd=0)`), exit 1; 00:56 347 s retry succeeded |
| `a6fb8ed4`, 01:02:43 / 01:03:40 / 01:05:05 | KernelSU-Next v3.4.2-434, `a8796eb` | 01:02 and 01:03 first run at 121 s failed stage 5 caps (`mode=zero`, `caps incomplete (eff=0x5000e0005000e bnd=0xe)`); 01:03 second run at 178 s (`spread 12288 900`) failed stage 4 `no live cred` after repeated `uaf: write FAILED` (`reclaim unverified`), exit 1; 01:05 262 s same-boot retry succeeded |

Runtime limits after these logs: successful logs cover standalone `percan`,
standalone `newest`, standalone `classic`, and hybrid stage 1 only
(`newest` and `classic`). They do not demonstrate a successful standalone
`allcand` after `7a989aa`, a successful hybrid stage after stage 1, or a
successful `--ksud-mode finit_module` userspace install. Kernel
`finit_module()` loading itself succeeded (`finit_module=0 errno=0`) in every
modern log, including the 17:48 `finit_module`-mode attempt. No diting log
exists.

### 2026-12-30 log inventory

Complete per-file inventory of `/data/local/tmp/cve99491log/` (53 files).
App commits `da385c1` and `a6f9c59` are pre-rebase equivalents of `a8796eb`
and `626e2e1` seen in the 00:19 and 23:32 logs.

| File | Contents |
|---|---|
| `2026-12-30_17-06-03-627.log` | `146da3e`: Shizuku binder, permission not granted |
| `2026-12-30_17-06-05-426.log` | `146da3e`: permission not granted, request sent, still not granted |
| `2026-12-30_17-06-06-885.log` | `146da3e`: repeated permission not-granted/request attempts |
| `2026-12-30_17-06-12-636.log` | `146da3e`: permission not granted |
| `2026-12-30_17-06-15-906.log` | `146da3e`: request GRANTED, Check PASS uptime 1960 s |
| `2026-12-30_17-16-49-671.log` | `9e22957`: Shizuku permission not granted |
| `2026-12-30_17-16-54-533.log` | `9e22957`: GRANTED, KernelSU selected, Check PASS uptime 2599 s |
| `2026-12-30_17-18-15-654.log` | `9e22957`: Check PASS uptime 61 s |
| `2026-12-30_17-18-45-902.log` | `9e22957`: boot `4d236cfd`, uptime 92 s, KernelSU, stage-5 caps failure, exit 1 |
| `2026-12-30_17-19-53-360.log` | `9e22957`: same boot, uptime 159 s, stage-5 caps failure, exit 1 |
| `2026-12-30_17-20-23-132.log` | `9e22957`: same boot, uptime 189 s, standalone `classic`, stage-5 caps failure, exit 1 |
| `2026-12-30_17-20-47-861.log` | `9e22957`: same boot, uptime 214 s, standalone `percan` 2-round success |
| `2026-12-30_17-47-47-651.log` | `a53faf2`: preflight FAIL, Shizuku not granted, no kernel touch |
| `2026-12-30_17-47-50-843.log` | `a53faf2`: same preflight FAIL plus Check not granted |
| `2026-12-30_17-48-01-423.log` | `a53faf2`: permission granted, KernelSU-Next, boot `c953498e` uptime 106 s; hybrid `percan` AVC success but `finit_module` userspace install failed (`KSU_DONE rc=-1`) |
| `2026-12-30_17-54-40-986.log` | `a53faf2`: boot `39a94504` uptime 156 s, stage-5 caps failure (`spray: lost cpu7`) |
| `2026-12-30_17-55-23-956.log` | `a53faf2`: same boot uptime 199 s, KASLR failure x4 |
| `2026-12-30_17-56-10-027.log` | `a53faf2`: same boot uptime 199 s KASLR failure then uptime 245 s standalone `newest` success |
| `2026-12-30_18-35-06-604.log` | NUL-only (7491 bytes, no readable text) |
| `2026-12-30_18-37-40-421.log` | `a53faf2`: boot `5801459d` uptime 101 s, FinaSU, standalone `allcand` stage-5 failure before AVC |
| `2026-12-30_18-41-08-090.log` | `a53faf2`: boot `aa7b14c6` uptime 88 s, no-manager-selected exception |
| `2026-12-30_18-41-22-556.log` | `a53faf2`: same boot uptime 88 s no-manager exception, then FinaSU selected at 102 s, KASLR failure |
| `2026-12-30_18-43-50-194.log` | `a53faf2`: same boot uptime 250 s, FinaSU, stage-5 caps failure (`pin spray: set cpu4/cpu6 errno=22`, `spray: lost cpu7`) |
| `2026-12-30_18-45-24-031.log` | `a53faf2`: same boot uptime 250 s caps failure then uptime 343 s hybrid failure round 2 `candidates=0` (`no candidate node`) |
| `2026-12-30_18-47-07-403.log` | `a53faf2`: same boot uptime 447 s caps failure |
| `2026-12-30_18-47-54-861.log` | `a53faf2`: same boot uptime 447 s caps failure then uptime 494 s hybrid stage-1 `newest` success |
| `2026-12-30_19-14-51-182.log` | NUL-only (6551 bytes, no readable text) |
| `2026-12-30_19-18-56-298.log` | `a53faf2`: boot `5650abfc` uptime 194 s, BakaSU, hybrid stage-1 `newest` success |
| `2026-12-30_19-44-47-136.log` | `a53faf2`: boot `29e42cf5` uptime 1119 s, manager changed to KernelSU-Next, hybrid stage-1 `newest` success |
| `2026-12-30_19-54-50-349.log` | `a53faf2`: duplicate of the 19:44:47 root run plus Check PASS uptime 1722 s |
| `2026-12-30_19-56-19-844.log` | `2850612`: Shizuku permission not granted |
| `2026-12-30_19-56-27-093.log` | `2850612`: request GRANTED, KernelSU, Check PASS uptime 1819 s |
| `2026-12-30_19-56-45-569.log` | `2850612`: GRANTED, Check PASS at uptimes 1819 and 1837 s |
| `2026-12-30_20-08-00-752.log` | `2850612`: KernelSU, Check PASS uptime 118 s |
| `2026-12-30_20-08-19-623.log` | `2850612`: Check PASS uptime 118 s, manager changed to KernelSU-Next, Check PASS uptime 137 s |
| `2026-12-30_20-09-40-223.log` | `2850612`: checks at 118/137 s then boot `08a83289` uptime 217 s, hybrid stage-1 `classic` success |
| `2026-12-30_21-22-55-257.log` | `2850612`: boot `1e086b8f` uptime 217 s, KernelSU-Next, hybrid `classic` failure round 2 `candidates=0`, exit 1 |
| `2026-12-30_21-23-43-859.log` | `2850612`: same boot uptime 217 s hybrid failure then uptime 265 s standalone `classic` success |
| `2026-12-30_21-54-18-218.log` | `2850612`: Check PASS uptime 2099 s (module loaded from earlier root) |
| `2026-12-30_23-32-48-084.log` | `a6f9c59`: manager scan KernelSU -> KernelSU-Next -> SukiSU Nova, Check blocked by Shizuku permission |
| `2026-12-30_23-51-07-958.log` | `626e2e1`: KernelSU, Shizuku permission not granted |
| `2026-12-30_23-51-54-930.log` | `626e2e1`: request GRANTED, manager changed to KernelSU-Next, Check PASS uptime 9156 s |
| `2026-12-31_00-19-33-645.log` | `da385c1`: `Opened manager:` KernelSU, then manager changed to KernelSU-Next and `Opened manager:`; Shizuku not granted |
| `2026-12-31_00-19-37-012.log` | `da385c1`: same Open-manager sequence, request GRANTED, Check PASS uptime 10818 s |
| `2026-12-31_00-48-55-023.log` | `a8796eb`: Check PASS uptime 86 s, boot `afc2a4bb` |
| `2026-12-31_00-50-01-160.log` | `a8796eb`: 00:48 check plus boot `afc2a4bb` uptime 152 s hybrid failure round 2 `candidates=0` |
| `2026-12-31_00-51-39-462.log` | `a8796eb`: same 152 s failure plus uptime 251 s retry stage-5 caps failure |
| `2026-12-31_00-56-49-772.log` | `a8796eb`: same 152/251 s failures plus uptime 347 s hybrid stage-1 `newest` success, `Opened manager:` KernelSU-Next, Check PASS uptime 561 s |
| `2026-12-31_00-59-49-957.log` | NUL-only (11098 bytes, no readable text) |
| `2026-12-31_01-02-43-952.log` | `a8796eb`: boot `a6fb8ed4` uptime 121 s, stage-5 caps failure (`mode=zero`), exit 1 |
| `2026-12-31_01-03-40-555.log` | `a8796eb`: same 121 s failure plus uptime 178 s retry stage-4 `no live cred`, exit 1 |
| `2026-12-31_01-05-05-074.log` | `a8796eb`: `DONE failed-clean ... boot=a6fb8ed4...` marker, uptime 262 s hybrid stage-1 `newest` success |
| `2026-12-31_02-30-02-570.log` | `8496118`: boot `70cf5f12` uptime 170 s, KernelSU -> KernelSU-Next, dynamic syms 248, standalone `newest` 2-round success, no `###srvlog` in proof dump |

## Shared symbol assets

`ksu/ko_syms_5.10.246-garnet-diting.txt` is the single symbol table used by
`app/build.sh`, `scripts/fetch-assets.sh`, the app asset
`app/assets/ko-syms-5.10.246-garnet-diting.txt`, `tool/run.sh`, the CI workflows,
and `scripts/update-manager.py`. All 275 entries resolve at identical addresses
in the garnet dump. The asset was renamed to carry the garnet target
explicitly, with every consumer and `SYMS_SHA` source updated in the same
change. The garnet-specific artifacts are the kallsyms dump, profile, and
this note.

## Running

```sh
export DITING_SERIAL=<garnet-serial>
sh tool/run.sh check     # verify device/uid/SELinux/tracefs/uhid preconditions first
```

`DITING_SERIAL` keeps its historical name for either device. Before any run,
`Check` / `run.sh check` should report:

- `ro.product.device` = `garnet`
- uid 2000 and shell domain (`u:r:shell:s0`)
- SELinux `Enforcing`
- writable tracefs trigger/`tracing_on` and readable trace pipe, plus `/dev/uhid`

Follow the same safety rules as the root [`README.md`](../README.md): settled
boot (5–10 minutes; the 2026-12-25 run succeeded at 127 s, but an earlier ~90 s
attempt panicked), Enforcing only, panic risk on a reclaim miss, no retries
after a failed boot, and no device/firmware writes.
