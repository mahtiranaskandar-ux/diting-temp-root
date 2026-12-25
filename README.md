# Diting Temp Root

Memory-only temporary root, and optional KernelSU module loading, for:

- **Redmi K50 Ultra** (`diting`, model 22081212C) on Android 15 / HyperOS
  `OS3.0.4.0.VLFCNXM`;
- **Redmi Note 13 Pro 5G** (`garnet`, model 2312DRA50G, product
  `garnet_eea`) on Android 16 / HyperOS `OS3.0.303.0.WNREUXM`;

both on kernel `5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348`.

The chain uses **CVE-2026-99491** (wacom HID sibling `touch_input` UAF,
reachable from the `shell` SELinux domain through `/dev/uhid`) together with
**CVE-2026-98499** (ToolSerial out-of-bounds read) for the KASLR leak. It was
ported from the public 5.15 reference to this exact 5.10.246 build.

> **This is exploit code.** A failed heap reclaim can panic and reboot the
> phone. It supports only the listed device/kernel combinations — the offsets
> below will not work on another firmware. Nothing is written to boot, system,
> vendor, recovery or AVB; the root disappears on reboot. Do not run it on a
> device you cannot afford to lose, and do not run it while SELinux is
> `Permissive`.

**中文摘要**：仅支持 Redmi K50 Ultra（diting / 22081212C）与 Redmi Note 13 Pro
5G（garnet / 2312DRA50G）上述 5.10.246 内核版本。内存临时 root，重启失效。首次
冷启动直接运行可能 panic，建议开机后等 5–10 分钟；SELinux 必须为 Enforcing，
失败后先重启，不要在 Permissive 下重试。

## Status

| Item | Value |
|---|---|
| CVE | CVE-2026-99491 (+ CVE-2026-98499 for the leak) |
| Class | LPE — UAF write, fixed 8-byte store |
| Target | `garnet` / 2312DRA50G (device-verified), `diting` / 22081212C (device gate accepted; static port) |
| Kernel | `5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348`, built 2026-07-14 |
| Patch state | vulnerable; the fix first landed in 5.10.275 |
| SELinux | Enforcing, before and after the run |
| Persistence | none; KernelSU LKM is memory-only |
| Verified | 2026-12-12 on a retail `garnet` device with a locked bootloader; latest run 2026-12-25 at commit `606471e` with KernelSU-Next v3.4.2 (all recorded success/failure logs are from garnet) |
| Result | euid 0 + caps in a live process, `setenforce` granted, KernelSU-Next `su` works, module live, SELinux Enforcing |
| Manager compatibility | Device owner confirms all updates on the `manager-update` branch work on garnet: BakaSU, FinaSU, NovaSU (Nova), KernelSU, KernelSU-Next; the detailed log below is KernelSU-Next v3.4.2 late-load |

## Supported devices

| Device | `ro.product.device` | Model / product | Userspace | Status |
|---|---|---|---|---|
| Redmi K50 Ultra | `diting` | 22081212C | Android 15, HyperOS OS3.0.4.0.VLFCNXM | Device gate accepted; static port derived; no diting on-device log recorded |
| Redmi Note 13 Pro 5G | `garnet` | 2312DRA50G, `garnet_eea` | Android 16, HyperOS OS3.0.303.0.WNREUXM | Device-verified on 2026-12-12 and again on 2026-12-25 at commit `606471e` (KernelSU-Next v3.4.2); kallsyms checked in; all logs are from garnet |

Both targets report the exact kernel release
`5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348`, and both are accepted by
the app preflight and `tool/run.sh`. The app and `run.sh` refuse any other
`ro.product.device`. Garnet details and the checked-in symbol dump are in
[`port/garnet-5.10.246.md`](port/garnet-5.10.246.md).

## What it does

`exp` (non-KSU):

1. Leaks the KASLR slide from a forged wacom ToolSerial usage array.
2. Finds the post-exec `cred` and its LSM blob through tracefs.
3. Frees a sibling `input_dev`, reclaims it with an skb spray, and turns the
   pad's switch report into a controlled 8-byte kernel write.
4. Patches the current process's credential and capabilities, and the
   `avc_node` flags that block `setenforce`.
5. Starts an in-process command server that keeps euid 0 and the capability
   set, so commands can be run without losing caps across `exec`.

`exp-ksu` runs the same chain and then:

6. Patches the pinned KernelSU-Next v3.4.2 `android12-5.10` LKM resolved
   against the shared 275-entry `ko_syms_5.10.246-diting.txt` table for this
   build, loads it with `finit_module` (or uses `ksud late-load` when
   selected), runs `GRANT_ROOT`, finishes the selected manager's `ksud`
   install (or late-load), and grants root. SELinux returns to `Enforcing`.

The rootserver and the KernelSU module both live only in RAM.

## Requirements

- Redmi K50 Ultra / `diting` / 22081212C or Redmi Note 13 Pro 5G / `garnet`
  / 2312DRA50G with the exact kernel release above. The app and `run.sh` both
  refuse any other `ro.product.device`.
- SELinux `Enforcing`.
- A shell context with uid 2000 / `u:r:shell:s0`: either `adb shell`, or
  Shizuku started over ADB (the app uses this).
- `/sys/kernel/tracing` writable for `events/kmem/rss_stat/trigger` and
  `tracing_on`; `per_cpu/cpu0/trace_pipe_raw` readable; `/dev/uhid` present.
- A settled boot. The runner requires `sys.boot_completed=1` and uptime ≥ 60 s;
  5–10 minutes after boot remains the conservative recommendation. Garnet
  panicked at ~90 s uptime on 2026-12-12, while later runs at 633 s and 127 s
  succeeded.
- To build: Android NDK r29 for the tool; Android SDK 34 + JDK 21 for the app.

## Quick start — Android app

Prebuilt debug-signed APK:
[v1.0.0](https://github.com/KrisTHL181/diting-temp-root/releases/download/v1.0.0/DitingTempRoot.apk)
(SHA-256 `15a627f2808e48a5e50f8e00e098bac56be23e85db22311649e85b58f60440f6`).

```sh
git clone https://github.com/KrisTHL181/diting-temp-root.git
cd diting-temp-root

export ANDROID_SDK=$HOME/Android/Sdk
export ANDROID_NDK=$HOME/Android/Sdk/ndk/29.0.14206865
sh app/build.sh                 # builds the tool and fetches KSU assets as needed
adb -s "$SERIAL" install -r -t app/DitingTempRoot.apk
```

Start Shizuku **as the ADB shell** (not as root), grant the app the Shizuku
permission, open **Diting/Garnet Root**, tap **Check**, wait for a settled boot,
then tap **Root + KernelSU** and confirm **Run once**. Details and the
HyperOS install workaround are in [`app/README.md`](app/README.md).

## Quick start — CLI

```sh
export ANDROID_NDK=$HOME/Android/Sdk/ndk/29.0.14206865
sh scripts/fetch-assets.sh      # builds exp/exp-ksu, fetches pinned KernelSU-Next v3.4.2

export DITING_SERIAL=<serial>
sh tool/run.sh check            # preconditions only
sh tool/run.sh root             # full chain; then id + getenforce
sh tool/run.sh ksu              # full chain + KernelSU module load (finit_module default)
sh tool/run.sh rootcmd /system/bin/id
sh tool/run.sh quitroot
```

`DITING_SERIAL` keeps its historical name for either supported device.
`run.sh` refuses a device whose `ro.product.device` is neither `diting` nor
`garnet`, and refuses a non-Enforcing target. It also refuses a boot that has
not settled. Do not run the chain twice on the same boot after a failure;
reboot first.

## How it works

### 1. KASLR leak (CVE-2026-98499)

A uhid device's descriptor carries a forged ToolSerial usage array.
`wacom_wac_pen_serial_enforce()` reads 32 bits at `uhid + 0x58 + 4*index` and
delivers them as `EV_MSC/MSC_SERIAL` on a shell-readable evdev node. Indices
2288/2289 return `uhid_device_add_worker.cfi_jt`
(`0xffffffc00983eaf8` link-time), giving the slide.

### 2. Credential discovery

The shell is in `readtracefs` and can write the `kmem/rss_stat/trigger`, which
enables `kmem_cache_alloc`/`kmalloc` events. A child is forked with an exec
handshake; its post-exec committed `cred` (`bytes_req 0xa8`, `prepare_creds`
call-site low21 `0x18585c`) and the following LSM blob (`0xbc868`) appear as
pairs in the per-CPU raw ring.

### 3. Write primitive

`wacom_wac_shared` caches the sibling `input_dev` in `shared->touch_input`;
removing the sibling frees it without clearing the pointer. A pad report still
calls `input_event()` on the freed object. An skb spray reclaims the
kmalloc-2048 slot with a fake `input_dev` whose `vals` pointer is arbitrary;
`input_handle_event()` then stores a fixed 8-byte `input_value` there.

### 4. Credentials, capabilities, setenforce

A SYN word clears `fsuid/fsgid`; a switch word sets the capability fields.
The chain then patches the `avd.flags` byte of the AVC node that denies
`security:setenforce` for the shell domain, so SELinux can return to
`Enforcing` after the module load.

### 5. KernelSU

`ko_patch.c` rewrites the LKM's undefined symbols to absolute addresses
(`link_addr + slide`) using the shared 275-entry symbol table for this build,
fixes the vermagic, and appends `init_cred` for the `track_throne` rewrite.
The parent patches the module before the child's fsuid becomes 0. The child
loads it with `finit_module` (default) or, when `late-load` is selected, runs
`ksud late-load --kmi <derived> --allow-shell` after the userspace setup, with
the KMI derived from `uname().release`. SELinux is restored to `Enforcing`
immediately after the module load and again after userspace setup.
`ksu_boot.c` copies the runtime-pushed `libksud.so` (extracted from the
selected manager APK, with the package name passed via
`/data/local/tmp/ksu-pkg.txt`) to `/data/adb/ksud`, runs `GRANT_ROOT`, and
executes `ksud install` or `late-load`. The LKM is not kept anywhere. The
device owner confirms all updates on the `manager-update` branch work with
all five bundled managers (BakaSU, FinaSU, NovaSU/Nova, KernelSU,
KernelSU-Next).

### Kernel 5.10.246 offsets

The checked-in diting offset profile is
[`port/diting-5.10.246.profile.json`](port/diting-5.10.246.profile.json),
derived from diting artifacts; the separate
[`port/garnet-5.10.246.profile.json`](port/garnet-5.10.246.profile.json) keeps
the same shared values and records the 2026-12-12 garnet device checks
(`verified: 1`). These are the values for the 5.10.246 release:

| Item | Value |
|---|---|
| `input_dev` num/max/vals | 1504 / 1508 / 1512 |
| `sizeof(struct input_dev)` | 1584 (kmalloc-2048) |
| `sizeof(struct cred)` | 0xa8 |
| `prepare_creds` cred alloc site (low21) | 0x18585c |
| LSM blob alloc site (low21) | 0xbc868 |
| `avc_alloc_node` site (low21) | 0xc44e0 |
| `selinux_state` | `0xffffffc00aa53b90` |
| `uhid_device_add_worker.cfi_jt` | `0xffffffc00983eaf8` |

The full derivation, including the 5.15→5.10.246 mapping and the KSU symbol
table, is in [`port/REPORT.md`](port/REPORT.md) and
[`ksu/REPORT.md`](ksu/REPORT.md) (both in Chinese). The checked-in garnet
symbol dump (`port/garnet-5.10.246.kallsyms.txt`, extracted by the device
owner from `vmlinux.elf`) has 143,274 symbols with link base
`0xffffffc008000000`; all 13 profile symbol addresses and all 275 entries of
`ksu/ko_syms_5.10.246-diting.txt` also resolve at the same addresses in that
dump. The 2026-12-12 device success and failure logs were all from garnet, not
diting. See [`port/garnet-5.10.246.md`](port/garnet-5.10.246.md).

## Porting log (code-level)

This records how the chain reached its current state, including the actual
mechanism changed at each stage rather than only commit titles. `tool/patch.py`
is the generator: it reads the pristine 5.15 reference in
`upstream/CVE-2026-99491/` and applies asserted substitutions (`count(...) !=
1` fails the build) to produce `tool/src/*`. `tool/build.sh` re-runs it before
every build, so exploit/tool edits belong in `tool/patch.py`, not only in the
generated `tool/src/` copies. Commit ids below follow the working history from
the initial release through the current `fix/avc-hybrid-fallback` tip
(`4069946`); existing branch tips were kept unchanged.

### 1. diting baseline (`e99fdc6`)

Ported the public 5.15 wacom/uhid chain to the 5.10.246 build (released under the initial diting name):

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
  logs in this README (success and failure) were produced on a garnet device;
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
- `ksu/ko_syms_5.10.246-diting.txt` stays the single shared symbol-table asset
  because `app/build.sh`'s `SYMS_SHA`, `scripts/fetch-assets.sh`, `tool/run.sh`
  and CI bake that path; renaming it would break those contracts. Details and
  limits are in [`port/garnet-5.10.246.md`](port/garnet-5.10.246.md). The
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
  failed write (`0a420cc`). `classic` writes one node.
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
  revalidated before every run. The verified 2026-12-25 run used
  `--spread 16384 1200 --cpu 0-7 --patch-delay 30 --avc-mode newest
  --attempts 4 --ksud-mode late-load`. `f0a50a1`/`10edb58` pass the validated
  argv directly to `ShizukuShell.exec()` (no shell interpolation) and harden the
  proof/manager flow.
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
- Still without a separate on-device log: multi-stage/hybrid `--avc-schedule`
  combinations, and the `--ksud-mode finit_module` userspace-install branch
  (the module itself is loaded via `finit_module` in both modes). Do not mark
  those specific paths as device-verified until a log is saved.
- For diting, still unverified on device: the boot KASAN/MTE state (a
  tag-faulting UAF would stop the chain), tracefs trigger write permission,
  evdev read access, SELinux policy around the enforce open, and KSU manager
  loading. `port/diting-5.10.246.profile.json` stays `verified: 0`.
  `port/garnet-5.10.246.profile.json` is `verified: 1` with the garnet runtime
  checks recorded from 2026-12-12 and 2026-12-25.
- To resume a tool change: edit `tool/patch.py`, run `python3 tool/patch.py`,
  confirm a second run makes no further diff, run
  `gcc -fsyntax-only -std=gnu11 -DDITING_NO_KSU -Itool/src tool/src/exp.c
  tool/src/ko_patch.c tool/src/ksu_boot.c`, and run `git diff --check`. For a
  device test follow the safety text below; do not modify phone firmware,
  boot, vendor, or persistent partitions.
- Existing branch tips were preserved: `fix/source-audit-fixes` at `81f7e1a`,
  `feat/timing-affinity-hardening` at `0a420cc`, `fix/uaf-spray-all-cpus` at
  `dba167e`, and the base work continues from `4069946`.

## Verified result on garnet (2026-12-12)

All success and failure logs in this repository were produced on the
garnet device (Redmi Note 13 Pro 5G); no diting device log exists.

| Step | Result |
|---|---|
| `Check` at uptime 80 s | garnet, uid 2000, `u:r:shell:s0`, Enforcing, tracefs + uhid writable |
| First `Root + KernelSU` at ~90 s uptime | **panic/reboot** during the credential stage — the reclaim-miss risk is real |
| Retry at uptime 633 s, no other root apps | **SUCCESS** |
| Proof | `su -c id` → `uid=0(root) ... u:r:ksu:s0`; `getenforce` → `Enforcing`; `kernelsu` Live in `/proc/modules` |
| Root command | `/system/bin/id` through the live rootserver, `rc=0` |

Screenshot: [`docs/screenshot-success.png`](docs/screenshot-success.png).

## Latest verified result on garnet (2026-12-25, KernelSU-Next v3.4.2)

App commit `606471ef95be8327b2f806856f41b0fdc88d55a0`
(`[*] App commit: 606471ef95be`), manager `kernelsu-next`
(`com.rifsxd.ksunext`, installed version reported `v3.4.2-412-g637c18ba`).

| Step | Result |
|---|---|
| Manager / assets | App selected `com.rifsxd.ksunext`, extracted `lib/arm64-v8a/libksud.so` (8,924,688 bytes), and pushed `exp-ksu`, `ksu-a12.ko`, symbol table, `ksu-pkg.txt`, and `libksud.so` with SHA-256 checks passed |
| First tap | Preflight blocked with `Shizuku permission is not granted` — aborted before any kernel touch |
| Permission + preflight | `Check` requested Shizuku permission and got `GRANTED`; next preflight passed with boot `0743f9a8-eb8a-4bcd-8dbe-e331771e01ea`, uptime 127 s, SELinux Enforcing |
| Command | `exp-ksu --spread 16384 1200 --cpu 0-7 --patch-delay 30 --avc-mode newest --attempts 4 --ksud-mode late-load --syms /data/local/tmp/ko-syms-5.10.246-diting.txt` |
| Leak / credentials | `worker.func = 0xffffffd79d83eaf8`, slide `0x1794000000`; all-CPU trace produced 2 cred candidates; euid oracle hit candidate 1/2 on try 1 |
| AVC | `newest` mode with 1 candidate; round 1 succeeded after 77 ms (AVC total 2718 ms); shell `setenforce` granted |
| KernelSU LKM | `PATCHED=243 MISSING=0 VERMAGIC=5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348 SMP preempt mod_unload modversions aarch64`; `[ksu] finit_module=0 errno=0 enforce=1`; module live |
| KernelSU userspace | `GRANT_ROOT ioctl: rc=0`; `/data/adb/ksud late-load --kmi android12-5.10`; `userspace failures=0 module=1 enforce=1`; `KSU_DONE rc=0` |
| Proof | Child/rootserver `uid=0 euid=0 ctx=u:r:ksu:s0`; `su` → uid 0; `getenforce` → `Enforcing`; `kernelsu 507904 0 - Live ... (O)` in `/proc/modules`; `exp exit code=0`; app `SUCCESS`; `su_uid0=true su_enforce=true module_loaded=true` |

## Repository layout

```
app/                      Android front end (Java, no Gradle)
docs/                     screenshot
ksu/                      KernelSU symbol table + report
port/                     offsets, static port report, garnet kallsyms dump
scripts/fetch-assets.sh   build exp/exp-ksu, fetch pinned KernelSU-Next v3.4.2 bits
tool/                     CLI exploit, patch.py, runner
upstream/CVE-2026-99491/  pristine 5.15 reference used by patch.py (GPL-2.0)
```

## Risks and limits

- **Panic risk.** A reclaim miss panics the kernel. There is no retry and no
  recovery from a hard brick on a locked bootloader.
- **Exact build only.** The offsets, call sites and KSU symbol table are tied
  to `5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348`. A firmware update
  that includes the 5.10.275 fix closes the vulnerability.
- **Fresh boot is unreliable.** Wait 5–10 minutes after boot; the 2026-12-12
  attempt at ~90 s uptime panicked, while later runs at 633 s and 127 s
  succeeded.
- **Never use Permissive.** The `setenforce` AVC check becomes a no-op, and a
  second run can deadlock the kernel. A leftover permissive state requires a
  physical reboot.
- **No persistence.** The KSU manager remains installed, but the module is
  gone after reboot; `su` only works after a new successful run.
- **Your responsibility.** Rooting may void warranties and violate local law
  or service terms. Use it on your own device, with intent to modify it.

## Credits

- CVE-2026-99491 5.15 reference: [woshigenm/CVE-2026-99491](https://github.com/woshigenm/CVE-2026-99491) (GPL-2.0-only)
- 6.18 port and retained reference tree: [Yunnijian/CVE-2026-99491](https://github.com/Yunnijian/CVE-2026-99491) (GPL-2.0-only)
- `ko_patch.c`: Copyright (c) 2026 woshigenm, MIT; see [`upstream/CVE-2026-99491/THIRD_PARTY_NOTICES.md`](upstream/CVE-2026-99491/THIRD_PARTY_NOTICES.md)
- [KernelSU](https://github.com/tiann/KernelSU) (GPL-3.0) and [Shizuku](https://github.com/RikkaApps/Shizuku) (Apache-2.0) are fetched at build time, not vendored
- Linux kernel symbols and the wacom/uhid code paths: GPL-2.0

## License

GPL-2.0-only. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
