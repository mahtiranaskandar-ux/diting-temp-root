# Diting Temp Root

Memory-only temporary root, and optional KernelSU late-load, for the
**Redmi K50 Ultra** (`diting`, model 22081212C) on HyperOS
`OS3.0.4.0.VLFCNXM`, kernel
`5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348`.

The same build is also ported to the **Redmi Note 13 Pro 5G** (`garnet`, model
2312DRA50G, `garnet_eea`); see
[`garnet-docs/garnet-5.10.246.md`](garnet-docs/garnet-5.10.246.md) for garnet
details and device logs.

The chain uses **CVE-2026-99491** (wacom HID sibling `touch_input` UAF,
reachable from the `shell` SELinux domain through `/dev/uhid`) together with
**CVE-2026-98499** (ToolSerial out-of-bounds read) for the KASLR leak. It was
ported from the public 5.15 reference to this exact 5.10.246 build.

> **This is exploit code.** A failed heap reclaim can panic and reboot the
> phone. It supports one kernel build only — the offsets below will not work
> on another firmware. Nothing is written to boot, system, vendor, recovery or
> AVB; the root disappears on reboot. Do not run it on a device you cannot
> afford to lose, and do not run it while SELinux is `Permissive`.

**中文摘要**：仅支持 Redmi K50 Ultra（diting / 22081212C）与 Redmi Note 13 Pro 5G
（garnet / 2312DRA50G）上述内核版本。内存临时 root，重启失效。首次冷启动直接
运行可能 panic，建议开机后等 5–10 分钟；SELinux 必须为 Enforcing，失败后先重启，
不要在 Permissive 下重试。

## Status

| Item | Value |
|---|---|
| CVE | CVE-2026-99491 (+ CVE-2026-98499 for the leak) |
| Class | LPE — UAF write, fixed 8-byte store |
| Target | `diting` / 22081212C, Android 15 userspace, HyperOS OS3.0.4.0.VLFCNXM; `garnet` / 2312DRA50G also supported |
| Kernel | `5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348`, built 2026-07-14 |
| Patch state | vulnerable; the fix first landed in 5.10.275 |
| SELinux | Enforcing, before and after the run |
| Persistence | none; KernelSU LKM is memory-only |
| Verified | 2026-12-12 on a retail `garnet` device with a locked bootloader (all recorded logs are from garnet) |
| Result | euid 0 + caps in a live process, `setenforce` granted, KernelSU `su` works |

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

6. Patches the official KernelSU v3.3.1 `android12-5.10` LKM against the
   226-symbol table for this build, loads it with `finit_module`, installs
   `ksud`, and grants root. SELinux returns to `Enforcing`.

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
- A settled boot. The runner requires `sys.boot_completed=1` and uptime ≥ 60 s,
  but 5–10 minutes after boot is the reliable window.
- To build: Android NDK r29 for the tool; Android SDK 37.2 (build-tools 37.0.0) + JDK 21 for the Miuix/Compose app.

## Quick start — Android app

Prebuilt debug-signed APK:
[GarnetDitingTempRoot.apk](https://github.com/mahtiranaskandar-ux/diting-temp-root/releases/download/v2.0.1/GarnetDitingTempRoot.apk)
from the [v2.0.1 release](https://github.com/mahtiranaskandar-ux/diting-temp-root/releases/tag/v2.0.1).

```sh
git clone https://github.com/mahtiranaskandar-ux/diting-temp-root.git
cd diting-temp-root

export ANDROID_SDK=$HOME/Android/Sdk
export ANDROID_NDK=$HOME/Android/Sdk/ndk/29.0.14206865
sh scripts/fetch-assets.sh      # builds the tool and fetches KSU assets
sh app/build.sh                 # Gradle :app:assembleDebug -> app/GarnetDitingTempRoot.apk
adb -s "$SERIAL" install -r -t app/GarnetDitingTempRoot.apk
```

Start Shizuku **as the ADB shell** (not as root), grant the app the Shizuku
permission, open **Diting Temp Root**, tap **Check**, wait for a settled boot,
then tap **Root + KernelSU** and confirm **Run once**. Details and the
HyperOS install workaround are in [`app/README.md`](app/README.md).

## Quick start — CLI

```sh
export ANDROID_NDK=$HOME/Android/Sdk/ndk/29.0.14206865
sh scripts/fetch-assets.sh      # builds exp/exp-ksu, fetches official KSU v3.3.1

export DITING_SERIAL=<serial>
sh tool/run.sh check            # preconditions only
sh tool/run.sh root             # full chain; then id + getenforce
sh tool/run.sh ksu              # full chain + KernelSU late-load
sh tool/run.sh rootcmd /system/bin/id
sh tool/run.sh quitroot
```

`run.sh` refuses a device other than `diting` or `garnet` and a non-Enforcing
target. It also refuses a boot that has not settled. After a clean failure with
SELinux still Enforcing, a manual retry on the same boot is allowed; if SELinux
is not Enforcing or the device panicked/rebooted, reboot and wait for a settled
boot first.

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
(`link_addr + slide`), fixes the vermagic, and appends `init_cred` for the
`track_throne` rewrite. `ksu_boot.c` loads it with `finit_module`, runs
`ksud`, and installs the manager. The LKM is not kept anywhere.

### Shared garnet / diting 5.10.246 offsets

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
[`ksu/REPORT.md`](ksu/REPORT.md) (both in Chinese).

## `exp.c` / `patch.py` development report

`tool/src/exp.c` is generated source, not the place to edit. `tool/patch.py`
reads the pristine 5.15 reference in `upstream/CVE-2026-99491/`, copies it into
`tool/src/`, and applies asserted transformations (`count(...) == 1`; any
missing or duplicated anchor aborts generation). `tool/build.sh` runs
`patch.py` before every build, so edits made only to `tool/src/exp.c` are
overwritten on the next build. The same generator writes `poc.c`,
`ko_patch.c`, `ksu_boot.c`, `ksu_boot.h`, and `leakgen.c`.

As of commit `606471e`, `tool/patch.py` is 4,808 lines long and touched by 48
commits; the generated `tool/src/exp.c` is 3,309 lines across 42 commits
(including the initial 2,363-line release).

| Period | Key commits | Development |
|---|---|---|
| 2026-12-12 | `e99fdc6` | Initial port: 1,245-line `patch.py` plus 2,363-line `exp.c`; rewrites garnet 5.10.246 symbol addresses, `input_dev` offsets, cred/blob/AVC allocation sites, and injects the in-process root command server. |
| 2026-12-16 | `5467eb9` | KernelSU-Next v3.4.2 support, `GRANT_ROOT` before userspace install/late-load, and four extra symbols; generator grows to 1,278 lines. |
| 2026-12-17–18 | `3cdb42d`, `24c146d`, `8ff171e`, `75d365a`, `fce4e8f`, `e73e7ef`, `8d6ade8`, `c90e51d`, `456e917`, `7349938`, `9ba1d50` | Spray draining before writes and 16384/1200 defaults, `--cpu` range/list bitmask affinity inherited by the child, all-CPU trace reads with deduplicated cred pointers, direct `execv` `ksud` loading, four AVC retries, and timing probes; generator reaches 1,582 lines. |
| 2026-12-19 | `3899689`, `5c86d80`, `6f68e74`, `d4989c0`, `21f90b4`, `9c6878b`, `e4a582d`, `d59f6c2`, `582c484`, `f44377f`, `2501c35`, `b6e31de` | Multi-candidate AVC collection, CPU pinning/single-CPU trace read, regenerated dynamic manager lookup, shorter trace windows, all-candidate sweep and revert, proof-file retention, newest-candidate mode, `--patch-delay`, and `--avc-mode`/`--attempts`; generator reaches 1,799 lines. |
| 2026-12-22–23 | `9e1aa92`, `316dcbf`, `f0125ef`, `872e84f`, `062e75b`, `e593b07` | Honors `--attempts`, adds hybrid `--avc-schedule` stages and per-stage delays, adds `--ksud-mode` carried through `ksu.cfg`, and uses exact `nanosleep` delay handling; generator reaches 1,911 lines. |
| 2026-12-23–24 | `10edb58`, `8d729a7`, `c7e4f5f`, `e9f6b6a`, `c80af9a`, `6be26f4`, `057118a`, `a7f2b1f`, `9ffd6db`, `54c2a88`, `81f7e1a`, `b2cc9e5`, `0a420cc` | Large source-audit hardening (`10edb58`: bounds/varargs checks, error propagation, loader and parser hardening; dead `vuln_precheck.h` removed), round timing and 0 ms delay support, full spray drain without the 10-read cap, `leakgen` argument validation, newest rotation/retry, preserved abort paths, CPU pin verification/read-back, mask restore, and percan abort; generator reaches 4,705 lines and `exp.c` 3,193 lines. |
| 2026-12-25 | `dba167e`, `aaa1a65`, `4069946` | Restores the CPU mask before reclaim spray (`dba167e`); moves hybrid schedules to one attempt per stage with cached candidates (`aaa1a65`) and then fresh candidates per stage with invalidation of used candidates (up to five trigger attempts, `4069946`); final `patch.py` 4,808 lines and `exp.c` 3,309 lines. |

Early history contains a few commits that edited `tool/src/exp.c` directly
(for example `48cdfe0` and `62447a5`) before a generator sync in `3899689`
and `e9f6b6a`; since `tool/build.sh` always regenerates the source set, the
safe modification path is:

1. Edit the relevant `REPL` entry or asserted replacement block in
   `tool/patch.py`, or add a new block with an exact anchor and `count`
   validation.
2. Run `python3 tool/patch.py` (twice to confirm idempotency) and check the
   generated `tool/src/exp.c`.
3. Check syntax with
   `gcc -fsyntax-only -std=gnu11 -DNO_KSU -Itool/src tool/src/exp.c tool/src/ko_patch.c tool/src/ksu_boot.c`
   (omit `-DNO_KSU` for the `exp-ksu` path).
4. Run `sh tool/build.sh` to produce `tool/build/exp` and `exp-ksu`, then
   `sh scripts/fetch-assets.sh` to update `app/assets/`, and `sh app/build.sh`
   to repackage the APK.

`-DNO_KSU` excludes the KernelSU portions of `exp.c` from `exp`;
`exp-ksu` builds without that define. Common exploit changes therefore affect
both binaries, while changes inside the `#ifndef NO_KSU` blocks affect
only `exp-ksu`.

## Verified result (2026-12-12, garnet)

| Step | Result |
|---|---|
| `Check` at uptime 80 s | garnet, uid 2000, `u:r:shell:s0`, Enforcing, tracefs + uhid writable |
| First `Root + KernelSU` at ~90 s uptime | **panic/reboot** during the credential stage — the reclaim-miss risk is real |
| Retry at uptime 633 s, no other root apps | **SUCCESS** |
| Proof | `su -c id` → `uid=0(root) ... u:r:ksu:s0`; `getenforce` → `Enforcing`; `kernelsu` Live in `/proc/modules` |
| Root command | `/system/bin/id` through the live rootserver, `rc=0` |

Screenshot: [`docs/screenshot-success.png`](docs/screenshot-success.png).

## Repository layout

```
app/                      Android front end (Java, no Gradle)
docs/                     screenshot
garnet-docs/              garnet-specific notes, logs, and porting detail
ksu/                      garnet-diting 5.10.246 KernelSU symbol table + report
port/                     offset profile + static port report
scripts/fetch-assets.sh   build exp/exp-ksu, fetch official KSU v3.3.1 bits
tool/                     CLI exploit, patch.py, runner
upstream/CVE-2026-99491/  pristine 5.15 reference used by patch.py (GPL-2.0)
```

## Risks and limits

- **Panic risk.** A reclaim miss panics the kernel. There is no automatic retry,
  and there may be no recovery from a hard brick on a locked bootloader.
- **Exact build only.** The offsets, call sites and KSU symbol table are tied
  to `5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348`. A firmware update
  that includes the 5.10.275 fix closes the vulnerability.
- **Fresh boot is unreliable.** Wait 5–10 minutes after boot; the first
  attempt in the test happened too early and rebooted the phone.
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
