# diting / garnet CVE-2026-99491 temp-root tool

Targets: `diting` / 22081212C (Redmi K50 Ultra) and `garnet` / 2312DRA50G
(Redmi Note 13 Pro 5G), kernel
`5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348`. `run.sh` verifies
`ro.product.device` is `diting` or `garnet` before touching the device, and
refuses to run unless SELinux is `Enforcing`.

Memory-only temporary root. No boot/system/vendor/recovery writes, no AVB
changes, no persistent modules. `exp` provides euid/uid 0 + capabilities in a
live process plus a reusable root command entry. `exp-ksu` additionally
loads the patched pinned KernelSU-Next v3.4.2 `android12-5.10` LKM into the
running kernel (default `finit_module`, optional `late-load`); the module is
memory-only and disappears on reboot.

## Build

Fixed toolchain: Android NDK r29. Point `ANDROID_NDK` at it, or extract it as
`../toolchain/android-ndk-r29`:

```sh
export ANDROID_NDK=$HOME/Android/Sdk/ndk/29.0.14206865
sh build.sh
```

`build.sh` regenerates the shared 5.10.246 diting/garnet source set from the
pristine 5.15 reference via `patch.py` (every substitution is asserted), then builds:

- `build/exp` — patched chain, KernelSU disabled (`-DNO_KSU`)
- `build/exp-ksu` — same chain, KernelSU module loader enabled
- `build/poc` — unmodified wacom UAF PoC
- `build/leakgen` — patched leak harness (argv validated, poll/IO checked)

## KSU assets

`run.sh ksu` needs a matching LKM (`kernelsu.ko`), its `libksud.so`, and the
shared 275-entry fallback symbol table (`ksu/ko_syms_5.10.246-garnet-diting.txt`) for
this exact kernel:

```sh
sh ../scripts/fetch-assets.sh
```

That builds `exp`/`exp-ksu` and prepares the app assets (static fallback
symbols plus tracked kallsyms). The Android app discovers installed
KernelSU-family managers at runtime and extracts their `.ko`/symbols itself, so
no manager upload or `manager-update` checkout is needed. For standalone CLI
`run.sh ksu`, point `DITING_KSU_KO` and `DITING_LIBKSUD` at a matching LKM and
manager `libksud.so` (or place them in the default paths in `run.sh`). Nothing
from KernelSU is committed here. Runtime discovery works with the installed
managers: BakaSU, FinaSU, NovaSU/Nova (including its randomized library
filename), KernelSU, and KernelSU-Next (the detailed log here is KernelSU-Next
v3.4.2 late-load).

## Usage

```sh
export DITING_SERIAL=<serial>
sh run.sh check      # id/getenforce/auxv/tracefs probe
sh run.sh leak       # ToolSerial OOB -> worker.func + KASLR slide only
sh run.sh full       # full chain, no post-root command
sh run.sh root [cmd] # full chain, then run cmd (default: id + getenforce)
sh run.sh ksu        # full chain + KernelSU load (default finit_module), then su proof
sh run.sh rootcmd <cmd>   # send another command to a live rootserver
sh run.sh quitroot   # stop the rootserver
```

`run.sh` requires a settled boot (`sys.boot_completed=1`, uptime ≥ 60 s) and
defaults to a spray of 16384 messages over 1200 ms. Operationally wait 5–10
minutes after boot; garnet runs succeeded at ~633 s and 127 s uptime, but an
earlier ~90 s attempt panicked. The same CLI accepts `diting` or `garnet`;
`DITING_SERIAL` keeps its historical name.

## Verified on garnet

### 2026-12-12 (initial KernelSU v3.3.1 run)

- KASLR leak: `worker.func = 0xffffffe346c3eaf8`, slide `0x233d400000`
  (link-time `uhid_device_add_worker.cfi_jt` = `0xffffffc00983eaf8`).
- First full run: 8 cred/blob pairs, euid oracle hit on the first candidate;
  `CapEff=0x0005000e0005000e`, `CapBnd=0xe`; AVC node found and `setenforce`
  granted. In-process proof: `uid=2000 euid=0`, `ctx=u:r:shell:s0`.
- KSU module load: `finit_module=0`, `ksud` installed, `GRANT_ROOT rc=0`,
  `su -c id` → `uid=0(root) ... u:r:ksu:s0`, `getenforce` → `Enforcing`.

### 2026-12-25 (commit `606471e`, KernelSU-Next v3.4.2)

- Command: `exp-ksu --spread 16384 1200 --cpu 0-7 --patch-delay 30
  --avc-mode newest --attempts 4 --ksud-mode late-load --syms
  /data/local/tmp/ko-syms-5.10.246-garnet-diting.txt`; manager `com.rifsxd.ksunext`
  (`v3.4.2-412-g637c18ba`) was selected and its `libksud.so` extracted from the
  installed APK, with all asset SHA-256 checks passed.
- KASLR leak: `worker.func = 0xffffffd79d83eaf8`, slide `0x1794000000`; 2 cred
  candidates from all-CPU traces; euid oracle hit candidate 1/2 on try 1.
- AVC: `newest` candidate 1, round 1 succeeded in 77 ms (total 2718 ms);
  `setenforce` granted.
- KSU: `PATCHED=243 MISSING=0`, `finit_module=0`, module live,
  `GRANT_ROOT ioctl rc=0`, `/data/adb/ksud late-load --kmi android12-5.10`,
  `userspace failures=0`, `EXP exit code=0`, `su` uid 0, `Enforcing`.
- Preflight note: an earlier tap stopped before kernel touch because Shizuku
  permission was not granted; after `Check` granted it, the run passed at
  127 s uptime and succeeded.
- Same-day `allcand` sequence on boot `fda1c353-aec3-4003-968a-db6a95f286d9`
  (no reboot between attempts): first attempt with `--spread 16384 1200
  --attempts 4 --avc-mode allcand` failed at AVC (`round 1` one candidate
  `enforce=1`; `round 2` `candidates=0` → `no candidate node`, exit 1, no
  module; Enforcing). A second attempt with `--spread 8192 600 --attempts 8
  --avc-mode allcand --ksud-mode late-load` succeeded at round 1
  (`enforce=0`, 137 ms; total 1524 ms): module live, `GRANT_ROOT ioctl rc=0`,
  `ksud late-load --kmi android12-5.10`, `su` uid 0, Enforcing, exit 0.
  Parameters changed between attempts, so the cause of the fresh candidate is
  not isolated by this log. `percan`, `classic`, hybrid `--avc-schedule`
  (paused), and the `finit_module` userspace-install branch remain unlogged.

## Safety

- A reclaim miss can panic the device. There is no automatic retry. If a run
  fails cleanly with SELinux still Enforcing on the same boot, a manual retry
  is allowed; after a panic/reboot or with SELinux not Enforcing, reboot and
  wait for a settled boot before trying again.
- Never run with SELinux `Permissive`: the setenforce AVC check becomes a
  no-op, and a second run can deadlock the kernel.
- The tool refuses any product other than `diting` or `garnet` and refuses a
  non-Enforcing target.

Garnet metadata and the checked-in symbol dump:
[`../garnet-docs/garnet-5.10.246.md`](../garnet-docs/garnet-5.10.246.md). All recorded
success/failure logs and the end-to-end verification above are from garnet.
