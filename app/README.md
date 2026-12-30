# Diting/Garnet Root — Android app

Android front end for the CVE-2026-99491 temporary-root tool on
**diting** (Redmi K50 Ultra / 22081212C) and **garnet** (Redmi Note 13 Pro 5G /
2312DRA50G). Everything runs through a **Shizuku server started over ADB**
(i.e. as uid 2000 / `u:r:shell:s0`). Once Shizuku is running, no PC is needed
for the exploit itself.

- Package: `com.hawks.cve99491`
- App label: **Diting/Garnet Root**
- minSdk 26, target/compileSdk 37 (minor API 2)
- Miuix-style Jetpack Compose UI (Kotlin) with a settings/run-params screen
- Memory-only: no boot/system/vendor/recovery writes, no AVB changes,
  nothing survives a reboot.

The exploit itself and its source live in [`../tool`](../tool). This app
carries the built binaries, a static fallback symbol table, and kernel
kallsyms for runtime KernelSU manager discovery and module extraction.

## Build

Requirements:

- Android SDK with `build-tools/37.0.0` and `platforms/android-37.2`
- JDK 21
- Android NDK r29 (only needed when the tool binaries are not built yet)
- `curl`, `unzip`

```sh
export ANDROID_SDK=$HOME/Android/Sdk
export ANDROID_NDK=$HOME/Android/Sdk/ndk/29.0.14206865   # your r29 path
sh ../scripts/fetch-assets.sh   # once, or when assets/exp is missing
sh build.sh
```

`build.sh` runs the Gradle wrapper (`./gradlew :app:assembleDebug`) and copies
the APK to `app/GarnetDitingTempRoot.apk`. Generated assets live under `app/assets/`
(ignored by git) and are prepared by
[`../scripts/fetch-assets.sh`](../scripts/fetch-assets.sh): `exp`/`exp-ksu`
are built by `tool/build.sh`, the static fallback symbol table comes from
`ksu/ko_syms_5.10.246-garnet-diting.txt`, and
`app/assets/kallsyms/garnet-5.10.246.kallsyms.txt.gz` is tracked in git. No
manager APK, `libksud.so`, `kernelsu.ko` or `manifest.json` is bundled;
managers are discovered from installed packages at runtime. Gradle also embeds
the current git commit (`HEAD`, first 12 hex digits) in the APK; the app prints
it as the first log line, `[*] App commit: <commit>`. Output:
`GarnetDitingTempRoot.apk`, signed with a debug keystore.

## Install

```sh
SERIAL=<your-device-serial>
adb -s "$SERIAL" install -r -t GarnetDitingTempRoot.apk
```

Debug builds use the standard local debug keystore (CI builds generate a fresh
one), so an APK built on another machine can have a different signature. If Android reports
`INSTALL_FAILED_UPDATE_INCOMPATIBLE`, uninstall the old package first
(`adb uninstall com.hawks.cve99491`); the Shizuku permission then has to be
granted again, and the Shizuku server restarted so it re-reads the new UID.

HyperOS may refuse with `INSTALL_FAILED_USER_RESTRICTED`. The following
settings were used on the test device and persisted:

```sh
adb -s "$SERIAL" shell settings put secure adb_install_need_confirm 0
adb -s "$SERIAL" shell settings put global adb_install_need_confirm 0
adb -s "$SERIAL" shell settings put secure install_non_market_apps 1
adb -s "$SERIAL" shell settings put global verifier_verify_adb_installs 0
adb -s "$SERIAL" install -r -t GarnetDitingTempRoot.apk
```

Alternatively enable Developer options → **Install via USB**.

## Start Shizuku as the ADB shell

The Shizuku manager ships a native starter named `libshizuku.so` (it is an
executable despite the name):

```sh
P=$(adb -s "$SERIAL" shell pm path moe.shizuku.privileged.api | tr -d '\r' | cut -d: -f2)
LIB=$(dirname "$P")/lib/arm64/libshizuku.so
adb -s "$SERIAL" shell "$LIB"
```

Expected output includes `info: starting server...` and
`info: shizuku_starter exit with 0`. Verify:

```sh
adb -s "$SERIAL" shell 'ps -A -o PID,USER,NAME | grep shizuku_server'
# <pid> shell shizuku_server
```

Do **not** start Shizuku with root. The exploit path and its euid oracle
assume the shell credential and `u:r:shell:s0`; the app refuses a
root-started server.

## Grant the Shizuku permission

Grant before starting the server, or restart the server afterwards:

```sh
adb -s "$SERIAL" shell pm grant com.hawks.cve99491 moe.shizuku.manager.permission.API_V23
```

The app also has a **Grant Shizuku** button; the visible Shizuku dialog needs
one tap.

## Use

1. Launch **Diting/Garnet Root**. The status card shows the Shizuku binder,
   permission, server uid, API version and SELinux context. The manager card
   scans installed apps at runtime for KernelSU-family managers (including
   forks whose `libksud.so` filename is randomized, such as Nova), scans their
   aarch64 native-library payloads for embedded `<kmi>_kernelsu.ko` assets and
   `debug extract-binary` support, and ranks managers usable on the current
   kernel KMI first. Managers are scanned automatically at app start and when
   Shizuku becomes available; reopen the app after installing, updating or
   granting Shizuku access. The selection is saved in the existing `manager`
   pref.
2. Tap **Check**. It runs `id`, `id -Z`, `getenforce`, uptime, boot_id,
   `ro.product.device`, `/proc/modules`, and probes tracefs and `/dev/uhid`.
   Preflight accepts `diting` or `garnet` and rejects any other product.
3. Open **Run params & settings** to review or edit CPU spec, spray/spread,
   patch delay, AVC mode/rounds/tries/hybrid schedule, and ksud mode. Every
   setting is persisted across restarts.
4. Wait **5–10 minutes after boot** (the app requires uptime ≥ 60 s; a
   2026-12-25 run succeeded at 127 s, but an earlier ~90 s attempt panicked, so
   waiting longer is safer), then tap **Root + KernelSU** and confirm
   **Run once**.
5. The app pushes `exp-ksu` and the selected manager's payload as
   `/data/local/tmp/libksud.so`, runs
   `libksud.so debug extract-binary <kmi>_kernelsu.ko /data/local/tmp/ksu-a12.ko`,
   pulls the extracted `.ko` back with base64, and builds
   `/data/local/tmp/ko-syms-dynamic.txt` from the `.ko`'s `SHN_UNDEF` symbols
   plus `init_cred`. It resolves them against the bundled kallsyms and any
   non-zero live `/proc/kallsyms` entries, logs newly added symbols, and aborts
   before the exploit if any required symbol is still missing. The bundled
   `ko-syms-5.10.246-garnet-diting.txt` is used only as a fallback if dynamic building
   itself fails. It then runs `exp-ksu` with the stored Run params (CPU,
   spray/spread, patch delay, AVC mode/schedule, attempts, ksud mode, and
   `--syms /data/local/tmp/ko-syms-dynamic.txt`), then checks `boot_id`,
   `getenforce`, `/proc/modules`, `su -c id` and `su -c getenforce`. It prints
   **SUCCESS** only if the module is live, `su` returns uid 0, and SELinux is
   Enforcing.
6. **Run root cmd** sends one command to the live in-process rootserver.
7. **Quit rootserver** stops the server; the KernelSU module and `su` stay
   live until reboot.
8. **Root (non-KSU)** runs the same chain with `assets/exp` and proves root
   through the in-process server, without loading KernelSU.

Every action (Check, root, rootcmd, quit) writes the complete app log to
`/data/local/tmp/cve99491log/yyyy-MM-dd_HH-mm-ss-SSS.log` regardless of success
or failure. The full log is mirrored incrementally in app-private storage while
the action runs, so an interrupted run/reboot keeps its partial full log; it is
uploaded on the next Shizuku binder/permission event or app start.

## Limits

- The device gate accepts `ro.product.device` `diting` or `garnet`. All
  recorded success/failure logs and end-to-end verification are from garnet;
  diting remains a static port. The latest verified run (2026-12-25, commit
  `606471e`) used KernelSU-Next v3.4.2 with manager `com.rifsxd.ksunext`,
  `--avc-mode newest`, and `--ksud-mode late-load`; it completed with module
  live, `su` uid 0, and SELinux Enforcing. On the same day an `--avc-mode
  allcand` run succeeded on a second same-boot attempt without rebooting
  (first attempt failed at AVC round 2 with `candidates=0`; successful retry
  used `--spread 8192 600 --attempts 8`). Details are in
  [`../garnet-docs/garnet-5.10.246.md`](../garnet-docs/garnet-5.10.246.md).
  `percan`, `classic`, the hybrid `--avc-schedule` path (paused), and the
  `finit_module` userspace-install branch still lack separate device logs.
- Manager discovery and runtime `.ko` extraction work with the installed
  KernelSU-family managers on garnet (KernelSU, KernelSU-Next, BakaSU, FinaSU,
  Nova, including Nova's randomized library filename). Only the KernelSU-Next
  v3.4.2 late-load runs (`newest` and `allcand`) have detailed logs checked in
  here.
- If a run fails, check why first. If it ended cleanly with SELinux still
  Enforcing on the same boot, a manual retry on that boot is allowed (the app
  does not retry automatically). The last-run marker stores the boot_id of a
  clean failure, and the startup message compares it with the current boot_id;
  the actual Run preflight still verifies the boot, SELinux and uptime. If
  SELinux is not Enforcing, the device
  panicked/rebooted, or the run timed out/lost the shell, reboot and wait for a
  settled boot. A failed reclaim/UAF write can still leave the kernel unsafe,
  even though same-boot retries have succeeded (see garnet docs).
- A reclaim miss can panic the device. This happened on the first test run at
  ~90 s uptime; the retry on a settled boot succeeded.
- Never run with SELinux `Permissive`. The setenforce AVC check becomes a
  no-op and a second run can deadlock the kernel.
- The KernelSU manager stays installed after reboot, but the module does not;
  `su` only works after a successful run on the current boot.
- The app must stay alive during the run; it keeps the screen on.
