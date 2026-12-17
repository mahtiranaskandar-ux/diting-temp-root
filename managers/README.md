# Managers

This branch holds one folder per KernelSU manager build.

Each folder contains:
- `base.apk` — manager APK (arm64-v8a)
- `kernelsu.ko` — LKM for kernel 5.10.246
- `libksud.so` — extracted from base.apk (`lib/arm64-v8a/libksud.so`)
- `hashes.txt` — sha256sum for each file
- `manifest.json` — metadata

`active.txt` names the active manager.

## Add a new manager

Use the `Add KernelSU Manager` workflow (manual).

## Select the active manager

Use the `Select KernelSU Manager` workflow (manual).

## Build an APK from the active manager

`build-apk.yml` (on `feat/support-garnet` branch) reads
`managers/active.txt` and copies `kernelsu.ko` and `libksud.so`
into `app/assets/` before building.
