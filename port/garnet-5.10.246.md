# Garnet (Redmi Note 13 Pro 5G) 5.10.246 port notes

This page records the `garnet` target alongside the existing diting target.
The app preflight and `tool/run.sh` accept `ro.product.device` `diting` or
`garnet`, and refuse any other product. The app and CLI still use the shared
kernel asset name `ko-syms-5.10.246-diting.txt`; see
[Shared symbol assets](#shared-symbol-assets) below.

**Status:** the garnet device gate is accepted, the checked-in garnet
kallsyms dump and a separate garnet offset profile are present, and the
profile's call sites were cross-checked against the garnet ELF. **All
recorded success/failure logs and the 2026-12-12 end-to-end verification are
from garnet** (Redmi Note 13 Pro 5G); see the root
[`README.md`](../README.md). The garnet profile is therefore `verified: 1`
with the 2026-12-12 runtime checks recorded. Diting remains a static port with
no on-device log.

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

- File: [`garnet-5.10.246.kallsyms.txt`](garnet-5.10.246.kallsyms.txt)
- Provenance: extracted by the garnet device owner from the garnet
  `vmlinux.elf` kernel ELF (commit `4a6b153`)
- Entries: 143,274 symbol lines
- Link base: `0xffffffc008000000` (`_text`)
- SHA-256: `16bf190b65f1f50f74ee2a057bb3bea6219f8b39c239385ec6e9765dcb2cbf80`

## Offset profile

Two profiles exist so neither device's status hides the other:

| Profile | Scope | `verified` |
|---|---|---|
| [`diting-5.10.246.profile.json`](diting-5.10.246.profile.json) | Redmi K50 Ultra / diting static derivation from diting ELF symbols and disassembly | `0` (no diting device log recorded) |
| [`garnet-5.10.246.profile.json`](garnet-5.10.246.profile.json) | Redmi Note 13 Pro 5G / garnet shared 5.10.246 offsets with ELF evidence, 2026-12-12 runtime checks, and `garnet_evidence` | `1` (device-verified on garnet 2026-12-12) |

The garnet profile carries the same offset/constant values as the diting
profile because the two devices report the same kernel release and the
kernel symbol/call-site checks below matched. Its `garnet_evidence` block
records the checks and the layout caveat; its `runtime_checks` block records
the read-only HWCAP2/MTE/KFENCE observations and the 2026-12-12 run outcome.

### Symbol and disassembly cross-checks

Run against the checked-in garnet kallsyms dump and the garnet
`vmlinux.elf` (not checked in; disassembled directly with `objdump`):

| Check | Result |
|---|---|
| Symbol addresses in `diting-5.10.246.profile.json` (`sym_*`) found at the same address in the garnet dump | 13 / 13 |
| Entries in `ksu/ko_syms_5.10.246-diting.txt` found at the same address in the garnet dump | 275 / 275 |
| `cred_jar` symbol address (ELF and kallsyms) | `0xffffffc00a9a1f58` |
| `cred_init` cache creation size / `cred_jar` | `0xa8` bytes (168) |
| `prepare_creds` allocation call (`0xffffffc008185838`) -> return site | `0xffffffc00818585c`, low21 `0x18585c` = `cred_site_low21` |
| `security_prepare_creds` allocation call (`0xffffffc0088bc828`) -> return site | `0xffffffc0088bc868`, low21 `0xbc868` = `blob_site_low21`; blob pointer stored at cred `+0x78` (`cred_security_off` 120) |
| `avc_alloc_node` allocation call (`0xffffffc0088c44b0`) -> return site | `0xffffffc0088c44e0`, low21 `0xc44e0` = `avc_site_low21` |

Limits of this evidence:

- The kernel ELFs do not contain DWARF/BTF debug information. The structure
  field offsets (for example `input_dev`, `uhid_device`, `cred`, `avc_node`)
  are the shared 5.10.246 layout recorded by the diting profile; they were
  not independently re-derived from garnet debug types.
- Address/site matches verify the binary code paths and symbol locations,
  not SELinux policy, tracefs write access, KASAN/MTE boot state, KSU LKM
  loading, or any heap-reclaim outcome on a garnet device. Those runtime
  questions are covered by the 2026-12-12 garnet logs and the
  `runtime_checks` block rather than by the static ELF checks.
- The 2026-12-12 success/panic logs used the initial KernelSU v3.3.1 path;
  newer KernelSU-Next v3.4.2 multi-manager and multi-stage/hybrid schedules
  still need their own on-device log before being called verified.

## Shared symbol assets

`ksu/ko_syms_5.10.246-diting.txt` remains the single symbol table used by
`app/build.sh`, `scripts/fetch-assets.sh`, the app asset
`assets/ko-syms-5.10.246-diting.txt`, `tool/run.sh`, and the CI workflows.
All 275 entries resolve at identical addresses in the garnet dump, and
renaming the asset would break that pipeline and `SYMS_SHA` contract. The
garnet-specific artifacts are the kallsyms dump, profile, and this note.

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
boot (5–10 minutes), Enforcing only, panic risk on a reclaim miss, no retries
after a failed boot, and no device/firmware writes.
