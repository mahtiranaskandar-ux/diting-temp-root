# Legacy root tools (currently disabled)

Since commit `da385c1` (`feat(app): add Open manager and disable legacy root
tools`), the legacy non-KernelSU controls are kept in source for future use
but disabled in the app and in the `exp`/`exp-ksu` binaries.

The three disabled UI features are:

1. **Root (non-KSU)** — runs `assets/exp` (built with `-DNO_KSU`) without
   loading KernelSU.
2. **Run root cmd** — sends one command to the in-process rootserver.
3. **Quit rootserver** — stops the live rootserver.

The rootserver code itself (`rootserver_main()` and the
`/data/local/tmp/cve99491.cmd*` channel) is also kept in source but disabled.
In the KernelSU path, `child_final_stage()` now writes the final proof
(`CHILD_FINAL`) to `/data/local/tmp/cve99491.sh.out` and exits immediately
instead of entering the rootserver loop.

The new **Open manager** button is independent of these flags; it opens the
manager selected in the **Root manager** card.

## Where the switches are

| Component | Location | Current value | Effect |
|---|---|---|---|
| UI buttons + command dialog | `app/src/main/kotlin/com/hawks/cve99491/MainActivity.kt` | `LEGACY_ROOT_TOOLS_ENABLED = false` | Hides `Root (non-KSU)`, `Run root cmd`, `Quit rootserver` and the rootserver command dialog |
| Controller entry points | `app/src/com/hawks/cve99491/MainController.java` | `LEGACY_ROOT_TOOLS_ENABLED = false` | Guards `startRoot(false)`, `doRoot(false)`, `startQuit()`, `submitRootCommand()`, `doRootcmdProof()` |
| Rootserver channel files | `app/src/com/hawks/cve99491/MainController.java` (`doRoot`) | `LEGACY_ROOT_TOOLS_ENABLED = false` | Skips `ensureChannelFiles()`; no `/data/local/tmp/cve99491.cmd*` or `.srv.log` files are pre-created |
| Proof dump | `app/src/com/hawks/cve99491/MainController.java` (`dumpProofs`) | `LEGACY_ROOT_TOOLS_ENABLED = false` | Omits the `###srvlog` section (`tail` of `/data/local/tmp/cve99491.srv.log`) from the proof output |
| C rootserver | `tool/patch.py` (and generated `tool/src/exp.c`) | `DITING_ENABLE_ROOT_SERVER 0` | Skips `rootserver_main()` in `child_final_stage()` and rejects `exp rootserver` |

## How to re-enable

### 1. Restore the app UI

In `app/src/main/kotlin/com/hawks/cve99491/MainActivity.kt`:

```kotlin
private const val LEGACY_ROOT_TOOLS_ENABLED = true
```

This shows the legacy buttons and enables the `Run command via rootserver`
dialog again.

### 2. Restore the controller paths

In `app/src/com/hawks/cve99491/MainController.java`:

```java
private static final boolean LEGACY_ROOT_TOOLS_ENABLED = true;
```

Without this second change the buttons may be visible but their controller
entry points still return early with a disabled message. Setting it to `true`
also restores the `ensureChannelFiles()` call in `doRoot()`, which pre-creates
the world-writable `/data/local/tmp/cve99491.cmd`, `.cmd.out`, `.cmd.status`
and `.srv.log` channel files needed by the legacy rootserver, and restores the
`###srvlog` tail section in `dumpProofs()`.

While the flag is `false`, none of those channel files are created by the
app; the KernelSU path only uses the proof files written by `exp-ksu` itself.

### 3. Restore the C rootserver

Edit the source of truth in `tool/patch.py`:

```c
#define DITING_ENABLE_ROOT_SERVER 1
```

Then regenerate the tool sources and rebuild the binaries:

```sh
python3 -I tool/patch.py   # rewrites tool/src/exp.c from patch.py
sh tool/build.sh           # rebuilds tool/build/exp and tool/build/exp-ksu
```

The APK CI workflows copy `tool/build/exp` and `tool/build/exp-ksu` into
`app/assets/` when building the APK.

Do not edit only `tool/src/exp.c` for a permanent change: `tool/build.sh`
runs `tool/patch.py` before compiling and would overwrite it. Update
`tool/patch.py` and regenerate.

When `DITING_ENABLE_ROOT_SERVER` is `1`:

- `child_final_stage()` calls `rootserver_main()` instead of printing
  `CHILD_FINAL` and exiting.
- The rootserver loop keeps the patched process alive for commands (`quit`
  or its 300-second TTL ends it).
- The CLI subcommand `exp rootserver` works again.

## Notes

- `tool/build.sh` and the APK CI workflows still build/copy `exp` even while
  the non-KSU path is disabled; nothing was removed from the build.
- The legacy controller functions, constants (`RS_CMD`, `RS_OUT`,
  `RS_STATUS`), command dialog, and rootserver source remain in the tree.
- KernelSU proof and logging (`doKsuProof`, proof-file dump, full run logs)
  do not depend on the disabled rootserver.
