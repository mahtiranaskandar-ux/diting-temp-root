#!/bin/sh
# Prepare local app/assets for a manual build.
#
# Manager discovery and kernelsu.ko extraction happen at runtime from the
# installed KernelSU-family manager's libksud.so.  No manager APK, libksud.so,
# kernelsu.ko or manifest.json is downloaded or bundled.
#
#   assets/exp, assets/exp-ksu        built by ../tool/build.sh
#   assets/ko-syms-...txt             static fallback symbol table
#   assets/kallsyms/*.txt.gz          tracked kernel kallsyms for dynamic symbols
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TOOL=${TOOL:-$ROOT/tool}
KSU=${KSU_DIR:-$ROOT/ksu}
ASSETS="$ROOT/app/assets"

fail() {
    echo "[-] $*" >&2
    exit 1
}

mkdir -p "$ASSETS"

# Exploit binaries: build from source (requires Android NDK r29).
if [ ! -x "$TOOL/build/exp" ] || [ ! -x "$TOOL/build/exp-ksu" ]; then
    echo "[*] building tool binaries"
    sh "$TOOL/build.sh"
fi
cp -f "$TOOL/build/exp" "$TOOL/build/exp-ksu" "$ASSETS/"
chmod 755 "$ASSETS/exp" "$ASSETS/exp-ksu"

# Static fallback symbol table (dynamic symbol resolution is preferred).
[ -f "$KSU/ko_syms_5.10.246-garnet-diting.txt" ] \
    || fail "missing $KSU/ko_syms_5.10.246-garnet-diting.txt"
cp -f "$KSU/ko_syms_5.10.246-garnet-diting.txt" "$ASSETS/ko-syms-5.10.246-garnet-diting.txt"

# The compressed kallsyms file is committed to the repository so the runtime
# symbol builder works offline without a manager-update branch or network.
[ -f "$ASSETS/kallsyms/garnet-5.10.246.kallsyms.txt.gz" ] \
    || fail "missing tracked $ASSETS/kallsyms/garnet-5.10.246.kallsyms.txt.gz"

# Never leave legacy manager assets behind in a local tree.
rm -rf "$ASSETS/managers"
rm -f "$ASSETS/manifest.json" "$ASSETS/ksu-a12.ko" "$ASSETS/libksud.so"

# Independent CVE-2026-99490 assets.  No manager APK/libksud/LKO is bundled;
# only the garnet profile, static fallback symbols, kallsyms and engine binary.
ASSETS_99490="$ROOT/app99490/assets"
[ -f "$ASSETS_99490/garnet-5.10.246-99490.profile" ] \
    || fail "missing $ASSETS_99490/garnet-5.10.246-99490.profile"
[ -f "$ASSETS_99490/ko-syms-99490-garnet-5.10.246.txt" ] \
    || fail "missing $ASSETS_99490/ko-syms-99490-garnet-5.10.246.txt"
[ -f "$ASSETS_99490/kallsyms/garnet-5.10.246.kallsyms.txt.gz" ] \
    || fail "missing $ASSETS_99490/kallsyms/garnet-5.10.246.kallsyms.txt.gz"
if command -v cargo >/dev/null 2>&1; then
    sh "$ROOT/exploit99490/build.sh"
else
    echo "[!] cargo not found; skipping CVE-2026-99490 engine build" >&2
    [ -x "$ASSETS_99490/cve99490" ] || fail "missing $ASSETS_99490/cve99490"
fi

echo "[+] assets ready (managers are discovered at runtime):"
sha256sum "$ASSETS/exp" "$ASSETS/exp-ksu" \
    "$ASSETS/ko-syms-5.10.246-garnet-diting.txt" \
    "$ASSETS/kallsyms/garnet-5.10.246.kallsyms.txt.gz" \
    "$ASSETS_99490/garnet-5.10.246-99490.profile" \
    "$ASSETS_99490/ko-syms-99490-garnet-5.10.246.txt" \
    "$ASSETS_99490/kallsyms/garnet-5.10.246.kallsyms.txt.gz" \
    "$ASSETS_99490/cve99490"
