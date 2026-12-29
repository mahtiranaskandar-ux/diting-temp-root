#!/bin/sh
# Populate app/assets/ from source and the pinned KernelSU-Next v3.4.2 release.
#
#   assets/exp, assets/exp-ksu        built by ../tool/build.sh
#   assets/ko-syms-...txt             copied from ../ksu/
#   assets/ksu-a12.ko                 KernelSU-Next LKM (GPL-3.0, not vendored)
#   assets/libksud.so                 extracted from the KernelSU-Next manager APK
#   assets/managers/<name>/kernelsu.ko  manager layout consumed by the app
#   assets/manifest.json              manager list consumed by the app
#
# Nothing from KernelSU is committed to this repository.  The downloads are
# pinned by SHA-256 and cached outside the tree.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TOOL=${TOOL:-$ROOT/tool}
KSU=${KSU_DIR:-$ROOT/ksu}
ASSETS="$ROOT/app/assets"
CACHE=${XDG_CACHE_HOME:-$HOME/.cache}/diting-temp-root

KSU_VERSION=3.4.2
KO_URL="https://github.com/KernelSU-Next/KernelSU-Next/releases/download/v$KSU_VERSION/aarch64_android12-5.10_kernelsu.ko"
APK_URL="https://github.com/KernelSU-Next/KernelSU-Next/releases/download/v$KSU_VERSION/KernelSU_Next_v${KSU_VERSION}_33355-release.apk"
KO_SHA=9978f9f6b791d9cae8ccab204b4084bb5f5cda5e7641c01809429a93f046a970
APK_SHA=774a5511f7034a4930e881114e202319cbdc34c5aaaa5c7c6b6d2902364e4c58
LIBKSUD_SHA=7794fb0546955e10b3b61a2771b325d52e47ac1d4702970c9a46e3b1667db042

fail() {
    echo "[-] $*" >&2
    exit 1
}

sha256() {
    sha256sum "$1" | cut -d' ' -f1
}

need_sha() {
    file=$1
    want=$2
    [ -f "$file" ] || fail "missing $file"
    got=$(sha256 "$file")
    [ "$got" = "$want" ] || fail "sha256 mismatch for $file (got $got want $want)"
}

download() {
    url=$1
    out=$2
    want=$3
    if [ -f "$out" ] && [ "$(sha256 "$out")" = "$want" ]; then
        return 0
    fi
    echo "[*] downloading $(basename "$out")"
    mkdir -p "$(dirname "$out")"
    curl -fL --retry 3 -o "$out.tmp" "$url" || fail "download failed: $url"
    mv -f "$out.tmp" "$out"
}

mkdir -p "$ASSETS" "$KSU" "$CACHE"

# Exploit binaries: build from source (requires Android NDK r29).
if [ ! -x "$TOOL/build/exp" ] || [ ! -x "$TOOL/build/exp-ksu" ]; then
    echo "[*] building tool binaries"
    sh "$TOOL/build.sh"
fi
cp -f "$TOOL/build/exp" "$TOOL/build/exp-ksu" "$ASSETS/"
chmod 755 "$ASSETS/exp" "$ASSETS/exp-ksu"

# Symbol table produced for this exact kernel build.
[ -f "$KSU/ko_syms_5.10.246-diting.txt" ] \
    || fail "missing $KSU/ko_syms_5.10.246-diting.txt"
cp -f "$KSU/ko_syms_5.10.246-diting.txt" "$ASSETS/ko-syms-5.10.246-diting.txt"

# Pinned KernelSU-Next LKM (kept in ksu/ for run.sh and in assets/ for the app).
download "$KO_URL" "$CACHE/$(basename "$KO_URL")" "$KO_SHA"
need_sha "$CACHE/$(basename "$KO_URL")" "$KO_SHA"
cp -f "$CACHE/$(basename "$KO_URL")" "$KSU/lkm-aarch64-android12-5.10_kernelsu.ko"
cp -f "$CACHE/$(basename "$KO_URL")" "$ASSETS/ksu-a12.ko"

# ksud is shipped inside the manager APK as lib/arm64-v8a/libksud.so.
download "$APK_URL" "$CACHE/$(basename "$APK_URL")" "$APK_SHA"
need_sha "$CACHE/$(basename "$APK_URL")" "$APK_SHA"
command -v unzip >/dev/null 2>&1 || fail "unzip is required"
rm -f "$ASSETS/libksud.so"
unzip -p "$CACHE/$(basename "$APK_URL")" lib/arm64-v8a/libksud.so \
    > "$ASSETS/libksud.so" || fail "libksud.so not found in manager APK"
need_sha "$ASSETS/libksud.so" "$LIBKSUD_SHA"
chmod 755 "$ASSETS/libksud.so"

# App asset layout: manifest.json + managers/<name>/kernelsu.ko.  The manager
# APK itself is not bundled; libksud.so is extracted from the installed APK at
# run time and its version must match our pinned manager release.
rm -rf "$ASSETS/managers"
mkdir -p "$ASSETS/managers/kernelsu-next"
cp -f "$CACHE/$(basename "$KO_URL")" "$ASSETS/managers/kernelsu-next/kernelsu.ko"
cat > "$ASSETS/manifest.json" <<EOF
{
  "default": "kernelsu-next",
  "managers": [
    {
      "name": "kernelsu-next",
      "display_name": "KernelSU-Next",
      "package_name": "com.rifsxd.ksunext",
      "version": "v$KSU_VERSION",
      "ko_sha256": "$KO_SHA",
      "libksud_sha256": "$LIBKSUD_SHA"
    }
  ]
}
EOF

echo "[+] assets ready:"
sha256sum "$ASSETS/exp" "$ASSETS/exp-ksu" "$ASSETS/ksu-a12.ko" \
    "$ASSETS/ko-syms-5.10.246-diting.txt" "$ASSETS/libksud.so" \
    "$ASSETS/managers/kernelsu-next/kernelsu.ko" "$ASSETS/manifest.json"
