#!/bin/sh
# Build the Miuix/Compose Android app with Gradle.
#
# The UI is Kotlin + Jetpack Compose (Miuix), so the old manual javac/aapt2
# script is no longer used. Prepare app/assets first (for example with
# `scripts/fetch-assets.sh`, or bundle all managers from manager-update).
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
APP="$ROOT/app"
OUT="$APP/DitingTempRoot.apk"

fail() {
    echo "[-] $*" >&2
    exit 1
}

[ -x "$APP/assets/exp" ] || fail "missing app/assets/exp; run scripts/fetch-assets.sh first"
[ -x "$APP/assets/exp-ksu" ] || fail "missing app/assets/exp-ksu; run scripts/fetch-assets.sh first"
[ -f "$APP/assets/ko-syms-5.10.246-diting.txt" ] || fail "missing app/assets/ko-syms-5.10.246-diting.txt"
[ -f "$APP/assets/manifest.json" ] || fail "missing app/assets/manifest.json"
[ -d "$APP/assets/managers" ] || fail "missing app/assets/managers"

cd "$ROOT"
./gradlew :app:assembleDebug "$@"
cp -f "$ROOT/build/app/outputs/apk/debug/app-debug.apk" "$OUT"
echo "[+] APK: $OUT"
sha256sum "$OUT"
