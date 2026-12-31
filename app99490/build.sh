#!/bin/sh
# Build the independent CVE-2026-99490 APK (com.hawks.cve99490).
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
APP="$ROOT/app99490"
OUT="$APP/GarnetDitingTempRoot99490.apk"

fail() {
    echo "[-] $*" >&2
    exit 1
}

[ -x "$APP/assets/cve99490" ] || fail "missing app99490/assets/cve99490; run scripts/fetch-assets.sh or exploit99490/build.sh first"
[ -f "$APP/assets/garnet-5.10.246-99490.profile" ] || fail "missing app99490 profile asset"
[ -f "$APP/assets/ko-syms-99490-garnet-5.10.246.txt" ] || fail "missing app99490 static symbol asset"
[ -f "$APP/assets/kallsyms/garnet-5.10.246.kallsyms.txt.gz" ] || fail "missing app99490 kallsyms asset"

cd "$ROOT"
./gradlew :app99490:assembleDebug "$@"
APK=$(find "$ROOT/build/app99490/outputs/apk/debug" -maxdepth 1 -name '*.apk' | head -n 1)
[ -n "$APK" ] || fail "could not locate app99490 debug APK"
cp -f "$APK" "$OUT"
echo "[+] APK: $OUT"
sha256sum "$OUT"
