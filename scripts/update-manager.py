#!/usr/bin/env python3
"""
Update KernelSU manager artifacts in the source tree.

Inputs (env):
  MANAGER_APK_URL     - URL of the manager APK
  MANAGER_APK_SHA256  - expected SHA-256 of the APK
  LKM_URL             - URL of the kernelsu.ko (LKM)
  LKM_SHA256          - expected SHA-256 of the LKM

Actions:
  1. download APK + LKM, verify SHA-256
  2. extract libksud.so (arm64-v8a) from the APK, compute its SHA-256
  3. parse LKM undefined symbols (readelf -sW)
  4. compare against ksu/ko_syms_5.10.246-diting.txt
  5. for each missing symbol, look up its link-time address in
     port/garnet-5.10.246.kallsyms.txt and append to ko_syms
  6. update SHA constants in scripts/fetch-assets.sh and app/build.sh
"""
import hashlib
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KO_SYMS = ROOT / "ksu" / "ko_syms_5.10.246-diting.txt"
KALLSYMS = ROOT / "port" / "garnet-5.10.246.kallsyms.txt"
FETCH = ROOT / "scripts" / "fetch-assets.sh"
BUILD = ROOT / "app" / "build.sh"

APK_PATH = Path("/tmp/manager.apk")
LKM_PATH = Path("/tmp/kernelsu.ko")
LIBKSUD_PATH = Path("/tmp/libksud.so")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url: str, out: Path) -> None:
    print(f"[*] download {url} -> {out}")
    subprocess.run(["curl", "-fsSL", "-o", str(out), url], check=True)


def verify_sha(path: Path, want: str, label: str) -> None:
    got = sha256(path)
    if got.lower() != want.lower():
        raise SystemExit(f"{label} SHA mismatch: got {got} want {want}")
    print(f"[+] {label} SHA ok: {got}")


def extract_libksud(apk: Path, out: Path) -> None:
    with zipfile.ZipFile(apk) as z:
        names = z.namelist()
        candidates = [
            "lib/arm64-v8a/libksud.so",
            "lib/arm64-v8a/libkernelsu.so",
        ]
        for c in candidates:
            if c in names:
                out.write_bytes(z.read(c))
                print(f"[+] extracted {c} -> {out}")
                return
        for n in names:
            if "arm64-v8a" in n and ("ksud" in n or "ksu" in n) and n.endswith(".so"):
                out.write_bytes(z.read(n))
                print(f"[+] extracted {n} -> {out}")
                return
        raise SystemExit("libksud.so not found in APK")


def lkm_undefined(lkm: Path):
    out = subprocess.check_output(["readelf", "-sW", str(lkm)], text=True)
    syms = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[6] == "UND":
            name = parts[7]
            if name and name != "UND":
                syms.add(name)
    return syms


def parse_ko_syms(path: Path):
    syms = {}
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) >= 2:
            syms[parts[0]] = parts[1]
    return syms


def parse_kallsyms(path: Path):
    syms = {}
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) >= 3:
            addr, typ, name = parts[0], parts[1], " ".join(parts[2:])
            syms[name] = addr
    return syms


def main():
    apk_url = os.environ.get("MANAGER_APK_URL")
    apk_sha = os.environ.get("MANAGER_APK_SHA256")
    lkm_url = os.environ.get("LKM_URL")
    lkm_sha = os.environ.get("LKM_SHA256")

    if not all([apk_url, apk_sha, lkm_url, lkm_sha]):
        raise SystemExit("missing env: MANAGER_APK_URL/SHA256, LKM_URL/SHA256")

    download(apk_url, APK_PATH)
    verify_sha(APK_PATH, apk_sha, "APK")

    download(lkm_url, LKM_PATH)
    verify_sha(LKM_PATH, lkm_sha, "LKM")

    extract_libksud(APK_PATH, LIBKSUD_PATH)
    libksud_sha = sha256(LIBKSUD_PATH)
    print(f"[+] LIBKSUD_SHA={libksud_sha}")

    undef = lkm_undefined(LKM_PATH)
    print(f"[*] LKM undefined symbols: {len(undef)}")

    ko_syms = parse_ko_syms(KO_SYMS)
    missing = sorted(undef - set(ko_syms.keys()))
    print(f"[*] missing from ko_syms: {len(missing)}")

    if missing:
        if not KALLSYMS.exists():
            raise SystemExit(f"missing {KALLSYMS}")
        kallsyms = parse_kallsyms(KALLSYMS)
        new_lines = []
        for sym in missing:
            if sym in kallsyms:
                new_lines.append(f"{sym} 0x{kallsyms[sym]}")
                print(f"  + {sym} 0x{kallsyms[sym]}")
            else:
                print(f"  ! {sym} not in kallsyms (skipped)")
        if new_lines:
            with open(KO_SYMS, "a") as f:
                f.write("\n".join(new_lines) + "\n")
            print(f"[+] appended {len(new_lines)} symbols to ko_syms")

    syms_sha = sha256(KO_SYMS)
    print(f"[+] SYMS_SHA={syms_sha}")

    # update scripts/fetch-assets.sh
    s = FETCH.read_text()
    s = re.sub(r'^KO_SHA=.*$', f"KO_SHA={lkm_sha}", s, flags=re.M)
    s = re.sub(r'^APK_SHA=.*$', f"APK_SHA={apk_sha}", s, flags=re.M)
    s = re.sub(r'^LIBKSUD_SHA=.*$', f"LIBKSUD_SHA={libksud_sha}", s, flags=re.M)
    FETCH.write_text(s)
    print("[+] scripts/fetch-assets.sh updated")

    # update app/build.sh
    s = BUILD.read_text()
    s = re.sub(r'^KO_SHA=.*$', f"KO_SHA={lkm_sha}", s, flags=re.M)
    s = re.sub(r'^LIBKSUD_SHA=.*$', f"LIBKSUD_SHA={libksud_sha}", s, flags=re.M)
    s = re.sub(r'^SYMS_SHA=.*$', f"SYMS_SHA={syms_sha}", s, flags=re.M)
    BUILD.write_text(s)
    print("[+] app/build.sh updated")


if __name__ == "__main__":
    main()
