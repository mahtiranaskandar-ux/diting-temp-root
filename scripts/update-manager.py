#!/usr/bin/env python3
"""
Update the static KernelSU fallback symbol table from a manager release LKM.

Managers and their modules are discovered/extracted at runtime by the app, so
no manager APK, libksud.so, kernelsu.ko or manager-update assets need to be
uploaded.  This helper only keeps ksu/ko_syms_5.10.246-garnet-diting.txt current as a
fallback if dynamic symbol building fails.

Inputs (env):
  LKM_URL     - URL of the kernelsu.ko (LKM)
  LKM_SHA256  - expected SHA-256 of the LKM

Actions:
  1. download LKM, verify SHA-256
  2. parse LKM undefined symbols (readelf -sW)
  3. compare against ksu/ko_syms_5.10.246-garnet-diting.txt
  4. for each missing symbol, look up its link-time address in
     port/garnet-5.10.246.kallsyms.txt and append to ko_syms
"""
import hashlib
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KO_SYMS = ROOT / "ksu" / "ko_syms_5.10.246-garnet-diting.txt"
KALLSYMS = ROOT / "port" / "garnet-5.10.246.kallsyms.txt"
LKM_PATH = Path("/tmp/kernelsu.ko")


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
            addr, _, name = parts[0], parts[1], " ".join(parts[2:])
            syms[name] = addr
    return syms


def main():
    lkm_url = os.environ.get("LKM_URL")
    lkm_sha = os.environ.get("LKM_SHA256")

    if not all([lkm_url, lkm_sha]):
        raise SystemExit("missing env: LKM_URL/SHA256")

    download(lkm_url, LKM_PATH)
    verify_sha(LKM_PATH, lkm_sha, "LKM")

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


if __name__ == "__main__":
    main()
