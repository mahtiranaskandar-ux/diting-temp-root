#!/usr/bin/env python3
"""
Fix a manager folder: extract package_name from base.apk via aapt2,
recompute hashes.txt, update manifest.json.

Env:
  MANAGER_NAME  - folder under managers/ (e.g. BakaSU)
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANAGERS = ROOT / "managers"


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def find_aapt2() -> str:
    for cand in (os.environ.get("AAPT2"), shutil.which("aapt2")):
        if cand and Path(cand).exists():
            return cand
    for base in (
        os.environ.get("ANDROID_HOME"),
        os.environ.get("ANDROID_SDK"),
        "/usr/local/lib/android/sdk",
    ):
        if not base:
            continue
        bt = Path(base) / "build-tools"
        if bt.is_dir():
            for d in sorted(bt.iterdir(), reverse=True):
                a = d / "aapt2"
                if a.is_file():
                    return str(a)
    raise SystemExit("aapt2 not found (set AAPT2 or ANDROID_HOME)")


def extract_package_name(apk: Path) -> str:
    aapt2 = find_aapt2()
    out = subprocess.check_output(
        [aapt2, "dump", "packagename", str(apk)], text=True
    ).strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$", out):
        raise SystemExit(f"invalid package_name from APK: {out!r}")
    return out


def main():
    name = os.environ.get("MANAGER_NAME", "").strip()
    if not name or not re.match(r"^[A-Za-z0-9._-]+$", name):
        raise SystemExit("MANAGER_NAME must be set")

    src = MANAGERS / name
    if not src.is_dir():
        raise SystemExit(f"manager folder not found: {src}")

    apk = src / "base.apk"
    if not apk.is_file():
        raise SystemExit(f"base.apk not found in {src}")

    pkg = extract_package_name(apk)
    print(f"[+] package_name from APK: {pkg}")

    # hashes
    hashes = {
        "base.apk": sha256(apk),
        "kernelsu.ko": sha256(src / "kernelsu.ko"),
        "libksud.so": sha256(src / "libksud.so"),
    }
    (src / "hashes.txt").write_text(
        "\n".join(f"{v}  {k}" for k, v in hashes.items()) + "\n"
    )
    print("[+] hashes.txt updated")

    # manifest.json
    mf = src / "manifest.json"
    d = json.loads(mf.read_text()) if mf.is_file() else {}
    d["name"] = d.get("name", name)
    d["package_name"] = pkg
    d["hashes"] = hashes
    mf.write_text(json.dumps(d, indent=2) + "\n")
    print(f"[+] manifest.json package_name={pkg}")


if __name__ == "__main__":
    main()
