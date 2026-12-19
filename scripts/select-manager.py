#!/usr/bin/env python3
"""
Set managers/active.txt to the given manager name.
Also extracts package_name from base.apk (via aapt2/aapt) and updates
managers/<name>/manifest.json so the app shows the correct manager package.

Env:
  MANAGER_NAME  - folder name under managers/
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

def find_tool(name: str):
    """Locate aapt2/aapt: PATH or ANDROID_HOME/build-tools/*/."""
    t = shutil.which(name)
    if t:
        return t
    ah = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if ah:
        bt = Path(ah) / "build-tools"
        if bt.is_dir():
            for ver in sorted(bt.iterdir(), reverse=True):
                p = ver / name
                if p.exists():
                    return str(p)
    return None

def extract_package(apk: Path) -> str:
    """Try aapt2 then aapt to read package name from the APK."""
    for tool_name in ("aapt2", "aapt"):
        tool = find_tool(tool_name)
        if not tool:
            continue
        try:
            out = subprocess.check_output(
                [tool, "dump", "badging", str(apk)],
                stderr=subprocess.DEVNULL, text=True, timeout=60)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            continue
        for line in out.splitlines():
            if line.startswith("package:"):
                m = re.search(r"name='([^']+)'", line)
                if m:
                    return m.group(1)
    return ""

def main():
    name = os.environ.get("MANAGER_NAME", "").strip()
    if not name or not re.match(r"^[A-Za-z0-9._-]+$", name):
        raise SystemExit("MANAGER_NAME must be set")

    d = MANAGERS / name
    if not d.is_dir():
        raise SystemExit(f"manager folder not found: {d}")

    hashes_file = d / "hashes.txt"
    if not hashes_file.exists():
        raise SystemExit(f"hashes.txt not found in {d}")

    for line in hashes_file.read_text().splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        want, fname = parts
        f = d / fname
        if not f.exists():
            raise SystemExit(f"missing file: {f}")
        got = sha256(f)
        if got.lower() != want.lower():
            raise SystemExit(f"hash mismatch for {fname}: got {got} want {want}")

    # Extract package_name from base.apk and update manifest.json
    apk = d / "base.apk"
    if apk.exists():
        pkg = extract_package(apk)
        if pkg:
            mf = d / "manifest.json"
            if mf.exists():
                data = json.loads(mf.read_text())
                if data.get("package_name") != pkg:
                    data["package_name"] = pkg
                    mf.write_text(json.dumps(data, indent=2) + "\n")
                    print(f"[+] manifest updated: package_name={pkg}")
            else:
                print(f"[!] manifest.json not found in {d}")
        else:
            print("[!] package_name not extracted (aapt2/aapt missing?)")

    (MANAGERS / "active.txt").write_text(name + "\n")
    print(f"[+] active manager: {name}")

if __name__ == "__main__":
    main()
