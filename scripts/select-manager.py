#!/usr/bin/env python3
"""
Set managers/active.txt to the given manager name.

Env:
  MANAGER_NAME  - folder name under managers/

Checks:
  - managers/<name>/ exists
  - managers/<name>/hashes.txt exists and matches files
"""
import hashlib
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANAGERS = ROOT / "managers"

def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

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

    # verify hashes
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

    (MANAGERS / "active.txt").write_text(name + "\n")
    print(f"[+] active manager: {name}")

if __name__ == "__main__":
    main()
