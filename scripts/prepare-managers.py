#!/usr/bin/env python3
"""Prepare all managers under managers/*.

Validates manager files, extracts APK metadata and libksud.so,
updates SHA256 hashes and manifest.json.
A failure in one manager does not stop processing other managers.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANAGERS = ROOT / "managers"


def find_aapt2():
    if os.environ.get("AAPT2"):
        return os.environ["AAPT2"]

    found = shutil.which("aapt2")
    if found:
        return found

    for base in (
        os.environ.get("ANDROID_HOME"),
        os.environ.get("ANDROID_SDK"),
        "/usr/local/lib/android/sdk",
    ):
        if not base:
            continue

        bt = Path(base) / "build-tools"
        if bt.is_dir():
            for directory in sorted(bt.iterdir(), reverse=True):
                candidate = directory / "aapt2"
                if candidate.is_file():
                    return str(candidate)

    return ""


def sha256(path):
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def apk_metadata(aapt2, apk):
    """Return package name, version name and version code."""
    if not aapt2:
        return "", "", ""

    try:
        output = subprocess.check_output(
            [aapt2, "dump", "badging", str(apk)],
            text=True,
            errors="replace",
            timeout=60,
        )

        package = re.search(
            r"^package:\s+name='([^']*)'",
            output,
            re.MULTILINE,
        )
        version_code = re.search(
            r"\bversionCode='([^']*)'",
            output,
        )
        version_name = re.search(
            r"\bversionName='([^']*)'",
            output,
        )

        return (
            package.group(1) if package else "",
            version_name.group(1) if version_name else "",
            version_code.group(1) if version_code else "",
        )

    except Exception as error:
        print(f"[!] aapt2 badging failed: {error}")
        return "", "", ""


def is_arm64_elf(data):
    """Check ELF64 little-endian AArch64 binary."""
    return (
        len(data) >= 20
        and data[:4] == b"\x7fELF"
        and data[4] == 2
        and data[5] == 1
        and data[18:20] == b"\xb7\x00"
    )


def detect_libksud(apk):
    """Return (APK member name, bytes) for the arm64 ksud library.

    Known library names have priority.
    Random/obfuscated names must contain the late-load marker.
    """
    preferred = (
        "lib/arm64-v8a/libksud.so",
    )

    try:
        with zipfile.ZipFile(apk) as archive:
            names = set(archive.namelist())

            for name in preferred:
                if name not in names:
                    continue

                data = archive.read(name)
                if is_arm64_elf(data):
                    return name, data

            for name in sorted(names):
                if (
                    not name.startswith("lib/arm64-v8a/")
                    or not name.endswith(".so")
                    or name in preferred
                    or name == "lib/arm64-v8a/libksud_magic.so"
                ):
                    continue

                try:
                    data = archive.read(name)

                    if (
                        is_arm64_elf(data)
                        and b"late-load" in data
                    ):
                        return name, data

                except Exception:
                    continue

    except (zipfile.BadZipFile, OSError) as error:
        print(f"[!] APK library scan failed: {error}")

    return "", None


def atomic_write(path, data):
    """Write atomically while preserving existing file permissions."""
    mode = (path.stat().st_mode & 0o777) if path.exists() else 0o644

    fd, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.",
        dir=str(path.parent),
    )

    try:
        os.fchmod(fd, mode)

        with os.fdopen(fd, "wb") as file:
            file.write(data)

        os.replace(temporary, path)

    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass

        try:
            os.unlink(temporary)
        except OSError:
            pass

        raise


def prepare_manager(directory, aapt2):
    name = directory.name

    apk = directory / "base.apk"
    ko = directory / "kernelsu.ko"
    libksud = directory / "libksud.so"
    manifest_file = directory / "manifest.json"
    hashes_file = directory / "hashes.txt"

    missing = [
        filename
        for filename, path in (
            ("base.apk", apk),
            ("kernelsu.ko", ko),
        )
        if not path.is_file()
    ]

    if missing:
        raise ValueError(f"missing required files: {', '.join(missing)}")

    try:
        manifest = (
            json.loads(manifest_file.read_text(encoding="utf-8"))
            if manifest_file.is_file()
            else {}
        )
    except Exception as error:
        raise ValueError(f"invalid manifest.json: {error}")

    if not isinstance(manifest, dict):
        raise ValueError("manifest.json root must be a JSON object")

    old_package = manifest.get("package_name", "")
    old_version = manifest.get("version", "")
    old_version_code = manifest.get("version_code", "")

    package, version, version_code = apk_metadata(aapt2, apk)

    if not package:
        package = old_package
        if package:
            print(f"[*] {name}: package_name from existing manifest")
        else:
            raise ValueError("package_name unavailable (aapt2 failed and manifest empty)")

    # Preserve the existing repository version label when present.
    if old_version:
        version = old_version

    if not version_code:
        version_code = old_version_code

    print(f"[+] package_name: {package}")

    if version:
        print(f"[+] version: {version}")

    if version_code != "":
        print(f"[+] version_code: {version_code}")

    # Extract the discovered library without changing other files.
    member, library_data = detect_libksud(apk)

    if library_data is not None:
        atomic_write(libksud, library_data)
        print(f"[+] extracted {member} -> libksud.so")
    elif libksud.is_file():
        print("[*] no library found in APK; keeping existing libksud.so")
    else:
        print("[*] libksud library not found")

    # Hash only the files that actually exist.
    files_to_hash = [apk, ko]

    if libksud.is_file():
        files_to_hash.append(libksud)

    hashes = {}

    for path in files_to_hash:
        digest = sha256(path)
        hashes[path.name] = digest
        print(f"[+] SHA256 {path.name}: {digest}")

    # Preserve unrelated manifest keys.
    updated = dict(manifest)
    updated["name"] = name
    updated["package_name"] = package

    if version:
        updated["version"] = version

    if version_code != "":
        updated["version_code"] = version_code

    updated["hashes"] = hashes

    manifest_data = (
        json.dumps(updated, indent=2, ensure_ascii=False) + "\n"
    ).encode("utf-8")

    hashes_data = "".join(
        f"{digest}  {filename}\n"
        for filename, digest in hashes.items()
    ).encode("utf-8")

    manifest_changed = (
        not manifest_file.is_file()
        or manifest_file.read_bytes() != manifest_data
    )

    hashes_changed = (
        not hashes_file.is_file()
        or hashes_file.read_bytes() != hashes_data
    )

    if manifest_changed:
        atomic_write(manifest_file, manifest_data)
        print("[+] manifest.json updated")
    else:
        print("[=] manifest.json unchanged")

    if hashes_changed:
        atomic_write(hashes_file, hashes_data)
        print("[+] hashes.txt updated")
    else:
        print("[=] hashes.txt unchanged")

    return manifest_changed or hashes_changed


def main():
    if not MANAGERS.is_dir():
        print(f"[-] managers directory not found: {MANAGERS}")
        sys.exit(1)

    aapt2 = find_aapt2()

    if aapt2:
        print(f"[+] aapt2: {aapt2}")
    else:
        print("[!] aapt2 not found — using existing manifest metadata")

    valid = 0
    skipped = 0
    changed = 0

    for directory in sorted(MANAGERS.iterdir()):
        if not directory.is_dir() or directory.name.startswith("."):
            continue

        print(f"\n=== {directory.name} ===")

        try:
            did_change = prepare_manager(directory, aapt2)
            valid += 1

            if did_change:
                changed += 1

        except Exception as error:
            skipped += 1
            print(f"[!] {directory.name}: {error} — SKIP")

    print(
        f"\n=== SUMMARY: valid={valid}, skipped={skipped}, "
        f"changed={changed} ==="
    )

    if valid == 0:
        print("[-] no valid managers — abort")
        sys.exit(1)


if __name__ == "__main__":
    main()
