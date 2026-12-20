#!/usr/bin/env python3
"""Prepare all managers under managers/*.
Non-fatal per-manager: log reason + skip + continue.
Fail only if zero managers are valid.
"""
import hashlib, json, os, re, shutil, subprocess, sys, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANAGERS = ROOT / "managers"


def find_aapt2():
    if os.environ.get("AAPT2"):
        return os.environ["AAPT2"]
    w = shutil.which("aapt2")
    if w:
        return w
    for base in (os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK"),
                 "/usr/local/lib/android/sdk"):
        if not base:
            continue
        bt = Path(base) / "build-tools"
        if bt.is_dir():
            for d in sorted(bt.iterdir(), reverse=True):
                a = d / "aapt2"
                if a.is_file():
                    return str(a)
    return ""


def sha256(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def aapt2_pkg(aapt2, apk):
    try:
        return subprocess.check_output(
            [aapt2, "dump", "packagename", str(apk)],
            text=True, timeout=60
        ).strip()
    except Exception as e:
        return ""


def aapt2_ver(aapt2, apk):
    try:
        out = subprocess.check_output(
            [aapt2, "dump", "badging", str(apk)],
            text=True, errors="replace", timeout=60
        )
        m = re.search(r"versionName='([^']*)'", out)
        return m.group(1) if m else ""
    except Exception:
        return ""


def detect_libksud(apk):
    """Return first .so with 'late-load' (handles Nova random names)."""
    try:
        with zipfile.ZipFile(apk) as z:
            names = z.namelist()
            for n in ("lib/arm64-v8a/libksud.so",
                      "lib/arm64-v8a/libksud_magic.so"):
                if n in names:
                    return n
            for n in names:
                if n.startswith("lib/arm64-v8a/") and n.endswith(".so"):
                    try:
                        if b"late-load" in z.read(n):
                            return n
                    except Exception:
                        pass
    except Exception:
        pass
    return ""


def main():
    aapt2 = find_aapt2()
    if not aapt2:
        print("[!] aapt2 not found — will rely on manifest values")

    valid, skipped, changed = 0, 0, False

    for d in sorted(MANAGERS.iterdir()):
        if not d.is_dir() or d.name.startswith("."):
            continue
        name = d.name
        print(f"\n=== {name} ===")

        apk = d / "base.apk"
        ko  = d / "kernelsu.ko"
        missing = [f for f, p in (("base.apk", apk), ("kernelsu.ko", ko))
                   if not p.is_file()]
        if missing:
            print(f"[!] {name}: missing {', '.join(missing)} — SKIP")
            skipped += 1
            continue

        mf = d / "manifest.json"
        try:
            manifest = json.loads(mf.read_text()) if mf.is_file() else {}
        except Exception as e:
            print(f"[!] {name}: manifest invalid ({e}) — SKIP")
            skipped += 1
            continue

        old_pkg = manifest.get("package_name", "")
        old_ver = manifest.get("version", "")

        pkg = aapt2_pkg(aapt2, apk) if aapt2 else ""
        if not pkg:
            pkg = old_pkg
            if pkg:
                print(f"[*] {name}: package_name from manifest")
            else:
                print(f"[!] {name}: no package_name (aapt2 failed + manifest empty) — SKIP")
                skipped += 1
                continue
        else:
            print(f"[+] {name}: package_name={pkg}")

        ver = aapt2_ver(aapt2, apk) if aapt2 else ""
        if not ver:
            ver = old_ver
        if ver:
            print(f"[+] {name}: version={ver}")

        lib = detect_libksud(apk)
        if lib:
            print(f"[+] {name}: libksud-like .so = {lib}")
        else:
            print(f"[*] {name}: libksud.so not found in APK "
                  f"(runtime extraction handles it)")

        did_change = False
        if manifest.get("name") != name:
            manifest["name"] = name; did_change = True
        if manifest.get("package_name") != pkg:
            manifest["package_name"] = pkg; did_change = True
        if ver and manifest.get("version") != ver:
            manifest["version"] = ver; did_change = True

        if did_change:
            mf.write_text(json.dumps(manifest, indent=2) + "\n")
            print(f"[+] {name}: manifest.json updated")
            changed = True
        else:
            print(f"[=] {name}: manifest.json unchanged")

        valid += 1

    print(f"\n=== SUMMARY: valid={valid}, skipped={skipped}, manifest_changed={changed} ===")
    if valid == 0:
        print("[-] no valid managers — abort")
        sys.exit(1)


if __name__ == "__main__":
    main()
