#!/usr/bin/env python3
"""
Add a new KernelSU manager to managers/<name>/.

Env inputs:
  MANAGER_NAME
  MANAGER_APK_URL, MANAGER_APK_SHA256   (APK or ZIP-with-APK)
  LKM_URL, LKM_SHA256                   (.ko or ZIP-with-.ko)
  PACKAGE_NAME (optional), VERSION (optional)

Outputs:
  managers/<name>/base.apk
  managers/<name>/kernelsu.ko
  managers/<name>/libksud.so
  managers/<name>/hashes.txt
  managers/<name>/manifest.json
"""
import hashlib, json, os, re, subprocess, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANAGERS = ROOT / "managers"
APK_PATH = Path("/tmp/manager.apk")
LKM_PATH = Path("/tmp/kernelsu.ko")

def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

def download(url: str, out: Path) -> None:
    print(f"[*] download {url} -> {out}")
    subprocess.run(["curl", "-fsSL", "-o", str(out), url], check=True)

def verify_sha(p: Path, want: str, label: str) -> None:
    got = sha256(p)
    if got.lower() != want.lower():
        raise SystemExit(f"{label} SHA mismatch: got {got} want {want}")
    print(f"[+] {label} SHA ok: {got}")

def ensure_apk(p: Path) -> Path:
    if not p.exists():
        raise SystemExit(f"{p}: not found")
    if not zipfile.is_zipfile(p):
        raise SystemExit(f"{p}: not a zip/APK")
    with zipfile.ZipFile(p) as z:
        names = z.namelist()
        if "AndroidManifest.xml" in names and any(n.endswith(".dex") for n in names):
            print(f"[+] {p.name}: direct APK")
            return p
        apks = [n for n in names if n.lower().endswith(".apk")]
        if not apks:
            raise SystemExit(f"{p.name}: no APK found in ZIP")
        def score(n: str) -> int:
            low = n.lower()
            if "arm64" in low or "aarch64" in low: return 0
            if "universal" in low: return 1
            return 2
        apks.sort(key=score)
        chosen = apks[0]
        out = p.with_suffix(".apk-extracted")
        out.write_bytes(z.read(chosen))
        print(f"[+] extracted APK {chosen} -> {out}")
        return out

def ensure_lkm(p: Path) -> Path:
    if not p.exists():
        raise SystemExit(f"{p}: not found")
    if p.suffix.lower() == ".ko":
        print(f"[+] {p.name}: direct .ko")
        return p
    if not zipfile.is_zipfile(p):
        raise SystemExit(f"{p}: not a zip or .ko")
    with zipfile.ZipFile(p) as z:
        names = z.namelist()
        kos = [n for n in names if n.lower().endswith(".ko")]
        if not kos:
            raise SystemExit(f"{p.name}: no .ko found in ZIP")
        def score(n: str) -> int:
            low = n.lower()
            if "5.10.246" in low or "diting" in low or "garnet" in low: return 0
            if "5.10" in low: return 1
            return 2
        kos.sort(key=score)
        chosen = kos[0]
        out = p.with_suffix(".ko-extracted")
        out.write_bytes(z.read(chosen))
        print(f"[+] extracted LKM {chosen} -> {out}")
        return out

def extract_libksud(apk: Path, out: Path) -> None:
    with zipfile.ZipFile(apk) as z:
        names = z.namelist()
        for c in ("lib/arm64-v8a/libksud.so", "lib/arm64-v8a/libkernelsu.so"):
            if c in names:
                out.write_bytes(z.read(c))
                print(f"[+] extracted {c} -> {out}")
                return
        for n in names:
            if "arm64-v8a" in n and n.endswith(".so") and "ksu" in n.lower():
                out.write_bytes(z.read(n))
                print(f"[+] extracted {n} -> {out}")
                return
        raise SystemExit("libksud.so not found in APK")

def main():
    name = os.environ.get("MANAGER_NAME", "").strip()
    if not name or not re.match(r"^[A-Za-z0-9._-]+$", name):
        raise SystemExit("MANAGER_NAME must be set (letters, digits, . _ -)")
    apk_url = os.environ.get("MANAGER_APK_URL")
    apk_sha = os.environ.get("MANAGER_APK_SHA256")
    lkm_url = os.environ.get("LKM_URL")
    lkm_sha = os.environ.get("LKM_SHA256")
    package = os.environ.get("PACKAGE_NAME", "")
    version = os.environ.get("VERSION", "")
    if not all([apk_url, apk_sha, lkm_url, lkm_sha]):
        raise SystemExit("missing env: MANAGER_APK_URL/SHA256, LKM_URL/SHA256")

    download(apk_url, APK_PATH)
    verify_sha(APK_PATH, apk_sha, "APK/ZIP")
    download(lkm_url, LKM_PATH)
    verify_sha(LKM_PATH, lkm_sha, "LKM/ZIP")

    apk_real = ensure_apk(APK_PATH)
    lkm_real = ensure_lkm(LKM_PATH)

    out_dir = MANAGERS / name
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "base.apk").write_bytes(apk_real.read_bytes())
    (out_dir / "kernelsu.ko").write_bytes(lkm_real.read_bytes())
    extract_libksud(apk_real, out_dir / "libksud.so")

    hashes = {
        "base.apk": sha256(out_dir / "base.apk"),
        "kernelsu.ko": sha256(out_dir / "kernelsu.ko"),
        "libksud.so": sha256(out_dir / "libksud.so"),
    }
    (out_dir / "hashes.txt").write_text(
        "\n".join(f"{v}  {k}" for k, v in hashes.items()) + "\n"
    )
    manifest = {
        "name": name,
        "package_name": package,
        "version": version,
        "hashes": hashes,
        "source_urls": {"manager_apk": apk_url, "lkm": lkm_url},
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"[+] {out_dir} written")

if __name__ == "__main__":
    main()
