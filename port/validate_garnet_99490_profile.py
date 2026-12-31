#!/usr/bin/env python3
"""Static validation for port/garnet-5.10.246-99490.profile.

This script is read-only.  It parses the CVE-2026-99490 Route 4 profile,
the checked-in garnet kallsyms dump, and a local garnet `vmlinux.elf`, then
checks every profile address/site and the key HID/Wacom layout anchors used
by the porting checklist.  It never runs the exploit, loads a module, or
touches a device.

Example (on the build host):
  python3 port/validate_garnet_99490_profile.py \
      --elf /path/to/garnet/vmlinux.elf
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

EXPECTED_RELEASE = "5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348"
EXPECTED_ELF_SHA256 = "0a67a2c2131bd400d7ebef0dda7e9b2aad4dd3a603b8220bbb0cef743097de6f"

REQUIRED_FIELDS = (
    "release",
    "hid_sites",
    "wacom_sites",
    "data_sites",
    "uhid_hid_driver",
    "uhid_hid_start",
    "skb_site",
    "hid_open_report",
    "wacom_start",
    "wacom_hid_str",
    "uhid_raw_request",
    "selinux_state",
    "wacom_udev_list_lock",
    "cred_site_low21",
    "worker_link",
    "wacom_driver",
    "selinux_avc",
)
ROUTE4_FIELD = "avc_node_site_low21"
ALLOWED_FIELDS = set(REQUIRED_FIELDS) | {ROUTE4_FIELD}
SITE_CARDINALITY = {
    "hid_sites": 2,
    "wacom_sites": 1,
    "data_sites": 2,
}

# Exact symbol each profile key must name.  Most keys use the same symbol name;
# uhid_raw_request is the harness name for uhid_hid_raw_request, and worker_link
# is the classic-CFI jump-table entry stored by INIT_WORK.
PROFILE_SYMBOL = {
    "uhid_hid_driver": "uhid_hid_driver",
    "uhid_hid_start": "uhid_hid_start",
    "skb_site": "skb_site",  # call-site checked separately
    "hid_open_report": "hid_open_report",
    "wacom_start": "uclogic_resume.cfi_jt",
    "uhid_raw_request": "uhid_hid_raw_request",
    "selinux_state": "selinux_state",
    "wacom_udev_list_lock": "wacom_udev_list_lock",
    "worker_link": "uhid_device_add_worker.cfi_jt",
    "wacom_driver": "wacom_driver",
    "selinux_avc": "selinux_avc",
}

HID_DEVICE_REQUEST = 0x1E88  # struct hid_device, kmalloc-8k
WACOM_DEV_REQUEST = 0x688  # devm_kmalloc request; +0x80 devres => kmalloc-2k
WACOM_SHARED_REQUEST = 0x50  # wacom_hdev_data allocation (80 bytes)


def parse_num(text: str) -> int:
    text = text.strip()
    if text.lower().startswith("0x"):
        return int(text, 16)
    return int(text, 10)


def parse_profile(path: Path) -> dict[str, object]:
    text = path.read_text(encoding="utf-8")
    raw: dict[str, str] = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"{path}:{lineno}: invalid line: {line}")
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if key in raw:
            raise ValueError(f"{path}:{lineno}: duplicate key {key}")
        if key not in ALLOWED_FIELDS:
            raise ValueError(f"{path}:{lineno}: unknown key {key}")
        raw[key] = value

    missing = [key for key in REQUIRED_FIELDS if key not in raw]
    if missing:
        raise ValueError(f"{path}: missing fields: {', '.join(missing)}")
    if ROUTE4_FIELD not in raw:
        missing.append(ROUTE4_FIELD)
        raise ValueError(f"{path}: missing Route 4 field: {ROUTE4_FIELD}")

    profile: dict[str, object] = {}
    for key in REQUIRED_FIELDS:
        value = raw[key]
        if key == "release":
            profile[key] = value
        elif key in SITE_CARDINALITY:
            parts = [part.strip() for part in value.split(",")]
            if len(parts) != SITE_CARDINALITY[key]:
                raise ValueError(
                    f"{path}: {key} expects {SITE_CARDINALITY[key]} values, got {len(parts)}"
                )
            profile[key] = [parse_num(part) for part in parts]
        else:
            profile[key] = parse_num(value)
    profile[ROUTE4_FIELD] = parse_num(raw[ROUTE4_FIELD])

    if profile["release"] != EXPECTED_RELEASE:
        raise ValueError(
            f"{path}: release mismatch: {profile['release']!r} != {EXPECTED_RELEASE!r}"
        )
    for key in ("cred_site_low21", ROUTE4_FIELD):
        value = profile[key]
        if not 0 <= value <= 0x1FFFFF:
            raise ValueError(f"{path}: {key}=0x{value:x} exceeds 21 bits")
    if profile[ROUTE4_FIELD] == 0:
        raise ValueError(f"{path}: {ROUTE4_FIELD} must be non-zero for Route 4")
    return profile


def parse_symbols(path: Path) -> tuple[dict[str, list[int]], list[tuple[int, str]]]:
    by_name: dict[str, list[int]] = {}
    code: list[tuple[int, str]] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 2)
        if len(parts) != 3:
            raise ValueError(f"{path}:{lineno}: bad kallsyms line: {line}")
        addr = int(parts[0], 16)
        sym_type, name = parts[1], parts[2]
        by_name.setdefault(name, []).append(addr)
        if sym_type in ("t", "T"):
            code.append((addr, name))
    code.sort()
    return by_name, code


class Elf:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        d = self.data
        if d[:4] != b"\x7fELF" or d[4] != 2 or d[5] != 1:
            raise ValueError(f"{path}: expected 64-bit little-endian ELF")
        e_shoff = struct.unpack_from("<Q", d, 0x28)[0]
        e_shentsize = struct.unpack_from("<H", d, 0x3A)[0]
        e_shnum = struct.unpack_from("<H", d, 0x3C)[0]
        e_shstrndx = struct.unpack_from("<H", d, 0x3E)[0]
        raw_sections = []
        for index in range(e_shnum):
            off = e_shoff + index * e_shentsize
            fields = struct.unpack_from("<IIQQQQIIQQ", d, off)
            raw_sections.append(fields)
        shstr = raw_sections[e_shstrndx]

        def section_name(name_off: int) -> str:
            start = shstr[4] + name_off
            end = d.index(b"\x00", start)
            return d[start:end].decode("ascii", errors="replace")

        self.sections = []
        for fields in raw_sections:
            name_off, sh_type, _flags, addr, offset, size = fields[:6]
            self.sections.append(
                (section_name(name_off), sh_type, addr, offset, size)
            )

    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def read_va(self, va: int, size: int) -> bytes:
        for _name, sh_type, addr, offset, section_size in self.sections:
            if addr <= va and va + size <= addr + section_size:
                if sh_type == 8:  # SHT_NOBITS
                    return b"\x00" * size
                pos = offset + (va - addr)
                return self.data[pos : pos + size]
        raise ValueError(f"{self.path}: VA 0x{va:x}+0x{size:x} is not mapped")

    def u32(self, va: int) -> int:
        return struct.unpack("<I", self.read_va(va, 4))[0]

    def u64(self, va: int) -> int:
        return struct.unpack("<Q", self.read_va(va, 8))[0]

    def u16(self, va: int) -> int:
        return struct.unpack("<H", self.read_va(va, 2))[0]

    def cstring(self, va: int, limit: int = 128) -> bytes:
        out = bytearray()
        for offset in range(limit):
            byte = self.read_va(va + offset, 1)[0]
            if byte == 0:
                return bytes(out)
            out.append(byte)
        raise ValueError(f"{self.path}: string at 0x{va:x} is not NUL-terminated")


def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def bl_target(insn: int, pc: int) -> int | None:
    if (insn >> 26) != 0x25:
        return None
    imm = sign_extend(insn & 0x03FFFFFF, 26)
    return (pc + imm * 4) & 0xFFFFFFFFFFFFFFFF


def b_target(insn: int, pc: int) -> int | None:
    if (insn >> 26) != 0x05:
        return None
    imm = sign_extend(insn & 0x03FFFFFF, 26)
    return (pc + imm * 4) & 0xFFFFFFFFFFFFFFFF


def movz_w(insn: int) -> tuple[int, int, int] | None:
    """Return (rd, imm16, shift) for a 32-bit MOVZ, else None."""
    if (insn & 0x7F800000) != 0x52800000:
        return None
    rd = insn & 0x1F
    imm16 = (insn >> 5) & 0xFFFF
    shift = ((insn >> 21) & 0x3) * 16
    return rd, imm16, shift


def movk_w(insn: int) -> tuple[int, int, int] | None:
    """Return (rd, imm16, shift) for a 32-bit MOVK, else None."""
    if (insn & 0x7F800000) != 0x72800000:
        return None
    rd = insn & 0x1F
    imm16 = (insn >> 5) & 0xFFFF
    shift = ((insn >> 21) & 0x3) * 16
    return rd, imm16, shift


def find_mov_w_before(
    elf: Elf, call_va: int, reg: int, value: int, window: int = 12
) -> int | None:
    """Find a preceding MOVZ/MOVK-backed constant for W<reg>."""
    pending: dict[int, int] = {}
    for index in range(1, window + 1):
        pc = call_va - 4 * index
        insn = elf.u32(pc)
        decoded = movz_w(insn)
        if decoded is not None:
            rd, imm16, shift = decoded
            if rd == reg:
                pending[rd] = imm16 << shift
                if pending[rd] == value & 0xFFFFFFFF:
                    return pc
        decoded = movk_w(insn)
        if decoded is not None:
            rd, imm16, shift = decoded
            if rd == reg and rd in pending:
                current = pending[rd] & ~(0xFFFF << shift)
                pending[rd] = current | (imm16 << shift)
                if pending[rd] == value & 0xFFFFFFFF:
                    return pc
    return None


def enclosing_symbol(code: list[tuple[int, str]], va: int) -> str | None:
    lo, hi = 0, len(code)
    while lo < hi:
        mid = (lo + hi) // 2
        if code[mid][0] <= va:
            lo = mid + 1
        else:
            hi = mid
    if lo == 0:
        return None
    addr, name = code[lo - 1]
    if addr <= va < (code[lo][0] if lo < len(code) else 0xFFFFFFFFFFFFFFFF):
        return name
    return None


class Checker:
    def __init__(self, elf: Elf, symbols: dict[str, list[int]], code: list[tuple[int, str]]):
        self.elf = elf
        self.symbols = symbols
        self.code = code
        self.errors: list[str] = []
        self.passed = 0

    def ok(self, message: str) -> None:
        self.passed += 1
        print(f"  ok   {message}")

    def fail(self, message: str) -> None:
        self.errors.append(message)
        print(f"  FAIL {message}")

    def check(self, condition: bool, message: str) -> None:
        if condition:
            self.ok(message)
        else:
            self.fail(message)

    def sym(self, name: str) -> int | None:
        addresses = self.symbols.get(name, [])
        if len(addresses) != 1:
            self.fail(f"symbol {name}: expected exactly one match, got {len(addresses)}")
            return None
        return addresses[0]

    def require_symbol(self, name: str) -> int:
        addresses = self.symbols.get(name, [])
        if len(addresses) != 1:
            raise ValueError(
                f"symbol {name}: expected exactly one match in kallsyms, got {len(addresses)}"
            )
        return addresses[0]

    def thunk_target(self, thunk_va: int) -> int | None:
        try:
            first = self.elf.u32(thunk_va)
            second = self.elf.u32(thunk_va + 4)
        except ValueError as exc:
            self.fail(str(exc))
            return None
        if first != 0xD503245F:  # bti c
            self.fail(f"thunk 0x{thunk_va:x}: expected bti c, got 0x{first:08x}")
            return None
        target = b_target(second, thunk_va + 4)
        if target is None:
            self.fail(f"thunk 0x{thunk_va:x}: expected b, got 0x{second:08x}")
        return target

    def check_call_site(
        self,
        label: str,
        site: int,
        callee: str,
        containing: str,
        *,
        size_reg: int | None = None,
        size_value: int | None = None,
    ) -> None:
        try:
            call_insn = self.elf.u32(site - 4)
        except ValueError as exc:
            self.fail(f"{label} site 0x{site:x}: {exc}")
            return
        callee_va = self.sym(callee)
        target = bl_target(call_insn, site - 4)
        self.check(
            target is not None and callee_va is not None and target == callee_va,
            f"{label} site 0x{site:x}: BL at site-4 targets {callee}",
        )
        if size_reg is not None and size_value is not None:
            found = find_mov_w_before(self.elf, site - 4, size_reg, size_value)
            self.check(
                found is not None,
                f"{label} site 0x{site:x}: preceding mov w{size_reg}, #0x{size_value:x}",
            )
        owner = enclosing_symbol(self.code, site)
        self.check(owner == containing, f"{label} site 0x{site:x}: inside {containing} (got {owner})")


def main() -> int:
    repo = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--profile",
        type=Path,
        default=repo / "port/garnet-5.10.246-99490.profile",
        help="CVE-2026-99490 garnet profile",
    )
    parser.add_argument(
        "--kallsyms",
        type=Path,
        default=repo / "port/garnet-5.10.246.kallsyms.txt",
        help="checked-in garnet kallsyms dump",
    )
    parser.add_argument(
        "--elf",
        type=Path,
        default=None,
        help="garnet vmlinux.elf (not checked in)",
    )
    args = parser.parse_args()

    if args.elf is None:
        parser.error("--elf /path/to/garnet/vmlinux.elf is required for static validation")

    try:
        profile = parse_profile(args.profile)
        symbols, code = parse_symbols(args.kallsyms)
        elf = Elf(args.elf)
    except (OSError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    print(f"profile:  {args.profile}")
    print(f"kallsyms: {args.kallsyms} ({sum(len(v) for v in symbols.values())} symbols)")
    elf_sha256 = elf.sha256()
    print(f"elf:      {args.elf}")
    print(f"elf sha256: {elf_sha256}")
    print()

    checker = Checker(elf, symbols, code)
    print("== profile and ELF release ==")
    checker.check(elf_sha256 == EXPECTED_ELF_SHA256, f"ELF sha256 = {EXPECTED_ELF_SHA256}")
    checker.check(profile["release"] == EXPECTED_RELEASE, f"release = {EXPECTED_RELEASE}")
    checker.check(
        EXPECTED_RELEASE.encode() in elf.data,
        f"ELF contains release string {EXPECTED_RELEASE}",
    )

    print("\n== global symbols ==")
    for key, symbol_name in PROFILE_SYMBOL.items():
        if key == "skb_site":
            continue  # call-site return address, checked below
        sym_va = checker.sym(symbol_name)
        if sym_va is None:
            continue
        checker.check(
            profile[key] == sym_va,
            f"{key} = 0x{profile[key]:x} == {symbol_name} (0x{sym_va:x})",
        )

    # worker_link is the cfi_jt thunk stored by INIT_WORK; verify its target.
    worker_link = profile["worker_link"]
    worker_target = checker.thunk_target(worker_link)
    worker_fn = checker.sym("uhid_device_add_worker")
    checker.check(
        worker_target is not None and worker_fn is not None and worker_target == worker_fn,
        f"worker_link 0x{worker_link:x}: cfi_jt branches to uhid_device_add_worker",
    )

    print("\n== wacom_start CFI thunk ==")
    wacom_start = profile["wacom_start"]
    start_thunk_lo = 0xFFFFFFC00982CC20
    start_thunk_hi = 0xFFFFFFC00982CD10
    checker.check(
        start_thunk_lo <= wacom_start <= start_thunk_hi
        and (wacom_start - start_thunk_lo) % 8 == 0,
        f"wacom_start 0x{wacom_start:x}: inside start-signature thunk range "
        f"0x{start_thunk_lo:x}..0x{start_thunk_hi:x}",
    )
    wacom_start_target = checker.thunk_target(wacom_start)
    uclogic_fn = checker.sym("uclogic_resume")
    checker.check(
        wacom_start_target is not None
        and uclogic_fn is not None
        and wacom_start_target == uclogic_fn,
        f"wacom_start 0x{wacom_start:x}: CFI thunk branches to uclogic_resume "
        f"(0x{uclogic_fn:x})" if uclogic_fn is not None else "uclogic_resume symbol missing",
    )

    print("\n== uhid_hid_driver table ==")
    uhid_driver = profile["uhid_hid_driver"]
    try:
        start_thunk = elf.u64(uhid_driver + 0x00)
        raw_thunk = elf.u64(uhid_driver + 0x40)
    except ValueError as exc:
        checker.fail(str(exc))
    else:
        start_target = checker.thunk_target(start_thunk)
        raw_target = checker.thunk_target(raw_thunk)
        start_fn = checker.sym("uhid_hid_start")
        raw_fn = checker.sym("uhid_hid_raw_request")
        checker.check(
            start_target is not None and start_fn is not None and start_target == start_fn,
            f"uhid_hid_driver+0x00 -> start thunk -> uhid_hid_start (profile 0x{profile['uhid_hid_start']:x})",
        )
        checker.check(
            raw_target is not None and raw_fn is not None and raw_target == raw_fn,
            f"uhid_hid_driver+0x40 -> raw_request thunk -> uhid_hid_raw_request (profile 0x{profile['uhid_raw_request']:x})",
        )

    print("\n== wacom_driver and Wacom HID string ==")
    wacom_driver = profile["wacom_driver"]
    try:
        name_ptr = elf.u64(wacom_driver + 0x00)
        driver_name = elf.cstring(name_ptr)
    except ValueError as exc:
        checker.fail(str(exc))
    else:
        checker.check(driver_name == b"wacom", f"wacom_driver+0x00 name = {driver_name!r}")
    try:
        probe_thunk = elf.u64(wacom_driver + 0x30)
        remove_thunk = elf.u64(wacom_driver + 0x38)
    except ValueError as exc:
        checker.fail(str(exc))
    else:
        probe_target = checker.thunk_target(probe_thunk)
        remove_target = checker.thunk_target(remove_thunk)
        probe_fn = checker.sym("wacom_probe")
        remove_fn = checker.sym("wacom_remove")
        checker.check(
            probe_target is not None and probe_fn is not None and probe_target == probe_fn,
            "wacom_driver+0x30 -> probe thunk -> wacom_probe",
        )
        checker.check(
            remove_target is not None and remove_fn is not None and remove_target == remove_fn,
            "wacom_driver+0x38 -> remove thunk -> wacom_remove",
        )
    try:
        wacom_str = elf.cstring(profile["wacom_hid_str"])
    except ValueError as exc:
        checker.fail(str(exc))
    else:
        checker.check(wacom_str == b"Wacom HID", f"wacom_hid_str = {wacom_str!r}")

    print("\n== allocation/leak call sites ==")
    hid_sites = profile["hid_sites"]
    checker.check(
        enclosing_symbol(code, hid_sites[0]) == "uhid_dev_create2"
        and enclosing_symbol(code, hid_sites[1]) == "hid_allocate_device",
        "hid_sites[0] in uhid_dev_create2 and hid_sites[1] in hid_allocate_device",
    )
    checker.check_call_site(
        "hid_sites[0]",
        hid_sites[0],
        "kmem_cache_alloc_trace",
        "uhid_dev_create2",
        size_reg=2,
        size_value=HID_DEVICE_REQUEST,
    )
    checker.check_call_site(
        "hid_sites[1]",
        hid_sites[1],
        "kmem_cache_alloc_trace",
        "hid_allocate_device",
        size_reg=2,
        size_value=HID_DEVICE_REQUEST,
    )
    checker.check_call_site(
        "wacom_sites[0]",
        profile["wacom_sites"][0],
        "devm_kmalloc",
        "wacom_probe",
        size_reg=1,
        size_value=WACOM_DEV_REQUEST,
    )
    wacom_site = profile["wacom_sites"][0]
    try:
        store_hdev = elf.u32(wacom_site + 4)
        store_wacom = elf.u32(wacom_site + 8)
    except ValueError as exc:
        checker.fail(str(exc))
    else:
        checker.check(
            store_hdev == 0xF90CBE60,
            "wacom_sites[0]+4: str x0,[x19,#0x1978] (hdev->driver_data)",
        )
        checker.check(
            store_wacom == 0xF901E813,
            "wacom_sites[0]+8: str x19,[x0,#0x3d0] (wacom->hdev)",
        )
    for index, site in enumerate(profile["data_sites"]):
        checker.check_call_site(
            f"data_sites[{index}]",
            site,
            "kmem_cache_alloc_trace",
            "wacom_parse_and_register",
            size_reg=2,
            size_value=WACOM_SHARED_REQUEST,
        )
    checker.check_call_site(
        "skb_site",
        profile["skb_site"],
        "__alloc_skb",
        "alloc_skb_with_frags",
    )

    print("\n== low-21 allocation sites ==")
    for label, function_name, allocator, expected_low21 in (
        ("cred_site_low21", "prepare_creds", "kmem_cache_alloc", profile["cred_site_low21"]),
        ("avc_node_site_low21", "avc_alloc_node", "kmem_cache_alloc", profile[ROUTE4_FIELD]),
    ):
        fn_va = checker.sym(function_name)
        alloc_va = checker.sym(allocator)
        if fn_va is None or alloc_va is None:
            continue
        found_sites = []
        for offset in range(0, 0x200, 4):
            insn = elf.u32(fn_va + offset)
            target = bl_target(insn, fn_va + offset)
            if target == alloc_va:
                found_sites.append(fn_va + offset + 4)
        checker.check(
            len(found_sites) == 1,
            f"{function_name}: exactly one direct BL to {allocator} in first 0x200 bytes (got {len(found_sites)})",
        )
        if found_sites:
            site = found_sites[0]
            checker.check(
                (site & 0x1FFFFF) == expected_low21,
                f"{label} = 0x{expected_low21:x} == 0x{site:x} & 0x1fffff",
            )

    print()
    if checker.errors:
        print(f"FAIL: {len(checker.errors)} check(s) failed, {checker.passed} passed")
        for error in checker.errors:
            print(f"  - {error}")
        return 1
    print(f"PASS: {checker.passed} static checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
