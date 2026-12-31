package com.hawks.cve99490;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Structural validation of the manager's extracted kernelsu.ko for this
 * CVE-2026-99490 flow. It checks the AArch64 relocatable ELF, the kernelsu
 * module identity and allow_shell parameter, an Android 12 / 5.10-compatible
 * original vermagic (cross-release manager LKOs are accepted), and collects
 * SHN_UNDEF symbols that must all be resolved before the engine rewrites the
 * vermagic to the exact garnet release and patches symbols for this boot.
 */
final class LkoValidator {
    static final String EXPECTED_KMI = "android12-5.10";

    static final class Result {
        final String vermagic;
        final String modinfoName;
        final int undefinedCount;
        final List<String> undefinedNames;
        final String log;

        Result(String vermagic, String modinfoName, int undefinedCount,
              List<String> undefinedNames, String log) {
            this.vermagic = vermagic;
            this.modinfoName = modinfoName;
            this.undefinedCount = undefinedCount;
            this.undefinedNames = undefinedNames;
            this.log = log;
        }
    }

    private static final int SHT_SYMTAB = 2;
    private static final int SHT_NOBITS = 8;
    private static final int SHN_UNDEF = 0;

    private static final class Section {
        int nameOff;
        int type;
        long off;
        long size;
        int link;
        long entsize;
    }

    private LkoValidator() {
    }

    private static int u16(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8);
    }

    private static long u32(byte[] b, int off) {
        return (b[off] & 0xffL) | ((b[off + 1] & 0xffL) << 8)
                | ((b[off + 2] & 0xffL) << 16) | ((b[off + 3] & 0xffL) << 24);
    }

    private static long u64(byte[] b, int off) {
        return u32(b, off) | (u32(b, off + 4) << 32);
    }

    private static boolean rangeOk(long len, long off, long size) {
        return off >= 0 && size >= 0 && off <= len && size <= len - off;
    }

    private static String cstr(byte[] blob, long off, long limit) {
        if (off < 0 || off >= limit || limit > blob.length) return null;
        int start = (int) off;
        int end = start;
        int lim = (int) limit;
        while (end < lim && blob[end] != 0) end++;
        if (end == lim) return null;
        return new String(blob, start, end - start, StandardCharsets.UTF_8);
    }

    static Result validate(byte[] data, String expectedRelease, String expectedKmi)
            throws Exception {
        if (data == null || data.length < 64) {
            throw new Exception("extracted LKO is too small");
        }
        if (data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') {
            throw new Exception("extracted LKO is not an ELF file");
        }
        if (data[4] != 2 || data[5] != 1) {
            throw new Exception("extracted LKO is not ELF64 little-endian");
        }
        int eType = u16(data, 0x10);
        if (eType != 1) {
            throw new Exception("extracted LKO is not relocatable (e_type=" + eType + ")");
        }
        int eMachine = u16(data, 0x12);
        if (eMachine != 183) {
            throw new Exception("extracted LKO is not AArch64 (e_machine=" + eMachine + ")");
        }
        if (!EXPECTED_KMI.equals(expectedKmi)) {
            throw new Exception("expected KMI must be " + EXPECTED_KMI
                    + ", got " + expectedKmi);
        }
        long shoff = u64(data, 0x28);
        int shentsize = u16(data, 0x3a);
        int shnum = u16(data, 0x3c);
        int shstrndx = u16(data, 0x3e);
        if (shentsize != 64 || shnum <= 0 || shstrndx >= shnum) {
            throw new Exception("extracted LKO has an invalid section table");
        }
        if (!rangeOk(data.length, shoff, (long) shnum * shentsize)) {
            throw new Exception("extracted LKO section table is out of bounds");
        }
        Section[] secs = new Section[shnum];
        for (int i = 0; i < shnum; i++) {
            int o = (int) (shoff + (long) i * shentsize);
            Section s = new Section();
            s.nameOff = (int) u32(data, o);
            s.type = (int) u32(data, o + 4);
            s.off = u64(data, o + 24);
            s.size = u64(data, o + 32);
            s.link = (int) u32(data, o + 40);
            s.entsize = u64(data, o + 56);
            if (s.type != SHT_NOBITS && !rangeOk(data.length, s.off, s.size)) {
                throw new Exception("extracted LKO section " + i + " is out of bounds");
            }
            secs[i] = s;
        }
        Section shstr = secs[shstrndx];
        if (shstr.type == SHT_NOBITS || !rangeOk(data.length, shstr.off, shstr.size)) {
            throw new Exception("extracted LKO shstrtab is invalid");
        }
        int symIdx = -1;
        int modinfoIdx = -1;
        String modinfoName = "";
        String vermagic = null;
        for (int i = 0; i < secs.length; i++) {
            Section s = secs[i];
            String name = cstr(data, shstr.off + s.nameOff, shstr.off + shstr.size);
            if (name == null) continue;
            if (".symtab".equals(name)) {
                symIdx = i;
            } else if (".modinfo".equals(name)) {
                modinfoIdx = i;
            }
        }
        if (symIdx < 0) throw new Exception("extracted LKO has no .symtab");
        if (modinfoIdx < 0) throw new Exception("extracted LKO has no .modinfo");
        Section mi = secs[modinfoIdx];
        if (mi.type == SHT_NOBITS) throw new Exception("extracted LKO .modinfo is NOBITS");
        String modinfo = new String(data, (int) mi.off, (int) mi.size,
                StandardCharsets.UTF_8);
        boolean allowShellParam = false;
        for (String item : modinfo.split("\0")) {
            if (item.startsWith("vermagic=")) vermagic = item.substring(9);
            else if (item.startsWith("name=")) modinfoName = item.substring(5);
            else if (item.equals("parmtype=allow_shell:bool")) allowShellParam = true;
        }
        if (vermagic == null || vermagic.trim().isEmpty()) {
            throw new Exception("extracted LKO has no vermagic in .modinfo");
        }
        if (modinfoName == null || !modinfoName.equals("kernelsu")) {
            throw new Exception("extracted LKO module name is '" + modinfoName
                    + "', expected kernelsu");
        }
        if (!allowShellParam) {
            throw new Exception("extracted LKO is missing parmtype=allow_shell:bool");
        }
        String[] vt = vermagic.trim().split("\\s+");
        if (vt.length < 2 || !vt[0].startsWith("5.10.")) {
            throw new Exception("extracted LKO vermagic is not Android 12 / 5.10 KMI: "
                    + vermagic);
        }
        if (!vermagic.contains("SMP") || !vermagic.contains("preempt")
                || !vermagic.contains("mod_unload") || !vermagic.contains("modversions")
                || !vermagic.contains("aarch64")) {
            throw new Exception("extracted LKO vermagic is incompatible with garnet: "
                    + vermagic);
        }
        if (!EXPECTED_KMI.equals(expectedKmi)) {
            throw new Exception("extracted LKO KMI must be " + EXPECTED_KMI);
        }
        String logNote = "original_vermagic=" + vermagic;
        String expectedReleaseCheck = expectedRelease == null ? "" : expectedRelease;
        if (expectedReleaseCheck.isEmpty() || !expectedReleaseCheck.startsWith("5.10.246-android12-")) {
            throw new Exception("unexpected expected release: " + expectedRelease);
        }
        Section sym = secs[symIdx];
        if (sym.entsize != 24 || sym.link < 0 || sym.link >= secs.length) {
            throw new Exception("extracted LKO .symtab metadata invalid");
        }
        Section str = secs[sym.link];
        if (str.type == SHT_NOBITS || !rangeOk(data.length, str.off, str.size)) {
            throw new Exception("extracted LKO .strtab invalid");
        }
        long count = sym.size / 24;
        Map<String, Boolean> undef = new LinkedHashMap<>();
        for (long i = 1; i < count; i++) {
            int o = (int) (sym.off + i * 24);
            long nameOff = u32(data, o);
            int shndx = u16(data, o + 6);
            if (shndx != SHN_UNDEF || nameOff == 0) continue;
            String name = cstr(data, str.off + nameOff, str.off + str.size);
            if (name != null && !name.isEmpty()) undef.put(name, Boolean.TRUE);
        }
        if (undef.isEmpty()) {
            throw new Exception("extracted LKO has no undefined symbols to resolve");
        }
        List<String> names = new ArrayList<>(undef.keySet());
        String log = "lko ELF64 relocatable AArch64 name=" + modinfoName
                + " kmi=" + expectedKmi + " " + logNote
                + " target_release=" + expectedRelease
                + " undef=" + names.size();
        return new Result(vermagic, modinfoName, names.size(), names, log);
    }
}
