package com.hawks.cve99491;

import android.content.Context;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;

/**
 * Builds the symbol table for the manager's extracted kernelsu.ko at run
 * time.  Only symbols actually referenced by that .ko (SHN_UNDEF) plus
 * init_cred are resolved, first from the bundled kernel kallsyms for this
 * exact kernel release and then from the live /proc/kallsyms map if it
 * contains non-zero addresses.  New manager builds therefore do not need a
 * new hard-coded symbol list or a new manager-update branch entry.
 */
final class Ko_symsBuilder {

    static final class Result {
        final String text;
        final int undefCount;
        final int neededCount;
        final int resolvedCount;
        final int missingCount;
        final List<String> missingNames;
        final List<String> addedVsStatic;
        final List<String> logs;

        Result(String text, int undefCount, int neededCount, int resolvedCount,
                int missingCount, List<String> missingNames,
                List<String> addedVsStatic, List<String> logs) {
            this.text = text;
            this.undefCount = undefCount;
            this.neededCount = neededCount;
            this.resolvedCount = resolvedCount;
            this.missingCount = missingCount;
            this.missingNames = missingNames;
            this.addedVsStatic = addedVsStatic;
            this.logs = logs;
        }
    }

    private static final String ASSET_KALLSYMS_DIR = "kallsyms";
    private static final String STATIC_SYMS_ASSET = "ko-syms-5.10.246-garnet-diting.txt";

    private Ko_symsBuilder() {
    }

    /** "5.10.246-android12-9-..." -> "android12-5.10". */
    static String kmiFromRelease(String release) {
        if (release == null) return null;
        String r = release.trim();
        Matcher m = Pattern.compile(
                "^(\\d+\\.\\d+)\\.\\d+[^\\s]*-android(\\d+)(?:[^0-9]|$)")
                .matcher(r);
        if (m.find()) return "android" + m.group(2) + "-" + m.group(1);
        // Tolerate a release without the leading patch number.
        m = Pattern.compile("^(\\d+\\.\\d+).*?[-_](android\\d+)").matcher(r);
        if (m.find()) return m.group(2) + "-" + m.group(1);
        return null;
    }

    static Result build(Context ctx, byte[] koBytes, String kmi, String release)
            throws IOException {
        if (koBytes == null || koBytes.length < 64)
            throw new IOException("empty or truncated kernelsu.ko");
        if (kmi == null || kmi.trim().isEmpty())
            kmi = kmiFromRelease(release);
        if (kmi == null || kmi.trim().isEmpty())
            throw new IOException("cannot derive KMI from release=" + release);

        List<String> undef = readUndefSymbols(koBytes);
        if (undef.isEmpty())
            throw new IOException("no SHN_UNDEF symbols found in kernelsu.ko");

        LinkedHashSet<String> neededSet = new LinkedHashSet<>(undef);
        neededSet.add("init_cred");
        List<String> needed = new ArrayList<>(neededSet);
        LinkedHashSet<String> unresolved = new LinkedHashSet<>(neededSet);
        Map<String, Long> found = new HashMap<>();

        List<String> logs = new ArrayList<>();
        logs.add("[ko_syms] kmi=" + kmi.trim()
                + (release == null ? "" : " release=" + release.trim())
                + " undef=" + undef.size());

        String assetName = resolveKallsymsAsset(ctx, release, kmi.trim());
        if (assetName != null) {
            try (InputStream in = openKallsymsAsset(ctx, assetName)) {
                int n = parseKallsymsStream(in, unresolved, found);
                logs.add("[ko_syms] source=" + assetName
                        + " matched=" + n + " remaining=" + unresolved.size());
            } catch (IOException e) {
                logs.add("[!] ko_syms: failed reading asset " + assetName + ": " + e);
            }
        } else {
            logs.add("[!] ko_syms: no kallsyms asset for release=" + release
                    + " kmi=" + kmi.trim() + "; trying /proc/kallsyms");
        }

        // Additional merge source: live /proc/kallsyms, if it exposes real
        // (non-zero) addresses to this process.  Zero addresses (kptr_restrict)
        // or unreadable procfs are ignored quietly.
        if (!unresolved.isEmpty()) {
            try (InputStream in = new FileInputStream("/proc/kallsyms")) {
                int n = parseKallsymsStream(in, unresolved, found);
                if (n > 0) {
                    logs.add("[ko_syms] /proc/kallsyms resolved=" + n
                            + " additional symbol(s)");
                }
            } catch (Throwable ignored) {
                // kptr_restrict / procfs denial: leave remaining symbols missing.
            }
        }

        StringBuilder sb = new StringBuilder(needed.size() * 32);
        List<String> missing = new ArrayList<>();
        for (String name : needed) {
            Long addr = found.get(name);
            if (addr != null && addr != 0L) {
                sb.append(name).append(" 0x").append(Long.toHexString(addr)).append('\n');
            } else {
                missing.add(name);
            }
        }
        int resolved = needed.size() - missing.size();
        List<String> added = new ArrayList<>();
        Set<String> staticNames = loadStaticNames(ctx);
        if (!staticNames.isEmpty()) {
            for (String name : needed) {
                if (!staticNames.contains(name) && found.containsKey(name)) {
                    added.add(name);
                }
            }
        }
        logs.add("[ko_syms] needed=" + needed.size()
                + " resolved=" + resolved + " missing=" + missing.size());
        if (!added.isEmpty()) {
            logs.add("[ko_syms] added vs bundled static (" + added.size() + "): "
                    + summarize(added, 40));
        } else if (!staticNames.isEmpty()) {
            logs.add("[ko_syms] added vs bundled static: 0");
        }
        if (!missing.isEmpty()) {
            logs.add("[ko_syms] missing (" + missing.size() + "): "
                    + summarize(missing, 40));
        }
        return new Result(sb.toString(), undef.size(), needed.size(), resolved,
                missing.size(), missing, added, logs);
    }

    private static String summarize(List<String> names, int max) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < names.size() && i < max; i++) {
            if (i > 0) sb.append(", ");
            sb.append(names.get(i));
        }
        if (names.size() > max) sb.append(", ... (+").append(names.size() - max).append(" more)");
        return sb.toString();
    }

    private static String resolveKallsymsAsset(Context ctx, String release, String kmi) {
        String[] list;
        try {
            list = ctx.getAssets().list(ASSET_KALLSYMS_DIR);
        } catch (Throwable t) {
            return null;
        }
        if (list == null || list.length == 0) return null;
        String version = releaseVersion(release);
        if (version != null) {
            for (String f : list) {
                if (!isKallsymsAsset(f)) continue;
                String low = f.toLowerCase(Locale.US);
                if (low.contains(version.toLowerCase(Locale.US))) {
                    return ASSET_KALLSYMS_DIR + "/" + f;
                }
            }
        }
        // Only fall back to a KMI-matching file when the exact release
        // version cannot be determined; otherwise addresses could belong to
        // a different kernel build.
        if (version == null) {
            String norm = normalizeKmi(kmi);
            if (norm != null) {
                for (String f : list) {
                    if (!isKallsymsAsset(f)) continue;
                    if (f.toLowerCase(Locale.US).contains(norm.toLowerCase(Locale.US))) {
                        return ASSET_KALLSYMS_DIR + "/" + f;
                    }
                }
            }
        }
        return null;
    }

    private static boolean isKallsymsAsset(String name) {
        if (name == null) return false;
        String low = name.toLowerCase(Locale.US);
        if (!low.contains("kallsyms")) return false;
        return low.endsWith(".txt.gz") || low.endsWith(".txt");
    }

    /**
     * Android Gradle/aapt2 automatically gunzips tracked ".gz" assets while
     * packaging, so the APK may contain either "foo.txt.gz" or "foo.txt".
     * Detect the gzip magic bytes so both forms read correctly.
     */
    private static InputStream openKallsymsAsset(Context ctx, String assetName)
            throws IOException {
        BufferedInputStream in = new BufferedInputStream(
                ctx.getAssets().open(assetName), 65536);
        in.mark(2);
        int b1 = in.read();
        int b2 = in.read();
        in.reset();
        if (b1 == 0x1f && b2 == 0x8b) {
            return new GZIPInputStream(in);
        }
        return in;
    }

    private static String releaseVersion(String release) {
        if (release == null) return null;
        Matcher m = Pattern.compile("^(\\d+\\.\\d+\\.\\d+)").matcher(release.trim());
        return m.find() ? m.group(1) : null;
    }

    private static String normalizeKmi(String kmi) {
        if (kmi == null) return null;
        String s = kmi.trim();
        if (s.startsWith("android")) {
            int dash = s.indexOf('-');
            if (dash > 0 && dash + 1 < s.length()) return s.substring(dash + 1);
        }
        return s;
    }

    private static Set<String> loadStaticNames(Context ctx) {
        Set<String> out = new HashSet<>();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(
                ctx.getAssets().open(STATIC_SYMS_ASSET), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                String t = line.trim();
                if (t.isEmpty() || t.startsWith("#")) continue;
                int sp = firstWhitespace(t);
                out.add(sp < 0 ? t : t.substring(0, sp));
            }
        } catch (Throwable ignored) {
        }
        return out;
    }

    private static int parseKallsymsStream(InputStream in, Set<String> unresolved,
            Map<String, Long> found) throws IOException {
        if (unresolved.isEmpty()) return 0;
        BufferedReader br = new BufferedReader(
                new InputStreamReader(in, StandardCharsets.US_ASCII), 65536);
        int matched = 0;
        String line;
        while ((line = br.readLine()) != null) {
            if (unresolved.isEmpty()) break;
            String name;
            long addr;
            String[] parsed = parseKallsymsLine(line);
            if (parsed == null) continue;
            name = parsed[0];
            if (!unresolved.contains(name)) continue;
            try {
                String hex = parsed[1];
                if (hex.startsWith("0x") || hex.startsWith("0X")) hex = hex.substring(2);
                if (hex.isEmpty()) continue;
                addr = Long.parseUnsignedLong(hex, 16);
            } catch (Throwable t) {
                continue;
            }
            if (addr == 0L) continue;
            found.put(name, addr);
            unresolved.remove(name);
            matched++;
        }
        return matched;
    }

    /** Returns [symbolName, hexAddress] or null, for both kallsyms formats. */
    private static String[] parseKallsymsLine(String line) {
        if (line == null) return null;
        int len = line.length();
        int i = 0;
        while (i < len && isSpace(line.charAt(i))) i++;
        int a0 = i;
        while (i < len && !isSpace(line.charAt(i))) i++;
        int a1 = i;
        if (a1 == a0) return null;
        while (i < len && isSpace(line.charAt(i))) i++;
        int b0 = i;
        while (i < len && !isSpace(line.charAt(i))) i++;
        int b1 = i;
        if (b1 == b0) return null;
        while (i < len && isSpace(line.charAt(i))) i++;
        int c0 = i;
        while (i < len && !isSpace(line.charAt(i))) i++;
        int c1 = i;

        // Format 1: "addr type name" (address may be with or without 0x).
        if (isHexToken(line, a0, a1) && c1 > c0) {
            return new String[]{line.substring(c0, c1), line.substring(a0, a1)};
        }
        // Format 2: "name addr" (with or without 0x).
        if (isHexToken(line, b0, b1)) {
            return new String[]{line.substring(a0, a1), line.substring(b0, b1)};
        }
        return null;
    }

    private static boolean isHexToken(String s, int from, int to) {
        if (to - from < 8) return false;
        int i = from;
        if (i + 1 < to && s.charAt(i) == '0'
                && (s.charAt(i + 1) == 'x' || s.charAt(i + 1) == 'X')) {
            i += 2;
        }
        if (i >= to) return false;
        for (; i < to; i++) {
            char c = s.charAt(i);
            boolean ok = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F');
            if (!ok) return false;
        }
        return true;
    }

    private static boolean isSpace(char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    }

    private static int firstWhitespace(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (isSpace(s.charAt(i))) return i;
        }
        return -1;
    }

    private static List<String> readUndefSymbols(byte[] ko) throws IOException {
        if (ko.length < 64 || ko[0] != 0x7f || ko[1] != 'E'
                || ko[2] != 'L' || ko[3] != 'F') {
            throw new IOException("not an ELF file");
        }
        if (ko[4] != 2) throw new IOException("expected ELF64 (class=2)");
        if (ko[5] != 1) throw new IOException("expected little-endian ELF");

        ByteBuffer bb = ByteBuffer.wrap(ko).order(ByteOrder.LITTLE_ENDIAN);
        long eShoff = bb.getLong(0x28);
        int eShentsize = bb.getShort(0x3A) & 0xffff;
        int eShnum = bb.getShort(0x3C) & 0xffff;
        if (eShoff <= 0 || eShentsize < 64 || eShnum <= 0
                || eShoff + (long) eShnum * eShentsize > ko.length) {
            throw new IOException("invalid ELF section header table");
        }

        int symtabIdx = -1;
        int[] symType = new int[eShnum];
        long[] symOff = new long[eShnum];
        long[] symSize = new long[eShnum];
        int[] symLink = new int[eShnum];
        long[] symEnt = new long[eShnum];
        for (int i = 0; i < eShnum; i++) {
            long off = eShoff + (long) i * eShentsize;
            if (off < 0 || off + 64 > ko.length) break;
            int o = (int) off;
            symType[i] = bb.getInt(o + 4);
            symOff[i] = bb.getLong(o + 24);
            symSize[i] = bb.getLong(o + 32);
            symLink[i] = bb.getInt(o + 40);
            symEnt[i] = bb.getLong(o + 56);
            if (symType[i] == 2 /* SHT_SYMTAB */) symtabIdx = i;
        }
        if (symtabIdx < 0) throw new IOException("no SHT_SYMTAB section in kernelsu.ko");
        int strtabIdx = symLink[symtabIdx];
        if (strtabIdx < 0 || strtabIdx >= eShnum)
            throw new IOException("invalid symtab string-table link");

        long symOffL = symOff[symtabIdx];
        long symSizeL = symSize[symtabIdx];
        long symEntL = symEnt[symtabIdx];
        long strOffL = symOff[strtabIdx];
        long strSizeL = symSize[strtabIdx];
        if (symEntL < 24 || symOffL < 0 || strOffL < 0
                || symOffL + symSizeL > ko.length
                || strOffL + strSizeL > ko.length) {
            throw new IOException("symtab/strtab outside kernelsu.ko bounds");
        }
        int symOffI = (int) symOffL;
        int symSizeI = (int) symSizeL;
        int symEntI = (int) symEntL;
        int strOffI = (int) strOffL;
        int strSizeI = (int) strSizeL;

        LinkedHashSet<String> out = new LinkedHashSet<>();
        int count = symSizeI / symEntI;
        for (int i = 1; i < count; i++) {
            int o = symOffI + i * symEntI;
            if (o < 0 || o + 24 > ko.length) break;
            int stName = bb.getInt(o);
            int stShndx = bb.getShort(o + 6) & 0xffff;
            if (stShndx != 0 || stName == 0) continue;
            String name = cstr(ko, strOffI, strSizeI, stName);
            if (name != null && !name.isEmpty()) out.add(name);
        }
        return new ArrayList<>(out);
    }

    private static String cstr(byte[] b, int base, int max, int off) {
        if (off < 0 || off >= max) return null;
        int start = base + off;
        int limit = base + max;
        int end = start;
        while (end < limit && b[end] != 0) end++;
        if (end <= start) return null;
        return new String(b, start, end - start, StandardCharsets.UTF_8);
    }
}
