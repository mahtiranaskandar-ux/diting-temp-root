package com.hawks.cve99490;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Runtime discovery of installed KernelSU-family managers.
 *
 * <p>Nothing about managers is bundled in the APK.  The scanner enumerates
 * installed packages (PackageManager plus, when available, the all-package
 * list returned by {@code pm list packages -f} through Shizuku), looks for
 * an aarch64 ELF containing a KernelSU userspace CLI and its embedded
 * {@code <kmi>_kernelsu.ko} resource names, and reports whether the payload
 * can extract a module for the running kernel.
 */
final class ManagerScanner {

    interface Log {
        void line(String line);
    }

    static final class ShellPackage {
        final String packageName;
        final String apkPath;

        ShellPackage(String packageName, String apkPath) {
            this.packageName = packageName;
            this.apkPath = apkPath;
        }
    }

    static final class Candidate {
        final String packageName;
        final String label;
        final String version;
        final String apkPath;
        final String nativePath;
        final String libEntry;
        final List<String> kmis;
        final boolean lateLoad;
        final boolean allowShell;
        final boolean extractBinary;
        final boolean systemApp;
        final boolean supportsDeviceKmi;
        final boolean suitable;
        final long libSize;
        final String reason;

        Candidate(String packageName, String label, String version,
                String apkPath, String nativePath, String libEntry,
                List<String> kmis, boolean lateLoad, boolean allowShell,
                boolean extractBinary, boolean systemApp, long libSize,
                boolean supportsDeviceKmi, boolean suitable, String reason) {
            this.packageName = packageName;
            this.label = label;
            this.version = version;
            this.apkPath = apkPath;
            this.nativePath = nativePath;
            this.libEntry = libEntry;
            this.kmis = Collections.unmodifiableList(new ArrayList<>(kmis));
            this.lateLoad = lateLoad;
            this.allowShell = allowShell;
            this.extractBinary = extractBinary;
            this.systemApp = systemApp;
            this.libSize = libSize;
            this.supportsDeviceKmi = supportsDeviceKmi;
            this.suitable = suitable;
            this.reason = reason;
        }

        byte[] loadPayload() throws IOException {
            if (nativePath != null) {
                return readFile(new File(nativePath));
            }
            if (apkPath != null && libEntry != null) {
                return readZipEntry(apkPath, libEntry);
            }
            throw new IOException("no readable payload for " + packageName);
        }
    }

    static final class ScanResult {
        final List<MainController.ManagerOption> options;
        final Map<String, Candidate> candidates;
        final String release;
        final String deviceKmi;
        final int scannedPackages;
        final int userPackages;

        ScanResult(List<MainController.ManagerOption> options,
                Map<String, Candidate> candidates, String release,
                String deviceKmi, int scannedPackages, int userPackages) {
            this.options = options;
            this.candidates = candidates;
            this.release = release;
            this.deviceKmi = deviceKmi;
            this.scannedPackages = scannedPackages;
            this.userPackages = userPackages;
        }
    }

    private static final class PackageRef {
        String packageName;
        String label;
        String version;
        String apkPath;
        String[] apkPaths;
        String nativeLibraryDir;
        boolean systemApp;
    }

    private static final class PayloadInfo {
        List<String> kmis;
        boolean lateLoad;
        boolean allowShell;
        boolean extractBinary;
        long size;
        int score;
    }

    private static final String[] KNOWN_PACKAGES = {
            "me.weishu.kernelsu",
            "me.weishu.kernelsu.pr",
            "com.rifsxd.ksunext",
            "com.resukisu.resukisu",
            "org.bakasu.bakasu",
            "me.yuki.fina",
            "com.sukisu.nova",
            "com.sukisu.ultra",
            "com.kowx712.supermanager",
            "com.derq31.kernelsu",
            "com.king.kernelsu",
            "com.ryu.kernelsu",
    };

    private static final Map<String, Integer> PRIORITY = new HashMap<>();
    static {
        String[] order = {
                "me.weishu.kernelsu",
                "me.weishu.kernelsu.pr",
                "com.rifsxd.ksunext",
                "com.resukisu.resukisu",
                "org.bakasu.bakasu",
                "me.yuki.fina",
                "com.sukisu.nova",
                "com.sukisu.ultra",
                "com.kowx712.supermanager",
                "com.derq31.kernelsu",
                "com.king.kernelsu",
                "com.ryu.kernelsu",
        };
        for (int i = 0; i < order.length; i++) PRIORITY.put(order[i], i);
    }

    private static final Set<String> KNOWN_SET =
            new HashSet<>(Arrays.asList(KNOWN_PACKAGES));

    private static final Map<String, String[]> LEGACY_NAMES = new HashMap<>();
    static {
        LEGACY_NAMES.put("me.weishu.kernelsu",
                new String[]{"KernelSU", "kernelsu"});
        LEGACY_NAMES.put("me.weishu.kernelsu.pr",
                new String[]{"KernelSU", "kernelsu"});
        LEGACY_NAMES.put("com.rifsxd.ksunext",
                new String[]{"kernelsu-next", "KernelSU-Next", "KernelSU Next"});
        LEGACY_NAMES.put("com.resukisu.resukisu",
                new String[]{"BakaSU", "ReSukiSU", "SukiSU"});
        LEGACY_NAMES.put("me.yuki.fina",
                new String[]{"FinaSU", "Fina"});
        LEGACY_NAMES.put("com.sukisu.nova",
                new String[]{"Nova", "NovaSU"});
        LEGACY_NAMES.put("com.sukisu.ultra",
                new String[]{"Ultra", "SukiSU-Ultra"});
    }

    private static final long MIN_LIB_BYTES = 64L * 1024L;
    private static final long MAX_LIB_BYTES = 32L * 1024L * 1024L;
    private static final Pattern KMI_TOKEN =
            Pattern.compile("android\\d+-\\d+\\.\\d+");

    private ManagerScanner() {
    }

    /** Read the running kernel release without requiring shell privileges. */
    static String kernelRelease() {
        try {
            String os = System.getProperty("os.version");
            if (os != null && !os.trim().isEmpty()) return os.trim();
        } catch (Throwable ignored) {
        }
        try (InputStream in = new FileInputStream("/proc/sys/kernel/osrelease")) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[256];
            int n = in.read(buf);
            if (n > 0) {
                out.write(buf, 0, n);
                String s = new String(out.toByteArray(), StandardCharsets.UTF_8).trim();
                if (!s.isEmpty()) return s;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    /** Parse `pm list packages -f` output (`package:<apk>=<pkg>`). */
    static List<ShellPackage> parsePackageList(String output) {
        List<ShellPackage> out = new ArrayList<>();
        if (output == null || output.isEmpty()) return out;
        for (String raw : output.split("\n")) {
            String line = raw.trim();
            if (!line.startsWith("package:")) continue;
            int eq = line.lastIndexOf('=');
            if (eq <= 8 || eq + 1 >= line.length()) continue;
            String path = line.substring(8, eq).trim();
            String pkg = line.substring(eq + 1).trim();
            if (!validPkgName(pkg) || path.isEmpty()) continue;
            out.add(new ShellPackage(pkg, path));
        }
        return out;
    }

    static ScanResult scan(Context context, List<ShellPackage> shellPackages,
            String releaseOverride, Log log) {
        String release = releaseOverride;
        if (release == null || release.trim().isEmpty()) release = kernelRelease();
        String deviceKmi = Ko_symsBuilder.kmiFromRelease(release);

        PackageManager pm = context.getPackageManager();
        Map<String, PackageRef> refs = new LinkedHashMap<>();
        String self = context.getPackageName();

        // Probe the known manager packages directly first.  This also works
        // when an OEM app-list gate filters getInstalledPackages().
        for (String pkg : KNOWN_PACKAGES) {
            try {
                PackageInfo pi = pm.getPackageInfo(pkg, 0);
                addPackageRef(refs, pi, pm, self);
            } catch (Throwable ignored) {
            }
        }

        try {
            List<PackageInfo> installed = pm.getInstalledPackages(0);
            for (PackageInfo pi : installed) addPackageRef(refs, pi, pm, self);
        } catch (Throwable t) {
            if (log != null) log.line("[scan] PackageManager enumeration failed: " + t);
        }

        if (shellPackages != null) {
            for (ShellPackage sp : shellPackages) {
                if (self.equals(sp.packageName)) continue;
                if (refs.containsKey(sp.packageName)) continue;
                PackageRef ref = refForShellPackage(sp, pm);
                if (ref != null) refs.put(ref.packageName, ref);
            }
        }

        List<Candidate> found = new ArrayList<>();
        int scanned = 0;
        int userCount = 0;
        for (PackageRef ref : refs.values()) {
            boolean known = KNOWN_SET.contains(ref.packageName);
            if (!known && ref.systemApp) continue;
            // An unknown manager is installed as a user app.  Known packages
            // are scanned even if they are system apps.
            scanned++;
            if (!ref.systemApp) userCount++;
            Candidate c = scanPackage(ref, deviceKmi);
            if (c != null) {
                found.add(c);
                if (log != null) {
                    log.line("[scan] " + c.label + " pkg=" + c.packageName
                            + (c.version.isEmpty() ? "" : " ver=" + c.version)
                            + " size=" + c.libSize
                            + " extract=" + c.extractBinary
                            + " late-load=" + c.lateLoad
                            + " kmis=" + c.kmis.size()
                            + (c.suitable ? " [ready]" : " [" + c.reason + "]"));
                }
            } else if (known) {
                List<String> none = Collections.emptyList();
                String reason = "no compatible libksud.so found"
                        + (deviceKmi == null ? "" : " for " + deviceKmi);
                Candidate placeholder = new Candidate(ref.packageName, ref.label,
                        ref.version, ref.apkPath, null, null, none,
                        false, false, false, ref.systemApp, 0,
                        false, false, reason);
                found.add(placeholder);
                if (log != null) {
                    log.line("[scan] " + ref.label + " pkg=" + ref.packageName
                            + " installed but " + reason);
                }
            }
        }

        Collections.sort(found, new Comparator<Candidate>() {
            @Override
            public int compare(Candidate a, Candidate b) {
                if (a.suitable != b.suitable) return a.suitable ? -1 : 1;
                int pa = priority(a.packageName);
                int pb = priority(b.packageName);
                if (pa != pb) return pa - pb;
                int byLabel = a.label.compareToIgnoreCase(b.label);
                if (byLabel != 0) return byLabel;
                return a.packageName.compareTo(b.packageName);
            }
        });

        List<MainController.ManagerOption> options = new ArrayList<>();
        Map<String, Candidate> map = new LinkedHashMap<>();
        for (Candidate c : found) {
            String status = c.suitable
                    ? "ready (" + deviceKmi + ")"
                    : "unavailable: " + c.reason;
            String label = c.label
                    + (c.version.isEmpty() ? "" : " " + c.version)
                    + " — " + status;
            MainController.ManagerOption option = new MainController.ManagerOption(
                    c.packageName, c.label, c.packageName, c.version,
                    true, c.suitable, status, c.reason,
                    deviceKmi == null ? "" : deviceKmi, c.lateLoad, label);
            options.add(option);
            map.put(c.packageName, c);
        }
        if (log != null) {
            int ready = 0;
            for (Candidate c : found) if (c.suitable) ready++;
            log.line("[scan] packages=" + refs.size()
                    + " scanned=" + scanned
                    + " userApps=" + userCount
                    + " found=" + options.size()
                    + " ready=" + ready
                    + " kmi=" + (deviceKmi == null ? "unknown" : deviceKmi));
        }
        return new ScanResult(options, map, release, deviceKmi, scanned, userCount);
    }

    /** Whether a saved prefs value (package or legacy manifest name) matches. */
    static boolean matchesSaved(MainController.ManagerOption option, String saved) {
        if (option == null || saved == null) return false;
        String s = saved.trim();
        if (s.isEmpty()) return false;
        if (s.equals(option.packageName) || s.equalsIgnoreCase(option.name)
                || s.equalsIgnoreCase(option.displayName)) return true;
        String[] aliases = LEGACY_NAMES.get(option.packageName);
        if (aliases != null) {
            for (String alias : aliases) {
                if (s.equalsIgnoreCase(alias)) return true;
            }
        }
        String norm = normalizeName(s);
        if (norm.isEmpty()) return false;
        return norm.equals(normalizeName(option.name))
                || norm.equals(normalizeName(option.displayName))
                || norm.equals(normalizeName(option.packageName));
    }

    private static String normalizeName(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isLetterOrDigit(c)) {
                sb.append(Character.toLowerCase(c));
            }
        }
        return sb.toString();
    }

    private static int priority(String pkg) {
        Integer p = PRIORITY.get(pkg);
        return p == null ? 1000 : p;
    }

    private static void addPackageRef(Map<String, PackageRef> refs,
            PackageInfo pi, PackageManager pm, String self) {
        if (pi == null || pi.packageName == null || self.equals(pi.packageName))
            return;
        if (refs.containsKey(pi.packageName)) return;
        ApplicationInfo ai = pi.applicationInfo;
        if (ai == null) return;
        PackageRef ref = new PackageRef();
        ref.packageName = pi.packageName;
        ref.label = safeLabel(ai, pm, pi.packageName);
        ref.version = pi.versionName == null ? "" : pi.versionName.trim();
        ref.apkPath = ai.sourceDir;
        List<String> apks = new ArrayList<>();
        if (ai.sourceDir != null) apks.add(ai.sourceDir);
        if (ai.splitSourceDirs != null) {
            for (String s : ai.splitSourceDirs) if (s != null) apks.add(s);
        }
        ref.apkPaths = apks.toArray(new String[0]);
        ref.nativeLibraryDir = ai.nativeLibraryDir;
        ref.systemApp = (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
        if (ref.nativeLibraryDir == null && ref.apkPath != null) {
            File dir = new File(ref.apkPath).getParentFile();
            if (dir != null) {
                File lib = new File(dir, "lib/arm64");
                if (lib.isDirectory()) ref.nativeLibraryDir = lib.getAbsolutePath();
            }
        }
        refs.put(ref.packageName, ref);
    }

    private static PackageRef refForShellPackage(ShellPackage sp, PackageManager pm) {
        PackageRef ref = new PackageRef();
        ref.packageName = sp.packageName;
        ref.label = sp.packageName;
        ref.version = "";
        ref.apkPath = sp.apkPath;
        ref.apkPaths = new String[]{sp.apkPath};
        ref.nativeLibraryDir = null;
        ref.systemApp = !sp.apkPath.startsWith("/data/app/");

        try {
            PackageInfo pi = pm.getPackageArchiveInfo(sp.apkPath, 0);
            if (pi != null && pi.applicationInfo != null) {
                ApplicationInfo ai = pi.applicationInfo;
                ai.sourceDir = sp.apkPath;
                ai.publicSourceDir = sp.apkPath;
                ref.label = safeLabel(ai, pm, sp.packageName);
                if (pi.versionName != null && !pi.versionName.trim().isEmpty())
                    ref.version = pi.versionName.trim();
                if (pi.applicationInfo.splitSourceDirs != null) {
                    List<String> apks = new ArrayList<>();
                    apks.add(sp.apkPath);
                    for (String s : pi.applicationInfo.splitSourceDirs) {
                        if (s != null) apks.add(s);
                    }
                    ref.apkPaths = apks.toArray(new String[0]);
                }
                if (pi.applicationInfo.nativeLibraryDir != null)
                    ref.nativeLibraryDir = pi.applicationInfo.nativeLibraryDir;
            }
        } catch (Throwable ignored) {
        }
        if (ref.nativeLibraryDir == null) {
            File dir = new File(sp.apkPath).getParentFile();
            if (dir != null) {
                File lib = new File(dir, "lib/arm64");
                if (lib.isDirectory()) ref.nativeLibraryDir = lib.getAbsolutePath();
            }
        }
        return ref;
    }

    private static String safeLabel(ApplicationInfo ai, PackageManager pm, String fallback) {
        try {
            String s = ai.loadLabel(pm).toString().trim();
            return s.isEmpty() ? fallback : s;
        } catch (Throwable t) {
            return fallback;
        }
    }

    private static Candidate scanPackage(PackageRef ref, String deviceKmi) {
        Candidate best = null;
        PayloadInfo bestInfo = null;

        // 1) Installed native-library directory, if present and readable.
        boolean nativeHadLibs = false;
        boolean nativeReadFailed = false;
        if (ref.nativeLibraryDir != null) {
            File dir = new File(ref.nativeLibraryDir);
            File[] files = dir.isDirectory() ? dir.listFiles() : null;
            if (files != null) {
                Arrays.sort(files, new Comparator<File>() {
                    @Override
                    public int compare(File a, File b) {
                        return a.getName().compareTo(b.getName());
                    }
                });
                for (File f : files) {
                    if (f == null || !f.isFile()) continue;
                    String fname = f.getName();
                    if (!fname.endsWith(".so")) continue;
                    long len = f.length();
                    if (len < MIN_LIB_BYTES || len > MAX_LIB_BYTES) continue;
                    nativeHadLibs = true;
                    byte[] data;
                    try {
                        data = readFile(f);
                    } catch (Throwable t) {
                        nativeReadFailed = true;
                        continue;
                    }
                    PayloadInfo info = inspectPayload(data);
                    if (info == null) continue;
                    Candidate c = buildCandidate(ref, info, f.getAbsolutePath(),
                            null, null, deviceKmi);
                    if (better(c, info, best, bestInfo)) {
                        best = c;
                        bestInfo = info;
                    }
                    if (c.supportsDeviceKmi && c.extractBinary) break;
                }
            }
        }

        // 2) APK payload members (covers extractNativeLibs=false and split
        // APKs).  Skip this duplicate pass when the installed native-library
        // directory was readable and populated (same libs, already scanned).
        // Scan all arm64 members; manager forks may randomise names.
        if ((best == null || !best.suitable)
                && (!nativeHadLibs || nativeReadFailed)) {
            List<String> apks = ref.apkPaths != null && ref.apkPaths.length > 0
                    ? Arrays.asList(ref.apkPaths)
                    : (ref.apkPath == null
                            ? Collections.<String>emptyList()
                            : Collections.singletonList(ref.apkPath));
            for (String apk : apks) {
                if (apk == null) continue;
                try (ZipFile zf = new ZipFile(apk)) {
                    java.util.Enumeration<? extends ZipEntry> en = zf.entries();
                    while (en.hasMoreElements()) {
                        ZipEntry e = en.nextElement();
                        if (e == null || e.isDirectory()) continue;
                        String name = e.getName();
                        if (name == null) continue;
                        if (!name.startsWith("lib/arm64-v8a/")
                                && !name.startsWith("lib/arm64/")) continue;
                        if (!name.endsWith(".so")) continue;
                        long size = e.getSize();
                        if (size < MIN_LIB_BYTES || size > MAX_LIB_BYTES) continue;
                        byte[] data;
                        try (InputStream in = zf.getInputStream(e)) {
                            data = readAll(in);
                        } catch (Throwable t) {
                            continue;
                        }
                        PayloadInfo info = inspectPayload(data);
                        if (info == null) continue;
                        Candidate c = buildCandidate(ref, info, null, apk, name, deviceKmi);
                        if (better(c, info, best, bestInfo)) {
                            best = c;
                            bestInfo = info;
                        }
                        if (c.supportsDeviceKmi && c.extractBinary) break;
                    }
                } catch (Throwable ignored) {
                }
                if (best != null && best.suitable) break;
            }
        }
        return best;
    }

    private static boolean better(Candidate c, PayloadInfo info,
            Candidate best, PayloadInfo bestInfo) {
        if (best == null) return true;
        if (c.suitable != best.suitable) return c.suitable;
        if (c.supportsDeviceKmi != best.supportsDeviceKmi)
            return c.supportsDeviceKmi;
        return info.score > bestInfo.score;
    }

    private static Candidate buildCandidate(PackageRef ref, PayloadInfo info,
            String nativePath, String apkPath, String entry, String deviceKmi) {
        boolean supports = deviceKmi != null && info.kmis.contains(deviceKmi);
        boolean suitable = supports && info.extractBinary;
        String reason;
        if (!supports) {
            reason = "does not support " + (deviceKmi == null ? "this KMI" : deviceKmi)
                    + " (has " + (info.kmis.isEmpty() ? "none" : join(info.kmis, ",")) + ")";
        } else if (!info.extractBinary) {
            reason = "no debug extract-binary support in libksud.so";
        } else if (!info.lateLoad) {
            reason = "ready for finit_module only (no late-load token)";
        } else {
            reason = "ready";
        }
        return new Candidate(ref.packageName, ref.label, ref.version,
                apkPath != null ? apkPath : ref.apkPath,
                nativePath, entry, info.kmis, info.lateLoad, info.allowShell,
                info.extractBinary, ref.systemApp, info.size, supports,
                suitable, reason);
    }

    private static PayloadInfo inspectPayload(byte[] data) {
        if (data == null || data.length < 64) return null;
        // ELF64, little endian, AArch64, ET_DYN or ET_EXEC.
        if ((data[0] & 0xff) != 0x7f || data[1] != 'E' || data[2] != 'L'
                || data[3] != 'F') return null;
        if (data[4] != 2 || data[5] != 1) return null;
        int type = (data[16] & 0xff) | ((data[17] & 0xff) << 8);
        if (type != 2 && type != 3) return null;
        int machine = (data[18] & 0xff) | ((data[19] & 0xff) << 8);
        if (machine != 0xb7) return null;

        // Search raw ASCII bytes instead of materialising a huge String: some
        // unrelated app libraries can be tens of megabytes.
        String suffix = "_kernelsu.ko";
        if (indexOf(data, suffix, 0) < 0 || indexOf(data, "extract-binary", 0) < 0)
            return null;
        LinkedHashSet<String> kmis = new LinkedHashSet<>();
        int search = 0;
        while (true) {
            int at = indexOf(data, suffix, search);
            if (at < 0) break;
            int start = lastIndexOf(data, "android", at);
            if (start >= 0 && at - start <= 32) {
                String token = new String(data, start, at - start,
                        StandardCharsets.US_ASCII);
                if (KMI_TOKEN.matcher(token).matches()) kmis.add(token);
            }
            search = at + suffix.length();
        }
        if (kmis.isEmpty()) return null;
        List<String> sorted = new ArrayList<>(kmis);
        Collections.sort(sorted);

        PayloadInfo info = new PayloadInfo();
        info.kmis = Collections.unmodifiableList(sorted);
        info.lateLoad = indexOf(data, "late-load", 0) >= 0;
        info.allowShell = indexOf(data, "--allow-shell", 0) >= 0
                || indexOf(data, "allow-shell", 0) >= 0;
        info.extractBinary = indexOf(data, "debug", 0) >= 0
                && indexOf(data, "extract-binary", 0) >= 0;
        info.size = data.length;
        info.score = (info.extractBinary ? 100 : 0)
                + (info.lateLoad ? 20 : 0)
                + (info.allowShell ? 10 : 0)
                + Math.min(30, info.kmis.size());
        return info;
    }

    private static int indexOf(byte[] data, String ascii, int from) {
        byte[] p = ascii.getBytes(StandardCharsets.US_ASCII);
        int last = data.length - p.length;
        byte first = p[0];
        for (int i = Math.max(0, from); i <= last; i++) {
            if (data[i] != first) continue;
            int j = 1;
            while (j < p.length && data[i + j] == p[j]) j++;
            if (j == p.length) return i;
        }
        return -1;
    }

    private static int lastIndexOf(byte[] data, String ascii, int endExclusive) {
        byte[] p = ascii.getBytes(StandardCharsets.US_ASCII);
        int last = Math.min(data.length, endExclusive) - p.length;
        byte first = p[0];
        for (int i = last; i >= 0; i--) {
            if (data[i] != first) continue;
            int j = 1;
            while (j < p.length && data[i + j] == p[j]) j++;
            if (j == p.length) return i;
        }
        return -1;
    }

    private static byte[] readFile(File f) throws IOException {
        try (InputStream in = new FileInputStream(f)) {
            return readAll(in);
        }
    }

    private static byte[] readZipEntry(String apk, String entry) throws IOException {
        try (ZipFile zf = new ZipFile(apk)) {
            ZipEntry e = zf.getEntry(entry);
            if (e == null || e.isDirectory()) {
                throw new IOException("missing entry " + entry + " in " + apk);
            }
            try (InputStream in = zf.getInputStream(e)) {
                return readAll(in);
            }
        }
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        int n;
        while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    private static String join(List<String> items, String sep) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(sep);
            sb.append(items.get(i));
        }
        return sb.toString();
    }

    private static boolean validPkgName(String s) {
        return s != null && s.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+");
    }
}
