/*
 * zc 本地验证夹具：把绝对路径 /flag、/flag.txt（以及 stat/access）重定向到 ZC_FAKE_FLAG。
 *
 * 目标：本地验证 exploit 时不需要真的存在 /flag，也不需要模型改二进制或自己造 /flag。
 * 约束：挑战常自带老 libc/ld（例如 libc-2.31.so），所以本 stub 只能依赖
 *       GLIBC_2.2.5 / GLIBC_2.4 级别的符号，不能用 dlsym（dlsym 在 glibc 2.34
 *       之前位于 libdl，混用新/旧 libc 会因符号版本不匹配而起不来）：
 *       - fopen/fopen64 -> 调用 libc 导出的 _IO_fopen（全版本都有，避开 dlsym）
 *       - open/open64/openat/stat/access 族 -> 直接走 x86_64 原始 syscall
 *
 * 只拦截 /flag 与 /flag.txt 两个绝对路径；其余路径原样透传。
 * 编译：gcc -shared -fPIC -O2 -fno-builtin -fno-stack-protector -o fakeflag.so fakeflag.c
 */
#define _GNU_SOURCE
#include <stdarg.h>

typedef struct _IO_FILE FILE;
typedef unsigned int mode_t;

extern FILE *_IO_fopen(const char *, const char *);
/* glibc 不导出内部 freopen 别名（2.31 / 2.43 都没有），也不能用 .symver 调回真实
 * freopen（预加载里会解析回自身递归）。改为：syscall 打开目标文件，dup2 到
 * 原流底层 fd，再 fseek/clearerr 重置流——保留 FILE* 身份，stdin 全局仍有效。 */
extern int fileno(FILE *);
extern int fseek(FILE *, long, int);
extern void clearerr(FILE *);
extern int fflush(FILE *);
extern int fclose(FILE *);
extern int *__errno_location(void);
extern char **environ;

/* x86_64 glibc struct stat（ABI 与 2.31+ 一致；不引 <sys/stat.h> 以免带出多余依赖） */
struct stat_compat {
    unsigned long st_dev;
    unsigned long st_ino;
    unsigned long st_nlink;
    unsigned int st_mode;
    unsigned int st_uid;
    unsigned int st_gid;
    int __pad0;
    unsigned long st_rdev;
    long st_size;
    long st_blksize;
    long st_blocks;
    unsigned long st_atime;
    unsigned long st_atime_nsec;
    unsigned long st_mtime;
    unsigned long st_mtime_nsec;
    unsigned long st_ctime;
    unsigned long st_ctime_nsec;
    long __unused[3];
};

#define AT_FDCWD (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define SYS_openat    257
#define SYS_close       3
#define SYS_dup2       33
#define SYS_fstat       5
#define SYS_newfstatat 262
#define SYS_faccessat 269
#define SYS_statx     332

static long sys3(long nr, long a1, long a2, long a3) {
    long ret;
    register long rax __asm__("rax") = nr;
    register long rdi __asm__("rdi") = a1;
    register long rsi __asm__("rsi") = a2;
    register long rdx __asm__("rdx") = a3;
    __asm__ volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi), "r"(rdx)
                     : "rcx", "r11", "memory");
    ret = rax;
    return ret;
}

static long sys4(long nr, long a1, long a2, long a3, long a4) {
    long ret;
    register long rax __asm__("rax") = nr;
    register long rdi __asm__("rdi") = a1;
    register long rsi __asm__("rsi") = a2;
    register long rdx __asm__("rdx") = a3;
    register long r10 __asm__("r10") = a4;
    __asm__ volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi), "r"(rdx), "r"(r10)
                     : "rcx", "r11", "memory");
    ret = rax;
    return ret;
}

static long sys5(long nr, long a1, long a2, long a3, long a4, long a5) {
    long ret;
    register long rax __asm__("rax") = nr;
    register long rdi __asm__("rdi") = a1;
    register long rsi __asm__("rsi") = a2;
    register long rdx __asm__("rdx") = a3;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    __asm__ volatile("syscall" : "+r"(rax)
                     : "r"(rdi), "r"(rsi), "r"(rdx), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory");
    ret = rax;
    return ret;
}

/* 负数返回值（-errno）转成 -1 + errno */
static long finish(long ret) {
    if (ret < 0 && ret >= -4095) {
        *__errno_location() = (int)(-ret);
        return -1;
    }
    return ret;
}

static int eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static const char *tgt(void) {
    const char *k = "ZC_FAKE_FLAG=";
    for (char **e = environ; e && *e; ++e) {
        const char *p = *e, *q = k;
        while (*q && *p == *q) { p++; q++; }
        if (!*q) return p;
    }
    return "./flag";
}

static const char *redir(const char *p) {
    if (p && (eq(p, "/flag") || eq(p, "/flag.txt"))) return tgt();
    return p;
}

FILE *fopen(const char *p, const char *m) { return _IO_fopen(redir(p), m); }
FILE *fopen64(const char *p, const char *m) { return _IO_fopen(redir(p), m); }
static int mode_to_flags(const char *m) {
    int f = 0;
    if (!m) return -1;
    if (*m == 'r') f = 0;
    else if (*m == 'w') f = 0100 | 01000;          /* O_CREAT|O_TRUNC */
    else if (*m == 'a') f = 0100 | 02000;          /* O_CREAT|O_APPEND */
    else return -1;
    for (const char *q = m + 1; *q; ++q) {
        if (*q == '+') f |= 2;                     /* O_RDWR */
        else if (*q == 'x') f |= 0200;             /* O_EXCL */
        else if (*q == 'e') f |= 02000000;         /* O_CLOEXEC */
    }
    return f;
}

static FILE *do_freopen(const char *p, const char *m, FILE *s) {
    if (!s) { *__errno_location() = 22; return (FILE *)0; }
    if (!p) { fclose(s); return (FILE *)0; }
    int fl = mode_to_flags(m);
    if (fl < 0) { *__errno_location() = 22; return (FILE *)0; }
    int fd = (int)finish(sys4(SYS_openat, AT_FDCWD, (long)redir(p), fl, 0666));
    if (fd < 0) return (FILE *)0;
    int old = fileno(s);
    if (old < 0) {
        sys4(SYS_close, fd, 0, 0, 0);
        *__errno_location() = 9;
        return (FILE *)0;
    }
    if (old != fd) {
        fflush(s);
        sys4(SYS_close, old, 0, 0, 0);
        if (finish(sys4(SYS_dup2, fd, old, 0, 0)) < 0) {
            int e = *__errno_location();
            sys4(SYS_close, fd, 0, 0, 0);
            *__errno_location() = e;
            return (FILE *)0;
        }
        sys4(SYS_close, fd, 0, 0, 0);
    }
    clearerr(s);
    fseek(s, 0, 0);
    return s;
}
FILE *freopen(const char *p, const char *m, FILE *s) { return do_freopen(p, m, s); }
FILE *freopen64(const char *p, const char *m, FILE *s) { return do_freopen(p, m, s); }

int open(const char *p, int f, ...) {
    mode_t mode = 0;
    if (f & 0100) { va_list ap; va_start(ap, f); mode = va_arg(ap, int); va_end(ap); }
    return (int)finish(sys4(SYS_openat, AT_FDCWD, (long)redir(p), f, (long)mode));
}
int open64(const char *p, int f, ...) {
    mode_t mode = 0;
    if (f & 0100) { va_list ap; va_start(ap, f); mode = va_arg(ap, int); va_end(ap); }
    return (int)finish(sys4(SYS_openat, AT_FDCWD, (long)redir(p), f, (long)mode));
}
int openat(int d, const char *p, int f, ...) {
    mode_t mode = 0;
    if (f & 0100) { va_list ap; va_start(ap, f); mode = va_arg(ap, int); va_end(ap); }
    return (int)finish(sys4(SYS_openat, d, (long)redir(p), f, (long)mode));
}
int openat64(int d, const char *p, int f, ...) {
    mode_t mode = 0;
    if (f & 0100) { va_list ap; va_start(ap, f); mode = va_arg(ap, int); va_end(ap); }
    return (int)finish(sys4(SYS_openat, d, (long)redir(p), f, (long)mode));
}

/* _FORTIFY_SOURCE 在 -O2 下默认开启：open(path, flags) 会被替换成 __open_2
 * （openat 对应 __openat_2；64 位变体带 64 后缀）。不转发这些名字的话，
 * 编译过的题目 open("/flag", ...) 会绕过 stub 得到 ENOENT（假阴性）。 */
int __open_2(const char *p, int f) {
    return (int)finish(sys4(SYS_openat, AT_FDCWD, (long)redir(p), f, 0));
}
int __open64_2(const char *p, int f) { return __open_2(p, f); }
int __openat_2(int d, const char *p, int f) {
    return (int)finish(sys4(SYS_openat, d, (long)redir(p), f, 0));
}
int __openat64_2(int d, const char *p, int f) { return __openat_2(d, p, f); }

int access(const char *p, int mode) {
    return (int)finish(sys4(SYS_faccessat, AT_FDCWD, (long)redir(p), mode, 0));
}
int faccessat(int d, const char *p, int mode, int flags) {
    return (int)finish(sys4(SYS_faccessat, d, (long)redir(p), mode, flags));
}

int stat(const char *p, struct stat_compat *st) {
    return (int)finish(sys4(SYS_newfstatat, AT_FDCWD, (long)redir(p), (long)st, 0));
}
int lstat(const char *p, struct stat_compat *st) {
    return (int)finish(sys4(SYS_newfstatat, AT_FDCWD, (long)redir(p), (long)st,
                           AT_SYMLINK_NOFOLLOW));
}
int fstatat(int d, const char *p, struct stat_compat *st, int flags) {
    return (int)finish(sys4(SYS_newfstatat, d, (long)redir(p), (long)st, flags));
}
int fstat(int fd, struct stat_compat *st) {
    return (int)finish(sys4(SYS_fstat, fd, (long)st, 0, 0));
}
/* glibc 2.33+ 直接导出 stat64/lstat64/fstatat64/fstat64（带 _FILE_OFFSET_BITS=64 的
 * Python/dash/coreutils 引用的是这些名字）；旧程序用 __xstat 系列。全部覆盖。 */
int stat64(const char *p, struct stat_compat *st) { return stat(p, st); }
int lstat64(const char *p, struct stat_compat *st) { return lstat(p, st); }
int fstatat64(int d, const char *p, struct stat_compat *st, int flags) {
    return fstatat(d, p, st, flags);
}
int fstat64(int fd, struct stat_compat *st) { return fstat(fd, st); }
int __fxstat(int ver, int fd, struct stat_compat *st) { (void)ver; return fstat(fd, st); }
int __fxstat64(int ver, int fd, struct stat_compat *st) { (void)ver; return fstat(fd, st); }
int statx(int d, const char *p, int flags, unsigned int mask, void *buf) {
    return (int)finish(sys5(SYS_statx, d, (long)redir(p), flags, (long)mask, (long)buf));
}
int __xstat(int ver, const char *p, struct stat_compat *st) {
    (void)ver;
    return (int)finish(sys4(SYS_newfstatat, AT_FDCWD, (long)redir(p), (long)st, 0));
}
int __lxstat(int ver, const char *p, struct stat_compat *st) {
    (void)ver;
    return (int)finish(sys4(SYS_newfstatat, AT_FDCWD, (long)redir(p), (long)st,
                           AT_SYMLINK_NOFOLLOW));
}
int __xstat64(int ver, const char *p, struct stat_compat *st) { return __xstat(ver, p, st); }
int __lxstat64(int ver, const char *p, struct stat_compat *st) { return __lxstat(ver, p, st); }
int __fxstatat(int ver, int d, const char *p, struct stat_compat *st, int flags) {
    (void)ver;
    return (int)finish(sys4(SYS_newfstatat, d, (long)redir(p), (long)st, flags));
}
