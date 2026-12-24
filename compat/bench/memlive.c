// 直接数被测还没释放的字节。用 LD_PRELOAD 装上,不用改被测;`soak.py --live` 会自己装。
//
//   gcc -O2 -shared -fPIC -o memlive.so compat/bench/memlive.c -lpthread
//   MEMLIVE=<文件> [MEMLIVE_SECS=20] [MEMLIVE_BASE=60] LD_PRELOAD=./memlive.so <程序>
//
// malloc_info 把各线程缓存着的已释放内存(同一大小最多 7 块)也算作在用,分不清缓存和泄漏;这里只看分配与释放。
// 每 MEMLIVE_SECS 秒一行:时刻 分配总次数 没释放的字节 块数 堆里空着的字节 堆总共 单独映射的 | 与第 MEMLIVE_BASE 秒相比有变化的各档(按 16 字节分)的块数差。
// 哪一档一直涨,再设 MEMLIVE_TRACE=40,152 跑一遍:每当出现 <文件>.ask,就把这些大小里还活着的块连同分配时刻、
// 调用栈(程序内偏移)写到 <文件>.1、.2…,写完删掉 .ask。两次相减就是净增的,用 addr2line 对到代码。
// 64 KB 以上的不分档:每次采样把还活着的逐块写进 <文件>.big,一行一块:采样时刻 大小 分配时刻 线程名 调用栈。
#define _GNU_SOURCE
#include <dlfcn.h>
#include <execinfo.h>
#include <malloc.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>
extern void *__libc_malloc(size_t); extern void __libc_free(void *); extern void *__libc_calloc(size_t, size_t);
extern void *__libc_realloc(void *, size_t); extern void *__libc_memalign(size_t, size_t);
#define N 4096
static atomic_long live[N], bytes, blocks, calls;
// 记调用栈的大小(MEMLIVE_TRACE=200,1800):活着的块各记一条
#define SLOTS (1 << 20)
#define DEPTH 16
static struct { void *p; int n, t; void *pc[DEPTH]; } tr[SLOTS];
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static char want[N];
#define BIG 65536
#define BIGS 4096
static struct { void *p; size_t u; int n, t; char who[16]; void *pc[DEPTH]; } big[BIGS];
static atomic_int big_lost;
static __thread int inside;
static atomic_int now_s;
static void track_big(void *p, size_t u, int s) {
    if (u < BIG || inside) return;
    inside = 1;
    void *pc[DEPTH]; int n = s > 0 ? backtrace(pc, DEPTH) : 0, i = 0;
    pthread_mutex_lock(&mu);
    while (i < BIGS && big[i].p != (s > 0 ? 0 : p)) i++;
    if (i == BIGS) big_lost++;
    else if (s < 0) big[i].p = 0;
    else { big[i].p = p; big[i].u = u; big[i].n = n; big[i].t = now_s; prctl(PR_GET_NAME, big[i].who); memcpy(big[i].pc, pc, n * sizeof *pc); }
    pthread_mutex_unlock(&mu);
    inside = 0;
}
static void stack(FILE *f, void **pc, int n) {
    for (int k = 2; k < n; k++) {
        Dl_info d; if (dladdr(pc[k], &d) && d.dli_fname && strstr(d.dli_fname, "rbird")) fprintf(f, " %lx", (long)((char *)pc[k] - (char *)d.dli_fbase));
    }
    fprintf(f, "\n");
}
static void track(void *p, size_t u, int s) {
    if (u / 16 >= N || !want[u / 16] || inside) return;
    inside = 1;
    void *pc[DEPTH]; int n = s > 0 ? backtrace(pc, DEPTH) : 0;
    size_t h = ((size_t)p >> 4) * 11400714819323198485ull >> 44;
    pthread_mutex_lock(&mu);
    for (int k = 0; k < 64; k++) {
        int i = (h + k) % SLOTS;
        if (s > 0 && !tr[i].p) { tr[i].p = p; tr[i].n = n; tr[i].t = now_s; memcpy(tr[i].pc, pc, n * sizeof *pc); break; }
        if (s < 0 && tr[i].p == p) { tr[i].p = 0; break; }
    }
    pthread_mutex_unlock(&mu);
    inside = 0;
}
static void add(void *p, int s) {
    if (!p) return;
    size_t u = malloc_usable_size(p); size_t c = u / 16; if (c >= N) c = N - 1;
    atomic_fetch_add_explicit(&live[c], s, memory_order_relaxed);
    atomic_fetch_add_explicit(&bytes, s * (long)u, memory_order_relaxed);
    atomic_fetch_add_explicit(&blocks, s, memory_order_relaxed);
    if (s > 0) atomic_fetch_add_explicit(&calls, 1, memory_order_relaxed);
    track(p, u, s);
    track_big(p, u, s);
}
void *malloc(size_t n) { void *p = __libc_malloc(n); add(p, 1); return p; }
void free(void *p) { add(p, -1); __libc_free(p); }
void *calloc(size_t a, size_t b) { void *p = __libc_calloc(a, b); add(p, 1); return p; }
void *realloc(void *o, size_t n) {
    add(o, -1); void *p = __libc_realloc(o, n);
    if (p) add(p, 1); else if (o && n) add(o, 1);
    return p;
}
void *memalign(size_t a, size_t n) { void *p = __libc_memalign(a, n); add(p, 1); return p; }
void *aligned_alloc(size_t a, size_t n) { return memalign(a, n); }
int posix_memalign(void **o, size_t a, size_t n) { void *p = memalign(a, n); if (!p) return 12; *o = p; return 0; }
static void *run(void *x) {
    int s = atoi(getenv("MEMLIVE_SECS") ?: "20"), base = atoi(getenv("MEMLIVE_BASE") ?: "60"), t = 0;
    static long was[N]; static char line[1 << 16];
    static char name[600]; snprintf(name, sizeof name, "%s.big", getenv("MEMLIVE"));
    FILE *f = fopen(getenv("MEMLIVE"), "a"), *g_big = fopen(name, "a");
    for (;;) {
        sleep(s); t += s; now_s = t;
        long b = bytes, k = blocks, c = calls; int n = 0;
        if (t <= base) for (int i = 0; i < N; i++) was[i] = live[i];
        else for (int i = 0; i < N && n < (int)sizeof line - 64; i++) { long d = live[i] - was[i]; if (d) n += snprintf(line + n, sizeof line - n, " %d:%+ld", i * 16 + 8, d); }
        line[n] = 0;
        static char ask[512], to[600]; static int no;
        snprintf(ask, sizeof ask, "%s.ask", getenv("MEMLIVE"));
        if (!access(ask, F_OK)) {
            snprintf(to, sizeof to, "%s.%d", getenv("MEMLIVE"), ++no);
            FILE *g = f; f = fopen(to, "w");
            inside = 1;
            pthread_mutex_lock(&mu);
            for (int i = 0; i < SLOTS; i++) if (tr[i].p) {
                fprintf(f, "栈 %zu %d", malloc_usable_size(tr[i].p), tr[i].t);
                stack(f, tr[i].pc, tr[i].n);
            }
            pthread_mutex_unlock(&mu);
            inside = 0;
            fclose(f); f = g; unlink(ask);
        }
        // 出现 <文件>.info 就把 malloc_info 写到 <文件>.xml<时刻>:空着的是哪个堆的、堆顶整块还是碎块
        snprintf(ask, sizeof ask, "%s.info", getenv("MEMLIVE"));
        if (!access(ask, F_OK)) {
            snprintf(to, sizeof to, "%s.xml%d", getenv("MEMLIVE"), t);
            FILE *g = fopen(to, "w"); if (g) { malloc_info(0, g); fclose(g); } unlink(ask);
        }
        if (g_big) {
            inside = 1;
            pthread_mutex_lock(&mu);
            for (int i = 0; i < BIGS; i++) if (big[i].p) { fprintf(g_big, "%d %zu %d %s", t, big[i].u, big[i].t, big[i].who); stack(g_big, big[i].pc, big[i].n); }
            if (big_lost) fprintf(g_big, "%d 没对上 %d 次\n", t, big_lost);
            pthread_mutex_unlock(&mu);
            inside = 0; fflush(g_big);
        }
        struct mallinfo2 m = mallinfo2();
        fprintf(f, "%d %ld %ld %ld %zu %zu %zu |%s\n", t, c, b, k, m.fordblks, m.arena, m.hblkhd, line); fflush(f);
    }
    return 0;
}
__attribute__((constructor)) static void go(void) { pthread_t t; void *x[2]; backtrace(x, 2); char *w = getenv("MEMLIVE_TRACE"); while (w && *w) { want[strtol(w, &w, 10) / 16] = 1; if (*w == ',') w++; } if (getenv("MEMLIVE")) pthread_create(&t, 0, run, 0); }
