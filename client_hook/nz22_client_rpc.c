/*
 * nz22_client_rpc.dll — client hot-exec layer, loaded by nz22_client.dll.
 *
 * Transport : named pipe \\.\pipe\nz22_client_rpc_<pid>, line protocol, one
 *             request per line, one reply line:
 *               PING
 *               STATUS
 *               EXEC <console command>
 *               OPEN <map url>            (shorthand for EXEC open <url>)
 *               READ <hexaddr> [len]      (default 64, max 256 -> hex bytes)
 *               WRITE <hexaddr> <hexbytes>
 *               TRAP <hexaddr>            (one-byte 0xCC + VEH, ring of 16 hits)
 *               TRAPDEL <hexaddr>
 *               TRAPS
 *               TRAPHITS <hexaddr>        (last <=16 hits with registers)
 *             Replies:
 *               OK pong=1 pid=<pid> ticks=<n>
 *               OK pid=.. ticks=.. patches=.. applied=.. heals=.. world=..
 *                  tickhook=.. rpc_ticks=.. execs=.. pending=..
 *               OK seq=<n> rc=<int>       (rc=Exec return value; rc=pending
 *                                          when not executed within exec_wait_ms)
 *               ERR <reason>
 *
 * Execution : the pipe thread only queues the command and waits; the real work
 *             runs on the client game thread through the exported
 *             nz22_client_rpc_tick(), which nz22_client.dll calls from its Tick
 *             callback each frame.  Tick runs UTGEngine::Exec(this=eng+0x60,
 *             wide cmd, GLog) with the GEngine vptr temporarily restored to the
 *             original vtable (IMG_BASE+VT_RVA), then restores the clone.
 *             Commands wait until GWORLD is non-zero (stable world).
 *
 * Config    : nz22_client_rpc.ini next to the DLL, [rpc] section:
 *               enabled=1 pipe=1 exec=1 exec_wait_ms=1500
 *
 * Log       : <root>\logs\run22\nz22_client_rpc.log
 *
 * Build:
 *   zig cc -target x86_64-windows-gnu -shared -O2 -o out/nz22_client_rpc.dll nz22_client_rpc.c
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <tlhelp32.h>

typedef unsigned long long u64;

#define IMG_BASE        0x140000000ULL
#define RVA_GENGINE     0x327b6f0
#define RVA_GWORLD      0x327f810
#define RVA_GLOG        0x3135028
#define VT_RVA          0x2c17ab0
#define EXEC_RVA        0x1d56a60

static HMODULE g_self = NULL;
static char g_dll_dir[MAX_PATH] = "";
static int g_enabled = 1;
static int g_pipe_en = 1;
static int g_exec_en = 1;
static int g_call_en = 0;
static int g_wait_ms = 1500;

static CRITICAL_SECTION g_lock;
static volatile LONG g_lock_ready = 0;

static char g_pending_cmd[512];
static volatile LONG g_pending_valid = 0;
static volatile LONG g_pending_seq = 0;
static volatile LONG g_seq = 0;
static volatile LONG g_done_seq = 0;
static volatile LONG g_done_rc = 0;
static volatile LONG g_ticks = 0;
static volatile LONG g_execs = 0;
static volatile LONG g_in_tick = 0;
static DWORD g_last_tick_ms = 0;

/* manual call channel: CALL <addr> [rcx] [rdx] [r8] [r9] on the game thread */
static volatile LONG g_pc_valid = 0;
static volatile LONG g_pc_seq = 0;
static volatile LONG g_pc_done_seq = 0;
static u64 g_pc_addr = 0;
static u64 g_pc_args[4] = {0, 0, 0, 0};
static volatile u64 g_pc_rc = 0;
static unsigned char g_scratch[4096];

/* ------------------------------------------------------------------ log */
static void root_from_self(char *out, DWORD outsz)
{
    char dll[MAX_PATH];
    DWORD len;
    char *p;
    int ups = 0;

    len = GetModuleFileNameA(g_self, dll, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) { out[0] = 0; return; }
    p = dll + len;
    while (p > dll && ups < 4) { p--; if (*p == '\\') ups++; }
    if (ups < 4) { out[0] = 0; return; }
    *p = 0;
    lstrcpynA(out, dll, (int)outsz);
}

static void rlog(const char *fmt, ...)
{
    char root[MAX_PATH];
    char path[MAX_PATH * 2];
    char line[800];
    char buf[1024];
    va_list ap;
    int n;
    HANDLE h;
    DWORD wrote = 0;

    root_from_self(root, sizeof(root));
    if (!root[0]) return;
    snprintf(path, sizeof(path), "%s\\logs\\run22\\nz22_client_rpc.log", root);
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    n = snprintf(buf, sizeof(buf), "[%lu] %s\r\n", (unsigned long)GetTickCount(), line);
    if (n <= 0) return;
    h = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                    OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    SetFilePointer(h, 0, NULL, FILE_END);
    WriteFile(h, buf, (DWORD)n, &wrote, NULL);
    CloseHandle(h);
}

static void ensure_lock(void)
{
    if (InterlockedCompareExchange(&g_lock_ready, 1, 0) == 0)
        InitializeCriticalSection(&g_lock);
}

/* ------------------------------------------------------------ exec on GT */
static int run_exec(const char *cmd)
{
    u64 eng = *(volatile u64 *)(IMG_BASE + RVA_GENGINE);
    u64 glog = *(volatile u64 *)(IMG_BASE + RVA_GLOG);
    wchar_t wcmd[600];
    u64 saved;
    int res;

    if (!eng) return -10;
    if (!g_exec_en) return -11;
    if (MultiByteToWideChar(CP_ACP, 0, cmd, -1, wcmd, 600) <= 0) return -12;
    saved = *(volatile u64 *)eng;
    *(volatile u64 *)eng = IMG_BASE + VT_RVA;
    res = ((int (*)(void *, const wchar_t *, void *))(IMG_BASE + EXEC_RVA))(
        (void *)(eng + 0x60), wcmd, (void *)glog);
    *(volatile u64 *)eng = saved;
    return res;
}

/* ------------------------------------------------------- memory / traps */
static int g_trap_en = 1;
#define MAX_TRAPS 24
#define MAX_HITS  16

typedef struct {
    u64 rip, rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp;
    u64 r8, r9, r10, r11, r12, r13, r14, r15;
    u64 eflags;
    u64 ctx[8];      /* qwords at rdx+0..rdx+56 captured at hit time */
    DWORD tid;
} TrapHit;

typedef struct {
    int active;
    int pending;
    DWORD pending_tid;
    u64 addr;
    unsigned char orig;
    int total;
    int head;
    TrapHit hits[MAX_HITS];
} TrapSlot;

static TrapSlot g_traps[MAX_TRAPS];
static HANDLE g_veh = NULL;

static void mem_write_code(u64 addr, const void *src, size_t n)
{
    DWORD old = 0;
    if (VirtualProtect((void *)addr, n, PAGE_EXECUTE_READWRITE, &old)) {
        memcpy((void *)addr, src, n);
        VirtualProtect((void *)addr, n, old, &old);
        FlushInstructionCache(GetCurrentProcess(), (void *)addr, n);
    }
}

static LONG CALLBACK trap_veh(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    u64 rip = (u64)ep->ExceptionRecord->ExceptionAddress;
    PCONTEXT c = ep->ContextRecord;
    int i;

    if (!g_trap_en) return EXCEPTION_CONTINUE_SEARCH;
    if (code == EXCEPTION_BREAKPOINT) {
        for (i = 0; i < MAX_TRAPS; i++) {
            TrapSlot *s = &g_traps[i];
            if (s->active && (rip == s->addr || rip == s->addr + 1)) {
                TrapHit *h = &s->hits[s->head % MAX_HITS];
                h->rip = s->addr;
                h->rax = (u64)c->Rax; h->rbx = (u64)c->Rbx; h->rcx = (u64)c->Rcx;
                h->rdx = (u64)c->Rdx; h->rsi = (u64)c->Rsi; h->rdi = (u64)c->Rdi;
                h->rbp = (u64)c->Rbp; h->rsp = (u64)c->Rsp;
                h->r8 = (u64)c->R8;   h->r9 = (u64)c->R9;   h->r10 = (u64)c->R10;
                h->r11 = (u64)c->R11; h->r12 = (u64)c->R12; h->r13 = (u64)c->R13;
                h->r14 = (u64)c->R14; h->r15 = (u64)c->R15;
                h->eflags = (u64)c->EFlags; h->tid = GetCurrentThreadId();
                {
                    SIZE_T got = 0;
                    memset(h->ctx, 0, sizeof(h->ctx));
                    if (c->Rdx)
                        ReadProcessMemory(GetCurrentProcess(), (void *)c->Rdx,
                                          h->ctx, sizeof(h->ctx), &got);
                }
                s->head++; s->total++;
                mem_write_code(s->addr, &s->orig, 1);
                s->pending = 1; s->pending_tid = GetCurrentThreadId();
                c->Rip = s->addr;
                c->EFlags |= 0x100;
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (code == EXCEPTION_SINGLE_STEP) {
        unsigned char cc = 0xCC;
        for (i = 0; i < MAX_TRAPS; i++) {
            TrapSlot *s = &g_traps[i];
            if (s->active && s->pending && s->pending_tid == GetCurrentThreadId()) {
                s->pending = 0;
                mem_write_code(s->addr, &cc, 1);
                c->EFlags &= ~0x100;
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static TrapSlot *trap_find(u64 addr)
{
    int i;
    for (i = 0; i < MAX_TRAPS; i++)
        if (g_traps[i].active && g_traps[i].addr == addr) return &g_traps[i];
    return NULL;
}

/* Called by nz22_client.dll on the client game thread every Tick. */
__declspec(dllexport) void __cdecl nz22_client_rpc_tick(void)
{
    DWORD now;

    InterlockedIncrement(&g_ticks);
    if (!g_enabled) return;
    if (InterlockedCompareExchange(&g_in_tick, 1, 0) != 0) return;
    now = GetTickCount();
    if ((DWORD)(now - g_last_tick_ms) < 4) { g_in_tick = 0; return; }
    g_last_tick_ms = now;

    if (g_pending_valid) {
        u64 gw = *(volatile u64 *)(IMG_BASE + RVA_GWORLD);
        if (gw) {
            char cmd[512];
            int seq = 0;
            ensure_lock();
            EnterCriticalSection(&g_lock);
            if (g_pending_valid) {
                memcpy(cmd, g_pending_cmd, sizeof(cmd));
                cmd[sizeof(cmd) - 1] = 0;
                seq = (int)g_pending_seq;
                g_pending_valid = 0;
            }
            LeaveCriticalSection(&g_lock);
            if (seq) {
                int rc = run_exec(cmd);
                InterlockedIncrement(&g_execs);
                rlog("exec seq=%d rc=%d cmd=%s", seq, rc, cmd);
                g_done_rc = rc;
                InterlockedExchange(&g_done_seq, seq);
            }
        }
    }
    if (g_pc_valid) {
        u64 addr = 0, a[4];
        int seq = 0;
        ensure_lock();
        EnterCriticalSection(&g_lock);
        if (g_pc_valid) {
            addr = g_pc_addr;
            memcpy(a, g_pc_args, sizeof(a));
            seq = (int)g_pc_seq;
            g_pc_valid = 0;
        }
        LeaveCriticalSection(&g_lock);
        if (seq && addr) {
            typedef u64 (__cdecl *fn4)(u64, u64, u64, u64);
            u64 r = ((fn4)(ULONG_PTR)addr)(a[0], a[1], a[2], a[3]);
            g_pc_rc = r;
            rlog("call seq=%d addr=%llx rcx=%llx rdx=%llx r8=%llx r9=%llx -> %llx",
                 seq, (unsigned long long)addr, (unsigned long long)a[0],
                 (unsigned long long)a[1], (unsigned long long)a[2],
                 (unsigned long long)a[3], (unsigned long long)r);
            InterlockedExchange(&g_pc_done_seq, seq);
        }
    }
    g_in_tick = 0;
}

/* ----------------------------------------------------------- pipe server */
static int starts_with(const char *s, const char *prefix)
{
    while (*prefix) { if (*s++ != *prefix++) return 0; }
    return 1;
}

static char *skip_ws(char *s)
{
    while (*s == ' ' || *s == '\t') s++;
    return s;
}

static void trim_tail(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = 0;
}

typedef void (__cdecl *StateFn)(u64 out[8]);

static StateFn state_fn(void)
{
    HMODULE h = GetModuleHandleA("nz22_client.dll");
    if (!h) return NULL;
    return (StateFn)GetProcAddress(h, "nz22_client_state");
}

static int queue_and_wait(char *cmd, char *reply, size_t cap)
{
    int seq, rc = 0, waited = 0;
    ensure_lock();
    EnterCriticalSection(&g_lock);
    if (g_pending_valid) {
        LeaveCriticalSection(&g_lock);
        snprintf(reply, cap, "ERR busy");
        return 0;
    }
    seq = (int)InterlockedIncrement(&g_seq);
    lstrcpynA(g_pending_cmd, cmd, sizeof(g_pending_cmd));
    g_pending_seq = seq;
    g_pending_valid = 1;
    LeaveCriticalSection(&g_lock);

    while (waited < g_wait_ms) {
        Sleep(5);
        waited += 5;
        if (InterlockedCompareExchange(&g_done_seq, 0, 0) == seq) {
            rc = (int)g_done_rc;
            snprintf(reply, cap, "OK seq=%d rc=%d", seq, rc);
            return 1;
        }
    }
    snprintf(reply, cap, "OK seq=%d rc=pending", seq);
    return 1;
}

static void queue_call_and_wait(u64 addr, const u64 args[4], char *reply, size_t cap)
{
    int seq, waited = 0;
    ensure_lock();
    EnterCriticalSection(&g_lock);
    if (g_pc_valid) {
        LeaveCriticalSection(&g_lock);
        snprintf(reply, cap, "ERR call_busy");
        return;
    }
    seq = (int)InterlockedIncrement(&g_seq);
    g_pc_addr = addr;
    memcpy(g_pc_args, args, sizeof(g_pc_args));
    g_pc_seq = seq;
    g_pc_valid = 1;
    LeaveCriticalSection(&g_lock);

    while (waited < g_wait_ms) {
        Sleep(5);
        waited += 5;
        if (InterlockedCompareExchange(&g_pc_done_seq, 0, 0) == seq) {
            snprintf(reply, cap, "OK seq=%d rc=%llx", seq, (unsigned long long)g_pc_rc);
            return;
        }
    }
    snprintf(reply, cap, "OK seq=%d rc=pending", seq);
}

static void handle_line(char *line, char *reply, size_t cap)
{
    char *s = skip_ws(line);
    trim_tail(s);
    if (!*s) { reply[0] = 0; return; }

    if (strcmp(s, "PING") == 0) {
        snprintf(reply, cap, "OK pong=1 pid=%lu ticks=%ld",
                 (unsigned long)GetCurrentProcessId(), (long)g_ticks);
        return;
    }
    if (strcmp(s, "STATUS") == 0) {
        StateFn fn = state_fn();
        u64 st[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        if (fn) fn(st);
        snprintf(reply, cap,
                 "OK pid=%lu ticks=%llu patches=%llu applied=%llu heals=%llu world=%llx "
                 "tickhook=%llu rpc_ticks=%ld execs=%ld pending=%ld",
                 (unsigned long)GetCurrentProcessId(),
                 st[0], st[1], st[2], st[3], st[4], st[6],
                 (long)g_ticks, (long)g_execs, (long)g_pending_valid);
        return;
    }
    if (starts_with(s, "EXEC ") || starts_with(s, "EXEC\t")) {
        char *cmd = skip_ws(s + 5);
        if (!*cmd) { snprintf(reply, cap, "ERR empty_command"); return; }
        if (strlen(cmd) > 480) { snprintf(reply, cap, "ERR command_too_long"); return; }
        if (!g_exec_en) { snprintf(reply, cap, "ERR exec_disabled"); return; }
        queue_and_wait(cmd, reply, cap);
        return;
    }
    if (starts_with(s, "OPEN ") || starts_with(s, "OPEN\t")) {
        char *url = skip_ws(s + 5);
        char cmd[512];
        if (!*url) { snprintf(reply, cap, "ERR empty_url"); return; }
        snprintf(cmd, sizeof(cmd), "open %s", url);
        if (strlen(cmd) > 480) { snprintf(reply, cap, "ERR command_too_long"); return; }
        if (!g_exec_en) { snprintf(reply, cap, "ERR exec_disabled"); return; }
        queue_and_wait(cmd, reply, cap);
        return;
    }
    if (starts_with(s, "READ ") || starts_with(s, "READ\t")) {
        char *p = skip_ws(s + 4);
        char *endp = NULL;
        u64 addr;
        int len = 64, n;
        unsigned char buf[256];
        SIZE_T got = 0;
        char *w = reply;
        size_t left = cap;

        addr = strtoull(p, &endp, 16);
        if (endp && *endp) len = (int)strtoul(skip_ws(endp), NULL, 0);
        if (len < 0) len = 0;
        if (len > (int)sizeof(buf)) len = (int)sizeof(buf);
        if (!len) { snprintf(reply, cap, "OK len=0"); return; }
        if (!ReadProcessMemory(GetCurrentProcess(), (void *)addr, buf, (SIZE_T)len, &got)) {
            snprintf(reply, cap, "ERR read_failed err=%lu addr=%llx",
                     (unsigned long)GetLastError(), (unsigned long long)addr);
            return;
        }
        n = snprintf(w, left, "OK addr=%llx len=%llu ",
                     (unsigned long long)addr, (unsigned long long)got);
        w += n; left -= (size_t)n;
        for (SIZE_T i = 0; i < got && left > 2; i++) {
            n = snprintf(w, left, "%02x", buf[i]);
            w += n; left -= (size_t)n;
        }
        return;
    }
    if (starts_with(s, "WRITE ") || starts_with(s, "WRITE\t")) {
        char *p = skip_ws(s + 6);
        char *endp = NULL;
        u64 addr = strtoull(p, &endp, 16);
        char *hex = skip_ws(endp);
        unsigned char buf[128];
        int n = 0;
        DWORD old = 0;

        while (hex[0] && hex[1] && n < (int)sizeof(buf)) {
            char t[3] = {hex[0], hex[1], 0};
            buf[n++] = (unsigned char)strtoul(t, NULL, 16);
            hex += 2;
        }
        if (!n) { snprintf(reply, cap, "ERR empty_write"); return; }
        if (!VirtualProtect((void *)addr, (SIZE_T)n, PAGE_EXECUTE_READWRITE, &old)) {
            snprintf(reply, cap, "ERR vprotect_failed err=%lu", (unsigned long)GetLastError());
            return;
        }
        memcpy((void *)addr, buf, (size_t)n);
        VirtualProtect((void *)addr, (SIZE_T)n, old, &old);
        FlushInstructionCache(GetCurrentProcess(), (void *)addr, (SIZE_T)n);
        snprintf(reply, cap, "OK wrote=%d addr=%llx", n, (unsigned long long)addr);
        return;
    }
    if (starts_with(s, "TRAP ") || starts_with(s, "TRAP\t")) {
        u64 addr = strtoull(skip_ws(s + 4), NULL, 16);
        TrapSlot *t = trap_find(addr);
        int i;
        unsigned char cc = 0xCC;
        DWORD old = 0;

        if (!g_trap_en) { snprintf(reply, cap, "ERR trap_disabled"); return; }
        if (!t) {
            for (i = 0; i < MAX_TRAPS; i++)
                if (!g_traps[i].active) { t = &g_traps[i]; break; }
            if (!t) { snprintf(reply, cap, "ERR traps_full"); return; }
            memset(t, 0, sizeof(*t));
            if (!VirtualProtect((void *)addr, 1, PAGE_EXECUTE_READWRITE, &old)) {
                snprintf(reply, cap, "ERR vprotect_failed err=%lu", (unsigned long)GetLastError());
                return;
            }
            t->addr = addr;
            t->orig = *(volatile unsigned char *)addr;
            memcpy((void *)addr, &cc, 1);
            VirtualProtect((void *)addr, 1, old, &old);
            FlushInstructionCache(GetCurrentProcess(), (void *)addr, 1);
            t->active = 1;
        }
        snprintf(reply, cap, "OK trap=%llx orig=%02x total=%d",
                 (unsigned long long)addr, (unsigned)t->orig, t->total);
        return;
    }
    if (starts_with(s, "TRAPDEL ") || starts_with(s, "TRAPDEL\t")) {
        u64 addr = strtoull(skip_ws(s + 7), NULL, 16);
        TrapSlot *t = trap_find(addr);
        if (!t) { snprintf(reply, cap, "ERR no_trap"); return; }
        mem_write_code(addr, &t->orig, 1);
        t->active = 0; t->pending = 0;
        snprintf(reply, cap, "OK removed=%llx", (unsigned long long)addr);
        return;
    }
    if (strcmp(s, "TRAPS") == 0) {
        int i, first = 1;
        char *w = reply;
        size_t left = cap;
        int n = snprintf(w, left, "OK traps=");
        w += n; left -= (size_t)n;
        for (i = 0; i < MAX_TRAPS; i++) {
            if (!g_traps[i].active) continue;
            n = snprintf(w, left, "%s%llx:%d", first ? "" : ",",
                         (unsigned long long)g_traps[i].addr, g_traps[i].total);
            w += n; left -= (size_t)n;
            first = 0;
        }
        if (first) { snprintf(w, left, "none"); }
        return;
    }
    if (starts_with(s, "TRAPHITS ") || starts_with(s, "TRAPHITS\t")) {
        char *p = skip_ws(s + 8);
        char *endp = NULL;
        u64 addr = strtoull(p, &endp, 16);
        int want = 4;
        TrapSlot *t;
        char *w = reply;
        size_t left = cap;
        int n, k, shown, avail;

        if (endp && *endp) want = (int)strtoul(skip_ws(endp), NULL, 0);
        if (want < 1) want = 1;
        if (want > MAX_HITS) want = MAX_HITS;
        t = trap_find(addr);
        if (!t) { snprintf(reply, cap, "ERR no_trap"); return; }
        n = snprintf(w, left, "OK addr=%llx total=%d", (unsigned long long)addr, t->total);
        w += n; left -= (size_t)n;
        avail = t->total < MAX_HITS ? t->total : MAX_HITS;
        shown = avail < want ? avail : want;
        for (k = 0; k < shown && left > 64; k++) {
            int idx = (t->head - shown + k) % MAX_HITS;
            TrapHit *h;
            if (idx < 0) idx += MAX_HITS;
            h = &t->hits[idx];
            n = snprintf(w, left,
                         " |rip=%llx rdx=%llx rcx=%llx r8=%llx r9=%llx rax=%llx "
                         "rsp=%llx rbp=%llx rbx=%llx rsi=%llx rdi=%llx tid=%lu "
                         "ctx=%llx,%llx,%llx,%llx,%llx,%llx,%llx,%llx",
                         (unsigned long long)h->rip, (unsigned long long)h->rdx,
                         (unsigned long long)h->rcx, (unsigned long long)h->r8,
                         (unsigned long long)h->r9, (unsigned long long)h->rax,
                         (unsigned long long)h->rsp, (unsigned long long)h->rbp,
                         (unsigned long long)h->rbx, (unsigned long long)h->rsi,
                         (unsigned long long)h->rdi, (unsigned long)h->tid,
                         (unsigned long long)h->ctx[0], (unsigned long long)h->ctx[1],
                         (unsigned long long)h->ctx[2], (unsigned long long)h->ctx[3],
                         (unsigned long long)h->ctx[4], (unsigned long long)h->ctx[5],
                         (unsigned long long)h->ctx[6], (unsigned long long)h->ctx[7]);
            if (n < 0) break;
            w += n; left -= (size_t)n;
        }
        return;
    }
    if (strcmp(s, "MODULES") == 0) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
        char *w = reply;
        size_t left = cap;
        int n = 0;
        if (snap != INVALID_HANDLE_VALUE) {
            MODULEENTRY32W me;
            me.dwSize = sizeof(me);
            if (Module32FirstW(snap, &me)) {
                n = snprintf(w, left, "OK modules=");
                w += n; left -= (size_t)n;
                do {
                    char nb[64];
                    WideCharToMultiByte(CP_ACP, 0, me.szModule, -1, nb, sizeof(nb), NULL, NULL);
                    n = snprintf(w, left, "%s%llx:%llx:%s", (me.th32ModuleID ? "" : ""),
                                 (unsigned long long)(u64)(ULONG_PTR)me.modBaseAddr,
                                 (unsigned long long)(u64)me.modBaseSize, nb);
                    if (n < 0 || (size_t)n >= left) break;
                    w += n; left -= (size_t)n;
                    if (left > 2) { w[0] = ';'; w[1] = 0; w += 1; left -= 1; }
                } while (Module32NextW(snap, &me));
            }
            CloseHandle(snap);
        }
        if (reply[0] == 0) snprintf(reply, cap, "ERR modules_failed");
        return;
    }
    if (strcmp(s, "ALLOC") == 0) {
        memset(g_scratch, 0, sizeof(g_scratch));
        snprintf(reply, cap, "OK addr=%llx size=%u",
                 (unsigned long long)(u64)(ULONG_PTR)g_scratch, (unsigned)sizeof(g_scratch));
        return;
    }
    if (starts_with(s, "SYM ") || starts_with(s, "SYM\t")) {
        char *nm = skip_ws(s + 4);
        HMODULE hm = GetModuleHandleA("nz22_client.dll");
        FARPROC p = hm ? GetProcAddress(hm, nm) : NULL;
        if (p)
            snprintf(reply, cap, "OK addr=%llx", (unsigned long long)(u64)(ULONG_PTR)p);
        else
            snprintf(reply, cap, "ERR no_symbol");
        return;
    }
    if (starts_with(s, "CALL ") || starts_with(s, "CALL\t")) {
        char *p = skip_ws(s + 5);
        char *endp = NULL;
        u64 a = strtoull(p, &endp, 16);
        u64 args[4] = {0, 0, 0, 0};
        int i;
        for (i = 0; i < 4 && endp && *endp; i++)
            args[i] = strtoull(skip_ws(endp), &endp, 16);
        if (!g_call_en) { snprintf(reply, cap, "ERR call_disabled"); return; }
        if (!a) { snprintf(reply, cap, "ERR bad_addr"); return; }
        queue_call_and_wait(a, args, reply, cap);
        return;
    }
    if (strcmp(s, "QUIT") == 0) {
        snprintf(reply, cap, "OK bye=1");
        return;
    }
    snprintf(reply, cap, "ERR unknown_command");
}

static DWORD WINAPI pipe_thread(LPVOID param)
{
    char name[128];
    HANDLE h;
    (void)param;
    snprintf(name, sizeof(name), "\\\\.\\pipe\\nz22_client_rpc_%lu",
             (unsigned long)GetCurrentProcessId());
    h = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX,
                         PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                         1, 8192, 8192, 0, NULL);
    for (;;) {
        if (h == INVALID_HANDLE_VALUE) {
            Sleep(100);
            h = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX,
                                 PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                 1, 8192, 8192, 0, NULL);
            continue;
        }
        if (!ConnectNamedPipe(h, NULL)) {
            if (GetLastError() != ERROR_PIPE_CONNECTED) {
                CloseHandle(h);
                h = INVALID_HANDLE_VALUE;
                Sleep(50);
                continue;
            }
        }
        {
            char line[1024];
            int len = 0;
            char buf[512];
            DWORD got = 0;
            while (ReadFile(h, buf, sizeof(buf), &got, NULL) && got > 0) {
                DWORD k;
                for (k = 0; k < got; k++) {
                    char c = buf[k];
                    if (c == '\n' || c == '\r') {
                        if (len > 0) {
                            char reply[8192];
                            DWORD written = 0;
                            line[len] = 0;
                            len = 0;
                            reply[0] = 0;
                            handle_line(line, reply, sizeof(reply));
                            if (reply[0]) {
                                lstrcatA(reply, "\n");
                                WriteFile(h, reply, (DWORD)strlen(reply), &written, NULL);
                            }
                        }
                    } else if (len < (int)sizeof(line) - 1) {
                        line[len++] = c;
                    }
                }
            }
        }
        /* reuse the same pipe instance: no create/connect gap for the next client */
        FlushFileBuffers(h);
        DisconnectNamedPipe(h);
    }
    return 0;
}

static DWORD WINAPI rpc_worker(LPVOID unused)
{
    char ini[MAX_PATH * 2];
    char tmp[MAX_PATH];
    (void)unused;

    GetModuleFileNameA(g_self, tmp, MAX_PATH);
    lstrcpynA(g_dll_dir, tmp, sizeof(g_dll_dir));
    {
        char *p = g_dll_dir + strlen(g_dll_dir);
        while (p > g_dll_dir && *p != '\\') p--;
        if (p > g_dll_dir) *p = 0;
    }
    snprintf(ini, sizeof(ini), "%s\\nz22_client_rpc.ini", g_dll_dir);
    g_enabled = GetPrivateProfileIntA("rpc", "enabled", 1, ini);
    g_pipe_en = GetPrivateProfileIntA("rpc", "pipe", 1, ini);
    g_exec_en = GetPrivateProfileIntA("rpc", "exec", 1, ini);
    g_wait_ms = GetPrivateProfileIntA("rpc", "exec_wait_ms", 1500, ini);
    g_trap_en = GetPrivateProfileIntA("rpc", "trap", 1, ini);
    g_call_en = GetPrivateProfileIntA("rpc", "call", 0, ini);
    if (g_wait_ms < 100) g_wait_ms = 100;
    if (g_wait_ms > 10000) g_wait_ms = 10000;
    ensure_lock();
    if (g_trap_en && !g_veh)
        g_veh = AddVectoredExceptionHandler(1, trap_veh);

    rlog("client rpc loaded pid=%lu enabled=%d pipe=%d exec=%d wait_ms=%d trap=%d call=%d veh=%p",
         (unsigned long)GetCurrentProcessId(), g_enabled, g_pipe_en, g_exec_en, g_wait_ms,
         g_trap_en, g_call_en, g_veh);
    if (!g_enabled || !g_pipe_en) return 0;
    return pipe_thread(NULL);
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = inst;
        DisableThreadLibraryCalls(inst);
        ensure_lock();
        HANDLE t = CreateThread(NULL, 0, rpc_worker, NULL, 0, NULL);
        if (t) CloseHandle(t);
    }
    return TRUE;
}
