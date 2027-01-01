/*
 * nz22_hook.dll — stage A skeleton (x64, NZ22 TGame.exe under TP3).
 *
 * Loaded by version.dll proxy. Read-only:
 *   1. build a memory-region cache (VirtualQuery) and log module layout;
 *   2. wait for the packer + login to settle;
 *   3. scan readable memory for TArray<UObject*> structures {data, count, max}
 *      whose sampled entries point to objects whose vtable lies in TGame.exe /
 *      TGameBase.dll image range  ->  candidate GObjects / object tables;
 *   4. dump raw head qwords of a found object for offline offset derivation.
 *
 * Faults during probing are caught with a vectored exception handler +
 * longjmp (memory layout can change while scanning a live process).
 *
 * Build: zig cc -target x86_64-windows-gnu -shared -O2 -o out/nz22_hook.dll nz22_hook.c
 */
#include <windows.h>
#include <stdarg.h>
#include <string.h>
#include <setjmp.h>

/* ------------------------------------------------------------------ log */
static void root_from_self(char *out, DWORD outsz)
{
    char dll[MAX_PATH];
    HMODULE self = NULL;
    DWORD len;
    char *p;
    int ups = 0;

    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCSTR)&root_from_self, &self);
    len = GetModuleFileNameA(self, dll, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) { out[0] = 0; return; }
    p = dll + len;
    while (p > dll && ups < 4) { p--; if (*p == '\\') ups++; }
    if (ups < 4) { out[0] = 0; return; }
    *p = 0;
    lstrcpynA(out, dll, (int)outsz);
}

static void logf(const char *fmt, ...)
{
    char root[MAX_PATH];
    char path[MAX_PATH * 2];
    char buf[2048];
    va_list ap;
    int n;
    HANDLE h;
    DWORD wrote = 0;

    root_from_self(root, sizeof(root));
    if (!root[0]) return;
    wsprintfA(path, "%s\\logs\\run22\\nz22_hook.log", root);
    n = wsprintfA(buf, "[%lu] ", (unsigned long)GetTickCount());
    va_start(ap, fmt);
    n += wvsprintfA(buf + n, fmt, ap);
    va_end(ap);
    if (n > (int)sizeof(buf) - 3) n = (int)sizeof(buf) - 3;
    buf[n++] = '\r'; buf[n++] = '\n'; buf[n] = 0;
    h = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                    OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    SetFilePointer(h, 0, NULL, FILE_END);
    WriteFile(h, buf, (DWORD)n, &wrote, NULL);
    CloseHandle(h);
}

/* ---------------------------------------------------- fault guard (VEH) */
static jmp_buf g_jmp;
static volatile LONG g_probe_active;

static LONG CALLBACK veh(EXCEPTION_POINTERS *ep)
{
    if (g_probe_active && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* -------------------------------------------------------- region cache */
typedef struct { unsigned long long base, end; int readable; } Region;
#define MAX_REGIONS 400000
static Region *g_regions;
static int g_nregions;

static int region_build(void)
{
    unsigned char *p = (unsigned char *)0x10000;
    int n = 0;
    if (!g_regions) g_regions = (Region *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(Region) * MAX_REGIONS);
    if (!g_regions) return 0;
    while (p < (unsigned char *)0x7ffffffff000ULL && n < MAX_REGIONS) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery(p, &mbi, sizeof(mbi)) == 0) break;
        g_regions[n].base = (unsigned long long)(ULONG_PTR)mbi.BaseAddress;
        g_regions[n].end = g_regions[n].base + mbi.RegionSize;
        g_regions[n].readable = (mbi.State == MEM_COMMIT &&
            !(mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) &&
            (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                            PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) ? 1 : 0;
        n++;
        p = (unsigned char *)mbi.BaseAddress + mbi.RegionSize;
    }
    g_nregions = n;
    return n;
}

static int region_of(unsigned long long a)
{
    int lo = 0, hi = g_nregions - 1;
    while (lo <= hi) {
        int mid = (lo + hi) >> 1;
        if (a < g_regions[mid].base) hi = mid - 1;
        else if (a >= g_regions[mid].end) lo = mid + 1;
        else return mid;
    }
    return -1;
}

static int mem_readable(const void *addr, size_t len)
{
    unsigned long long a = (unsigned long long)(ULONG_PTR)addr;
    unsigned long long end = a + len;
    int i;
    if (len == 0) return 1;
    if (end < a) return 0;
    i = region_of(a);
    if (i < 0 || !g_regions[i].readable) return 0;
    while (a < end) {
        i = region_of(a);
        if (i < 0 || !g_regions[i].readable) return 0;
        a = g_regions[i].end;
    }
    return 1;
}

/* ------------------------------------------------------------ modules */
typedef struct { unsigned long long lo, hi; } Rng;
static Rng g_mods[4];
static int g_nmods;

/* stage B globals */
static unsigned long long g_obj_struct, g_obj_data;
static int g_obj_count;
static volatile int g_faults, g_best_ok, g_best_cnt;
static unsigned long long g_best_loc, g_best_data;
static unsigned long long g_gnames_data;
static int g_gnames_count;

static unsigned long img_size(HMODULE m)
{
    unsigned char *b = (unsigned char *)m;
    unsigned long pe;
    if (!m || !mem_readable(b, 0x40)) return 0;
    pe = *(unsigned long *)(b + 0x3c);
    if (!mem_readable(b + pe, 0x60)) return 0;
    return *(unsigned long *)(b + pe + 0x50);
}

static int in_game_image(unsigned long long v)
{
    int i;
    for (i = 0; i < g_nmods; i++)
        if (v >= g_mods[i].lo && v < g_mods[i].hi) return 1;
    return 0;
}

/* validate TArray<UObject*> stored at loc: {data, count, max} */
static int probe_array(unsigned long long loc, unsigned long long *out_data, int *out_cnt, int *out_max,
                       unsigned long long *out_obj)
{
    unsigned long long data;
    int cnt, mx, i, ok = 0;

    if (!mem_readable((void *)loc, 16)) return 0;
    data = *(unsigned long long *)loc;
    cnt = *(int *)(loc + 8);
    mx = *(int *)(loc + 12);
    if (cnt < 2000 || cnt > 2000000 || mx < cnt || mx > cnt * 4 + 4096) return 0;
    if (data < 0x10000 || !mem_readable((void *)data, (size_t)cnt * 8)) return 0;
    for (i = 0; i < 128; i++) {
        int idx = (int)((long long)i * cnt / 128);
        unsigned long long obj, vt;
        obj = *(unsigned long long *)(data + 8ULL * idx);
        if (!obj || (obj & 7)) continue;
        if (!mem_readable((void *)obj, 16)) continue;
        vt = *(unsigned long long *)obj;
        if (!in_game_image(vt)) continue;
        ok++;
        if (!*out_obj) *out_obj = obj;
    }
    if (ok > g_best_ok) { g_best_ok = ok; g_best_cnt = cnt; g_best_loc = loc; g_best_data = data; }
    if (ok < 100) return 0;
    *out_data = data; *out_cnt = cnt; *out_max = mx;
    return 1;
}

static void dump_obj(unsigned long long obj)
{
    unsigned long long q[16];
    int i;
    if (!mem_readable((void *)obj, sizeof(q))) return;
    memcpy(q, (void *)obj, sizeof(q));
    for (i = 0; i < 16; i += 4)
        logf("  obj+%02x: %016I64x %016I64x %016I64x %016I64x", i * 8, q[i], q[i + 1], q[i + 2], q[i + 3]);
}

static void scan_arrays(void)
{
    volatile int r, cand = 0;
    volatile unsigned long long scanned = 0;

    for (r = 0; r < g_nregions && cand < 12; r++) {
        unsigned long long base, end;
        size_t size;
        volatile unsigned long long next, chunk;
        if (!g_regions[r].readable) continue;
        base = g_regions[r].base;
        size = (size_t)(g_regions[r].end - base);
        if (size < 0x1000) continue;
        if (size > (128u << 20)) size = 128u << 20;
        if (scanned > (3ULL << 30)) break;
        end = base + size;
        next = (base + 0xfff) & ~0xfffULL;
        while (next + 16 <= end && cand < 12) {
            unsigned long long cend, loc;
            chunk = next;
            if (setjmp(g_jmp) != 0) {
                /* fault while touching this chunk: memory changed under us, skip it */
                g_faults++;
                g_probe_active = 1;
                next = chunk + 0x10000;
                continue;
            }
            g_probe_active = 1;
            cend = chunk + 0x10000;
            if (cend > end) cend = end;
            for (loc = (chunk + 7) & ~7ULL; loc + 16 <= cend; loc += 8) {
                unsigned long long v = *(unsigned long long *)loc;
                unsigned long long data = 0, obj = 0;
                int cnt = 0, mx = 0;
                if (v < 0x10000 || v > 0x7ffffffff000ULL) continue;
                if (g_obj_struct && v == g_obj_struct) continue;
                if (probe_array(v, &data, &cnt, &mx, &obj)) {
                    logf("OBJARR#%d slot=%016I64x struct=%016I64x data=%016I64x count=%d max=%d obj0=%016I64x",
                         (int)cand, loc, v, data, cnt, mx, obj);
                    if (!g_obj_struct) { g_obj_struct = v; g_obj_data = data; g_obj_count = cnt; }
                    dump_obj(obj);
                    cand++;
                    if (cand >= 12) break;
                }
            }
            g_probe_active = 0;
            next = chunk + 0x10000;
        }
        scanned += size;
    }
    g_probe_active = 0;
    logf("scan done: scanned=%I64uMB cand=%d faults=%d best_ok=%d best_cnt=%d best_loc=%016I64x best_data=%016I64x", scanned >> 20, (int)cand, (int)g_faults, (int)g_best_ok, (int)g_best_cnt, g_best_loc, g_best_data);
}

/* ---------------- stage B: GNames + object name probe ---------------- */
static int rpm(void *addr, void *buf, size_t len)
{
    SIZE_T n = 0;
    if (!ReadProcessMemory(GetCurrentProcess(), addr, buf, len, &n)) return 0;
    return n == len;
}

static unsigned long long find_bytes_rpm(const char *needle, size_t nlen)
{
    static unsigned char buf[65536];
    int r;
    for (r = 0; r < g_nregions; r++) {
        unsigned long long base, end, p;
        size_t sz, i;
        if (!g_regions[r].readable) continue;
        base = g_regions[r].base;
        end = g_regions[r].end;
        if (end - base > (128u << 20)) end = base + (128u << 20);
        sz = (size_t)(end - base);
        for (p = base; p < end; p += sizeof(buf)) {
            size_t want = (size_t)(end - p) < sizeof(buf) ? (size_t)(end - p) : sizeof(buf);
            if (!rpm((void *)p, buf, want)) continue;
            for (i = 0; i + nlen <= want; i++)
                if (buf[i] == (unsigned char)needle[0] && memcmp(buf + i, needle, nlen) == 0)
                    return p + i;
        }
    }
    return 0;
}

static unsigned long long find_qword_rpm(unsigned long long val, unsigned long long start)
{
    static unsigned char buf[65536];
    int r;
    for (r = 0; r < g_nregions; r++) {
        unsigned long long base, end, p;
        if (!g_regions[r].readable) continue;
        base = g_regions[r].base;
        end = g_regions[r].end;
        if (end <= start) continue;
        if (base < start) base = (start + 7) & ~7ULL;
        if (end - base > (128u << 20)) end = base + (128u << 20);
        for (p = base; p + 8 <= end; p += sizeof(buf)) {
            size_t want = (size_t)(end - p) < sizeof(buf) ? (size_t)(end - p) : sizeof(buf);
            size_t i;
            if (!rpm((void *)p, buf, want)) continue;
            for (i = 0; i + 8 <= want; i += 8)
                if (*(unsigned long long *)(buf + i) == val) return p + i;
        }
    }
    return 0;
}

static void hexdump_rpm(unsigned long long addr, int len)
{
    unsigned char buf[16];
    int row, i, n;
    static const char hx[] = "0123456789abcdef";
    char line[80];
    for (row = 0; row < len; row += 16) {
        if (!rpm((void *)(addr + row), buf, 16)) { logf("  hex@%016I64x: <unreadable>", addr + row); break; }
        n = 0;
        for (i = 0; i < 16; i++) { line[n++] = hx[buf[i] >> 4]; line[n++] = hx[buf[i] & 15]; if (i == 7) line[n++] = ' '; }
        line[n] = 0;
        logf("  hex@%016I64x: %s", addr + row, line);
    }
}

static int entry_printable(unsigned long long entry, int *out_idx, char *out, size_t outsz)
{
    unsigned char buf[0x40];
    size_t i;
    if (!rpm((void *)entry, buf, sizeof(buf))) return 0;
    *out_idx = *(int *)buf;
    for (i = 0; i < 48 && buf[0x10 + i]; i++) {
        if (buf[0x10 + i] < 0x20 || buf[0x10 + i] > 0x7e) return 0;
    }
    if (i == 0 || i >= 48) return 0;
    if (i >= outsz) i = outsz - 1;
    memcpy(out, buf + 0x10, i); out[i] = 0;
    return 1;
}

static void stage_b_gnames(void)
{
    unsigned long long hit, entry, slot, data;
    int idx, d;

    hit = find_bytes_rpm("ByteProperty\0", 13);
    if (!hit) { logf("gnames: ByteProperty not found"); return; }
    logf("gnames: ByteProperty str@%016I64x", hit);
    hexdump_rpm(hit - 0x60, 0x100);

    for (d = 0; d <= 0x40; d += 4) {
        entry = hit - d;
        {
            int v;
            if (!rpm((void *)entry, &v, 4)) continue;
            if (v < 1 || v > 500000) continue;
            slot = find_qword_rpm(entry, 0);
            logf("  try d=0x%x entry=%016I64x idx=%d slot=%016I64x", d, entry, v, slot);
            if (slot) {
                data = slot - 8ULL * (unsigned)v;
                idx = v;
                {
                    int i2; char n2[64];
                    if (entry_printable(*(unsigned long long *)(data + 8ULL * idx), &i2, n2, sizeof(n2)))
                        logf("  GNAMES data=%016I64x idx=%d self=%s", data, idx, n2);
                }
            }
        }
    }
}

static const char *name_of(int idx)
{
    static char buf[64];
    int i2;
    if (!g_gnames_data || idx < 0 || idx >= g_gnames_count) return 0;
    if (!entry_printable(*(unsigned long long *)(g_gnames_data + 8ULL * idx), &i2, buf, sizeof(buf))) return 0;
    return buf;
}

static void stage_b_objnames(void)
{
    int k, off;
    for (k = 0; k < 5; k++) {
        unsigned long long obj = *(unsigned long long *)(g_obj_data + 8ULL * k);
        if (!obj) continue;
        logf("obj[%d]=%016I64x", k, obj);
        dump_obj(obj);
        for (off = 0x08; off <= 0x50; off += 4) {
            int v;
            const char *nm;
            if (!rpm((void *)(obj + off), &v, 4)) continue;
            nm = name_of(v);
            if (nm) logf("  name? off=0x%x idx=%d -> %s", off, v, nm);
        }
    }
}

static DWORD WINAPI init_thread(LPVOID unused)
{
    HMODULE exe, tgb, ph;
    unsigned long sz;
    (void)unused;

    logf("hook loaded pid=%lu", (unsigned long)GetCurrentProcessId());
    region_build();
    AddVectoredExceptionHandler(1, veh);
    Sleep(1000);

    exe = GetModuleHandleA(NULL);
    tgb = GetModuleHandleA("TGameBase.dll");
    ph = GetModuleHandleA("ProtocalHandler.dll");
    sz = img_size(exe);
    g_mods[g_nmods].lo = (unsigned long long)(ULONG_PTR)exe;
    g_mods[g_nmods].hi = g_mods[g_nmods].lo + sz;
    g_nmods++;
    logf("TGame.exe base=%016I64x size=0x%lx", (unsigned long long)(ULONG_PTR)exe, sz);
    if (tgb) {
        sz = img_size(tgb);
        g_mods[g_nmods].lo = (unsigned long long)(ULONG_PTR)tgb;
        g_mods[g_nmods].hi = g_mods[g_nmods].lo + sz;
        g_nmods++;
        logf("TGameBase.dll base=%016I64x size=0x%lx", (unsigned long long)(ULONG_PTR)tgb, sz);
    }
    if (ph) logf("ProtocalHandler.dll base=%016I64x", (unsigned long long)(ULONG_PTR)ph);

    logf("waiting 12s for unpack/login ...");
    Sleep(12000);
    {
        int attempt;
        for (attempt = 0; attempt < 4 && !g_obj_struct; attempt++) {
            region_build();
            logf("scan start attempt=%d regions=%d", attempt, g_nregions);
            if (setjmp(g_jmp) == 0) { g_probe_active = 1; scan_arrays(); g_probe_active = 0; }
            else { g_probe_active = 0; logf("stage A fault"); }
            if (!g_obj_struct) Sleep(2500);
        }
    }
    logf("stage A done obj_struct=%016I64x count=%d", g_obj_struct, g_obj_count);
    if (g_obj_struct) {
        if (setjmp(g_jmp) == 0) { g_probe_active = 1; stage_b_gnames(); g_probe_active = 0; }
        else { g_probe_active = 0; logf("stage B gnames fault"); }
        if (g_gnames_data) {
            if (setjmp(g_jmp) == 0) { g_probe_active = 1; stage_b_objnames(); g_probe_active = 0; }
            else { g_probe_active = 0; logf("stage B objnames fault"); }
        }
    }
    logf("stage B done");
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        HANDLE t;
        DisableThreadLibraryCalls(inst);
        t = CreateThread(NULL, 0, init_thread, NULL, 0, NULL);
        if (t) CloseHandle(t);
    }
    return TRUE;
}
