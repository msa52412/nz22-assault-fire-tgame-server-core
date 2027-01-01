/*
 * nz22_host.dll — host (server-side) patches for NZ22 TGame.exe.
 *
 * Loaded through version.dll proxy into both host and client TGame processes.
 *   - host role   (GIsClient==0 && GIsServer==1): clone GEngine vtable, replace
 *     Tick slot (+648, originally 0x1407d2030) with a naked leaf; on every engine
 *     tick the leaf calls align_tick() on the game thread and then tail-jumps to
 *     the original Tick.  align_tick() reads the client process's local Pawn
 *     Location (+0x80) via ReadProcessMemory and copies it onto the host's
 *     server-side Pawn Location when the distance exceeds a threshold.
 *   - client role: dormant (logs once and exits the worker).
 *
 * Build:
 *   zig cc -target x86_64-windows-gnu -shared -O2 -o out/nz22_host.dll nz22_host.c -lm
 */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

typedef unsigned long long u64;
typedef unsigned int u32;

static int is_readable(u64 addr, size_t len);
static int fname_local(u64 np_, int nc, int idx, char *out, int outsz);

#define IMG_BASE        0x140000000ULL
#define RVA_GENGINE     0x327b6f0
#define RVA_GWORLD      0x327f810
#define RVA_GLOG        0x3135028
#define RVA_GNAMES      0x3261f98
#define RVA_GOBJECTS    0x3262010
#define RVA_GIS_CLIENT  0x318bff8
#define RVA_GIS_SERVER  0x318bffc
#define VT_RVA          0x2c17ab0
#define VT_SIZE         984
#define TICK_SLOT       648
#define TICK_RVA        0x7d2030

static volatile LONG g_installed = 0;
static volatile LONG g_ticks = 0;
static volatile LONG g_writes = 0;
static volatile LONG g_valid = 0;
static volatile LONG g_client_pid = 0;
static volatile HANDLE g_client_h = NULL;
static volatile LONG64 g_client_pc = 0;
static volatile LONG64 g_host_pc = 0;
static volatile LONG64 g_host_pawn = 0;
static volatile u64 g_last_world = 0;
static volatile float g_thresh = 2.0f;
static volatile float g_last_dist = 0.0f;
static volatile float g_last_h[3] = {0, 0, 0};
static volatile float g_last_c[3] = {0, 0, 0};
static volatile LONG g_has_coords = 0;

/* ---- unified config (nz22_host.ini next to the DLL) ---- */
static char g_dll_dir[MAX_PATH] = "";
static int g_align_en = 1;
static int g_open_en = 0;
static int g_open_done = 0;
static int g_open_delay_ms = 4000;
static char g_open_cmd[512] = "";
static int g_sm_en = 0;
static int g_sm_done = 0;
static char g_sm_class[128] = "TGATD18PlayerController";
static u64 g_eng = 0;
static DWORD g_install_ms = 0;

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

static void log_raw(const char *line)
{
    char root[MAX_PATH];
    char path[MAX_PATH * 2];
    char buf[1024];
    int n;
    HANDLE h;
    DWORD wrote = 0;

    root_from_self(root, sizeof(root));
    if (!root[0]) return;
    snprintf(path, sizeof(path), "%s\\logs\\run22\\nz22_host.log", root);
    n = snprintf(buf, sizeof(buf), "[%lu] %s\r\n", (unsigned long)GetTickCount(), line);
    if (n <= 0) return;
    if (n > (int)sizeof(buf)) n = (int)sizeof(buf);
    h = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                    OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    SetFilePointer(h, 0, NULL, FILE_END);
    WriteFile(h, buf, (DWORD)n, &wrote, NULL);
    CloseHandle(h);
}

static void alog(const char *fmt, ...)
{
    char line[800];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    log_raw(line);
}

static void write_status(void)
{
    char root[MAX_PATH];
    char path[MAX_PATH * 2];
    char buf[512];
    int n;
    HANDLE h;
    DWORD wrote = 0;

    root_from_self(root, sizeof(root));
    if (!root[0]) return;
    snprintf(path, sizeof(path), "%s\\logs\\run22\\host_status.txt", root);
    n = snprintf(buf, sizeof(buf),
                 "tick=%ld valid=%ld writes=%ld dist=%.2f H=(%.1f,%.1f,%.1f) C=(%.1f,%.1f,%.1f) "
                 "host_pc=%llx host_pawn=%llx client_pid=%ld client_pc=%llx\r\n",
                 (long)g_ticks, (long)g_valid, (long)g_writes, (double)g_last_dist,
                 (double)g_last_h[0], (double)g_last_h[1], (double)g_last_h[2],
                 (double)g_last_c[0], (double)g_last_c[1], (double)g_last_c[2],
                 (unsigned long long)g_host_pc, (unsigned long long)g_host_pawn,
                 (long)g_client_pid, (unsigned long long)g_client_pc);
    if (n <= 0) return;
    h = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                    CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    WriteFile(h, buf, (DWORD)n, &wrote, NULL);
    CloseHandle(h);
}

/* ------------------------------------------------------------ config ini */
static void ini_read(void)
{
    char ini[MAX_PATH * 2];
    char tmp[512];
    HMODULE self = NULL;
    DWORD len;
    char *p;

    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCSTR)&ini_read, &self);
    len = GetModuleFileNameA(self, g_dll_dir, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) { g_dll_dir[0] = 0; return; }
    p = g_dll_dir + len;
    while (p > g_dll_dir && *p != '\\') p--;
    if (p > g_dll_dir) *p = 0;
    snprintf(ini, sizeof(ini), "%s\\nz22_host.ini", g_dll_dir);

    g_align_en = GetPrivateProfileIntA("host", "align", 1, ini);
    GetPrivateProfileStringA("host", "align_th", "2.0", tmp, sizeof(tmp), ini);
    if (tmp[0]) { double t = atof(tmp); if (t > 0.0) g_thresh = (float)t; }
    GetPrivateProfileStringA("host", "open_cmd", "", g_open_cmd, sizeof(g_open_cmd), ini);
    g_open_en = g_open_cmd[0] != 0;
    g_open_delay_ms = GetPrivateProfileIntA("host", "open_delay_ms", 4000, ini);
    g_sm_en = GetPrivateProfileIntA("host", "servermove", 0, ini);
    GetPrivateProfileStringA("host", "servermove_class", "TGATD18PlayerController",
                             g_sm_class, sizeof(g_sm_class), ini);
}

static int load_and_patch_bridge(u64 vtable)
{
    char path[MAX_PATH * 2];
    HANDLE f;
    DWORD sz, got = 0;
    unsigned char *buf;
    u64 data_off, blob_len;
    unsigned char *page;
    size_t i, page_sz;
    u64 leaf;
    u64 slot_addr = vtable + 0x9b0;
    DWORD oldp = 0, tmp;
    int hits = 0;

    snprintf(path, sizeof(path), "%s\\nz22_servermove.bin", g_dll_dir);
    f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) { alog("bridge blob missing: %s", path); return 0; }
    sz = GetFileSize(f, NULL);
    if (sz < 16 || sz > (1u << 20)) { CloseHandle(f); alog("bridge blob bad size %lu", (unsigned long)sz); return 0; }
    buf = (unsigned char *)malloc(sz);
    if (!buf) { CloseHandle(f); return 0; }
    if (!ReadFile(f, buf, sz, &got, NULL) || got != sz) { CloseHandle(f); free(buf); return 0; }
    CloseHandle(f);
    if (memcmp(buf, "NZSM", 4) != 0) { free(buf); alog("bridge blob bad magic"); return 0; }
    memcpy(&data_off, buf + 4, 4);
    memcpy(&blob_len, buf + 8, 4);
    data_off &= 0xffffffffu;
    blob_len &= 0xffffffffu;
    if (blob_len == 0 || 12 + blob_len > (u64)sz) { free(buf); alog("bridge blob bad header"); return 0; }

    page_sz = (size_t)((data_off + blob_len + 0xfff) & ~0xfffULL);
    page = (unsigned char *)VirtualAlloc(NULL, page_sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!page) { free(buf); alog("bridge VirtualAlloc failed"); return 0; }
    memcpy(page, buf + 12, (size_t)blob_len);
    free(buf);
    leaf = (u64)(ULONG_PTR)page;
    for (i = 0; i + 8 <= blob_len; i++) {
        u64 v;
        memcpy(&v, page + i, 8);
        if (v == 0x1122334455667788ULL) {
            u64 rep = leaf + data_off;
            memcpy(page + i, &rep, 8);
            hits++;
            i += 7;
        }
    }
    if (!VirtualProtect((LPVOID)slot_addr, 8, PAGE_READWRITE, &oldp)) {
        alog("bridge VirtualProtect failed err=%lu", (unsigned long)GetLastError());
        return 0;
    }
    *(volatile u64 *)slot_addr = leaf;
    VirtualProtect((LPVOID)slot_addr, 8, oldp, &tmp);
    alog("servermove bridge installed: vtable=%llx slot=%llx -> leaf=%llx data_off=%x placeholders=%d",
         (unsigned long long)vtable, (unsigned long long)slot_addr, (unsigned long long)leaf,
         (unsigned)data_off, hits);
    return 1;
}

static int try_install_bridge(void)
{
    u64 np_ = *(volatile u64 *)(IMG_BASE + RVA_GNAMES);
    int nc = *(volatile int *)(IMG_BASE + RVA_GNAMES + 8);
    u64 data = *(volatile u64 *)(IMG_BASE + RVA_GOBJECTS);
    int count = *(volatile int *)(IMG_BASE + RVA_GOBJECTS + 8);
    char want[160];
    u64 *objs;
    int i;
    u64 vtable = 0;

    if (!np_ || !data || count <= 0 || count > 4000000) return 0;
    snprintf(want, sizeof(want), "Default__%s", g_sm_class);
    objs = (u64 *)data;
    for (i = 0; i < count; i++) {
        u64 o = *(volatile u64 *)(objs + i);
        char nm[64];
        if (o < 0x10000 || o > 0x7ffffffffff0ULL || (o & 7)) continue;
        if (!fname_local(np_, nc, *(volatile int *)(o + 72), nm, sizeof(nm))) continue;
        if (strcmp(nm, want) != 0) continue;
        vtable = *(volatile u64 *)o;
        break;
    }
    if (!vtable || vtable < 0x10000) return 0;
    {
        u64 slot_addr = vtable + 0x9b0;
        u64 cur;
        if (!is_readable(slot_addr, 8)) return 0;
        cur = *(volatile u64 *)slot_addr;
        if (cur != 0x140a9c9a0ULL) {
            alog("bridge slot already patched: vtable=%llx slot=%llx -> %llx",
                 (unsigned long long)vtable, (unsigned long long)slot_addr, (unsigned long long)cur);
            return 1;
        }
        return load_and_patch_bridge(vtable);
    }
}

/* --------------------------------------------------------------- helpers */
static int is_readable(u64 addr, size_t len)
{
    MEMORY_BASIC_INFORMATION mbi;
    u64 base, end;
    if (VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi)) == 0) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return 0;
    base = (u64)(ULONG_PTR)mbi.BaseAddress;
    end = base + mbi.RegionSize;
    return (addr >= base && addr + len <= end);
}

static int rpm_read(HANDLE h, u64 addr, void *buf, size_t n)
{
    SIZE_T got = 0;
    if (!h) return 0;
    return ReadProcessMemory(h, (LPCVOID)addr, buf, n, &got) && got == n;
}

static int fname_local(u64 np_, int nc, int idx, char *out, int outsz)
{
    u64 p;
    const char *s;
    int i;
    if (idx < 0 || idx >= nc || !np_) return 0;
    p = *(volatile u64 *)(np_ + (u64)idx * 8);
    if (p < 0x10000) return 0;
    s = (const char *)(p + 0x14);
    for (i = 0; i < outsz - 1 && i < 63 && s[i]; i++) out[i] = s[i];
    out[i] = 0;
    return i > 0;
}

static int fname_remote(HANDLE h, u64 np_, int nc, int idx, char *out, int outsz)
{
    u64 p = 0;
    char buf[64];
    if (idx < 0 || idx >= nc || !np_) return 0;
    if (!rpm_read(h, np_ + (u64)idx * 8, &p, 8) || p < 0x10000) return 0;
    if (!rpm_read(h, p + 0x14, buf, sizeof(buf))) return 0;
    buf[sizeof(buf) - 1] = 0;
    strncpy(out, buf, (size_t)outsz - 1);
    out[outsz - 1] = 0;
    return out[0] != 0;
}

/* -------------------------------------------------- host (in-process) scan */
static void host_rescan(void)
{
    u64 np_ = *(volatile u64 *)(IMG_BASE + RVA_GNAMES);
    int nc = *(volatile int *)(IMG_BASE + RVA_GNAMES + 8);
    u64 data = *(volatile u64 *)(IMG_BASE + RVA_GOBJECTS);
    int count = *(volatile int *)(IMG_BASE + RVA_GOBJECTS + 8);
    u64 *objs;
    int i;
    u64 first_pc = 0, first_pawn = 0;
    u64 atd_pc = 0, atd_pawn = 0;

    if (!np_ || !data || count <= 0 || count > 4000000) return;
    objs = (u64 *)data;
    for (i = 0; i < count; i++) {
        u64 o = *(volatile u64 *)(objs + i);
        char nm[64];
        u64 cls;
        char cn[64];
        u64 p250, pb9c, pawn;
        int pawn_ok = 0;

        if (o < 0x10000 || o > 0x7ffffffffff0ULL || (o & 7)) continue;
        if (!fname_local(np_, nc, *(volatile int *)(o + 72), nm, sizeof(nm))) continue;
        if (!strstr(nm, "PlayerController")) continue;
        cls = *(volatile u64 *)(o + 80);
        if (cls < 0x10000 || cls > 0x7ffffffffff0ULL) continue;
        if (!fname_local(np_, nc, *(volatile int *)(cls + 72), cn, sizeof(cn))) continue;
        if (!strstr(cn, "PlayerController")) continue;
        if (strncmp(nm, "Default__", 9) == 0) continue;

        p250 = *(volatile u64 *)(o + 0x250);
        pb9c = *(volatile u64 *)(o + 0xb9c);
        pawn = p250 ? p250 : pb9c;
        if (pawn >= 0x10000 && pawn <= 0x7ffffffffff0ULL && (pawn & 7) == 0 &&
            is_readable(pawn + 0x80, 12)) pawn_ok = 1;

        if (!first_pc) { first_pc = o; first_pawn = pawn_ok ? pawn : 0; }
        if (pawn_ok && strstr(cn, "ATD")) { atd_pc = o; atd_pawn = pawn; break; }
    }
    if (atd_pc) { g_host_pc = (LONG64)atd_pc; g_host_pawn = (LONG64)atd_pawn; }
    else if (first_pc) { g_host_pc = (LONG64)first_pc; g_host_pawn = (LONG64)first_pawn; }
}

/* ----------------------------------------------- client (remote) scanning */
static u64 scan_client_pc(HANDLE h)
{
    u64 nh[2], gh[2];
    u64 np_, data;
    int nc, count, i;
    u64 *objs;
    u64 first_pc = 0, atd_pc = 0;
    char *name_cache = NULL;
    u64 name_cache_nc = 0;

    if (!rpm_read(h, IMG_BASE + RVA_GNAMES, nh, 16)) return 0;
    if (!rpm_read(h, IMG_BASE + RVA_GOBJECTS, gh, 16)) return 0;
    np_ = nh[0];
    nc = (int)(u32)nh[1];
    data = gh[0];
    count = (int)(u32)gh[1];
    if (!np_ || !data || count <= 0 || count > 4000000 || nc <= 0 || nc > 4000000) return 0;

    objs = (u64 *)malloc((size_t)count * 8);
    if (!objs) return 0;
    if (!rpm_read(h, data, objs, (size_t)count * 8)) { free(objs); return 0; }

    /* small name cache: pointer array of strings allocated on demand */
    name_cache = (char *)calloc((size_t)nc, 1);
    name_cache_nc = (u64)nc;
    (void)name_cache_nc;
    if (name_cache) {
        /* store index+1 for hits in a parallel u32 array */
        u32 *hit = (u32 *)calloc((size_t)nc, sizeof(u32));
        if (hit) {
            /* we cannot store strings here; fall back to no cache but keep it simple */
            free(hit);
        }
        free(name_cache);
        name_cache = NULL;
    }

    for (i = 0; i < count; i++) {
        u64 o = objs[i];
        int ni = 0, ci = 0;
        char nm[64], cn[64];
        u64 cls = 0, p250 = 0, pb9c = 0, pawn;
        int pawn_ok = 0;

        if (o < 0x10000 || o > 0x7ffffffffff0ULL || (o & 7)) continue;
        if (!rpm_read(h, o + 72, &ni, 4)) continue;
        if (!fname_remote(h, np_, nc, ni, nm, sizeof(nm))) continue;
        if (!strstr(nm, "PlayerController")) continue;
        if (!rpm_read(h, o + 80, &cls, 8) || cls < 0x10000) continue;
        if (!rpm_read(h, cls + 72, &ci, 4)) continue;
        if (!fname_remote(h, np_, nc, ci, cn, sizeof(cn))) continue;
        if (!strstr(cn, "PlayerController")) continue;
        if (strncmp(nm, "Default__", 9) == 0) continue;

        if (!rpm_read(h, o + 0x250, &p250, 8)) continue;
        if (!rpm_read(h, o + 0xb9c, &pb9c, 8)) continue;
        pawn = p250 ? p250 : pb9c;
        if (pawn >= 0x10000 && pawn <= 0x7ffffffffff0ULL && (pawn & 7) == 0) {
            float tmp[3];
            if (rpm_read(h, pawn + 0x80, tmp, 12)) pawn_ok = 1;
        }
        if (pawn_ok) {
            if (strstr(cn, "ATD")) { atd_pc = o; break; }
            if (!first_pc) first_pc = o;
        }
    }
    free(objs);
    return atd_pc ? atd_pc : first_pc;
}

/* --------------------------------------------------------- tick alignment */
int align_tick(void)
{
    DWORD now;
    u64 gw, hpc, pawn;
    float hx, hy, hz;
    HANDLE ch;
    u64 cpc, cp250 = 0, cpb9c = 0, cpawn;
    float cl[3];
    float dx, dy, dz, d2, th;
    static DWORD last_ms = 0, last_scan = 0, last_bad = 0, last_stat = 0, last_log = 0, last_sm = 0;
    static u64 open_world = 0;
    static DWORD open_world_ms = 0;

    InterlockedIncrement(&g_ticks);
    if (!g_installed) return 0;
    now = GetTickCount();
    if ((DWORD)(now - last_ms) < 4) return 0;
    last_ms = now;

    gw = *(volatile u64 *)(IMG_BASE + RVA_GWORLD);
    if (gw != open_world) { open_world = gw; open_world_ms = now; }

    /* optional OPEN via Exec on the game thread (config open_cmd).
       Wait until the engine has a stable world (frontend loaded) to avoid
       calling Exec while the initial map load is still in progress. */
    if (g_open_en && !g_open_done && gw && (DWORD)(now - g_install_ms) >= (DWORD)g_open_delay_ms &&
        g_ticks > 60 && (DWORD)(now - open_world_ms) >= 2000) {
        wchar_t wcmd[600];
        void *glog = *(void **)(IMG_BASE + RVA_GLOG);
        int res;
        g_open_done = 1;
        MultiByteToWideChar(CP_ACP, 0, g_open_cmd, -1, wcmd, 600);
        alog("OPEN begin: eng=%llx this=%llx glog=%p cmd=%s w0=%x wlen=%d",
             (unsigned long long)g_eng, (unsigned long long)(g_eng + 0x60), glog, g_open_cmd,
             (unsigned)wcmd[0], (int)wcslen(wcmd));
        {
            u64 saved_vptr = *(volatile u64 *)g_eng;
            *(volatile u64 *)g_eng = IMG_BASE + VT_RVA;
            res = ((int (*)(void *, const wchar_t *, void *))0x1401d56a60)(
                (void *)(g_eng + 0x60), wcmd, glog);
            *(volatile u64 *)g_eng = saved_vptr;
        }
        alog("OPEN exec: %s -> %d", g_open_cmd, res);
        return 1; /* skip original Tick this frame (world may be switching) */
    }

    /* optional ServerMove bridge install once the map class CDO exists
       (only after a stable world; never scan GObjects during engine startup) */
    if (g_sm_en && !g_sm_done && gw && (DWORD)(now - open_world_ms) >= 2000 &&
        (DWORD)(now - last_sm) > 1000) {
        last_sm = now;
        if (try_install_bridge()) g_sm_done = 1;
    }

    if (gw != g_last_world) {
        g_last_world = gw;
        g_host_pc = 0;
        g_host_pawn = 0;
    }
    if (!g_host_pc) {
        if (gw && (DWORD)(now - open_world_ms) >= 500 && (DWORD)(now - last_scan) > 500) {
            last_scan = now; host_rescan();
        }
    }
    hpc = (u64)g_host_pc;
    if (!hpc) { g_host_pawn = 0; return 0; }
    if (!is_readable(hpc + 0x250, 8) || !is_readable(hpc + 0xb9c, 8)) {
        g_host_pc = 0; g_host_pawn = 0; return 0;
    }
    {
        u64 p250 = *(volatile u64 *)(hpc + 0x250);
        u64 pb9c = *(volatile u64 *)(hpc + 0xb9c);
        pawn = p250 ? p250 : pb9c;
    }
    if (pawn < 0x10000 || pawn > 0x7ffffffffff0ULL || (pawn & 7) || !is_readable(pawn + 0x80, 12)) {
        g_host_pawn = 0;
        if ((DWORD)(now - last_bad) > 3000) { last_bad = now; g_host_pc = 0; }
        return 0;
    }
    g_host_pawn = (LONG64)pawn;
    hx = *(volatile float *)(pawn + 0x80);
    hy = *(volatile float *)(pawn + 0x84);
    hz = *(volatile float *)(pawn + 0x88);

    if (!g_align_en) return 0;
    ch = (HANDLE)g_client_h;
    cpc = (u64)g_client_pc;
    if (!ch || !cpc) return 0;
    if (!rpm_read(ch, cpc + 0x250, &cp250, 8) || !rpm_read(ch, cpc + 0xb9c, &cpb9c, 8)) {
        InterlockedExchange64(&g_client_pc, 0);
        return 0;
    }
    cpawn = cp250 ? cp250 : cpb9c;
    if (cpawn < 0x10000 || cpawn > 0x7ffffffffff0ULL || (cpawn & 7)) return 0;
    if (!rpm_read(ch, cpawn + 0x80, cl, 12)) return 0;
    if (!(cl[0] > -1e6f && cl[0] < 1e6f && cl[1] > -1e6f && cl[1] < 1e6f &&
          cl[2] > -1e6f && cl[2] < 1e6f)) return 0;

    dx = cl[0] - hx; dy = cl[1] - hy; dz = cl[2] - hz;
    d2 = dx * dx + dy * dy + dz * dz;
    g_last_dist = sqrtf(d2);
    g_last_h[0] = hx; g_last_h[1] = hy; g_last_h[2] = hz;
    g_last_c[0] = cl[0]; g_last_c[1] = cl[1]; g_last_c[2] = cl[2];
    g_has_coords = 1;
    InterlockedIncrement(&g_valid);

    th = g_thresh;
    if (d2 > th * th) {
        *(volatile float *)(pawn + 0x80) = cl[0];
        *(volatile float *)(pawn + 0x84) = cl[1];
        *(volatile float *)(pawn + 0x88) = cl[2];
        InterlockedIncrement(&g_writes);
    }

    if ((DWORD)(now - last_stat) > 1000) {
        last_stat = now;
        write_status();
    }
    if ((DWORD)(now - last_log) > 5000) {
        last_log = now;
        alog("status tick=%ld valid=%ld writes=%ld dist=%.2f H=(%.1f,%.1f,%.1f) C=(%.1f,%.1f,%.1f)",
             (long)g_ticks, (long)g_valid, (long)g_writes, (double)g_last_dist,
             (double)hx, (double)hy, (double)hz, (double)cl[0], (double)cl[1], (double)cl[2]);
    }
    return 0;
}

/* naked tick leaf: save regs/xmm, call align_tick, restore, tail-jump to Tick */
__attribute__((naked, used)) static void tick_leaf(void)
{
    __asm__ __volatile__(
        "pushfq\n\t"
        "push %%rax\n\t"
        "push %%rcx\n\t"
        "push %%rdx\n\t"
        "push %%r8\n\t"
        "push %%r9\n\t"
        "push %%r10\n\t"
        "push %%r11\n\t"
        "sub $0x88, %%rsp\n\t"
        "movaps %%xmm0, 0x20(%%rsp)\n\t"
        "movaps %%xmm1, 0x30(%%rsp)\n\t"
        "movaps %%xmm2, 0x40(%%rsp)\n\t"
        "movaps %%xmm3, 0x50(%%rsp)\n\t"
        "movaps %%xmm4, 0x60(%%rsp)\n\t"
        "movaps %%xmm5, 0x70(%%rsp)\n\t"
        "call align_tick\n\t"
        "test %%eax, %%eax\n\t"
        "jnz nz22_skip_tick\n\t"
        "movaps 0x20(%%rsp), %%xmm0\n\t"
        "movaps 0x30(%%rsp), %%xmm1\n\t"
        "movaps 0x40(%%rsp), %%xmm2\n\t"
        "movaps 0x50(%%rsp), %%xmm3\n\t"
        "movaps 0x60(%%rsp), %%xmm4\n\t"
        "movaps 0x70(%%rsp), %%xmm5\n\t"
        "add $0x88, %%rsp\n\t"
        "pop %%r11\n\t"
        "pop %%r10\n\t"
        "pop %%r9\n\t"
        "pop %%r8\n\t"
        "pop %%rdx\n\t"
        "pop %%rcx\n\t"
        "pop %%rax\n\t"
        "popfq\n\t"
        "movabs $0x1407d2030, %%rax\n\t"
        "jmp *%%rax\n\t"
        "nz22_skip_tick:\n\t"
        "movaps 0x20(%%rsp), %%xmm0\n\t"
        "movaps 0x30(%%rsp), %%xmm1\n\t"
        "movaps 0x40(%%rsp), %%xmm2\n\t"
        "movaps 0x50(%%rsp), %%xmm3\n\t"
        "movaps 0x60(%%rsp), %%xmm4\n\t"
        "movaps 0x70(%%rsp), %%xmm5\n\t"
        "add $0x88, %%rsp\n\t"
        "pop %%r11\n\t"
        "pop %%r10\n\t"
        "pop %%r9\n\t"
        "pop %%r8\n\t"
        "pop %%rdx\n\t"
        "pop %%rcx\n\t"
        "pop %%rax\n\t"
        "popfq\n\t"
        "ret\n\t"
        ::: "memory");
}

/* --------------------------------------------------------- worker thread */
static HANDLE find_client_process(DWORD *out_pid)
{
    DWORD self = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe;
    HANDLE found = NULL;
    if (snap == INVALID_HANDLE_VALUE) return NULL;
    pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do {
            if (pe.th32ProcessID == self) continue;
            if (_stricmp(pe.szExeFile, "TGame.exe") != 0) continue;
            {
                HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pe.th32ProcessID);
                int gi[2] = {0, 0};
                u64 eng = 0, vptr = 0;
                if (!h) continue;
                if (rpm_read(h, IMG_BASE + RVA_GIS_CLIENT, gi, 8) && gi[0] == 1 && gi[1] == 0 &&
                    rpm_read(h, IMG_BASE + RVA_GENGINE, &eng, 8) && eng &&
                    rpm_read(h, eng, &vptr, 8) && vptr == IMG_BASE + VT_RVA) {
                    *out_pid = pe.th32ProcessID;
                    found = h;
                    break;
                }
                CloseHandle(h);
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

static void client_finder_loop(void)
{
    u64 last_cw = 0;
    for (;;) {
        if (!g_client_h) {
            DWORD pid = 0;
            HANDLE h = find_client_process(&pid);
            if (h) {
                g_client_pid = (LONG)pid;
                g_client_h = h;
                g_client_pc = 0;
                last_cw = 0;
                alog("client process found pid=%lu", (unsigned long)pid);
            }
        }
        if (g_client_h) {
            u64 cw = 0;
            if (rpm_read((HANDLE)g_client_h, IMG_BASE + RVA_GWORLD, &cw, 8)) {
                if (cw != last_cw) {
                    last_cw = cw;
                    if (g_client_pc) {
                        InterlockedExchange64(&g_client_pc, 0);
                        alog("client world changed -> rescan pc");
                    }
                }
            }
            if (!g_client_pc && g_host_pawn) {
                u64 pc = scan_client_pc((HANDLE)g_client_h);
                if (pc) {
                    InterlockedExchange64(&g_client_pc, (LONG64)pc);
                    alog("client pc=%llx", (unsigned long long)pc);
                }
            }
            if (!g_client_pc) {
                DWORD code = 0;
                if (GetExitCodeProcess((HANDLE)g_client_h, &code) && code != STILL_ACTIVE) {
                    CloseHandle((HANDLE)g_client_h);
                    g_client_h = NULL;
                    g_client_pid = 0;
                    alog("client process exited");
                }
            }
        }
        Sleep(300);
    }
}

static DWORD WINAPI worker(LPVOID unused)
{
    u64 eng = 0;
    int gic, gis;
    u64 slot;
    char env[32];
    DWORD en;
    void *clone;

    (void)unused;
    for (int i = 0; i < 900; i++) {
        eng = *(volatile u64 *)(IMG_BASE + RVA_GENGINE);
        if (eng && *(volatile u64 *)eng == IMG_BASE + VT_RVA) break;
        Sleep(100);
    }
    eng = *(volatile u64 *)(IMG_BASE + RVA_GENGINE);
    if (!eng || *(volatile u64 *)eng != IMG_BASE + VT_RVA) {
        alog("pid=%lu engine not ready; abort", (unsigned long)GetCurrentProcessId());
        return 0;
    }
    gic = *(volatile int *)(IMG_BASE + RVA_GIS_CLIENT);
    gis = *(volatile int *)(IMG_BASE + RVA_GIS_SERVER);
    if (!(gic == 0 && gis == 1)) {
        alog("pid=%lu not host role GIs=(%d,%d) dormant (host dll)", (unsigned long)GetCurrentProcessId(), gic, gis);
        return 0;
    }
    slot = *(volatile u64 *)(IMG_BASE + VT_RVA + TICK_SLOT);
    if (slot != IMG_BASE + TICK_RVA) {
        alog("unexpected tick slot %llx; abort", (unsigned long long)slot);
        return 0;
    }
    ini_read();
    en = GetEnvironmentVariableA("NZ22_ALIGN_TH", env, sizeof(env));
    if (en > 0) {
        double t = atof(env);
        if (t > 0.0) g_thresh = (float)t;
    }
    clone = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!clone) { alog("VirtualAlloc failed"); return 0; }
    memcpy(clone, (void *)(IMG_BASE + VT_RVA), VT_SIZE);
    ((u64 *)clone)[TICK_SLOT / 8] = (u64)(ULONG_PTR)&tick_leaf;
    g_eng = eng;
    g_install_ms = GetTickCount();
    InterlockedExchange64((volatile LONG64 *)eng, (LONG64)(ULONG_PTR)clone);
    g_installed = 1;
    alog("installed host pid=%lu eng=%llx clone=%p leaf=%p align=%d thresh=%.2f open=%d delay=%d cmd=%s servermove=%d class=%s",
         (unsigned long)GetCurrentProcessId(), (unsigned long long)eng, clone,
         (void *)(ULONG_PTR)&tick_leaf, g_align_en, (double)g_thresh,
         g_open_en, g_open_delay_ms, g_open_cmd[0] ? g_open_cmd : "-",
         g_sm_en, g_sm_class);

    client_finder_loop();
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)inst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(inst);
        HANDLE t = CreateThread(NULL, 0, worker, NULL, 0, NULL);
        if (t) CloseHandle(t);
    }
    return TRUE;
}
