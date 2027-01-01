/*
 * nz22_client.dll — client-side layer for NZ22 TGame.exe (GIsClient=1, GIsServer=0).
 *
 * Loaded by version.dll proxy only when NZ22_HOOK_ROLE=client.  Reads its own
 * config file nz22_client.ini ([client] + [patch.<name>] sections) next to the
 * DLL and logs to logs/run22/nz22_client.log.
 *
 * Layers (client only; host patches live in nz22_host.dll / nz22_host.ini and
 * are NOT touched here):
 *   1. static patch layer (default): declarative memory patches from
 *      nz22_client.ini [patch.<name>] sections — rva/addr + expect verify +
 *      bytes replace + optional self-heal every heal_ms.
 *   2. client game-thread tick: clone GEngine vtable and replace the Tick slot
 *      (+648, RVA 0x7d2030) with a naked leaf; each engine tick the leaf calls
 *      nz22_client_tick() (heal checks + hot-exec layer tick) then tail-jumps to
 *      the original Tick.
 *   3. hot-exec layer: LoadLibrary(<dll_dir>\nz22_client_rpc.dll) and call its
 *      exported nz22_client_rpc_tick() from nz22_client_tick().
 *
 * Exports:
 *   nz22_client_state(u64 out[8]) — read-only status for the RPC STATUS command.
 *
 * Build:
 *   zig cc -target x86_64-windows-gnu -shared -O2 -o out/nz22_client.dll nz22_client.c
 */
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

typedef unsigned long long u64;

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
#define EXEC_RVA        0x1d56a60

#define MAX_PATCHES     32
#define MAX_PATCH_BYTES 64

typedef struct {
    char name[48];
    u64 addr;
    unsigned char expect[MAX_PATCH_BYTES];
    int expect_len;                 /* 0 = no verification */
    unsigned char bytes[MAX_PATCH_BYTES];
    int len;
    int heal;
    int applied;
    int heals;
} Patch;

static Patch g_patches[MAX_PATCHES];
static int g_patch_count = 0;
static volatile LONG g_patch_ok = 0;
static volatile LONG g_heals = 0;

static int g_enabled = 1;
static int g_tickhook = 1;
static int g_rpc = 1;
static int g_heal_ms = 1000;
static char g_rpc_dll[128] = "nz22_client_rpc.dll";
static char g_dll_dir[MAX_PATH] = "";

static volatile LONG g_installed = 0;
static volatile LONG g_ticks = 0;
static volatile LONG g_world_changes = 0;
static volatile LONG g_rpc_loaded = 0;
static volatile LONG g_tickhook_ok = 0;
static u64 g_eng = 0;
static u64 g_world = 0;
static DWORD g_install_ms = 0;
static void (*g_rpc_tick)(void) = NULL;

/* one-shot unlock-all-traps per entered map */
static int g_auto_trap_unlock = 1;
static u64 g_auto_world = 0;
static DWORD g_auto_world_ms = 0;
static DWORD g_auto_handler_ms = 0;
static DWORD g_auto_last_try_ms = 0;
static u64 g_auto_pc = 0;
static u64 g_auto_handler = 0;
static int g_auto_trap_done = 0;
static int g_auto_console_sent = 0;
static int g_auto_fallback_logged = 0;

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

static void clog(const char *fmt, ...)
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
    snprintf(path, sizeof(path), "%s\\logs\\run22\\nz22_client.log", root);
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

static void dll_dir(char *out, DWORD outsz)
{
    char dll[MAX_PATH];
    HMODULE self = NULL;
    DWORD len;
    char *p;

    out[0] = 0;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCSTR)&dll_dir, &self);
    len = GetModuleFileNameA(self, dll, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return;
    p = dll + len;
    while (p > dll && *p != '\\') p--;
    if (p > dll) *p = 0;
    lstrcpynA(out, dll, (int)outsz);
}

/* ------------------------------------------------------------- static patch */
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

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* parse "AA BB 0xCC,DD" -> bytes; returns count, -1 on bad input */
static int parse_hex(const char *s, unsigned char *out, int maxlen)
{
    int n = 0;
    if (!s) return 0;
    while (*s) {
        int hi, lo;
        while (*s == ' ' || *s == '\t' || *s == ',' || *s == '\r' || *s == '\n') s++;
        if (!*s) break;
        if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
        hi = hexval((unsigned char)s[0]);
        if (hi < 0) return -1;
        lo = hexval((unsigned char)s[1]);
        if (lo < 0) return -1;
        if (n >= maxlen) return -1;
        out[n++] = (unsigned char)((hi << 4) | lo);
        s += 2;
    }
    return n;
}

static int patch_write(u64 addr, const unsigned char *bytes, int len)
{
    u64 start = addr & ~0xfffULL;
    u64 end = (addr + (u64)len + 0xfffULL) & ~0xfffULL;
    size_t sz = (size_t)(end - start);
    DWORD oldp = 0, tmp = 0;

    if (!VirtualProtect((LPVOID)start, sz, PAGE_EXECUTE_READWRITE, &oldp)) return 0;
    memcpy((void *)addr, bytes, (size_t)len);
    VirtualProtect((LPVOID)start, sz, oldp, &tmp);
    FlushInstructionCache(GetCurrentProcess(), (LPCVOID)addr, (SIZE_T)len);
    return 1;
}

static int apply_patch(Patch *p, int is_heal)
{
    if (!is_readable(p->addr, (size_t)p->len)) {
        clog("patch[%s] addr %llx not readable; skip", p->name, (unsigned long long)p->addr);
        return 0;
    }
    if (p->expect_len && memcmp((const void *)p->addr, p->expect, (size_t)p->expect_len) != 0) {
        unsigned char cur[4] = {0, 0, 0, 0};
        int show = p->expect_len < 4 ? p->expect_len : 4;
        memcpy(cur, (const void *)p->addr, (size_t)show);
        clog("patch[%s] expect mismatch at %llx (got %02x %02x %02x %02x ...); skip%s",
             p->name, (unsigned long long)p->addr,
             (unsigned)cur[0], (unsigned)cur[1], (unsigned)cur[2], (unsigned)cur[3],
             is_heal ? " (heal)" : "");
        return 0;
    }
    if (memcmp((const void *)p->addr, p->bytes, (size_t)p->len) == 0) {
        p->applied = 1;
        return 1;
    }
    if (!patch_write(p->addr, p->bytes, p->len)) {
        clog("patch[%s] write failed at %llx err=%lu", p->name,
             (unsigned long long)p->addr, (unsigned long)GetLastError());
        return 0;
    }
    if (memcmp((const void *)p->addr, p->bytes, (size_t)p->len) != 0) {
        clog("patch[%s] verify failed after write at %llx", p->name, (unsigned long long)p->addr);
        return 0;
    }
    p->applied = 1;
    if (is_heal) {
        p->heals++;
        InterlockedIncrement(&g_heals);
        clog("patch[%s] healed at %llx (%d bytes)", p->name, (unsigned long long)p->addr, p->len);
    } else {
        clog("patch[%s] applied at %llx len=%d verify=%d heal=%d",
             p->name, (unsigned long long)p->addr, p->len, p->expect_len > 0 ? 1 : 0, p->heal);
    }
    return 1;
}

static void patches_load(void)
{
    char ini[MAX_PATH * 2];
    char names[4096];
    char *p;
    int total = 0, applied = 0;

    snprintf(ini, sizeof(ini), "%s\\nz22_client.ini", g_dll_dir);
    memset(names, 0, sizeof(names));
    GetPrivateProfileSectionNamesA(names, sizeof(names), ini);
    for (p = names; *p; p += strlen(p) + 1) {
        char tmp[512];
        char hexs[1024];
        int hexn;
        Patch pt;

        if (strncmp(p, "patch.", 6) != 0) continue;
        if (g_patch_count >= MAX_PATCHES) { clog("patches: too many (>%d); stop", MAX_PATCHES); break; }
        if (GetPrivateProfileIntA(p, "enabled", 1, ini) == 0) continue;

        memset(&pt, 0, sizeof(pt));
        lstrcpynA(pt.name, p + 6, sizeof(pt.name));

        GetPrivateProfileStringA(p, "rva", "", tmp, sizeof(tmp), ini);
        if (tmp[0]) {
            u64 rva = (u64)strtoull(tmp, NULL, 0);
            pt.addr = IMG_BASE + rva;
        } else {
            GetPrivateProfileStringA(p, "addr", "", tmp, sizeof(tmp), ini);
            if (tmp[0]) pt.addr = (u64)strtoull(tmp, NULL, 0);
        }
        if (!pt.addr) {
            clog("patch[%s] missing rva/addr; skip", pt.name);
            continue;
        }

        GetPrivateProfileStringA(p, "expect", "", hexs, sizeof(hexs), ini);
        hexn = parse_hex(hexs, pt.expect, MAX_PATCH_BYTES);
        if (hexn < 0) { clog("patch[%s] bad expect hex; skip", pt.name); continue; }
        pt.expect_len = hexn;

        GetPrivateProfileStringA(p, "bytes", "", hexs, sizeof(hexs), ini);
        hexn = parse_hex(hexs, pt.bytes, MAX_PATCH_BYTES);
        if (hexn <= 0) { clog("patch[%s] missing/bad bytes hex; skip", pt.name); continue; }
        pt.len = hexn;
        if (pt.expect_len > 0 && pt.expect_len != pt.len) {
            clog("patch[%s] expect len %d != bytes len %d; skip", pt.name, pt.expect_len, pt.len);
            continue;
        }
        pt.heal = GetPrivateProfileIntA(p, "heal", 1, ini);
        g_patches[g_patch_count++] = pt;
        total++;
    }

    for (int i = 0; i < g_patch_count; i++) {
        if (apply_patch(&g_patches[i], 0)) applied++;
    }
    InterlockedExchange(&g_patch_ok, (LONG)applied);
    clog("static patches: total=%d applied=%d", total, applied);
}

static void patches_heal(void)
{
    int ok = 0;
    for (int i = 0; i < g_patch_count; i++) {
        if (g_patches[i].heal) apply_patch(&g_patches[i], 1);
        if (g_patches[i].applied) ok++;
    }
    InterlockedExchange(&g_patch_ok, (LONG)ok);
}

static int run_client_exec(const char *cmd)
{
    u64 eng = *(volatile u64 *)(IMG_BASE + RVA_GENGINE);
    u64 glog = *(volatile u64 *)(IMG_BASE + RVA_GLOG);
    wchar_t wcmd[64];
    u64 saved;
    int res;

    if (!eng) return -10;
    if (MultiByteToWideChar(CP_ACP, 0, cmd, -1, wcmd, 64) <= 0) return -11;
    saved = *(volatile u64 *)eng;
    *(volatile u64 *)eng = IMG_BASE + VT_RVA;
    res = ((int (*)(void *, const wchar_t *, void *))(IMG_BASE + EXEC_RVA))(
        (void *)(eng + 0x60), wcmd, (void *)glog);
    *(volatile u64 *)eng = saved;
    return res;
}

#define RVA_PC_CONSOLE_COMMAND 0x6f3e00

static int fname_local(u64 np_, int nc, int idx, char *out, int outsz)
{
    u64 p;
    const char *s;
    int i;
    if (idx < 0 || idx >= nc || !np_) return 0;
    p = *(volatile u64 *)(np_ + (u64)idx * 8);
    if (p < 0x10000 || !is_readable(p + 0x14, 64)) return 0;
    s = (const char *)(p + 0x14);
    for (i = 0; i < outsz - 1 && i < 63 && s[i]; i++) out[i] = s[i];
    out[i] = 0;
    return i > 0;
}

/* find local ATD PlayerController via GEngine->GamePlayers[0]->Actor */
static u64 get_local_atd_pc(void)
{
    u64 eng = *(volatile u64 *)(IMG_BASE + RVA_GENGINE);
    u64 lp_arr, lp, pc, cls, np_;
    int count, nc, ci;
    char cn[64];

    if (!eng || !is_readable(eng + 0x698, 12)) return 0;
    lp_arr = *(volatile u64 *)(eng + 0x698);
    count = *(volatile int *)(eng + 0x6a0);
    if (!lp_arr || count <= 0 || count > 32 || !is_readable(lp_arr, 8)) return 0;
    lp = *(volatile u64 *)lp_arr;
    if (!lp || lp < 0x10000 || !is_readable(lp + 0x68, 8)) return 0;
    pc = *(volatile u64 *)(lp + 0x68);
    if (!pc || pc < 0x10000 || (pc & 7) || !is_readable(pc + 0x50, 8)) return 0;
    cls = *(volatile u64 *)(pc + 0x50);
    if (!cls || cls < 0x10000 || !is_readable(cls + 0x48, 4)) return 0;
    np_ = *(volatile u64 *)(IMG_BASE + RVA_GNAMES);
    nc = *(volatile int *)(IMG_BASE + RVA_GNAMES + 8);
    ci = *(volatile int *)(cls + 0x48);
    if (!fname_local(np_, nc, ci, cn, sizeof(cn))) return 0;
    if (!strstr(cn, "ATD") || !strstr(cn, "PlayerController")) return 0;
    return pc;
}

/* call APlayerController::ConsoleCommand(FString& Cmd, UBOOL bWriteToLog) on game thread */
static void call_pc_console_command(u64 pc, const wchar_t *wcmd)
{
    typedef struct { wchar_t *data; int num; int max; } UString;
    typedef void *(*console_fn)(void *self, void *out, void *cmd, int write_log);
    UString cmd, out;
    int len = lstrlenW(wcmd);
    cmd.data = (wchar_t *)wcmd;
    cmd.num = len + 1;
    cmd.max = len + 1;
    out.data = 0;
    out.num = 0;
    out.max = 0;
    ((console_fn)(IMG_BASE + RVA_PC_CONSOLE_COMMAND))((void *)pc, &out, &cmd, 1);
}

#define PC_MY_TRAP_HANDLER_OFF 0x1244
#define HANDLER_UNLOCK_FLAG_OFF 0x250
#define HANDLER_ENTRIES_OFF 0x2cc
#define TRAP_ENTRY_SIZE 0x40
#define TRAP_ENTRY_LOCKED_OFF 0x34

static u64 get_pc_trap_handler(u64 pc)
{
    u64 h;
    if (!pc || !is_readable(pc + PC_MY_TRAP_HANDLER_OFF, 8)) return 0;
    h = *(volatile u64 *)(pc + PC_MY_TRAP_HANDLER_OFF);
    if (!h || h < 0x10000 || (h & 7) || !is_readable(h + HANDLER_ENTRIES_OFF, 16)) return 0;
    return h;
}

static int handler_entries_locked(u64 h)
{
    u64 arr;
    int cnt, i, n = 0;
    if (!h || !is_readable(h + HANDLER_ENTRIES_OFF, 16)) return -1;
    arr = *(volatile u64 *)(h + HANDLER_ENTRIES_OFF);
    cnt = *(volatile int *)(h + HANDLER_ENTRIES_OFF + 8);
    if (!arr || cnt <= 0 || cnt > 256 || !is_readable(arr, (size_t)cnt * TRAP_ENTRY_SIZE)) return -1;
    for (i = 0; i < cnt; i++)
        if (*(volatile unsigned char *)(arr + (u64)i * TRAP_ENTRY_SIZE + TRAP_ENTRY_LOCKED_OFF)) n++;
    return n;
}

static void handler_force_unlock_entries(u64 h)
{
    u64 arr;
    int cnt, i;
    if (!h || !is_readable(h + HANDLER_ENTRIES_OFF, 16)) return;
    arr = *(volatile u64 *)(h + HANDLER_ENTRIES_OFF);
    cnt = *(volatile int *)(h + HANDLER_ENTRIES_OFF + 8);
    if (!arr || cnt <= 0 || cnt > 256 || !is_readable(arr, (size_t)cnt * TRAP_ENTRY_SIZE)) return;
    for (i = 0; i < cnt; i++)
        *(volatile unsigned char *)(arr + (u64)i * TRAP_ENTRY_SIZE + TRAP_ENTRY_LOCKED_OFF) = 0;
    if (is_readable(h + HANDLER_UNLOCK_FLAG_OFF, 1))
        *(volatile unsigned char *)(h + HANDLER_UNLOCK_FLAG_OFF) = 1;
}

/* ------------------------------------------------------- game-thread tick */
int nz22_client_tick(void)
{
    DWORD now;
    static DWORD last_ms = 0, last_heal = 0;
    u64 w;

    InterlockedIncrement(&g_ticks);
    if (!g_installed) return 0;
    now = GetTickCount();
    if ((DWORD)(now - last_ms) < 4) return 0;
    last_ms = now;

    w = *(volatile u64 *)(IMG_BASE + RVA_GWORLD);
    if (w != g_world) {
        g_world = w;
        InterlockedIncrement(&g_world_changes);
    }
    if (g_auto_trap_unlock) {
        if (w != g_auto_world) {
            g_auto_world = w;
            g_auto_world_ms = now;
            g_auto_last_try_ms = 0;
            g_auto_pc = 0;
            g_auto_handler = 0;
            g_auto_handler_ms = 0;
            g_auto_trap_done = 0;
            g_auto_console_sent = 0;
            g_auto_fallback_logged = 0;
        }
        if (w) {
            u64 pc = get_local_atd_pc();
            u64 h = pc ? get_pc_trap_handler(pc) : 0;
            if (pc && h) {
                int locked, before;
                if (g_auto_handler != h) {
                    g_auto_handler = h;
                    g_auto_handler_ms = now;
                    g_auto_console_sent = 0;
                    g_auto_fallback_logged = 0;
                    g_auto_last_try_ms = 0;
                    clog("auto trap unlock: PC=%llx handler=%llx world=%llx",
                         (unsigned long long)pc, (unsigned long long)h, (unsigned long long)w);
                }
                if (!g_auto_console_sent) {
                    g_auto_console_sent = 1;
                    call_pc_console_command(pc, L"SetTrapLimit");
                    clog("auto SetTrapLimit sent via PC=%llx handler=%llx",
                         (unsigned long long)pc, (unsigned long long)h);
                    g_auto_last_try_ms = now;
                }
                if ((DWORD)(now - g_auto_last_try_ms) >= 200) {
                    g_auto_last_try_ms = now;
                    if (is_readable(h + HANDLER_UNLOCK_FLAG_OFF, 1))
                        *(volatile unsigned char *)(h + HANDLER_UNLOCK_FLAG_OFF) = 1;
                    before = handler_entries_locked(h);
                    if (before != 0) {
                        handler_force_unlock_entries(h);
                        locked = handler_entries_locked(h);
                        if (!g_auto_fallback_logged) {
                            g_auto_fallback_logged = 1;
                            clog("auto trap unlock: enforce bLocked=false (before=%d after=%d handler=%llx)",
                                 before, locked, (unsigned long long)h);
                        }
                    } else if (!g_auto_fallback_logged) {
                        g_auto_fallback_logged = 1;
                        clog("auto trap unlock: all entries unlocked (handler=%llx)",
                             (unsigned long long)h);
                    }
                }
            } else {
                g_auto_handler = 0;
            }
        }
    }
    if (g_heal_ms > 0 && g_patch_count > 0 && (DWORD)(now - last_heal) >= (DWORD)g_heal_ms) {
        last_heal = now;
        patches_heal();
    }
    if (g_rpc_tick) g_rpc_tick();
    return 0;
}

/* naked tick leaf: save regs/xmm, call nz22_client_tick, restore, tail-jump to Tick */
__attribute__((naked, used)) static void client_tick_leaf(void)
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
        "call nz22_client_tick\n\t"
        "test %%eax, %%eax\n\t"
        "jnz nz22_client_skip_tick\n\t"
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
        "nz22_client_skip_tick:\n\t"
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

static int install_tick_hook(void)
{
    u64 *slotp = (u64 *)(IMG_BASE + VT_RVA + TICK_SLOT);
    u64 slot = *slotp;
    DWORD oldp = 0, tmp = 0;

    if (slot == (u64)(ULONG_PTR)&client_tick_leaf) {
        g_installed = 1;
        InterlockedExchange(&g_tickhook_ok, 1);
        return 1;
    }
    if (slot != IMG_BASE + TICK_RVA) {
        clog("unexpected tick slot %llx (want %llx); tickhook skipped",
             (unsigned long long)slot, (unsigned long long)(IMG_BASE + TICK_RVA));
        return 0;
    }
    /* Patch the Tick slot of the real GEngine vtable in place (process-private
       COW page).  Do NOT clone the vtable: host-side align (nz22_host.dll) finds
       the client process by checking GEngine->vptr == IMG_BASE+VT_RVA. */
    if (!VirtualProtect(slotp, 8, PAGE_READWRITE, &oldp)) {
        clog("tickhook VirtualProtect failed err=%lu", (unsigned long)GetLastError());
        return 0;
    }
    *slotp = (u64)(ULONG_PTR)&client_tick_leaf;
    VirtualProtect(slotp, 8, oldp, &tmp);
    FlushInstructionCache(GetCurrentProcess(), (LPCVOID)slotp, 8);
    g_install_ms = GetTickCount();
    InterlockedExchange(&g_installed, 1);
    InterlockedExchange(&g_tickhook_ok, 1);
    clog("client tickhook installed pid=%lu eng=%llx vtable=%llx slot=%llx leaf=%p (vptr unchanged)",
         (unsigned long)GetCurrentProcessId(), (unsigned long long)g_eng,
         (unsigned long long)(IMG_BASE + VT_RVA),
         (unsigned long long)(IMG_BASE + VT_RVA + TICK_SLOT),
         (void *)(ULONG_PTR)&client_tick_leaf);
    return 1;
}

static void load_rpc(void)
{
    char path[MAX_PATH * 2];
    HMODULE m;
    FARPROC fn;

    if (!g_rpc || !g_rpc_dll[0]) return;
    snprintf(path, sizeof(path), "%s\\%s", g_dll_dir, g_rpc_dll);
    m = LoadLibraryA(path);
    if (!m) {
        clog("rpc load failed: %s err=%lu", path, (unsigned long)GetLastError());
        return;
    }
    fn = GetProcAddress(m, "nz22_client_rpc_tick");
    if (!fn) {
        clog("rpc load ok but export nz22_client_rpc_tick missing: %s", path);
        return;
    }
    g_rpc_tick = (void (*)(void))fn;
    InterlockedExchange(&g_rpc_loaded, 1);
    clog("rpc loaded: %s tick=%p", path, (void *)fn);
}

/* read-only state for nz22_client_rpc.dll STATUS:
 * [0]=ticks [1]=patch_total [2]=patch_applied [3]=heals [4]=world
 * [5]=rpc_loaded [6]=tickhook_ok [7]=pid */
__declspec(dllexport) void __cdecl nz22_client_state(u64 out[8])
{
    if (!out) return;
    out[0] = (u64)(LONG)g_ticks;
    out[1] = (u64)g_patch_count;
    out[2] = (u64)(LONG)g_patch_ok;
    out[3] = (u64)(LONG)g_heals;
    out[4] = g_world;
    out[5] = (u64)(LONG)g_rpc_loaded;
    out[6] = (u64)(LONG)g_tickhook_ok;
    out[7] = (u64)GetCurrentProcessId();
}

static void ini_read(void)
{
    char ini[MAX_PATH * 2];
    snprintf(ini, sizeof(ini), "%s\\nz22_client.ini", g_dll_dir);
    g_enabled = GetPrivateProfileIntA("client", "enabled", 1, ini);
    g_tickhook = GetPrivateProfileIntA("client", "tickhook", 1, ini);
    g_rpc = GetPrivateProfileIntA("client", "rpc", 1, ini);
    g_auto_trap_unlock = GetPrivateProfileIntA("client", "auto_trap_unlock", 1, ini);
    g_heal_ms = GetPrivateProfileIntA("client", "heal_ms", 1000, ini);
    GetPrivateProfileStringA("client", "rpc_dll", "nz22_client_rpc.dll",
                             g_rpc_dll, sizeof(g_rpc_dll), ini);
}

static DWORD WINAPI worker(LPVOID unused)
{
    u64 eng = 0;
    int gic, gis;

    (void)unused;
    dll_dir(g_dll_dir, sizeof(g_dll_dir));
    if (!g_dll_dir[0]) return 0;
    ini_read();

    for (int i = 0; i < 900; i++) {
        eng = *(volatile u64 *)(IMG_BASE + RVA_GENGINE);
        if (eng && *(volatile u64 *)eng == IMG_BASE + VT_RVA) break;
        Sleep(100);
    }
    eng = *(volatile u64 *)(IMG_BASE + RVA_GENGINE);
    if (!eng || *(volatile u64 *)eng != IMG_BASE + VT_RVA) {
        clog("pid=%lu engine not ready; abort", (unsigned long)GetCurrentProcessId());
        return 0;
    }
    gic = *(volatile int *)(IMG_BASE + RVA_GIS_CLIENT);
    gis = *(volatile int *)(IMG_BASE + RVA_GIS_SERVER);
    if (!(gic == 1 && gis == 0)) {
        clog("pid=%lu not client role GIs=(%d,%d) dormant (client dll)",
             (unsigned long)GetCurrentProcessId(), gic, gis);
        return 0;
    }
    if (!g_enabled) {
        clog("client hook disabled by ini pid=%lu", (unsigned long)GetCurrentProcessId());
        return 0;
    }
    g_eng = eng;
    g_world = *(volatile u64 *)(IMG_BASE + RVA_GWORLD);
    clog("client hook loaded pid=%lu GIs=(1,0) tickhook=%d rpc=%d heal_ms=%d",
         (unsigned long)GetCurrentProcessId(), g_tickhook, g_rpc, g_heal_ms);

    patches_load();
    if (g_tickhook) install_tick_hook();
    if (g_rpc) load_rpc();
    if (g_installed) {
        clog("client ready: ticks=0 static=%d rpc=%d",
             g_patch_count, (int)g_rpc_loaded);
    }
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(inst);
        HANDLE t = CreateThread(NULL, 0, worker, NULL, 0, NULL);
        if (t) CloseHandle(t);
    }
    return TRUE;
}
