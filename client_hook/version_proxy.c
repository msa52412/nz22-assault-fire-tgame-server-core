/*
 * version.dll — x64 sideload proxy for NZ22 TGame.exe (probe build).
 *
 * TGame.exe is TP3-packed and imports only TGameBase.dll#1 on disk, but its
 * plaintext import metadata lists VERSION.dll (VerQueryValueW /
 * GetFileVersionInfoW / GetFileVersionInfoSizeW) and 40+ other DLLs resolved
 * at runtime.  Windows searches the application directory first for ordinary
 * DLLs, so a version.dll placed next to TGame.exe is loaded instead of
 * System32's.
 *
 * Probe behaviour (no game modification):
 *   1. forward all 17 version.dll exports to the real system DLL;
 *   2. on load, write a log line to <root>\logs\run22\proxy_loaded.log;
 *   3. if nz22_hook.dll sits next to this DLL, LoadLibrary it from a worker
 *      thread (never inside loader lock).
 *
 * Build: zig cc -target x86_64-windows-gnu -shared -O2 -o out\version.dll version_proxy.c
 */
#include <windows.h>

static HMODULE g_real = NULL;
static CRITICAL_SECTION g_lock;
static volatile LONG g_lock_ready = 0;

static void ensure_real(void)
{
    if (InterlockedCompareExchange(&g_lock_ready, 1, 0) == 0) {
        InitializeCriticalSection(&g_lock);
    }
    EnterCriticalSection(&g_lock);
    if (!g_real) {
        char path[MAX_PATH];
        UINT n = GetSystemDirectoryA(path, MAX_PATH);
        if (n > 0 && n < MAX_PATH - 16) {
            lstrcatA(path, "\\version.dll");
            g_real = LoadLibraryA(path);
        }
    }
    LeaveCriticalSection(&g_lock);
}

#define FORWARD(ret, name, params, args, fail)                     \
    __declspec(dllexport) ret WINAPI name params                   \
    {                                                              \
        typedef ret (WINAPI *FN) params;                           \
        ensure_real();                                             \
        if (!g_real) return fail;                                  \
        FN fn = (FN)GetProcAddress(g_real, #name);                 \
        if (!fn) return fail;                                      \
        return fn args;                                            \
    }

FORWARD(BOOL,  GetFileVersionInfoA,         (LPCSTR a, DWORD b, DWORD c, LPVOID d), (a,b,c,d), FALSE)
FORWARD(BOOL,  GetFileVersionInfoW,         (LPCWSTR a, DWORD b, DWORD c, LPVOID d), (a,b,c,d), FALSE)
FORWARD(BOOL,  GetFileVersionInfoExA,       (DWORD f, LPCSTR a, DWORD b, DWORD c, LPVOID d), (f,a,b,c,d), FALSE)
FORWARD(BOOL,  GetFileVersionInfoExW,       (DWORD f, LPCWSTR a, DWORD b, DWORD c, LPVOID d), (f,a,b,c,d), FALSE)
FORWARD(DWORD, GetFileVersionInfoSizeA,     (LPCSTR a, LPDWORD b), (a,b), 0)
FORWARD(DWORD, GetFileVersionInfoSizeW,     (LPCWSTR a, LPDWORD b), (a,b), 0)
FORWARD(DWORD, GetFileVersionInfoSizeExA,   (DWORD f, LPCSTR a, LPDWORD b), (f,a,b), 0)
FORWARD(DWORD, GetFileVersionInfoSizeExW,   (DWORD f, LPCWSTR a, LPDWORD b), (f,a,b), 0)
FORWARD(BOOL,  GetFileVersionInfoByHandle,  (DWORD f, HANDLE h, DWORD b, DWORD c, LPVOID d), (f,h,b,c,d), FALSE)
FORWARD(DWORD, VerFindFileA,                (DWORD f, LPSTR a, LPSTR b, LPSTR c, LPSTR d, PUINT e, LPSTR g, PUINT h), (f,a,b,c,d,e,g,h), 0)
FORWARD(DWORD, VerFindFileW,                (DWORD f, LPWSTR a, LPWSTR b, LPWSTR c, LPWSTR d, PUINT e, LPWSTR g, PUINT h), (f,a,b,c,d,e,g,h), 0)
FORWARD(DWORD, VerInstallFileA,             (DWORD f, LPSTR a, LPSTR b, LPSTR c, LPSTR d, LPSTR e, LPSTR g, PUINT h), (f,a,b,c,d,e,g,h), 0)
FORWARD(DWORD, VerInstallFileW,             (DWORD f, LPWSTR a, LPWSTR b, LPWSTR c, LPWSTR d, LPWSTR e, LPWSTR g, PUINT h), (f,a,b,c,d,e,g,h), 0)
FORWARD(DWORD, VerLanguageNameA,            (DWORD w, LPSTR a, DWORD b), (w,a,b), 0)
FORWARD(DWORD, VerLanguageNameW,            (DWORD w, LPWSTR a, DWORD b), (w,a,b), 0)
FORWARD(BOOL,  VerQueryValueA,              (LPCVOID a, LPCSTR b, LPVOID* c, PUINT d), (a,b,c,d), FALSE)
FORWARD(BOOL,  VerQueryValueW,              (LPCVOID a, LPCWSTR b, LPVOID* c, PUINT d), (a,b,c,d), FALSE)

static void log_line(const char *msg)
{
    char dll[MAX_PATH];
    char path[MAX_PATH * 2];
    HMODULE self = NULL;
    DWORD len;
    HANDLE h;
    DWORD wrote = 0;

    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCSTR)&log_line, &self);
    len = GetModuleFileNameA(self, dll, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return;
    /* dll = ...\client\Binaries\Win64\version.dll -> root = up 3 */
    char *p = dll + len;
    int ups = 0;
    while (p > dll && ups < 4) {
        p--;
        if (*p == '\\') ups++;
    }
    if (ups < 4) return;
    *p = 0; /* points at the backslash before Win64 */
    wsprintfA(path, "%s\\logs\\run22\\proxy_loaded.log", dll);
    h = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                    OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    SetFilePointer(h, 0, NULL, FILE_END);
    WriteFile(h, msg, (DWORD)lstrlenA(msg), &wrote, NULL);
    CloseHandle(h);
}

static DWORD WINAPI worker(LPVOID unused)
{
    char buf[512];
    char dll[MAX_PATH];
    char role[32];
    const char *target = NULL;
    char *slash;
    HMODULE hook;
    DWORD pid = GetCurrentProcessId();

    (void)unused;
    wsprintfA(buf, "[%lu] version.dll proxy loaded pid=%lu\r\n", (unsigned long)GetTickCount(), (unsigned long)pid);
    log_line(buf);

    role[0] = 0;
    GetEnvironmentVariableA("NZ22_HOOK_ROLE", role, sizeof(role));
    if (lstrcmpiA(role, "host") == 0) target = "nz22_host.dll";
    else if (lstrcmpiA(role, "client") == 0) target = "nz22_client.dll";
    wsprintfA(buf, "[%lu] NZ22_HOOK_ROLE=%s target=%s\r\n",
              (unsigned long)GetTickCount(), role[0] ? role : "(unset)", target ? target : "(none)");
    log_line(buf);
    if (!target) return 0;

    /* optional hook module next to this DLL */
    GetModuleFileNameA(NULL, dll, MAX_PATH);
    slash = dll;
    while (*slash) slash++;
    while (slash > dll && *slash != '\\') slash--;
    if (slash > dll) {
        *slash = 0;
        lstrcatA(dll, "\\");
        lstrcatA(dll, target);
        hook = LoadLibraryA(dll);
        wsprintfA(buf, "[%lu] LoadLibrary(%s) -> %p err=%lu\r\n",
                  (unsigned long)GetTickCount(), target, (void *)hook, (unsigned long)GetLastError());
        log_line(buf);
    }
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
