import io

p = r'D:\nz22\client_hook\nz22_hook.c'
s = open(p, encoding='utf-8').read()
old_start = s.index('static int mem_readable(const void *addr, size_t len)')
old_end = s.index('static unsigned long long mod_base_size(HMODULE m)')
new_block = r'''typedef struct { unsigned long long base, end; int readable; } Region;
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
        g_regions[n].base = (unsigned long long)mbi.BaseAddress;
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
    if (i < 0) return 0;
    if (!g_regions[i].readable) return 0;
    if (end <= g_regions[i].end) return 1;
    while (a < end) {
        i = region_of(a);
        if (i < 0 || !g_regions[i].readable) return 0;
        a = g_regions[i].end;
    }
    return 1;
}

'''
s = s[:old_start] + new_block + s[old_end:]
s = s.replace('    logf("scan start");', '    region_build();\n    logf("scan start regions=%d", g_nregions);')
open(p, 'w', encoding='utf-8').write(s)
print('patched')
