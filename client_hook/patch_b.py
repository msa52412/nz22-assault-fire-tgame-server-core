import re

p = r'D:\nz22\client_hook\nz22_hook.c'
s = open(p, encoding='utf-8').read()

start = s.index('/* ---------------- stage B')
end = s.index('static DWORD WINAPI init_thread')

new_block = r'''/* ---------------- stage B: GNames + object name probe ---------------- */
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

'''
s = s[:start] + new_block + s[end:]
open(p, 'w', encoding='utf-8').write(s)
print('ok')
