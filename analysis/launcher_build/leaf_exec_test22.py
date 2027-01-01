"""Leaf v2: run one engine Exec command on the game thread (TGEngine Tick call site).

Same self-restoring vptr leaf as leaf_tick_test22.py, plus:
  - restore GEngine vptr
  - call UTGEngine::Exec(this=GEngine, InWorld=GWorld, Cmd=TCHAR*, Ar=GLog)
  - store return value in ctrl+0x10
  - tail-jump to Tick
Usage: leaf_exec_test22.py <pid> "<command>"
"""
import ctypes, struct, sys, time
from ctypes import wintypes

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.OpenProcess.restype = wintypes.HANDLE
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.ReadProcessMemory.restype = wintypes.BOOL
k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.WriteProcessMemory.restype = wintypes.BOOL
k32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.VirtualAllocEx.restype = ctypes.c_void_p
k32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
k32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
k32.CloseHandle.argtypes = [wintypes.HANDLE]

BASE = 0x140000000
RVA_GENGINE, RVA_GWORLD, RVA_GLOG = 0x327b6f0, 0x327f810, 0x3135028
VT_RVA, VT_SIZE, TICK_SLOT, TICK_RVA, RET_RVA = 0x2c17ab0, 984, 648, 0x7d2030, 0x14a5012
EXEC_RVA = 0x1d56a60          # UTGEngine::Exec
TICK_PREFIX = bytes.fromhex('488bc45741544155415641574881ec4003000048c78424c0020000feffffff48')
CALLSITE = bytes.fromhex('ff9088020000')

pid = int(sys.argv[1]); cmd = sys.argv[2] if len(sys.argv) > 2 else 'STAT'
h = k32.OpenProcess(0x001F0FFF, False, pid)
if not h: raise SystemExit('OpenProcess %d' % ctypes.get_last_error())
got = ctypes.c_size_t(0)
def rd(a, n):
    b = ctypes.create_string_buffer(n)
    if not k32.ReadProcessMemory(h, ctypes.c_void_p(a), b, n, ctypes.byref(got)) or got.value != n: raise OSError('read %#x' % a)
    return b.raw
def wr(a, data):
    b = ctypes.create_string_buffer(data, len(data))
    if not k32.WriteProcessMemory(h, ctypes.c_void_p(a), b, len(data), ctypes.byref(got)) or got.value != len(data): raise OSError('write %#x' % a)
def q(a): return struct.unpack('<Q', rd(a, 8))[0]

VT = BASE + VT_RVA
eng = q(BASE + RVA_GENGINE); vptr = q(eng)
orig_vptr = vptr          # may be VT or a clone (nz22_align.dll tick hook)
assert vptr == VT or vptr >= 0x10000, 'vptr mismatch %#x' % vptr
assert q(VT + TICK_SLOT) == BASE + TICK_RVA
assert rd(BASE + TICK_RVA, len(TICK_PREFIX)) == TICK_PREFIX
assert rd(BASE + RET_RVA - len(CALLSITE), len(CALLSITE)) == CALLSITE
gworld = q(BASE + RVA_GWORLD); glog = q(BASE + RVA_GLOG)
print('GEngine=%#x GWorld=%#x GLog=%#x cmd=%r' % (eng, gworld, glog, cmd))

clone = ctypes.cast(k32.VirtualAllocEx(h, None, 0x1000, 0x3000, 0x04), ctypes.c_void_p).value
leaf = ctypes.cast(k32.VirtualAllocEx(h, None, 0x1000, 0x3000, 0x40), ctypes.c_void_p).value
if not clone or not leaf: raise SystemExit('alloc failed')
ctrl = leaf + 0x200
cmd_addr = leaf + 0x300
wr(ctrl, struct.pack('<QQQQ', 0, 0, 0, 0))     # entered, count, result, err
wr(cmd_addr, (cmd + '\x00').encode('utf-16le'))

code = bytearray(); labels = {}; fix = []
def emit(b): code.extend(b)
def movabs(op, v): emit(op + struct.pack('<Q', v))
def jne(lbl): emit(b'\x75\x00'); fix.append((len(code) - 1, lbl))
def mark(n): labels[n] = len(code)

movabs(b'\x48\xBA', BASE + RET_RVA); emit(b'\x48\x39\x14\x24'); jne('skip')
movabs(b'\x48\xB8', clone); emit(b'\x48\x39\x01'); jne('skip')
movabs(b'\x48\xB8', orig_vptr); emit(b'\x48\x89\x01')          # restore vptr (to previous/clone)
movabs(b'\x48\xBA', ctrl); emit(b'\x48\xC7\x02\x01\x00\x00\x00'); emit(b'\x48\xFF\x42\x08')
movabs(b'\x48\xB9', eng + 0x60)                                                   # rcx = FExec* (GEngine+0x60)
movabs(b'\x48\xBA', cmd_addr)                                                     # rdx = Cmd (TCHAR*)
emit(b'\x48\xA1' + struct.pack('<Q', BASE + RVA_GLOG)); emit(b'\x49\x89\xC0')     # r8 = Ar (GLog FOutputDevice*)
emit(b'\x48\x83\xEC\x28')                                                         # align + shadow
movabs(b'\x48\xB8', BASE + EXEC_RVA); emit(b'\xFF\xD0')                           # call Exec
emit(b'\x48\x83\xC4\x28')
movabs(b'\x48\xBA', ctrl); emit(b'\x48\x89\x42\x10')                              # ctrl.result = rax
emit(b'\xC3')                                                                     # ret: skip this frame's Tick (world may be switching)
mark('skip')
movabs(b'\x48\xB8', BASE + TICK_RVA); emit(b'\xFF\xE0')
for pos, lbl in fix: code[pos] = (labels[lbl] - (pos + 1)) & 0xff
wr(leaf, bytes(code))
print('leaf bytes:', code.hex())

vt = bytearray(rd(orig_vptr, VT_SIZE)); struct.pack_into('<Q', vt, TICK_SLOT, leaf); wr(clone, bytes(vt))
wr(eng, struct.pack('<Q', clone))
print('activated; waiting ...')
t0 = time.time(); entered = count = result = 0; restored = False
while time.time() - t0 < 8.0:
    entered, count, result, _ = struct.unpack('<QQqQ', rd(ctrl, 32))
    if entered and q(eng) == orig_vptr:
        restored = True; break
    time.sleep(0.05)
print('after %.3fs entered=%d count=%d result=%d vptr=%#x restored=%s' % (time.time() - t0, entered, count, result, q(eng), restored))
if q(eng) != orig_vptr:
    wr(eng, struct.pack('<Q', orig_vptr)); print('force-restored vptr')
k32.VirtualFreeEx(h, ctypes.c_void_p(leaf), 0, 0x8000)
k32.VirtualFreeEx(h, ctypes.c_void_p(clone), 0, 0x8000)
print('freed; GEngine vptr=%#x' % q(eng))
k32.CloseHandle(h)
