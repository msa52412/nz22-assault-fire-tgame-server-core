"""生成移动桥 v7 叶子二进制（供 nz22_hook.dll 在进程内安装 ServerMove 桥使用）。
输出 client_hook/out/nz22_servermove.bin：
  magic 'NZSM' + u32 data_off + u32 blob_len + blob
用法（需 keystone，用 IDA python）：
  /c/bin/IDA94ProBable_CN/python311/python.exe client_hook/gen_servermove_blob.py
"""
import importlib.util, struct, sys, os

SRC = r'D:/nz22/analysis/launcher_build/install_servermove_bridge22.py'
OUT = r'D:/nz22/client_hook/out/nz22_servermove.bin'

spec = importlib.util.spec_from_file_location('smbridge', SRC)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

blob, data_off = m.build_leaf()
out = b'NZSM' + struct.pack('<II', data_off, len(blob)) + blob
os.makedirs(os.path.dirname(OUT), exist_ok=True)
open(OUT, 'wb').write(out)
print('wrote', OUT, 'data_off', hex(data_off), 'blob_len', len(blob), 'total', len(out))
