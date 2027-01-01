# -*- coding: utf-8 -*-
"""拆分发布目录（过渡版）：生成互斥的 next_server 与 next_client。

用法:
  runtime/python/NZPython.exe -B server/src/tools/package_split.py [--account-url URL] [--token HEX64]
      [--control-url URL] [--standalone]
说明:
  - next_server：nz-server.exe + data（含账号库/配置）+ MANIFEST.sha256，不含 js/pyc/starter。
  - next_client：client（硬链接复用 app/client，替换 nz_hook.dll/nz_rpc.dll/nz_hook.ini）、
    nz_launcher、data/account-api.json。
    不再携带 runtime/python、Frida 桥或 JS 补丁（静态补丁在 nz_hook.dll + nz_hook.ini，
    动态本地切图在 nz_rpc.dll）。
  - 默认使用目录联接（junction）便于开发迭代；--standalone 用真实目录 + 递归硬链接，
    包内不再包含任何指向 app/ 的联接点，可整体拷走/部署（同盘硬链接零额外占用）。
  - 不修改 app/ 下任何文件。
"""
import hashlib
import os
import shutil
import subprocess
import sys
import time

ROOT = r"D:\21"
SRC_SERVER = os.path.join(ROOT, "app", "server", "src", "data")
OUT = os.path.join(ROOT, "release")
SERVER_OUT = os.path.join(OUT, "next_server")
CLIENT_OUT = os.path.join(OUT, "next_client")
EXE = (r"C:\bin\rust\cache\target\release\nz-server.exe"
       if os.path.exists(r"C:\bin\rust\cache\target\release\nz-server.exe")
       else r"C:\bin\rust\cache\target\debug\nz-server.exe")
NEW_DLL = os.path.join(ROOT, "app", "patch", "out", "nz_hook_net.dll")
NEW_RPC_DLL = os.path.join(ROOT, "app", "patch", "out", "nz_rpc.dll")
NEW_INI = os.path.join(ROOT, "app", "patch", "src", "nz_hook.ini")
LAUNCHER_SRC = os.path.join(ROOT, "app", "nz_launcher", "src", "bin", "Release", "net9.0-windows")


def arg(name, default):
    if name in sys.argv:
        return sys.argv[sys.argv.index(name) + 1]
    return default


def manifest(directory, name):
    rows = []
    for base, dirs, files in os.walk(directory):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(base, d))]
        for f in sorted(files):
            p = os.path.join(base, f)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            rel = os.path.relpath(p, directory).replace("\\", "/")
            h = hashlib.sha256()
            with open(p, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            rows.append("%s  %s" % (h.hexdigest(), rel))
    with open(os.path.join(directory, name), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(rows) + "\n")
    return len(rows)


def junction(link, target):
    subprocess.check_call(["cmd", "/c", "mklink", "/J", link, target], stdout=subprocess.DEVNULL)


def rmtree_retry(path, attempts=6):
    """删除旧发布目录：清理只读属性并重试（硬链接树/被短暂占用的 DLL）。"""
    for base, _dirs, files in os.walk(path):
        for name in files:
            try:
                os.chmod(os.path.join(base, name), 0o666)
            except OSError:
                pass
    for _ in range(attempts):
        if not os.path.exists(path):
            return
        try:
            shutil.rmtree(path)
            return
        except OSError:
            time.sleep(0.4)
    if os.path.exists(path):
        shutil.rmtree(path, ignore_errors=True)


def build_server():
    if os.path.exists(SERVER_OUT):
        rmtree_retry(SERVER_OUT)
    os.makedirs(SERVER_OUT)
    shutil.copy2(EXE, os.path.join(SERVER_OUT, "nz-server.exe"))
    shutil.copytree(SRC_SERVER, os.path.join(SERVER_OUT, "data"))
    # 账号库随服务端包提供（首次部署可复制）；测试库若存在一并复制
    acct = os.path.join(ROOT, "app", "server", "work", "client_test", "accounts.backup.sqlite")
    if os.path.exists(acct):
        shutil.copy2(acct, os.path.join(SERVER_OUT, "data", "accounts.sqlite"))
    n = manifest(SERVER_OUT, "MANIFEST.sha256")
    print("next_server files:", n)


def hardlink_tree(src, dst, skip=lambda n: False):
    os.makedirs(dst)
    for name in os.listdir(src):
        if name.startswith("%") or skip(name):
            continue
        s = os.path.join(src, name)
        d = os.path.join(dst, name)
        try:
            if os.path.isdir(s) and not os.path.islink(s):
                junction(d, s)
            else:
                os.link(s, d)
        except OSError:
            if os.path.isdir(s):
                continue
            shutil.copy2(s, d)


def hardlink_tree(src, dst, skip=lambda rel, name: False):
    """真实目录 + 递归硬链接（跨盘/失败回退复制）；不创建任何联接点。"""
    os.makedirs(dst, exist_ok=True)
    for name in os.listdir(src):
        if name.startswith("%") or skip(dst, name):
            continue
        s = os.path.join(src, name)
        d = os.path.join(dst, name)
        if os.path.isdir(s) and not os.path.islink(s):
            hardlink_tree(s, d, skip)
        else:
            try:
                os.link(s, d)
            except OSError:
                shutil.copy2(s, d)


def copy_tree(src, dst):
    """真实目录 + 真复制（用于打包时自身正被占用的 Python 运行时文件）。"""
    os.makedirs(dst, exist_ok=True)
    for name in os.listdir(src):
        if name.startswith("%"):
            continue
        s = os.path.join(src, name)
        d = os.path.join(dst, name)
        if os.path.isdir(s) and not os.path.islink(s):
            copy_tree(s, d)
        else:
            shutil.copy2(s, d)


def build_client(account_url, token):
    if os.path.exists(CLIENT_OUT):
        # 仅删除联接/硬链接，避免触达 app/ 内容
        rmtree_retry(CLIENT_OUT)
    os.makedirs(CLIENT_OUT)
    standalone = "--standalone" in sys.argv
    # client：硬链接 + 两个 DLL 替换
    client_dst = os.path.join(CLIENT_OUT, "client")
    os.makedirs(client_dst)
    app_client = os.path.join(ROOT, "app", "client")
    skip_names = ("version.dll", "nz_hook.dll", "nz_rpc.dll", "nz_hook.ini", "nz_hook.log", "nz_net.log", "nz_hook.safe")
    if standalone:
        win_target = os.path.normcase(os.path.join(client_dst, "Binaries", "Win32"))

        def skip(rel, name):
            if os.path.basename(rel).lower() == "win32" and os.path.normcase(rel) == win_target:
                return name.lower() in skip_names
            return name.lower() in ("nz_hook.log", "nz_net.log")

        # 先跳过根 Binaries 由下方单独处理，其余全部硬链接为真实目录树
        hardlink_tree(app_client, client_dst, skip=lambda rel, name: name == "Binaries" or skip(rel, name))
    else:
        for name in os.listdir(app_client):
            if name.startswith("%") or name == "Binaries":
                continue
            s = os.path.join(app_client, name)
            d = os.path.join(client_dst, name)
            try:
                if os.path.isdir(s):
                    junction(d, s)
                else:
                    shutil.copy2(s, d)
            except OSError:
                pass
    win_src = os.path.join(app_client, "Binaries", "Win32")
    win_dst = os.path.join(client_dst, "Binaries", "Win32")
    os.makedirs(win_dst, exist_ok=True)
    for f in os.listdir(win_src):
        if f.startswith("%") or f.lower() in skip_names:
            continue
        fs = os.path.join(win_src, f)
        try:
            if os.path.isdir(fs):
                if standalone:
                    hardlink_tree(fs, os.path.join(win_dst, f))
                else:
                    junction(os.path.join(win_dst, f), fs)
            else:
                os.link(fs, os.path.join(win_dst, f))
        except OSError:
            pass
    shutil.copy2(os.path.join(win_src, "version.dll"), os.path.join(win_dst, "version.dll"))
    shutil.copy2(NEW_DLL, os.path.join(win_dst, "nz_hook.dll"))
    if not os.path.isfile(NEW_RPC_DLL):
        raise SystemExit("missing nz_rpc.dll: run app/patch/src/build.cmd rpc")
    shutil.copy2(NEW_RPC_DLL, os.path.join(win_dst, "nz_rpc.dll"))
    if os.path.isfile(NEW_INI):
        shutil.copy2(NEW_INI, os.path.join(win_dst, "nz_hook.ini"))
    # 不再分发 runtime/python、nz_backup（ProtocalHandler 已恢复原版，补丁由 nz_hook.dll 内存执行）
    # 启动器（TGame.exe 拉起已由 GameStarter 进程内完成，不再分发 Starter）
    shutil.copytree(LAUNCHER_SRC, os.path.join(CLIENT_OUT, "nz_launcher"))
    # 会话证据目录根（与 app/nz_launcher/tools/local_sessions 布局一致）
    os.makedirs(os.path.join(CLIENT_OUT, "nz_launcher", "tools", "local_sessions"), exist_ok=True)
    data = os.path.join(CLIENT_OUT, "data")
    os.makedirs(data, exist_ok=True)
    db = arg("--account-db", "")
    control_url = arg("--control-url", "")
    extra = ', "account_db": "%s"' % db.replace("\\", "\\\\") if db else ""
    if control_url:
        extra += ', "control_url": "%s"' % control_url.replace("\\", "\\\\")
    with open(os.path.join(data, "account-api.json"), "w", encoding="utf-8") as fh:
        fh.write('{"url": "%s", "token": "%s"%s}\n' % (account_url, token, extra))
    n = manifest(CLIENT_OUT, "MANIFEST.sha256")
    print("next_client files:", n)


def main():
    url = arg("--account-url", "http://127.0.0.1:10180")
    token = arg("--token", "a1" * 32)
    build_server()
    build_client(url, token)


if __name__ == "__main__":
    main()
