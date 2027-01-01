"""Own-project direct launch and memory-only remote transport supervisor.

No TCLS/Client.exe, official password or retained personal login snapshot.
Actual game startup acceptance remains separate from account API acceptance.
"""
from __future__ import annotations
import ctypes
from ctypes import wintypes
import hashlib
import os
from pathlib import Path
import secrets
import socket
import ssl
import struct
import subprocess
import threading
import time

import psutil


BUILD='4ec4485311de63f4ffebcb2ba42371051eea47d8818a6d9b195c1f4af52ee560'
_RUNTIME=None
_LOCK=threading.RLock()


def validate_session(session):
    if type(session) is not dict or type(session.get('uin')) is not int or not 0<session['uin']<2**32:
        raise ValueError('invalid_authenticated_session')
    credential=session.get('credential')
    if type(credential) is not dict or credential.get('uin')!=session['uin']:
        raise ValueError('session_identity_mismatch')
    if session.get('expires_at') is not None and session['expires_at']<=time.time():
        raise ValueError('session_expired')
    return session


class OwnGameRuntime:
    def __init__(self,session,config):
        self.session=validate_session(session)
        self.config=dict(config)
        self.server=Path(config['runtime_dir']).resolve()
        self.root=self.server.parent
        self.exe=self.root/'Binaries/Win64/TGame.exe'
        # D1：第二实例参数化（默认与原行为一致）
        self.loopback_host=str(config.get('loopback_host','127.0.0.3'))
        self.geo_port=int(config.get('geo_port',10001))
        self.zone_port=int(config.get('zone_port',10000))
        self.allow_existing=bool(config.get('allow_existing',False))
        self.rename_mutex=bool(config.get('rename_mutex',False))
        self.d3_patch_gi=bool(config.get('d3_patch_gi',False))
        self.hook_role=str(config.get('hook_role') or ('host' if self.d3_patch_gi else ('client' if self.rename_mutex else '')))
        self.d3={'patched':False,'seen':False,'err':None}
        self._d3_pids=set()
        self.key=secrets.token_bytes(16)
        self.token=secrets.token_hex(16)
        self.closed=threading.Event()
        self.listeners=[];self.connections=set();self.connection_lock=threading.Lock()
        self.process=None;self.identity=None;self.mapping=None;self.view=None
        self.mappings={};self.mapping_lock=threading.RLock()
        self.owned={}
        self.battle=None;self.stats={'game_created':False,'geo_connections':0,'zone_connections':0,
                                    'failed_connections':0,'gameplay_verified':False}
        self.slots=threading.BoundedSemaphore(8)

    def preflight(self):
        if not ctypes.windll.shell32.IsUserAnAdmin():
            raise RuntimeError('administrator_execution_required')
        if not self.exe.is_file() or hashlib.sha256(self.exe.read_bytes()).hexdigest()!=BUILD:
            raise RuntimeError('game_build_mismatch')
        if not self.allow_existing:
            for p in psutil.process_iter(['name']):
                try:
                    if p.name().lower()=='tgame.exe' and Path(p.exe()).resolve()==self.exe.resolve():
                        raise RuntimeError('game_already_running')
                except (psutil.AccessDenied,psutil.NoSuchProcess):continue
        from online2022.verified_tls import create_verified_context
        tls=create_verified_context(self.config['ca_path'],
            sni_enabled=self.config.get('sni_enabled',True))
        self.tls=tls
        # Build clean IPC before reserving sockets or creating a process.
        from online2022.launcher_ipc import build_ipc
        self.ipc=build_ipc(self.session['uin'],self.key,geo_host=self.loopback_host,geo_port=self.geo_port)
        if not isinstance(self.ipc,bytes) or len(self.ipc)>0x80000:
            raise RuntimeError('invalid_launch_context')

    def _connect_gateway(self,service,key=None):
        from online2022.client_bridge import connect_gateway
        return connect_gateway((self.config.get('server_host',self.config['host']),
            self.config.get('gateway_port',self.config.get('tls_port',24443))),self.tls,
            self.config['server_name'],service,self.session['credential'],
            self.key if key is None else key)

    def _owned_peer(self,local,addr):
        import game_srv_v5 as tpdu
        identity,_=tpdu.peer_identity(local,addr)
        if identity is None or self.identity is None:return False
        if self.owned.get(identity['pid'])==identity['started']:return True
        try:
            p=psutil.Process(identity['pid'])
            if Path(p.exe()).resolve()!=self.exe.resolve():return False
            if self.token not in ' '.join(p.cmdline()):return False
            owned=any(a.pid==self.identity['pid'] and abs(a.create_time()-self.identity['started'])<.01
                      for a in p.parents())
            if owned:self.owned[p.pid]=p.create_time()
            return owned
        except (psutil.Error,OSError):return False

    def _handle(self,local,addr,service):
        remote=None
        try:
            if not self._owned_peer(local,addr):raise ValueError('unowned_game_connection')
            remote=self._connect_gateway(service)
            with self.connection_lock:self.connections.update((local,remote))
            self.stats[service+'_connections']+=1
            import game_srv_v5 as tpdu
            stream=tpdu.TpduStream()
            first=tpdu.recv_frame(local,10,stream)
            if not first:raise ValueError('initial_game_frame_missing')
            shape={'bytes':len(first),'command':first[2],
                   'header_bytes':struct.unpack_from('>I',first,4)[0],
                   'body_bytes':struct.unpack_from('>I',first,8)[0]}
            if first[2]==3 and len(first)>=29:
                extension=first[12:shape['header_bytes']]
                shape['extension_bytes']=len(extension)
                shape['declared_auth_bytes']=extension[16]
                shape['auth_bytes_available']=max(0,len(extension)-17)
                auth=extension[17:]
                if len(auth)>=8:
                    shape['wrapper_version']=struct.unpack_from('>H',auth)[0]
                    shape['wrapper_cipher_bytes']=struct.unpack_from('>H',auth,6)[0]
            self.stats[service+'_auth_shape']=shape
            remote.sendall(first+b''.join(stream.frames)+bytes(stream.buffer))
            from online2022.client_bridge import pump
            pump(local,remote)
        except (OSError,ValueError,EOFError):self.stats['failed_connections']+=1
        finally:
            with self.connection_lock:
                self.connections.discard(local);self.connections.discard(remote)
            local.close()
            if remote is not None:remote.close()
            self.slots.release()

    def _listen(self,port,service):
        listener=socket.socket()
        if hasattr(socket,'SO_EXCLUSIVEADDRUSE'):listener.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        try:listener.bind((self.loopback_host,port));listener.listen(8);listener.settimeout(.2)
        except BaseException:listener.close();raise
        self.listeners.append(listener)
        def serve():
            while not self.closed.is_set():
                try:local,addr=listener.accept()
                except socket.timeout:continue
                except OSError:return
                if not self.slots.acquire(blocking=False):local.close();continue
                threading.Thread(target=self._handle,args=(local,addr,service),daemon=True).start()
        threading.Thread(target=serve,name='own-game-'+service,daemon=True).start()

    def _create(self):
        api=ctypes.WinDLL('kernel32',use_last_error=True)
        api.CreateFileMappingW.argtypes=[wintypes.HANDLE,ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,wintypes.DWORD,wintypes.LPCWSTR]
        api.CreateFileMappingW.restype=wintypes.HANDLE
        api.MapViewOfFile.argtypes=[wintypes.HANDLE,wintypes.DWORD,wintypes.DWORD,wintypes.DWORD,ctypes.c_size_t]
        api.MapViewOfFile.restype=ctypes.c_void_p
        api.UnmapViewOfFile.argtypes=[ctypes.c_void_p];api.CloseHandle.argtypes=[wintypes.HANDLE]
        api.OpenThread.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];api.OpenThread.restype=wintypes.HANDLE
        api.ResumeThread.argtypes=[wintypes.HANDLE]
        self.api=api
        args=[str(self.exe),'-q',str(self.session['uin']),'-windowed','-nosplash','-nomovies','-log',
              '-NZOnlineToken='+self.token]
        startup=subprocess.STARTUPINFO();startup.dwFlags|=subprocess.STARTF_USESHOWWINDOW;startup.wShowWindow=1
        env=os.environ.copy()
        if self.hook_role: env['NZ22_HOOK_ROLE']=self.hook_role
        else: env.pop('NZ22_HOOK_ROLE',None)
        self.process=subprocess.Popen(args,cwd=self.exe.parent,startupinfo=startup,env=env,
            creationflags=0x00000004,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        p=psutil.Process(self.process.pid)
        self.identity={'pid':p.pid,'started':p.create_time()}
        self.owned[p.pid]=p.create_time()
        self._map_process(p.pid)
        if self.rename_mutex:self._rename_mutex(p.pid)
        threads=p.threads()
        if len(threads)!=1:raise RuntimeError('unexpected_suspended_game_threads')
        thread=api.OpenThread(2,False,threads[0].id)
        if not thread:raise ctypes.WinError(ctypes.get_last_error())
        try:
            if api.ResumeThread(thread)==0xFFFFFFFF:raise ctypes.WinError(ctypes.get_last_error())
        finally:api.CloseHandle(thread)
        if self.d3_patch_gi:self._start_gi_patch(p.pid)
        self.stats['game_created']=True

    def _rename_mutex(self,pid):
        """D1：挂起期把 D5/D6 两个互斥体名改成进程唯一值（RVA 来自 D0 锚点表 0x2895870/0x2A9F530）。"""
        api=ctypes.WinDLL('kernel32',use_last_error=True)
        api.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];api.OpenProcess.restype=wintypes.HANDLE
        api.VirtualProtectEx.argtypes=[wintypes.HANDLE,ctypes.c_void_p,ctypes.c_size_t,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD)]
        api.VirtualProtectEx.restype=wintypes.BOOL
        api.WriteProcessMemory.argtypes=[wintypes.HANDLE,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
        api.WriteProcessMemory.restype=wintypes.BOOL
        api.CloseHandle.argtypes=[wintypes.HANDLE]
        h=api.OpenProcess(0x20|0x08|0x10,False,pid)
        if not h:raise ctypes.WinError(ctypes.get_last_error())
        base=0x140000000
        tag='%04X'%(pid&0xFFFF)
        names={0x2895870:'TGAME_{D21F20CD-996C-4ae2-8BF8-F2A7B4C%s5}'%tag,
               0x2A9F530:'TGAME_{D21F20CD-996C-4ae2-8BF8-F2A7B4C%s6}'%tag}
        try:
            for rva,name in names.items():
                raw=(name+'\x00').encode('utf-16le')
                addr=ctypes.c_void_p(base+rva)
                old=wintypes.DWORD()
                if not api.VirtualProtectEx(h,addr,len(raw),0x04,ctypes.byref(old)):
                    raise ctypes.WinError(ctypes.get_last_error())
                written=ctypes.c_size_t(0)
                ok=api.WriteProcessMemory(h,addr,raw,len(raw),ctypes.byref(written))
                api.VirtualProtectEx(h,addr,len(raw),old.value,ctypes.byref(old))
                if not ok or written.value!=len(raw):
                    raise RuntimeError('mutex_rename_failed')
        finally:
            api.CloseHandle(h)

    def _start_gi_patch(self,pid):
        """D3：等壳解包完成后把最终 GIs 写入换成 (0,1)：0x14b802a 源 r14d→r15d(0)、0x14b8031 源 r15d→r14d(1)。"""
        import threading as _threading
        api=ctypes.WinDLL('kernel32',use_last_error=True)
        api.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD];api.OpenProcess.restype=wintypes.HANDLE
        api.ReadProcessMemory.argtypes=[wintypes.HANDLE,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
        api.ReadProcessMemory.restype=wintypes.BOOL
        api.VirtualProtectEx.argtypes=[wintypes.HANDLE,ctypes.c_void_p,ctypes.c_size_t,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD)]
        api.VirtualProtectEx.restype=wintypes.BOOL
        api.WriteProcessMemory.argtypes=[wintypes.HANDLE,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
        api.WriteProcessMemory.restype=wintypes.BOOL
        api.CloseHandle.argtypes=[wintypes.HANDLE]
        h=api.OpenProcess(0x20|0x08|0x10|0x1000,False,pid)
        if not h:return
        base=0x140000000
        want=bytes.fromhex('448935c73fcd01')
        got=ctypes.c_size_t(0)
        buf=ctypes.create_string_buffer(7)
        def worker():
            try:
                end=time.time()+20
                while time.time()<end:
                    if api.ReadProcessMemory(h,ctypes.c_void_p(base+0x14b802a),buf,7,ctypes.byref(got)) and got.value==7 and buf.raw==want:
                        self.d3['seen']=True
                        old=wintypes.DWORD()
                        page=ctypes.c_void_p(base+0x14b8000)
                        if not api.VirtualProtectEx(h,page,0x1000,0x40,ctypes.byref(old)):
                            self.d3['err']='vprotect_fail';return
                        b1=ctypes.create_string_buffer(b'\x3d',1);b2=ctypes.create_string_buffer(b'\x35',1)
                        w1=ctypes.c_size_t(0);w2=ctypes.c_size_t(0)
                        api.WriteProcessMemory(h,ctypes.c_void_p(base+0x14b802c),b1,1,ctypes.byref(w1))
                        api.WriteProcessMemory(h,ctypes.c_void_p(base+0x14b8033),b2,1,ctypes.byref(w2))
                        api.VirtualProtectEx(h,page,0x1000,old.value,ctypes.byref(old))
                        self.d3['patched']=(w1.value==1 and w2.value==1)
                        return
                    time.sleep(0.0005)
            finally:
                api.CloseHandle(h)
        _threading.Thread(target=worker,name='d3-gi-patch',daemon=True).start()

    def _map_process(self,pid):
        with self.mapping_lock:
            if pid in self.mappings:return
            api=self.api
            mapping=api.CreateFileMappingW(wintypes.HANDLE(-1),None,4,0,0x80000,
                'TCLS_SHAREDMEMEMORY%d'%pid)
            if not mapping:raise ctypes.WinError(ctypes.get_last_error())
            view=api.MapViewOfFile(mapping,0x000F001F,0,0,0x80000)
            if not view:api.CloseHandle(mapping);raise ctypes.WinError(ctypes.get_last_error())
            ctypes.memmove(view,self.ipc,len(self.ipc))
            self.mappings[pid]=(mapping,view)

    def start(self):
        self.preflight()
        try:
            self._listen(self.geo_port,'geo');self._listen(self.zone_port,'zone')
            from online2022.battle_control import BattleController
            self.battle=BattleController(lambda:self._connect_gateway('battle',bytes(16)))
            threading.Thread(target=self.battle.run,name='own-game-battle',daemon=True).start()
            self._create()
            def watch():
                while not self.closed.is_set():
                    live=False
                    for pid,started in tuple(self.owned.items()):
                        try:
                            parent=psutil.Process(pid)
                            if abs(parent.create_time()-started)>.01:continue
                            live=True
                            for child in parent.children(recursive=True):
                                if (Path(child.exe()).resolve()==self.exe.resolve() and
                                        '-NZOnlineToken='+self.token in child.cmdline()):
                                    self.owned[child.pid]=child.create_time()
                                    self._map_process(child.pid)
                                    if self.d3_patch_gi and child.pid not in self._d3_pids:
                                        self._d3_pids.add(child.pid)
                                        self._start_gi_patch(child.pid)
                        except(psutil.Error,OSError):continue
                    if not live:break
                    self.closed.wait(.05)
                # Only children observed through an owned process are tracked.
                self.close()
            threading.Thread(target=watch,name='own-game-lifetime',daemon=True).start()
            return {'ok':True,'game_started':True,'uin':self.session['uin'],'pid':self.process.pid,
                    'old_launcher_used':False,'game_login_verified':False}
        except BaseException:
            if self.process is not None and self.process.poll() is None:
                self.process.terminate();self.process.wait(timeout=5)
            self.close();raise

    def is_running(self):
        for pid,started in tuple(self.owned.items()):
            try:
                p=psutil.Process(pid)
                if abs(p.create_time()-started)<.01 and p.is_running():return True
            except psutil.Error:continue
        return False

    def close(self):
        if self.closed.is_set():return
        self.closed.set()
        for listener in self.listeners:listener.close()
        if self.battle is not None:self.battle.stop()
        with self.connection_lock:
            for c in tuple(self.connections):
                try:c.shutdown(socket.SHUT_RDWR)
                except OSError:pass
                c.close()
        with self.mapping_lock:
            for mapping,view in self.mappings.values():
                self.api.UnmapViewOfFile(view);self.api.CloseHandle(mapping)
            self.mappings.clear()
        self.ipc=bytes();self.key=bytes()


def start_authenticated(session,config):
    global _RUNTIME
    with _LOCK:
        if _RUNTIME is not None and _RUNTIME.is_running():
            return {'ok':False,'error':'game_already_running'}
        runtime=OwnGameRuntime(session,config)
        try:result=runtime.start()
        except (OSError,RuntimeError,ValueError,ImportError):
            return {'ok':False,'pending':True,'error':'direct_game_start_not_verified'}
        _RUNTIME=runtime
        return result


def is_running():
    with _LOCK:return _RUNTIME is not None and _RUNTIME.is_running()
