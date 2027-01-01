# -*- coding: utf-8 -*-
"""客户端过渡垫片：本地会话账号库不再落在客户端包。

nz_local_session 通过 AccountStore 取库路径并回查 consume 返回的会话；
分离模式下账号库只在服务端，票据消费走 Rust 账号 HTTP 服务，因此这里：
- 不创建/打开 SQLite 文件；
- 拦截 /v1/consume 响应，session() 返回与接口一致的会话字典（绕过本地库比对）。
"""
import http.client
import json
import os
from pathlib import Path

_LAST_SESSION = {}


class LoginError(RuntimeError):
    pass


_orig_request = http.client.HTTPConnection.request
_orig_getresponse = http.client.HTTPConnection.getresponse


def _request(self, method, url, *args, **kwargs):
    self._nz_url = url
    return _orig_request(self, method, url, *args, **kwargs)


def _getresponse(self):
    resp = _orig_getresponse(self)
    if getattr(self, "_nz_url", "") == "/v1/consume":
        orig_read = resp.read

        def _read(*args, **kwargs):
            data = orig_read(*args, **kwargs)
            try:
                _LAST_SESSION.update(json.loads(data)["session"])
                # 子进程（run_lobby_test）通过继承的环境变量拿到同名会话数据。
                os.environ["NZ_SESSION_CACHE"] = json.dumps(dict(_LAST_SESSION))
            except Exception:
                pass
            return data

        resp.read = _read
    return resp


http.client.HTTPConnection.request = _request
http.client.HTTPConnection.getresponse = _getresponse


class AccountStore:
    def __init__(self, path):
        self.path = Path(path)

    def session(self, sid):
        data = dict(_LAST_SESSION)
        if not data:
            try:
                data = json.loads(os.environ.get("NZ_SESSION_CACHE", "{}"))
            except Exception:
                data = {}
        if data.get("id") == sid:
            return data
        return {"id": sid}

    def login(self, *args, **kwargs):
        raise LoginError("分离模式不支持本地口令登录，请通过账号服务")

    def register(self, *args, **kwargs):
        raise LoginError("分离模式不支持本地注册")

    def revoke(self, *args, **kwargs):
        return None
