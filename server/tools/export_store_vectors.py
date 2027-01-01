# -*- coding: utf-8 -*-
"""导出 P2（nz-store accounts/gm）差分场景：store_p2.json。

在全新 SQLite 库上按固定顺序执行 Python oracle 的账号与 GM 操作，记录
（1）每步结果（脱敏随机令牌）与（2）最终规范化表快照。Rust 侧回放同一序列并比较。
用法：
    app/runtime/python/NZPython.exe -B next_server_rs/tools/export_store_vectors.py
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ORACLE = os.path.join(ROOT, "dev", "server_src", "src", "nz")
OUT = os.path.join(ROOT, "next_server_rs", "tests", "vectors", "store_p2.json")
sys.path.insert(0, ORACLE)

import nz_equipment as EQ  # noqa: E402
import nz_equipment_catalog as EC  # noqa: E402
import nz_gm_store as G  # noqa: E402
import nz_permissions as PERM  # noqa: E402
import nz_store_catalog as S  # noqa: E402
import nz_weapon_catalog as W  # noqa: E402


def cap(fn):
    try:
        return {"ok": True, "value": fn()}
    except Exception as exc:
        return {"ok": False, "type": type(exc).__name__,
                "result": getattr(exc, "result", None), "message": str(exc)}


def norm_login(res):
    if res["ok"]:
        v = res["value"]
        return {"ok": True, "value": {"id_len": len(v["id"]), "account": v["account"], "uin": v["uin"],
                                      "login_key_len": len(v["login_key"])}}
    return res


def norm_session(res):
    if res["ok"]:
        v = res["value"]
        return {"ok": True, "value": {"account": v["account"], "uin": v["uin"], "login_key_len": len(v["login_key"])}}
    return res


def norm_history(res):
    if res["ok"]:
        return {"ok": True, "value": [{"action": r["action"], "details": r["details"]} for r in res["value"]]}
    return res


def dump(path):
    db = sqlite3.connect(path)
    out = {}
    out["accounts"] = db.execute("SELECT account,uin,iterations FROM accounts ORDER BY account").fetchall()
    out["currency"] = db.execute("SELECT account,nzx,gp FROM currency ORDER BY account").fetchall()
    out["player_settings"] = db.execute("SELECT account,hex(data) FROM player_settings ORDER BY account").fetchall()
    out["inventory"] = db.execute(
        "SELECT account,gid,item_id,res1,res2,owner,location,durable,durable_max,quantity,expire_time,availability_hours,obtained_at "
        "FROM inventory ORDER BY account,gid").fetchall()
    out["inventory_state"] = db.execute("SELECT account,seeded,next_gid FROM inventory_state ORDER BY account").fetchall()
    out["role_selection"] = db.execute("SELECT account,camp,gid,active FROM role_selection ORDER BY account,camp").fetchall()
    out["gm_audit"] = db.execute("SELECT account,action,details FROM gm_audit ORDER BY id").fetchall()
    out["extra_wallet"] = db.execute("SELECT account,mp FROM extra_wallet ORDER BY account").fetchall()
    out["account_roles"] = db.execute("SELECT account,role FROM account_roles ORDER BY account,role").fetchall()
    out["sessions"] = db.execute("SELECT account,revoked FROM sessions ORDER BY account,revoked").fetchall()
    db.close()
    return out


def main():
    tmpdir = tempfile.mkdtemp(prefix="nz_store_p2_")
    path = os.path.join(tmpdir, "accounts.sqlite")
    try:
        items = S.items()
        role_ids = [iid for iid, it in items.items() if ((it["res1"] >> 28) & 15) == 7
                    and EC.profile(it) and EC.profile(it)["kind"] == "role"]
        weapons = W.load_catalog()
        w_a = weapons[0]["id"]
        w_b = weapons[0]["id"]
        default_ids = {101007, 100016, 100026, 100001, 100009, 100013, 100010}
        picked = []
        for w in weapons:
            if w["id"] in default_ids:
                continue
            fake = dict(w, stack_max=0, consume_type=0)
            rule = EC.profile(fake)
            if rule and rule["kind"] == "weapon":
                picked.append(w["id"])
                if len(picked) == 2:
                    break
        if picked:
            w_a = picked[0]
            w_b = picked[1] if len(picked) > 1 else picked[0]
        role_by_camp = {}
        for rid in role_ids:
            camp = (items[rid]["res2"] >> 16) & 15
            if camp not in role_by_camp and camp in range(4):
                role_by_camp[camp] = rid
        camps = sorted(role_by_camp)
        params = {"weapon_a": w_a, "weapon_b": w_b, "role_a": role_by_camp[camps[0]], "role_b": role_by_camp[camps[1]]}

        store = G.GMStore(path)
        steps = []

        def rec(label, fn, norm=None):
            res = cap(fn)
            if norm:
                res = norm(res)
            steps.append({"label": label, **res})
            return res

        # ---- 账号 / 会话 / 设置 / 货币
        rec("register_ok", lambda: store.register("100001", "password123"))
        rec("register_dup", lambda: store.register("100001", "password123"))
        rec("register_leading_zero", lambda: store.register("0123456", "password123"))
        rec("register_short_pass", lambda: store.register("100002", "short"))
        rec("register_uin_big", lambda: store.register("9999999999", "password123"))
        rec("login_wrong", lambda: store.login("123456789", "wrongpass"))
        raw = cap(lambda: store.login("123456789", "123456789"))
        sid0 = raw["value"]["id"] if raw["ok"] else ""
        steps.append({"label": "login_default", **norm_login(raw)})
        rec("session_default", lambda: store.session(sid0), norm_session)
        rec("revoke_default", lambda: store.revoke(sid0))
        rec("session_after_revoke", lambda: store.session(sid0), norm_session)
        raw = cap(lambda: store.login("100001", "password123"))
        sid_a = raw["value"]["id"] if raw["ok"] else ""
        steps.append({"label": "login_100001", **norm_login(raw)})
        rec("save_settings", lambda: store.save_settings("100001", b"\x01\x02settings"))
        rec("load_settings", lambda: store.load_settings("100001").hex())
        rec("save_settings_big", lambda: store.save_settings("100001", b"x" * 3201))
        rec("set_currency_nzx", lambda: list(store.set_currency("100001", 500, None)))
        rec("set_currency_gp", lambda: list(store.set_currency("100001", None, 7)))
        rec("set_currency_neg", lambda: store.set_currency("100001", -1, None))
        rec("set_currency_missing", lambda: store.set_currency("nobody", 1, None))
        rec("load_currency_default", lambda: list(store.load_currency("nobody")))
        rec("load_currency_100001", lambda: list(store.load_currency("100001")))
        rec("ensure_admin", lambda: PERM.ensure_admin(path))
        rec("ensure_admin_missing", lambda: PERM.ensure_admin(path, "nobody"))
        rec("require_gm_denied", lambda: PERM.require_gm(store, sid_a))

        # ---- GM 库存/背包/武器/角色
        rec("load_inventory_initial", lambda: store.load_inventory("123456789"))
        rec("load_current_role_initial", lambda: list(store.load_current_role("123456789")))
        rec("enable_bags", lambda: store.enable_bags("123456789"))
        rec("load_bags_after_enable", lambda: store.load_bags("123456789"))
        rec("select_bag_2", lambda: store.select_bag("123456789", 2))
        rec("load_bags_after_select", lambda: store.load_bags("123456789"))
        rec("select_bag_7", lambda: store.select_bag("123456789", 7))
        rec("grant_weapons", lambda: store.grant_weapons("123456789", [params["weapon_a"]]))
        rec("grant_weapons_missing", lambda: store.grant_weapons("123456789", [999999999]))
        rec("equip_weapon_default_bag", lambda: store.equip_weapon("123456789", params["weapon_a"]))
        rec("equip_weapon_bag1", lambda: store.equip_weapon("123456789", params["weapon_a"], 1))
        rec("load_bags_after_equip", lambda: store.load_bags("123456789"))
        rec("equip_weapon_bad_bag", lambda: store.equip_weapon("123456789", params["weapon_a"], 7))
        rec("equip_weapon_not_granted", lambda: store.equip_weapon("123456789", params["weapon_b"]))
        rec("set_role_a", lambda: store.set_role("123456789", params["role_a"]))
        rec("load_current_role_a", lambda: list(store.load_current_role("123456789")))
        rec("set_role_b", lambda: store.set_role("123456789", params["role_b"]))
        rec("load_current_role_b", lambda: list(store.load_current_role("123456789")))
        rec("set_role_bad", lambda: store.set_role("123456789", 100001))
        rec("repair_all", lambda: store.repair_all("123456789"))
        rec("reset_password", lambda: store.reset_password("100001", "newpassword123"))
        rec("login_100001_old", lambda: store.login("100001", "password123"))
        rec("login_100001_new", lambda: store.login("100001", "newpassword123"), norm_login)
        rec("session_100001_revoked", lambda: store.session(sid_a), norm_session)
        rec("reset_inventory_100001", lambda: store.reset_inventory("100001"))
        rec("load_inventory_100001", lambda: store.load_inventory("100001"))
        rec("history_default", lambda: store.history("123456789", 50), norm_history)
        rec("history_100001", lambda: store.history("100001", 5), norm_history)

        doc = {"params": params, "steps": steps, "dump": dump(path)}
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, separators=(",", ":"))
        fh.write("\n")
    print("wrote %s (%d bytes) steps=%d" % (OUT, os.path.getsize(OUT), len(doc["steps"])))


if __name__ == "__main__":
    main()
