# -*- coding: utf-8 -*-
"""导出 P2（nz-domain 规则）差分向量：domain.json。

覆盖：nz_inventory 通知/校验、nz_events 配置解析/校验/查找、nz_warehouse_rules 规则校验。
用法：
    app/runtime/python/NZPython.exe -B next_server_rs/tools/export_domain_vectors.py
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ORACLE = os.path.join(ROOT, "dev", "server_src", "src", "nz")
OUT = os.path.join(ROOT, "next_server_rs", "tests", "vectors", "domain.json")
sys.path.insert(0, ORACLE)

import nz_events as EE  # noqa: E402
import nz_inventory as INV  # noqa: E402
import nz_store_catalog as S  # noqa: E402
import nz_warehouse_rules as W  # noqa: E402


def capture(fn):
    try:
        return {"ok": True, "value": fn()}
    except Exception as exc:
        code = getattr(exc, "code", None)
        result = getattr(exc, "result", None)
        return {"ok": False, "type": type(exc).__name__, "code": code, "result": result, "message": str(exc)}


def jsonable(result):
    if not result["ok"]:
        return {"ok": False, "code": result.get("code"), "result": result.get("result"), "message": result["message"]}
    val = result["value"]
    return {"ok": True, "value": val}


def inventory_vectors():
    now = 1700000000
    out = {"now": now, "notify": [], "validate_errors": []}
    uin = 123456789
    for label, items in (
        ("default", None),
        ("empty", []),
        ("chunk6", None),
    ):
        if label == "chunk6":
            rows = list(INV.ITEMS) + [(30, 100054, 1348468736, 1, 12, 127, 0), (31, 100054, 1348468736, 1, 12, 127, 0)]
            rows = [dict(gid=r[0], item_id=r[1], res1=r[2], res2=r[3], owner=r[4], location=r[5], durable=r[6]) for r in rows]
        elif items is None:
            rows = None
        else:
            rows = []
        res = capture(lambda rows=rows: [p.encode().hex() for p in INV.notifications(uin, rows)])
        out["notify"].append({"label": label, "uin": uin, "items": rows if label == "chunk6" else ([] if label == "empty" else None),
                              **jsonable(res)})
    res = capture(lambda: INV.notifications(-1, None))
    out["notify"].append({"label": "bad_uin", "uin": -1, "items": None, **jsonable(res)})
    base = {"gid": 10, "item_id": 100001, "res1": 537133056, "res2": 81, "owner": 1, "location": 10, "durable": 5, "durable_max": 10,
            "quantity": 1, "expire_time": -1, "availability_hours": 24, "validity": -1, "obtained_at": 0}
    mutations = [
        ("res1_big", {"res1": 2**32}),
        ("res2_neg", {"res2": -1}),
        ("location_high", {"location": 128}),
        ("location_low", {"location": -129}),
        ("quantity_zero", {"quantity": 0}),
        ("quantity_big", {"quantity": 2**31}),
        ("gid_zero", {"gid": 0}),
        ("item_id_zero", {"item_id": 0}),
        ("durable_gt_max", {"durable": 11}),
        ("durable_neg", {"durable": -1}),
        ("expire_neg", {"expire_time": -2}),
        ("validity_bad", {"validity": 2}),
        ("availability_neg", {"availability_hours": -2}),
        ("obtained_neg", {"obtained_at": -1}),
    ]
    for label, patch in mutations:
        item = dict(base, **patch)
        res = capture(lambda item=item: INV.normalize_item(item))
        out["validate_errors"].append({"label": label, "item": item, **jsonable(res)})
    ok = INV.normalize_item(base)
    out["normalize_ok"] = {"item": base, "value": ok}
    return out


def events_vectors():
    raw = open(os.path.join(ROOT, "next_server_rs", "data", "events_config.json"), "rb").read()
    template = json.loads(raw)
    out = {"parse_errors": [], "validate_errors": [], "find_action": []}
    clean = EE.validate_config(template)
    out["template_clean"] = clean
    out["template_digest"] = EE.config_digest(clean)
    for label, payload in (
        ("invalid_json", b"{"),
        ("duplicate_key", b'{"schema_version":1,"schema_version":1}'),
        ("nonfinite", b'{"schema_version":NaN}'),
        ("too_big", b'{"a":"' + b"x" * EE.MAX_CONFIG_BYTES + b'"}'),
    ):
        out["parse_errors"].append({"label": label, "raw_hex": payload.hex(), **jsonable(capture(lambda p=payload: EE.parse_config(p)))})
    def mutate(label, fn, doc=None):
        d = copy.deepcopy(template if doc is None else doc)
        fn(d)
        out["validate_errors"].append({"label": label, "document": d, **jsonable(capture(lambda d=d: EE.validate_config(d)))})

    mutate("schema_v2", lambda d: d.__setitem__("schema_version", 2))
    mutate("unknown_top", lambda d: d.__setitem__("extra", 1))
    mutate("catalog_mismatch", lambda d: d.__setitem__("catalog_sha256", "0" * 64))
    mutate("frag_label_empty", lambda d: d["fragments"][0].__setitem__("label", ""))
    mutate("frag_dup", lambda d: d["fragments"].append(copy.deepcopy(d["fragments"][0])))
    mutate("frag_unknown_item", lambda d: d["fragments"].append({"item_id": 100001, "label": "x"}))
    mutate("event_bad_id", lambda d: d["events"][0].__setitem__("id", "bad id!"))
    mutate("event_dup_id", lambda d: d["events"].append(copy.deepcopy(d["events"][0])))
    mutate("event_enabled_int", lambda d: d["events"][0].__setitem__("enabled", 1))
    mutate("event_end_le_start", lambda d: d["events"][0].update(starts_at=100, ends_at=100))
    mutate("event_title_ctrl", lambda d: d["events"][0].__setitem__("title", "a\x01b"))
    mutate("event_actions_empty", lambda d: d["events"][0].__setitem__("actions", []))
    mutate("action_bad_kind", lambda d: d["events"][0]["actions"][0].__setitem__("kind", "other"))
    mutate("action_claim_with_pool", lambda d: d["events"][0]["actions"][0].__setitem__("pool", []))
    mutate("action_lottery_with_rewards", lambda d: [a.__setitem__("rewards", []) for a in d["events"][0]["actions"] if a["kind"] == "lottery"])
    mutate("action_cost_neg", lambda d: d["events"][0]["actions"][0].setdefault("cost", {}).setdefault("wallet", {}).__setitem__("nzx", -1))
    mutate("action_dup", lambda d: d["events"][0]["actions"].append(copy.deepcopy(d["events"][0]["actions"][0])))
    mutate("condition_unknown_item", lambda d: d["events"][0]["actions"][0].setdefault("conditions", {}).__setitem__("required_items", [999999999]))
    mutate("reward_fragment_with_period", lambda d: d["events"][0]["actions"][0]["rewards"][0].__setitem__("period_hours", 24))
    mutate("reward_bad_kind", lambda d: d["events"][0]["actions"][0]["rewards"][0].__setitem__("kind", "weird"))
    mutate("reward_nonstack_qty", lambda d: d["events"][0]["actions"][2]["rewards"].__setitem__(0, dict(d["events"][0]["actions"][2]["rewards"][0], quantity=2)))
    mutate("reward_period_zero", lambda d: d["events"][0]["actions"][2]["rewards"][0].__setitem__("period_hours", 0))
    for label, eid, aid in (
        ("ok", "local_fragment_lab", "daily_fragments"),
        ("unknown_event", "nope", "daily_fragments"),
        ("unknown_action", "local_fragment_lab", "nope"),
        ("bad_event_id", "bad id", "daily_fragments"),
    ):
        res = capture(lambda eid=eid, aid=aid: list(EE.find_action(clean, eid, aid)))
        out["find_action"].append({"label": label, "event_id": eid, "action_id": aid, **jsonable(res)})
    return out


def warehouse_vectors():
    items = S.items()
    el = W.eligibility()
    out = {}
    sha = W.catalog_sha256()
    out["catalog_sha256"] = sha
    # eligibility 摘要（排序键 + 三项拼接）便于 Rust 对照
    lines = ["%d:%d:%d" % (k, v["decompose_type"], 1 if v["disassemble"] else 0) for k, v in sorted(el.items())]
    out["eligibility_sha256"] = hashlib.sha256("\n".join(lines).encode()).hexdigest()
    out["eligibility_counts"] = [len(el), sum(1 for v in el.values() if v["decompose_type"]), sum(1 for v in el.values() if v["disassemble"])]
    out["empty_rules_sha256"] = W.canonical(W.empty_rules())
    out["empty_rules_digest"] = W.digest(W.empty_rules())
    rules = {
        "version": 1,
        "label": "测试本地仓库规则",
        "catalog_sha256": sha,
        "enabled": True,
        "decompose": [
            {"kind": "prop", "item_id": 100001, "enabled": True, "source": "测试分解",
             "rewards": [{"item_id": 101517, "quantity": 2}, {"item_id": 100001, "quantity": 1, "period_hours": 24}]},
            {"kind": "material", "item_id": 101103, "enabled": False, "source": "材料分解",
             "rewards": [{"item_id": 100054, "quantity": 3}]},
        ],
        "compose": [
            {"kind": "prop", "prop_index": 1, "compose_type": 1, "enabled": True, "source": "测试合成",
             "inputs": [{"item_id": 100001, "quantity": 1}], "rewards": [{"item_id": 101517, "quantity": 1}],
             "cost": {"nzx": 100, "gp": 0, "mp": 0}, "cooldown_seconds": 60, "proficiency_gain": 5, "max_batch": 10},
            {"kind": "material", "prop_index": 101517, "compose_type": 1, "enabled": True, "source": "材料合成",
             "inputs": [{"item_id": 101144, "quantity": 1}], "rewards": [{"item_id": 101517, "quantity": 1}],
             "cost": {"nzx": 0, "gp": 0, "mp": 0}, "cooldown_seconds": 0, "proficiency_gain": 0, "max_batch": 1},
        ],
        "exchange": [
            {"channel": "gift", "input_item_id": 100359, "fortune_type": 0, "exchange_id": 0, "enabled": True, "source": "礼包兑换",
             "input_quantity": 1, "cost": {"nzx": 0, "gp": 0, "mp": 0}, "rewards": [{"item_id": 100054, "quantity": 1}], "pool": [], "max_batch": 1},
            {"channel": "chest", "input_item_id": 100501, "fortune_type": 1, "exchange_id": 2, "enabled": True, "source": "宝箱兑换",
             "input_quantity": 1, "cost": {"nzx": 0, "gp": 10, "mp": 0}, "rewards": [], "pool": [
                 {"weight": 10, "rewards": [{"item_id": 100054, "quantity": 1}]},
                 {"weight": 1, "rewards": [{"item_id": 101517, "quantity": 1}]}], "max_batch": 5},
        ],
        "expansion": [
            {"input_item_id": 104288, "fortune_type": 3, "exchange_id": 9, "enabled": True, "source": "扩容",
             "input_quantity": 1, "slots": 100, "base_capacity": 1800, "max_capacity": 2800},
        ],
    }
    clean = W.validate_rules(rules)
    out["valid_rules"] = rules
    out["valid_clean"] = clean
    out["valid_digest"] = W.digest(clean)
    out["valid_canonical"] = W.canonical(clean)

    def mutate(label, fn):
        d = copy.deepcopy(rules)
        fn(d)
        out.setdefault("validate_errors", []).append({"label": label, "rules": d, **jsonable(capture(lambda d=d: W.validate_rules(d)))})

    mutate("bad_version", lambda d: d.__setitem__("version", 2))
    mutate("bad_sha", lambda d: d.__setitem__("catalog_sha256", "0" * 64))
    mutate("unknown_top", lambda d: d.__setitem__("extra", 1))
    mutate("label_empty", lambda d: d.__setitem__("label", ""))
    mutate("decompose_kind", lambda d: d["decompose"][0].__setitem__("kind", "weird"))
    mutate("decompose_not_eligible", lambda d: d["decompose"][0].__setitem__("item_id", 100054))
    mutate("decompose_dup", lambda d: d["decompose"].append(copy.deepcopy(d["decompose"][0])))
    mutate("decompose_reward_empty", lambda d: d["decompose"][0].__setitem__("rewards", []))
    mutate("reward_stack_period", lambda d: d["decompose"][0]["rewards"][0].__setitem__("period_hours", 24))
    mutate("reward_nonstack_qty", lambda d: d["decompose"][0]["rewards"].__setitem__(1, {"item_id": 100001, "quantity": 2}))
    mutate("reward_period_zero", lambda d: d["decompose"][0]["rewards"][1].__setitem__("period_hours", 0))
    mutate("reward_dup", lambda d: d["decompose"][0]["rewards"].append({"item_id": 101517, "quantity": 1}))
    mutate("compose_input_empty", lambda d: d["compose"][0].__setitem__("inputs", []))
    mutate("compose_material_type2", lambda d: d["compose"][1].__setitem__("compose_type", 2))
    mutate("compose_cost_neg", lambda d: d["compose"][0]["cost"].__setitem__("gp", -1))
    mutate("compose_cooldown_big", lambda d: d["compose"][0].__setitem__("cooldown_seconds", 40000000))
    mutate("exchange_channel", lambda d: d["exchange"][0].__setitem__("channel", "other"))
    mutate("exchange_gift_ft", lambda d: d["exchange"][0].__setitem__("fortune_type", 1))
    mutate("exchange_gift_input", lambda d: d["exchange"][0].__setitem__("input_item_id", 100501))
    mutate("exchange_both", lambda d: d["exchange"][0].update(rewards=[{"item_id": 100054, "quantity": 1}], pool=[{"weight": 1, "rewards": [{"item_id": 100054, "quantity": 1}]}]))
    mutate("exchange_neither", lambda d: d["exchange"][0].__setitem__("rewards", []))
    mutate("exchange_dup_chest", lambda d: d["exchange"].append(copy.deepcopy(d["exchange"][1])))
    mutate("expansion_slots_big", lambda d: d["expansion"][0].__setitem__("slots", 1001))
    mutate("expansion_base", lambda d: d["expansion"][0].__setitem__("base_capacity", 1801))
    mutate("expansion_dup", lambda d: d["expansion"].append(copy.deepcopy(d["expansion"][0])))
    mutate("expansion_input", lambda d: d["expansion"][0].__setitem__("input_item_id", 100359))
    return out


def main():
    doc = {
        "inventory": inventory_vectors(),
        "events": events_vectors(),
        "warehouse": warehouse_vectors(),
    }
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, separators=(",", ":"))
        fh.write("\n")
    print("wrote %s (%d bytes)" % (OUT, os.path.getsize(OUT)))


if __name__ == "__main__":
    main()
