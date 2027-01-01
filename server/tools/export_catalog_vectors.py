# -*- coding: utf-8 -*-
"""导出 P1（nz-catalog）差分向量：catalog.json。

用法：
    app/runtime/python/NZPython.exe -B next_server_rs/tools/export_catalog_vectors.py
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ORACLE = os.path.join(ROOT, "dev", "server_src", "src", "nz")
DATA = os.path.join(ROOT, "next_server_rs", "data")
OUT = os.path.join(ROOT, "next_server_rs", "tests", "vectors", "catalog.json")
sys.path.insert(0, ORACLE)

import nz_bags  # noqa: E402
import nz_equipment_catalog as E  # noqa: E402
import nz_store_catalog as S  # noqa: E402
import nz_weapon_catalog as W  # noqa: E402


def sha_file(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def main():
    # 数据目录与 oracle 必须逐字节一致（crate 运行时读 next_server_rs/data）
    for rel in ("resource_audit/TItemLibrary.ini.txt", "resource_audit/TCommodityLibrary.ini.txt",
                "weapon_catalog.json", "equipment_rules.json"):
        a = sha_file(os.path.join(ORACLE, rel))
        b = sha_file(os.path.join(DATA, rel))
        if a != b:
            raise SystemExit("data mismatch: %s oracle=%s data=%s" % (rel, a, b))

    items = S.items()
    commodities = S.commodities()
    doc = {
        "items": list(items.values()),
        "commodities": list(commodities.values()),
        "provenance": S.provenance(),
        "weapon": {
            "counts": W.counts(),
            "rows": W.load_catalog(),
            "searches": [],
            "gets": [],
        },
        "equipment": {
            "bag_item_ids": list(nz_bags.BAG_ITEM_IDS),
            "mutation_groups": E.mutation_groups(),
            "profiles": [],
            "groups_by_item": [],
        },
    }
    queries = [
        ("", True, None, None),
        ("m4", True, None, None),
        ("M4A1", False, None, None),
        ("100001", True, None, None),
        ("逆战", True, None, None),
        ("ak", True, "primary", None),
        ("x", True, None, 0),
        ("", False, "melee", None),
        ("  ", True, "special_weapon", None),
        ("不存在的武器", True, None, None),
    ]
    for q, ih, cat, loc in queries:
        rows = W.search(q, ih, cat, loc)
        doc["weapon"]["searches"].append({"query": q, "include_hidden": ih, "category": cat,
                                          "location": loc, "ids": [r["id"] for r in rows]})
    for gid in (100001, 100010, 100026, 300430, 999999999):
        doc["weapon"]["gets"].append({"id": gid, "row": W.get(gid)})

    for item_id, item in items.items():
        profile = E.profile(item)
        if profile is not None:
            doc["equipment"]["profiles"].append([item_id, profile])
        group = E.mutation_group(item_id)
        if group is not None:
            doc["equipment"]["groups_by_item"].append([item_id, group["nIndex"]])

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, separators=(",", ":"))
        fh.write("\n")
    print("wrote %s (%d bytes) items=%d commodities=%d profiles=%d" % (
        OUT, os.path.getsize(OUT), len(doc["items"]), len(doc["commodities"]), len(doc["equipment"]["profiles"])))


if __name__ == "__main__":
    main()
