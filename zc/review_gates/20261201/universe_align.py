#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""universe_align.py —— 只读诊断 G10：告诉每一件「universe / S7 分母 / 点名条数」差在哪、该写什么。

不写台账。只输出建议值，改不改由 owner 决定。

用法：
  python universe_align.py --ledger <台账.json> [--dir <审查目录>] [--json out.json]
  python universe_align.py --selftest
退出码：0 全部对齐；1 仍有缺口；2 参数错误。
"""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path

MIN_SCOPE = 6


def _g(row, key):
    v = (row.get("gates") or {}).get(key) or {}
    return v if isinstance(v, dict) else {"verdict": v}


def _load(p: Path):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


DOMAINS = ("S5", "S6", "S7", "S9")   # 判器 G10 的四个域：universe 只绑 S7，其余只要求分母>0 且写清 scope


def diag(row: dict, base: Path, exists=lambda p: True) -> dict:
    g7 = _g(row, "S7")
    uni = row.get("universe")
    dn = g7.get("denominator")
    ck = g7.get("checked")
    scope = str(g7.get("scope") or g7.get("note") or "").strip()
    ev = str(g7.get("evidence") or "")
    named = None
    if ev:
        fp = base / ev
        if exists(fp):
            j = _load(fp) or {}
            items, rows = j.get("items"), j.get("rows")
            named = len(items) if isinstance(items, list) else (len(rows) if isinstance(rows, list) else None)

    gaps = []
    if not (isinstance(uni, int) and not isinstance(uni, bool) and uni > 0):
        gaps.append("universe 未声明或不是正整数")
    if isinstance(dn, int) and isinstance(ck, int) and dn != ck:
        gaps.append(f"S7 checked({ck}) != denominator({dn})")
    if named is not None and isinstance(dn, int) and named != dn:
        gaps.append(f"S7 证据点名 {named} 条 != 分母 {dn}")
    # 四域同一判据：分母>0、scope 写清；S7 另须 == universe（universe_ok 后才比）
    dom = {}
    for k in DOMAINS:
        gg = _g(row, k)
        d, s = gg.get("denominator"), str(gg.get("scope") or gg.get("note") or "").strip()
        okd = isinstance(d, int) and not isinstance(d, bool) and d > 0
        oks = len(s) >= MIN_SCOPE
        ok = okd and oks
        if k == "S7" and okd and (not (isinstance(uni, int) and uni > 0) or d != uni):
            ok = False
        dom[k] = {"denominator": d, "scope_len": len(s), "ok": ok}
        if not okd:
            gaps.append(f"{k} 分母缺失或非正整数")
        elif not oks:
            gaps.append(f"{k} scope 没写清（<6 字）")
        elif not ok:
            gaps.append(f"{k} 分母({d}) != universe({uni})")

    propose = None
    if not gaps:
        propose = "已对齐，无需改动"
    else:
        tgt = dn if isinstance(dn, int) and dn > 0 else (named if named else uni)
        propose = {
            "universe": tgt,
            "gates.S7.denominator": tgt,
            "gates.S7.checked": tgt,
            "gates.S7.scope": "核了几条引用（一条一 URL）",
        }
        for k in ("S5", "S6", "S9"):
            if not dom[k]["ok"]:
                propose[f"gates.{k}"] = "此项必须先真跑再写分母，不能靠填数"
        if named is not None and isinstance(tgt, int) and named != tgt:
            propose["_note"] = f"证据里点名 {named} 条，与目标分母 {tgt} 不一致——先核证据再写数"
    return {"id": row.get("id"), "status": row.get("status"), "universe": uni,
            "s7_denominator": dn, "s7_checked": ck, "s7_named": named,
            "s7_scope_len": len(scope), "s7_evidence": ev or None, "domains": dom,
            "aligned": not gaps, "gaps": gaps, "propose": propose}


def selftest() -> int:
    tmp = Path("_u_selftest_dummy.json")
    cases = []
    good = {"id": "A", "status": "sent", "universe": 2,
            "gates": {"S5": {"verdict": "PASS", "denominator": 3, "scope": "跑了几条官方套件用例"},
                      "S6": {"verdict": "PASS", "denominator": 4, "scope": "跑了几家外部 AI 模型"},
                      "S7": {"verdict": "PASS", "denominator": 2, "checked": 2,
                             "scope": "核了几条引用（一条一 URL）", "evidence": "s7.json"},
                      "S9": {"verdict": "PASS", "denominator": 7, "scope": "探了几步外部可及"}}}
    cases.append(("齐套应判对齐", diag(good, Path("."), exists=lambda p: True)["aligned"]))
    bad1 = json.loads(json.dumps(good)); del bad1["universe"]
    cases.append(("未声明 universe 应判缺口", not diag(bad1, Path("."), exists=lambda p: True)["aligned"]))
    bad2 = json.loads(json.dumps(good)); bad2["gates"]["S7"]["denominator"] = 3
    cases.append(("分母≠universe 应判缺口", not diag(bad2, Path("."), exists=lambda p: True)["aligned"]))
    bad3 = json.loads(json.dumps(good)); bad3["gates"]["S7"]["checked"] = 1
    cases.append(("checked≠分母 应判缺口", not diag(bad3, Path("."), exists=lambda p: True)["aligned"]))
    bad4 = json.loads(json.dumps(good)); bad4["gates"]["S7"]["scope"] = "引用"
    cases.append(("scope 太短 应判缺口", not diag(bad4, Path("."), exists=lambda p: True)["aligned"]))
    bad5 = json.loads(json.dumps(good)); bad5["gates"]["S7"]["evidence"] = ""
    # 无证据但分母/checked/universe/scope 齐：G10 这一域可判对齐（链接是否直达由 G7 另行判红）
    cases.append(("无证据但分母齐 → G10 域内对齐", diag(bad5, Path("."), exists=lambda p: True)["aligned"]))
    # 2026-12-01 新增三条：只修 S7 不够，S5/S6/S9 缺了就仍是缺口（本轮 12→3 的真因）
    bad6 = json.loads(json.dumps(good)); del bad6["gates"]["S5"]["denominator"]
    cases.append(("S5 分母缺失 应判缺口", not diag(bad6, Path("."), exists=lambda p: True)["aligned"]))
    bad7 = json.loads(json.dumps(good)); bad7["gates"]["S9"]["scope"] = ""
    cases.append(("S9 scope 空缺 应判缺口", not diag(bad7, Path("."), exists=lambda p: True)["aligned"]))
    bad8 = json.loads(json.dumps(good)); bad8["gates"]["S6"]["denominator"] = 0
    cases.append(("S6 分母为 0 应判缺口", not diag(bad8, Path("."), exists=lambda p: True)["aligned"]))
    bad9 = json.loads(json.dumps(good)); del bad9["gates"]["S9"]
    cases.append(("S9 整门缺失 应判缺口", not diag(bad9, Path("."), exists=lambda p: True)["aligned"]))
    bad = 0
    print("G10 对齐器 · 投毒自测：")
    for n, okc in cases:
        print("  %-26s %s" % (n, "PASS" if okc else "**FAIL**"))
        bad += 0 if okc else 1
    print("自测结论：%d/%d 通过" % (len(cases) - bad, len(cases)))
    return 0 if bad == 0 else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ledger"); ap.add_argument("--dir"); ap.add_argument("--json")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.ledger:
        ap.error("需要 --ledger 或 --selftest")
    lp = Path(a.ledger)
    base = Path(a.dir) if a.dir else lp.parent
    rows = (json.loads(lp.read_text(encoding="utf-8")) or {}).get("rows", [])
    sent = [r for r in rows if str(r.get("status")) == "sent"]
    out = [diag(r, base) for r in sent]
    print("id".ljust(18) + "universe  S7den  checked  named  aligned  gaps")
    for o in out:
        print("%-18s %-9s %-6s %-8s %-6s %-8s %s" % (o["id"], o["universe"], o["s7_denominator"],
              o["s7_checked"], o["s7_named"], "Y" if o["aligned"] else "N", ";".join(o["gaps"])[:60]))
    bad = sum(1 for o in out if not o["aligned"])
    print(f"\nsent {len(sent)} 件，已对齐 {len(sent)-bad} 件，仍缺口 {bad} 件")
    if a.json:
        Path(a.json).write_text(json.dumps({"ledger": str(lp), "rows": out}, ensure_ascii=False, indent=1),
                                encoding="utf-8")
        print("json ->", a.json)
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
