#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""external_receipt_check.py —— 外人实跑回执的机器验真器（G5 / G9 的落点）。

它不判「跑得好不好」，只判「这份回执能不能当成外人实测的证据」：
没有本人身份、没有 commit、没有命令、步骤对不上、超过 30 天、自证账号——一律 FAIL。

用法：
  python external_receipt_check.py --receipt external_<id>.json
  python external_receipt_check.py --selftest

退出码：0 通过；1 有 FAIL；2 参数错误。
"""
from __future__ import annotations
import argparse, json, re, sys, time
from pathlib import Path

OWNER_ACCOUNTS = ("zhaoxinghua09-cell", "lgd-eval", "stevenzhao07")
REQUIRED = ("item_id", "runner", "runner_collaborator", "ran_at", "host_os", "python",
            "commit", "clone_source", "commands", "steps", "steps_rc0", "evidence_sha256")
MAX_AGE_DAYS = 30
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _parse_time(s):
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return time.mktime(time.strptime(s, fmt))
        except (ValueError, TypeError):
            continue
    return None


def check(rec: dict, now: float | None = None) -> tuple[bool, list[str]]:
    now = now or time.time()
    fails = []
    for k in REQUIRED:
        if k not in rec:
            fails.append(f"缺字段 {k}")
    if rec.get("runner_collaborator") is not False:
        fails.append("runner_collaborator 必须显式为 false（含糊等于没说）")
    runner = str(rec.get("runner") or "").strip().lower()
    if not runner:
        fails.append("runner 为空：无身份的回执不算证据")
    if any(o in runner for o in OWNER_ACCOUNTS):
        fails.append("runner 落在 owner 三账号内：自证不算外人")
    commit = str(rec.get("commit") or "").strip()
    if not HEX40.match(commit):
        fails.append("commit 必须是 40 位 sha，不许写 main/HEAD/分支名")
    if str(rec.get("clone_source") or "").strip().lower() not in ("public", "github", "archive", "http"):
        fails.append("clone_source 须写明公开来源（public/github/archive/http）")
    cmds = rec.get("commands") or []
    if not isinstance(cmds, list) or not cmds or not all(isinstance(c, str) and c.strip() for c in cmds):
        fails.append("commands 为空：没有命令就没有可复跑")
    try:
        steps = int(rec.get("steps"))
        rc0 = int(rec.get("steps_rc0"))
        if steps <= 0:
            fails.append("steps 必须 > 0")
        if rc0 != steps:
            fails.append(f"steps_rc0={rc0} != steps={steps}：有步骤没跑通")
    except (TypeError, ValueError):
        fails.append("steps / steps_rc0 必须是整数")
    ev = rec.get("evidence_sha256") or {}
    if not isinstance(ev, dict) or not ev:
        fails.append("evidence_sha256 为空：没有产物就没有跑过的痕迹")
    elif not all(isinstance(v, str) and HEX64.match(v) for v in ev.values()):
        fails.append("evidence_sha256 的每个值都要是 64 位 hex")
    t = _parse_time(str(rec.get("ran_at") or ""))
    if t is None:
        fails.append("ran_at 解析不出时间")
    elif (now - t) / 86400 > MAX_AGE_DAYS:
        fails.append(f"ran_at 超过 {MAX_AGE_DAYS} 天，须重跑")
    elif t - now > 3600:
        fails.append("ran_at 在未来：时间不可信")
    return (not fails, fails)


def _good(**kw):
    rec = {"item_id": "OUT-TEST-01", "runner": "stranger42", "runner_collaborator": False,
           "ran_at": time.strftime("%Y-%m-%dT%H:%M:%S"), "host_os": "Ubuntu 24.04",
           "python": "3.12.3", "commit": "a" * 40, "clone_source": "public",
           "commands": ["python standards_check_v5.py --selftest"],
           "steps": 3, "steps_rc0": 3, "evidence_sha256": {"run.log": "b" * 64}}
    rec.update(kw)
    return rec


def selftest() -> int:
    cases = [
        ("完好回执应通过", check(_good())[0]),
        ("缺 commands", not check({k: v for k, v in _good().items() if k != "commands"})[0]),
        ("runner_collaborator 缺失", not check(_good(runner_collaborator=None))[0]),
        ("runner_collaborator=true", not check(_good(runner_collaborator=True))[0]),
        ("runner 是 owner 账号", not check(_good(runner="zhaoxinghua09-cell"))[0]),
        ("commit 写 main", not check(_good(commit="main"))[0]),
        ("steps_rc0 < steps", not check(_good(steps=8, steps_rc0=7))[0]),
        ("steps=0", not check(_good(steps=0, steps_rc0=0))[0]),
        ("回执超 30 天", not check(_good(ran_at="2026-10-01T00:00:00"))[0]),
        ("日期在未来", not check(_good(ran_at="2027-01-01T00:00:00"))[0]),
        ("evidence_sha256 空", not check(_good(evidence_sha256={}))[0]),
        ("evidence_sha256 不是 64 位", not check(_good(evidence_sha256={"run.log": "xyz"}))[0]),
        ("clone_source 空", not check({k: v for k, v in _good().items() if k != "clone_source"})[0]),
    ]
    bad = 0
    print("外人回执验真 · 投毒自测：")
    for name, okc in cases:
        print("  %-30s %s" % (name, "PASS" if okc else "**FAIL**（判据没抓住）"))
        if not okc:
            bad += 1
    print("自测结论：%d/%d 通过" % (len(cases) - bad, len(cases)))
    return 0 if bad == 0 else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--receipt")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.receipt:
        ap.error("需要 --receipt 或 --selftest")
    rec = json.loads(Path(a.receipt).read_text(encoding="utf-8"))
    ok, fails = check(rec)
    print(json.dumps({"receipt": Path(a.receipt).name, "item_id": rec.get("item_id"),
                      "runner": rec.get("runner"), "verdict": "PASS" if ok else "FAIL",
                      "fails": fails}, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
