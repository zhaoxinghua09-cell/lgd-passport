# -*- coding: utf-8 -*-
"""run_all.py —— 一条命令跑完全部可复算项，输出一份 PASS/FAIL 汇总

设计原则：
  * 每一项都是已公开的独立脚本，这里只做「调用 + 记结果」，不重新实现判据；
  * 任一项 FAIL，整体 FAIL；缺脚本按 FAIL 记（不跳过、不静默）；
  * 联网项（link_check）默认不跑，加 --with-network 才跑；
  * 汇总里写清「这一跑证明了什么、不能证明什么」。

用法：
  python run_all.py --dir zc/review_gates/20261201 --out RUN_ALL_20261202.json
  python run_all.py --selftest       # 校验「任一项红则整体红」的聚合逻辑
"""
import json, os, subprocess, sys, argparse, datetime, tempfile

ITEMS_LOCAL = [
    ("mlog_selftest",      ["mlog.py", "--selftest"],                         "日志算法自测"),
    ("witness_selftest",   ["witness.py", "--selftest"],                      "见证工具自测"),
    ("board_selftest",     ["board_check.py", "--selftest"],                   "看板自检器自测"),
    ("link_selftest",      ["link_check.py", "--selftest"],                    "链接复核器自测"),
    ("registry_verify",    ["verify_registry.py", "--registry", "registry_20261201.json"], "名册复算"),
    ("log_verify_d",       ["mlog.py", "verify",
                            "--log", "mlog_20261202d.jsonl",
                            "--head", "mlog_head_20261202d.json",
                            "--proofs", "mlog_proofs_20261202d.json",
                            "--prefixes", "mlog_prefix_heads_20261202d.json",
                            "--consistency", "mlog_consistency_20261202d.json"], "d 版日志包含+前缀+一致性"),
    ("board_check_page",   ["board_check.py", "--dir", "."],                   "公开看板页 15 条检查"),
    ("readme_drift",       ["readme_check.py", "--dir", "."],                  "README 与数据不漂移 6 条"),
    ("matrix_check",       ["capability_matrix.py", "--dir", "."],              "能力矩阵 3 条判据"),
    ("matrix_page_check",  ["matrix_page_check.py", "--dir", "."],              "能力矩阵页 3 条判据"),
    ("outsider_intake_selftest", ["outsider_intake.py", "--selftest"],           "外人收件预检自测 8 例"),
    ("mlog_cross",         ["mlog_cross.py", "--all"],                            "第二实现验四代：根/包含/前缀"),
    ("outsider_verify_selftest", ["outsider_verify.py", "--selftest"],          "外人单文件核验器自测 4 例"),
    ("fuzz_verify",        ["fuzz_verify.py"],                                  "核验器 200 次随机破坏：判红且不崩"),
    ("referenced_files",   ["referenced_files_check.py", "--dir", "."],         "文档点名的文件是否都在"),
    ("status_page",        ["status_check.py", "--dir", "."],                  "状态页每个数与源回算一致"),
    ("start_here",         ["start_here_check.py", "--dir", "."],               "唯一入口无死链、命令可跑"),
    ("scale_bench",        ["scale_bench.py"],                                  "1e6 条规模：根/证明/一致性仍成立"),
    ("unlock_plan_selftest", ["unlock_plan.py", "--selftest"],                  "解锁路径 U1–U6 判据自测"),
    ("outsider_kit_selftest", ["outsider_kit.py", "--selftest"],                "第三方最小包：包内自验、空签字件必判红"),
    ("outsider_return_selftest", ["outsider_return.py", "--selftest"],          "交回件判器：错位/篡改/未签 六例必判红"),
    ("anchor_check",       ["anchor_check.py", "--dir", "."],                   "时间戳记录五条：头/证明哈希、链上证明、文档写区块号、边界句"),
    ("rfc3161_check",      ["rfc3161_stamp.py", "--check", "--dir", "."],       "第二条时间源七条：应答/摘要/genTime/钉根验签"),
    ("corpus_clock_selftest", ["corpus_clock_check.py", "--selftest"], "语料时间锚自洽：正例过、票据晚一天必红")
]

NET_ITEMS = [
    ("link_recheck", ["link_check.py", "--links", "COMPETITOR_LINKS_20261202.json",
                      "--out", "LINK_RECHECK_RUN.json"], "88 条引用今日直达"),
    ("anchor_verify", ["anchor_verify.py", "--dir", "."],                      "比特币锚七条：证明→默克尔根→区块头→哈希"),
]


def run_one(d, key, cmd):
    f = os.path.join(d, cmd[0])
    if not os.path.isfile(f):
        return {"item": key, "ok": False, "detail": "缺脚本 %s" % cmd[0], "exit": None}
    try:
        p = subprocess.run([sys.executable] + cmd, cwd=d, capture_output=True,
                           text=True, encoding="utf-8", errors="ignore", timeout=900)
        tail = [ln for ln in p.stdout.strip().splitlines() if ln.strip()][-3:]
        return {"item": key, "ok": p.returncode == 0, "exit": p.returncode,
                "detail": " | ".join(tail)[:400]}
    except subprocess.TimeoutExpired:
        return {"item": key, "ok": False, "exit": None, "detail": "超时 900s"}


def aggregate(results):
    return bool(results) and all(r["ok"] for r in results)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir")
    ap.add_argument("--out")
    ap.add_argument("--with-network", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()

    if a.selftest:
        cases = [
            ([{"ok": True}, {"ok": True}], True, "全绿应 PASS"),
            ([{"ok": True}, {"ok": False}], False, "一项红应 FAIL"),
            ([], False, "空集应 FAIL（不许空跑算过）"),
            ([{"ok": False}], False, "单项红应 FAIL"),
        ]
        good = 0
        for res, want, label in cases:
            got = aggregate(res)
            ok = got == want
            good += 1 if ok else 0
            print("%-24s want=%-5s got=%-5s %s" % (label, want, got, "OK" if ok else "FAIL"))
        print("SELFTEST %d/%d" % (good, len(cases)))
        sys.exit(0 if good == len(cases) else 1)

    items = list(ITEMS_LOCAL) + (list(NET_ITEMS) if a.with_network else [])
    results = [run_one(a.dir, k, c) for k, c, _ in items]
    labels = {k: lbl for k, c, lbl in items}
    for r in results:
        r["label"] = labels[r["item"]]
        print("%-18s %s  %s" % (r["item"], "OK  " if r["ok"] else "FAIL", r["detail"][:90]))

    verdict = {
        "dir": os.path.abspath(a.dir),
        "when": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "python": sys.version.split()[0],
        "with_network": a.with_network,
        "items": results,
        "passed": sum(1 for r in results if r["ok"]),
        "total": len(results),
        "result": "PASS" if aggregate(results) else "FAIL",
        "proves": "公开脚本在公开数据上能自证；日志证明、名册复算、看板页自洽",
        "does_not_prove": "无外部见证、无第三方时间锚、12 门全绿仍为 0；这一跑不是第三方验收",
    }
    print("RESULT %s %d/%d" % (verdict["result"], verdict["passed"], verdict["total"]))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(verdict, f, ensure_ascii=False, indent=2)
    # 只有 PASS 才更新「最近一次通过」：状态页读它，避免「页里的数由这一跑自己判自己」
    if verdict["result"] == "PASS":
        name = "RUN_ALL_latest_NET.json" if a.with_network else "RUN_ALL_latest.json"
        with open(os.path.join(a.dir, name), "w", encoding="utf-8") as f:
            json.dump(verdict, f, ensure_ascii=False, indent=2)
    sys.exit(0 if verdict["result"] == "PASS" else 1)


if __name__ == "__main__":
    main()
