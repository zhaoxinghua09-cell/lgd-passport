#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""跨实现互验：Python 版 ↔ TypeScript 版，逐字节比规范化、双向比验签。

这是 lepassport 的 C9（跨实现互验读数公开）的唯一证据来源。
任何一项不成立，本脚本 exit 1。
"""
import json, os, subprocess, sys, tempfile, base64

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
SRC = os.path.join(HERE, "src")
ENV = dict(os.environ)
ENV["PYTHONPATH"] = SRC + (os.pathsep + ENV["PYTHONPATH"] if ENV.get("PYTHONPATH") else "")
PYCMD = [PY, "-m", "lepassport"]
TS = os.path.join(HERE, "js", "lepassport_ts.mjs")
NODE = "node"

VECTORS = [
    {"b": 1, "a": 2},
    {"z": "é", "a": "€", "m": "😀"},                 # UTF-16 码元序
    {"n": 1e30, "m": -0.0, "k": 4.50, "j": 1e-27},   # 数字格式
    {"nested": {"b": [1, 2, {"d": None}], "a": True}},
    {"esc": '引号"反斜杠\\换行\n制表\t'},
    {"arr": [], "obj": {}},
    {"big": 9007199254740991, "neg": -42},
    {"mix": [0.1, "1", False, None]},
]


def run(cmd, expect=0):
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", env=ENV)
    return r.returncode, (r.stdout + r.stderr).strip()


def main():
    rows = []

    def note(name, ok, detail):
        rows.append(("PASS" if ok else "FAIL", name, detail))
        return ok

    # 1) 规范化逐字节对照（8 组）
    same = 0
    diffs = []
    for i, v in enumerate(VECTORS, 1):
        tmp = os.path.join(tempfile.gettempdir(), "lpv_%d.json" % i)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(v, f, ensure_ascii=False)
        rc_py, py_out = run(PYCMD + ["jcs", tmp])
        rc_ts, ts_out = run([NODE, TS, "jcs", tmp])
        if rc_py == 0 and rc_ts == 0 and py_out == ts_out:
            same += 1
        else:
            diffs.append((i, py_out, ts_out))
        os.remove(tmp)
    note("规范化 8 组逐字节一致", same == len(VECTORS),
         "%d/%d 一致%s" % (same, len(VECTORS),
                          "" if not diffs else "；不一致：" + str(diffs[:2])))

    # 2) Py 造 → TS 验
    b1 = os.path.join(tempfile.gettempdir(), "lp_b1.json")
    rc, out = run(PYCMD + ["export", b1])
    note("Python 造 bundle", rc == 0, out)
    rc, out = run([NODE, TS, "verify", b1])
    note("TS 验 Python 的护照 + 委派 + 请求", rc == 0, out)

    # 3) TS 造 → Py 验
    b2 = os.path.join(tempfile.gettempdir(), "lp_b2.json")
    rc, out = run([NODE, TS, "issue", b2])
    note("TypeScript 造 bundle", rc == 0, out)
    rc, out = run(PYCMD + ["verify", b2])
    note("Python 验 TS 的护照 + 委派 + 请求", rc == 0, out)

    # 4) TS 改实体后仍签字 → Py 必须拒
    b3 = os.path.join(tempfile.gettempdir(), "lp_b3.json")
    rc, out = run([NODE, TS, "tamper", b2, b3])
    note("TS 侧改实体", rc == 0, out)
    rc, out = run(PYCMD + ["verify", b3])
    note("Py 拒 TS 的改实体包", rc == 2, out)

    # 5) Py 改实体 → TS 必须拒
    with open(b1, encoding="utf-8") as f:
        bb = json.load(f)
    bb["body_b64"] = base64.b64encode(json.dumps({"amount": "1.00"}).encode()).decode()
    b4 = os.path.join(tempfile.gettempdir(), "lp_b4.json")
    with open(b4, "w", encoding="utf-8") as f:
        json.dump(bb, f)
    rc, out = run([NODE, TS, "verify", b4])
    note("TS 拒 Py 的改实体包", rc == 2, out)

    # 6) 过期：把 now 推到窗口外，两边都拒
    with open(b1, encoding="utf-8") as f:
        bb = json.load(f)
    bb["now"] = bb["now"] + 3600
    b5 = os.path.join(tempfile.gettempdir(), "lp_b5.json")
    with open(b5, "w", encoding="utf-8") as f:
        json.dump(bb, f)
    rc, out = run([NODE, TS, "verify", b5])
    note("TS 拒过期包", rc == 2, out)
    rc, out = run(PYCMD + ["verify", b5])
    note("Py 拒过期包", rc == 2, out)

    # 7) TS 侧自己的负控（证明它不是"能产兼容字节"而是"同样会拒"）
    rc, out = run([NODE, TS, "negctl"])
    note("TS 侧 8 项负控（同一套规则）", rc == 0, out.splitlines()[-1])

    for f in (b1, b2, b3, b4, b5):
        if os.path.exists(f):
            os.remove(f)

    for r in rows:
        print("%-4s %-40s %s" % r)
    passed = sum(1 for r in rows if r[0] == "PASS")
    ok = passed == len(rows)
    print("\nRESULT: %d/%d %s" % (passed, len(rows), "双向互验成立" if ok else "有项不成立"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

