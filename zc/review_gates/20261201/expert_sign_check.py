#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""expert_sign_check.py —— 专家签字件的机器验真器（G11 的落点）。

签字只写「我审过」没有用：签名必须绑住产物 sha256，产物一改签名即失效。
本器不评价专家水平，只判这份签字件能不能当证据：
  reviewer 非空、independent 显式 true、六步齐、日期可解析、产物哈希与文件对得上。

用法：
  python expert_sign_check.py --sign expert/OUT-XXX.json --dir <审查目录>
  python expert_sign_check.py --selftest
退出码：0 通过；1 有 FAIL；2 参数错误。
"""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from pathlib import Path

NEED = ("调研", "红队", "外人实跑", "外部AI", "可视化", "引用直达")
DATE_RE = re.compile(r"20\d\d-\d\d-\d\d")


def check(sign_path: Path, base: Path) -> tuple[bool, list[str]]:
    fails = []
    if not sign_path.is_file():
        return False, [f"签字件不存在: {sign_path}"]
    try:
        j = json.loads(sign_path.read_text(encoding="utf-8"))
    except Exception as e:
        return False, [f"签字件不是合法 JSON: {e}"]
    if not str(j.get("reviewer") or "").strip():
        fails.append("reviewer 为空")
    if j.get("independent") is not True:
        fails.append("independent 必须显式 true")
    steps = {str(s).strip() for s in (j.get("sequence") or []) if str(s).strip()}
    missing = [n for n in NEED if n not in steps]
    if missing:
        fails.append("六步不全，缺: " + "、".join(missing))
    signed = str(j.get("signed_at") or "")
    if not DATE_RE.match(signed):
        fails.append("signed_at 不可解析（要 YYYY-MM-DD 起头）")
    arts = j.get("artifacts") or {}
    if not isinstance(arts, dict) or not arts:
        fails.append("artifacts 为空：签字没绑任何产物")
    else:
        for rel, want in arts.items():
            fp = base / rel
            if not fp.is_file():
                fails.append(f"产物不存在: {rel}")
                continue
            got = hashlib.sha256(fp.read_bytes()).hexdigest()
            w = str(want).strip().lower()
            if len(w) < 16 or not re.match(r"^[0-9a-f]+$", w):
                fails.append(f"artifacts[{rel}] 不是 hex 哈希")
            elif got[:16] != w[:16]:
                fails.append(f"产物已被改动: {rel} ({w[:8]} != {got[:8]})")
    return (not fails, fails)


def selftest() -> int:
    import tempfile
    td = Path(tempfile.mkdtemp(prefix="sign_selftest_"))
    (td / "doc.md").write_text("内容 A", encoding="utf-8")
    sha = hashlib.sha256((td / "doc.md").read_bytes()).hexdigest()
    good = {"reviewer": "外部专家 A", "independent": True, "sequence": list(NEED),
            "signed_at": "2026-12-01T10:00:00", "artifacts": {"doc.md": sha}}
    cases = []

    def w(**kw):
        d = dict(good); d.update(kw)
        p = td / "sign.json"
        p.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
        return p

    cases.append(("完好签字件应通过", check(w(), td)[0]))
    cases.append(("没人签", not check(w(reviewer=""), td)[0]))
    cases.append(("independent 缺失", not check(w(independent=None), td)[0]))
    cases.append(("independent=false", not check(w(independent=False), td)[0]))
    cases.append(("六步缺一步", not check(w(sequence=list(NEED)[:5]), td)[0]))
    cases.append(("日期不可解析", not check(w(signed_at="昨天"), td)[0]))
    cases.append(("artifact 为空", not check(w(artifacts={}), td)[0]))
    cases.append(("产物不存在", not check(w(artifacts={"nope.md": sha}), td)[0]))
    cases.append(("产物被改后哈希不符", not check(w(artifacts={"doc.md": "0" * 64}), td)[0]))
    cases.append(("哈希不是 hex", not check(w(artifacts={"doc.md": "zzz"}), td)[0]))
    cases.append(("签字件不存在", not check(td / "absent.json", td)[0]))
    bad = 0
    print("专家签字验真 · 投毒自测：")
    for n, okc in cases:
        print("  %-28s %s" % (n, "PASS" if okc else "**FAIL**"))
        bad += 0 if okc else 1
    print("自测结论：%d/%d 通过" % (len(cases) - bad, len(cases)))
    return 0 if bad == 0 else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sign"); ap.add_argument("--dir", default="."); ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.sign:
        ap.error("需要 --sign 或 --selftest")
    ok, fails = check(Path(a.sign), Path(a.dir))
    print(json.dumps({"sign": Path(a.sign).name, "verdict": "PASS" if ok else "FAIL", "fails": fails},
                     ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
