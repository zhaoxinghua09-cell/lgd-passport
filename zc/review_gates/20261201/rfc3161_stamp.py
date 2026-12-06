#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rfc3161_stamp.py —— 第二条独立时间源：商用 CA 的 RFC 3161 时间戳

为什么要有第二条：比特币那条链的信任根是算力；RFC 3161 这条的信任根是 CA 的签名链。
两条互不相干的根同时指向同一个摘要，比单条更硬——但**仍然只锚字节串**，不证明任何主张。

它做的事：
  --stamp   生成 tsq（sha256 摘要），POST 给 DigiCert TSA，存 .tsr；
  --check   不做新的提交，只核已有 .tsr：解析、比对 messageImprint、核对 genTime、
            用钉住的根证书验签，并核对根证书指纹。验签有两条后端：有 openssl 用
            `openssl ts -verify`；没有则用 rfc3161_fallback（asn1crypto + cryptography），
            两条都不通就判红，不跳过。

钉住根证书：`DigiCertTrustedRootG4.pem`，SHA-256 指纹写死在脚本里。根被换掉就判红，
不"自动信任下载来的任何证书"。

用法：
  python rfc3161_stamp.py --check --dir .
  python rfc3161_stamp.py --stamp --dir . --tsa http://timestamp.digicert.com
  python rfc3161_stamp.py --selftest
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

HEAD = "mlog_head_20261202d.json"
TSQ = HEAD + ".tsq"
TSR = HEAD + ".tsr"
ROOT = "DigiCertTrustedRootG4.pem"
ROOT_FP = "552F7BDCF1A7AF9E6CE672017F4F12ABF77240C78E761AC203D1D9D20AC89988"
DEFAULT_TSA = "http://timestamp.digicert.com"

# 验签后端：有 openssl 就用它（外部可审计）；没有就走 rfc3161_fallback（asn1crypto + cryptography，
# 同样做 messageImprint 比对、签名证书链到钉住的根、签名验签），两条路都不通过就判红，不跳过。
HAVE_OPENSSL = shutil.which("openssl") is not None


def _fallback():
    import rfc3161_fallback
    return rfc3161_fallback


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(65536), b""):
            h.update(c)
    return h.hexdigest()


def run(cmd, timeout=60):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:  # noqa: BLE001
        return 125, repr(e)


def root_fingerprint(pem_path):
    if not HAVE_OPENSSL:
        return _fallback().root_fingerprint(pem_path), 0
    rc, out = run(["openssl", "x509", "-in", pem_path, "-noout", "-fingerprint", "-sha256"])
    m = re.search(r"=([0-9A-Fa-f:]{64,})", out)
    return (m.group(1).replace(":", "").upper() if m else None), rc


def reply_text(tsr_path):
    if not HAVE_OPENSSL:
        info, err = _fallback().reply(tsr_path)
        if info is None or info.get("_err"):
            return None, err or info.get("_err")
        info["raw"] = "parsed by rfc3161_fallback (no openssl on PATH)"
        return info, ""
    rc, out = run(["openssl", "ts", "-reply", "-in", tsr_path, "-text"])
    if rc != 0:
        return None, out
    granted = "Status: Granted" in out
    imprint = None
    m = re.search(r"Message data:\s*\n((?:\s+[0-9a-f]{4} - .*\n?)+)", out)
    if m:
        parts = []
        for ln in m.group(1).splitlines():
            after = ln.split("-", 1)[1] if "-" in ln else ""
            hexpart = re.split(r"\s{2,}", after.strip())[0]
            parts.append(re.sub(r"[^0-9a-f]", "", hexpart))
        imprint = "".join(parts)
    ts = None
    t = re.search(r"Time stamp:\s*(\w{3}\s+\d+\s+\d+:\d+:\d+\s+\d{4}\s+GMT)", out)
    if t:
        ts = t.group(1)
    return {"granted": granted, "raw": out, "imprint": imprint, "gen_time": ts}, out


def build_query(head_path, out_path):
    rc, out = run(["openssl", "ts", "-query", "-data", head_path, "-sha256", "-cert", "-out", out_path])
    return rc == 0, out


def post_query(tsa, tsq_path, out_path):
    data = open(tsq_path, "rb").read()
    req = urllib.request.Request(tsa, data=data,
                                 headers={"Content-Type": "application/timestamp-query",
                                          "User-Agent": "lgd-rfc3161/1"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            body = r.read()
    except Exception as e:  # noqa: BLE001
        return False, repr(e)[:120]
    if not body:
        return False, "empty response"
    with open(out_path, "wb") as f:
        f.write(body)
    return True, "%d bytes" % len(body)


def check(d):
    res = []

    def add(k, ok, note):
        res.append({"id": k, "ok": bool(ok), "note": note})

    head = os.path.join(d, HEAD)
    tsq, tsr, root = os.path.join(d, TSQ), os.path.join(d, TSR), os.path.join(d, ROOT)
    missing = [n for n, p in ((HEAD, head), (TSQ, tsq), (TSR, tsr), (ROOT, root)) if not os.path.exists(p)]
    add("R1_files", not missing, "缺 %s" % ",".join(missing) if missing else "头/查询/应答/根证书齐")
    if missing:
        return res, "REFUSED"

    digest = sha256_file(head)
    info, _ = reply_text(tsr)
    backend = "openssl ts -reply" if HAVE_OPENSSL else "纯 Python 后端（无 openssl）"
    add("R2_reply_parses", info is not None, "%s 可解析" % backend if info else "应答解析失败")
    if info is None:
        return res, "REFUSED"

    add("R3_granted", info["granted"], "Status: Granted" if info["granted"] else "未授予")
    add("R4_imprint_matches_current_head", len(info["imprint"] or "") == 64 and info["imprint"] == digest,
        "应答摘要=%s…" % (info["imprint"] or "-")[:16])
    add("R5_gen_time_recorded", info["gen_time"] is not None, "genTime=%s" % (info["gen_time"] or "-"))

    fp, rc = root_fingerprint(root)
    add("R6_root_pinned", fp == ROOT_FP, "根指纹=%s…" % (fp or "-")[:16])

    if HAVE_OPENSSL:
        rc, out = run(["openssl", "ts", "-verify", "-in", tsr, "-queryfile", tsq, "-CAfile", root])
        ok_sig = rc == 0 and "Verification: OK" in out
        note = "用钉住的根验签：%s" % ("OK" if ok_sig else "FAILED")
    else:
        try:
            ok_sig, note = _fallback().verify(tsr, root)
        except Exception as e:  # noqa: BLE001  依赖缺失时判红，不静默放过
            ok_sig, note = False, "无 openssl 且纯 Python 后端不可用：%s" % (str(e)[:100],)
    add("R7_signature_verifies", ok_sig, note)
    anchored = all(r["ok"] for r in res)
    return res, ("ANCHORED" if anchored else "REFUSED")


def stamp(d, tsa):
    head = os.path.join(d, HEAD)
    tsq, tsr = os.path.join(d, TSQ), os.path.join(d, TSR)
    ok, out = build_query(head, tsq)
    if not ok:
        print("FAIL build query: %s" % out[-120:])
        return 1
    ok, note = post_query(tsa, tsq, tsr)
    print("POST %s -> %s" % (tsa, note))
    if not ok:
        return 1
    res, status = check(d)
    for r in res:
        print("%-24s %-4s %s" % (r["id"], "OK" if r["ok"] else "RED", r["note"]))
    print("STATUS", status)
    return 0 if status == "ANCHORED" else 1


def selftest():
    here = os.path.dirname(os.path.abspath(__file__))
    need = [HEAD, TSQ, TSR, ROOT]
    if not all(os.path.exists(os.path.join(here, n)) for n in need):
        # 材料不全时只跑纯函数名目
        print("SKIP part: 缺 %s" % [n for n in need if not os.path.exists(os.path.join(here, n))])
    good = total = 0
    fp, _ = root_fingerprint(os.path.join(here, ROOT))
    total += 1; good += 1 if fp == ROOT_FP else 0
    print("%-30s %s" % ("S1_root_fingerprint", "OK" if fp == ROOT_FP else "FAIL"))

    tmp = tempfile.mkdtemp()
    try:
        for n in need:
            shutil.copy(os.path.join(here, n), os.path.join(tmp, n))

        def run_case(label, mutate, expect_ok):
            td = tempfile.mkdtemp(dir=tmp)
            for n in need:
                shutil.copy(os.path.join(tmp, n), os.path.join(td, n))
            mutate(td)
            res, status = check(td)
            ok = (status == "ANCHORED") == expect_ok
            print("%-30s -> %s" % (label, "PASS" if ok else "WRONG"))
            return ok

        total += 1; good += 1 if run_case("baseline", lambda t: None, True) else 0
        total += 1; good += 1 if run_case(
            "应答被截断", lambda t: open(os.path.join(t, TSR), "wb").write(b"\x30\x03\x02\x01"), False) else 0
        total += 1; good += 1 if run_case(
            "根证书被换", lambda t: open(os.path.join(t, ROOT), "w", encoding="utf-8").write(
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"), False) else 0
        total += 1; good += 1 if run_case(
            "头文件被动", lambda t: open(os.path.join(t, HEAD), "ab").write(b"\n"), False) else 0
        print("SELFTEST %d/%d" % (good, total))
        return 0 if good == total else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=".")
    ap.add_argument("--stamp", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--tsa", default=DEFAULT_TSA)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.stamp:
        return stamp(a.dir, a.tsa)
    res, status = check(a.dir)
    for r in res:
        print("%-24s %-4s %s" % (r["id"], "OK" if r["ok"] else "RED", r["note"]))
    print("STATUS", status)
    return 0 if status == "ANCHORED" else 1


if __name__ == "__main__":
    sys.exit(main())
