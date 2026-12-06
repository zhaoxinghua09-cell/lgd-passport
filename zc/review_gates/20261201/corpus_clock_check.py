# -*- coding: utf-8 -*-
"""corpus_clock_check.py —— 第三方语料的「时间锚自洽」检查器（自带 CBOR 编解码，零依赖）

为什么要有这一项
----------------
有的语料族用一个常量当「验证时刻」，又在别的常量上写下同一个时刻。两边一旦
不同步，判据就会拿错的钟去判「已过期 / 尚未生效」，而 ground truth 仍然写着
「本用例应当被拒」。这种错不会让任何一条测试变红：生成器和检查器读的是同一个
错数，于是它们彼此同意。所以它只能被「外部实现拿成员自己的 verificationTime
去判」抓出来。

本器只做一件事：对一族 SCITT-COSE 声明，取每个成员自己声明的 verificationTime
当参考钟，看它的时间声明站在哪一侧。

规则
----
R3（缺陷）  票据 iat 晚于该成员的 verificationTime。
            拿到票据就说明已经注册；注册时刻不可能在验证时刻之后。
R1（记录）  声明体 exp 晚于 verificationTime。是否缺陷取决于用例是否主张「已过期」，
            本器无 MANIFEST 时只记录。
R2（记录）  声明体 nbf 晚于 verificationTime。对「尚未生效」用例是设计意图，只记录。
R4（缺陷）  同族出现多个不同的票据 iat：一族里并存两个钟。

用法
----
  python corpus_clock_check.py --dir <statements 目录> [--out receipt.json]
  python corpus_clock_check.py --selftest     # 正例必过、负例必红

退出码：0 自洽；1 发现缺陷；2 用法错误。
"""
import json, sys, os, glob, hashlib, argparse, datetime as dt, tempfile

L_CWT, L_RECEIPTS = 15, 394
CWT_EXP, CWT_NBF, CWT_IAT = 4, 5, 6


def dec(b, i=0):
    if i >= len(b):
        raise ValueError("eof")
    ib = b[i]; mt = ib >> 5; ai = ib & 0x1F; i += 1
    if ai < 24:
        n = ai
    elif ai == 24:
        n = b[i]; i += 1
    elif ai == 25:
        n = int.from_bytes(b[i:i + 2], "big"); i += 2
    elif ai == 26:
        n = int.from_bytes(b[i:i + 4], "big"); i += 4
    elif ai == 27:
        n = int.from_bytes(b[i:i + 8], "big"); i += 8
    else:
        raise ValueError("unsupported additional info %d" % ai)
    if mt == 0:
        return n, i
    if mt == 1:
        return -1 - n, i
    if mt == 2:
        return b[i:i + n], i + n
    if mt == 3:
        return b[i:i + n].decode("utf-8", "replace"), i + n
    if mt == 4:
        out = []
        for _ in range(n):
            v, i = dec(b, i); out.append(v)
        return out, i
    if mt == 5:
        out = {}
        for _ in range(n):
            k, i = dec(b, i); v, i = dec(b, i); out[k] = v
        return out, i
    if mt == 6:
        v, i = dec(b, i); return v, i
    return None, i


def _head(mt, n):
    if n < 24:
        return bytes([mt << 5 | n])
    if n < 256:
        return bytes([mt << 5 | 24, n])
    if n < 65536:
        return bytes([mt << 5 | 25]) + n.to_bytes(2, "big")
    return bytes([mt << 5 | 26]) + n.to_bytes(4, "big")


def enc(v):
    """只覆盖本器造夹具需要的子集。"""
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if v is None:
        return b"\xf6"
    if isinstance(v, int):
        return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if isinstance(v, bytes):
        return _head(2, len(v)) + v
    if isinstance(v, str):
        e = v.encode("utf-8"); return _head(3, len(e)) + e
    if isinstance(v, list):
        return _head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        out = _head(5, len(v))
        for k, x in v.items():
            out += enc(k) + enc(x)
        return out
    if isinstance(v, Tag):
        return _head(6, v.tag) + enc(v.value)
    raise TypeError(type(v))


class Tag:
    def __init__(self, tag, value):
        self.tag, self.value = tag, value


def iso(x):
    try:
        return dt.datetime.fromtimestamp(x, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return str(x)


def parse_time(s):
    if not s:
        return None
    return int(dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")
               .replace(tzinfo=dt.timezone.utc).timestamp())


def inspect(path):
    doc = json.load(open(path, encoding="utf-8"))
    vt = parse_time(doc.get("verificationTime"))
    outer = dec(bytes.fromhex(doc["transparentStatement"]))[0]
    if not (isinstance(outer, list) and len(outer) == 4):
        raise ValueError("not a COSE_Sign1")
    prot, uh = outer[0], outer[1]
    ph = dec(prot)[0] if isinstance(prot, bytes) else prot
    uhd = dec(uh)[0] if isinstance(uh, bytes) else uh
    claims = (ph or {}).get(L_CWT) or {}
    claims = dec(claims)[0] if isinstance(claims, bytes) else claims
    exp, nbf = claims.get(CWT_EXP), claims.get(CWT_NBF)
    receipts = None
    for h in (uhd, ph):
        if isinstance(h, dict) and L_RECEIPTS in h:
            receipts = h[L_RECEIPTS]
            break
    receipts = receipts or []
    iats = []
    for r in receipts:
        rb = dec(r)[0] if isinstance(r, bytes) else r
        if isinstance(rb, list) and rb and isinstance(rb[0], bytes):
            rph = dec(rb[0])[0]
            if isinstance(rph, dict):
                rc = rph.get(L_CWT) or {}
                if isinstance(rc, bytes):
                    rc = dec(rc)[0]
                if isinstance(rc, dict) and isinstance(rc.get(CWT_IAT), int):
                    iats.append(rc[CWT_IAT])
    return {"file": os.path.basename(path), "verificationTime": vt,
            "exp": exp, "nbf": nbf, "receiptIats": iats}


def check_dir(d):
    paths = sorted(glob.glob(os.path.join(d, "*.json")))
    findings, observations, members = [], [], []
    for p in paths:
        try:
            m = inspect(p)
        except Exception as e:
            findings.append({"file": os.path.basename(p), "rule": "R0", "detail": "unreadable: %s" % e})
            continue
        members.append(m)
        vt = m["verificationTime"]
        if vt is None:
            findings.append({"file": m["file"], "rule": "R0", "detail": "no verificationTime"})
            continue
        if isinstance(m["exp"], int) and m["exp"] > vt:
            observations.append({"file": m["file"], "rule": "R1",
                                 "detail": "exp %d (%s) is %ds after verificationTime — defect only if the case declares expired"
                                           % (m["exp"], iso(m["exp"]), m["exp"] - vt)})
        if isinstance(m["nbf"], int) and m["nbf"] > vt:
            observations.append({"file": m["file"], "rule": "R2",
                                 "detail": "nbf %d (%s) is %ds after verificationTime — legitimate if the case declares not-yet-valid"
                                           % (m["nbf"], iso(m["nbf"]), m["nbf"] - vt)})
        for iat in m["receiptIats"]:
            if iat > vt:
                findings.append({"file": m["file"], "rule": "R3",
                                 "detail": "receipt iat %d (%s) is %ds after verificationTime"
                                           % (iat, iso(iat), iat - vt)})
    dist = sorted({i for m in members for i in m["receiptIats"]})
    if len(dist) > 1:
        findings.append({"file": "*", "rule": "R4",
                         "detail": "distinct receipt iat values in family: %s" % dist})
    h = hashlib.sha256()
    for p in paths:
        h.update(open(p, "rb").read())
    return {
        "instrument": "corpus_clock_check/1",
        "directory": os.path.abspath(d),
        "members": len(members),
        "membersWithReceipts": sum(1 for m in members if m["receiptIats"]),
        "corpusSha256": h.hexdigest(),
        "distinctReceiptIats": dist,
        "findings": findings,
        "observations": observations,
        "verdict": "self-consistent" if not findings else "inconsistent",
        "proves": "拿成员自己的 verificationTime 当参考钟时，这一族的时间声明站在哪一侧",
        "does_not_prove": "不知道 MANIFEST 的预期判定，故 R1/R2 只记录不判红；不验签、不验包含证明",
    }


# ---------------- 自测：正例与负例都由本器现场造，不引用任何第三方字节 ----------------

VT = 1788955200          # 2026-09-09T12:00:00Z
DAY = 86400
KID = b"transparency-service-1"


def _member(vt, exp=None, nbf=None, iats=()):
    claims = {}
    if exp is not None:
        claims[CWT_EXP] = exp
    if nbf is not None:
        claims[CWT_NBF] = nbf
    prot = enc({1: -19, 15: claims} if claims else {1: -19})
    receipts = []
    for iat in iats:
        rprot = enc({1: -7, 4: KID, 15: {CWT_IAT: iat}})
        receipts.append(Tag(18, [rprot, {}, b"leaf", b"sig"]))
    uh = {L_RECEIPTS: receipts} if receipts else {}
    body = Tag(18, [prot, uh, b'{"payload":1}', b"sig"])
    return {"verificationTime": iso(vt), "transparentStatement": enc(body).hex()}


def _write(d, name, doc):
    with open(os.path.join(d, name + ".json"), "w", encoding="utf-8") as f:
        json.dump(doc, f)


def selftest():
    cases = []

    def run(label, docs, want_verdict, want_rules):
        with tempfile.TemporaryDirectory() as d:
            for n, doc in docs:
                _write(d, n, doc)
            r = check_dir(d)
            got = sorted({f["rule"] for f in r["findings"]})
            ok = r["verdict"] == want_verdict and got == sorted(want_rules)
            cases.append(ok)
            print("%-46s want=%-15s %-14s rules=%s %s"
                  % (label, want_verdict, r["verdict"], got, "OK" if ok else "FAIL"))

    # 1 正例：票据 iat 正好等于验证时刻
    run("iat == verificationTime", [("a", _member(VT, iats=[VT]))], "self-consistent", [])
    # 2 负例：票据 iat 晚一天（本器要抓的那种）
    run("iat = verificationTime + 1 day", [("b", _member(VT, iats=[VT + DAY]))], "inconsistent", ["R3"])
    # 3 负例：两张票据，一张晚一天 -> 一条 R3；同族两个 iat 值，另触发 R4
    run("two receipts, one late", [("c", _member(VT, iats=[VT, VT + DAY]))], "inconsistent", ["R3", "R4"])
    # 4 记录项：exp 在验证之后，但没有 MANIFEST -> 不算缺陷
    run("exp after vt, no manifest", [("d", _member(VT, exp=VT + DAY, iats=[VT]))], "self-consistent", [])
    # 5 负例：一族里两个不同的 iat -> R4
    run("two clocks in one family",
        [("e1", _member(VT, iats=[VT])), ("e2", _member(VT, iats=[VT + DAY]))], "inconsistent", ["R3", "R4"])
    # 6 正例：无票据的成员不因缺 iat 被误判
    run("member without receipt", [("f", _member(VT))], "self-consistent", [])

    good = sum(1 for c in cases if c)
    print("SELFTEST %d/%d" % (good, len(cases)))
    return 0 if good == len(cases) else 1


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir")
    ap.add_argument("--out")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    if not a.dir or not os.path.isdir(a.dir):
        print(__doc__)
        return 2
    r = check_dir(a.dir)
    print(json.dumps({k: v for k, v in r.items()
                      if k not in ("findings", "observations", "proves", "does_not_prove")}, indent=1))
    by = {}
    for f in r["findings"]:
        by[f["rule"]] = by.get(f["rule"], 0) + 1
    ob = {}
    for f in r["observations"]:
        ob[f["rule"]] = ob.get(f["rule"], 0) + 1
    print("findings by rule: %s | observations: %s" % (by or "none", ob or "none"))
    for f in r["findings"][:8]:
        print("  ", f["file"], f["rule"], f["detail"])
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(r, f, ensure_ascii=False, indent=2)
        print("receipt ->", a.out)
    return 0 if not r["findings"] else 1


if __name__ == "__main__":
    sys.exit(main())
