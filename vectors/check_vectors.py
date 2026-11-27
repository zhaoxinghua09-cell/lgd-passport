#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""跑向量集：正向逐字节 + 负向逐错误码，Python 与 Node 两实现都要过。

用法：python check_vectors.py [--json]
任何一项不符即 exit 1。
"""
import base64, hashlib, importlib.util, json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
LP = os.path.join(HERE, "..", "src", "lepassport", "__init__.py")
TS = os.path.join(HERE, "..", "js", "lepassport_ts.mjs")
VSET = os.path.join(HERE, "vector-set-v1.json")

spec = importlib.util.spec_from_file_location("lp", LP)
lp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lp)


def jwk_pub(jwk):
    return lp.jwk_to_pub(jwk)


def derive(seed_hex):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))


def resign(req, params_text, comps, priv, g, body):
    """按给定参数重签，保证向量除被测项外处处良构。"""
    values = {"@method": g["method"], "@target-uri": g["uri"],
              "content-digest": lp.digest_header(body),
              "agent-passport": req["agent-passport"],
              "agent-delegation": req["agent-delegation"]}
    base = lp.signature_base(comps, values, params_text)
    sig = priv.sign(base)
    req["Signature-Input"] = "agent-passport=" + params_text
    req["Signature"] = "agent-passport=:" + base64.b64encode(sig).decode() + ":"
    return req


def neg_case(doc, name):
    """把 golden bundle 按 mutate 改成该负向用例的样子，返回调用参数。"""
    g = doc["golden"]
    trust = {k: jwk_pub(v) for k, v in g["trust"].items()}
    body = base64.b64decode(g["body_b64"])
    req = dict(g["req"])
    now = g["now"]
    m = name

    if m == "body":
        body = b'{"hotel":"H-123","amount":"1.00"}'
    elif m == "uri":
        pass  # 由调用处改 uri
    elif m == "method":
        pass
    elif m == "passport_field_controller":
        head, pay, sig = g["passport"].split(".")
        forged = lp.b64u(lp.jcs({**json.loads(lp.unb64u(pay)), "controller": {"id": "org:evil"}}))
        req["agent-passport"] = head + "." + forged + "." + sig
    elif m == "now_plus_3600":
        now = g["now"] + 3600
    elif m == "window_600":
        req = resign(req, lp.sig_params(list(lp.REQUIRED_COMPONENTS), g["now"],
                                        g["now"] + 600, "agent:booking-sub"),
                     list(lp.REQUIRED_COMPONENTS), derive(doc["keys"]["sub"]["seed_hex"]), g, body)
    elif m == "uncovered_digest":
        req = resign(req, lp.sig_params(["agent-passport", "@method", "@target-uri"],
                                        g["now"], g["now"] + 120, "agent:booking-sub"),
                     ["agent-passport", "@method", "@target-uri"],
                     derive(doc["keys"]["sub"]["seed_hex"]), g, body)
    elif m == "keyid_main":
        req = resign(req, lp.sig_params(list(lp.REQUIRED_COMPONENTS), g["now"],
                                        g["now"] + 120, "agent:travel-main"),
                     list(lp.REQUIRED_COMPONENTS), derive(doc["keys"]["main"]["seed_hex"]), g, body)
    elif m == "alg_none":
        head, pay, _ = g["passport"].split(".")
        h = json.loads(lp.unb64u(head))
        h["alg"] = "none"
        req["agent-passport"] = lp.b64u(lp.jcs(h)) + "." + pay + "."
    elif m == "empty_trust":
        trust = {}
    return req, g["method"], g["uri"], body, trust, now


def eval_case(doc, g, trust, body, case):
    """跑一条负向用例，只返回错误码（OK = 不该拒却通过了）。两处调用共用，免得口径不一。"""
    m, want = case["mutate"], case["expected_error_code"]
    try:
        if m.startswith("ident_"):
            ident = "Agent:Booking" if m == "ident_malformed" else "agent:ghost-sub"
            lp.resolve_identifier(ident, doc["c1"]["registry"])
            return "OK"
        if m in ("passport_ttl", "key_thumbprint", "tsl_revoked", "tsl_stale"):
            c6t = {k: jwk_pub(v) for k, v in doc["c6tsl"]["trust"].items()}
            iss_priv = derive(doc["keys"]["issuer"]["seed_hex"])
            pay = json.loads(lp.unb64u(g["passport"].split(".")[1]))
            calls = {
                "passport_ttl": lambda: lp.verify_passport(
                    lp.issue_passport(iss_priv, "issuer.example", "agent:travel-main",
                                      jwk_pub(doc["keys"]["main"]["jwk"]), "org:acme-travel",
                                      ["read"], "sha256:" + "aa" * 32, ttl=90000, now=g["now"]),
                    c6t, now=g["now"]),
                "key_thumbprint": lambda: lp.verify_passport(
                    lp.jwt_encode({**pay, "key_thumbprint": "AAA-not-this-key"}, iss_priv,
                                  lp.PASSPORT_TYP, "issuer.example"), c6t, now=g["now"]),
                "tsl_revoked": lambda: lp.status_list_check(
                    lp.verify_status_list(doc["c6tsl"]["token"], c6t, now=g["now"]), 3),
                "tsl_stale": lambda: lp.verify_status_list(
                    doc["c6tsl"]["token"], c6t, now=g["now"] + 7200),
            }
            calls[m]()
            return "OK"
        if m.startswith("rev_"):
            c6 = doc["c6"]
            c6trust = {k: jwk_pub(v) for k, v in c6["trust"].items()}
            calls = {
                "rev_stale": lambda: lp.verify_revocation_list(c6["lists"]["fresh"], c6trust,
                                                              now=g["now"] + 900),
                "rev_loose": lambda: lp.verify_revocation_list(c6["lists"]["loose"], c6trust,
                                                              now=g["now"]),
                "rev_actor": lambda: lp.verify_request(g["req"], g["method"], g["uri"], body, c6trust,
                                                       now=g["now"],
                                                       revocation={"entries": ["agent:booking-sub"]}),
                "rev_root": lambda: lp.verify_request(g["req"], g["method"], g["uri"], body, c6trust,
                                                      now=g["now"],
                                                      revocation={"entries": [g["root_jti"]]}),
            }
            calls[m]()
            return "OK"
        req, method, uri, body2, tr, now = neg_case(doc, m)
        if m == "uri":
            uri = "https://evil.example/book"
        if m == "method":
            method = "GET"
        if m == "scope_admin":
            lp.verify_chain(g["passport"], g["chain"], ["admin"], trust, now=g["now"])
            return "OK"
        lp.verify_request(req, method, uri, body2, tr, now=now)
        return "OK"
    except lp.Reject as e:
        return getattr(e, "code", "?")


def main():
    doc = json.load(open(VSET, encoding="utf-8"))
    rows = []

    def note(name, ok, detail):
        rows.append(("PASS" if ok else "FAIL", name, detail))

    # 1) JCS 正向：Python 与 Node 都要逐字节对上
    py_ok = ts_ok = 0
    for v in doc["jcs"]:
        canon = lp.jcs(v["input"]).decode("utf-8")
        if canon == v["expected_canonical"] and hashlib.sha256(canon.encode()).hexdigest() == v["sha256"]:
            py_ok += 1
        tmp = os.path.join(tempfile.gettempdir(), "vset_%s.json" % v["name"])
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(v["input"], f, ensure_ascii=False)
        r = subprocess.run(["node", TS, "jcs", tmp], capture_output=True, text=True, encoding="utf-8")
        if r.returncode == 0 and r.stdout.strip() == v["expected_canonical"]:
            ts_ok += 1
        os.remove(tmp)
    note("JCS 正向 · Python 逐字节", py_ok == len(doc["jcs"]), "%d/%d" % (py_ok, len(doc["jcs"])))
    note("JCS 正向 · Node 逐字节", ts_ok == len(doc["jcs"]), "%d/%d" % (ts_ok, len(doc["jcs"])))

    # 2) golden bundle 必须过，且 actor/controller 与声明一致
    g = doc["golden"]
    trust = {k: jwk_pub(v) for k, v in g["trust"].items()}
    body = base64.b64decode(g["body_b64"])
    try:
        who = lp.verify_request(g["req"], g["method"], g["uri"], body, trust, now=g["now"])
        ok = (who["actor"] == g["expected"]["actor"] and who["controller"] == g["expected"]["controller"])
        note("golden bundle 验过且主体一致", ok, "%s / %s" % (who["actor"], who["controller"]))
    except lp.Reject as e:
        note("golden bundle 验过且主体一致", False, "误拒：%s" % e)

    # 3) 负向：逐条要求错误码精确匹配
    for case in doc["negatives"]:
        want = case["expected_error_code"]
        code = eval_case(doc, g, trust, body, case)
        if code == "OK":
            note(case["name"], False, "本该拒却通过")
        else:
            note(case["name"] + " → " + want, code == want, "code=%s" % code)

    # 4) C1 标识可解析：数据驱动，语法/登记两档必须分开报
    c1 = doc.get("c1")
    if c1:
        reg = c1["registry"]
        for c in c1["cases"]:
            try:
                r = lp.resolve_identifier(c["id"], reg)
                if "expected_error_code" in c:
                    note("C1 %s" % c["id"], False, "本该拒却通过")
                    continue
                ok = (all(str(r[k]) == str(v) for k, v in c["expect"].items())
                      and sorted(r) == sorted(c1["expected_field_set"]))
                note("C1 %s（解析字段集一致）" % c["id"], ok, "keys=%s" % ",".join(sorted(r)))
            except lp.Reject as e:
                want = c.get("expected_error_code")
                note("C1 %s → %s" % (c["id"], want), want is not None and e.code == want, "code=%s" % e.code)

    # 5) C6 吊销：清单新鲜度与"人/根被撤"必须分开报
    c6 = doc.get("c6")
    if c6:
        c6trust = {k: jwk_pub(v) for k, v in c6["trust"].items()}
        for ev in c6["evaluation"]:
            want = ev.get("expected_error_code")
            try:
                if ev["kind"] == "list":
                    lp.verify_revocation_list(c6["lists"][ev["list"]], c6trust, now=ev["now"])
                else:
                    rev = (lp.verify_revocation_list(c6["lists"][ev["list"]], c6trust,
                                                     now=ev.get("now", g["now"]))
                           if ev.get("list") else {"entries": ev.get("entries", [])})
                    lp.verify_request(g["req"], g["method"], g["uri"], body, c6trust,
                                      now=g["now"], revocation=rev)
                note("C6 " + ev["name"], want is None, "通过")
            except lp.Reject as e:
                note("C6 %s → %s" % (ev["name"], want), want is not None and e.code == want,
                     "code=%s" % e.code)

    # 5b) C6·TSL：与 le §7 引用的状态清单互操作
    c6t = doc.get("c6tsl")
    if c6t:
        t2 = {k: jwk_pub(v) for k, v in c6t["trust"].items()}
        for ev in c6t["evaluation"]:
            want = ev.get("expected_error_code")
            try:
                sl_body = lp.verify_status_list(c6t["token"], t2, now=ev.get("now", g["now"]))
                if ev["kind"] == "bit":
                    lp.status_list_check(sl_body, ev["index"])
                note("TSL " + ev["name"], want is None, "通过" if want is None else "本该拒")
            except lp.Reject as e:
                note("TSL %s → %s" % (ev["name"], want), want is not None and e.code == want,
                     "code=%s" % e.code)

    # 6) 第二实现：直接吃同一份向量数据（证明"别人能按这份数据复算"）
    r = subprocess.run(["node", TS, "checkdata", VSET], capture_output=True, text=True, encoding="utf-8")
    last = [ln for ln in r.stdout.strip().splitlines() if ln.startswith("RESULT:")]
    note("TS 消费同一份向量（C1+C6）", r.returncode == 0, last[-1] if last else r.stderr.strip()[:80])

    # 7) 错误码对齐：同一套用例，两实现必须报同一个码（否则读数无法并列）
    r = subprocess.run(["node", TS, "codes"], capture_output=True, text=True, encoding="utf-8")
    ts_codes = dict(ln.split("|", 1) for ln in r.stdout.strip().splitlines() if "|" in ln)
    py_codes = {c["name"]: eval_case(doc, g, trust, body, c) for c in doc["negatives"]}
    common = [n for n in py_codes if n in ts_codes]
    mism = ["%s(py=%s, ts=%s)" % (n, py_codes[n], ts_codes[n]) for n in common if py_codes[n] != ts_codes[n]]
    note("错误码对齐 · Python vs Node", not mism,
         "%d/%d 一致" % (len(common) - len(mism), len(common)) if not mism else "；".join(mism))

    if "--json" in sys.argv:
        print(json.dumps({"ok": all(r[0] == "PASS" for r in rows),
                          "cases": [{"result": r[0], "name": r[1], "detail": r[2]} for r in rows]},
                         ensure_ascii=False, indent=2))
    else:
        for r in rows:
            print("%-4s %-52s %s" % r)
        passed = sum(1 for r in rows if r[0] == "PASS")
        print("\nRESULT: %d/%d %s" % (passed, len(rows),
              "向量集全过（两实现 + 逐错误码）" if passed == len(rows) else "有项不符"))
    return 0 if all(r[0] == "PASS" for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())

