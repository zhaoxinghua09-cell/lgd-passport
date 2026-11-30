# -*- coding: utf-8 -*-
"""发布前审查 · 十二门机器判据（v4, 2026-11-26）

在 v3 九门之上，把 owner 那句要求里"全量""专家""GitHub 全部外人实测"三个词
真正落成机器判据 —— v3 只要求"有分母"，谁都能把分母写成 3；v4 要求分母等于全集。

  G1 用专家        G2 走流程      G3 全面调研（含"不如"行）
  G4 红队测试      G5 外人全量实跑  G6 外部 AI 全量实跑
  G7 引用可直达    G8 可视化 0 外链  G9 外部可及（匿名）
  G10 全量：分母必须等于 universe（新）      —— 防"只跑 3 件说跑了全部"
  G11 签字可校验：expert/<id>.json + 每件产物 sha256（新） —— 防"签了但东西后来改了"
  G12 GitHub 实跑可复现：commands + 30 天内 + 陌生人（新）  —— 防"只有字段没有命令"

三者每一门都有投毒样本，写法：python standards_check_v4.py --selftest

v3 相对 v2 收紧的六处（本条沿用，v4 不改）：
  G3 不再只看两个词：≥8 条带 URL 的竞品、≥2 行"不如"、证据必须带近期日期
  G4 红队须有证据 JSON：cases≥3、hits≥1、fixed≥1（"打中并已改"才叫红队）
  G6 外部 AI 须有评审件本体，且其内出现该模型串、交代失败条数
  G7 每条链接须带 checked_at 与 content_matched；带锚点的须 anchor_ok；
      若给了 doc，文档里的 URL 必须与 JSON 一一对上（防"文档 20 条、实测 3 条"）
  G8 可视化须有 <title>、每个 <svg> 带 aria-label、页面写明数据来源与生成时间
  G9 匿名实测须带 commit、runner、clone_source，且 runner_collaborator 必须为 false
用法：
  python standards_check_v4.py --ledger <ledger.json> --dir <审查目录> [--json out.json]
  python standards_check_v4.py --selftest        # 用"投毒样本"证明每一门都会红
"""
import argparse, datetime, json, pathlib, re, sys

VENDOR_EXCLUDE = ("same",)

# owner 自己的三个 GitHub 身份。出现其中任何一个，说明这份"外人实跑"证据
# 是由我们来托管或跑的——那不是外人，是自证。2026-11-26 Muse 事件后被加进 G5。
OWNER_ACCOUNTS = ("zhaoxinghua09-cell", "LGD-Eval", "stevenzhao07")

# v4.1 起：新件的"外人实跑"证据须自带可核的关系来源；旧件不追溯。
REL_RULE_FROM = datetime.date(2026, 11, 27)
REL_OK = ("none", "unrelated", "no-relation")

def _g(row, key):
    v = (row.get("gates") or {}).get(key) or {}
    if isinstance(v, str):
        return {"verdict": v}
    return v

def s8b_ok(row):
    """S8-b（v14 §十六）：信函类四条齐才算 G8 绿；任一条缺，G8 回落红。"""
    s = row.get("s8b") or {}
    try:
        n = int(s.get("self_check_assertions", 0))
    except Exception:
        n = 0
    return bool(s.get("public_copy") is False and str(s.get("signed_by") or "").strip()
                and s.get("no_board_noted") is True and n >= 3
                and (s.get("numbers_traced") or [])
                and s.get("promise_words_hit", []) == [])


def passed(row, key):
    return _g(row, key).get("verdict") == "PASS"

def has_den(row, key):
    v = _g(row, key)
    return isinstance(v.get("denominator"), int) and v["denominator"] > 0 and v.get("checked") == v["denominator"]

def vendor(m):
    if not m:
        return ""
    s = re.split(r"[\s(]", m.strip())[0].lower()
    return s.split("/", 1)[0] if "/" in s else s

def viz_stats(p):
    pp = pathlib.Path(p)
    if not pp.is_file():
        return None
    html = pp.read_text(encoding="utf-8", errors="replace")
    load = len(re.findall(r"src\s*=", html)) + html.count("<img")
    load += len(re.findall(r'href\s*=\s*"http', html)) + len(re.findall(r"url\(http", html))
    return {"external": load, "svg": html.count("<svg"), "bytes": pp.stat().st_size,
            "title": bool(re.search(r"<title>[^<]+</title>", html)),
            "aria": len(re.findall(r'aria-label\s*=', html)),
            "来源": bool(re.search(r"数据来源|数据源|生成时间|generated", html) or
                         re.search(r"数据来源|数据源|生成时间|generated", html))}


def _load_json(p):
    try:
        pp = pathlib.Path(p)
        return json.loads(pp.read_text(encoding="utf-8")) if pp.is_file() else None
    except Exception:
        return None


def _n(v):
    """计数可能写成 int，也可能写成"已修清单"列表：两种都收，缺则 0。"""
    if isinstance(v, bool):
        return 0
    if isinstance(v, int):
        return v
    if isinstance(v, list):
        return len(v)
    return 0


def _recent(txt, days=60):
    """证据里必须出现一个不太旧的日期，否则'调研'可能是三个月前的存档。"""
    ds = re.findall(r"20\d\d-\d\d-\d\d", txt)
    if not ds:
        return False
    last = max(ds)
    try:
        return (datetime.date.today() - datetime.date.fromisoformat(last)).days <= days
    except Exception:
        return False

def _days_since(s):
    """'2026-11-26T10:00:00' / '2026-11-26' → 距今天数；解析不了给 9999（当过期）。"""
    try:
        return (datetime.date.today() - datetime.date.fromisoformat(str(s)[:10])).days
    except Exception:
        return 9999

DISADV = ("不如", "落后", "0 分", "缺口", "实况", "不遮掩")

# owner 的八条原话（参加国际组织的基本要求）→ 本判器的十二门。
# 用途：python standards_check_v5.py --map，把"要求"和"哪台机器在判"对上号。
REQ_MAP = [
    ("使用专家", ["G1", "G11"]),
    ("走流程", ["G2"]),
    ("全面调研（含最好的）", ["G3"]),
    ("红队测试", ["G4"]),
    ("外人全量实跑", ["G5", "G9"]),
    ("外部 AI 全量实跑", ["G6"]),
    ("引用链接要能直达", ["G7"]),
    ("可视化做到最好", ["G8"]),
    ("GitHub 资料全部外人角度实测", ["G9", "G12"]),
    ("全量（防只跑 3 件说全跑）", ["G10"]),
]

def print_req_map():
    print("原话 → 门")
    for req, gs in REQ_MAP:
        names = {k: n for k, n in GATES}
        print("  %-24s %s  %s" % (req, "/".join(gs),
                                  "；".join(names.get(g, "") for g in gs)[:70]))

GATES = [
    ("G1", "用专家（S1 双角色 + S10 独立身份 + S11 终审）"),
    ("G2", "走流程（S2 L0–L3 + L3 授权原话）"),
    ("G3", "全面调研（S3，含最好的 + 至少一行不如）"),
    ("G4", "红队测试（S4，≥1 条打中并已改）"),
    ("G5", "外人全量实跑（S5 + S9，分母>0）"),
    ("G6", "外部 AI 全量实跑（S6，与 S1 不同供应商）"),
    ("G7", "引用可直达（S7，200 + 内容标记，分母>0）"),
    ("G8", "可视化做到最好（S8，≥3 图、0 外链）"),
    ("G9", "外部可及（我方 GitHub 资料匿名可 clone / 可读回，rc 全 0）"),
    ("G10", "全量：分母等于 universe"),
    ("G11", "专家签字可校验（产物 sha256 绑定）"),
    ("G12", "GitHub 实跑可复现（commands + 30 天内 + 陌生人）"),
]

# 物件级适用（v15 §十七）：问路信（inquiry）不是对外主张件。
# 它的唯一目的是"拿到一个通道"，不是"证明我们对"。所以专家签字（G1/G11）、
# 外人全量实跑（G5）、GitHub 实跑（G12）对它不适用——但"不适用"必须写清理由，
# 没写理由就不是不适用，是缺门。G7（链接可直达）与 G8（S8-b）不许豁免：
# 问路信也要每条链接能点开、也要一对一、无承诺、无公开副本。
NA_BY_TYPE = {"inquiry": ("G1", "G2", "G3", "G4", "G5", "G6", "G9", "G10", "G11", "G12")}
NA_REASON_MIN = 12   # 理由少于 12 字视为"没写"


def judge(row, base: pathlib.Path):
    base = pathlib.Path(base)
    ok, why = {}, {}

    s1 = passed(row, "S1") and has_den(row, "S1")
    s10 = _g(row, "S10").get("verdict")
    indep = s10 == "PASS" or (s10 == "EXEMPT-BY-L3" and bool(row.get("l3_authorization")))
    s11 = _g(row, "S11").get("verdict") in ("PASS", "EXEMPT-BY-L3")
    ok["G1"] = bool(s1 and indep and s11)
    why["G1"] = "S1=%s%s S10=%s S11=%s L3=%s" % (_g(row, "S1").get("verdict"), "" if s1 else "(无分母)", s10,
                                                 _g(row, "S11").get("verdict"), bool(row.get("l3_authorization")))

    ok["G2"] = bool(passed(row, "S2") and has_den(row, "S2") and row.get("authorization"))
    why["G2"] = "S2=%s%s auth=%s" % (_g(row, "S2").get("verdict"), "" if has_den(row, "S2") else "(无分母)",
                                     bool(row.get("authorization")))

    ev = _g(row, "S3").get("evidence") or ""
    p = base / ev if ev else None
    txt = p.read_text(encoding="utf-8", errors="replace") if p and p.is_file() else ""
    urls = set(re.findall(r"https?://[^\s\)\]\u3000\"'<>]+", txt))
    dis_lines = sum(1 for line in txt.splitlines() if any(m in line for m in DISADV))
    ok["G3"] = bool(passed(row, "S3") and has_den(row, "S3") and txt
                    and any(m in txt for m in DISADV) and ("最好" in txt)
                    and len(urls) >= 8 and dis_lines >= 2 and _recent(txt))
    why["G3"] = "S3=%s 证据=%s 竞品链接=%d 不如行=%d 近期=%s" % (
        _g(row, "S3").get("verdict"), ev or "无", len(urls), dis_lines, _recent(txt))

    ev4 = _g(row, "S4").get("evidence") or ""
    j4 = _load_json(base / ev4) if ev4 else None
    # two shapes are in use: a redteam receipt {cases,hits,fixed} and the 九门 receipt
    # {"S4": {attacks, hits_fixed, fixed}}. Accept both, require hits>=1 and fixed>=1.
    if j4 and isinstance(j4.get("S4"), dict):
        s4 = j4["S4"]
    elif j4 and isinstance((j4.get("gates") or {}).get("S4"), dict):
        s4 = j4["gates"]["S4"]
    else:
        s4 = j4 or {}
    if "attacks" in s4:
        c4, h4, f4 = s4.get("attacks"), s4.get("hits_fixed"), s4.get("fixed")
    else:
        c4, h4, f4 = s4.get("cases"), s4.get("hits"), s4.get("fixed")
    ok["G4"] = bool(passed(row, "S4") and has_den(row, "S4") and j4
                    and _n(c4) >= 3 and _n(h4) >= 1 and _n(f4) >= 1)
    why["G4"] = "S4=%s%s 证据=%s cases=%s hits=%s fixed=%s" % (
        _g(row, "S4").get("verdict"), "" if has_den(row, "S4") else "(无分母)",
        ev4 or "无", _n(c4), _n(h4), _n(f4))

    # G5 的两件之一 S9 是"外人跑"，因此 S9 不能只靠一个 PASS 字。
    # 2026-11-26 的教训：Muse 跑了 4/4 PASS，却明说"我是 owner 的顾问，不算外人"——
    # 自述式 runner_collaborator=false 挡不住这一类。所以 G5 的 S9 要求证据本体在，
    # 且证据里不能出现 owner 自己的账号（那等于自证）。
    s9ev = _g(row, "S9").get("evidence") or ""
    s9p = base / s9ev if s9ev else None
    s9txt = s9p.read_text(encoding="utf-8", errors="replace") if s9p and s9p.is_file() else ""
    s9_has_body = bool(s9txt.strip())
    s9_owner = any(o.lower() in s9txt.lower() for o in OWNER_ACCOUNTS)
    s9ok = bool(passed(row, "S9") and has_den(row, "S9") and s9_has_body and not s9_owner)
    rel_why = "不追溯(旧件)"
    mrel = re.search(r"(20\d\d)(\d\d)(\d\d)", str(row.get("id", "")))
    new_item = False
    if mrel:
        try:
            new_item = datetime.date(int(mrel.group(1)), int(mrel.group(2)), int(mrel.group(3))) >= REL_RULE_FROM
        except Exception:
            new_item = False
    d9 = {}
    if s9p and s9ev.lower().endswith(".json"):
        try:
            d9 = json.loads(s9txt)
        except Exception:
            d9 = {}
    if s9ok and s9p and s9ev.lower().endswith(".json"):
        # 2026-11-27（红队 A8）：回执不写谁跑的，就等于"谁都像自己刚跑出来的"。
        # 所以 S9 的证据里必须点出一个跑的人；空字符串、null、缺字段一律按自跑处理。
        # 这不追溯旧件以外的语义：只要证据是 JSON 就查，因为它不改变格式。
        named = d9.get("run_by") or d9.get("runner") or d9.get("operator")
        if not (isinstance(named, str) and named.strip()):
            s9ok = False
            rel_why += " 无跑者名（run_by/runner 皆空 ⇒ 自跑，不得记为他证）"
        elif str(d9.get("evidence_class", "")).strip().lower() in ("self-run", "self_run", "selfrun"):
            s9ok = False
            rel_why += " evidence_class=%s（自己跑的）" % d9.get("evidence_class")
    if s9ok and new_item:
        rel = rsrc = None
        if s9p and s9ev.lower().endswith(".json"):
            rel = d9.get("relationship")
            rsrc = d9.get("relationship_source")
        rel_ok = rel in REL_OK and isinstance(rsrc, str) and rsrc.startswith("http")
        s9ok = bool(s9ok and rel_ok)
        rel_why = "新件 relationship=%s 来源=%s" % (rel, bool(rsrc))
    ok["G5"] = bool(passed(row, "S5") and has_den(row, "S5") and s9ok)
    why["G5"] = "S5=%s%s S9=%s%s 证据=%s 有本体=%s owner自证=%s %s" % (
        _g(row, "S5").get("verdict"), "" if has_den(row, "S5") else "(无分母)",
        _g(row, "S9").get("verdict"), "" if has_den(row, "S9") else "(无分母)",
        s9ev or "无", s9_has_body, s9_owner, rel_why)

    ev6 = _g(row, "S6").get("evidence") or ""
    p6 = base / ev6 if ev6 else None
    txt6 = p6.read_text(encoding="utf-8", errors="replace") if p6 and p6.is_file() else ""
    j6 = _load_json(p6) if p6 else None
    body6 = txt6 + (json.dumps(j6, ensure_ascii=False) if j6 else "")
    m6 = str(row.get("S6_model") or "")
    FIND6 = ("FAIL", "failed", "FAILED", "overstatement", "不可验", "部分", "partly",
             "不成立", "不正确", "缺口", "失败")
    ok["G6"] = bool(passed(row, "S6") and has_den(row, "S6")
                    and vendor(m6) != vendor(row.get("S1_model"))
                    and body6 and any(w in body6 for w in FIND6))
    why["G6"] = "S6=%s%s S6_model=%s 证据=%s 与S1异供应商=%s 有评审发现=%s" % (
        _g(row, "S6").get("verdict"), "" if has_den(row, "S6") else "(无分母)", m6, ev6 or "无",
        vendor(m6) != vendor(row.get("S1_model")), any(w in body6 for w in FIND6))

    s7ok = passed(row, "S7") and has_den(row, "S7")
    s7ev = _g(row, "S7").get("evidence") or ""
    s7p = base / s7ev if s7ev else None
    try:
        j7 = json.loads(s7p.read_text(encoding="utf-8")) if s7p and s7p.is_file() else None
    except Exception:
        j7 = None
    if j7:
        rr = j7.get("rows") or j7.get("links") or []
        if rr:
            dead = []
            for x in rr:
                if str(x.get("verdict", "")).upper() != "PASS":
                    dead.append(x)
                    continue
                st = x.get("status", x.get("http_status", x.get("html_status")))
                if st is not None and str(st) not in ("200", "None"):
                    dead.append(x)
                    continue
                at = x.get("checked_at") or x.get("at") or j7.get("checked_at") or j7.get("at")
                if not at:
                    dead.append(x); continue
                cm = (x.get("content_matched") if "content_matched" in x else
                      x.get("matched", x.get("marker_found")))
                if cm is not True:
                    dead.append(x); continue
                if "#" in str(x.get("url", "")) and not (x.get("anchor_ok") is True):
                    dead.append(x); continue
            s7ok = s7ok and not dead
            # 覆盖度：文档里出现的 URL 必须与实测清单一致（防"文档 20 条、只测 3 条"）
            cov = "未给 doc"
            doc = j7.get("doc")
            if doc:
                dp = base / doc
                if dp.is_file():
                    dtxt = dp.read_text(encoding="utf-8", errors="replace")
                    durls = {u.split("#")[0] for u in re.findall(r"https?://[^\s\)\]\u3000\"'<>]+", dtxt)}
                    jurls = {str(x.get("url")).split("#")[0] for x in rr if x.get("url")}
                    miss = durls - jurls
                    cov = "doc链=%d 实测=%d 未测=%d" % (len(durls), len(jurls), len(miss))
                    s7ok = s7ok and not miss
                else:
                    cov = "doc 文件不存在"
                    s7ok = False
            why["G7"] = "S7 json %d 条，死链/未命中 %d；%s" % (len(rr), len(dead), cov)
        else:
            why["G7"] = "S7 证据为空"
    else:
        why["G7"] = "S7=%s%s 证据文件=%s" % (_g(row, "S7").get("verdict"), "" if has_den(row, "S7") else "(无分母)",
                                          s7ev or "无")
    ok["G7"] = bool(s7ok)

    st = viz_stats(base / row["viz"]) if row.get("viz") else None
    s8v = _g(row, "S8").get("verdict")
    na8 = (row.get("na_reasons") or {}).get("S8")
    ok["G8"] = bool((s8v == "PASS" and st and st["external"] == 0 and st["svg"] >= 3
                     and st["title"] and st["aria"] >= st["svg"] and st["来源"])
                    or (s8v == "N/A" and bool(na8))
                    or (s8v == "PASS_BY_S8B" and s8b_ok(row)))
    why["G8"] = "S8=%s na_reason=%s viz=%s" % (s8v, (na8 or "")[:40], st)

    extf = base / ("external_%s.json" % row["id"])
    try:
        ex = json.loads(extf.read_text(encoding="utf-8")) if extf.is_file() else None
    except Exception:
        ex = None
    if ex:
        steps, rc0 = ex.get("steps"), ex.get("steps_rc0")
        base_ok = bool(ex.get("anonymous") and isinstance(steps, int) and steps > 0 and rc0 == steps
                       and (ex.get("checked_at") or ex.get("at")))
        if str(row.get("type")) == "repo":
            # 仓库类物件才要求"外人实跑身份"；评论/邮件只看匿名可读
            base_ok = base_ok and bool(ex.get("commit")) and bool(ex.get("clone_source")) \
                and bool(ex.get("runner")) and ex.get("runner_collaborator") is False
        ok["G9"] = base_ok
        why["G9"] = ("type=%s anonymous=%s steps=%s rc0=%s commit=%s runner=%s collaborator=%s clone=%s"
                     % (row.get("type"), ex.get("anonymous"), steps, rc0, bool(ex.get("commit")),
                        ex.get("runner"), ex.get("runner_collaborator"), ex.get("clone_source")))
    elif str(row.get("type", "")) in ("email",) or "邮件" in str(row.get("viz", "")):
        # G9 只约束"我方在 GitHub 上的资料"；纯邮件交付不适用，记 EXEMPT（不冒充 PASS）
        ok["G9"] = True
        why["G9"] = "EXEMPT：非 GitHub 交付（邮件），外部可及不适用"
    else:
        ok["G9"] = False
        why["G9"] = "无 external_%s.json（外部可及未实测）" % row["id"]

    # ---------------- G10 全量：同一语义域内分母必须相等 ----------------
    # v3 只要求 checked == denominator —— 把分母写成 3 就"合规"。
    # v4 要求先声明 universe 且 S5/S6/S7/S9 四门分母全部等于它。
    # v5 修正（2026-11-26）：v4 把四个不同的语义域当成一个。S5 的分母是"跑了几条用例"
    # （本件 1,120），S6 是"跑了几家外部 AI"（4），S7 是"核了几条引用"（45），S9 是"探了
    # 几步可及"（7）。要求四者相等在算术上不可能，合规件会被永久判红。
    # v5 改为：① universe 只绑物料/引用域（S7），这是对外宣称的件数，防"只核 3 条说全核"；
    # ② 其余各门分母必须 >0 且写明 scope（这一门的分母到底数的是什么），防分母随手写大。
    DOMAIN = {"S7": "materials"}          # universe 只约束这一域
    uni = row.get("universe")
    u_ok = isinstance(uni, int) and not isinstance(uni, bool) and uni > 0
    u_slots, dom_ok = [], True
    for k in ("S5", "S6", "S7", "S9"):
        g = _g(row, k)
        d = g.get("denominator")
        u_slots.append("%s=%s" % (k, d))
        if not (isinstance(d, int) and not isinstance(d, bool) and d > 0):
            dom_ok = False
            continue
        if DOMAIN.get(k) == "materials" and d != uni:
            dom_ok = False                 # 物料域必须等于对外声明的 universe
        scope = str(g.get("scope") or g.get("note") or "").strip()
        if len(scope) < 6:
            dom_ok = False                 # 分母是什么都没写 → 判红
    # 物料域证据点了名，点名条数必须等于该域名分母（防"总数写对了、清单是空的"）
    named = []
    for k in ("S7",):
        ev = _g(row, k).get("evidence") or ""
        j = _load_json(base / ev) if ev else None
        items = (j or {}).get("items")
        rr = (j or {}).get("rows")
        cnt = len(items) if isinstance(items, list) else (len(rr) if isinstance(rr, list) else None)
        if cnt is not None:
            dn = _g(row, k).get("denominator")
            named.append("%s点名=%d" % (k, cnt))
            dom_ok = dom_ok and isinstance(dn, int) and cnt == dn
    ok["G10"] = bool(u_ok and dom_ok)
    why["G10"] = "universe=%s %s%s" % (uni, " ".join(u_slots),
                                       (" " + " ".join(named)) if named else " 未点名")

    # ---------------- G11 签字可校验：签名必须绑住产物 ----------------
    # 签名只写"我审过"是没用的——产物后来改了，签名就得跟着失效。
    ep = base / "expert" / ("%s.json" % str(row.get("id", "X")))
    j11 = _load_json(ep) or {}
    steps = {str(s).strip() for s in (j11.get("sequence") or []) if str(s).strip()}
    NEED11 = ("调研", "红队", "外人实跑", "外部AI", "可视化", "引用直达")
    signed = str(j11.get("signed_at") or "")
    s_ok = bool(signed) and bool(re.match(r"20\d\d-\d\d-\d\d", signed))
    arts = j11.get("artifacts") or {}
    mism, miss = [], []
    import hashlib
    for rel, want in (arts.items() if isinstance(arts, dict) else []):
        fp = base / rel
        if not fp.is_file():
            miss.append(rel)
            continue
        got = hashlib.sha256(fp.read_bytes()).hexdigest()[:16]
        if str(want)[:16] != got:
            mism.append("%s %s!=%s" % (rel, str(want)[:8], got[:8]))
    ok["G11"] = bool(ep.is_file() and j11.get("reviewer") and j11.get("independent") is True
                     and all(n in steps for n in NEED11) and s_ok and arts
                     and not mism and not miss)
    why["G11"] = "签名件=%s reviewer=%s 独立=%s 六步=%d/6 日期=%s 产物=%d 变=%d 缺=%d" % (
        ep.name if ep.is_file() else "无", j11.get("reviewer"), j11.get("independent"),
        sum(1 for n in NEED11 if n in steps), bool(s_ok), len(arts), len(mism), len(miss))

    # ---------------- G12 GitHub 实跑可复现 ----------------
    # 有字段不算；要能照着 commands 复跑，且收据在 30 天内。
    t12 = str(row.get("type", ""))
    if t12 != "repo":
        ok["G12"] = True
        why["G12"] = "EXEMPT：type=%s，非 GitHub 仓库物件，G12 不适用" % (t12 or "空")
    else:
        ex12 = _load_json(extf) or {}
        cmds = ex12.get("commands")
        cmd_ok = isinstance(cmds, list) and len([c for c in cmds if str(c).strip()]) >= 1
        at12 = str(ex12.get("checked_at") or ex12.get("at") or "")
        recent_ok = bool(at12) and _days_since(at12) <= 30
        ok["G12"] = bool(cmd_ok and recent_ok and ex12.get("commit") and ex12.get("clone_source")
                         and ex12.get("runner_collaborator") is False)
        why["G12"] = "commands=%s 30天内=%s commit=%s 协作者=%s" % (
            len(cmds) if isinstance(cmds, list) else "无", recent_ok,
            bool(ex12.get("commit")), ex12.get("runner_collaborator"))

    # 物件级 N/A：只有写清理由才算不适用；写不清就照旧判红
    tt = str(row.get("type", ""))
    for k in NA_BY_TYPE.get(tt, ()):
        rs = str((row.get("na_reasons") or {}).get(k) or "").strip()
        if len(rs) >= NA_REASON_MIN:
            ok[k] = None
            why[k] = "N/A（%s）：%s" % (tt, rs[:40])

    return [ok[k] for k, _ in GATES], [why[k] for k, _ in GATES]

# ---------------- selftest：每门造一个"投毒样本"，必须判红 ----------------
def selftest():
    import tempfile, os
    td = pathlib.Path(tempfile.mkdtemp(prefix="gates_selftest_"))
    (td / "good_ctx.md").write_text(
        "# 竞品调研 2026-11-26\n"
        + "\n".join("- 竞品%d https://example.org/c%d 我们不如它：落后 %d 分" % (i, i, i) for i in range(10))
        + "\n最好的也就 3/10；我们不如他们的地方有六条：不如、落后、缺口都在这里。最好。\n",
        encoding="utf-8")
    (td / "board.html").write_text(
        "<html><head><title>看板</title></head><body>数据来源: 结果.json 生成时间: 2026-11-26"
        + '<svg role="img" aria-label="图A"></svg>' * 4 + "</body></html>", encoding="utf-8")
    (td / "board_bad.html").write_text('<html><body><title>t</title><img src="https://x/y.png">'
                                       '<svg></svg><svg></svg><svg></svg></body></html>', encoding="utf-8")
    (td / "board_noaria.html").write_text("<html><head><title>看板</title></head><body>数据来源 生成时间"
                                          + "<svg></svg>" * 4 + "</body></html>", encoding="utf-8")
    (td / "good_doc.md").write_text("见 https://a.test/1 与 https://a.test/2", encoding="utf-8")
    (td / "s7_good.json").write_text(json.dumps({"checked_at": "2026-11-26T10:00:00",
                                                 "doc": "good_doc.md",
                                                 "rows": [{"url": "https://a.test/1", "status": 200, "verdict": "PASS",
                                                           "checked_at": "2026-11-26T10:00:00", "content_matched": True},
                                                          {"url": "https://a.test/2#x", "status": 200, "verdict": "PASS",
                                                           "checked_at": "2026-11-26T10:00:00", "content_matched": True,
                                                           "anchor_ok": True}]}), encoding="utf-8")
    (td / "s7_short.json").write_text(json.dumps({"rows": [
        {"url": "https://a.test/1", "status": 200, "verdict": "PASS",
         "checked_at": "2026-11-26T10:00:00", "content_matched": True},
        {"url": "https://a.test/2", "status": 200, "verdict": "PASS",
         "checked_at": "2026-11-26T10:00:00", "content_matched": True},
        {"url": "https://a.test/3", "status": 200, "verdict": "PASS",
         "checked_at": "2026-11-26T10:00:00", "content_matched": True}]}), encoding="utf-8")
    (td / "s7_dead.json").write_text(json.dumps({"rows": [{"url": "https://a.test/1", "status": 200,
                                                           "verdict": "PASS", "checked_at": "2026-11-26T10:00:00",
                                                           "content_matched": True},
                                                          {"status": 0, "verdict": "FAIL"}]}), encoding="utf-8")
    (td / "s7_nocov.json").write_text(json.dumps({"doc": "good_doc.md",
                                                  "rows": [{"url": "https://a.test/1", "status": 200, "verdict": "PASS",
                                                            "checked_at": "2026-11-26T10:00:00", "content_matched": True}]}),
                                      encoding="utf-8")
    (td / "s7_noanchor.json").write_text(json.dumps({"rows": [{"url": "https://a.test/2#x", "status": 200,
                                                               "verdict": "PASS", "checked_at": "2026-11-26T10:00:00",
                                                               "content_matched": True}]}), encoding="utf-8")
    (td / "s4_good.json").write_text(json.dumps({"cases": 15, "hits": 2, "fixed": 2}), encoding="utf-8")
    (td / "s4_nohit.json").write_text(json.dumps({"cases": 15, "hits": 0, "fixed": 0}), encoding="utf-8")
    (td / "s6_good.json").write_text(json.dumps({"model": "vendorB/model-2", "items": 7, "failed": 2}), encoding="utf-8")
    (td / "s6_nofail.json").write_text(json.dumps({"model": "vendorB/model-2", "items": 7}), encoding="utf-8")
    (td / "external_X.json").write_text(json.dumps({"anonymous": True, "steps": 8, "steps_rc0": 8,
                                                    "commit": "abc123", "runner": "stranger",
                                                    "clone_source": "public", "checked_at": "2026-11-26T10:00:00",
                                                    "commands": ["git clone <repo> && python run_all.py"],
                                                    "runner_collaborator": False}), encoding="utf-8")
    (td / "external_partial.json").write_text(json.dumps({"anonymous": True, "steps": 8, "steps_rc0": 7,
                                                          "commit": "abc", "runner": "stranger",
                                                          "clone_source": "public",
                                                          "runner_collaborator": False}), encoding="utf-8")
    (td / "external_collab.json").write_text(json.dumps({"anonymous": True, "steps": 8, "steps_rc0": 8,
                                                         "commit": "abc", "runner": "stranger",
                                                         "clone_source": "public", "checked_at": "2026-11-26T10:00:00",
                                                         "commands": ["python run_all.py"],
                                                         "runner_collaborator": True}), encoding="utf-8")
    # G11 干净签名件：把 good_doc.md 的 sha 绑进去（签名必须绑住产物，否则改了就白签）
    import hashlib as _h
    good_sha = _h.sha256((td / "good_doc.md").read_bytes()).hexdigest()
    (td / "expert").mkdir(exist_ok=True)
    def write_sign(path, **kw):
        d = {"reviewer": "外部专家 A", "independent": True,
             "sequence": ["调研", "红队", "外人实跑", "外部AI", "可视化", "引用直达"],
             "signed_at": "2026-11-26T12:00:00",
             "artifacts": {"good_doc.md": good_sha}}
        d.update(kw)
        path.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
    write_sign(td / "expert" / "X.json")
    (td / "external_collab.json").write_text(json.dumps({"anonymous": True, "steps": 8, "steps_rc0": 8,
                                                         "commit": "abc", "runner": "stranger",
                                                         "clone_source": "public", "checked_at": "2026-11-26T10:00:00",
                                                         "runner_collaborator": True}), encoding="utf-8")

    def row(**kw):
        r = {"id": "X", "status": "sent", "authorization": "owner 允许", "type": "repo",
             "S1_model": "vendorA/model-1", "S6_model": "vendorB/model-2",
             "l3_authorization": "owner 原话",
             "viz": "board.html",
             "universe": 2,                                   # v5：物料/引用域件数（本夹具 2 条引用）
             "gates": {
                 "S1": {"verdict": "PASS", "denominator": 3, "checked": 3, "evidence": "x"},
                 "S2": {"verdict": "PASS", "denominator": 4, "checked": 4, "evidence": "x"},
                 "S3": {"verdict": "PASS", "denominator": 8, "checked": 8, "evidence": "good_ctx.md"},
                 "S4": {"verdict": "PASS", "denominator": 12, "checked": 12, "evidence": "s4_good.json"},
                 "S5": {"verdict": "PASS", "denominator": 7, "checked": 7, "evidence": "s5_good.json",
                        "scope": "跑了几条用例（每条一个 item）"},
                 "S6": {"verdict": "PASS", "denominator": 7, "checked": 7, "evidence": "s6_good.json",
                        "scope": "跑了几家外部 AI（每家一次）"},
                 "S7": {"verdict": "PASS", "denominator": 2, "checked": 2, "evidence": "s7_good.json",
                        "scope": "核了几条引用（一条一 URL）"},
                 "S8": {"verdict": "PASS", "denominator": 1, "checked": 1, "evidence": "x"},
                 "S9": {"verdict": "PASS", "denominator": 7, "checked": 7, "evidence": "s9_good.json",
                        "scope": "探了几步可及（一步一请求）"},
                 "S10": {"verdict": "EXEMPT-BY-L3", "denominator": 0, "checked": 0, "evidence": ""},
                 "S11": {"verdict": "EXEMPT-BY-L3", "denominator": 0, "checked": 0, "evidence": ""},
             }}
        r.update(kw)
        return r

    # S5 证据点名 7 件（G10 会核对点名条数 == universe）
    (td / "s5_good.json").write_text(json.dumps(
        {"model": "vendorX/browser", "items": [{"name": "m%d" % i, "rc": 0} for i in range(7)]}), encoding="utf-8")
    # S9 外人实跑证据：一个"无关系第三方"的正样本，一个"owner 自家仓"的负样本
    (td / "s9_good.json").write_text(json.dumps(
        {"anonymous": True, "runner": "stranger", "checked_at": "2026-11-26T10:00:00",
         "repo": "https://github.com/someone-unrelated/recompute"}, ensure_ascii=False), encoding="utf-8")
    (td / "s9_self.json").write_text(json.dumps(
        {"anonymous": True, "runner": "ours", "checked_at": "2026-11-26T10:00:00",
         "repo": "https://raw.githubusercontent.com/zhaoxinghua09-cell/independent-recomputations/x.json"},
        ensure_ascii=False), encoding="utf-8")
    (td / "s9_rel.json").write_text(json.dumps(
        {"anonymous": True, "runner": "someone", "checked_at": "2026-11-27T10:00:00",
         "repo": "https://github.com/someone-unrelated/recompute",
         "relationship": "none",
         "relationship_source": "https://example.org/statement-of-no-relation"},
        ensure_ascii=False), encoding="utf-8")
    (td / "s5_short.json").write_text(json.dumps(
        {"model": "vendorX/browser", "items": [{"name": "m%d" % i, "rc": 0} for i in range(3)]}), encoding="utf-8")
    # 2026-11-27 新增夹具：回执不写跑者 / 自己跑却自称外人，都必须判红
    (td / "s9_noname.json").write_text(json.dumps(
        {"anonymous": True, "checked_at": "2026-11-27T10:00:00",
         "repo": "https://github.com/someone-unrelated/recompute",
         "relationship": "none",
         "relationship_source": "https://example.org/statement-of-no-relation"},
        ensure_ascii=False), encoding="utf-8")
    (td / "s9_selfrun.json").write_text(json.dumps(
        {"anonymous": True, "run_by": "Steven (owner)", "evidence_class": "self-run",
         "checked_at": "2026-11-27T10:00:00",
         "repo": "https://github.com/someone-unrelated/recompute",
         "relationship": "none",
         "relationship_source": "https://example.org/statement-of-no-relation"},
        ensure_ascii=False), encoding="utf-8")

    cases = []
    base = judge(row(), td)
    cases.append(("基准全绿", all(base[0])))

    r = row(); r["gates"]["S1"] = {"verdict": "PASS"}                      # 无分母
    cases.append(("G1 缺分母", not judge(r, td)[0][0]))
    r = row(); r["gates"]["S10"] = {"verdict": "NOT RUN"}; r["l3_authorization"] = ""
    cases.append(("G1 无独立身份/无L3", not judge(r, td)[0][0]))
    r = row(); r["authorization"] = ""
    cases.append(("G2 无授权", not judge(r, td)[0][1]))
    r = row(); (td / "no_dis.md").write_text("竞品 40 家，最好 3/10。", encoding="utf-8"); r["gates"]["S3"]["evidence"] = "no_dis.md"
    cases.append(("G3 无不如行", not judge(r, td)[0][2]))
    r = row(); (td / "few_urls.md").write_text(
        "2026-11-26 竞品 40 家，最好 3/10。不如：落后。缺口：三条。https://a.test/1 https://a.test/2",
        encoding="utf-8"); r["gates"]["S3"]["evidence"] = "few_urls.md"
    cases.append(("G3 只引 2 条竞品", not judge(r, td)[0][2]))
    r = row(); (td / "old_ctx.md").write_text(
        "2026-01-05 竞品 10 家，最好 3/10。不如：落后。缺口。\n" + "\n".join("https://a.test/%d" % i for i in range(10)),
        encoding="utf-8"); r["gates"]["S3"]["evidence"] = "old_ctx.md"
    cases.append(("G3 调研过期", not judge(r, td)[0][2]))
    r = row(); r["gates"]["S4"]["denominator"] = 0; r["gates"]["S4"]["checked"] = 0
    cases.append(("G4 红队 0 分母", not judge(r, td)[0][3]))
    r = row(); r["gates"]["S4"]["evidence"] = "x"
    cases.append(("G4 无红队证据", not judge(r, td)[0][3]))
    r = row(); r["gates"]["S4"]["evidence"] = "s4_nohit.json"
    cases.append(("G4 打中未改", not judge(r, td)[0][3]))
    r = row(); r["gates"]["S9"] = {"verdict": "PASS"}
    cases.append(("G5 读回无分母", not judge(r, td)[0][4]))
    r = row(); r["gates"]["S9"]["evidence"] = "nope.json"
    cases.append(("G5 S9 无证据本体", not judge(r, td)[0][4]))
    r = row(); r["gates"]["S9"]["evidence"] = "s9_self.json"
    cases.append(("G5 S9 由 owner 自家仓托管（自证不算外人）", not judge(r, td)[0][4]))
    r = row(); r["gates"]["S9"]["evidence"] = "s9_good.json"
    cases.append(("G5 S9 无关系第三方可过（防写死 FAIL）", judge(r, td)[0][4]))
    r = row(id="OUT-20261127-01"); r["gates"]["S9"]["evidence"] = "s9_good.json"
    cases.append(("G5 新件无 relationship 必红（11-27 起）", not judge(r, td)[0][4]))
    r = row(id="OUT-20261127-01"); r["gates"]["S9"]["evidence"] = "s9_rel.json"
    cases.append(("G5 新件带 relationship=none + 来源可过", judge(r, td)[0][4]))
    r = row(id="OUT-20261127-01"); r["gates"]["S9"]["evidence"] = "s9_noname.json"
    cases.append(("G5 回执没写谁跑的 → 按自跑记红（11-27 起）", not judge(r, td)[0][4]))
    r = row(id="OUT-20261127-01"); r["gates"]["S9"]["evidence"] = "s9_selfrun.json"
    cases.append(("G5 evidence_class=self-run 却自称外人 → 红", not judge(r, td)[0][4]))
    r = row()
    cases.append(("G5 旧件不追溯（11-24 无需该字段）", judge(r, td)[0][4]))
    r = row(); r["S6_model"] = "vendorA/model-9"
    cases.append(("G6 同供应商互评", not judge(r, td)[0][5]))
    r = row(); r["gates"]["S6"]["evidence"] = "s6_nofail.json"
    cases.append(("G6 不交代失败条数", not judge(r, td)[0][5]))
    r = row(); r["gates"]["S7"]["evidence"] = "s7_dead.json"
    cases.append(("G7 有死链", not judge(r, td)[0][6]))
    r = row(); r["gates"]["S7"]["evidence"] = "s7_nocov.json"
    cases.append(("G7 文档链接未全测", not judge(r, td)[0][6]))
    r = row(); r["gates"]["S7"]["evidence"] = "s7_noanchor.json"
    cases.append(("G7 锚点未验", not judge(r, td)[0][6]))
    r = row(); r["viz"] = "board_bad.html"
    cases.append(("G8 看板有外链", not judge(r, td)[0][7]))
    r = row(); r["viz"] = "board_noaria.html"
    cases.append(("G8 图无 aria-label", not judge(r, td)[0][7]))
    r = row(); r["gates"]["S8"] = {"verdict": "N/A"}; r["na_reasons"] = {"S8": "评论本身即交付物，无图"}
    cases.append(("G8 N/A 且写了理由", judge(r, td)[0][7]))
    r = row(); r["gates"]["S8"] = {"verdict": "N/A"}; r["na_reasons"] = {}
    cases.append(("G8 N/A 无理由", not judge(r, td)[0][7]))
    # ---- v14 §十六 S8-b：信函类豁免，四条齐才绿 ----
    S8B_GOOD = {"public_copy": False, "signed_by": "owner", "no_board_noted": True,
                "self_check_assertions": 3, "numbers_traced": ["2498", "79811e1", "11 项"],
                "promise_words_hit": []}
    r = row(); r["gates"]["S8"] = {"verdict": "PASS_BY_S8B"}; r["s8b"] = dict(S8B_GOOD)
    cases.append(("G8 S8-b 四条齐应绿", judge(r, td)[0][7]))
    r = row(); r["gates"]["S8"] = {"verdict": "PASS_BY_S8B"}; r["s8b"] = dict(S8B_GOOD, public_copy=True)
    cases.append(("G8 S8-b 有公开副本", not judge(r, td)[0][7]))
    r = row(); r["gates"]["S8"] = {"verdict": "PASS_BY_S8B"}; r["s8b"] = dict(S8B_GOOD, signed_by="")
    cases.append(("G8 S8-b 没人签字", not judge(r, td)[0][7]))
    r = row(); r["gates"]["S8"] = {"verdict": "PASS_BY_S8B"}; r["s8b"] = dict(S8B_GOOD, promise_words_hit=["我们同意互认"])
    cases.append(("G8 S8-b 正文有承诺措辞", not judge(r, td)[0][7]))
    r = row(); r["gates"]["S8"] = {"verdict": "PASS_BY_S8B"}; r["s8b"] = dict(S8B_GOOD, self_check_assertions=2)
    cases.append(("G8 S8-b 自查不足三条", not judge(r, td)[0][7]))
    r = row(); r["gates"]["S8"] = {"verdict": "PASS_BY_S8B"}; r["s8b"] = dict(S8B_GOOD, numbers_traced=[])
    cases.append(("G8 S8-b 数字无法溯源", not judge(r, td)[0][7]))
    # ---- v15 §十七：问路信（inquiry）——不适用必须写理由，写到才记 A；G7/G8 不许借这个口子逃 ----
    r = row(); r["type"] = "inquiry"
    cases.append(("inquiry 未写 N/A 理由 → 按常规判，不记 A", judge(r, td)[0][0] is not None))
    r = row(); r["type"] = "inquiry"; r["na_reasons"] = {"G1": "短", "G5": "短", "G11": "短", "G12": "短"}
    cases.append(("inquiry N/A 理由太短 → 不记 A", judge(r, td)[0][0] is not None))
    r = row(); r["type"] = "inquiry"
    r["na_reasons"] = {"G1": "问路信非对外主张件，不设专家签字位", "G5": "问路信不分发陌生人实跑",
                       "G11": "无专家签字，故无签字可校验", "G12": "非 GitHub 仓库物件"}
    cases.append(("inquiry N/A 理由齐 → G1 记 A", judge(r, td)[0][0] is None))
    r = row(); r["type"] = "inquiry"
    r["na_reasons"] = {"G1": "问路信非对外主张件，不设专家签字位", "G5": "问路信不分发陌生人实跑",
                       "G11": "无专家签字，故无签字可校验", "G12": "非 GitHub 仓库物件"}
    r["gates"]["S7"] = {"verdict": "PASS"}      # 没分母
    cases.append(("inquiry 不许拿 N/A 换 G7", judge(r, td)[0][6] is False))
    r = row(); (td / "external_X.json").write_text((td / "external_partial.json").read_text(), encoding="utf-8")
    cases.append(("G9 匿名步骤有非 0", not judge(r, td)[0][8]))
    r = row(); (td / "external_X.json").write_text((td / "external_collab.json").read_text(), encoding="utf-8")
    cases.append(("G9 runner 是协作者", not judge(r, td)[0][8]))
    r = row(); r["type"] = "comment"
    cases.append(("G9 评论类不误判为仓库", judge(r, td)[0][8]))
    r = row(); r["type"] = "repo"
    (td / "external_X.json").write_text(json.dumps({"anonymous": True, "steps": 8, "steps_rc0": 8}), encoding="utf-8")
    cases.append(("G9 无 commit/来源", not judge(r, td)[0][8]))
    r = row(); (td / "external_X.json").unlink()
    cases.append(("G9 无外部可及证据", not judge(r, td)[0][8]))
    r = row(); (td / "external_X.json").write_text(json.dumps({"anonymous": True, "steps": 8, "steps_rc0": 8,
                                                               "commit": "abc123", "runner": "stranger",
                                                               "clone_source": "public", "checked_at": "2026-11-26T10:00:00",
                                                               "commands": ["git clone r && python run_all.py"],
                                                               "runner_collaborator": False}), encoding="utf-8")

    # ---------------- v4 新增三门，各造投毒样本 ----------------
    # G10 全量：分母必须等于 universe
    r = row(); del r["universe"]
    cases.append(("G10 未声明 universe", not judge(r, td)[0][9]))
    r = row(); r["gates"]["S7"]["denominator"] = 3; r["gates"]["S7"]["checked"] = 3
    cases.append(("G10 分母<全集（只跑3件）", not judge(r, td)[0][9]))
    r = row(); r["gates"]["S7"]["evidence"] = "s7_short.json"
    cases.append(("G10 点名条数<全集", not judge(r, td)[0][9]))
    # v5 回归件：跨域分母不等（用例 1,120 vs 物料 7）必须仍判绿——v4 会把这种合规件判红
    r = row(); r["gates"]["S5"]["denominator"] = 1120; r["gates"]["S5"]["checked"] = 1004
    r["gates"]["S9"]["denominator"] = 5; r["gates"]["S9"]["checked"] = 5
    cases.append(("G10 跨域分母不等仍应绿（v5 修正）", judge(r, td)[0][9]))
    # v5 反向：物料域内部不一致必须判红（S7 7 → 6）
    r = row(); r["gates"]["S7"]["denominator"] = 6; r["gates"]["S7"]["checked"] = 6
    cases.append(("G10 同域分母不一致", not judge(r, td)[0][9]))
    # G11 签字：文件在不在、六步全不全、产物改没改
    r = row(); (td / "expert" / "X.json").rename(td / "expert" / "_X.json")
    cases.append(("G11 无专家签字件", not judge(r, td)[0][10]))
    (td / "expert" / "_X.json").rename(td / "expert" / "X.json")
    r = row(); write_sign(td / "expert" / "X.json", sequence=["调研", "红队"])
    cases.append(("G11 六步不全", not judge(r, td)[0][10]))
    r = row(); (td / "good_doc.md").write_text("内容被改过了 https://a.test/1", encoding="utf-8")
    cases.append(("G11 签名后产物被改（sha 不符）", not judge(r, td)[0][10]))
    (td / "good_doc.md").write_text("见 https://a.test/1 与 https://a.test/2", encoding="utf-8")
    write_sign(td / "expert" / "X.json")
    cases.append(("G11 恢复后应转绿（防判据写死 FAIL）", judge(row(), td)[0][10]))
    # G12 GitHub 实跑可复现
    r = row(); (td / "external_X.json").write_text(json.dumps(
        {"anonymous": True, "steps": 8, "steps_rc0": 8, "commit": "abc123", "runner": "stranger",
         "clone_source": "public", "checked_at": "2026-11-26T10:00:00", "runner_collaborator": False}),
        encoding="utf-8")
    cases.append(("G12 只有字段没有命令", not judge(r, td)[0][11]))
    r = row(); (td / "external_X.json").write_text(json.dumps(
        {"anonymous": True, "steps": 8, "steps_rc0": 8, "commit": "abc123", "runner": "stranger",
         "clone_source": "public", "checked_at": "2026-09-01T00:00:00", "commands": ["python run_all.py"],
         "runner_collaborator": False}), encoding="utf-8")
    cases.append(("G12 收据超 30 天", not judge(r, td)[0][11]))
    r = row(); r["type"] = "comment"
    cases.append(("G12 评论类不误判为仓库", judge(r, td)[0][11]))

    # ---- 2026-12-01 红队回归件：畸形 gates 不得让 BASE 预扫崩（崩溃≠判红）----
    cases.append(("预扫：gates 值是字符串不崩",
                  evidence_refs([{"id": "QUEUE", "status": "draft", "gates": {"S0": "NOT RUN"}}]) == []))
    cases.append(("预扫：gates 为 None 不崩",
                  evidence_refs([{"id": "QUEUE", "status": "draft", "gates": None}]) == []))
    cases.append(("预扫：正常 dict 仍收得到 evidence",
                  evidence_refs([{"id": "X", "gates": {"S7": {"verdict": "PASS", "evidence": "s7.json"}}}
                                ]) == ["s7.json"]))

    print("投毒自测（每门都必须能被判红）：")
    bad = 0
    for name, okc in cases:
        print("  %-26s %s" % (name, "PASS" if okc else "**FAIL**（判据没抓住）"))
        if not okc:
            bad += 1
    print("自测结论：%d/%d 通过" % (len(cases) - bad, len(cases)))
    return 0 if bad == 0 else 4

def evidence_refs(rows):
    """收集台账里被点名的产物路径，供 BASE 解析硬闸使用。

    2026-12-01 红队修复：`QUEUE` 行把 gates 写成字符串（`"S0": "NOT RUN"`）时，
    旧预扫 `(g or {}).get("evidence")` 会抛 AttributeError，判器整份台账 traceback、
    一行读数都不出——崩溃不是判红。畸形 gates 一律跳过，交给 judge() 的 `_g()` 判红。
    """
    refs = []
    for r in rows:
        gv = r.get("gates") or {}
        if isinstance(gv, dict):
            for g in gv.values():
                ev = (g.get("evidence") if isinstance(g, dict) else "") or ""
                if ev:
                    refs.append(ev)
        for k in ("viz", "report", "ledger_doc"):
            if r.get(k):
                refs.append(r[k])
    return refs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ledger")
    ap.add_argument("--dir", default=None)
    ap.add_argument("--json", default=None)
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--map", action="store_true", help="打印八条原话 → 十二门映射")
    a = ap.parse_args()
    if a.map:
        print_req_map()
        return 0
    if a.selftest:
        return selftest()
    if not a.ledger:
        ap.error("需要 --ledger 或 --selftest")
    lp = pathlib.Path(a.ledger)
    base = pathlib.Path(a.dir) if a.dir else lp.parent
    led = json.loads(lp.read_text(encoding="utf-8"))
    rows = led["rows"] if isinstance(led, dict) else led

    out, fails_sent = [], 0
    NG = len(GATES)
    # 硬闸（v13 §十四.11）：base 解析失败会让每门都成 0/0，然后打印 CLEAR 假绿。
    # 判据：台账里被点名的产物路径，在 base 下一个都找不到 → 直接退出，不落 json。
    refs = evidence_refs(rows)
    if len(refs) >= 2 and not any((base / x).exists() for x in refs):
        print("BASE 解析失败：--dir=%r 下 %d 个被引用产物一个都不存在。" % (str(a.dir), len(refs)))
        print("提示：--dir 必须给绝对路径；相对路径（含 '.'）会让每门变 0/0 并输出假绿 CLEAR。")
        return 2

    for r in rows:
        if r.get("status") == "dropped":
            out.append({"id": r["id"], "status": "dropped", "gates": [None] * NG})
            continue
        ok, why = judge(r, base)
        n = len([x for x in ok if x is not False])
        if r.get("status") == "sent" and n < NG:
            fails_sent += 1
        out.append({"id": r["id"], "status": r.get("status"), "gates": ok, "reasons": why, "n_green": n})

    print("id".ljust(17) + "status".ljust(11) + " ".join(k.rjust(3) for k, _ in GATES) + "  首缺口")
    for o in out:
        if o["status"] == "dropped":
            print(o["id"].ljust(17) + "dropped")
            continue
        marks = " ".join(("  A" if v is None else ("  Y" if v else "  N")) for v in o["gates"])
        first = next((why for g, why in zip(o["gates"], o["reasons"]) if g is False), "")
        print(o["id"].ljust(17) + str(o["status"]).ljust(11) + marks + "  " + first[:56])

    sent = [o for o in out if o["status"] == "sent"]
    full = [o for o in sent if o["n_green"] == NG]
    print("\nsent %d 件，%d 门全绿 %d 件，未全绿 %d 件" % (len(sent), NG, len(full), len(sent) - len(full)))
    # 每门的分母：通过/发送数，让"哪一门最普遍缺"一眼看见
    for i, (k, nm) in enumerate(GATES):
        got = sum(1 for o in sent if o["gates"][i])
        print("  %-4s %2d/%d  %s" % (k, got, len(sent), nm))
    print("REFUSE: 有已发件不满足%d门" % NG if fails_sent else "CLEAR: 已发件全部满足%d门" % NG)
    if a.json:
        pathlib.Path(a.json).write_text(json.dumps({"standard": "v4",
                                                    "gates": [{"id": k, "name": n} for k, n in GATES],
                                                    "rows": out, "sent": len(sent), "fully": len(full)},
                                                   ensure_ascii=False, indent=2), encoding="utf-8")
        print("json ->", a.json)
    return 3 if fails_sent else 0

if __name__ == "__main__":
    sys.exit(main())
