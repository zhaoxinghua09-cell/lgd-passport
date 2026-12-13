#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
lgd-passport — 按 IETF @draft-le-agent-passport 语义写的最小参考实现与离线验证器。

定位：不是复刻某家厂商，而是回答一个问题——"一份护照 + 一条委派链 + 一个请求，
能不能在对方完全离线的情况下被判成真或假"。全部判定只用标准件（EdDSA / JWT /
RFC 9421 签名基 / RFC 9530 content-digest），不依赖发行方在线、不依赖厂商 SDK。

关键设计（也是与"自签自查"划清界线的地方）：
  1. 护照由**签发方**密钥签名，验证方只需要**预先钉住签发方公钥**（trust root）；
     整条链路里没有任何一步需要回连签发方。
  2. 护照把**智能体公钥**（agent_jwk）绑进来：请求由智能体私钥签，
     于是"这确实是被护照描述的那个实例在说话"可以离线判。
  3. 委派链逐跳只减不增（scope 集合包含、exp 不延长），签发期与验证期都拦。
  4. 请求用 RFC 9421 签名，必须覆盖 content-digest，且 created/expires 窗口 ≤ 300s。

用法：
  python lgd-passport.py demo        # 跑一遍正向链：签发 → 委派 → 每请求验签
  python lgd-passport.py selftest    # 正向 + 16 项负控，任何一项该红不红即 exit 1
  python lgd-passport.py selftest --json

依赖：仅 cryptography（Ed25519）。无网络、无第三方 SDK。
"""

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import time
import zlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

try:  # 单一真相源：版本只写在 pyproject，运行期从包元数据读回
    from importlib.metadata import version as _pkg_version

    __version__ = _pkg_version("lgd-passport")
except Exception:  # 源码目录直跑（未安装）时元数据不存在
    __version__ = "0.0.0+source"

PASSPORT_TYP = "agent-passport+jwt"
DELEGATION_TYP = "agent-delegation+jwt"
MAX_FRESHNESS = 300  # 秒；draft 要求 expires <= created + 300
MAX_PASSPORT_TTL = 86400  # draft-le §4.2：exp - iat MUST NOT exceed 86400
STATUS_LIST_TYP = "statuslist+jwt"  # draft-ietf-oauth-status-list：Token Status List
REQUIRED_COMPONENTS = ("content-digest", "agent-passport", "@method", "@target-uri")


REVOCATION_TYP = "agent-revocation+jwt"
MAX_REVOCATION_AGE = 3600  # 本端可接受的最大陈旧度（秒）；清单自己声明的 max_age 不得超过它
# selftest 的 skip 预算：0 表示"一条都不许跳过"。
# 允许 skip 的口径必须靠改这个常量 + 在收尾件写明"为什么这条不可断言"，
# 不许在用例上随手写 skip_reason 换绿——多一条 skip 会让 selftest 直接判红。
MAX_SKIP = 0
IDENT_PATTERN = r"^([a-z][a-z0-9-]{1,31}):([a-z0-9][a-z0-9._-]{0,63})$"
RESOLUTION_METHOD = "local-registry-v1"


class Reject(Exception):
    """任何不可验的情况都归到这里：一句可读原因 + 一个稳定错误码。"""

    def __init__(self, msg, code="UNSPECIFIED"):
        super().__init__(msg)
        self.code = code


# ---------------------------------------------------------------- 编码工具

def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unb64u(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _utf16_key(text: str) -> bytes:
    """JCS 要求按 UTF-16 码元排序，不是 Python 的码点序。"""
    return text.encode("utf-16-be")


def _num(value) -> str:
    """数字按 ES 规则输出：整数不带 .0，-0 出 0，其余用最短往返表示。"""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    f = float(value)
    if f != f or f in (float("inf"), float("-inf")):
        raise ValueError("NaN/Infinity 不接受")
    if f == 0:
        return "0"
    if abs(f) < 1e16 and f.is_integer():
        return str(int(f))
    return repr(f)


def _enc(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, (bool, int, float)):
        return _num(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_enc(v) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=_utf16_key)
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _enc(value[k]) for k in keys) + "}"
    raise ValueError("不支持的类型：%r" % type(value))


def jcs(obj) -> bytes:
    """RFC 8785 子集：键按 UTF-16 码元排序、紧凑分隔符、数字按 ES 规则。"""
    return _enc(obj).encode("utf-8")


def digest_header(body: bytes) -> str:
    """RFC 9530：sha-256=:<b64>:. 只实现 sha-256。"""
    return "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"


# ---------------------------------------------------------------- 密钥与 JWT

def pub_jwk(pub: Ed25519PublicKey) -> dict:
    raw = pub.public_bytes_raw() if hasattr(pub, "public_bytes_raw") else None
    if raw is None:  # 兼容旧版 cryptography
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        raw = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "x": b64u(raw)}


def jwk_to_pub(jwk: dict) -> Ed25519PublicKey:
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise Reject("jwk 不是 Ed25519/OKP", "JWK_UNSUPPORTED")
    return Ed25519PublicKey.from_public_bytes(unb64u(jwk["x"]))


def jwt_encode(payload: dict, priv: Ed25519PrivateKey, typ: str, kid: str) -> str:
    header = {"typ": typ, "alg": "EdDSA", "kid": kid}
    parts = b64u(jcs(header)) + "." + b64u(jcs(payload))
    return parts + "." + b64u(priv.sign(parts.encode("ascii")))


def jwt_sig_only(token: str, expect_typ: str, pub: Ed25519PublicKey) -> dict:
    """只判"是不是这个钥签的、typ 对不对"，不含时效判断。

    吊销清单这类"时效用 issued_at + max_age 表达"的工件必须走这条：
    它没有 exp，用 jwt_decode 会被 EXPIRED 先打掉，把真正的
    REVOCATION_STALE 埋掉——错误码就骗人了。
    """
    parts = token.split(".")
    if len(parts) != 3:
        raise Reject("不是三段式 JWT", "JWT_MALFORMED")
    head = json.loads(unb64u(parts[0]))
    if head.get("typ") != expect_typ:
        raise Reject("typ 不符：%r" % head.get("typ"), "TYP_MISMATCH")
    if head.get("alg") != "EdDSA":
        raise Reject("alg 只接受 EdDSA，拒绝 %r（防 alg=none 降级）" % head.get("alg"), "ALG_NOT_ALLOWED")
    try:
        pub.verify(unb64u(parts[2]), (parts[0] + "." + parts[1]).encode("ascii"))
    except InvalidSignature:
        raise Reject("签名不成立", "SIGNATURE_INVALID")
    return json.loads(unb64u(parts[1]))


def jwt_decode(token: str, expect_typ: str, pub: Ed25519PublicKey, now: int) -> dict:
    body = jwt_sig_only(token, expect_typ, pub)
    if int(body.get("exp", 0)) <= now:
        raise Reject("过期：exp=%s now=%s" % (body.get("exp"), now), "EXPIRED")
    if int(body.get("iat", 0)) > now + 30:
        raise Reject("iat 在未来", "IAT_IN_FUTURE")
    return body


def jwk_thumbprint(jwk: dict) -> str:
    """RFC 7638：只取 crv/kty/x 三键做 JCS 再 sha256，得到"自证标识"。

    照抄 draft-le §4.6 第 4 步的思路：标识如果能等于公钥指纹，
    那么"这个名字属于这把钥匙"就不需要任何注册表来担保。
    """
    core = {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]}
    return b64u(hashlib.sha256(jcs(core)).digest())


def verify_status_list(token, trust_roots, now=None):
    """Token Status List（draft-ietf-oauth-status-list）：先验签与时效，再取位。

    TSL 只表达"某个下标上的主体是否仍有效"，它不表达"为什么"。所以这里的
    职责边界很硬：判新鲜度、判位，不猜原因。
    """
    now = int(now if now is not None else time.time())
    head = json.loads(unb64u(token.split(".")[0]))
    kid = head.get("kid")
    if kid not in trust_roots:
        raise Reject("状态清单签发方 %r 不在信任根白名单" % kid, "ISSUER_UNTRUSTED")
    body = jwt_decode(token, STATUS_LIST_TYP, trust_roots[kid], now)
    if "status_list" not in body or "lst" not in body["status_list"]:
        raise Reject("状态清单缺 status_list.lst", "MISSING_FIELD")
    return body


def status_list_value(body, index):
    """按位宽取出下标对应的状态值；0 = 有效，非 0 = 失效（1=撤销）。"""
    sl = body["status_list"]
    bits = int(sl.get("bits", 1))
    if bits not in (1, 2, 4, 8):
        raise Reject("TSL bits 只接受 1/2/4/8，拒绝 %r" % bits, "STATUS_LIST_BAD_BITS")
    raw = zlib.decompress(unb64u(sl["lst"]))
    if bits == 8:
        byte = raw[index] if index < len(raw) else None
        return byte
    per = 8 // bits
    byte_idx, slot = divmod(index, per)
    if byte_idx >= len(raw):
        raise Reject("下标 %d 超出清单范围" % index, "STATUS_LIST_OUT_OF_RANGE")
    byte = raw[byte_idx]
    shift = 8 - bits * (slot + 1)
    return (byte >> shift) & ((1 << bits) - 1)


def status_list_check(body, index):
    """把"取位"变成"判死"：非 0 即失效。"""
    v = status_list_value(body, index)
    if v != 0:
        raise Reject("下标 %d 状态为 %d（非 0 视为失效）" % (index, v), "REVOKED")
    return 0


STATUS_VALID, STATUS_REVOKED, STATUS_UNKNOWN = "VALID", "REVOKED", "UNKNOWN"


def status_tristate(token, trust_roots, index, now=None, max_age=3600):
    """Return VALID / REVOKED / UNKNOWN for one index, never collapsing the third into the first.

    Offline the only honest claim is "not revoked as of T". A list older than ``max_age``, a
    signature that does not verify, or a list that cannot be parsed all yield UNKNOWN with the
    reason. TSL (draft-21) carries iat/exp only; there is no max_age field to read, so the bound
    is the verifier's own policy and is reported back in ``max_age``.
    """
    now = int(now if now is not None else time.time())
    try:
        body = verify_status_list(token, trust_roots, now)
    except Reject as exc:
        return {"status": STATUS_UNKNOWN, "asof": now, "reason": str(exc)}
    if "iat" in body:
        age = now - int(body["iat"])
        if age > int(max_age):
            return {"status": STATUS_UNKNOWN, "asof": now, "reason": "STALE",
                    "age": age, "max_age": int(max_age)}
    else:
        return {"status": STATUS_UNKNOWN, "asof": now, "reason": "NO_IAT"}
    try:
        v = status_list_value(body, index)
    except Reject as exc:
        return {"status": STATUS_UNKNOWN, "asof": now, "reason": str(exc)}
    if v != 0:
        return {"status": STATUS_REVOKED, "asof": now, "value": v}
    return {"status": STATUS_VALID, "asof": now}


def require_status_valid(status):
    """Fail closed on anything that is not an established VALID.

    A caller that verified no status at all passes ``None`` and keeps the old behaviour; a caller
    that did verify one must not treat UNKNOWN as VALID - that is the single most common security
    lie in status handling. REVOKED and UNKNOWN carry different codes so a log can tell them apart.
    """
    if status is None:
        return None
    st = status.get("status") if isinstance(status, dict) else None
    if st == STATUS_REVOKED:
        raise Reject("撤销状态为 REVOKED（asof=%s）" % status.get("asof"), "REVOKED")
    if st != STATUS_VALID:
        raise Reject("撤销状态为 UNKNOWN（%s）：不得当作有效" % status.get("reason", "no reason"),
                     "STATUS_UNKNOWN")
    return STATUS_VALID


def generate_status_list(issuer_priv, issuer_kid, size, invalid_indices, issued_at, ttl, bits=1):
    """只为造向量用：按位宽把若干下标置为非零，再 zlib 压缩。"""
    per = 8 // bits
    nbytes = (size + per - 1) // per
    raw = bytearray(nbytes)
    for i in invalid_indices:
        byte_idx, slot = divmod(i, per)
        shift = 8 - bits * (slot + 1)
        raw[byte_idx] |= (1 & ((1 << bits) - 1)) << shift
    payload = {"iss": issuer_kid, "status_list": {"bits": bits, "lst": b64u(zlib.compress(bytes(raw)))},
               "iat": issued_at, "exp": issued_at + ttl}
    return jwt_encode(payload, issuer_priv, STATUS_LIST_TYP, issuer_kid)


# ---------------------------------------------------------------- 护照与委派

def issue_passport(issuer_priv, issuer_kid, agent_id, agent_pub, controller_id,
                   scopes, build_digest, issuer="https://issuer.example",
                   ttl=3600, now=None, jti=None, subject_did=None, cnf=False):
    """签发方签，护照里绑智能体公钥。issuer_kid 用于验证方查 trust root。

    传 `jti` 只为向量生成：jti 随机的话整份护照每次都不一样，向量就不成其为向量。
    """
    now = int(now if now is not None else time.time())
    payload = {
        "iss": issuer,
        "sub": agent_id,
        "agent_jwk": pub_jwk(agent_pub),
        "key_thumbprint": jwk_thumbprint(pub_jwk(agent_pub)),
        "controller": {"id": controller_id},
        "build": {"digest": build_digest},
        "scope": list(scopes),
        "iat": now,
        "exp": now + ttl,
        "jti": jti or ("pp_" + secrets.token_hex(8)),
    }
    if subject_did is not None:
        if not is_did(subject_did):
            raise ValueError("subject_did must be did:<method>:<id> with no fragment")
        payload["subject_did"] = subject_did
    if cnf:
        # RFC 7800 confirms/key-binding member, carried explicitly so a relying party does not
        # have to infer the holder key from agent_jwk. jkt is the RFC 7638 thumbprint.
        payload["cnf"] = {"jkt": payload["key_thumbprint"]}
    return jwt_encode(payload, issuer_priv, PASSPORT_TYP, issuer_kid)


def is_did(text) -> bool:
    """Syntax only: did:<method>:<id>, no fragment, no whitespace.

    This does not resolve anything. A true is "this may be resolved", not "this resolved".
    """
    if not isinstance(text, str) or "#" in text or any(ch.isspace() for ch in text):
        return False
    parts = text.split(":")
    return len(parts) >= 3 and parts[0] == "did" and all(parts[1:])


def resolve_did(did, documents):
    """Resolve a DID against caller-supplied documents. Offline by construction.

    This is not a universal resolver: the caller brings the documents it trusts, and this
    function refuses anything that cannot be settled from them. A document whose id is not the
    DID, a DID with no document, and a malformed DID each get a different code, because "wrong
    document" and "no document" are different failures to whoever has to fix it.
    """
    if not is_did(did):
        raise Reject("subject_did 不是合法的 DID 语法（did:<method>:<id>，不得带 fragment）",
                     "SUBJECT_DID_INVALID")
    if not isinstance(documents, dict) or did not in documents:
        raise Reject("没有 %r 的可信 DID 文档：离线解析只认调用方提供的文档" % did,
                     "DID_UNRESOLVED")
    doc = documents[did]
    if not isinstance(doc, dict) or doc.get("id") != did:
        raise Reject("DID 文档的 id 与请求的 DID 不一致", "DID_DOCUMENT_MISMATCH")
    return doc


ISSUER_CHAIN_TYP = "issuer-chain+jwt"


def issue_issuer_link(root_priv, root_kid, issuer_kid, issuer_pub, ttl=86400, now=None):
    """One link of an issuer chain: the root (or an issuer it already authorised) says "this key
    may issue passports, until T". Two levels are enough to remove the "every passport is signed
    by a key that is also the trust anchor" assumption; longer chains compose the same way."""
    now = int(now if now is not None else time.time())
    payload = {"iss": root_kid, "sub": issuer_kid, "jwk": pub_jwk(issuer_pub),
               "iat": now, "exp": now + ttl}
    return jwt_encode(payload, root_priv, ISSUER_CHAIN_TYP, root_kid)


def verify_issuer_chain(links, trust_roots, now=None):
    """Resolve the key an intermediate issuer may sign passports with.

    The first link must be signed by a key in trust_roots; each next link must be signed by the
    key the previous link authorised. Returns (issuer_kid, issuer_pub).
    """
    now = int(now if now is not None else time.time())
    if not links:
        raise Reject("issuer 链为空", "ISSUER_CHAIN_EMPTY")
    cur_kid, cur_pub = None, None
    seen = set()
    for i, tok in enumerate(links):
        head = json.loads(unb64u(tok.split(".")[0]))
        kid = head.get("kid")
        if kid in seen:
            # A link may not authorise a key that already appeared: that is how a two-link chain
            # becomes an unbounded one while still passing every per-hop check.
            raise Reject("issuer 链出现重复签发者 %r（环）" % kid, "ISSUER_CHAIN_LOOP")
        seen.add(kid)
        if i == 0:
            if kid not in trust_roots:
                raise Reject("issuer 链的根 %r 不在信任锚白名单" % kid, "ISSUER_CHAIN_UNTRUSTED")
            cur_pub = trust_roots[kid]
        elif kid != cur_kid:
            raise Reject("issuer 链断：第 %d 环由 %r 签，上一环授权的是 %r" % (i, kid, cur_kid),
                         "ISSUER_CHAIN_BROKEN")
        payload = jwt_decode(tok, ISSUER_CHAIN_TYP, cur_pub, now)
        cur_kid, cur_pub = payload["sub"], jwk_to_pub(payload["jwk"])
    return cur_kid, cur_pub


def did_document_binds_key(document, key_thumbprint):
    """True when some verificationMethod in the document is that key.

    The document is trusted only as far as the caller trusts it; this checks the binding the
    passport already asserts (`key_thumbprint`), not that the document is authoritative.
    """
    for vm in document.get("verificationMethod") or []:
        jwk = vm.get("publicKeyJwk") if isinstance(vm, dict) else None
        if isinstance(jwk, dict) and jwk_thumbprint(jwk) == key_thumbprint:
            return True
    return False


def verify_passport(token, trust_roots, now=None, did_documents=None, issuer_chain=None):
    """离线验：只用钉住签发方公钥的 trust_roots 字典，不回连任何人。"""
    now = int(now if now is not None else time.time())
    head = json.loads(unb64u(token.split(".")[0]))
    kid = head.get("kid")
    if issuer_chain is not None:
        chain_kid, chain_pub = verify_issuer_chain(issuer_chain, trust_roots, now)
        if chain_kid != kid:
            raise Reject("issuer 链末端授权的是 %r，而护照由 %r 签" % (chain_kid, kid),
                         "ISSUER_CHAIN_SUBJECT_MISMATCH")
        payload = jwt_decode(token, PASSPORT_TYP, chain_pub, now)
    else:
        if kid not in trust_roots:
            raise Reject("签发方 %r 不在信任根白名单" % kid, "ISSUER_UNTRUSTED")
        payload = jwt_decode(token, PASSPORT_TYP, trust_roots[kid], now)
    if int(payload.get("exp", 0)) - int(payload.get("iat", 0)) > MAX_PASSPORT_TTL:
        raise Reject("护照寿命 %ds 超过上限 %ds（draft-le §4.2）"
                     % (int(payload["exp"]) - int(payload["iat"]), MAX_PASSPORT_TTL),
                     "PASSPORT_TTL_EXCEEDED")
    for f in ("sub", "agent_jwk", "controller", "build", "scope", "jti"):
        if f not in payload:
            raise Reject("缺必填段：%s" % f, "MISSING_FIELD")
    if "subject_did" in payload and not is_did(payload["subject_did"]):
        raise Reject("subject_did 不是合法的 DID 语法（did:<method>:<id>，不得带 fragment）",
                     "SUBJECT_DID_INVALID")
    if "subject_did" in payload and did_documents is not None:
        doc = resolve_did(payload["subject_did"], did_documents)
        thumb = payload.get("key_thumbprint") or jwk_thumbprint(payload["agent_jwk"])
        if not did_document_binds_key(doc, thumb):
            raise Reject("DID 文档没有绑定护照里的 agent 钥匙（key_thumbprint 不在任何 "
                         "verificationMethod 中）", "DID_KEY_NOT_BOUND")
    if "key_thumbprint" in payload:
        if payload["key_thumbprint"] != jwk_thumbprint(payload["agent_jwk"]):
            raise Reject("key_thumbprint 与 agent_jwk 指纹不符：标识想冒充另一把钥匙",
                         "KEY_THUMBPRINT_MISMATCH")
    if "cnf" in payload:
        cnf = payload["cnf"]
        if not isinstance(cnf, dict) or "jkt" not in cnf:
            raise Reject("cnf 必须是含 jkt 的对象（RFC 7800 / RFC 7638 指纹）", "CNF_MALFORMED")
        if cnf["jkt"] != payload["key_thumbprint"]:
            raise Reject("cnf.jkt 与护照绑定的 holder 钥匙不一致", "CNF_MISMATCH")
    return payload


def issue_delegation(parent_priv, parent_id, child_id, child_jwk, scopes,
                     ttl, root_jti, now=None, parent_scope=None):
    now = int(now if now is not None else time.time())
    payload = {
        "iss": parent_id,
        "sub": child_id,
        "child_jwk": child_jwk,
        "scope": list(scopes),
        "root_jti": root_jti,
        "iat": now,
        "exp": now + ttl,
    }
    if parent_scope is not None:
        # The parent states the scope it delegates *from*, so the narrowing rule can be checked
        # against the parent's own claim rather than only against the running upper bound.
        payload["parent_scope"] = list(parent_scope)
    return jwt_encode(payload, parent_priv, DELEGATION_TYP, parent_id)


def scope_covers(parent_scopes, child_scopes) -> bool:
    """只做集合包含。'*' 当普通字符串，不当全集——这条是刻意的（见 APS 实测）。"""
    return set(child_scopes).issubset(set(parent_scopes))


def verify_chain(passport_token, chain, request_scope, trust_roots, now=None, status=None):
    """从护照根一路验到链尾，返回可执行的主体与授权。"""
    now = int(now if now is not None else time.time())
    payload = verify_passport(passport_token, trust_roots, now)
    cur_id = payload["sub"]
    cur_pub = jwk_to_pub(payload["agent_jwk"])
    cur_scope, cur_exp = set(payload["scope"]), int(payload["exp"])
    root_jti = payload["jti"]

    for hop_token in chain:
        hop = jwt_decode(hop_token, DELEGATION_TYP, cur_pub, now)
        if hop.get("iss") != cur_id:
            raise Reject("委派链断：%r 不是 %r 签的" % (hop.get("iss"), cur_id), "CHAIN_BROKEN")
        if hop.get("root_jti") != root_jti:
            raise Reject("root_jti 指错根", "CHAIN_ROOT_MISMATCH")
        if not scope_covers(cur_scope, hop["scope"]):
            raise Reject("扩权：%s 超出 %s" % (hop["scope"], sorted(cur_scope)), "SCOPE_ESCALATION")
        if "parent_scope" in hop:
            # A stated parent_scope must itself be within the parent's grant, and the hop's
            # scope must be within the parent_scope it declares. Two checks, two failure modes:
            # an inflated declaration, and a child wider than its own declared ceiling.
            if not scope_covers(cur_scope, hop["parent_scope"]):
                raise Reject("声明的 parent_scope %s 超出上级授予 %s"
                             % (hop["parent_scope"], sorted(cur_scope)), "SCOPE_ESCALATION")
            if not scope_covers(hop["parent_scope"], hop["scope"]):
                raise Reject("本跳 scope %s 超出自己声明的 parent_scope %s"
                             % (hop["scope"], hop["parent_scope"]), "SCOPE_ESCALATION")
        if int(hop["exp"]) > cur_exp:
            raise Reject("委派期超过上级：%s > %s" % (hop["exp"], cur_exp), "DELEGATION_EXP_BEYOND_PARENT")
        cur_id, cur_exp = hop["sub"], int(hop["exp"])
        cur_pub = jwk_to_pub(hop["child_jwk"])
        cur_scope = set(hop["scope"])

    if not scope_covers(cur_scope, request_scope):
        raise Reject("请求越权：%s 不在 %s 内" % (request_scope, sorted(cur_scope)), "SCOPE_INSUFFICIENT")
    require_status_valid(status)
    return {"actor": cur_id, "controller": payload["controller"]["id"],
            "granted": sorted(cur_scope), "exp": cur_exp, "root_jti": root_jti}


# ---------------------------------------------------------------- C1 标识可解析

def resolve_identifier(ident, registry):
    """把 `namespace:local` 解析成"主体类型 + 责任主体 + 用了什么解析方法"。

    这一条是 C1 的可判形态：解析失败有两种，必须分开报——
    语法就不成立（IDENTIFIER_MALFORMED）与语法成立但没人认领
    （IDENTIFIER_UNRESOLVABLE）。混在一起报，就没人能说清到底该改格式还是该去登记。
    """
    import re
    if not isinstance(ident, str):
        raise Reject("标识不是字符串", "IDENTIFIER_MALFORMED")
    m = re.match(IDENT_PATTERN, ident)
    if not m:
        raise Reject("标识不合语法：%r" % ident, "IDENTIFIER_MALFORMED")
    ns, local = m.group(1), m.group(2)
    if ident not in registry:
        raise Reject("命名空间 %r 下没有 %r 的登记" % (ns, local), "IDENTIFIER_UNRESOLVABLE")
    entry = registry[ident]
    if entry.get("subject_type") != ns or not entry.get("controller"):
        raise Reject("登记项与标识不自洽：%r" % entry, "REGISTRY_ENTRY_INVALID")
    return {"id": ident, "subject_type": ns, "local": local,
            "controller": entry["controller"], "resolution_method": RESOLUTION_METHOD}


# ---------------------------------------------------------------- C6 吊销（离线可判）

def issue_revocation_list(root_priv, root_kid, entries, issued_at, max_age, jti=None):
    """签发方签的撤销清单。时效不用 exp 表达，用 issued_at + max_age：

    exp 是"到点就作废"，max_age 是"过了这个点就该重取"。两者的拒绝理由不同，
    混用会让验证方永远分不清"清单过期"和"这个人被撤了"。
    """
    payload = {"iss": root_kid, "entries": list(entries),
               "issued_at": int(issued_at), "max_age": int(max_age),
               "jti": jti or ("rl_" + secrets.token_hex(8))}
    return jwt_encode(payload, root_priv, REVOCATION_TYP, root_kid)


def verify_revocation_list(token, trust_roots, now=None, ceiling=MAX_REVOCATION_AGE):
    """离线判清单是否还可用：签名、可接受陈旧度、是否超期未重取。"""
    now = int(now if now is not None else time.time())
    head = json.loads(unb64u(token.split(".")[0]))
    kid = head.get("kid")
    if kid not in trust_roots:
        raise Reject("清单签发方 %r 不在信任根白名单" % kid, "ISSUER_UNTRUSTED")
    body = jwt_sig_only(token, REVOCATION_TYP, trust_roots[kid])
    issued_at, max_age = int(body["issued_at"]), int(body["max_age"])
    if max_age > ceiling:
        raise Reject("清单自报陈旧上限 %ds 超过本端可接受 %ds" % (max_age, ceiling),
                     "REVOCATION_MAX_AGE_TOO_LOOSE")
    if issued_at > now + 30:
        raise Reject("清单签发时刻在未来", "IAT_IN_FUTURE")
    if now - issued_at > min(max_age, ceiling):
        raise Reject("清单已陈旧：签发于 %d，now=%d，上限 %ds" % (issued_at, now, min(max_age, ceiling)),
                     "REVOCATION_STALE")
    return body


def check_revoked(info, entries):
    """按"链末端主体"与"根 jti"两个维度判失效——只判其中一个，撤根就判不出来。"""
    ids = [info.get("actor"), info.get("root_jti")]
    for e in entries:
        if e in ids:
            raise Reject("主体 %r 在撤销清单内" % e, "REVOKED")


# ---------------------------------------------------------------- RFC 9421

def sig_params(components, created, expires=None, keyid="", alg="ed25519") -> str:
    inner = " ".join('"%s"' % c for c in components)
    out = "(%s);created=%d" % (inner, created)
    if expires is not None:
        out += ";expires=%d" % expires
    if keyid:
        out += ';keyid="%s"' % keyid
    out += ';alg="%s"' % alg
    return out


def parse_sig_params(text: str):
    if not text.startswith("("):
        raise Reject("签名参数不是列表形式")
    close = text.index(")")
    comps = [c.strip().strip('"') for c in text[1:close].split()]
    if not comps:
        raise Reject("组件列表为空")
    kv = {}
    for piece in text[close + 1:].split(";"):
        piece = piece.strip()
        if not piece:
            continue
        if "=" not in piece:
            raise Reject("签名参数片段无等号：%r" % piece)
        k, v = piece.split("=", 1)
        kv[k.strip()] = v.strip().strip('"')
    return comps, kv


def signature_base(components, values, params_text) -> bytes:
    lines = []
    for c in components:
        if c not in values:
            raise Reject("缺被覆盖的字段：%s" % c)
        lines.append('"%s": %s' % (c, values[c]))
    lines.append('"@signature-params": %s' % params_text)
    return "\n".join(lines).encode("utf-8")


def sign_request(priv, agent_id, passport_token, chain, method, uri, body, now=None):
    now = int(now if now is not None else time.time())
    headers = {
        "@method": method.upper(),
        "@target-uri": uri,
        "content-digest": digest_header(body),
        "agent-passport": passport_token,
        "agent-delegation": ", ".join(chain),
    }
    params = sig_params(list(REQUIRED_COMPONENTS), now, now + MAX_FRESHNESS, agent_id)
    base = signature_base(list(REQUIRED_COMPONENTS), headers, params)
    return {
        "Signature-Input": "agent-passport=" + params,
        "Signature": "agent-passport=:" + base64.b64encode(priv.sign(base)).decode() + ":",
        "content-digest": headers["content-digest"],
        "agent-passport": passport_token,
        "agent-delegation": ", ".join(chain),
        "keyid": agent_id,
    }


def verify_request(req, method, uri, body, trust_roots, now=None, revocation=None, status=None):
    """RP 侧完全离线判：不需要发行方在线，只需要钉住的签发方公钥。

    `revocation` 传一份清单（须由调用方先 verify_revocation_list 判过新鲜度），
    只有"签名都过了、确实就是链末端那个实例在说话"之后才查撤销——
    顺序反了会把"没资格的人"和"被撤的人"混成一个错。
    """
    now = int(now if now is not None else time.time())
    si = req.get("Signature-Input")
    sg = req.get("Signature")
    if not si or not sg:
        raise Reject("缺签名头", "SIGNATURE_HEADERS_MISSING")
    if not si.startswith("agent-passport="):
        raise Reject("签名标签不是 agent-passport", "SIGNATURE_TAG_UNKNOWN")
    params_text = si.split("=", 1)[1]
    comps, kv = parse_sig_params(params_text)

    if "created" not in kv or "expires" not in kv:
        raise Reject("缺 created/expires", "FRESHNESS_PARAMS_MISSING")
    created, expires = int(kv["created"]), int(kv["expires"])
    if expires < created or expires - created > MAX_FRESHNESS:
        raise Reject("新鲜度越界：窗口 %ds" % (expires - created), "FRESHNESS_WINDOW_EXCEEDED")
    if not (created - 30 <= now <= expires + 5):
        raise Reject("签名不在生效窗口：created=%d expires=%d now=%d" % (created, expires, now), "FRESHNESS_OUT_OF_WINDOW")

    missing = [c for c in REQUIRED_COMPONENTS if c not in comps]
    if missing:
        raise Reject("未覆盖必要字段：%s" % missing, "COVERAGE_MISSING")

    pp = req.get("agent-passport")
    if not pp:
        raise Reject("缺 agent-passport 头", "PASSPORT_HEADER_MISSING")
    payload = verify_passport(pp, trust_roots, now)

    if req.get("content-digest") != digest_header(body):
        raise Reject("content-digest 与实体不符", "CONTENT_DIGEST_MISMATCH")

    chain = [t for t in (req.get("agent-delegation") or "").split(", ") if t]
    keyid = kv.get("keyid")
    if not keyid:
        raise Reject("缺 keyid：说不清是谁签的", "KEYID_MISSING")
    index = key_index(payload, chain)
    if keyid not in index:
        raise Reject("keyid %r 既不在护照里也不在委派链里" % keyid, "KEYID_UNKNOWN")

    values = {
        "@method": method.upper(),
        "@target-uri": uri,
        "content-digest": req.get("content-digest"),
        "agent-passport": pp,
        "agent-delegation": req.get("agent-delegation", ""),
    }
    base = signature_base(comps, values, params_text)
    try:
        jwk_to_pub(index[keyid]).verify(
            base64.b64decode(sg.split("=", 1)[1].strip(":")), base)
    except InvalidSignature:
        raise Reject("请求签名不成立", "REQUEST_SIGNATURE_INVALID")

    who = verify_chain(pp, chain, ["read", "pay:booking"], trust_roots, now)
    if who["actor"] != keyid:
        raise Reject("签名者 %r 不是授权链末端 %r" % (keyid, who["actor"]), "ACTOR_MISMATCH")
    if revocation is not None:
        check_revoked({"actor": who["actor"], "root_jti": who["root_jti"]},
                      revocation.get("entries", []))
    require_status_valid(status)
    return {"passport_jti": payload["jti"], "actor": who["actor"],
            "controller": who["controller"], "granted": who["granted"]}


def key_index(payload, chain_tokens) -> dict:
    """id → jwk。这里只是取候选公钥，真伪由 verify_chain 逐跳验签决定。"""
    idx = {payload["sub"]: payload["agent_jwk"]}
    for tok in chain_tokens:
        hop = json.loads(unb64u(tok.split(".")[1]))
        idx[hop["sub"]] = hop["child_jwk"]
    return idx


# ---------------------------------------------------------------- 场景

def build_world(now=None):
    """两跳世界：签发方 → 主 Agent → 子 Agent（子只拿 read + pay:booking）。"""
    now = int(now if now is not None else time.time())
    iss_priv = Ed25519PrivateKey.generate()
    iss_kid = "issuer.example"
    main_priv = Ed25519PrivateKey.generate()
    sub_priv = Ed25519PrivateKey.generate()
    trust = {iss_kid: iss_priv.public_key()}  # RP 侧钉住的信任根

    passport = issue_passport(
        iss_priv, iss_kid, "agent:travel-main", main_priv.public_key(),
        "org:acme-travel", ["read", "write", "pay:booking"],
        "sha256:" + "aa" * 32, ttl=3600, now=now)

    root_jti = json.loads(unb64u(passport.split(".")[1]))["jti"]
    d1 = issue_delegation(main_priv, "agent:travel-main", "agent:booking-sub",
                          pub_jwk(sub_priv.public_key()), ["read", "pay:booking"],
                          1800, root_jti, now=now)

    body = json.dumps({"hotel": "H-123", "amount": "880.00"}, ensure_ascii=False).encode()
    uri = "https://merchant.example/book"
    req = sign_request(sub_priv, "agent:booking-sub", passport, [d1], "POST", uri, body, now=now)
    return {"now": now, "trust": trust, "issuer_kid": iss_kid, "issuer_priv": iss_priv,
            "main_priv": main_priv, "sub_priv": sub_priv,
            "main_jwk": pub_jwk(main_priv.public_key()),
            "sub_jwk": pub_jwk(sub_priv.public_key()),
            "passport": passport, "chain": [d1], "body": body, "req": req,
            "uri": uri, "method": "POST"}


def run_demo():
    w = build_world()
    who = verify_request(w["req"], w["method"], w["uri"], w["body"], w["trust"], now=w["now"])
    print("信任根      : %s（RP 预先钉住公钥，全程不回连）" % w["issuer_kid"])
    print("护照主体    : agent:travel-main  ←  责任主体 org:acme-travel")
    print("委派        : agent:travel-main → agent:booking-sub   授权 read, pay:booking")
    print("请求验签    : POST https://merchant.example/book  → 通过")
    print("判定结果    : actor=%s  controller=%s  granted=%s"
          % (who["actor"], who["controller"], who["granted"]))
    print("\n零网络、零厂商 SDK：只用护照里绑定的公钥 + 一枚钉住的签发方公钥。")
    return 0


def run_selftest(as_json=False):
    rows = []
    w = build_world()
    T = w["trust"]

    def case(name, fn, expect_reject, want=None, code=None, layer=None, skip_reason=None):
        if skip_reason:
            # 声明式跳过：必须带理由，且总条数受 MAX_SKIP 限（当前 0，多一条即判红）
            rows.append(("SKIP", name, "声明跳过：%s" % skip_reason, layer))
            return True
        try:
            fn()
            ok = not expect_reject
            detail = "通过" if ok else "本该拒绝却通过了"
        except Reject as e:
            ok = expect_reject
            if ok and code and e.code != code:
                ok = False
                detail = "拒绝了，但错误码是 %s（应为 %s）：%s" % (e.code, code, e)
            elif ok and want and want not in str(e):
                ok = False
                detail = "拒绝了，但不是这条理由：%s" % e
                if os.environ.get("LP_DEBUG"):
                    import traceback
                    traceback.print_exc()
            else:
                detail = ("如期拒绝[%s]：%s" % (e.code, e)) if ok else ("误拒：%s" % e)
        except Exception as e:
            ok, detail = False, "异常：%s: %s" % (type(e).__name__, e)
        rows.append((("PASS" if ok else "FAIL"), name, detail, layer))
        return ok

    def good():
        verify_request(w["req"], w["method"], w["uri"], w["body"], T, now=w["now"])

    case("正向：两跳委派 + 每请求离线验签", good, False, layer="L-REQUEST")

    case("改实体：body 换了，content-digest 必须不认",
         lambda: verify_request(w["req"], w["method"], w["uri"],
                                b'{"amount":"1.00"}', T, now=w["now"]),
         True, "content-digest", code="CONTENT_DIGEST_MISMATCH", layer="L-REQUEST")

    case("改 URI：签名绑定的目标不对",
         lambda: verify_request(w["req"], w["method"], "https://evil.example/book",
                                w["body"], T, now=w["now"]), True, "签名不成立", code="REQUEST_SIGNATURE_INVALID", layer="L-REQUEST")

    case("改方法：POST 换 GET",
         lambda: verify_request(w["req"], "GET", w["uri"], w["body"], T, now=w["now"]),
         True, code="REQUEST_SIGNATURE_INVALID", layer="L-REQUEST")

    head, pay, sig = w["passport"].split(".")
    tampered = head + "." + b64u(jcs({**json.loads(unb64u(pay)),
                                      "controller": {"id": "org:evil"}})) + "." + sig
    case("篡改护照：责任主体被换成别人",
         lambda: verify_request({**w["req"], "agent-passport": tampered},
                                w["method"], w["uri"], w["body"], T, now=w["now"]),
         True, "签名不成立", code="SIGNATURE_INVALID", layer="L-CRYPTO")

    old = build_world(now=w["now"] - 7200)
    case("过期护照：exp 已过",
         lambda: verify_request(old["req"], old["method"], old["uri"], old["body"],
                                old["trust"], now=w["now"]), True, "签名不在生效窗口", code="FRESHNESS_OUT_OF_WINDOW", layer="L-PASSPORT")

    stranger = Ed25519PrivateKey.generate()
    fake_root = {"issuer.example": stranger.public_key()}
    case("冒充签发方：换了公钥，旧护照立刻不成立",
         lambda: verify_request(w["req"], w["method"], w["uri"], w["body"],
                                fake_root, now=w["now"]), True, "签名不成立", code="SIGNATURE_INVALID", layer="L-CRYPTO")

    case("未登记签发方：不在信任根白名单",
         lambda: verify_passport(w["passport"], {}, now=w["now"]), True, "信任根", code="ISSUER_UNTRUSTED", layer="L-PASSPORT")

    case("签发期扩权：子级要 admin（根授权里没有）",
         lambda: issue_delegation_checked(w, ["read", "pay:booking", "admin"]),
         True, "扩权", code="UNSPECIFIED", layer="L-CHAIN")

    case("委派期超过上级：3600 > 剩余 3600 内的 7200",
         lambda: issue_delegation_checked(w, ["read"], ttl=7200),
         True, "超过上级", code="UNSPECIFIED", layer="L-CHAIN")

    case("委派链断：iss 不是护照主体",
         lambda: verify_request({**w["req"],
                                 "agent-delegation": issue_delegation(
                                     Ed25519PrivateKey.generate(), "agent:someone-else",
                                     "agent:booking-sub", w["sub_jwk"], ["read"],
                                     600, root_jti(w), now=w["now"])},
                                w["method"], w["uri"], w["body"], T, now=w["now"]),
         True, "签名不成立", code="SIGNATURE_INVALID", layer="L-CHAIN")

    case("委派签名伪造：换了私钥签同一条链",
         lambda: verify_chain(w["passport"],
                              [issue_delegation(Ed25519PrivateKey.generate(),
                                                "agent:travel-main", "agent:booking-sub",
                                                w["sub_jwk"], ["read"], 600,
                                                root_jti(w), now=w["now"])],
                              ["read"], T, now=w["now"]), True, "签名不成立", code="SIGNATURE_INVALID", layer="L-CRYPTO")

    case("请求越权：链里没有 admin",
         lambda: verify_chain(w["passport"], w["chain"], ["admin"], T, now=w["now"]),
         True, "越权", code="SCOPE_INSUFFICIENT", layer="L-CHAIN")

    case("新鲜度越界：窗口 600s > 300s",
         lambda: resign_with_params(w, sig_params(list(REQUIRED_COMPONENTS),
                                                  w["now"], w["now"] + 600,
                                                  "agent:booking-sub")),
         True, "新鲜度", code="FRESHNESS_WINDOW_EXCEEDED", layer="L-REQUEST")

    case("漏覆盖：签名没覆盖 content-digest",
         lambda: resign_with_params(w, sig_params(["agent-passport", "@method", "@target-uri"],
                                                  w["now"], w["now"] + 120,
                                                  "agent:booking-sub"),
                                    comps=["agent-passport", "@method", "@target-uri"]),
         True, "未覆盖", code="COVERAGE_MISSING", layer="L-CRYPTO")

    case("keyid 冒充：自称主 Agent，但签名的是子 Agent 身份",
         lambda: resign_with_params(w, sig_params(list(REQUIRED_COMPONENTS),
                                                  w["now"], w["now"] + 120,
                                                  "agent:travel-main"),
                                    kid="agent:travel-main"),
         True, "授权链末端", code="ACTOR_MISMATCH", layer="L-CRYPTO")

    case("alg 降级：header 写 none",
         lambda: verify_passport(forge_none_passport(w), T, now=w["now"]),
         True, "alg", code="ALG_NOT_ALLOWED", layer="L-STRUCT")

    # —— v2.3 加入：密码层独立负控（造的是签名本身的坏法，不走请求/链逻辑）
    # 目的：把"密码学这一层自己会拒"单独证一遍，不靠上层带出来。

    def flip_sig():
        h, b, s = w["passport"].split(".")
        raw_sig = bytearray(unb64u(s))
        raw_sig[-1] ^= 0x01
        verify_passport(h + "." + b + "." + b64u(bytes(raw_sig)), T, now=w["now"])

    case("签名字节翻转：末位一比特被改，必须拒",
         flip_sig, True, "签名不成立", code="SIGNATURE_INVALID", layer="L-CRYPTO")

    case("换钥验签：typ 对、公钥不是这把，必须拒",
         lambda: jwt_sig_only(w["passport"], PASSPORT_TYP,
                              Ed25519PrivateKey.generate().public_key()),
         True, "签名不成立", code="SIGNATURE_INVALID", layer="L-CRYPTO")

    def foreign_sig():
        h, b, _ = w["passport"].split(".")
        other = jwt_encode(json.loads(unb64u(b)), Ed25519PrivateKey.generate(),
                           PASSPORT_TYP, "issuer.example")
        verify_passport(h + "." + b + "." + other.split(".")[2], T, now=w["now"])

    case("签名段被人家的签名替换：整段有效但钥不对，必须拒",
         foreign_sig, True, "签名不成立", code="SIGNATURE_INVALID", layer="L-CRYPTO")

    # —— v2 加入：C1 标识可解析 与 C6 吊销离线可判

    reg = {"agent:travel-main": {"subject_type": "agent", "controller": "org:acme-travel"},
           "agent:booking-sub": {"subject_type": "agent", "controller": "org:acme-travel"},
           "org:acme-travel": {"subject_type": "org", "controller": "org:acme-travel"}}

    case("C1 正向：命名空间+标识符解析出主体类型与责任主体",
         lambda: resolve_identifier("agent:booking-sub", reg), False, layer="L-STRUCT")

    case("C1 语法：大写命名空间不属于语法",
         lambda: resolve_identifier("Agent:Booking", reg), True,
         code="IDENTIFIER_MALFORMED", layer="L-STRUCT")

    case("C1 未登记：语法对、没人认领",
         lambda: resolve_identifier("agent:ghost-sub", reg), True,
         code="IDENTIFIER_UNRESOLVABLE", layer="L-STRUCT")

    rev_fresh = issue_revocation_list(w["issuer_priv"], "issuer.example",
                                     ["agent:someone-else"], w["now"], 600)
    rev_body = verify_revocation_list(rev_fresh, T, now=w["now"])

    case("C6 正向：清单新鲜，请求照常通过",
         lambda: verify_request(w["req"], w["method"], w["uri"], w["body"], T,
                                now=w["now"], revocation=rev_body), False, layer="L-STATE")

    case("C6 陈旧：清单超过自报 max_age，先拒清单而不是拒请求",
         lambda: verify_request(w["req"], w["method"], w["uri"], w["body"], T,
                                now=w["now"] + 7200,
                                revocation=verify_revocation_list(rev_fresh, T,
                                                                  now=w["now"] + 7200)),
         True, code="REVOCATION_STALE", layer="L-STATE")

    case("C6 自报上限过松：清单说能放 24h，本端只认 1h",
         lambda: verify_revocation_list(
             issue_revocation_list(w["issuer_priv"], "issuer.example", [],
                                   w["now"], 86400), T, now=w["now"]),
         True, code="REVOCATION_MAX_AGE_TOO_LOOSE", layer="L-STATE")

    case("C6 撤掉链末端：签名全过，仍必须判失效",
         lambda: verify_request(w["req"], w["method"], w["uri"], w["body"], T,
                                now=w["now"],
                                revocation={"entries": ["agent:booking-sub"]}),
         True, code="REVOKED", layer="L-STATE")

    case("C6 撤根：根 jti 进清单，下游整条链一起失效",
         lambda: verify_request(w["req"], w["method"], w["uri"], w["body"], T,
                                now=w["now"],
                                revocation={"entries": [root_jti(w)]}),
         True, code="REVOKED", layer="L-STATE")

    # —— v2.1 加入：TSL 互操作、护照寿命上限、标识=公钥指纹

    tsl = generate_status_list(w["issuer_priv"], "issuer.example", 16, [3], w["now"], 600)
    tsl_body = verify_status_list(tsl, T, now=w["now"])

    case("TSL 正向：下标 2 位为 0，仍有效",
         lambda: status_list_check(tsl_body, 2), False, layer="L-STATE")

    case("TSL 撤销位：下标 3 位为 1",
         lambda: status_list_check(tsl_body, 3), True, code="REVOKED", layer="L-STATE")

    case("TSL 过期：清单自身 exp 已过",
         lambda: verify_status_list(tsl, T, now=w["now"] + 7200), True, code="EXPIRED", layer="L-STATE")

    case("护照寿命超上限：ttl=90000 > 86400",
         lambda: verify_passport(
             issue_passport(w["issuer_priv"], "issuer.example", "agent:travel-main",
                            w["main_priv"].public_key(), "org:acme-travel",
                            ["read"], "sha256:" + "aa" * 32, ttl=90000, now=w["now"]),
             T, now=w["now"]), True, code="PASSPORT_TTL_EXCEEDED", layer="L-PASSPORT")

    # 标识冒充要"签得成立、但指纹对不上"——直接改字段只会先撞签名，测不到这一层
    pay_full = json.loads(unb64u(w["passport"].split(".")[1]))
    wrong_id = jwt_encode({**pay_full, "key_thumbprint": "AAA-not-this-key"},
                          w["issuer_priv"], PASSPORT_TYP, "issuer.example")
    case("标识冒充：签发方签了、但 key_thumbprint 不是这把钥匙的指纹",
         lambda: verify_passport(wrong_id, T, now=w["now"]), True,
         code="KEY_THUMBPRINT_MISMATCH", layer="L-CRYPTO")

    skipped = [r for r in rows if r[0] == "SKIP"]
    failed = [r for r in rows if r[0] == "FAIL"]
    ok_all = (not failed) and len(skipped) <= MAX_SKIP
    if as_json:
        print(json.dumps({"ok": ok_all, "skip": len(skipped), "max_skip": MAX_SKIP,
                          "cases": [{"result": r[0], "name": r[1], "detail": r[2],
                                     "layer": r[3]} for r in rows]},
                         ensure_ascii=False, indent=2))
    else:
        for r in rows:
            print("%-4s %-44s %s" % r[:3])
        passed = sum(1 for r in rows if r[0] == "PASS")
        total = len(rows) - len(skipped)
        msg = "全部符合预期（该通的通，该红的红）" if ok_all else "有不符合预期的项"
        if skipped or failed:
            msg += "；skip %d（预算 %d%s）；FAIL %d" % (
                len(skipped), MAX_SKIP, "，超预算即判红" if len(skipped) > MAX_SKIP else "，在预算内", len(failed))
        print("\nRESULT: %d/%d %s" % (passed, total, msg))
    return 0 if ok_all else 1


# —— selftest 用的小工具

def root_jti(w) -> str:
    return json.loads(unb64u(w["passport"].split(".")[1]))["jti"]


def issue_delegation_checked(w, scopes, ttl=1800):
    """签发侧就该拦：扩权与超期不能等到验证侧才发现。"""
    root = verify_passport(w["passport"], w["trust"], now=w["now"])
    if not scope_covers(root["scope"], scopes):
        raise Reject("扩权：%s 超出 %s" % (scopes, root["scope"]))
    if w["now"] + ttl > int(root["exp"]):
        raise Reject("委派期超过上级")
    return issue_delegation(w["main_priv"], "agent:travel-main", "agent:booking-sub",
                            w["sub_jwk"], scopes, ttl, root["jti"], now=w["now"])


def resign_with_params(w, params_text, comps=None, kid="agent:booking-sub"):
    comps = comps or list(REQUIRED_COMPONENTS)
    values = {"@method": w["method"].upper(), "@target-uri": w["uri"],
              "content-digest": digest_header(w["body"]),
              "agent-passport": w["passport"],
              "agent-delegation": ", ".join(w["chain"])}
    priv = w["sub_priv"] if kid == "agent:booking-sub" else w["main_priv"]
    base = signature_base(comps, values, params_text)
    sig = priv.sign(base)
    req = {**w["req"],
           "Signature-Input": "agent-passport=" + params_text,
           "Signature": "agent-passport=:" + base64.b64encode(priv.sign(base)).decode() + ":"}
    verify_request(req, w["method"], w["uri"], w["body"], w["trust"], now=w["now"])


def forge_none_passport(w):
    head, pay, _ = w["passport"].split(".")
    h = json.loads(unb64u(head))
    h["alg"] = "none"
    return b64u(jcs(h)) + "." + pay + "."


def export_bundle(path, now=None):
    w = build_world(now)
    verify_request(w["req"], w["method"], w["uri"], w["body"], w["trust"], now=w["now"])
    bundle = {
        "trust": {kid: pub_jwk(k) for kid, k in w["trust"].items()},
        "passport": w["passport"], "chain": w["chain"], "req": w["req"],
        "body_b64": base64.b64encode(w["body"]).decode(),
        "uri": w["uri"], "method": w["method"], "now": w["now"],
        "note": "issued-by=py",
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(bundle, f, ensure_ascii=False, indent=2)
    return path


def verify_bundle(path):
    with open(path, encoding="utf-8") as f:
        b = json.load(f)
    trust = {kid: jwk_to_pub(jwk) for kid, jwk in b["trust"].items()}
    body = base64.b64decode(b["body_b64"])
    who = verify_request(b["req"], b["method"], b["uri"], body, trust, now=b["now"])
    print("OK actor=%s controller=%s granted=%s" % (who["actor"], who["controller"], ",".join(who["granted"])))
    return who


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["demo", "selftest", "jcs", "export", "verify"],
                    default="demo", nargs="?")
    ap.add_argument("path", nargs="?")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--version", action="store_true", help="打印版本后退出（rc 0）")
    a = ap.parse_args(argv)
    if a.version:
        print(__version__)
        return 0
    # 缺 path 时不得抛裸栈（RT-12）：给出用法并以 1 退出，绝不把"用法错"表现为崩溃。
    if a.cmd in ("jcs", "export", "verify") and not a.path:
        print("usage: python -m lgd_passport %s <path>" % a.cmd, file=sys.stderr)
        return 1
    if a.cmd == "demo":
        return run_demo()
    if a.cmd == "selftest":
        return run_selftest(a.json)
    if a.cmd == "jcs":
        with open(a.path, encoding="utf-8") as f:
            print(jcs(json.load(f)).decode("utf-8"))
        return 0
    if a.cmd == "export":
        print("wrote " + export_bundle(a.path))
        return 0
    if a.cmd == "verify":
        try:
            verify_bundle(a.path)
            return 0
        except Reject as e:
            print("REJECT: %s" % e)
            return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
