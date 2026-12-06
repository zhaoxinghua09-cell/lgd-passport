# -*- coding: utf-8 -*-
"""rfc3161_fallback.py —— 没有 openssl 二进制时的等价实现（不降级判定）

设计原则：openssl 在就用 openssl；不在就用本模块；两者都不在就**红**，不跳过、不默认通过。
判定项与 openssl 路径一一对应：
  R2 解析应答 / R3 Status: Granted / R4 messageImprint 等于当前头文件摘要 /
  R5 genTime 存在 / R6 钉住根的指纹 / R7 用钉住的根验签（含签名证书链到根）
依赖：asn1crypto + cryptography（纯 Python 轮子，pip 可装）。缺任一个由调用方判红。
"""
import base64
import hashlib
import re

from asn1crypto import cms, tsp, x509 as asn1x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, ec, dsa
from cryptography import x509 as cx509

OID_TSTINFO = "1.2.840.113549.1.9.16.1.4"   # id-ct-TSTInfo


def available():
    return True


def pem_to_der(pem_path):
    txt = open(pem_path, "r", encoding="utf-8", errors="replace").read()
    m = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", txt, re.S)
    if not m:
        raise ValueError("no PEM CERTIFICATE block in %s" % pem_path)
    return base64.b64decode(re.sub(r"\s+", "", m.group(1)))


def root_fingerprint(pem_path):
    """与 openssl x509 -fingerprint -sha256 等价：证书 DER 的 sha256，去冒号、大写。"""
    return hashlib.sha256(pem_to_der(pem_path)).hexdigest().upper()


def _hash_alg(name):
    n = (name or "").lower()
    if "sha1" == n:
        return hashes.SHA1()
    if "sha224" == n:
        return hashes.SHA224()
    if "sha256" == n or n == "sha256":
        return hashes.SHA256()
    if "sha384" == n:
        return hashes.SHA384()
    if "sha512" == n:
        return hashes.SHA512()
    return hashes.SHA256()


def _pubkey(cert_obj):
    if isinstance(cert_obj, (cx509.Certificate,)):
        return cert_obj.public_key()
    return cx509.load_der_x509_certificate(cert_obj.dump()).public_key()


def _verify_sig(cert_obj, signature, data, alg_name):
    pk = _pubkey(cert_obj)
    h = _hash_alg(alg_name)
    if isinstance(pk, rsa.RSAPublicKey):
        pk.verify(signature, data, padding.PKCS1v15(), h)
    elif isinstance(pk, ec.EllipticCurvePublicKey):
        pk.verify(signature, data, ec.ECDSA(h))
    elif isinstance(pk, dsa.DSAPublicKey):
        pk.verify(signature, data, h)
    else:
        raise ValueError("unsupported key type: %r" % type(pk))


def _pick_signer(signed_data, signer_info):
    ias = signer_info["sid"]
    for c in signed_data["certificates"] or []:
        if c.name != "certificate":
            continue
        cert = c.chosen
        if ias.name == "issuer_and_serial_number":
            sn = ias.chosen
            if (cert.serial_number == sn["serial_number"].native and
                    cert.issuer == sn["issuer"]):
                return cert
        elif ias.name == "subject_key_identifier":
            try:
                ext = cert["tbs_certificate"]["extensions"]
                for e in ext:
                    if e["extn_id"].native == "key_identifier":
                        if e["extn_value"].native == ias.chosen.native:
                            return cert
            except Exception:  # noqa: BLE001
                continue
    raise ValueError("signer certificate not found in token")


def reply(tsr_path):
    """返回 (info, note)。info 形状与 openssl 路径一致：granted / imprint / gen_time。"""
    der = open(tsr_path, "rb").read()
    try:
        resp = tsp.TimeStampResp.load(der)
    except Exception as e:  # noqa: BLE001
        return None, "DER 解析失败: %s" % (str(e)[:120],)

    pki = resp["status"]
    status = pki["status"].native
    granted = (status == "granted")
    if "time_stamp_token" not in pki.native and resp["time_stamp_token"].native is None:
        return None, "无 timeStampToken（status=%s）" % status

    token = resp["time_stamp_token"]
    sd = token["content"]["encap_content_info"]
    econtent_type = sd["content_type"].dotted
    info = {"granted": granted, "imprint": None, "gen_time": None, "_token": token,
            "_econtent_type": econtent_type, "_sd": token["content"]}
    if econtent_type != OID_TSTINFO:
        info["_err"] = "eContentType=%s 不是 TSTInfo" % econtent_type
        return info, None
    raw = sd["content"].contents  # OCTET STRING 的原始字节（.native 会被 asn1crypto 解析成对象）
    if not isinstance(raw, (bytes, bytearray)):
        raw = sd["content"].native
    tst = tsp.TSTInfo.load(bytes(raw))
    info["imprint"] = tst["message_imprint"]["hashed_message"].native.hex()
    info["gen_time"] = tst["gen_time"].native.isoformat()
    info["_tst_der"] = raw
    return info, None


def _check_chain(leaf, pool, root):
    """leaf → 池内中间证书 → 钉住的根。任一步签发者对不上或签名不对即抛错。"""
    seen = set()
    cur = leaf
    depth = 0
    while True:
        depth += 1
        if depth > 6:
            raise ValueError("证书链过深")
        if cur.issuer == root.subject:
            _verify_sig(root, cur.signature, cur.tbs_certificate_bytes,
                        cur.signature_hash_algorithm.name)
            return
        nxt = None
        for c in pool:
            if c.subject == cur.issuer and c.subject != c.issuer:
                if c.subject.rfc4514_string() in seen:
                    continue
                nxt = c
                break
        if nxt is None:
            raise ValueError("链断：%s 的签发者不在 token 内，也不是钉住的根" %
                             cur.subject.rfc4514_string()[:80])
        seen.add(nxt.subject.rfc4514_string())
        _verify_sig(nxt, cur.signature, cur.tbs_certificate_bytes,
                    cur.signature_hash_algorithm.name)
        cur = nxt


def verify(tsr_path, root_pem_path):
    """用钉住的根验签：TSTInfo 摘要 ↔ signedAttrs.messageDigest；签名 ↔ 签名证书；证书 ↔ 根。
    返回 (ok, note)。任何一步不成立都返回 False。"""
    info, err = reply(tsr_path)
    if info is None:
        return False, err or "解析失败"
    if "_err" in info:
        return False, info["_err"]
    try:
        sd = info["_sd"]
        si = sd["signer_infos"][0]
        econtent = info["_tst_der"]
        digest = hashlib.sha256(econtent).digest()

        # 1) messageDigest 属性必须等于 eContent 的摘要
        md_ok = False
        for attr in si["signed_attrs"]:
            if attr["type"].native == "message_digest":
                md_ok = attr["values"][0].native == digest
        if not md_ok:
            return False, "signedAttrs.messageDigest 与 TSTInfo 摘要不一致"

        # 2) 签名是覆盖 signedAttrs 的 DER（首字节须为 SET OF 0x31）
        sa = si["signed_attrs"].dump()
        if sa[0] == 0xA0:
            sa = b"\x31" + sa[1:]
        signer_cert = _pick_signer(sd, si)
        _verify_sig(signer_cert, si["signature"].native, sa,
                    si["digest_algorithm"]["algorithm"].native)

        # 3) 签名证书须经 token 内携带的中间证书链到钉住的根
        root_der = pem_to_der(root_pem_path)
        root = cx509.load_der_x509_certificate(root_der)
        chain_certs = []
        for c in (sd["certificates"] or []):
            if c.name == "certificate":
                chain_certs.append(cx509.load_der_x509_certificate(c.chosen.dump()))
        leaf = cx509.load_der_x509_certificate(signer_cert.dump())
        _check_chain(leaf, chain_certs, root)
        return True, "用钉住的根验签：OK（纯 Python 路径，链长 %d）" % (len(chain_certs),)
    except Exception as e:  # noqa: BLE001
        return False, "验签失败: %s: %s" % (type(e).__name__, str(e)[:140])
