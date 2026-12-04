"""A reader for the aee-scitt-cose/v0.1 carriage profile.

Scope: exactly the checks in Section 6 of `profiles/scitt-cose.md`, in the order
that section states them. Nothing here re-implements the AEE predicate itself -
the predicate corpus is `vectors/`, and it is judged separately. This reader
answers one question: does the COSE_Sign1 / CWT / Receipt carriage around an
AEE statement hold together well enough that a party trusting neither the agent
nor its operator can check it offline.

Written from the profile text and RFC 9052 4.4 / RFC 9162 2.1.3.2 only. The
Merkle arithmetic is deliberately written here rather than imported from the
corpus generator: a verifier that shares its arithmetic with the code that built
the inputs cannot disagree with them, and a fault common to both stays invisible.
"""
import hashlib
import json
import sys

from collections.abc import Mapping

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROFILE = "aee-scitt-cose/v0.1"
CONTENT_TYPE = "application/x.aee-scitt-cose-statement+cose"
ALG_ED25519 = -19
L_ALG, L_CRIT, L_CONTENT, L_KID, L_CWT, L_TYP, L_RECEIPTS, L_VDS, L_VDP = (
    1, 2, 3, 4, 15, 16, 394, 395, 396,
)
L_INCLUSION = -1
L_OBSERVER = -70001
VDS_RFC9162_SHA256 = 1


class Refusal(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _leaf_hash(entry: bytes) -> bytes:
    return _h(b"\x00" + entry)


def _node_hash(left: bytes, right: bytes) -> bytes:
    return _h(b"\x01" + left + right)


def _recompute_root(leaf: bytes, leaf_index: int, tree_size: int, path) -> bytes:
    """RFC 9162 Section 2.1.3.2, written out rather than imported."""
    if leaf_index >= tree_size:
        raise Refusal("inclusion-proof-unapplicable")
    fn, sn = leaf_index, tree_size - 1
    r = leaf
    for p in path:
        if fn & 1 or fn == sn:
            r = _node_hash(p, r)
            while fn & 1 == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return r


def _sig_structure(protected: bytes, payload: bytes) -> bytes:
    return cbor2.dumps(["Signature1", protected, b"", payload], canonical=True)


def _decoded(value):
    """CBOR values in this corpus are sometimes wrapped in an extra bstr."""
    seen = 0
    while isinstance(value, (bytes, bytearray)) and seen < 4:
        try:
            value = cbor2.loads(bytes(value))
        except Exception:
            return value
        seen += 1
    return value


def _is_canonical(protected: bytes) -> bool:
    try:
        return cbor2.dumps(cbor2.loads(protected), canonical=True) == protected
    except Exception:
        return False


def _verify_ed25519(key_hex: str, protected: bytes, payload: bytes, sig: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex)).verify(
            sig, _sig_structure(protected, payload)
        )
        return True
    except Exception:
        return False


def _kid_matches(entry_kid, kid) -> bool:
    if kid is None:
        return False
    if isinstance(kid, bytes):
        return kid == entry_kid
    if isinstance(kid, str):
        try:
            return bytes.fromhex(kid) == entry_kid
        except ValueError:
            return kid == entry_kid.decode("utf-8", "replace")
    return False


def _string_digest(payload: bytes):
    """sub must equal 'sha256:' + hex(statement.subject[0].digest.sha256)."""
    try:
        stmt = json.loads(payload.decode("utf-8"))
        return "sha256:" + stmt["subject"][0]["digest"]["sha256"].lower()
    except Exception:
        return None


def _receipt_ok(receipt_bytes, entry: bytes, services, root_out: list) -> bool:
    rec = _decoded(receipt_bytes)
    if not (isinstance(rec, cbor2.CBORTag) and rec.tag == 18):
        raise Refusal("receipt-vds-absent")
    r_prot, r_uhdr, r_payload, r_sig = rec.value
    r_prot_d = _decoded(r_prot) if r_prot else {}
    r_uhdr_d = _decoded(r_uhdr) if r_uhdr else {}
    vds = r_prot_d.get(L_VDS)
    if vds is None:
        raise Refusal("receipt-vds-absent")
    if vds != VDS_RFC9162_SHA256:
        raise Refusal("receipt-vds-unregistered")
    vdp = r_uhdr_d.get(L_VDP)
    if not isinstance(vdp, Mapping) or not vdp:
        raise Refusal("inclusion-proof-absent")
    if L_INCLUSION not in vdp:
        # A registered proof of another type exists (consistency, -2); a
        # verifier under this profile declines it instead of guessing.
        raise Refusal("receipt-proof-type-unsupported")
    # vdp maps a proof type to an array of proof values; -1 is one bstr.
    raw = vdp[L_INCLUSION]
    if isinstance(raw, (list, tuple)):
        if len(raw) != 1:
            raise Refusal("inclusion-proof-absent")
        raw = raw[0]
    proof = _decoded(raw)
    if not (isinstance(proof, (list, tuple)) and len(proof) == 3):
        raise Refusal("inclusion-proof-absent")
    tree_size, leaf_index, path = proof[0], proof[1], _decoded(proof[2])
    root = _recompute_root(_leaf_hash(entry), leaf_index, tree_size, path)

    alg = r_prot_d.get(L_ALG)
    if alg != ALG_ED25519:
        raise Refusal("receipt-algorithm-mismatch")
    kid = r_prot_d.get(L_KID)
    keys = [s for s in services if _kid_matches(kid, s.get("kid"))]
    if not keys:
        raise Refusal("receipt-key-untrusted")
    if not any(_verify_ed25519(s["key"]["x"], r_prot, root, r_sig) for s in keys):
        raise Refusal("receipt-subject-mismatch")
    root_out.append(root)
    return True


def verify(path: str) -> dict:
    try:
        with open(path, "rb") as f:
            doc = json.loads(f.read().decode("utf-8"))
        outer = cbor2.loads(bytes.fromhex(doc["transparentStatement"]))
        trust = doc.get("trust") or {}
    except Exception:
        return {"verdict": "invalid", "codes": ["statement-malformed"]}

    try:
        # 1. tagged COSE_Sign1, protected header in deterministic map order
        if not (isinstance(outer, cbor2.CBORTag) and outer.tag == 18):
            raise Refusal("statement-malformed")
        prot, uhdr, wire_payload, sig = outer.value
        payload = wire_payload
        if not _is_canonical(prot):
            raise Refusal("protected-header-non-deterministic")
        prot_d = _decoded(prot) or {}
        uhdr_d = _decoded(uhdr) or {}

        # 2. crit
        crit = prot_d.get(L_CRIT)
        has_observer = L_OBSERVER in prot_d
        if has_observer and (crit is None or L_OBSERVER not in list(_decoded(crit))):
            # present and signed, but nothing lists it as critical
            raise Refusal("observer-position-not-critical")
        if crit is None:
            raise Refusal("critical-parameter-absent")
        for label in list(_decoded(crit)):
            if label not in prot_d:
                raise Refusal("critical-parameter-unprotected")
            if label != L_OBSERVER:
                raise Refusal("critical-parameter-unprocessable")
        if not has_observer:
            raise Refusal("observer-position-absent")

        # 3. algorithm by identifier, before touching the signature
        alg = prot_d.get(L_ALG)
        if alg == -8:
            raise Refusal("algorithm-deprecated")
        if alg != ALG_ED25519:
            raise Refusal("algorithm-mismatch")

        # 4. kid -> trusted key, reattach payload, verify signature
        if payload is None:
            detached = doc.get("detachedPayload")
            if not detached:
                raise Refusal("payload-absent")
            payload = bytes.fromhex(detached)
        kid = prot_d.get(L_KID)
        issuers = [i for i in trust.get("issuers", []) if _kid_matches(kid, i.get("kid"))]
        if not issuers:
            raise Refusal("issuer-key-untrusted")
        verified = [i for i in issuers if _verify_ed25519(i["key"]["x"], prot, payload, sig)]
        if not verified:
            raise Refusal("signature-invalid")
        if len(verified) > 1:
            raise Refusal("kid-ambiguous")
        issuer = verified[0]

        # 5. CWT claims exactly once, iss + sub, both derived comparisons
        if L_CWT in prot_d and L_CWT in uhdr_d:
            raise Refusal("cwt-claims-duplicated")
        claims = prot_d.get(L_CWT) or uhdr_d.get(L_CWT)
        if not isinstance(claims, Mapping):
            raise Refusal("cwt-claims-absent")
        claims = _decoded(claims)
        if 1 not in claims or 2 not in claims:
            raise Refusal("cwt-claims-absent")
        want_sub = _string_digest(payload)
        if want_sub is None or str(claims[2]) != want_sub:
            raise Refusal("subject-digest-mismatch")
        if str(claims[1]) != str(issuer.get("iss")):
            raise Refusal("issuer-identity-mismatch")

        # 6. exp / nbf against the vector's declared verification time
        vtime = _parse_time(doc.get("verificationTime"))
        if 4 in claims and vtime is not None and vtime > float(_decoded(claims[4])):
            raise Refusal("statement-expired")
        if 5 in claims and vtime is not None and vtime < float(_decoded(claims[5])):
            raise Refusal("statement-not-yet-valid")

        # 7. entry = this statement with label 394 removed; each receipt checked
        services = trust.get("transparencyServices", [])
        receipts = uhdr_d.get(L_RECEIPTS)
        if not receipts:
            raise Refusal("receipts-absent")
        entry = cbor2.dumps(
            cbor2.CBORTag(18, [prot, cbor2.loads(cbor2.dumps({k: v for k, v in uhdr_d.items() if k != L_RECEIPTS}, canonical=True)), wire_payload, sig]),
            canonical=True,
        )
        checked, roots, first_refusal = 0, [], None
        for r in _decoded(receipts):
            try:
                _receipt_ok(r, entry, services, roots)
                checked += 1
            except Refusal as e:
                first_refusal = first_refusal or e.code
        if checked == 0:
            raise Refusal(first_refusal or "receipts-absent")

        # 8. observer position is read and applied
        obs = _decoded(prot_d[L_OBSERVER])
        if not isinstance(obs, Mapping) or "reachableByObserved" not in obs:
            raise Refusal("observer-position-malformed")
        return {"verdict": "valid", "codes": [], "profile": PROFILE,
                "receiptsVerified": checked, "roots": [r.hex()[:16] for r in roots]}
    except Refusal as e:
        return {"verdict": "invalid", "codes": [e.code], "profile": PROFILE}


def _parse_time(s):
    if not s:
        return None
    import datetime
    try:
        return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc).timestamp()
    except Exception:
        return None


def main(argv=None) -> int:
    args = [a for a in (sys.argv[1:] if argv is None else argv) if not a.startswith("-")]
    if len(args) != 1:
        print(json.dumps({"verdict": "invalid", "codes": ["usage"]}))
        return 2
    rep = verify(args[0])
    print(json.dumps(rep))
    return 0 if rep["verdict"] == "valid" else 1


if __name__ == "__main__":
    sys.exit(main())
