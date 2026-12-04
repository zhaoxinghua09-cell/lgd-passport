"""Several transparency services over one statement, and what "consistent" can honestly mean.

The conformance map listed "multi-TS consistency" as not implemented. There is an easy wrong version of
it — collect N receipts, count N, done — and it is wrong in three ways this file shows by refusing
rather than by arguing:

  1. N receipts are not N services. Two receipts under one key are one observer, twice. Quorum is over
     distinct keys, so a service that gets itself mirrored gains no vote.
  2. A receipt is not proof of logging. Every receipt must carry an inclusion proof for this exact
     statement, checked against the root the receipt itself signs. A service that signs a root it never
     put this entry into has observed nothing.
  3. Agreement is about the same leaf. If two services logged different entries, each receipt verifies
     on its own and the pair still proves nothing, so the mismatch is the finding.

What this cannot do: it does not make services independent. Distinct keys are not distinct operators,
and 3-of-3 over keys one party generated says exactly that.
"""
import hashlib
import json
import os
import sys

import cbor2

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ts_issuer as ts
import policy as pol


def _uhdr(node):
    """Unprotected header: a dict in this implementation, bytes if it ever was encoded."""
    return cbor2.loads(node) if isinstance(node, (bytes, bytearray)) else node


def _decode_receipt(rec):
    """Receipt -> (kid, root, (size, index, path)). Proofs are CBOR inside CBOR; unwrap until not bytes."""
    tag = cbor2.loads(rec)
    prot = cbor2.loads(tag.value[0])
    uhdr = _uhdr(tag.value[1])
    root = tag.value[2]
    kid = prot.get(ts.L_KID)
    raw = uhdr.get(ts.L_VDP, {}).get(ts.L_INCLUSION)
    if raw is None:
        return kid, root, None
    outer = cbor2.loads(raw)
    while isinstance(outer, (bytes, bytearray)):
        outer = cbor2.loads(outer)
    size, index, blob = outer[0], outer[1], outer[2]
    while isinstance(blob, (bytes, bytearray)):
        blob = cbor2.loads(blob)
    return kid, root, (size, index, list(blob))


def _verify_receipt_sig(rec, pubkey_by_kid):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    tag = cbor2.loads(rec)
    prot_bytes, payload, sig = tag.value[0], tag.value[2], tag.value[3]
    kid = cbor2.loads(prot_bytes).get(ts.L_KID)
    pub = pubkey_by_kid.get(kid)
    if pub is None:
        return False, "unknown-ts"
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, ts.sig_structure(prot_bytes, payload))
    except Exception:
        return False, "receipt-signature-invalid"
    return True, "ok"


def judge(statement, pubkey_by_kid, need, pinned_root_by_kid=None):
    """Was this statement logged by `need` distinct services, each able to show it in its own root?"""
    tag = cbor2.loads(statement)
    if not hasattr(tag, "tag") or tag.tag != 18:
        return False, "not-a-statement", {"distinct": 0, "rejected": []}
    payload = tag.value[2]
    uhdr = _uhdr(tag.value[1])
    receipts = uhdr.get(ts.L_RECEIPTS) or []
    if not receipts:
        return False, "no-receipts", {"distinct": 0, "rejected": []}

    leaf = ts.leaf_hash(payload)
    votes, rejected = set(), []
    for rec in receipts:
        ok, code = _verify_receipt_sig(rec, pubkey_by_kid)
        if not ok:
            rejected.append(code)
            continue
        kid, root, proof = _decode_receipt(rec)
        if kid in votes:
            rejected.append("duplicate-service")
            continue
        if proof is None:
            rejected.append("receipt-has-no-proof")
            continue
        size, index, path = proof
        pinned = (pinned_root_by_kid or {}).get(kid)
        if pinned is not None and pinned != root:
            rejected.append("root-not-in-checkpoint")
            continue
        if not pol._verify_inclusion(leaf, index, size, path, root):
            rejected.append("entry-not-in-signed-root")
            continue
        votes.add(kid)

    out = {"distinct": len(votes), "need": need, "rejected": sorted(set(rejected))}
    if len(votes) >= need:
        return True, "ok", out
    if votes and "entry-not-in-signed-root" in rejected:
        return False, "services-disagree-on-entry", out
    if "entry-not-in-signed-root" in rejected:
        return False, "entry-not-in-signed-root", out
    return False, "quorum-not-met", out


def selftest():
    lines, fails = [], 0

    def say(ok, what, detail=""):
        nonlocal fails
        fails += 0 if ok else 1
        lines.append("  %-58s %-30s %s" % (what, detail, "ok" if ok else "UNEXPECTED"))

    body = {"claim": "admission 22/22", "run": "2026-12-05"}
    subject = hashlib.sha256(b"subject").hexdigest()
    payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    svc = ts.TransparencyService()

    a = ts.TransparencyService("ts-a.example")
    b = ts.TransparencyService("ts-b.example")
    c = ts.TransparencyService("ts-c.example")
    ra = a.receipt_for(payload, a.add(payload))
    rb = b.receipt_for(payload, b.add(payload))
    rc = c.receipt_for(payload, c.add(payload))
    keys = {s.kid: s.key.public_key().public_bytes_raw() for s in (a, b, c)}
    build = lambda rs: ts.make_statement(svc, svc.key, svc.label, subject, body, receipts=rs)[0]

    s3 = build([ra, rb, rc])
    ok, code, o = judge(s3, keys, 3)
    say(ok and o["distinct"] == 3, "three services, quorum 3", "%s dist=%d" % (code, o["distinct"]))
    ok2, code2, o2 = judge(s3, keys, 4)
    say(not ok2 and code2 == "quorum-not-met", "quorum 4 asked, 3 distinct",
        "%s dist=%d" % (code2, o2["distinct"]))

    s_mirror = build([ra, ra, rb])
    ok3, code3, o3 = judge(s_mirror, keys, 3)
    say(not ok3 and o3["distinct"] == 2, "one service filed twice, quorum 3",
        "%s dist=%d" % (code3, o3["distinct"]))

    other = b"a different entry entirely"
    b2 = ts.TransparencyService("ts-b.example")
    rb2 = b2.receipt_for(other, b2.add(other))
    keys2 = dict(keys)
    keys2[b2.kid] = b2.key.public_key().public_bytes_raw()
    ok4, code4, _ = judge(build([ra, rb2]), keys2, 2)
    say(not ok4 and code4 == "services-disagree-on-entry", "one service logged something else", code4)

    def inflate(rec, delta, key, kid):
        tag = cbor2.loads(rec)
        uhdr = dict(_uhdr(tag.value[1]))
        outer = cbor2.loads(uhdr[ts.L_VDP][ts.L_INCLUSION])
        while isinstance(outer, (bytes, bytearray)):
            outer = cbor2.loads(outer)
        outer = list(outer)
        outer[0] = outer[0] + delta
        uhdr[ts.L_VDP] = {ts.L_INCLUSION: cbor2.dumps(cbor2.dumps(outer, canonical=True), canonical=True)}
        return ts.cose_sign1(cbor2.loads(tag.value[0]), uhdr, tag.value[2], key, kid)

    # a taller log: here the proof is long enough that inflating the size breaks the recomputation
    e = ts.TransparencyService("ts-e.example")
    for i in range(4):
        e.add(b"filler-%d" % i)
    re_ = e.receipt_for(payload, e.add(payload))
    keys3 = dict(keys); keys3[e.kid] = e.key.public_key().public_bytes_raw()
    okA, codeA, _ = judge(build([ra, re_]), keys3, 2)
    say(okA, "five-leaf log, honest receipt", codeA)
    ok5, code5, _ = judge(build([ra, inflate(re_, 1, e.key, e.kid)]), keys3, 2)
    say(not ok5, "tree size inflated on a five-leaf log", code5)

    # and the case we already reported on 2026-12-04, kept here so it cannot be forgotten:
    # a one-leaf log has an empty proof, so no tree size is authenticated at all
    ok_b, code_b, _ = judge(build([ra, inflate(rb, 1, b.key, b.kid)]), keys, 2)
    say(ok_b, "one-leaf log: inflated size still accepted", "known limit, " + code_b)

    d = ts.TransparencyService("ts-d.example")
    rd = d.receipt_for(payload, d.add(payload))
    ok6, code6, o6 = judge(build([ra, rd]), keys, 2)
    say(not ok6 and "unknown-ts" in o6["rejected"], "valid signature from a stranger",
        "%s rejected=%s" % (code6, ",".join(o6["rejected"])))

    ok7, code7, o7 = judge(s3, keys, 3, pinned_root_by_kid={a.kid: b"\x00" * 32})
    say(not ok7 and "root-not-in-checkpoint" in o7["rejected"], "root disagrees with pinned checkpoint",
        "%s dist=%d" % (code7, o7["distinct"]))

    ok8, code8, _ = judge(build([]), keys, 1)
    say(not ok8 and code8 == "no-receipts", "a statement with no receipts", code8)

    lines.append("")
    lines.append("  Settled here: quorum over distinct keys, every receipt carrying inclusion of this exact")
    lines.append("  entry in the root it signs, and disagreement named as a finding instead of averaged")
    lines.append("  into a count.")
    lines.append("")
    lines.append("  Not settled, and not implied: distinct keys are not distinct operators. If one party runs")
    lines.append("  all three services, 3-of-3 says that and nothing more.")
    lines.append("")
    lines.append("RESULT fails=%d" % fails)
    return "\n".join(lines), fails


if __name__ == "__main__":
    text, f = selftest()
    print(text)
    sys.exit(0 if f == 0 else 1)
