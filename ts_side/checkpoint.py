"""Signed checkpoints, so that a tree size can be believed.

`ts_issuer.py` issues RFC 9942 receipts. Those receipts carry the Merkle root in their signed
payload, but the tree size sits in the unprotected header, so it is not authenticated: a receipt
for a log of 5 leaves also validates when relabelled 6, 7 or 8 (see `TS_SIDE_20261204.txt`).

There is nothing exotic about the fix. RFC 9162 4.10 has a signed tree head — size, root, time,
signature over all three — and 2.1.4.2 has consistency proofs between two such heads. Every log
deployment does this: CT logs expose an STH, Trillian stores `Checkpoint`, the C2SP checkpoint
spec formalises it. A receipt-only deployment does not, and that is the gap.

This file adds the missing half:

  checkpoint()          COSE_Sign1 over CBOR [size, root, timestamp], Ed25519
  consistency_proof()   RFC 9162 2.1.4.2 SUBPROOF/PROOF, and its verifier
  check_receipt_against_checkpoint()  reject a receipt whose claimed size is not the size the
                        checkpoint signs, or whose root does not recompute to the signed root

The last function is the one that makes the earlier finding stop mattering. A receipt may still
claim any size it likes; a verifier that requires a checkpoint will refuse every claim except the
one size the log signed.

Not implemented, again: witness cosignatures over checkpoints, gossip between logs, persistence.
"""
import cbor2
import hashlib
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ts_issuer as ts
from ts_issuer import h, leaf_hash, node_hash, mth, largest_pow2_below, inclusion_path
from ts_issuer import sig_structure, cose_sign1, ALG_ED25519, VDS_RFC9162_SHA256, L_VDS, L_INCLUSION, L_VDP

L_CHECKPOINT = 5001   # private label for the checkpoint body inside the COSE payload


# ---------------------------------------------------------------- RFC 9162 2.1.4.2

def subproof(m, leaves, b):
    n = len(leaves)
    if m == n:
        # RFC 9162 2.1.4.1: empty when the first tree's root is already known (b), else the root
        return [] if b else [mth(leaves)]
    k = largest_pow2_below(n)
    if m <= k:
        return subproof(m, leaves[:k], b) + [mth(leaves[k:])]
    return subproof(m - k, leaves[k:], False) + [mth(leaves[:k])]


def consistency_proof(first_size, leaves):
    """Nodes for the proof, under the convention the verifier below assumes: when `first_size` is a
    power of two the root of the first tree is already known to the verifier and is not repeated."""
    if first_size <= 0 or first_size >= len(leaves):
        raise ValueError("consistency proof needs 0 < first_size < size")
    return subproof(first_size, leaves, True)


def verify_consistency(first_size, second_size, first_root, second_root, proof):
    """RFC 9162 2.1.4.2 verification, written out rather than trusted."""
    if first_size == second_size:
        return not proof and first_root == second_root
    if first_size == 0:
        return not proof
    if first_size > second_size or not proof:
        return False
    fn, sn = first_size - 1, second_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    if fn == 0:
        fr = sr = first_root
        i = 0
    else:
        fr = sr = proof[0]
        i = 1
    while i < len(proof):
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            fr = node_hash(proof[i], fr)
            sr = node_hash(proof[i], sr)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, proof[i])
        fn >>= 1
        sn >>= 1
        i += 1
    return sn == 0 and fr == first_root and sr == second_root


# ---------------------------------------------------------------- checkpoint

def checkpoint(service, timestamp):
    """Signed tree head. The size is inside the signed bytes, which is the whole point."""
    size = len(service.entries)
    root = mth(service.leaf_hashes)
    body = cbor2.dumps({L_CHECKPOINT: [size, root, timestamp]}, canonical=True)
    prot = {1: ALG_ED25519, 4: service.kid}
    return cose_sign1(prot, {}, body, service.key, service.kid), size, root


def read_checkpoint(blob, key_hex):
    """Return (size, root, timestamp) if the signature is by `key_hex`, else raise."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    tag = cbor2.loads(blob)
    if not hasattr(tag, "tag") or tag.tag != 18:
        raise ValueError("not a COSE_Sign1")
    prot_b, uhdr, payload, sig = tag.value
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex))
    pub.verify(sig, sig_structure(prot_b, payload))
    body = cbor2.loads(payload)
    size, root, when = body[L_CHECKPOINT]
    return size, bytes(root), when


# ---------------------------------------------------------------- receipt under a checkpoint

def check_receipt_against_checkpoint(statement, receipt, checkpoint_bytes, key_hex):
    """Verify inclusion *and* the size claim, with the size taken from the checkpoint.

    Returns (ok, code). The receipt's own tree_size is never used as evidence.
    """
    try:
        ck_size, ck_root, _ = read_checkpoint(checkpoint_bytes, key_hex)
    except Exception:
        return False, "checkpoint-signature-invalid"

    tag = cbor2.loads(receipt)
    prot_b, uhdr, root_payload, sig = tag.value
    if bytes(root_payload) != ck_root:
        return False, "checkpoint-root-mismatch"

    proof_b = uhdr.get(L_VDP, {}).get(L_INCLUSION)
    if proof_b is None:
        return False, "receipts-absent"
    inner = cbor2.loads(bytes(proof_b))
    while isinstance(inner, (bytes, bytearray)):
        inner = cbor2.loads(bytes(inner))
    size, index, path_b = inner
    path = [bytes(p) for p in cbor2.loads(bytes(path_b))]

    if size != ck_size:
        return False, "size-not-in-checkpoint"

    leaf = leaf_hash(statement)
    node = leaf
    fn, sn = index, size - 1
    for p in path:
        if sn == 0:
            return False, "proof-too-long"
        if fn & 1 or fn == sn:
            node = node_hash(p, node)
            while not (fn & 1) and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            node = node_hash(node, p)
        fn >>= 1
        sn >>= 1
    if node != ck_root:
        return False, "receipt-subject-mismatch"
    return True, "ok"


# ---------------------------------------------------------------- self test

def selftest(workdir="/tmp/ts_side_ckpt"):
    os.makedirs(workdir, exist_ok=True)
    lines, fails = [], 0

    iss = Ed25519PrivateKey.generate()
    svc = ts.TransparencyService()
    entries = []
    for i in range(5):
        stmt, _ = ts.make_statement(svc, iss, "aee-observer-1", "%064x" % (i + 1),
                                    {"predicate": {"n": i}})
        entries.append(stmt)
        svc.add(stmt)
    # receipts are taken at the final size, the way a log serves them from storage
    receipts = [svc.receipt_for(e, i) for i, e in enumerate(entries)]

    # two heads, taken at different times, as a log would
    svc4 = ts.TransparencyService.__new__(ts.TransparencyService)
    svc4.key, svc4.kid = svc.key, svc.kid
    svc4.entries = svc.entries[:4]
    svc4.leaf_hashes = svc.leaf_hashes[:4]
    ck4, size4, root4 = checkpoint(svc4, "2026-12-05T00:00:00Z")
    ck5, size5, root5 = checkpoint(svc, "2026-12-05T00:10:00Z")

    lines.append("checkpoint selftest — signed tree head + consistency + receipt binding")
    lines.append("")
    lines.append("== positive")
    for name, blob, want in (("checkpoint size 4", ck4, 4), ("checkpoint size 5", ck5, 5)):
        s, r, w = read_checkpoint(blob, svc.pub_hex())
        ok = s == want
        fails += 0 if ok else 1
        lines.append("  %-20s size=%d root=%s… %s" % (name, s, r.hex()[:16], "ok" if ok else "BAD"))

    proof = consistency_proof(4, svc.leaf_hashes)
    ok = verify_consistency(4, 5, root4, root5, proof)
    fails += 0 if ok else 1
    lines.append("  %-20s %d nodes, verify=%s" % ("consistency 4->5", len(proof), ok))

    # a non-power-of-two first size exercises the other branch of the proof algorithm
    root3 = mth(svc.leaf_hashes[:3])
    proof3 = consistency_proof(3, svc.leaf_hashes)
    ok3 = verify_consistency(3, 5, root3, root5, proof3)
    fails += 0 if ok3 else 1
    lines.append("  %-20s %d nodes, verify=%s" % ("consistency 3->5", len(proof3), ok3))

    ok, code = check_receipt_against_checkpoint(entries[0], receipts[0], ck5, svc.pub_hex())
    fails += 0 if (ok and code == "ok") else 1
    lines.append("  %-20s %s (%s)" % ("receipt leaf 0 @5", ok, code))

    lines.append("")
    lines.append("== negative: the inflation that passed before, and others")
    neg = []

    # the exact attack from TS_SIDE_20261204: relabel the size, keep everything else
    prot = {1: ALG_ED25519, 4: svc.kid, L_VDS: VDS_RFC9162_SHA256}
    inflated = ts.cose_sign1(prot, {L_VDP: {L_INCLUSION: cbor2.dumps(
        [6, 0, cbor2.dumps([p for p in inclusion_path(svc.leaf_hashes, 0)], canonical=True)],
        canonical=True)}}, mth(svc.leaf_hashes), svc.key, svc.kid)
    neg.append(("receipt relabelled size 6", entries[0], inflated, ck5, "size-not-in-checkpoint"))

    # correct-looking receipt, wrong checkpoint
    neg.append(("receipt vs older checkpoint", entries[0], receipts[0], ck4, "checkpoint-root-mismatch"))

    # checkpoint signed by a key the verifier does not trust
    other = Ed25519PrivateKey.generate()
    forged, _, _ = checkpoint(svc, "2026-12-05T00:10:00Z")
    # re-sign the same body with a foreign key: swap the signature
    tag = cbor2.loads(forged)
    p_b, u_h, pay, _sig = tag.value
    bad = cbor2.dumps(cbor2.CBORTag(18, [p_b, u_h, pay, other.sign(sig_structure(p_b, pay))]))
    neg.append(("checkpoint by foreign key", entries[0], receipts[0], bad, "checkpoint-signature-invalid"))

    # consistency proof with one node altered
    broken = list(proof)
    broken[-1] = bytes([broken[-1][0] ^ 1]) + broken[-1][1:]
    ok_bad = verify_consistency(4, 5, root4, root5, broken)
    fails += 0 if not ok_bad else 1
    neg.append(("consistency proof altered", None, None, None, None))

    for name, stmt, rec, ck, want in neg:
        if stmt is None:
            lines.append("  %-30s %-8s %s" % (name, "refused" if not ok_bad else "accepted",
                                              "ok" if not ok_bad else "UNEXPECTED"))
            continue
        ok2, code = check_receipt_against_checkpoint(stmt, rec, ck, svc.pub_hex())
        good = (not ok2) and code == want
        fails += 0 if good else 1
        lines.append("  %-30s %-8s %-32s %s" % (name, code, "ok" if good else "UNEXPECTED", ""))

    lines.append("")
    lines.append("== what this does and does not settle")
    lines.append("  An RFC 9942-only reader still cannot tell an inflated size: the checkpoint is not")
    lines.append("  inside the receipt, it is a separate object. What this shows is that the profile")
    lines.append("  can close the hole with two standard pieces it does not currently carry — a")
    lines.append("  signed head (RFC 9162 4.10) and a consistency proof (2.1.4.2) — and that once a")
    lines.append("  verifier requires a head, the relabelled receipt is refused by name.")
    lines.append("")
    lines.append("RESULT fails=%d" % fails)
    return "\n".join(lines), fails


if __name__ == "__main__":
    wd = sys.argv[1] if len(sys.argv) > 1 else "/tmp/ts_side_ckpt"
    text, f = selftest(wd)
    print(text)
    sys.exit(0 if f == 0 else 1)
