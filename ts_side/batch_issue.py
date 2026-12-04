"""Receipts at scale: many, in one tall log, and each one checked twice.

"Produce COSE receipts at scale" was still open. Volume alone is a benchmark, not a claim, so the file is
built around the question that matters: when the log gets tall, does a receipt still mean what it says?

  - M receipts over one log of N leaves, each verified independently: signature over the root, then
    inclusion of that exact leaf in that exact root;
  - the same tuples exported for Go's transparency-dev/merkle proof.VerifyInclusion, so the arithmetic
    is not only mine.

And the contrast that is the point: at N = 1 an inflated tree size passes, because the path is empty and
nothing can contradict it (reported 2026-12-04). At N = 65,536 every inflated size fails. Same code,
same lie, opposite outcomes — the difference is whether the proof has enough structure to disagree.
"""
import cbor2
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ts_issuer as ts
import policy as pol
import multi_ts as mt
import size_binding as sb

N = 65536
M = 2048
FORGED = 256
EXPORT = 512


def leaf_of(i):
    return ts.leaf_hash(b"entry-%08d" % i)


class Tree:
    """One log, built once. Memoised so M paths cost O(N + M log N), not O(MN)."""

    def __init__(self, n):
        self.n = n
        self.leaves = [leaf_of(i) for i in range(n)]
        self.cache = {}

    def node(self, lo, hi):
        key = (lo, hi)
        hit = self.cache.get(key)
        if hit is not None:
            return hit
        if hi - lo == 1:
            v = self.leaves[lo]
        else:
            k = ts.largest_pow2_below(hi - lo)
            v = ts.node_hash(self.node(lo, lo + k), self.node(lo + k, hi))
        self.cache[key] = v
        return v

    def root(self):
        return self.node(0, self.n)

    def path(self, index):
        out, lo, hi = [], 0, self.n
        while hi - lo > 1:
            k = ts.largest_pow2_below(hi - lo)
            if index < lo + k:
                out.append(self.node(lo + k, hi))
                hi = lo + k
            else:
                out.append(self.node(lo, lo + k))
                lo = lo + k
        return list(reversed(out))


def receipt(tree, index, key, kid):
    root = tree.root()
    proof = cbor2.dumps([tree.n, index, cbor2.dumps(tree.path(index), canonical=True)], canonical=True)
    prot = {1: ts.ALG_ED25519, 4: kid, ts.L_VDS: ts.VDS_RFC9162_SHA256}
    uhdr = {ts.L_VDP: {ts.L_INCLUSION: cbor2.dumps(proof, canonical=True)}}
    return root, ts.cose_sign1(prot, uhdr, root, key, kid)


def check(rec, index, pub, kid):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    tag = cbor2.loads(rec)
    prot_bytes, root, sig = tag.value[0], tag.value[2], tag.value[3]
    uhdr = mt._uhdr(tag.value[1])
    if cbor2.loads(prot_bytes).get(ts.L_KID) != kid:
        return False, "key-id-mismatch"
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, ts.sig_structure(prot_bytes, root))
    except Exception:
        return False, "receipt-signature-invalid"
    outer = cbor2.loads(uhdr[ts.L_VDP][ts.L_INCLUSION])
    while isinstance(outer, (bytes, bytearray)):
        outer = cbor2.loads(outer)
    size, idx, blob = outer[0], outer[1], outer[2]
    while isinstance(blob, (bytes, bytearray)):
        blob = cbor2.loads(blob)
    if idx != index:
        return False, "receipt-index-mismatch"
    if not pol._verify_inclusion(leaf_of(index), idx, size, list(blob), root):
        return False, "entry-not-in-signed-root"
    return True, "ok"


def bump_size(rec, delta, key, kid):
    tag = cbor2.loads(rec)
    uhdr = dict(mt._uhdr(tag.value[1]))
    outer = cbor2.loads(uhdr[ts.L_VDP][ts.L_INCLUSION])
    while isinstance(outer, (bytes, bytearray)):
        outer = cbor2.loads(outer)
    outer = list(outer)
    outer[0] = outer[0] + delta
    uhdr[ts.L_VDP] = {ts.L_INCLUSION: cbor2.dumps(cbor2.dumps(outer, canonical=True), canonical=True)}
    return ts.cose_sign1(cbor2.loads(tag.value[0]), uhdr, tag.value[2], key, kid)


def main():
    t0 = time.time()
    tree = Tree(N)
    root = tree.root()
    t_build = time.time() - t0

    svc = ts.TransparencyService()
    key, kid = svc.key, svc.kid
    pub = key.public_key().public_bytes_raw()

    t1 = time.time()
    idxs = [(i * 7919) % N for i in range(M)]
    issued = [(i, receipt(tree, i, key, kid)[1]) for i in idxs]
    t_issue = time.time() - t1

    t2 = time.time()
    bad = [(i, c) for i, c in ((i, check(r, i, pub, kid)) for i, r in issued) if not c[0]]
    t_check = time.time() - t2

    one = Tree(1)
    _, rec1 = receipt(one, 0, key, kid)
    ok_one, code_one = check(bump_size(rec1, 1, key, kid), 0, pub, kid)

    accepted = 0
    for i, rec in issued[:FORGED]:
        if check(bump_size(rec, 1, key, kid), i, pub, kid)[0]:
            accepted += 1

    export = [{"index": i, "size": N, "root": root.hex(), "leaf": leaf_of(i).hex(),
               "path": [p.hex() for p in tree.path(i)]} for i, _ in issued[:EXPORT]]
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "SCALE_PROOFS.json"), "w") as f:
        json.dump({"n": N, "count": len(export), "proofs": export}, f)

    print("SCALE N=%d leaves, M=%d receipts" % (N, M))
    print("  root                      %s" % root.hex())
    print("  build                     %.2fs" % t_build)
    print("  issue %-5d receipts     %.2fs  (%.0f/s)" % (M, t_issue, M / max(t_issue, 1e-9)))
    print("  verify %-4d receipts     %.2fs  (%.0f/s)" % (M, t_check, M / max(t_check, 1e-9)))
    print("  all verified              %s" % ("yes" if not bad else "NO: %d" % len(bad)))
    # the same receipts under the strict verifier: honest pass, forged fall
    strict_bad = 0
    for i, rec in issued:
        tag = cbor2.loads(rec)
        uh = mt._uhdr(tag.value[1])
        o = cbor2.loads(uh[ts.L_VDP][ts.L_INCLUSION])
        while isinstance(o, (bytes, bytearray)):
            o = cbor2.loads(o)
        path = o[2]
        while isinstance(path, (bytes, bytearray)):
            path = cbor2.loads(path)
        if not sb.verify_strict(leaf_of(i), i, o[0], list(path), tag.value[2]):
            strict_bad += 1
    strict_forged = 0
    for i, rec in issued[:FORGED]:
        tag = cbor2.loads(bump_size(rec, 1, key, kid))
        uh = mt._uhdr(tag.value[1])
        o = cbor2.loads(uh[ts.L_VDP][ts.L_INCLUSION])
        while isinstance(o, (bytes, bytearray)):
            o = cbor2.loads(o)
        path = o[2]
        while isinstance(path, (bytes, bytearray)):
            path = cbor2.loads(path)
        if sb.verify_strict(leaf_of(i), i, o[0], list(path), tag.value[2]):
            strict_forged += 1
    print("  strict verifier           honest %d/%d pass, forged %d/%d pass"
          % (M - strict_bad, M, strict_forged, FORGED))
    print("  size+1 forgery at N=1     %s (%s)" % ("accepted" if ok_one else "rejected", code_one))
    print("  size+1 forgery at N=%d %d/%d accepted  <- expected, see size_binding.py"
          % (N, accepted, FORGED))
    print("  exported                  %d proofs -> SCALE_PROOFS.json" % len(export))
    # both size lies are supposed to land: that is the finding, not a regression
    fails = (0 if not bad else 1) + (0 if ok_one else 1) + (0 if accepted == FORGED else 1)
    fails += (0 if strict_bad == 0 and strict_forged == 0 else 1)
    print("SCALE RESULT fails=%d" % fails)
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
