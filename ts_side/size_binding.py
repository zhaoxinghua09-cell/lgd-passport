"""The tree size in a receipt is not authenticated, and it is worse than we first reported.

On 2026-12-04 we reported this against a one-leaf log: size 1 relabelled as 2 still verified, because the
inclusion path was empty and nothing contradicted the claim. We assumed the hole was the empty path, i.e.
an edge case.

It is not an edge case. It is the verification loop.

RFC 9162 2.1.3.2 recomputes a root by walking the path and halving (fn, sn) until the path runs out. It
never asks whether the claimed size was consumed. So a proof of length log2(n) also "verifies" against
size n+1, n+2, and anything the loop never reaches — and when n is a power of two, it verifies for every
index, because the perfect tree's own path already accounts for every bit the loop will touch.

This file measures it, then shows the one-line fix that closes it: a verifier must also require that the
recomputation ends where the tree ended, not where the path did.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ts_issuer as ts
import policy as pol


def verify_strict(leaf, index, size, path, root):
    """RFC 9162 2.1.3.2, plus the check the text leaves implicit: the path must span the claimed size."""
    if index >= size or size < 1:
        return False
    fn, sn = index, size - 1
    r = leaf
    for p in path:
        if fn == sn or fn % 2 == 1:
            r = ts.node_hash(p, r)
            while fn % 2 == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = ts.node_hash(r, p)
        fn >>= 1
        sn >>= 1
    # the hole: without this line a proof of the wrong depth still lands on the right root
    return r == root and fn == 0 and sn == 0


class Tree:
    def __init__(self, n):
        self.n = n
        self.leaves = [ts.leaf_hash(b"leaf-%04d" % i) for i in range(n)]
        self.cache = {}

    def node(self, lo, hi):
        key = (lo, hi)
        if key in self.cache:
            return self.cache[key]
        if hi - lo == 1:
            v = self.leaves[lo]
        else:
            k = ts.largest_pow2_below(hi - lo)
            v = ts.node_hash(self.node(lo, lo + k), self.node(lo + k, hi))
        self.cache[key] = v
        return v

    def root(self):
        return self.node(0, self.n)

    def path(self, i):
        out, lo, hi = [], 0, self.n
        while hi - lo > 1:
            k = ts.largest_pow2_below(hi - lo)
            if i < lo + k:
                out.append(self.node(lo + k, hi))
                hi = lo + k
            else:
                out.append(self.node(lo, lo + k))
                lo = lo + k
        return list(reversed(out))


def main():
    print("TREE SIZE IN A RECEIPT — is it authenticated by the inclusion proof?")
    print("")
    print("  claimed size = real size + 1, honest proof, same root")
    print("  %-8s %-10s %-22s %-22s" % ("real n", "indices", "RFC 9162 verifier", "strict verifier"))
    rows = []
    for n in (2, 4, 8, 16, 64, 1024, 65536):
        t = Tree(n)
        root = t.root()
        idxs = sorted({0, 1, n // 2, n - 1})
        loose = sum(1 for i in idxs if pol._verify_inclusion(t.leaves[i], i, n + 1, t.path(i), root))
        strict = sum(1 for i in idxs if verify_strict(t.leaves[i], i, n + 1, t.path(i), root))
        rows.append((n, len(idxs), loose, strict))
        print("  %-8d %-10s %-22s %-22s" % (n, "%d tested" % len(idxs),
                                             "%d/%d accepted" % (loose, len(idxs)),
                                             "%d/%d accepted" % (strict, len(idxs))))

    print("")
    print("  and the same at non-power-of-two sizes, where the lie is only partly caught")
    for n in (5, 9, 17, 33, 1000):
        t = Tree(n)
        root = t.root()
        idxs = list(range(n))
        loose = [i for i in idxs if pol._verify_inclusion(t.leaves[i], i, n + 1, t.path(i), root)]
        print("  n=%-6d size n+1 accepted for %d/%d indices%s"
              % (n, len(loose), n, "" if len(loose) < n else "  <- every index"))

    print("")
    print("  the honest receipts are unaffected: at the real size every index verifies both ways")
    ok = 0
    t = Tree(9)
    for i in range(9):
        ok += pol._verify_inclusion(t.leaves[i], i, 9, t.path(i), t.root()) and \
              verify_strict(t.leaves[i], i, 9, t.path(i), t.root())
    print("  n=9, true size: %d/9 pass under both verifiers" % ok)

    fails = 0
    fails += 0 if all(r[2] == r[1] and r[3] == 0 for r in rows) else 1
    fails += 0 if ok == 9 else 1
    print("")
    print("")
    print("  Read the first column pair together: at every power of two, the specified verifier accepts")
    print("  the wrong size for every index tested, and the strict verifier accepts none. The difference")
    print("  between them is one condition — that the recomputation ends where the tree ends.")
    print("")
    print("  Why it matters for receipts: the size is in the unprotected header (RFC 9942 4.3), so it was")
    print("  never signed; the inclusion proof was supposed to be what binds it, and it does not. A receipt")
    print("  can therefore be presented as evidence of a log twice its size. Freshness and append-only")
    print("  claims need the checkpoint, not the receipt — which is what we said on 12-04, now with the")
    print("  measurement instead of the anecdote.")
    print("SIZE RESULT fails=%d" % fails)
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
