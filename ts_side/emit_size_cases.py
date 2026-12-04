"""Emit cases for the Go verifier: honest proofs, once at the true size and once at true+1."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ts_issuer as ts
import size_binding as sb

CASES = []


def emit(n, indices):
    t = sb.Tree(n)
    root = t.root()
    for i in indices:
        if i >= n:
            continue
        leaf = t.leaves[i]
        path = t.path(i)
        for claim in (n, n + 1):
            CASES.append({"n": n, "index": i, "claim": claim, "root": root.hex(),
                          "leaf": leaf.hex(), "path": [p.hex() for p in path]})


def main():
    emit(2, [0, 1])
    emit(4, [0, 1, 2, 3])
    emit(8, [0, 3, 7])
    emit(16, [0, 5, 15])
    emit(64, [0, 31, 63])
    emit(1024, [0, 511, 1023])
    emit(5, [0, 4])
    emit(9, [0, 8])
    emit(1000, [0, 499, 999])
    out = os.environ.get("NOTE_OUT", os.path.join(os.path.dirname(os.path.abspath(__file__)), "work"))
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "cases.json"), "w") as f:
        json.dump(CASES, f)
    print("emitted %d cases -> %s" % (len(CASES), os.path.join(out, "cases.json")))


if __name__ == "__main__":
    main()
