"""Hand our checkpoint and every consistency proof to the C2SP ecosystem's own code.

Three things leave this process, and none of them are judged here:
  our_note.txt    — the signed checkpoint
  our_vkey.txt    — the verifier key
  consistency.json— every (size1, size2, proof, root1, root2) for 2 <= size2 <= 9

The verdicts come back from github.com/transparency-dev/formats/log (the checkpoint parser the C2SP
authors ship) and github.com/transparency-dev/merkle (RFC 6962 proofs). This file only writes.
"""
import base64
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ts_issuer as ts
import witness as W
import checkpoint as CK
import ts_issuer as tsmod

OUT = os.environ.get("NOTE_OUT", "/tmp/notedemo")


def main():
    os.makedirs(OUT, exist_ok=True)
    svc = ts.TransparencyService()
    for i in range(9):
        stmt, _ = ts.make_statement(svc, svc.key, "aee-observer-1", "%064x" % (i + 1), {"n": i})
        svc.add(stmt)
    origin = b"aee.example/log"
    note, size, _ = W.make_note(origin, svc)
    open(os.path.join(OUT, "our_note.txt"), "w").write(note + "\n")

    pub = bytes.fromhex(svc.pub_hex())
    kid = W.key_id(origin, b"\x01", pub)
    vkey = "%s+%s+%s" % (origin.decode(), kid.hex(), base64.b64encode(b"\x01" + pub).decode())
    open(os.path.join(OUT, "our_vkey.txt"), "w").write(vkey + "\n")

    rows = []
    for n in range(2, 10):
        root_n = tsmod.mth(svc.leaf_hashes[:n])
        for first in range(1, n):
            proof = CK.consistency_proof(first, svc.leaf_hashes[:n])
            rows.append({"size1": first, "size2": n,
                         "proof": [base64.b64encode(p).decode() for p in proof],
                         "root1": base64.b64encode(tsmod.mth(svc.leaf_hashes[:first])).decode(),
                         "root2": base64.b64encode(root_n).decode()})
    json.dump({"origin": origin.decode(), "size": size, "rows": rows},
              open(os.path.join(OUT, "consistency.json"), "w"), indent=1)
    print(json.dumps({"size": size, "pairs": len(rows), "vkey": vkey}))


if __name__ == "__main__":
    main()
