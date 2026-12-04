"""Hand a real witness implementation two checkpoints and the proof between them.

Writes, nothing more:
  note5.txt / note9.txt  — our signed checkpoints at size 5 and 9
  our_vkey.txt           — the log's verifier key
  proof5to9.json         — the consistency proof from 5 to 9
  roots.json             — the two roots, so later steps can check nothing drifted

Whether any of it is accepted is decided by github.com/transparency-dev/witness.
"""
import base64
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ts_issuer as ts
import witness as W
import checkpoint as CK

OUT = os.environ.get("NOTE_OUT", "/tmp/witwork")


def main():
    os.makedirs(OUT, exist_ok=True)
    svc = ts.TransparencyService()
    for i in range(9):
        stmt, _ = ts.make_statement(svc, svc.key, "aee-observer-1", "%064x" % (i + 1), {"n": i})
        svc.add(stmt)
    origin = b"aee.example/log"

    def note_at(n):
        # sign the same tree the service holds, truncated to n leaves
        leaves = svc.leaf_hashes[:n]
        root = ts.mth(leaves)
        body = "%s\n%d\n%s\n" % (origin.decode(), n, base64.b64encode(root).decode())
        sig_line = W.sign_note_body(body, svc.key, origin)
        sig_line = sig_line.decode() if isinstance(sig_line, bytes) else sig_line
        return body + "\n" + sig_line + "\n", root

    n5, r5 = note_at(5)
    n9, r9 = note_at(9)
    open(os.path.join(OUT, "note5.txt"), "w").write(n5)
    open(os.path.join(OUT, "note9.txt"), "w").write(n9)

    pub = bytes.fromhex(svc.pub_hex())
    kid = W.key_id(origin, b"\x01", pub)
    vkey = "%s+%s+%s" % (origin.decode(), kid.hex(), base64.b64encode(b"\x01" + pub).decode())
    open(os.path.join(OUT, "our_vkey.txt"), "w").write(vkey + "\n")

    proof = CK.consistency_proof(5, svc.leaf_hashes[:9])
    json.dump({"size1": 5, "size2": 9, "proof": [base64.b64encode(p).decode() for p in proof]},
              open(os.path.join(OUT, "proof5to9.json"), "w"), indent=1)
    json.dump({"root5": base64.b64encode(r5).decode(), "root9": base64.b64encode(r9).decode()},
              open(os.path.join(OUT, "roots.json"), "w"), indent=1)

    # a checkpoint at size 9 that claims a different tree: the witness must refuse it
    bad_root = bytearray(r9)
    bad_root[0] ^= 0x01
    bad_body = "%s\n9\n%s\n" % (origin.decode(), base64.b64encode(bytes(bad_root)).decode())
    bad_line = W.sign_note_body(bad_body, svc.key, origin)
    bad_line = bad_line.decode() if isinstance(bad_line, bytes) else bad_line
    open(os.path.join(OUT, "note9_other_tree.txt"), "w").write(bad_body + "\n" + bad_line + "\n")

    print(json.dumps({"vkey": vkey, "nodes_in_proof": len(proof)}))


if __name__ == "__main__":
    main()
