"""Produce a checkpoint and a vkey, for a Go implementation to judge.

Nothing here decides whether the note is good. It only writes out what we sign, and the matching
verifier key in the format golang.org/x/mod/sumdb/note expects, so that a second implementation can
say yes or no on its own terms.
"""
import base64
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ts_issuer as ts
import witness as W

OUT = os.environ.get("NOTE_OUT", "/tmp/notedemo")


def main():
    os.makedirs(OUT, exist_ok=True)
    svc = ts.TransparencyService()
    for i in range(7):
        stmt, _ = ts.make_statement(svc, svc.key, "aee-observer-1", "%064x" % (i + 1), {"n": i})
        svc.add(stmt)
    origin = b"aee.example/log"
    note, size, root = W.make_note(origin, svc)

    pub = bytes.fromhex(svc.pub_hex())
    kid = W.key_id(origin, b"\x01", pub)
    vkey = "%s+%s+%s" % (origin.decode(), kid.hex(), base64.b64encode(b"\x01" + pub).decode())

    open(os.path.join(OUT, "our_note.txt"), "w").write(note + "\n")
    open(os.path.join(OUT, "our_vkey.txt"), "w").write(vkey + "\n")
    open(os.path.join(OUT, "body.txt"), "w").write(note.split("\n\n")[0] + "\n")

    # a copy with one byte of the root changed: the same verifier key must reject it
    tampered = note.replace(base64.b64encode(root).decode()[:8],
                            ("A" if base64.b64encode(root).decode()[0] != "A" else "B")
                            + base64.b64encode(root).decode()[1:8], 1)
    open(os.path.join(OUT, "our_note_tampered.txt"), "w").write(tampered + "\n")

    print(json.dumps({"size": size, "root": root.hex(), "kid": kid.hex(), "vkey": vkey}, indent=1))


if __name__ == "__main__":
    main()
