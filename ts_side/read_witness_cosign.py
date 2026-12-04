"""Read a cosignature the ecosystem's witness daemon produced, with our own parser.

The daemon co-signed our checkpoint using github.com/transparency-dev/witness. Our reader was written
from c2sp.org/tlog-cosignature v1.1.0, which defines a checkpoint cosignature as an Ed25519 key (type
0x04) plus an eight-byte timestamp. What the daemon actually emitted decides which of the two is behind.
"""
import base64
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2sp_spec as C

D = os.environ.get("NOTE_OUT", "/tmp/witwork")


def main():
    note = open(os.path.join(D, "cosigned9.txt")).read()
    vkey = open(os.path.join(D, "witness_vkey.txt")).read().strip()
    name, hash8, key_b64 = vkey.split("+", 2)
    raw = base64.b64decode(key_b64)
    assert raw[0] == 1, "expected an Ed25519 key"
    pub_hex = raw[1:].hex()

    fails = 0
    out = []

    def say(ok, what, detail):
        nonlocal fails
        fails += 0 if ok else 1
        out.append("  %-58s %-26s %s" % (what, detail, "ok" if ok else "UNEXPECTED"))

    doc = C.parse_checkpoint(note)
    say(doc["size"] == 9 and len(doc["sigs"]) == 2, "both lines parse (log, then witness)", "size=9 sigs=2")

    i = [k for k, s in enumerate(doc["sigs"]) if s["name"] == name][0]
    payload = doc["sigs"][i]["sig"]

    say(len(payload) == 64, "payload carries no timestamp", "%d bytes, not 72" % len(payload))

    good4, code4 = C.check_signature(doc, i, pub_hex, b"\x04")
    say(not good4 and code4 == "key-id-mismatch",
        "as a C2SP v1 checkpoint cosignature (0x04)", code4)

    good1, code1 = C.check_signature(doc, i, pub_hex, b"\x01")
    say(good1, "as a classic note signature (0x01)", code1)

    say(C.W.key_id(name.encode(), b"\x01", bytes.fromhex(pub_hex)).hex() == hash8,
        "key id is the 0x01 hash, not the 0x04 hash", hash8)

    bad = dict(doc)
    bad["size"] = 10
    good2, code2 = C.check_signature(bad, i, pub_hex, b"\x01")
    say(not good2 and code2 == "signature-invalid", "size edited to 10", code2)

    print("our reader against a cosignature from github.com/transparency-dev/witness")
    print("\n".join(out))
    print("\nFINDING the daemon emits note signatures (0x01, no timestamp), not tlog-cosignature/v1")
    print("WITNESSREAD RESULT fails=%d" % fails)
    return fails


if __name__ == "__main__":
    sys.exit(0 if main() == 0 else 1)
