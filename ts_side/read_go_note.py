"""The other direction: a note that Go signed, read by our parser, rule by rule.

x/mod/sumdb/note signed the body of our checkpoint with a key it generated (go_note.txt, go_vkey.txt).
Nothing about that note was produced by us. So this asks the only question that matters after the
previous step: does our reader accept a stranger's lines for the reasons the spec gives, and refuse
them when they are wrong?
"""
import sys
import os
import base64

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2sp_spec as C

D = os.environ.get("NOTE_OUT", "/tmp/notedemo")


def main():
    note = open(os.path.join(D, "go_note.txt")).read()
    vkey = open(os.path.join(D, "go_vkey.txt")).read().strip()
    # Go's key string is name + "+" + 4 hex digits + "+" + base64(0x01||pub), and base64 itself may
    # contain "+", so the split has to stop after the third field rather than at every plus.
    name, hash8, key_b64 = vkey.split("+", 2)
    raw = base64.b64decode(key_b64)
    assert raw[0] == 1, "expected an Ed25519 key"
    pub_hex = raw[1:].hex()

    fails = 0
    out = []

    def say(ok, what, detail):
        nonlocal fails
        fails += 0 if ok else 1
        out.append("  %-50s %-22s %s" % (what, detail, "ok" if ok else "UNEXPECTED"))

    doc = C.parse_checkpoint(note)
    say(doc["size"] == 7 and len(doc["root"]) == 32, "Go's note parses under our rules", "size=%d" % doc["size"])
    say(doc["sigs"][0]["name"] == name, "the signing name is the one in the vkey", name)

    good, code = C.check_signature(doc, 0, pub_hex, b"\x01")
    say(good, "our reader verifies Go's signature", code)

    # our key id must equal the hash Go put in its own key string
    kid = doc["sigs"][0]["kid"].hex()
    say(kid == hash8, "our key id equals Go's key hash", kid)

    # and it must break when the text it covers changes
    bad = dict(doc)
    bad["size"] = 8
    good2, code2 = C.check_signature(bad, 0, pub_hex, b"\x01")
    say(not good2 and code2 == "signature-invalid", "size edited to 8", code2)

    # a stranger's key must not verify it
    other = "0" * 64
    good3, code3 = C.check_signature(doc, 0, other, b"\x01")
    say(not good3 and code3 == "key-id-mismatch", "a different key", code3)

    print("our reader against a note signed by golang.org/x/mod/sumdb/note")
    print("\n".join(out))
    print("\nROUNDTRIP RESULT fails=%d" % fails)
    return fails


if __name__ == "__main__":
    sys.exit(0 if main() == 0 else 1)
