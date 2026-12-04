#!/usr/bin/env python3
"""Read the five Signed Statements of one-chain/registration, from RFC 9052 / 9162 text only.

Independent of the repository's own scripts: no import of their code, no reuse of their
build.py or harness. Inputs are the five .cose files, the issuer public key, and the four
payload files under out/positive/.

Checks, per file:
  1. file SHA-256 against the value stated in registration/README.md
  2. CBOR tag 18, structure [protected, unprotected, payload, signature]
  3. unprotected header is an empty map
  4. protected header: alg -19, content-type, kid byte string, CWT claims {1: iss, 2: sub}
  5. payload attached, and byte-identical to the matching out/positive file (where one exists)
  6. Sig_structure per RFC 9052 s4.4 -> SHA-256, against the value stated in the README
  7. Ed25519 signature verifies over Sig_structure under issuer-ed25519.pub.pem
  8. entry id = SHA-256(0x00 || file bytes), against the value stated in the README (which is
     the leaf construction ts.isoluce.net uses; a different service would differ)
  9. decode -> re-encode of the protected header is byte-stable

Prints one row per file and a summary. Exit 1 if any check fails.
"""
import hashlib
import json
import os
import sys

import cbor2
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.exceptions import InvalidSignature
from collections.abc import Mapping

REG = os.path.dirname(os.path.abspath(__file__))
HERE = REG
POS = os.path.join(os.path.dirname(REG), "out_positive")

CLAIMS = {
    "action-binding-attachment-a1.signed-statement.cose":  ("action-binding-attachment-a1.json", "67e8c6a5163b866b02413e12f084477b4edb186a73775ccf6c642669c4857323",
                                                            "a8e680512533f5a91c8f10b058f999dc09ff84dff83b144312039a43f4a19f7d", "03cabe49ce79f40b50e4b0744469dede7fc19123c998474f2fc1d7419634fda8"),
    "action-binding-attachment-a2.signed-statement.cose":  ("action-binding-attachment-a2.json", "8d55eb43663529ec45cc9d1a8409bf9d30373032e019c52aa379c1373b3d1cb9",
                                                            "fe538388eb1573598d54bdd5020da6fc3fd77084ecd246732c0d14cdc3cb75db", "f5b4486b9ad95bd74cc68e6cb58df3955d8b024cfd584efb0703b78bf5f36aad"),
    "verdict-record.signed-statement.cose":                ("verdict-record.json", "0f4686fdc4bcaa44b05bc4b88f8c0f6f90522c44d2ccb051689fd50fbe3d2e32",
                                                            "49a7159ecb07be9b014cf16bad1bdcdd7b346190432fecba4dc7765b2566ee28", "52bf19f55d61278e5baff38d487878c31e93da07f222c3f9e2ecada6fcf68880"),
    "dispute-packet.signed-statement.cose":                ("dispute-packet.json", "73c98d14e0d05d7d3d9672582d3fb6dac5d8ea7525556806820ed646c97e25d3",
                                                            "1a5c49194a428800b8756a7213b0b3f509912e04b4a1a2a3d3fba02cac33a601", "13bbf54e2c1d93bb25a1efb2ef6f52b3f13b4cb3f648dda42fe413b6fc9f286e"),
    "dispute-packet.2026-11-08.signed-statement.cose":     (None, "d328894f075a7241380ae18e44fb84f046c047b0def4d4836f22e3645886a3ea",
                                                            "bdab4fe03813d92ae822d4c21c6caf0ca9f60d4ab5cd05dc8dc1000ddb6badfe", "5f0fac2384f13bc571f60254ca7e21c74f1ef6c763b04e465cb07c23154da57f"),
}

ALG_EDDSA_FULLY_SPECIFIED = -19
OK, BAD = "ok", "FAIL"


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def sig_structure(protected, payload):
    return cbor2.dumps(["Signature1", protected, b"", payload])


def read_one(fname, pubkey, pos_dir):
    row = {"file": fname, "checks": {}, "notes": []}
    c = row["checks"]
    path = os.path.join(HERE, fname)
    if not os.path.exists(path):
        row["checks"]["file"] = "missing"
        return row
    raw = open(path, "rb").read()

    exp_payload_name, exp_file_sha, exp_sigstructure, exp_entry = CLAIMS[fname]

    c["file_sha256"] = OK if sha256(raw) == exp_file_sha else BAD
    if c["file_sha256"] == BAD:
        row["notes"].append("file sha %s != stated %s" % (sha256(raw)[:16], exp_file_sha[:16]))

    # tag 18: the outermost data item must be tag(18)
    try:
        outer = cbor2.loads(raw)
    except Exception as e:  # noqa: BLE001
        c["cbor"] = BAD
        row["notes"].append("cbor: %r" % (e,))
        return row
    c["cbor"] = OK

    # cbor2 drops the tag by default; re-read the tag byte from the head
    # cbor2 returns a CBORTag wrapper for tag 18; the tag is checked from the head byte below
    outer_value = outer.value if isinstance(outer, cbor2.CBORTag) else outer
    c["tag_object"] = OK if isinstance(outer, cbor2.CBORTag) and outer.tag == 18 else "not-a-tagged-item"
    outer = outer_value

    head = raw[:1]
    c["tag18"] = OK if head == b"\xd2" else BAD
    if c["tag18"] == BAD:
        row["notes"].append("outer head byte %s is not tag(18)" % head.hex())

    if not (isinstance(outer, (list, tuple)) and len(outer) == 4):
        c["structure"] = BAD
        row["notes"].append("not a 4-element array")
        return row
    c["structure"] = OK

    protected_b, unprotected, payload, signature = outer
    c["unprotected_empty"] = OK if (isinstance(unprotected, Mapping) and len(unprotected) == 0) else BAD
    if c["unprotected_empty"] == BAD:
        row["notes"].append("unprotected header not empty: %r" % (dict(unprotected) if isinstance(unprotected, Mapping) else unprotected,))

    ph = cbor2.loads(protected_b)
    c["protected_is_map"] = OK if isinstance(ph, Mapping) else BAD
    c["alg_minus19"] = OK if ph.get(1) == ALG_EDDSA_FULLY_SPECIFIED else BAD
    if c["alg_minus19"] == BAD:
        row["notes"].append("alg=%r" % (ph.get(1),))
    c["content_type"] = OK if ph.get(3) == "application/json" else BAD
    kid = ph.get(4)
    c["kid_bytes"] = OK if isinstance(kid, bytes) and kid == b"isoluce-case18-issuer-1" else BAD
    claims = ph.get(15)
    if isinstance(claims, Mapping):
        c["claims_iss_sub"] = OK if (claims.get(1) == "https://isoluce.net" and isinstance(claims.get(2), str)
                                     and claims.get(2).startswith("urn:isoluce:dps:case-18:")) else BAD
        row["sub"] = claims.get(2)
    else:
        c["claims_iss_sub"] = BAD
        row["notes"].append("label 15 is not a map")

    c["reencode_stable"] = OK if cbor2.dumps(ph) == protected_b else BAD
    if c["reencode_stable"] == BAD:
        row["notes"].append("protected header re-encodes to different bytes (indefinite length or key order)")

    # payload: attached and byte-identical to out/positive where one is expected
    if exp_payload_name:
        ppath = os.path.join(pos_dir, exp_payload_name)
        if os.path.exists(ppath):
            same = open(ppath, "rb").read() == payload
            c["payload_matches_positive"] = OK if same else BAD
            if not same:
                row["notes"].append("payload differs from out/positive/%s" % exp_payload_name)
        else:
            c["payload_matches_positive"] = "no-local-copy"
    else:
        c["payload_matches_positive"] = "n/a (archived 8 Nov packet)"
        if os.path.exists(os.path.join(pos_dir, "dispute-packet.json")):
            differs = open(os.path.join(pos_dir, "dispute-packet.json"), "rb").read() != payload
            c["payload_differs_from_current_as_documented"] = OK if differs else BAD

    ss = sig_structure(protected_b, payload)
    got_ss = sha256(ss)
    c["sig_structure_sha256"] = OK if got_ss == exp_sigstructure else BAD
    if c["sig_structure_sha256"] == BAD:
        row["notes"].append("sig_structure sha %s != stated %s" % (got_ss[:16], exp_sigstructure[:16]))
    row["sig_structure_sha256"] = got_ss

    try:
        pubkey.verify(signature, ss)
        c["signature_ed25519"] = OK
    except InvalidSignature:
        c["signature_ed25519"] = BAD
        row["notes"].append("Ed25519 signature does not verify over Sig_structure")

    entry = sha256(b"\x00" + raw)
    c["entry_id_sha256_0x00"] = OK if entry == exp_entry else BAD
    if c["entry_id_sha256_0x00"] == BAD:
        row["notes"].append("entry %s != stated %s" % (entry[:16], exp_entry[:16]))
    row["entry_id"] = entry

    return row


def main():
    pos_dir = sys.argv[1] if len(sys.argv) > 1 else POS
    pem = open(os.path.join(HERE, "issuer-ed25519.pub.pem"), "rb").read()
    pub = load_pem_public_key(pem)
    raw_pub = pub.public_bytes(
        encoding=__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.Raw,
        format=__import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).PublicFormat.Raw).hex()
    print("issuer key raw: %s" % raw_pub)
    print("stated raw    : bfe07446773cb19de0699bc782ed8e3df489ea9e006dfeffbc11da3b12544771")
    print("key matches   :", raw_pub == "bfe07446773cb19de0699bc782ed8e3df489ea9e006dfeffbc11da3b12544771")
    print()

    rows = []
    for fname in CLAIMS:
        rows.append(read_one(fname, pub, pos_dir))

    keys = ["file_sha256", "cbor", "tag18", "structure", "unprotected_empty", "protected_is_map",
            "alg_minus19", "content_type", "kid_bytes", "claims_iss_sub", "reencode_stable",
            "payload_matches_positive", "sig_structure_sha256", "signature_ed25519", "entry_id_sha256_0x00"]

    width = max(len(r["file"]) for r in rows)
    print("%-*s  %s" % (width, "file", " ".join("%2d" % (i + 1) for i in range(len(keys)))))
    for r in rows:
        cells = []
        for k in keys:
            v = r["checks"].get(k, "-")
            cells.append(" ." if v == OK else (" N" if v == "n/a (archived 8 Nov packet)" else
                                              (" ?" if v == "no-local-copy" else " X")))
        print("%-*s  %s" % (width, r["file"], " ".join(cells)))
    print()
    for i, k in enumerate(keys, 1):
        print("  %2d  %s" % (i, k))
    print()
    bad = [(r["file"], k, r["notes"]) for r in rows for k, v in r["checks"].items() if v == BAD]
    print("checks failed: %d" % len(bad))
    for f, k, notes in bad:
        print("  %s / %s" % (f, k))
        for n in notes:
            print("      - %s" % n)
    print()
    for r in rows:
        print("%-*s  entry %s  sigstruct %s" % (width, r["file"], r.get("entry_id", "")[:16],
                                                r.get("sig_structure_sha256", "")[:16]))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
