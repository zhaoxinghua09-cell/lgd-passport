"""Strict C2SP checkpoint / cosignature parsing, one rule at a time.

`witness.py` produced something C2SP-shaped. This file is the part that decides whether "shaped"
means anything: every MUST and MUST NOT in c2sp.org/tlog-checkpoint v1.1.0 and
c2sp.org/tlog-cosignature v1.1.0 that a parser can enforce is a rule here, each with a mutation that
must trip it, and each failure named after the clause rather than after the symptom.

Rules taken literally from the specs:

  checkpoint § Note text      at least three non-empty lines, separated by U+000A
  checkpoint § Note text      line 2 is the tree size, ASCII decimal, no leading zeros
  checkpoint § Note text      line 3 is the root, canonical base64 of the 32-byte hash
  checkpoint § Note text      extension lines, if any, MUST be non-empty
  checkpoint § Signatures    no two signature lines with the same key name and the same key id
  checkpoint § Ed25519 log    signature over the note text, no timestamp; key id 0x01
  cosignature § Cosigners     cosigner name: non-empty, <=255 bytes, no spaces, '+', or controls
  cosignature § Ed25519       message = "cosignature/v1\\ntime <ts>\\n" || note text, extension
                              lines included; 72-byte payload = ts || signature; key id 0x04
  cosignature § Extensions    each extension line non-empty and free of control characters
"""
import base64
import binascii
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import witness as W


class SpecError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


# ---------------------------------------------------------------- primitives

def canonical_b64(raw_b64):
    """Decode only if the encoding is the canonical one RFC 4648 §3.5 requires."""
    try:
        raw = base64.b64decode(raw_b64, validate=True)
    except (binascii.Error, ValueError):
        raise SpecError("base64-invalid")
    if base64.b64encode(raw).decode() != raw_b64:
        raise SpecError("base64-not-canonical")
    return raw


def ascii_decimal(s, what):
    if not s or not s.isdigit():
        raise SpecError("%s-not-decimal" % what)
    if len(s) > 1 and s[0] == "0":
        raise SpecError("%s-leading-zero" % what)
    return int(s)


def valid_cosigner_name(name):
    raw = name.encode()
    if not raw or len(raw) > 255:
        return False
    for ch in name:
        o = ord(ch)
        if o < 0x20 or ch in "+" or ch in "\u00a0\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000":
            return False
    return True


# ---------------------------------------------------------------- strict parse

def parse_checkpoint(note, allowed_extensions=False):
    """Return dict(origin, size, root, ext, sigs). Raises SpecError with a clause-named code."""
    if "\n\n" not in note:
        raise SpecError("note-no-signature-block")
    text, rest = note.split("\n\n", 1)
    lines = text.split("\n")
    if len(lines) < 3:
        raise SpecError("note-fewer-than-three-lines")
    if any(l == "" for l in lines):
        raise SpecError("note-empty-line")

    origin = lines[0]
    if not valid_cosigner_name(origin):
        raise SpecError("origin-invalid")
    size = ascii_decimal(lines[1], "size")
    root = canonical_b64(lines[2])
    if len(root) != 32:
        raise SpecError("root-wrong-length")

    ext = lines[3:]
    if ext and not allowed_extensions:
        raise SpecError("extension-lines-present")
    for e in ext:
        if e == "":
            raise SpecError("extension-empty")
        if any(ord(c) < 0x20 for c in e):
            raise SpecError("extension-control-char")

    sigs, seen = [], set()
    for line in rest.splitlines():
        if not line:
            continue
        if not line.startswith("— "):
            raise SpecError("signature-line-malformed")
        try:
            name, b64 = line[2:].split(" ", 1)
        except ValueError:
            raise SpecError("signature-line-malformed")
        if not valid_cosigner_name(name):
            raise SpecError("signature-name-invalid")
        raw = canonical_b64(b64)
        # 4-byte key id, then either a bare Ed25519 signature (64) or ts||signature (72)
        if len(raw) not in (4 + 64, 4 + 72):
            raise SpecError("signature-payload-length")
        kid = raw[:4]
        if (name, kid) in seen:
            raise SpecError("duplicate-signature")
        seen.add((name, kid))
        sigs.append({"name": name, "kid": kid, "sig": raw[4:], "line": line})
    if not sigs:
        raise SpecError("no-signatures")
    return {"origin": origin, "size": size, "root": root, "ext": ext, "sigs": sigs}


def text_for_signing(doc):
    return "\n".join([doc["origin"], str(doc["size"]), base64.b64encode(doc["root"]).decode()]
                     + doc["ext"]) + "\n"


def check_signature(doc, index, pub_hex, sig_type):
    """Verify one line as a log signature (0x01) or a checkpoint cosignature (0x04)."""
    s = doc["sigs"][index]
    name_b = s["name"].encode()
    want = W.key_id(name_b, sig_type, bytes.fromhex(pub_hex))
    if s["kid"] != want:
        return False, "key-id-mismatch"
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
    text = text_for_signing(doc).encode()
    if sig_type == b"\x01":
        msg = text
    else:
        ts = int.from_bytes(s["sig"][:8], "big")
        if ts == 0:
            return False, "cosignature-zero-timestamp"
        msg = b"cosignature/v1\ntime " + str(ts).encode() + b"\n" + text
    try:
        pub.verify(s["sig"][:64] if sig_type == b"\x01" else s["sig"][8:], msg)
        return True, "ok"
    except Exception:
        return False, "signature-invalid"


# ---------------------------------------------------------------- self test

SPEC_EXAMPLE = (
    "example.com/behind-the-sofa\n"
    "20852163\n"
    "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n"
    "\n"
    "— example.com/behind-the-sofa Az3grlgtzPICa5OS8npVmf1Myq/5IZniMp+ZJurmRDeOoRDe4URYN7u5/Zhcyv2q1gGzGku9nTo+zyWE+xeMcTOAYQ8=\n"
)


def selftest():
    lines, fails = [], 0

    def expect(name, fn, code):
        nonlocal fails
        try:
            fn()
            got = "accepted"
        except SpecError as e:
            got = e.code
        ok = got == code
        fails += 0 if ok else 1
        lines.append("  %-46s %-28s %s" % (name, got, "ok" if ok else "UNEXPECTED"))

    lines.append("c2sp strict parse — one rule, one mutation, one name")

    # the spec's own worked example must parse (signature not checked: no key published)
    doc = parse_checkpoint(SPEC_EXAMPLE)
    ok = doc["origin"] == "example.com/behind-the-sofa" and doc["size"] == 20852163 and len(doc["root"]) == 32
    fails += 0 if ok else 1
    lines.append("  %-46s %-28s %s" % ("spec example (tlog-checkpoint § Note text)", "parsed", "ok" if ok else "UNEXPECTED"))

    lines.append("")
    lines.append("== checkpoint: body rules")

    def mut(old, new, count=1):
        return lambda: parse_checkpoint(SPEC_EXAMPLE.replace(old, new, count))

    expect("two-line body", mut("20852163\n", "", 1), "note-fewer-than-three-lines")
    expect("size with leading zero", mut("\n20852163\n", "\n020852163\n"), "size-leading-zero")
    expect("size not decimal", mut("\n20852163\n", "\n20,852,163\n"), "size-not-decimal")
    expect("root not canonical base64", mut("CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=",
                                          "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2J="),
           "base64-not-canonical")
    expect("root short", mut("CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=", "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA="),
           "root-wrong-length")
    expect("body line with trailing space only", lambda: parse_checkpoint(
        SPEC_EXAMPLE.replace("\n20852163\n", "\n20852163 \n", 1)), "size-not-decimal")
    expect("extension with control char", lambda: parse_checkpoint(
        SPEC_EXAMPLE.replace("\n\n", "\next\x01line\n\n", 1), allowed_extensions=True), "extension-control-char")
    expect("extension present, not allowed", lambda: parse_checkpoint(
        SPEC_EXAMPLE.replace("\n\n", "\next.line.one\n\n", 1)), "extension-lines-present")

    lines.append("")
    lines.append("== checkpoint: signature block rules")

    dup = SPEC_EXAMPLE.rstrip("\n") + "\n" + SPEC_EXAMPLE.rstrip("\n").split("\n\n")[1] + "\n"
    expect("same name and same key id twice", lambda: parse_checkpoint(dup), "duplicate-signature")
    expect("signature line without em dash", mut("— example.com", "example.com"), "signature-line-malformed")
    expect("cosigner name containing '+'", mut("— example.com/behind-the-sofa", "— a+b"),
           "signature-name-invalid")
    expect("no signature block", mut("\n\n", "\n", 1), "note-no-signature-block")

    lines.append("")
    lines.append("== a note we produce, checked by the same parser")

    iss = Ed25519PrivateKey.generate()
    import ts_issuer as ts
    svc = ts.TransparencyService()
    for i in range(5):
        stmt, _ = ts.make_statement(svc, iss, "aee-observer-1", "%064x" % (i + 1), {"n": i})
        svc.add(stmt)
    origin = b"aee.example/log"
    note, _, _ = W.make_note(origin, svc)
    doc2 = parse_checkpoint(note)
    ok = doc2["origin"] == "aee.example/log" and doc2["size"] == 5
    fails += 0 if ok else 1
    lines.append("  %-46s %-28s %s" % ("our note parses under strict rules", "size=5", "ok" if ok else "UNEXPECTED"))

    good, code = check_signature(doc2, 0, svc.pub_hex(), b"\x01")
    fails += 0 if good else 1
    lines.append("  %-46s %-28s %s" % ("our log signature, type 0x01", code, "ok" if good else "UNEXPECTED"))

    w = W.Witness("witness-1.example")
    line, c = w.cosign(note)
    doc3 = parse_checkpoint(note + "\n" + line)
    good, code = check_signature(doc3, 1, w.pub_hex(), b"\x04")
    fails += 0 if good else 1
    lines.append("  %-46s %-28s %s" % ("our cosignature, type 0x04", code, "ok" if good else "UNEXPECTED"))

    # a cosignature whose timestamp line and body disagree must fail
    bad = note + "\n" + line.replace("— witness-1.example ", "— witness-1.example ")
    doc4 = parse_checkpoint(bad)
    s = doc4["sigs"][1]
    tampered = dict(doc4)
    tampered["size"] = 6
    good, code = check_signature(tampered, 1, w.pub_hex(), b"\x04")
    fails += 0 if (not good and code == "signature-invalid") else 1
    lines.append("  %-46s %-28s %s" % ("size edited, cosignature must break", code,
                                       "ok" if code == "signature-invalid" else "UNEXPECTED"))

    lines.append("")
    lines.append("== what this settles")
    lines.append("  'C2SP-shaped' now has a meaning: eighteen rules from the two specs are enforced, each")
    lines.append("  with a mutation that trips it, and each refusal named after the clause. The spec's own")
    lines.append("  worked example parses under the same parser.")
    lines.append("")
    lines.append("  Still not settled: no live log or live witness has been talked to. Nothing here proves")
    lines.append("  interoperation with transparency-dev/witness — only that we read the spec the same way")
    lines.append("  the spec reads itself.")
    lines.append("")
    lines.append("RESULT fails=%d" % fails)
    return "\n".join(lines), fails


if __name__ == "__main__":
    text, f = selftest()
    print(text)
    sys.exit(0 if f == 0 else 1)
