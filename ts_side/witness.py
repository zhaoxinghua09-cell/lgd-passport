"""A witness: someone other than the log co-signs the head.

`checkpoint.py` gave the log a signed head. A head signed by the log is still the log's own
claim, and a log that wants to show different histories to different readers signs each of them.
The defence is a witness — an independent party that keeps the last head it saw for each log,
verifies that the new one extends it, and only then countersigns (RFC 9162 ecosystem practice,
`c2sp.org/tlog-witness`).

This file implements the C2SP cosignature the way it is published:

  note body            origin, size, base64(root)              (signed-note)
  log signature line   — <name> <base64(key_id4 || sig64)>     over the body
  key_id               SHA-256(name || 0x0A || 0x01 || pub)[0:4]
  cosignature line     — <name> <base64(timestamp8 || sig64)>
  cosignature message  "cosignature/v1\\ntime <ts>\\n" || body
  cosignature key_id   SHA-256(name || 0x0A || 0x04 || pub)[0:4]

And the part that matters more than the encoding: the witness refuses.

  equivocation        a second head at a size it already witnessed, with a different root
  no-consistency      a larger head that is not an append-only extension of the one it kept
  stale-claim         a smaller head than the one it already witnessed

Those three refusals are what a log cannot do for itself.
"""
import base64
import hashlib
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ts_issuer as ts
from ts_issuer import mth
from checkpoint import consistency_proof, verify_consistency

SIG_TYPE_LOG = b"\x01"
SIG_TYPE_WITNESS = b"\x04"
NOW = 1796428800   # fixed for reproducible vectors: 2026-12-05T00:00:00Z


def key_id(name, sig_type, pub_raw):
    return hashlib.sha256(name + b"\x0a" + sig_type + pub_raw).digest()[:4]


def pub_raw(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw,
                                         serialization.PublicFormat.Raw)


# ---------------------------------------------------------------- note

def note_body(origin, size, root):
    return origin.decode() + "\n%d\n%s\n" % (size, base64.b64encode(root).decode())


def sign_note_body(body, key, name):
    """The log's own signature line. Its message is the body alone."""
    sig = key.sign(body.encode())
    return "— %s %s" % (name.decode(), base64.b64encode(
        key_id(name, SIG_TYPE_LOG, pub_raw(key)) + sig).decode())


def make_note(origin, service):
    size = len(service.entries)
    root = mth(service.leaf_hashes)
    body = note_body(origin, size, root)
    return body + "\n" + sign_note_body(body, service.key, origin), size, root


def split_note(note):
    """(body, [signature lines]) — body always ends with a newline."""
    idx = note.find("\n\n")
    if idx < 0:
        raise ValueError("note-malformed")
    body = note[:idx + 1]
    return body, [l for l in note[idx + 2:].splitlines() if l.startswith("— ")]


def parse_sig_line(line):
    name, b64 = line[2:].split(" ", 1)
    raw = base64.b64decode(b64)
    if len(raw) < 4:
        raise ValueError("note-malformed")
    return name.encode(), raw[:4], raw[4:]


def verify_log_signature(body, sig_lines, log_pub_hex, log_name=None):
    """Ed25519 log signature: over the note text, no timestamp, key id type 0x01.

    tlog-checkpoint says the key name SHOULD be the log origin, so origin is the default.
    """
    pub = bytes.fromhex(log_pub_hex)
    if log_name is None:
        log_name = body.splitlines()[0].encode()
    want = key_id(log_name, SIG_TYPE_LOG, pub)
    for line in sig_lines:
        try:
            name, kid, sig = parse_sig_line(line)
        except ValueError:
            continue
        if name != log_name or kid != want or len(sig) != 64:
            continue
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, body.encode())
            return True
        except Exception:
            return False
    return False


# ---------------------------------------------------------------- witness

class Witness:
    """Keeps one head per origin, and refuses anything that contradicts it."""

    def __init__(self, name="witness-1.example", key=None):
        self.name = name.encode() if isinstance(name, str) else name
        self.key = key or Ed25519PrivateKey.generate()
        self.kept = {}      # origin -> (size, root)

    def pub_hex(self):
        return pub_raw(self.key).hex()

    def cosign(self, note, proof_fn=None, ts=NOW):
        """Return (line, code). code == 'ok', or the reason for refusal."""
        try:
            body, _ = split_note(note)
        except ValueError as e:
            return None, str(e)
        lines = body.splitlines()
        if len(lines) < 3:
            return None, "note-malformed"
        origin = lines[0].encode()
        try:
            size = int(lines[1])
            root = base64.b64decode(lines[2])
        except Exception:
            return None, "note-malformed"

        prev = self.kept.get(origin)
        if prev is not None:
            psize, proot = prev
            if size == psize:
                if root != proot:
                    return None, "equivocation-detected"
            elif size < psize:
                return None, "stale-claim"
            else:
                if proof_fn is None:
                    return None, "no-consistency"
                if not verify_consistency(psize, size, proot, root, proof_fn(psize)):
                    return None, "no-consistency"

        msg = b"cosignature/v1\ntime " + str(ts).encode() + b"\n" + body.encode()
        payload = ts.to_bytes(8, "big") + self.key.sign(msg)
        line = "— %s %s" % (self.name.decode(), base64.b64encode(
            key_id(self.name, SIG_TYPE_WITNESS, pub_raw(self.key)) + payload).decode())
        return line, "ok"

    def remember(self, origin, size, root):
        self.kept[origin.encode() if isinstance(origin, str) else origin] = (size, root)


# ---------------------------------------------------------------- client side

def verify_witnessed(note, log_pub_hex, witness_pubs, quorum, origin, now=NOW):
    """Returns (ok, code); names the first failure."""
    try:
        body, sig_lines = split_note(note)
    except ValueError as e:
        return False, str(e)
    lines = body.splitlines()
    if len(lines) < 3 or lines[0].encode() != origin:
        return False, "origin-mismatch"
    if not verify_log_signature(body, sig_lines, log_pub_hex, origin):
        return False, "log-signature-invalid"

    trusted = {}
    for wname, wpub in witness_pubs:
        wname_b = wname.encode() if isinstance(wname, str) else wname
        trusted[key_id(wname_b, SIG_TYPE_WITNESS, bytes.fromhex(wpub))] = (wname_b, wpub)

    good = 0
    for line in sig_lines:
        try:
            name, kid, payload = parse_sig_line(line)
        except ValueError:
            continue
        hit = trusted.get(kid)
        if hit is None or hit[0] != name:
            continue
        if len(payload) != 72:
            return False, "cosignature-malformed"
        wts = int.from_bytes(payload[:8], "big")
        if wts == 0 or wts >= 2 ** 63:
            return False, "cosignature-bad-timestamp"
        msg = b"cosignature/v1\ntime " + str(wts).encode() + b"\n" + body.encode()
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(hit[1])).verify(payload[8:], msg)
        except Exception:
            return False, "cosignature-invalid"
        if now is not None and wts > now + 3600:
            return False, "cosignature-bad-timestamp"
        good += 1
    if good == 0:
        return False, "cosignature-absent"
    if good < quorum:
        return False, "quorum-not-met"
    return True, "ok"


# ---------------------------------------------------------------- self test

def selftest():
    lines, fails = [], 0
    origin = b"aee.example/log"

    def check(name, cond, detail=""):
        nonlocal fails
        fails += 0 if cond else 1
        lines.append("  %-42s %-8s %s" % (name, "ok" if cond else "UNEXPECTED", detail))

    iss = Ed25519PrivateKey.generate()
    svc = ts.TransparencyService()
    for i in range(5):
        stmt, _ = ts.make_statement(svc, iss, "aee-observer-1", "%064x" % (i + 1), {"n": i})
        svc.add(stmt)

    def frozen(service, n):
        s = ts.TransparencyService.__new__(ts.TransparencyService)
        s.key, s.kid = service.key, service.kid
        s.entries, s.leaf_hashes = service.entries[:n], service.leaf_hashes[:n]
        return s

    svc4, svc3 = frozen(svc, 4), frozen(svc, 3)
    w1, w2, w3 = Witness("witness-1.example"), Witness("witness-2.example"), Witness("witness-3.example")
    w1pub, w2pub, w3pub = w1.pub_hex(), w2.pub_hex(), w3.pub_hex()
    logpub = svc.pub_hex()

    lines.append("witness selftest — C2SP cosignatures, and the three refusals")
    lines.append("")
    lines.append("== positive")

    note4, size4, root4 = make_note(origin, svc4)
    l1, c1 = w1.cosign(note4)
    l2, c2 = w2.cosign(note4)
    check("witness 1 cosigns head(4)", c1 == "ok", c1)
    check("witness 2 cosigns head(4)", c2 == "ok", c2)
    w1.remember(origin, size4, root4)
    w2.remember(origin, size4, root4)

    note5, size5, root5 = make_note(origin, svc)
    pf = lambda first: consistency_proof(first, svc.leaf_hashes)
    l1b, c1b = w1.cosign(note5, pf)
    check("witness 1 cosigns head(5) after proof", c1b == "ok", c1b)
    w1.remember(origin, size5, root5)
    l2b, c2b = w2.cosign(note5, pf)
    check("witness 2 cosigns head(5) after proof", c2b == "ok", c2b)
    w2.remember(origin, size5, root5)

    full = note5 + "\n" + l1b + "\n" + l2b
    ok, code = verify_witnessed(full, logpub, [("witness-1.example", w1pub)], 1, origin)
    check("client: 1-of-1 quorum", ok, code)
    ok, code = verify_witnessed(full, logpub,
                                [("witness-1.example", w1pub), ("witness-2.example", w2pub)], 2, origin)
    check("client: 2-of-2 quorum on head(5)", ok, code)

    lines.append("")
    lines.append("== negative: what a log cannot do for itself")

    ok, code = verify_witnessed(note5, logpub, [("witness-1.example", w1pub)], 1, origin)
    check("head with no cosignature", (not ok) and code == "cosignature-absent", code)

    tampered = note5.replace("\n5\n", "\n6\n", 1)
    ok, code = verify_witnessed(tampered, logpub, [("witness-1.example", w1pub)], 1, origin)
    check("size edited after signing", (not ok) and code == "log-signature-invalid", code)

    w3.cosign(note4)
    w3.remember(origin, size4, root4)
    fake_body = note_body(origin, 4, hashlib.sha256(b"a different fourth leaf").digest())
    fake = fake_body + "\n" + sign_note_body(fake_body, svc.key, b"log.example")
    _, code = w3.cosign(fake)
    check("second head at size 4, different root", code == "equivocation-detected", code)

    bad_body = note_body(origin, 6, hashlib.sha256(b"not the log").digest())
    bad_note = bad_body + "\n" + sign_note_body(bad_body, svc.key, b"log.example")
    bogus = lambda first: [hashlib.sha256(b"not an extension").digest()]
    _, code = w1.cosign(bad_note, bogus)
    check("larger head, inconsistent root", code == "no-consistency", code)

    note3, _, _ = make_note(origin, svc3)
    _, code = w1.cosign(note3)
    check("smaller head after a larger one", code == "stale-claim", code)

    ok, code = verify_witnessed(note5 + "\n" + l1b, logpub,
                                [("witness-1.example", w1pub), ("witness-2.example", w2pub)], 2, origin)
    check("2-of-2 with one cosignature", (not ok) and code == "quorum-not-met", code)

    ok, code = verify_witnessed(note5 + "\n" + l1b, logpub, [("witness-2.example", w2pub)], 1, origin)
    check("cosignature by an untrusted witness", (not ok) and code == "cosignature-absent", code)

    stale = note4 + "\n" + l1
    ok, code = verify_witnessed(stale, logpub, [("witness-1.example", w1pub)], 1, origin,
                                now=NOW - 7200)
    check("cosignature dated in the future", (not ok) and code == "cosignature-bad-timestamp", code)

    lines.append("")
    lines.append("== what a witness buys, and what it does not")
    lines.append("  A log can sign two histories. A witness that keeps the last head per origin, checks")
    lines.append("  consistency before countersigning, and refuses a conflicting head at the same size,")
    lines.append("  cannot be made to sign both. A client that requires a quorum of witnesses it chose")
    lines.append("  is no longer taking the log's word for it.")
    lines.append("")
    lines.append("  Not solved here: gossip (a reader who never talks to witness-1 does not learn what")
    lines.append("  witness-1 saw), witness availability, and the uncomfortable arithmetic that a quorum")
    lines.append("  of witnesses run by one operator is one witness with extra steps.")
    lines.append("")
    lines.append("RESULT fails=%d" % fails)
    return "\n".join(lines), fails


if __name__ == "__main__":
    text, f = selftest()
    print(text)
    sys.exit(0 if f == 0 else 1)
