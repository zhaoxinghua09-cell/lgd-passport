"""Accept both cosignature forms, and say which one was used.

Yesterday's interoperation run found that github.com/transparency-dev/witness emits a plain note
signature (key id 0x01, no timestamp) while c2sp.org/tlog-cosignature v1.1.0 defines a checkpoint
cosignature (key id 0x04, eight-byte timestamp, `cosignature/v1` prefix). A verifier that picks one
silently is guessing on the user's behalf. This module refuses to guess: it decides the form from the
bytes, verifies under that form only, and returns the form as part of the answer — so that "it verifies"
can never be confused with "it says when".

The distinction has teeth. Under v1 the timestamp is inside the signature and can carry "as of when";
under note semantics there is no time at all, and a checker that pretends otherwise is inventing one.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2sp_spec as C
import witness as W

V1 = "tlog-cosignature/v1"
NOTE = "note-signature"


def classify(doc, index):
    """Which form is this line, judged from its length alone."""
    n = len(doc["sigs"][index]["sig"])
    if n == 72:
        return V1
    if n == 64:
        return NOTE
    return "unknown(%d)" % n


def verify_cosign(doc, index, pub_hex, name=None):
    """Verify one signature line under whichever form it claims by its own bytes.

    Returns (ok, form, detail). `detail` is the refusal code from c2sp_spec when ok is False.
    """
    s = doc["sigs"][index]
    if isinstance(name, bytes):
        name = name.decode()
    if name is not None and s["name"] != name:
        return False, classify(doc, index), "name-mismatch"
    form = classify(doc, index)
    if form == V1:
        ok, code = C.check_signature(doc, index, pub_hex, b"\x04")
    elif form == NOTE:
        ok, code = C.check_signature(doc, index, pub_hex, b"\x01")
    else:
        return False, form, "payload-length"
    return ok, form, code


def freshness(doc, index, form, now):
    """What this line lets you claim about time. Empty string when it lets you claim nothing."""
    if form != V1:
        return ""
    ts = int.from_bytes(doc["sigs"][index]["sig"][:8], "big")
    return "as-of %d (%+ds from now)" % (ts, ts - now)


def quorum_of(note, log_pub_hex, witness_pubs, need, origin, now=None):
    """Count how many witnesses signed, keep v1 and note signatures apart.

    A quorum assembled out of note signatures is still a quorum of *signatures*; it is not a quorum of
    *statements about time*. The caller gets both numbers so it cannot quietly use the second.
    """
    import time
    now = int(time.time()) if now is None else now
    doc = C.parse_checkpoint(note)
    if doc["origin"] != origin:
        return False, {"error": "origin-mismatch"}, ""
    witness_pubs = {(k.decode() if isinstance(k, bytes) else k): v for k, v in witness_pubs.items()}
    detail = {"v1": [], "note": [], "bad": []}
    for i in range(len(doc["sigs"])):
        name = doc["sigs"][i]["name"]
        if name == origin:
            continue
        for wname, wpub in witness_pubs.items():
            if name != wname:
                continue
            ok, form, code = verify_cosign(doc, i, wpub, wname)
            if not ok:
                detail["bad"].append({"name": name, "form": form, "code": code})
            elif form == V1:
                detail["v1"].append({"name": name, "freshness": freshness(doc, i, form, now)})
            else:
                detail["note"].append({"name": name, "freshness": ""})
    total = len(detail["v1"]) + len(detail["note"])
    return total >= need, detail, ("v1=%d note=%d need=%d" % (len(detail["v1"]), len(detail["note"]), need))


def selftest():
    lines, fails = [], 0

    def say(ok, what, detail=""):
        nonlocal fails
        fails += 0 if ok else 1
        lines.append("  %-56s %-30s %s" % (what, detail, "ok" if ok else "UNEXPECTED"))

    # a log with two checkpoints, one v1 witness and one note-style witness
    import ts_issuer as ts
    svc = ts.TransparencyService()
    for i in range(5):
        stmt, _ = ts.make_statement(svc, svc.key, "aee-observer-1", "%064x" % (i + 1), {"n": i})
        svc.add(stmt)
    origin = b"aee.example/log"
    note5, _, _ = W.make_note(origin, svc)

    w_v1 = W.Witness("witness.example/v1")
    line_v1, _ = w_v1.cosign(note5)

    # a note-style cosigner: same key material, but signed as a plain note over the text (what the
    # reference daemon does)
    w_note = W.Witness("witness.example/note")
    body = note5.split("\n\n")[0] + "\n"
    line_note = W.sign_note_body(body, w_note.key, w_note.name)

    combined = note5 + "\n" + line_v1 + "\n" + line_note + "\n"
    doc = C.parse_checkpoint(combined)
    say(len(doc["sigs"]) == 3, "log + two witnesses parse", "%d lines" % len(doc["sigs"]))

    ok, form, code = verify_cosign(doc, 1, w_v1.pub_hex(), w_v1.name)
    say(ok and form == V1, "first witness reads as v1", form)

    ok2, form2, code2 = verify_cosign(doc, 2, w_note.pub_hex(), w_note.name)
    say(ok2 and form2 == NOTE, "second witness reads as a note signature", form2)

    _now = __import__("time").time()
    say(freshness(doc, 1, V1, _now).startswith("as-of"), "v1 carries a time", freshness(doc, 1, V1, _now)[:24])
    say(freshness(doc, 2, NOTE, 0) == "", "note signature carries none", "(empty)")

    # the form is decided by bytes, not by trust: claim v1 length on a note signature and it must fail
    bad = dict(doc)
    sigs = list(doc["sigs"])
    s = dict(sigs[2])
    s["sig"] = b"\x00" * 8 + s["sig"]
    sigs[2] = s
    bad["sigs"] = sigs
    okb, formb, codeb = verify_cosign(bad, 2, w_note.pub_hex(), w_note.name)
    say(formb == V1 and not okb, "note bytes padded to look like v1", codeb)

    quorum_ok, detail, summary = quorum_of(
        combined, svc.pub_hex(),
        {w_v1.name: w_v1.pub_hex(), w_note.name: w_note.pub_hex()}, 2, "aee.example/log")
    say(quorum_ok and summary.startswith("v1=1 note=1"), "quorum 2 of 2, forms counted apart", summary)

    quorum_ok2, _, summary2 = quorum_of(
        combined, svc.pub_hex(),
        {w_v1.name: w_v1.pub_hex(), w_note.name: "00" * 32}, 2, "aee.example/log")
    say(not quorum_ok2, "a witness key that is wrong does not count", summary2)

    lines.append("")
    lines.append("  What this settles: a verifier can accept both forms without pretending they say the")
    lines.append("  same thing. v1 answers 'as of when'; note semantics answer 'someone signed' and nothing")
    lines.append("  more. Quorum is reported per form so a freshness argument cannot be assembled out of")
    lines.append("  lines that carry no time.")
    lines.append("")
    lines.append("RESULT fails=%d" % fails)
    return "\n".join(lines), fails


if __name__ == "__main__":
    text, f = selftest()
    print(text)
    sys.exit(0 if f == 0 else 1)
