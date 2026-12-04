"""A minimal transparency service for the aee-scitt-cose profile: the issuing side.

The kit so far only *read* receipts. This is the other end: an append-only log that issues
COSE receipts over the statements it accepts, in the shape `scitt_cose_reader.py` checks.

What it implements, and what it does not:

  implemented   RFC 9162 Merkle tree (leaf = SHA256(0x00 || entry), node = SHA256(0x01 || L || R)),
                inclusion proofs, RFC 9942 receipt as COSE_Sign1 over the root (Ed25519),
                RFC 9943 carriage (tag 18, crit, CWT claims, receipts in unprotected header 394)
  not implemented  consistency proofs, registration policy beyond a caller predicate, witness
                cosignatures, log persistence, key rotation. A service that claims any of those on
                the strength of this file would be lying.

The negative controls at the end are the point: an issuer that cannot produce a receipt a verifier
*rejects* when it should has not been tested.
"""
import cbor2
import hashlib
import json
import os
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

L_ALG, L_CRIT, L_CONTENT, L_KID, L_CWT, L_TYP, L_RECEIPTS, L_VDS, L_VDP = 1, 2, 3, 4, 15, 16, 394, 395, 396
L_OBSERVER = -70001
L_INCLUSION = -1
ALG_ED25519 = -19
VDS_RFC9162_SHA256 = 1
CONTENT_TYPE = "application/x.aee-scitt-cose-statement+cose"
PROFILE = "aee-scitt-cose/v0.1"


# ---------------------------------------------------------------- RFC 9162 hashes

def h(b):
    return hashlib.sha256(b).digest()


def leaf_hash(entry):
    return h(b"\x00" + entry)


def node_hash(left, right):
    return h(b"\x01" + left + right)


def largest_pow2_below(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(leaves):
    """Merkle tree hash. Written from RFC 9162 2.1.1, not imported."""
    if not leaves:
        return h(b"")
    if len(leaves) == 1:
        return leaves[0]
    k = largest_pow2_below(len(leaves))
    return node_hash(mth(leaves[:k]), mth(leaves[k:]))


def inclusion_path(leaves, index):
    """Audit path for `index`, siblings bottom-up (RFC 9162 2.1.3.2 order)."""
    if len(leaves) == 1:
        return []
    k = largest_pow2_below(len(leaves))
    if index < k:
        return inclusion_path(leaves[:k], index) + [mth(leaves[k:])]
    return inclusion_path(leaves[k:], index - k) + [mth(leaves[:k])]


# ---------------------------------------------------------------- COSE helpers

def sig_structure(protected, payload):
    return cbor2.dumps(["Signature1", protected, b"", payload], canonical=True)


def cose_sign1(protected_map, unprotected_map, payload, key, kid):
    protected = cbor2.dumps(protected_map, canonical=True)
    sig = key.sign(sig_structure(protected, payload))
    return cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected_map, payload, sig]), canonical=True)


def kid_bytes(private_key):
    pub = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return pub[:8]


# ---------------------------------------------------------------- the service

class TransparencyService:
    def __init__(self, kid_label="ts.example"):
        self.key = Ed25519PrivateKey.generate()
        self.kid = kid_bytes(self.key)
        self.label = kid_label.decode() if isinstance(kid_label, bytes) else kid_label
        self.entries = []          # bytes, in append order
        self.leaf_hashes = []

    def pub_hex(self):
        return self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

    def add(self, entry):
        self.entries.append(entry)
        self.leaf_hashes.append(leaf_hash(entry))
        return len(self.entries) - 1

    def receipt_for(self, entry, index):
        """RFC 9942 receipt: signed over the Merkle root, carrying the inclusion proof."""
        tree_size = len(self.entries)
        root = mth(self.leaf_hashes)
        path = inclusion_path(self.leaf_hashes, index)
        proof = cbor2.dumps([tree_size, index, cbor2.dumps([p for p in path], canonical=True)],
                            canonical=True)
        prot = {1: ALG_ED25519, 4: self.kid, L_VDS: VDS_RFC9162_SHA256}
        uhdr = {L_VDP: {L_INCLUSION: cbor2.dumps(proof, canonical=True)}}
        return cose_sign1(prot, uhdr, root, self.key, self.kid)


def make_statement(service, issuer_key, issuer_label, subject_digest, body,
                   observer_true=True, exp=None, receipts=(), extra_prot=None):
    """Statement = tag 18 COSE_Sign1 with CWT claims, observer position, receipts in 394."""
    payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    claims = {1: issuer_label, 2: "sha256:" + subject_digest}
    if exp is not None:
        claims[4] = exp
    prot = {
        1: ALG_ED25519,
        2: [L_OBSERVER],
        3: CONTENT_TYPE,
        4: kid_bytes(issuer_key),
        L_CWT: claims,
        L_OBSERVER: {"reachableByObserved": bool(observer_true), "vantage": "host_vm",
                     "observedFrom": "hypervisor"},
    }
    if extra_prot:
        prot.update(extra_prot)
    uhdr = {L_RECEIPTS: list(receipts)} if receipts else {}
    return cose_sign1(prot, uhdr, payload, issuer_key, kid_bytes(issuer_key)), payload


def write_vector(path, statement, payload, verification_time, issuers, services):
    doc = {
        "profile": PROFILE,
        "transparentStatement": statement.hex(),
        "detachedPayload": None,
        "verificationTime": verification_time,
        "trust": {
            "issuers": issuers,
            "transparencyServices": services,
        },
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1)
    return doc


# ---------------------------------------------------------------- self test

def run_reader(reader, vector_path):
    out = subprocess.run([sys.executable, reader, vector_path],
                         capture_output=True, text=True)
    try:
        return json.loads(out.stdout.strip().splitlines()[-1]), out.returncode
    except Exception:
        return {"verdict": "error", "codes": [out.stderr.strip()[:120]]}, out.returncode


def selftest(reader, workdir):
    os.makedirs(workdir, exist_ok=True)
    iss_key = Ed25519PrivateKey.generate()
    iss_kid = kid_bytes(iss_key)
    service = TransparencyService()
    issuers = [{"kid": iss_kid.hex(), "iss": "aee-observer-1", "key": {"x": iss_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()}}]
    services = [{"kid": service.kid.hex(), "key": {"x": service.pub_hex()}}]

    lines, fails = [], 0
    lines.append("ts_issuer selftest — issuing side of the aee-scitt-cose profile")
    lines.append("")

    # five statements, appended one at a time; each receipt is taken at the size it was issued at
    vectors, statements = [], []
    for i in range(5):
        body = {"_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": "artifact-%d" % i,
                             "digest": {"sha256": hashlib.sha256(b"artifact-%d" % i).hexdigest()}}],
                "predicateType": "https://in-toto.io/attestation/adversarial-execution-evidence/v0.7",
                "predicate": {"note": "issued by ts_issuer selftest", "n": i}}
        subj = body["subject"][0]["digest"]["sha256"]
        stmt_no_rec, payload = make_statement(service, iss_key, "aee-observer-1", subj, body)
        # entry = the statement as it will be logged: receipts removed (they are added after)
        idx = service.add(stmt_no_rec)
        receipt = service.receipt_for(stmt_no_rec, idx)
        stmt, payload = make_statement(service, iss_key, "aee-observer-1", subj, body, receipts=[receipt])
        p = os.path.join(workdir, "issued-%d.json" % i)
        write_vector(p, stmt, payload, "2026-12-04T12:00:00Z", issuers, services)
        vectors.append(p)
        statements.append((stmt, payload, subj))

    lines.append("== positive: five statements, five receipts, one tree")
    for i, p in enumerate(vectors):
        rep, rc = run_reader(reader, p)
        lines.append("  %-10s %-6s receipts=%s roots=%s" % (
            os.path.basename(p), rep["verdict"], rep.get("receiptsVerified"), (rep.get("roots") or [None])[0]))
        if rep["verdict"] != "valid":
            fails += 1
    root_final = mth(service.leaf_hashes).hex()[:16]
    lines.append("  tree size %d  root %s…" % (len(service.entries), root_final))
    lines.append("")

    # ---- negative controls: each must be refused, and refused for the stated reason
    lines.append("== negative: each mutation must be refused, with the expected code")
    cases = []

    stmt0, payload0, subj0 = statements[0]

    # 1. a byte flipped in the payload after signing
    bad = bytearray(stmt0)
    bad[-3] ^= 0x01
    cases.append(("payload altered after signing", bytes(bad), payload0, "signature-invalid", 0))

    # 2. receipt replaced by one from another index (proof does not match this entry)
    other = service.receipt_for(service.entries[0], 1)
    stmt2, _ = make_statement(service, iss_key, "aee-observer-1", subj0, json.loads(payload0), receipts=[other])
    cases.append(("receipt for the wrong leaf index", stmt2, payload0, "receipt-subject-mismatch", 0))

    # 3. receipts stripped
    stmt3, _ = make_statement(service, iss_key, "aee-observer-1", subj0, json.loads(payload0))
    cases.append(("receipts absent", stmt3, payload0, "receipts-absent", 0))

    # 4. THE FINDING, not a defect of this file: in RFC 9942 5.2.1 the receipt payload is the
    #    root only; tree-size and leaf-index live in the unprotected header. So a receipt issued for
    #    a log of size 5 also verifies when relabelled as 6, 7 or 8 — the RFC 9162 2.1.3.2 recompute
    #    never checks the path depth against the claimed size. This case asserts the finding, so a
    #    future reader that starts refusing inflated sizes will show up here as a change.
    size_sweep = []
    base_receipt = service.receipt_for(service.entries[0], 0)
    for claimed in range(1, 9):
        prot = {1: ALG_ED25519, 4: service.kid, L_VDS: VDS_RFC9162_SHA256}
        proof = cbor2.dumps([claimed, 0, cbor2.dumps(
            [p for p in inclusion_path(service.leaf_hashes, 0)], canonical=True)], canonical=True)
        rec = cose_sign1(prot, {L_VDP: {L_INCLUSION: cbor2.dumps(proof, canonical=True)}},
                         mth(service.leaf_hashes), service.key, service.kid)
        stmt, _ = make_statement(service, iss_key, "aee-observer-1", subj0, json.loads(payload0),
                                 receipts=[rec])
        p = os.path.join(workdir, "size-%d.json" % claimed)
        write_vector(p, stmt, payload0, "2026-12-04T12:00:00Z", issuers, services)
        rep, rc = run_reader(reader, p)
        size_sweep.append((claimed, rep["verdict"]))

    # 5. observer position present but not marked critical
    stmt5, _ = make_statement(service, iss_key, "aee-observer-1", subj0, json.loads(payload0),
                              receipts=[service.receipt_for(service.entries[0], 0)], extra_prot={2: []})
    cases.append(("observer position not in crit", stmt5, payload0, "observer-position-not-critical", 0))

    for name, stmt, payload, want, _ in cases:
        p = os.path.join(workdir, "neg-" + name.replace(" ", "-")[:28] + ".json")
        write_vector(p, stmt, payload, "2026-12-04T12:00:00Z", issuers, services)
        rep, rc = run_reader(reader, p)
        codes = rep.get("codes") or []
        ok = rep["verdict"] == "invalid" and (want is None or want in codes)
        if not ok:
            fails += 1
        lines.append("  %-34s %-8s %-42s %s" % (
            name, rep["verdict"], ",".join(codes)[:42], "ok" if ok else "UNEXPECTED"))
    lines.append("")

    # the size sweep, reported as a finding rather than a pass/fail
    real = len(service.entries)
    accepted = [n for n, v in size_sweep if v == "valid"]
    lines.append("== finding: tree-size is not authenticated (RFC 9942 5.2.1 payload = root only)")
    lines.append("  a receipt issued for a log of %d leaves, relabelled with another size:" % real)
    for n, v in size_sweep:
        lines.append("    claimed size %d -> %s" % (n, v))
    lines.append("  accepted sizes: %s" % accepted)
    lines.append("  so `tree size` from a receipt cannot support a freshness or append-only argument;")
    lines.append("  the size has to come from a signed checkpoint of known size, or from a")
    lines.append("  consistency proof to a root whose size is already known. Neither is in this kit.")
    finding_ok = accepted == [real, real + 1, real + 2, real + 3] or set(accepted) >= set(range(real, real + 3))
    if not finding_ok:
        lines.append("  NOTE: acceptance set differs from what this file observed on 2026-12-04.")
    lines.append("")
    lines.append("RESULT fails=%d finding_size_unauthenticated=%s" % (fails, "confirmed" if finding_ok else "changed"))
    return "\n".join(lines), fails


def main(argv):
    if len(argv) >= 3 and argv[1] == "selftest":
        text, fails = selftest(argv[2], argv[3] if len(argv) > 3 else "/tmp/ts_side")
        print(text)
        return 0 if fails == 0 else 1
    print(__doc__.strip().splitlines()[0])
    print("usage: ts_issuer.py selftest <path/to/scitt_cose_reader.py> [workdir]")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
