"""Attestation, or rather: the refusal to accept a story about one.

The conformance map listed "enclave attestation" as not implemented. This machine has no TEE, and no
amount of code makes one appear. What code can do is make the absence checkable, and make the verifier
useless to a liar — which is the only part of attestation that is about software rather than hardware.

So this file is a verifier with an empty trust store, and a simulated provider that only ever produces
something the verifier refuses in production mode. Three refusals matter:

  - absent        : no attestation bundle at all. In production mode this is a failure, not a shrug.
  - simulated     : our own test provider, marked as such. A simulated quote is evidence of nothing and
                    is refused by name, so it cannot drift into a green tick by being "close enough".
  - unbound       : a quote that does not cover this statement. report_data must be
                    SHA-256(payload || verifier nonce), so a genuine quote for other software, or for
                    the same software yesterday, fails here.

What a real deployment adds, and what stays missing: a vendor root in the trust store, a real quote
format (Nitro NSM / SEV-SNP report), and a measurement allowlist published by someone other than the
party being measured. With those three, `kind` stops being "simulated" and the same three refusals
apply. Until then this file is a gate that stays shut, on purpose.
"""
import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def report_data(payload, nonce):
    return hashlib.sha256(payload + nonce).digest()


class TrustStore:
    """Empty by default. A deployment adds vendor roots here; nothing else makes a kind acceptable."""

    def __init__(self):
        self.roots = {}

    def add(self, vendor, pubkey_bytes, kind="hardware"):
        self.roots[vendor] = {"pub": pubkey_bytes, "kind": kind}

    def lookup(self, vendor):
        return self.roots.get(vendor)


class SimulatedProvider:
    """Not an enclave. Signs whatever it is given and says so in the kind field."""

    KIND = "simulated"

    def __init__(self, vendor="sim.local"):
        self.vendor = vendor
        self.key = Ed25519PrivateKey.generate()
        self.measurement = hashlib.sha256(b"ts_side simulated image").digest()

    def pub(self):
        return self.key.public_key().public_bytes_raw()

    def quote(self, payload, nonce):
        body = {"kind": self.KIND, "vendor": self.vendor, "measurement": self.measurement.hex(),
                "report_data": report_data(payload, nonce).hex(), "nonce": nonce.hex()}
        msg = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        body["sig"] = self.key.sign(hashlib.sha256(msg).digest()).hex()
        return body


def verify(statement_payload, bundle, nonce, store, measurement_ok, used_nonces=None):
    """Decide whether a statement is attested. Fails closed at every step."""
    used = used_nonces if used_nonces is not None else set()
    if bundle is None:
        return False, "attestation-absent", ""
    try:
        body = dict(bundle)
        sig = bytes.fromhex(body.pop("sig"))
    except Exception:
        return False, "attestation-malformed", ""
    vendor = body.get("vendor")
    root = store.lookup(vendor)
    if root is None:
        return False, "unknown-vendor", str(vendor)
    if root["kind"] != "hardware":
        return False, "attestation-simulated-not-evidence", root["kind"]
    msg = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    try:
        Ed25519PublicKey.from_public_bytes(root["pub"]).verify(sig, hashlib.sha256(msg).digest())
    except Exception:
        return False, "attestation-signature-invalid", ""
    if body.get("nonce") != nonce.hex():
        return False, "nonce-mismatch", ""
    if nonce in used:
        return False, "nonce-replayed", nonce.hex()[:8]
    want = report_data(statement_payload, nonce)
    if bytes.fromhex(body.get("report_data", "")) != want:
        return False, "report-data-unbound", ""
    if not measurement_ok(body.get("measurement", "")):
        return False, "measurement-not-allowed", body.get("measurement", "")[:12]
    used.add(nonce)
    return True, "ok", vendor


def selftest():
    lines, fails = [], 0

    def say(ok, what, detail=""):
        nonlocal fails
        fails += 0 if ok else 1
        lines.append("  %-56s %-34s %s" % (what, detail, "ok" if ok else "UNEXPECTED"))

    payload = json.dumps({"claim": "admission 22/22"}, sort_keys=True).encode()
    nonce = os.urandom(16)
    sp = SimulatedProvider()
    q = sp.quote(payload, nonce)

    empty = TrustStore()
    ok, code, _ = verify(payload, q, nonce, empty, lambda m: True)
    say(not ok and code == "unknown-vendor", "simulated quote, default trust store", code)

    sim = TrustStore(); sim.add("sim.local", sp.pub(), kind="simulated")
    ok, code, d = verify(payload, q, nonce, sim, lambda m: True)
    say(not ok and code == "attestation-simulated-not-evidence",
        "same quote, vendor accepted as simulated", "%s %s" % (code, d))

    hw = TrustStore(); hw.add("sim.local", sp.pub(), kind="hardware")
    used = set()
    ok, code, _ = verify(payload, q, nonce, hw, lambda m: True, used)
    say(ok, "quote signed, bound, measurement allowed", code)

    ok, code, _ = verify(payload, q, nonce, hw, lambda m: True, used)
    say(not ok and code == "nonce-replayed", "same quote presented twice", code)

    ok, code, _ = verify(payload, None, nonce, hw, lambda m: True)
    say(not ok and code == "attestation-absent", "no bundle at all, production stance", code)

    other = json.dumps({"claim": "something else"}, sort_keys=True).encode()
    ok, code, _ = verify(other, sp.quote(payload, os.urandom(16)), nonce, hw, lambda m: True)
    say(not ok and code in ("report-data-unbound", "nonce-mismatch"),
        "honest quote for a different statement", code)

    ok, code, _ = verify(payload, q, os.urandom(16), hw, lambda m: True)
    say(not ok and code == "nonce-mismatch", "fresh verifier nonce", code)

    ok, code, _ = verify(payload, q, nonce, hw, lambda m: False, set())
    say(not ok and code == "measurement-not-allowed", "measurement not on the allowlist", code)

    tampered = dict(q); tampered["measurement"] = "00" * 32
    ok, code, _ = verify(payload, tampered, nonce, hw, lambda m: True, set())
    say(not ok and code == "attestation-signature-invalid", "measurement edited after signing", code)

    bogus = dict(q); bogus["vendor"] = "nobody"
    ok, code, _ = verify(payload, bogus, nonce, hw, lambda m: True, set())
    say(not ok and code == "unknown-vendor", "vendor swap", code)

    lines.append("")
    lines.append("  What this establishes: absence, simulation and non-binding are each refused by name, and a")
    lines.append("  quote is single-use and bound to the statement it accompanies. The three refusals survive")
    lines.append("  a real quote format unchanged — only the trust store and the quote parser change.")
    lines.append("")
    lines.append("  What this does not establish, and cannot: there is no TEE here. Every green line above is")
    lines.append("  a *simulated* provider being trusted by a store I configured myself — which is exactly the")
    lines.append("  thing the production path refuses. So the map item stays open, and now it fails a test")
    lines.append("  instead of being a silence. Any receipt from this service that implied confidential")
    lines.append("  computing would be false, and the verifier here is what would say so.")
    lines.append("")
    lines.append("RESULT fails=%d" % fails)
    return "\n".join(lines), fails


if __name__ == "__main__":
    text, f = selftest()
    print(text)
    sys.exit(0 if f == 0 else 1)
