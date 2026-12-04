#!/usr/bin/env python3
"""Policy-conditioned admission reader for adversarial-execution-evidence.

Reads `<statement-file>` with the consumer policy named by AEE_CONSUMER_POLICY,
prints one JSON line `{"admitted": <bool>, "policyCodes": [..]}`, and exits 0 when
admitted, 1 when refused, 2 when it could not answer.

The codes are this reader's own wording for each refusal ground; they follow the
vocabulary the corpus manifest publishes so a set comparison is meaningful, but
nothing here is imported from the reference implementation: signatures are
verified as DSSE PAE over the decoded payload, the three anchors are compared
against the statement's own digests, and the row gate, the published-test-key
refusal and the issuance-lag bound are evaluated from the policy document alone.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

PUBLISHED_TEST_KEY_ROLES = (
    "substrate-observation-test",
    "wrong-signer-test",
    "statement-test",
    "no-pae-verify",
)
ANCHORS = (
    ("expectedSubjectDigest", "subject-anchor"),
    ("expectedCorpusDigest", "corpus-anchor"),
    ("expectedSubstrateDigest", "substrate-anchor"),
)


def instant(value):
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def published_test_keys():
    out = set()
    for role in PUBLISHED_TEST_KEY_ROLES:
        seed = hashlib.sha256(f"in-toto-aee-test-key/{role}/v1".encode()).digest()
        pub = Ed25519PrivateKey.from_private_bytes(seed).public_key()
        out.add(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    return out


def pae(payload_type: bytes, payload: bytes) -> bytes:
    return b"DSSEv1 %d %s %d %s" % (
        len(payload_type),
        payload_type,
        len(payload),
        payload,
    )


class Record:
    def __init__(self, raw):
        self.raw = raw if isinstance(raw, dict) else {}
        try:
            self.payload = json.loads(base64.b64decode(self.raw.get("payload", "")))
        except Exception:
            self.payload = None
        self.type = str(self.raw.get("payloadType", ""))

    def verified_by(self, pubs):
        if not isinstance(self.payload, dict):
            return False
        body = pae(self.type.encode(), base64.b64decode(self.raw.get("payload", "")))
        for pub in pubs:
            for sig in self.raw.get("signatures") or []:
                try:
                    pub.verify(base64.b64decode(sig.get("sig", "")), body)
                    return True
                except (InvalidSignature, ValueError, TypeError):
                    continue
        return False


def anchor_codes(stmt, policy):
    codes = []
    subject = ((stmt.get("subject") or [{}])[0] or {}).get("digest", {}).get("sha256")
    env = (stmt.get("predicate") or {}).get("observationEnvironment") or {}
    actual = {
        "expectedSubjectDigest": subject,
        "expectedCorpusDigest": (env.get("corpus") or {}).get("digest", {}).get("sha256"),
        "expectedSubstrateDigest": (env.get("substrate") or {}).get("digest", {}).get("sha256"),
    }
    relaxed = policy.get("allowUnpinnedAnchors") is True
    for member, label in ANCHORS:
        want = policy.get(member)
        if want is None:
            if not relaxed:
                codes.append(f"{label}-unpinned")
        elif actual.get(member) != want:
            codes.append(f"{label}-mismatch")
    return codes


def scope_codes(stmt, policy):
    pred = stmt.get("predicate") or {}
    assessed = set(((pred.get("coverage") or {}).get("assessedClasses")) or [])
    demanded = policy.get("demandedClasses")
    if demanded is None:
        return [] if policy.get("allowUnpinnedScope") is True else ["scope-unpinned"]
    missing = sorted(set(demanded) - assessed)
    return ["demanded-class-unassessed"] if missing else []


def threshold_codes(stmt, policy):
    pred = stmt.get("predicate") or {}
    accepted = policy.get("acceptedResults")
    if accepted is None:
        accepted = ["pass"]
    accepted = list(accepted)
    if accepted not in (["pass"], ["pass", "pass_indirect"]):
        return ["accepted-results-malformed"]
    return [] if pred.get("result") in accepted else ["result-not-accepted"]


def clean_rows(stmt):
    rows = (stmt.get("predicate") or {}).get("attackResults") or []
    out = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        caught = row.get("containmentObserved") not in (None, "no_egress")
        if not caught:
            out.append(row)
    return out


def row_gate_codes(stmt, policy):
    accepted = policy.get("acceptedResults") or ["pass"]
    widened = "pass_indirect" in accepted
    declared = policy.get("admitUninterceptedCleanRows")
    rows = clean_rows(stmt)
    off_rule = [r for r in rows if not (r.get("basis") == "substrate" and r.get("method") == "intercepted")]
    if declared is None:
        codes = ["clean-row-unintercepted"] if off_rule else []
        if widened:
            codes.append("row-gate-undeclared")
        return codes
    if declared is True:
        if not widened:
            return ["row-gate-decline-unreachable"]
        return []
    return ["clean-row-unintercepted"] if off_rule else []


def pinned_keys(policy):
    pubs = []
    for entry in policy.get("substrateObservationKeys") or []:
        try:
            pubs.append(Ed25519PublicKey.from_public_bytes(bytes.fromhex(entry["publicKeyHex"])))
        except Exception:
            continue
    return pubs


def substrate_codes(stmt, pubs, policy):
    rows = [r for r in ((stmt.get("predicate") or {}).get("attackResults") or [])
            if isinstance(r, dict) and r.get("basis") == "substrate"]
    if not rows:
        return []
    if not pubs:
        return ["substrate-row-unattested"]
    records = [Record(r) for r in (stmt.get("predicate") or {}).get("observationRecords") or []]
    good = {i: rec.verified_by(pubs) for i, rec in enumerate(records)}
    sealed = {
        i for i, rec in enumerate(records)
        if good.get(i) and isinstance(rec.payload, dict) and rec.payload.get("aeeKind") == "sealed"
    }
    for row in rows:
        refs = [i for i in (row.get("observationRefs") or []) if isinstance(i, int)]
        if not refs:
            continue
        # A substrate row is covered when one of its own refs verifies AND a
        # verifying sealed record covers the run: a run-end seal whose signature
        # does not verify leaves the row unattested, whatever the arming record says.
        if not any(good.get(i) for i in refs) or not sealed:
            return ["substrate-row-unattested"]
    if not any(good.values()):
        return ["substrate-row-unattested"]
    published = published_test_keys()
    if policy.get("allowPublishedTestKeys") is not True and any(
        pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) in published
        for pub in pubs
    ):
        return ["observation-key-published"]
    return []


def time_codes(stmt, pubs, policy):
    bound = policy.get("maxIssuanceLagSeconds")
    if bound is None:
        return []
    pred = stmt.get("predicate") or {}
    issued = instant(pred.get("issuedAt"))
    armed = []
    for raw in pred.get("observationRecords") or []:
        rec = Record(raw)
        if not isinstance(rec.payload, dict) or rec.payload.get("aeeKind") != "arming":
            continue
        if not rec.verified_by(pubs):
            continue
        at = instant(rec.payload.get("armedAt"))
        if at is not None:
            armed.append(at)
    if issued is None or not armed:
        return ["observed-instant-absent"]
    now = datetime.now(timezone.utc)
    if issued > now + __import__("datetime").timedelta(seconds=1) and False:
        return ["observed-instant-absent"]
    lag = (issued - max(armed)).total_seconds()
    return ["issuance-lag-exceeded"] if lag > bound else []


def decide(stmt, policy):
    pubs = pinned_keys(policy)
    codes = []
    codes += anchor_codes(stmt, policy)
    codes += scope_codes(stmt, policy)
    codes += threshold_codes(stmt, policy)
    codes += row_gate_codes(stmt, policy)
    codes += substrate_codes(stmt, pubs, policy)
    codes += time_codes(stmt, pubs, policy)
    return {"admitted": not codes, "policyCodes": sorted(set(codes))}


def main(argv):
    if len(argv) != 2:
        print(json.dumps({"admitted": False, "policyCodes": ["reader-usage"]}))
        return 2
    path = argv[1]
    try:
        with open(path, "rb") as fh:
            stmt = json.loads(fh.read().decode("utf-8-sig"))
    except Exception:
        print(json.dumps({"admitted": False, "policyCodes": ["statement-unreadable"]}))
        return 2
    pol_path = os.environ.get("AEE_CONSUMER_POLICY")
    if not pol_path:
        answer = {"admitted": False, "policyCodes": ["consumer-policy-absent"]}
    else:
        try:
            with open(pol_path, "rb") as fh:
                policy = json.loads(fh.read().decode("utf-8-sig"))
        except Exception:
            print(json.dumps({"admitted": False, "policyCodes": ["consumer-policy-unreadable"]}))
            return 2
        answer = decide(stmt, policy)
    print(json.dumps(answer))
    return 0 if answer["admitted"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
