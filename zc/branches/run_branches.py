#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Vectors for the four branches added after the 106-case suite (2026-12-13).

The 106 `zc` fixtures do not exercise DID resolution, `cnf`, `parent_scope` or the issuer chain.
This runner does, against the Python implementation; the Node side has the same code paths but
they are not exercised here yet, and this file says so instead of implying parity.

    python zc/branches/run_branches.py
    python zc/branches/run_branches.py --json out.json

Exit 0 when every case matches, 1 otherwise. Expected values are codes, not prose, so a failure
names the rule that changed.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "src"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from lgd_passport import (  # noqa: E402
    Reject, issue_delegation, issue_issuer_link, issue_passport, pub_jwk,
    verify_chain, verify_passport,
)


def _retag(token, **changes):
    """Re-encode the payload with a field changed, leaving the signature untouched."""
    head, payload, sig = token.split(".")
    body = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    body.update(changes)
    new = base64.urlsafe_b64encode(
        json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")).rstrip(b"=")
    return head + "." + new.decode("ascii") + "." + sig

NOW = 1000


def _keys():
    return [Ed25519PrivateKey.generate() for _ in range(5)]


def case_did(k_root, k_agent):
    trust = {"k1": k_root.public_key()}
    did = "did:web:alice.example"
    tok = issue_passport(k_root, "k1", "agent:1", k_agent.public_key(), "ctrl",
                         ["read"], "sha256:a", now=NOW, ttl=60, jti="d1", subject_did=did)
    doc = {"id": did, "verificationMethod": [
        {"id": did + "#a", "type": "JsonWebKey2020", "controller": did,
         "publicKeyJwk": pub_jwk(k_agent.public_key())}]}
    rows = []
    rows.append(("did-ok", lambda: "OK" if verify_passport(tok, trust, now=NOW,
                                                           did_documents={did: doc})["subject_did"] == did else "WRONG"))
    rows.append(("did-unresolved", lambda: _code(lambda: verify_passport(
        tok, trust, now=NOW, did_documents={}))))
    rows.append(("did-doc-mismatch", lambda: _code(lambda: verify_passport(
        tok, trust, now=NOW, did_documents={did: {"id": "did:web:x", "verificationMethod": []}}))))
    rows.append(("did-key-not-bound", lambda: _code(lambda: verify_passport(
        tok, trust, now=NOW, did_documents={did: {"id": did, "verificationMethod": []}}))))
    return rows


def case_cnf(k_root, k_agent):
    trust = {"k1": k_root.public_key()}
    tok = issue_passport(k_root, "k1", "agent:2", k_agent.public_key(), "ctrl",
                         ["read"], "sha256:a", now=NOW, ttl=60, jti="c1", cnf=True)
    rows = [("cnf-ok", lambda: "OK" if verify_passport(tok, trust, now=NOW)["cnf"]["jkt"] else "WRONG")]
    body = verify_passport(tok, trust, now=NOW)
    rows.append(("cnf-mismatch", lambda: _signed_code(k_root, {**body, "cnf": {"jkt": "AAA"}}, trust)))
    rows.append(("cnf-malformed", lambda: _signed_code(k_root, {**body, "cnf": "nope"}, trust)))
    return rows


def case_narrow(k_root, k_agent, k_child):
    trust = {"k1": k_root.public_key()}
    pp = issue_passport(k_root, "k1", "agent:root", k_agent.public_key(), "ctrl",
                        ["read", "pay", "admin"], "sha256:a", now=NOW, ttl=60, jti="r1")
    rows = []
    rows.append(("narrow-ok", lambda: "OK" if verify_chain(
        pp, [issue_delegation(k_agent, "agent:root", "agent:child", pub_jwk(k_child.public_key()),
                              ["read"], 30, "r1", now=NOW, parent_scope=["read", "pay"])],
        ["read"], trust, now=NOW)["actor"] == "agent:child" else "WRONG"))
    rows.append(("narrow-inflated", lambda: _code(lambda: verify_chain(
        pp, [issue_delegation(k_agent, "agent:root", "agent:child", pub_jwk(k_child.public_key()),
                              ["read"], 30, "r1", now=NOW,
                              parent_scope=["read", "pay", "admin", "write"])],
        ["read"], trust, now=NOW))))
    rows.append(("narrow-over-ceiling", lambda: _code(lambda: verify_chain(
        pp, [issue_delegation(k_agent, "agent:root", "agent:child", pub_jwk(k_child.public_key()),
                              ["read", "admin"], 30, "r1", now=NOW, parent_scope=["read"])],
        ["read"], trust, now=NOW))))
    # parent_scope is covered by the hop's signature: rewriting it after signing must be a
    # signature failure, not a scope failure - otherwise the declared ceiling is advisory.
    hop = issue_delegation(k_agent, "agent:root", "agent:child", pub_jwk(k_child.public_key()),
                           ["read"], 30, "r1", now=NOW, parent_scope=["read", "pay"])
    rows.append(("narrow-parent-scope-tampered", lambda: _code(lambda: verify_chain(
        pp, [_retag(hop, parent_scope=["read", "pay", "admin"])], ["read"], trust, now=NOW))))
    return rows


def case_issuer(k_root, k_issuer, k_agent, k_issuer2):
    trust = {"root": k_root.public_key()}
    link = issue_issuer_link(k_root, "root", "iss1", k_issuer.public_key(), now=NOW)
    pp = issue_passport(k_issuer, "iss1", "agent:3", k_agent.public_key(), "ctrl",
                        ["read"], "sha256:a", now=NOW, ttl=60, jti="i1")
    rows = [("issuer-ok", lambda: "OK" if verify_passport(
        pp, trust, now=NOW, issuer_chain=[link])["sub"] == "agent:3" else "WRONG")]
    rows.append(("issuer-no-chain", lambda: _code(lambda: verify_passport(pp, trust, now=NOW))))
    rows.append(("issuer-unpinned-root", lambda: _code(lambda: verify_passport(
        pp, {"other": k_root.public_key()}, now=NOW, issuer_chain=[link]))))
    wrong = issue_issuer_link(k_root, "root", "iss2", k_issuer.public_key(), now=NOW)
    rows.append(("issuer-subject-mismatch", lambda: _code(lambda: verify_passport(
        pp, trust, now=NOW, issuer_chain=[wrong]))))
    # three levels: root -> iss1 -> iss2, passport signed by iss2
    l2 = issue_issuer_link(k_issuer, "iss1", "iss2", k_issuer2.public_key(), now=NOW)
    pp3 = issue_passport(k_issuer2, "iss2", "agent:4", k_agent.public_key(), "ctrl",
                         ["read"], "sha256:a", now=NOW, ttl=60, jti="i3")
    rows.append(("issuer-3-level", lambda: "OK" if verify_passport(
        pp3, trust, now=NOW, issuer_chain=[link, l2])["sub"] == "agent:4" else "WRONG"))
    # a repeated signer is a loop, not a longer chain
    loop = issue_issuer_link(k_issuer, "iss1", "iss1", k_issuer.public_key(), now=NOW)
    rows.append(("issuer-loop", lambda: _code(lambda: verify_passport(
        pp3, trust, now=NOW, issuer_chain=[link, loop, loop]))))
    return rows


def _code(fn):
    try:
        fn()
        return "ACCEPTED"
    except Reject as exc:
        return getattr(exc, "code", None) or str(exc)


def _signed_code(k_root, payload, trust):
    from lgd_passport import PASSPORT_TYP, jwt_encode
    return _code(lambda: verify_passport(jwt_encode(payload, k_root, PASSPORT_TYP, "k1"), trust, now=NOW))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", dest="json_out")
    a = ap.parse_args()
    k_root, k_agent, k_child, k_issuer, k_issuer2 = _keys()
    suites = {
        "did": case_did(k_root, k_agent),
        "cnf": case_cnf(k_root, k_agent),
        "narrow": case_narrow(k_root, k_agent, k_child),
        "issuer": case_issuer(k_root, k_issuer, k_agent, k_issuer2),
    }
    expect = {
        "did-ok": "OK", "did-unresolved": "DID_UNRESOLVED",
        "did-doc-mismatch": "DID_DOCUMENT_MISMATCH", "did-key-not-bound": "DID_KEY_NOT_BOUND",
        "cnf-ok": "OK", "cnf-mismatch": "CNF_MISMATCH", "cnf-malformed": "CNF_MALFORMED",
        "narrow-ok": "OK", "narrow-inflated": "SCOPE_ESCALATION",
        "narrow-over-ceiling": "SCOPE_ESCALATION",
        "narrow-parent-scope-tampered": "SIGNATURE_INVALID",
        "issuer-ok": "OK", "issuer-no-chain": "ISSUER_UNTRUSTED",
        "issuer-unpinned-root": "ISSUER_CHAIN_UNTRUSTED",
        "issuer-subject-mismatch": "ISSUER_CHAIN_SUBJECT_MISMATCH",
        "issuer-3-level": "OK",
        "issuer-loop": "ISSUER_CHAIN_LOOP",
    }
    rows, failed = [], 0
    for name, cases in suites.items():
        for cid, fn in cases:
            got = fn()
            ok = got == expect[cid]
            failed += 0 if ok else 1
            rows.append({"id": cid, "suite": name, "ok": ok, "got": got, "expect": expect[cid]})
    for r in rows:
        print("%-4s %-26s %-32s %s" % ("ok" if r["ok"] else "FAIL", r["id"], r["got"], r["expect"]))
    print("BRANCHES %d/%d" % (len(rows) - failed, len(rows)))
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8", newline="\n") as fh:
            json.dump({"rows": rows, "passed": len(rows) - failed, "total": len(rows)},
                      fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.write("\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
