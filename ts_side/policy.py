"""Transparent policy: a statement says which policy judged it, and that claim can be checked.

Three things RFC 9943 lists that were still missing here: policy transparency, the policy in force at a
given time, and bootstrap (a statement issued before any policy existed). This file does those three.

Design, small on purpose:

  - the registry is append-only; each entry is a canonical JSON policy document;
  - a statement carries, in its protected header, the size of the policy log at issue time, the entry
    index, and the digest of the document that judged it;
  - a reader can then answer two different questions and must not confuse them:
      * which policy judged this statement?      -> inclusion of that leaf in the root the reader trusts
      * was that policy in force at that time?   -> effective_from <= verification time
  - a statement issued before any policy can exist is marked bootstrap, not "policy optional".
"""
import hashlib
import json
import os
import sys

import cbor2

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ts_issuer as ts

L_POLICY = 70002
CBOR_SIZE, CBOR_INDEX, CBOR_DIGEST = 1, 2, 3


def canon(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def digest(doc):
    return hashlib.sha256(canon(doc)).digest()


class Registry:
    def __init__(self):
        self.docs = []
        self.hashes = []
        self.seen = set()

    def register(self, doc, effective_from):
        if "policy_id" not in doc:
            raise ValueError("policy needs policy_id")
        if doc["policy_id"] in self.seen:
            raise ValueError("policy_id already registered")
        full = dict(doc)
        full["effective_from"] = effective_from
        if not self.docs and "bootstrap_ok" not in full:
            raise ValueError("first policy must declare bootstrap_ok")
        self.docs.append(full)
        self.hashes.append(ts.leaf_hash(canon(full)))
        self.seen.add(full["policy_id"])
        return len(self.docs) - 1

    def root(self, size=None):
        size = len(self.hashes) if size is None else size
        return ts.mth(self.hashes[:size])

    def binding(self, index):
        if index < 0 or index >= len(self.docs):
            raise ValueError("no such policy")
        return len(self.hashes), index, digest(self.docs[index])

    def in_force_at(self, when):
        best = None
        for i, d in enumerate(self.docs):
            if d["effective_from"] <= when:
                if best is None or d["effective_from"] >= self.docs[best]["effective_from"]:
                    best = i
        return best


def binding_cbor(binding):
    size, index, dig = binding
    return cbor2.dumps({CBOR_SIZE: size, CBOR_INDEX: index, CBOR_DIGEST: dig}, canonical=True)


def _verify_inclusion(leaf, index, size, path, root):
    """RFC 9162 2.1.3.2, written out rather than trusted."""
    if index >= size or size == 0:
        return False
    fn, sn = index, size - 1
    r = leaf
    for p in path:
        if fn == sn or fn % 2 == 1:
            r = ts.node_hash(p, r)
            while fn % 2 == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = ts.node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return r == root


def statement_with_policy(service, registry, index, issuer_label, subject, body):
    size, idx, dig = registry.binding(index)
    return ts.make_statement(service, service.key, issuer_label, subject, body,
                             extra_prot={L_POLICY: binding_cbor((size, idx, dig))})


def check_binding(statement_bytes, docs, hashes, trusted_root):
    """Resolve a statement's policy claim against a root the caller already trusts."""
    tag = cbor2.loads(statement_bytes)
    if not hasattr(tag, "tag") or tag.tag != 18:
        return False, "not-a-statement", ""
    prot = cbor2.loads(tag.value[0])
    if L_POLICY not in prot:
        return False, "policy-absent", ""
    try:
        b = cbor2.loads(prot[L_POLICY])
        size, index, want = b[CBOR_SIZE], b[CBOR_INDEX], b[CBOR_DIGEST]
    except Exception:
        return False, "policy-binding-malformed", ""
    if size > len(hashes):
        return False, "policy-not-in-log", ""
    if index >= size:
        return False, "policy-index-out-of-range", ""
    if digest(docs[index]) != want:
        return False, "policy-digest-mismatch", ""
    path = ts.inclusion_path(hashes[:size], index)
    if not _verify_inclusion(hashes[index], index, size, path, trusted_root):
        return False, "policy-not-included", ""
    return True, "ok", docs[index]["policy_id"]


def selftest():
    lines, fails = [], 0

    def say(ok, what, detail=""):
        nonlocal fails
        fails += 0 if ok else 1
        lines.append("  %-58s %-24s %s" % (what, detail, "ok" if ok else "UNEXPECTED"))

    reg = Registry()
    reg.register({"policy_id": "aee-policy-v1", "accept": ["scitt-cose"], "bootstrap_ok": True}, 1000)
    reg.register({"policy_id": "aee-policy-v2", "accept": ["scitt-cose", "admission"]}, 2000)
    reg.register({"policy_id": "aee-policy-v3", "accept": ["admission"]}, 3000)
    say(len(reg.docs) == 3, "three policies registered", "v1 v2 v3")
    say(reg.root() != reg.root(2), "root moves as the policy log grows", reg.root()[:6].hex())

    svc = ts.TransparencyService()
    stmt, _ = statement_with_policy(svc, reg, 1, "ts.example", "11" * 32, {"n": 1})
    ok, code, pid = check_binding(stmt, reg.docs, reg.hashes, reg.root())
    say(ok and pid == "aee-policy-v2", "statement names the policy that judged it", code)

    ok2, code2, _ = check_binding(stmt, reg.docs, reg.hashes, reg.root(1))
    say(not ok2 and code2 == "policy-not-included", "same statement, root from before it", code2)

    docs2 = list(reg.docs)
    docs2[1] = dict(docs2[1], accept=["admission"])
    ok3, code3, _ = check_binding(stmt, docs2, reg.hashes, reg.root())
    say(not ok3 and code3 == "policy-digest-mismatch", "document edited under the same slot", code3)

    plain, _ = ts.make_statement(svc, svc.key, "ts.example", "11" * 32, {"n": 1})
    ok4, code4, _ = check_binding(plain, reg.docs, reg.hashes, reg.root())
    say(not ok4 and code4 == "policy-absent", "statement with no policy binding", code4)

    say(reg.in_force_at(1500) == 0 and reg.in_force_at(2500) == 1 and reg.in_force_at(3500) == 2,
        "in force at 1500 / 2500 / 3500", "v1 / v2 / v3")
    say(reg.in_force_at(999) is None, "before the first policy", "None")

    reg.register({"policy_id": "aee-policy-v4", "accept": ["admission"]}, 4000)
    say(reg.in_force_at(3500) == 2, "registered but not yet effective", "v3 still in force")

    try:
        Registry().register({"policy_id": "x"}, 0)
        say(False, "first policy without bootstrap_ok", "accepted")
    except ValueError:
        say(True, "first policy without bootstrap_ok", "refused")

    try:
        reg.register({"policy_id": "aee-policy-v2"}, 5000)
        say(False, "re-registering a policy_id", "accepted")
    except ValueError:
        say(True, "re-registering a policy_id", "refused")

    # inclusion must break when the leaf is not the one the path was built for
    path = ts.inclusion_path(reg.hashes[:3], 1)
    say(not _verify_inclusion(reg.hashes[0], 1, 3, path, reg.root(3)), "wrong leaf against a real path", "rejected")

    lines.append("")
    lines.append("  Three items on the not-implemented list — policy transparency, policy in force at a")
    lines.append("  time, bootstrap — now have code and named refusals. 'Included' and 'in force then' are")
    lines.append("  kept apart, because a policy can be in the log and still be newer than the statement.")
    lines.append("")
    lines.append("  Not settled: no third party signs this policy log, and it lives in one process. A log")
    lines.append("  nobody audits is a promise, not a proof.")
    lines.append("")
    lines.append("RESULT fails=%d" % fails)
    return "\n".join(lines), fails


if __name__ == "__main__":
    text, f = selftest()
    print(text)
    sys.exit(0 if f == 0 else 1)
