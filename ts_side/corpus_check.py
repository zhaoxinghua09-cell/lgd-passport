"""Answer somebody else's corpus with our reader, without their harness.

`run_all.py` deliberately needs no network, and that is why it cannot cover the loudest number in
this repository: 22/22 on the admission corpus. That number was produced by the corpus author's own
runner, so a stranger holding our zip can check everything except the claim we quote most.

This file closes that loop the only way that stays honest: it reads the published corpus files
directly, runs *our* reader on each member as a subprocess, and compares the admission answer with
the manifest's `expected`. No harness, no reference implementation, no network at run time — the
corpus is a directory of JSON and CBOR once unpacked.

  python corpus_check.py                       # corpus from the installed package
  python corpus_check.py --corpus <dir>        # or point at an unpacked corpus
  python corpus_check.py --verbose             # one line per member

Exit 0 when every member's admission answer matches, 1 when one does not, 2 when the corpus is not
here (which is reported as SKIPPED, never as a pass).

Two things it reports separately, on purpose:
  * `admitted` — the normative answer the manifest publishes;
  * `policyCodes` — the reference verifier's own vocabulary, compared as a set. A member whose
    answer matches but whose codes differ is a *reason-parity* datum, not a failure: naming the same
    ground in different words is not a wrong verdict, and this file will not pretend otherwise.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
READER = os.path.join(HERE, "readers", "aee_admission_reader.py")
DEFAULT_CORPUS = "vectors-admission"


def find_corpus(name, explicit):
    if explicit:
        return explicit if os.path.isdir(explicit) else None
    try:
        import agent_evidence_vectors as aev

        cand = os.path.join(os.path.dirname(aev.__file__), "corpora", name)
        if os.path.isdir(cand):
            return cand
    except Exception:
        pass
    for env in ("AEV_CORPUS", "AEE_CORPUS_DIR"):
        p = os.environ.get(env)
        if p and os.path.isdir(os.path.join(p, name)):
            return os.path.join(p, name)
        if p and os.path.isdir(p) and os.path.exists(os.path.join(p, "MANIFEST.json")):
            return p
    return None


def run_member(corpus, vec):
    stmt = os.path.join(corpus, vec["file"])
    pol = os.path.join(corpus, vec["policy"])
    env = dict(os.environ)
    env["AEE_CONSUMER_POLICY"] = pol
    try:
        p = subprocess.run([sys.executable, READER, stmt], capture_output=True, text=True,
                           timeout=120, env=env)
    except Exception as exc:
        return None, "reader-did-not-run: %s" % exc
    out = p.stdout.strip().splitlines()
    if not out:
        return None, "reader-silent rc=%d" % p.returncode
    try:
        return json.loads(out[-1]), ""
    except Exception:
        return None, "reader-output-not-json"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="")
    ap.add_argument("--name", default=DEFAULT_CORPUS)
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()

    corpus = find_corpus(a.name, a.corpus)
    if not corpus:
        print("  corpus: %s — not present on this machine" % a.name)
        print("  to run this: pip install agent-evidence-vectors==0.39.0   (then re-run)")
        print("")
        print("CORPUS SKIPPED corpus-not-present")
        return 2

    man = json.load(open(os.path.join(corpus, "MANIFEST.json"), encoding="utf-8"))
    vectors = man["vectors"]
    agree = reason_parity = wrong = broken = 0
    rows = []
    for vec in vectors:
        got, err = run_member(corpus, vec)
        exp = vec["expected"]
        if got is None:
            broken += 1
            verdict = "NO-ANSWER"
            detail = err
        elif bool(got.get("admitted")) != bool(exp.get("admitted")):
            wrong += 1
            verdict = "WRONG"
            detail = "ours=%s corpus=%s" % (got.get("admitted"), exp.get("admitted"))
        else:
            g = set(got.get("policyCodes") or [])
            e = set(exp.get("policyCodes") or [])
            if g == e:
                agree += 1
                verdict = "match"
                detail = ""
            else:
                reason_parity += 1
                verdict = "reason-parity"
                detail = "only-ours=%s only-corpus=%s" % (sorted(g - e), sorted(e - g))
        rows.append((vec["id"], vec["kind"], verdict, detail, vec.get("label", "")))
        if a.verbose:
            print("  %-18s %-7s %-13s %s" % (vec["id"], vec["kind"], verdict,
                                             (vec.get("label", "") + " " + detail).strip()[:96]))

    total = len(vectors)
    print("")
    print("  corpus   %s  (%s)" % (corpus, man.get("suite", a.name)))
    print("  members  %d  accept %d / reject %d, as published" % (
        total, man.get("counts", {}).get("accept", -1), man.get("counts", {}).get("reject", -1)))
    print("  verdict  match %d   reason-parity %d   WRONG %d   no-answer %d" % (
        agree, reason_parity, wrong, broken))
    print("")
    if wrong:
        print("  Members whose admission answer differs from the manifest — this is the only kind")
        print("  of row that counts as a failure here:")
        for vid, kind, verdict, detail, label in rows:
            if verdict == "WRONG":
                print("    %s %s  %s" % (vid, kind, detail))
    if reason_parity:
        print("  Admission agreed, wording differed (counted, not charged):")
        for vid, kind, verdict, detail, label in rows:
            if verdict == "reason-parity":
                print("    %s  %s" % (vid, detail))
    print("")
    print("  What this is: our reader, answering a corpus we did not write, judged against the")
    print("  answers that corpus publishes. What it is not: independent — the reader and this")
    print("  comparison were written by the same person. An outside answer to the same corpus is")
    print("  the only thing that would make this number mean what it looks like.")
    print("")
    fails = wrong + broken
    print("CORPUS RESULT fails=%d match=%d parity=%d total=%d" % (fails, agree, reason_parity, total))
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
