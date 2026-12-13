# lgd-passport — come and break it

## 2.2.0 — what the passport now states, and what it still does not

Six propositions are implemented on both sides (Python + Node, no shared code): an optional
`subject_did` resolved **offline** against caller-supplied DID documents with key binding; an
explicit `cnf.jkt` holder key; a pinned-root **issuer chain** (two levels); per-hop delegation
narrowing with a stated `parent_scope` checked in both directions; a **tri-state** status verdict
(`VALID` / `REVOKED` / `UNKNOWN`) wired into both admission paths as fail-closed; and fixed
algorithm/encoding rules.

Evidence in this repository: `selftest 33/33`, Node `negctl 8/8`, `zc` 106/106 Python↔Node
`VERDICT MATCH`, and `zc/branches` 14/14 on each side for the four new branches.

Still not true: **external replication is 0**; the 106 fixtures do not cover the new branches (the
branch runners do, first-party); the issuer chain is two levels, not arbitrary depth.

> **RETRACTED 2026-12-04: the "99 suites / 4,261 vectors / 0 disagreements" reading below is withdrawn.**
> The package ships 98 suite directories and the published runner covers 62; the only reproducible reading is **62 suites / 3,249 vectors / 1 disagreement** (a corpus contradiction between CS54 and CS55).
> See `CORRECTION_20261204_RETRACT_99.md` and `RUN_62SPECS_20261204_v7.json`.
An offline verifier and a negative-control vector set for **agent passports**, delegation chains and RFC 9421 signed requests. Two independent implementations (Python and Node, no shared code) that must agree, byte for byte.

The whole point is not that it passes. The point is that **every rejection happens for the stated reason**, and each rejection carries a stable error code — so a negative that fails because the signature is junk is counted as a failure, not as coverage.

## Beyond our own cases: an external corpus, answered

We also answer **other people's** published conformance corpora as an external verifier, and publish every member's expected judgment next to our answer. At `agent-evidence-vectors==0.36.3`: 62 of 62 suites, 2,963 distinct cases answered 3,016 times (one case set is answered on two targets; in five `done-*` families a member yields five or six answers), **0 disagreements**. Replayed on a second machine, block for block — `zc/review_gates/20261201/CROSSHOST_62_20261203.md`.

Every answer so far is ours. External replications: **0**.

On 2026-12-03 the package moved on: `0.39.0` carries **99** suites, of which the set above (pinned `0.36.3`) is 62. We have answered 14 of the 37 new ones so far (476 cases: DNS-AID RRset, RSA DigestInfo, agent-principal binding, status-receipt binding, print witness, delegation chain, key-revocation list, revocation list, capability requirement, catalog trust manifest, lifecycle binding, responsibility escalation, HTX case pairs, AVE id resolution), all at parity with the corpus' `expected`, and the other 35 are listed with the case count each one puts at stake — [`zc/review_gates/20261201/SURVEY_039_20261203.md`](zc/review_gates/20261201/SURVEY_039_20261203.md). The published number stays 62/62 until the gap is closed, and the gap is published, not estimated. That is why the kit exists: one command installs the pinned corpus, fetches this repository at a pinned commit, runs all 62 suites and writes a result file with your host fingerprint; our checker then answers PASS / FAIL / INCOMPLETE, and a record without your name on it returns INCOMPLETE rather than passing. Start here: [`zc/review_gates/20261201/OUTSIDER62_INVITE_20261203.md`](zc/review_gates/20261201/OUTSIDER62_INVITE_20261203.md).

## Run it in 30 seconds

```bash
pip install lgd-passport        # on PyPI since 2026-11-27
lgd-passport selftest           # 33 checks; exit 1 if anything that must fail does not fail
lgd-passport demo               # one positive chain: issue → delegate → verify per request
lgd-passport selftest --json    # machine-readable
lgd-zc                          # 106 conformance cases, Python side + Node side, then VERDICT
# no PyPI? same wheel without the index:
# pip install https://github.com/zhaoxinghua09-cell/lgd-passport/releases/download/v2.0.1/lgd_passport-2.0.1-py3-none-any.whl
# or from this repo: pip install -e .
```

`lgd-zc` (also `python -m lgd_zc`) ships the conformance suite inside the wheel — the 106 cases, the specs and the eight `.mjs` cross-check scripts — so the two-implementation agreement can be reproduced without cloning the repo. It needs `node ≥ 18` on PATH, or pass `--node <path>`.

`MATCH` is not a count comparison. It requires all three: same number of cases (106), the **same case-id sequence** on both sides, and the **same ok flag case by case**. Anything less prints `MISMATCH`. Add `--json receipt.json` to get a machine-readable receipt — per-case results, the divergence list, a sha256 for every case file plus a manifest root hash, and the Python/Node versions — so a third party can check that you ran the same cases and reached the same verdicts, one line at a time.

Node side (no dependencies, Node ≥ 18):

```bash
node js/lgd_passport_ts.mjs negctl   # 8 negative controls on the Node side
node js/lgd_passport_ts.mjs codes         # error-code table, both directions
node js/lgd_passport_ts.mjs checkdata vectors/vector-set-v1.json
python vectors/check_vectors.py         # 43 checks out of the vector set
```

## The transparency-service side, in one command

Separate from the passport verifier, and much smaller to try. A second package in `ts_side/` implements the issuing half of the SCITT architecture — RFC 9162 Merkle tree, signed tree heads and consistency proofs, RFC 9942 receipts, RFC 9943 statements — and then lets other people's code judge the bytes.

```bash
# ts_side-20261205b.zip  (48 files, sha256 6e1af50a44a0a247ee0175d6af9be67e63ca0becab72faadbf9fc6ce6acd2f2d)
unzip ts_side-20261205b.zip && cd ts_side && python run_all.py
```

Fourteen checks, about a minute, Python 3.12+; four are reported as **skipped** rather than passed when Go is absent. Each check is its own process, its own output directory, and prints one `RESULT` line; `_reproduce_work/report.json` records every script's sha256 next to its verdict.

| group | what it actually tests |
|---|---|
| issuing | receipts against the tree they claim to cover; a 65,536-leaf run with 2,048 honest receipts accepted and 256 forged ones rejected |
| proofs | 36 consistency proofs across `(2 ≤ n ≤ 9, first < n)`, subproof edge cases, size forgery refused |
| rules, read line by line | C2SP `tlog-checkpoint` / `tlog-cosignature` v1.1.0 — 17 named refusals (`size-leading-zero`, `base64-not-canonical`, `extension-control-char`, `duplicate-signature`, …) |
| somebody else's code | `golang.org/x/mod/sumdb/note`, `transparency-dev/formats`, `transparency-dev/merkle`, `transparency-dev/witness`, all unmodified |

Two findings came out of the cross-implementation group, both filed rather than asserted:

- **`tree_size` is not authenticated** in an RFC 9942 receipt: `root` sits in the payload, `tree_size` and `leaf_index` sit in the unprotected header. A five-leaf receipt relabelled 6, 7, or 8 still verifies. At `n = 2^k` every index accepts `size + 1`, because the inclusion loop ends when the path is exhausted rather than when the size is. `size_binding.py` carries the two-line fix that closes it, and the Go library reproduces the same acceptance.
- **Two cosignature forms exist in practice.** `transparency-dev/witness` co-signs with `note.Signer.Sign`, producing a 68-byte `0x01` signature; `tlog-cosignature` v1.1.0 describes a 72-byte `0x04` signature with an 8-byte timestamp inside the signed message. Both verify under their own convention, so a verifier implementing one and a witness emitting the other disagree silently. Asked at [C2SP/C2SP#407](https://github.com/C2SP/C2SP/issues/407) and [transparency-dev/witness#652](https://github.com/transparency-dev/witness/issues/652).

Sixteenth check, not in the offline zip because it needs the corpus: `python corpus_check.py` reads `vectors-admission` straight from the published package and runs our reader on all 22 members — `match 22, reason-parity 0, WRONG 0`, with a flipped-expectation control that makes it exit 1.

The attestation item on the conformance map stays **open**: there is no TEE on these machines. What exists is `attest.py`, a verifier with an empty trust store, which refuses an absent bundle, a quote that declares itself simulated, and a quote not bound to this statement and this nonce — so the item is open with a test that fails instead of a blank.

## What it verifies

| Area | What is checked | Failure code (sample) |
|---|---|---|
| Passport | issuer-signature against a pinned public key; `typ`/`alg`; `iat`/`exp`; TTL ceiling 86400 s; key thumbprint binding (RFC 7638) | `SIGNATURE_INVALID`, `TYP_MISMATCH`, `PASSPORT_TTL_EXCEEDED`, `KEY_THUMBPRINT_MISMATCH` |
| Delegation chain | monotone narrowing only (scope subset, `exp` never extended); chain root must match the passport subject | `SCOPE_ESCALATION`, `DELEGATION_EXP_BEYOND_PARENT`, `CHAIN_ROOT_MISMATCH` |
| Signed request | RFC 9421 signature base; required covered components; freshness window ≤ 300 s | `SIGNATURE_HEADERS_MISSING`, `FRESHNESS_WINDOW_EXCEEDED`, `COVERAGE_MISSING` |
| Identifier | `namespace:local` syntax and resolution; malformed vs unresolvable kept apart | `IDENTIFIER_MALFORMED`, `IDENTIFIER_UNRESOLVABLE`, `REGISTRY_ENTRY_INVALID` |
| Revocation / status list | issuer-signed revocation list, freshness by `issued_at + max_age`, local ceiling 3600 s, TSL-shaped bit lists (1/2/4/8 bits, zlib) | `REVOCATION_STALE`, `REVOCATION_MAX_AGE_TOO_LOOSE`, `REVOKED`, `STATUS_LIST_OUT_OF_RANGE` |

No network, no vendor SDK, no issuer callback. Everything the verifier needs is in the bundle plus a pinned key.

## Numbers — and what they are not

- `selftest` **33/33**, cross-implementation parity **106/106**, branch vectors **14/14** each side, vector set **43/43**, error-code agreement **21/21**.
- These are **first-party dry runs** on one machine. They are not third-party testing and this repo does not present them as such. If *you* run it, your receipt counts; mine does not.

## Open invitation: come and break it

Three things you can do without asking me anything:

1. **Send a case.** A passport, a delegation chain, a revoked chain, a signed request — any shape. If I cannot reproduce it, I will say so and paste the exact command I ran.
2. **Ask a question that exposes a gap**, including "your C3 score is empty, why do you still score it".
3. **Run the suite and report what fails.** Wrong-reason failures are the most valuable thing you can send: they are where a test suite silently loses coverage.

Nothing here asks for a review, an endorsement or a number. The only currency is *"this does not work because X"*.

## Boundary

- Not a conformance claim against `@draft-le-agent-passport-00`, APS, WIMSE or any other document. The object model follows the `le` draft; artifacts are not drop-in for any of them.
- Allowed signature set is **EdDSA only**; post-quantum candidates are unimplemented and no PQ claim is made.
- Freshness is verified against a supplied instant; this repo does not demonstrate that a cached revocation answer is rechecked at the moment authority is consumed.
- Test keys are seeded from `sha256("lgd-passport-vector/<role>/v1")` and published on purpose. They carry no authority anywhere.

## Layout

```
src/lgd-passport/        Python implementation (CLI entry: lgd-passport)
js/lgd_passport_ts.mjs   Node implementation (no dependencies)
vectors/               43-check vector set + runner + notes
tools_parity_check.py  cross-implementation parity (11 checks)
docs/                  re-run instructions for a third party
```

Author: Xinghua Zhao (赵兴华), independent researcher — ORCID 0009-0001-0512-1237. No affiliation, no vendor relationship, no funding tied to this work.

License: Apache-2.0.


