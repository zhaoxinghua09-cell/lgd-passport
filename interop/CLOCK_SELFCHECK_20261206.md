# A clock self-check for statement corpora — why it exists, what it can and cannot say

Date: 2026-12-06. Instrument: `zc/review_gates/20261201/corpus_clock_check.py`, registered as
`corpus_clock_selftest` in `run_all.py` (item 24). CI receipt: workflow `review-gates`,
run [47652614891](https://github.com/LGD-Eval/lgd-passport/actions/runs/47652614891),
`RESULT PASS 24/24`, 10 steps, 0 failed.

## The failure mode it looks for

A corpus is built by a generator; it is judged by a checker. If both read the same hand-typed
constant for "now", a slip in that constant is invisible from the inside: the checker agrees with
the bytes it was built alongside, every case passes, and the expectation "this statement is
expired" can sit next to a statement whose expiry is in the *future* at the only instant the case
declares — its own `verificationTime`.

Nothing in a green run shows this. It only shows up when a reader uses the instant the member
declares instead of the clock the generator carried. That is the whole reason this check exists:
it is a second, dumber opinion about the ordering of timestamps, holding no clock of its own.

## What it asserts

For each member, take that member's `verificationTime` as the reference instant:

- **R3 (fault)** — a receipt's CWT `iat` is after that instant. Holding a receipt means the
  statement was registered; registration cannot happen after the relying party verified it.
- **R1 (record only)** — the statement's `exp` is after that instant. A fault only if the case
  declares "expired"; without a manifest the instrument records and does not judge.
- **R2 (record only)** — `nbf` is after that instant. For a "not yet valid" case this is the point.
- **R4 (fault)** — one family carrying more than one distinct receipt `iat`: two clocks present.

`R1`/`R2` are deliberately not faults on their own. A first version of this instrument judged them
as faults and immediately produced a false positive on a case whose whole purpose is to be invalid
a year from now. The rule that survived is the one that is true regardless of what a case intends:
a receipt cannot be issued after the moment it is being checked.

## How to run it

```bash
python corpus_clock_check.py --dir <statements dir> --out receipt.json
python corpus_clock_check.py --selftest      # 6 cases: positive, and the negative must go red
```

It carries its own CBOR codec (no `cbor2`), emits a receipt keyed by corpus SHA-256, and exits
non-zero when a fault is found. The self-test builds its fixtures at run time, so no third party's
bytes are vendored here.

## Limits

- It says nothing about signatures, inclusion proofs, or whether a verdict is correct. It only
  orders timestamps.
- `R1`/`R2` without a manifest are observations, not findings.
- A green run here does not certify a corpus. A red run is evidence of one specific inconsistency,
  not of bad faith or of a broken product.
- `PASS 24/24` is our own checks running on GitHub-hosted runners. That is automated
  infrastructure, not a third party: the checks prove they run the same way on a clean machine,
  not that anyone independent has verified them.
