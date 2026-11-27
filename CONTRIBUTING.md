# Contributing — the one rule that matters

**A rejection for the wrong reason is a failure, not a pass.**

If a vector expects `SCOPE_ESCALATION` and the implementation rejects it earlier with `SIGNATURE_INVALID`, that is a failing test. It reports coverage where there is none. Do not "fix" a negative by loosening the assertion; fix the vector so it reaches the rule under test (usually by re-signing with the correct key so the signature is not the defect).

This applies to me first. If you find a place where my own suite does this, that is the most useful issue you can open.

## What to send

- **A case.** A passport, a delegation chain, a revoked chain, a signed request — any shape. Include the instant you verified at.
- **A question that exposes a gap.** "Your C3 score is empty, why do you still score it" is a legitimate question.
- **A failing run.** Paste the command, the environment, and the output. I will not ask for your private data.

Use the issue templates; they exist so that a case arrives with the three things needed to reproduce it.

## What I will not do

- Merge anything you did not write yourself, or that I cannot re-run.
- Turn your receipt into "third-party testing" — receipts are named by whoever ran them, and mine are labelled first-party dry runs.
- Claim conformance to any draft. The object model follows `draft-le-agent-passport-00`; that is all.

## Practical

- Python ≥ 3.9, `cryptography`; Node ≥ 18 for the JS side (no dependencies).
- Before sending a PR: `lepassport selftest`, `python vectors/check_vectors.py`, `node js/lepassport_ts.mjs selftest`, `python tools_parity_check.py`. All four must exit 0.
- Test keys are seeded from `sha256("lepassport-vector/<role>/v1")` and published on purpose. Do not introduce random keys into the vector set — the whole set must regenerate byte-identically.
