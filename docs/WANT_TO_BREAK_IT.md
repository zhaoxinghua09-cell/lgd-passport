# Read this before you run anything

You are here to try to **prove this wrong**, not to confirm it. That is the job. A receipt that says "all green" and nothing else is worth less than one that says "case 17 fails, and it fails for the wrong reason".

## Four ways in, increasing effort

1. **Run the numbers yourself.**
   ```bash
   pip install lepassport && lepassport selftest
   node js/lepassport_ts.mjs selftest
   python vectors/check_vectors.py
   python tools_parity_check.py
   ```
   Expected: 30/30 Python, 30/30 Node, 43/43 vectors, 11/11 parity — all exit 0. If any differs, that difference is the report.

2. **Attack the doctrine.** Every negative must fail *for the stated reason*, with a stable code. Find a vector that fails earlier than the rule it names, and you have found a place where this suite reports coverage it does not have. `keyid-impostor` is the documented example of what that looked like before it was fixed (it used an all-zero signature, died on the signature, and never reached the rule).

3. **Bring your own case.** A passport, a chain, a revocation list, a signed request — any shape, any instant. If it does not reproduce here, that fact is the value.

4. **Break the parity claim.** The two implementations share no code. Find one input where Python and Node disagree on verdict or code, and the 11/11 is worth nothing until explained.

## What a useful receipt contains

- who ran it (name or handle, your choice), machine and runtime versions
- the exact commands, in order, and the reading for each
- **where you think it is wrong**, including "could not reproduce at all"
- anything you would not sign your name under

## What is deliberately not claimed

- No conformance to any draft. The object model follows `draft-le-agent-passport-00`; artifacts are not drop-in for APS or WIMSE.
- EdDSA only; no post-quantum path.
- No boundary-freshness proof: freshness is checked against a supplied instant, not at the moment authority is consumed.
- Test keys are published on purpose and carry no authority.

## Files

| Path | What |
|---|---|
| `src/lepassport/` | Python implementation (CLI: `lepassport`) |
| `js/lepassport_ts.mjs` | Node implementation, no dependencies |
| `vectors/vector-set-v1.json` | 43 checks: 8 JCS, 1 golden bundle, 21 negatives, 6 identifier, 7 revocation, 4 status-list |
| `vectors/check_vectors.py` | runner |
| `tools_parity_check.py` | 11 cross-implementation checks |

Contact: open an issue. There is no private channel, and a public thread is the point.
