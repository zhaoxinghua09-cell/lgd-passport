# Canonical repository and the eval-account fork (2026-12-13)

## Decision

**Canonical: `zhaoxinghua09-cell/lgd-passport`** (this repository).

Reasons, each checkable rather than asserted:

- PyPI metadata points here (`project_urls.Homepage` in 2.0.3);
- the replay invitations and their status live here (issues #2/#3/#4);
- every commit after 2026-12-06 landed here, including 2.1.0;
- the other copy, `LGD-Eval/lgd-passport`, is a **fork** (`fork: true`) whose only activity is
  2026-12-04 → 2026-12-06.

## The fork is not a stale copy — it has its own work

`git merge` between the two fails with **"refusing to merge unrelated histories"**: the fork does
not share this repository's commit graph, so a merge would also have to decide which side owns
files it never saw.

Commits present on the fork and absent here (fork head `dbdf36e`, 2026-12-06):

```
dbdf36e docs(review-gates): AITB gate receipt for the 2026-12-06 package
cd905ef fix(review-gates): verify RFC3161 stamps on machines without openssl
76b2f52 interop: note on the clock self-check and what it cannot say
2e15251 review_gates: register corpus_clock_selftest in run_all
dae0334 review_gates: add corpus_clock_check (own CBOR codec, 6 selftest cases)
```

## What convergence requires

1. **Cherry-pick, not merge.** Replay `dae0334..dbdf36e` onto this line one commit at a time,
   resolving against the 2.1.0 tree (the fork predates `subject_did`, tri-state status and the
   Node mirror).
2. **Then fast-forward the fork.** After the parent has the commits, `LGD-Eval/lgd-passport` can
   be reset to this head (or re-forked); it then stops diverging.
3. **Do not delete the fork before step 2.** Its five commits have no other copy.

## What this page does not establish

- It does not claim the fork's work is correct; only that it exists and must not be dropped.
- It does not claim the two repositories agree today. They do not: this one is at 2.1.0, the fork
  is at `dbdf36e`.

## Status, 2026-12-13

- The five commits were cherry-picked onto this line and landed as `db45375`; `selftest` 33/33 and
  `zc` CASE-LEVEL 106/106 still pass after the replay.
- **Pushing the result back to the fork failed with `permission denied`**: the ssh key available
  here is not authorised for the `LGD-Eval` account. Nothing was force-pushed, so the fork's
  history is unchanged and its five commits remain at `dbdf36e`.
- Convergence therefore needs one of: the eval account's credential, or the fork owner resetting
  `LGD-Eval/lgd-passport` to this head. Until then, "two copies agree" is false and is not claimed.
