# Readers of this repository

Who, other than the author, has run a verifier on these records, with the implementation and commit so anyone can run it again. Modelled on the registry kept by `Laurent-Lemonnier/dps-scitt-decision-layer` (`READERS-AND-WITNESSES.md`), which was started during the IETF 127 hackathon — not copied, but the shape is theirs and it is a better shape than prose.

**The honest state of this table: nobody outside yet.** It is published empty rather than filled with the author's own runs described in the third person. A registry that begins with a self-read row is not a registry.

## Outside readers

| Reader | Implementation and commit | Records read | Result and limits |
|---|---|---|---|
| — | — | — | No outside reader yet, as of 2026-12-04 |

## Author's own readings, recorded so they are not mistaken for the above

| Who | Implementation and commit | Records read | Result and limits |
|---|---|---|---|
| Xinghua Zhao (author) | fork `LGD-Eval/lgd-passport`, `kit-replay.yml` at `a52a51ed`, GitHub Actions run [47364480625](https://github.com/LGD-Eval/lgd-passport/actions/runs/47364480625) | `interop-kit-cose-r12.zip`, 19,951,654 B, sha256 `38687eeb…78f1` | Both runners green; `who.json` written on both; `288/288`, `26/27`, `22/22`, `22/22`; `verify_frozen` exit 0. **Second account of the author, on rented infrastructure** — a smoke test of the replay path, not an outside reading. `relationship` in the receipt says exactly this. |
| Xinghua Zhao (author) | GitHub Actions run [47364253697](https://github.com/zhaoxinghua09-cell/lgd-passport/actions/runs/47364253697), `kit-replay.yml` at `a52a51ed` | same zip | main-branch run, both runners green. Author's own workflow: a neutral machine, not a third party. |
| Xinghua Zhao (author) | `interop/read_one_chain.py` at `5b7471e2`, result in `interop/READ_ONE_CHAIN_RESULT_20261204.txt` | the five Signed Statements of `Laurent-Lemonnier/dps-scitt-decision-layer` at `e444fffb`, `interop/one-chain/registration/` | 15 checks per file, no differences; entry ids and Sig_structure digests match the README. This is us reading *them* — the reciprocal direction. Submitted to their registry as their issue #16. |

## Requests outstanding

| Where | Asked on | Reply |
|---|---|---|
| `WEXP-dev/wexp-check` #7 comment | 2026-12-04 | none |
| `Laurent-Lemonnier/dps-scitt-decision-layer` #15 | 2026-12-04 | none |

## What would put a name in the first table

A run of `interop-kit-cose-r12.zip` — locally with `run.sh` / `run.ps1`, or in a fork of this repository with the included workflow — by someone who did not write it, with `who.json` posted and the limits they choose to state. The number that matters, **outside readings of this repository: 0**, moves by one each time. Nothing else moves it.

If a reading disagrees, it goes in the table with the disagreement, not in a paragraph explaining why it is probably an environment problem.
