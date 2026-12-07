# Readers of this repository

Who, other than the author, has run a verifier on these records, with the implementation and commit so anyone can run it again. Modelled on the registry kept by `Laurent-Lemonnier/dps-scitt-decision-layer` (`READERS-AND-WITNESSES.md`), which was started during the IETF 127 hackathon — not copied, but the shape is theirs and it is a better shape than prose.

**The honest state of this table, as of 2026-12-05: one outside reader, and he found the kit's claim false.** The row below is his record, not a paraphrase of it, and the three findings are listed because a reading that only confirms is worth less than one that breaks something.

## Outside readers

| Reader | Implementation and commit | Records read | Result and limits |
|---|---|---|---|
| Mikhail Sergeev (`MikhailSergeev369`, maintainer of `WEXP-dev/wexp-check`) | `interop-kit-cose-r12.zip`, 19,951,654 B, sha256 `38687eeb…78f1`; his working tree at `WEXP-dev/wexp-interop` `8dcb8965` | the four corpus layers of this kit, on local Linux **and** on GitHub Actions (his run [47394270351](https://github.com/WEXP-dev/wexp-interop/actions/runs/47394270351)) | Reproduced `288/288`, `26/27`, `22/22`, `22/22` and the frozen per-case projection in both environments; `SHA256SUMS` and the 34 pinned hashes unchanged. Found three things wrong with the kit's own claims (below). His own stated limit: **non-blind, prior collaboration disclosed, one operator across the two environments** — a maintainer-side check of reproducibility, not an independent implementation, and not evidence about the 19 November run. Report: [`docs/reproductions/zhao-r12-2026-12-04`](https://github.com/WEXP-dev/wexp-interop/tree/8dcb8965355cb891072f232dd0371273939cafc1/docs/reproductions/zhao-r12-2026-12-04). |
| Andrii Sparysh (`andreysparish`, `Assault-Consulting/Palimpsests`) | written from `profiles/scitt-cose.md` at v0.39.0 and the RFCs it cites, in a session given neither our kit, notes, manifest nor #821/#833; verifier `87d2391b…` and verdicts `681a2169…` frozen before scoring; his reading is [#438](https://github.com/Assault-Consulting/Palimpsests/pull/438) | the 27 members of the `0.39.0` corpus, once, on his own machine | `24/27` pass under the corpus harness. Agrees with our `per_case_sha256` on 25 members (incl. `vc1d2e16ca13eaeb3` = valid); differs on 2 **codes only** — `vacced92411f5ac61` (alg -7) he calls `algorithm-deprecated`, `va6a19109d269c858` he calls `receipt-root-divergence`. He also records three places where the profile disagrees with RFC 9942/9943 (no `iss`/`sub` in receipts; `kid` not REQUIRED; empty inclusion path). **This reading contests two of our 26/27.** |

### What that reading cost us

1. **`run.sh` did not write `who.json`.** The reviewer's snapshots record `who_json_exists: false` in both environments: the script ran neither `receipt.py` nor `verify_frozen.py`. Our README and our 2026-12-04 comment both said one command produced it. They were wrong. Fixed in r13 — both drivers now run the closing steps and exit nonzero if they fail.
2. **Exit 0 was not a success criterion.** `run.sh` had no `pipefail` and ended its last step with `|| true`; `run.ps1` ended with an unconditional `exit 0`. A green status therefore said less than readers would assume. Fixed in r13.
3. **Our diagnosis of the carriage case was imprecise.** We wrote that `vc1d2e16ca13eaeb3` had the sign of `exp` inverted. The reviewer located the actual cause: generator and checker share `NOW_EPOCH = 1789041600`, one day later than the fixture time the case parses to (`1788955200`), so the comparison is against the wrong clock rather than a flipped subtraction. Same contradiction, better cause; we take his.

The record of r12 is unchanged. r13 does not make r12's false sentence true.

## Author's own readings, recorded so they are not mistaken for the above

| Who | Implementation and commit | Records read | Result and limits |
|---|---|---|---|
| Xinghua Zhao (author) | fork `LGD-Eval/lgd-passport`, `kit-replay.yml` at `a52a51ed`, GitHub Actions run [47364480625](https://github.com/LGD-Eval/lgd-passport/actions/runs/47364480625) | `interop-kit-cose-r12.zip`, 19,951,654 B, sha256 `38687eeb…78f1` | Both runners green; `who.json` written on both; `288/288`, `26/27`, `22/22`, `22/22`; `verify_frozen` exit 0. **Second account of the author, on rented infrastructure** — a smoke test of the replay path, not an outside reading. `relationship` in the receipt says exactly this. |
| Xinghua Zhao (author) | GitHub Actions run [47364253697](https://github.com/zhaoxinghua09-cell/lgd-passport/actions/runs/47364253697), `kit-replay.yml` at `a52a51ed` | same zip | main-branch run, both runners green. Author's own workflow: a neutral machine, not a third party. |
| Xinghua Zhao (author) | `interop/read_one_chain.py` at `5b7471e2`, result in `interop/READ_ONE_CHAIN_RESULT_20261204.txt` | the five Signed Statements of `Laurent-Lemonnier/dps-scitt-decision-layer` at `e444fffb`, `interop/one-chain/registration/` | 15 checks per file, no differences; entry ids and Sig_structure digests match the README. This is us reading *them* — the reciprocal direction. Submitted to their registry as their issue #16. |
| Xinghua Zhao (author) | `interop-kit-cose-r13.zip`, 20,026,915 B, sha256 `745fe844…9ddf`, clean unzip on Linux/Python 3.12.11 | four corpus layers + closing steps | `exit 0`, `who.json` present, `kit_sha256sums_all_ok: true`, `verify_frozen exit=0`. Author's run of the r13 driver, done to check the fix; not a reading. |

## Requests outstanding

| Where | Asked on | Reply |
|---|---|---|
| `WEXP-dev/wexp-check` #7 comment | 2026-12-04 | **answered 2026-12-04 18:29 UTC** — r12 replayed, three findings; see the row above |
| `Laurent-Lemonnier/dps-scitt-decision-layer` #15 | 2026-12-04 | none |
| `C2SP/C2SP` #407, `transparency-dev/witness` #652, `transparency-dev/merkle` #275 | 2026-12-05 | none |
| `action-state-group/capsule-anchor` [#155](https://github.com/action-state-group/capsule-anchor/issues/155) | 2026-12-05 | **answered 2026-12-05 05:59 UTC** — signed bytes published (`docs/verify-sth.md`, `testdata/sth-golden.json`), mislabel tracked in #156; **we verified the golden STH offline: PASS**, and `Z`→`+00:00` is exactly the byte we missed. Prior text: none — reports that `/anchor/sth` cannot be verified from published material alone (12 signing inputs tried, all fail); asks for the signed byte range, and offers the r13 kit in the other direction |
| `Assault-Consulting/Palimpsests` [#436](https://github.com/Assault-Consulting/Palimpsests/issues/436) | 2026-12-05 | **answered 2026-12-05 19:02 UTC** — an independent reading in #438, 24/27, differing from us on two codes; see the row above. Prior text: none — outside reading offered to a reader who has published two per-case readings incl. OTS anchoring |
| `diggertydog/verdict-record-test-vectors` [#6](https://github.com/diggertydog/verdict-record-test-vectors/issues/6) | 2026-12-05 | none — per-case reading offered in the record shape that repository already publishes |
| `WEXP-dev/wexp-check` #7, comment [7432326090](https://github.com/WEXP-dev/wexp-check/pull/7#issuecomment-7432326090) | 2026-12-05 | none — r13's changes recorded against his three findings; no re-run requested |
| `Laurent-Lemonnier/dps-scitt-decision-layer` [#16](https://github.com/Laurent-Lemonnier/dps-scitt-decision-layer/issues/16), comment [7474704462](https://github.com/Laurent-Lemonnier/dps-scitt-decision-layer/issues/16#issuecomment-7474704462) | 2026-12-07 | none — reciprocal offer only: the r13 kit posted in the thread where we answered their five Signed Statements; no review requested |

## What would put another name in the first table

A run of `interop-kit-cose-r13.zip` — locally with `run.sh` / `run.ps1`, or in a fork of this repository with the included workflow — by someone who did not write it, with `who.json` posted and the limits they choose to state. The number that matters, **outside readings of this repository: 1**, moves by one each time.

That one reading was enough to falsify a sentence this repository had repeated for a day. A second one, from someone with no prior contact, is the only thing that would make the number mean what the table implies.

If a reading disagrees, it goes in the table with the disagreement, not in a paragraph explaining why it is probably an environment problem.
