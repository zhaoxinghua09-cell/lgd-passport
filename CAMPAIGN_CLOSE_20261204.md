# Where this stands, and what would move it

Written to close a loop rather than extend it. Every line below is checkable from the repository;
nothing here is a projection.

## Claims, and what backs them

| Claim | Status | Where it is checkable |
| --- | --- | --- |
| 288 predicate cases pass | shown by me, repeatedly | `verify_frozen.py`, CI run 47361947392 |
| 27 COSE carriage cases, 26 pass | shown; the 27th is a corpus defect I reported | `scitt_cose_reader.py`, `probityai/agent-evidence-vectors#821` |
| admission 22/22 in four languages | shown; identical verdicts member by member | `aee_admission_reader.{py,mjs,go}`, `interop/rust/main.rs` |
| negative controls catch 10 kinds of tampering | shown, four languages | `negctl_admission.py` |
| the kit is unaltered since publication | shown by a public timestamp, verified by OpenSSL | `verify/THIRD_PARTY_TOOLCHAIN_20261204.txt` |
| any file the visitor drops is the published one | shown in-browser, no upload | `verify/check-kit.html` |
| independent of the author | **not shown, and cannot be shown by me** | `READERS.md`, first table, empty |
| conformant with RFC 9942/9943 | partly mapped, not certified | `RFC_CONFORMANCE_MAP_20261204.md` |

## The one thing that is not about engineering

Four readers in four languages, all written by one person, are a consistency result. They rule out
transcription errors and language-specific laziness. They do not rule out a misreading of the profile
that all four inherit, because they inherit it from me. Only a reader written by someone who learned
the profile elsewhere can catch that, which is why `READERS.md` counts people and not runs.

## Who was asked, and what came back

| When | Where | Asked for | Reply |
| --- | --- | --- | --- |
| 2026-12-04 | `WEXP-dev/wexp-check#7` | record an outside run of mine in their own ledger | none |
| 2026-12-04 | same thread, named | Mikhail Sergeev, who has done an outside read before | none yet |
| 2026-12-04 | `Laurent-Lemonnier/dps-scitt-decision-layer#15` | one replay, plus two corpus facts | none |
| 2026-12-04 | `.../#16` | a reader entry in their table | none |
| 2026-12-04 | upstream `#817`, `#821` | reader requirements, corpus defect | none |

Five asks in one day, no answers. That is not evidence of disinterest yet — it is one day — but it is
also not a result, and repeating the asks would produce noise rather than progress. So the campaign
stops here except for answering anyone who writes back.

## What would change the verdict

- A `who.json` from someone unconnected: the first table gains a row, and the flat claim becomes an
  evidenced one.
- A failing run from someone unconnected: better still. It would mean the corpus or the profile has a
  reading I missed, which is the failure mode four of my own readers cannot find.
- A named implementer saying "your 26/27 is your bug, not theirs": the same, and `#821` would need
  withdrawing by me, in public.

## What I will not do next

Generate another artifact that makes the same point in a new shape. The kit, the browser check, the
timestamp, the negative controls and the four languages are enough to be tested; more of them raises
the cost of testing without raising the chance of being tested.

Machine-checkable state, as of 2026-12-04: `SHA256SUMS` 37/37, `EXPECTATIONS_FROZEN.json` 34/34,
zip sha256 `38687eeb9288e17f385c548fefee80bfd5164c285a200cc314ff32e4ecd178f1`, timestamp serial
`0xCB3B56B92FA6699CBAB2AFE8F5F10E36BA9DA719`, outside readers 0.
