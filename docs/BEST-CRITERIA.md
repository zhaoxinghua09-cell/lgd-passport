# What "best" means for this passport (2026-12-13)

This page fixes the bar the repository is judged against, so a reader can check each line instead
of trusting an adjective. It is a target, not a claim: items below are marked **have / partial /
missing**, and a missing item is not a pass.

## The bar: six propositions, judged offline by two implementations

With no network, with a pinned trust anchor and a status token supplied, two implementations that
share no code must return the same verdict for each proposition on the same bundle.

| # | Proposition | Here | Evidence |
|---|---|---|---|
| P1 | the subject resolves to a DID | **have (offline)** | `subject_did` syntax + `resolve_did()` against caller-supplied documents + `verificationMethod` key binding; no network resolution by design |
| P2 | the holder proves possession through `cnf` | **missing** | no key binding beyond the pinned issuer key |
| P3 | the issuer chains to a trust anchor | **partial** | pinned key only; no chain |
| P4 | delegation narrows per hop | **partial** | narrowing rules exist; no per-hop subset proof |
| P5 | status is inside its freshness window | **have** | `status_tristate()` returns VALID/REVOKED/UNKNOWN with a local `max_age`; `verify_request` and `verify_chain` fail closed |
| P6 | algorithm and encoding are fixed | **have** | EdDSA only; shortest-form CBOR enforced |

The two-implementation agreement that does exist today (`selftest` 33/33, Node `negctl` 8/8,
`zc` 106/106 MATCH) covers P6 and parts of P3/P4. **The new branches (DID resolution, cnf,
parent_scope, issuer chain) are not covered by the 106 fixtures**; `zc/branches/run_branches.py`
and `run_branches_js.mjs` each add 17 cases (`BRANCHES 17/17`, `NODE-BRANCHES 17/17`); the issuer chain accepts three levels and refuses a repeated signer (`ISSUER_CHAIN_LOOP`), and rewriting a signed `parent_scope` is `SIGNATURE_INVALID` rather than a scope error. Everything
here is first-party; external replication is **0**.

## Three gaps that no published standard closes for us

A standards sweep on 2026-12-13 found no normative answer for these, so they must be built here
and stated as profiles rather than claimed as conformance:

1. **Offline status freshness.** Token Status List is still draft-21 (`blocked: Final Approval
   Pending`); Bitstring Status List is a W3C REC but for VC-DM; the two do not interoperate. There
   is **no standard `max_age`**. Build: a signed status bundle, a profile-local `max_age`, and
   negative controls for expired / revoked / unknown.
2. **Per-hop delegation narrowing.** RFC 8693 `act` is historical only, RFC 9396 gives structure
   without a subset algorithm, identity chaining downscopes at the AS. There is no per-hop subset
   proof. Build: a delegation chain plus a structural subset algorithm plus positive and negative
   vectors.
3. **Agent identity binding.** DID/VC name a subject; WIMSE/SPIFFE name a workload; nothing binds
   the agent instance, model version and runtime attestation to the holder key. Build: a binding
   profile that carries `versions` and `sbom_sha256` next to `cnf`.

## Compatibility rule

The record schema is strict (`additionalProperties: false`). Adding any field above requires a
schema version bump **and** a validator that accepts both versions; a new record validated by an
old reader must fail loudly, not silently pass.

## What this page does not establish

- It does not claim conformance with `draft-le-agent-passport`, APS, WIMSE, or any ITU-T text.
- It does not claim external verification; the external-replication count stays where the
  repository says it is.
