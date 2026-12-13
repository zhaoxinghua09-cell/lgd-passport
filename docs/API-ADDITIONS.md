# API additions since 2.0.3 (2026-12-13)

This page exists because the README describes the package as a whole, and the four additions below
change what a caller can ask for. Each entry states what it proves and what it does not.

## 1. `subject_did` + offline resolution

- `issue_passport(..., subject_did="did:web:alice.example")` stores the subject DID. Syntax only,
  no fragment, no whitespace.
- `verify_passport(token, trust, now, did_documents={did: document})` resolves it **offline**
  against documents the caller supplies:
  - no document → `DID_UNRESOLVED`
  - document id ≠ DID → `DID_DOCUMENT_MISMATCH`
  - no `verificationMethod` binds the passport's `key_thumbprint` → `DID_KEY_NOT_BOUND`
- Omit `did_documents` and the old syntax-only behaviour is unchanged.
- **Does not** perform network resolution, and does not claim the document is authoritative.

## 2. `cnf` — the holder key stated, not inferred

- `issue_passport(..., cnf=True)` adds `{"cnf": {"jkt": <RFC 7638 thumbprint>}}`.
- Verification refuses `CNF_MISMATCH` (jkt ≠ bound holder key) and `CNF_MALFORMED`.
- **Does not** replace the request signature; it makes an existing binding explicit.

## 3. `status_tristate` — never fold UNKNOWN into VALID

- `status_tristate(token, trust_roots, index, now, max_age=3600)` returns
  `VALID / REVOKED / UNKNOWN` with a reason.
- Stale beyond `max_age`, untrusted signer, missing `iat`, out-of-range index → `UNKNOWN`.
- TSL draft-21 carries no `max_age` field; the bound is local policy and is echoed in the result.
- `verify_request(..., status=...)` and `verify_chain(..., status=...)` refuse `REVOKED`
  (`REVOKED`) and `UNKNOWN` (`STATUS_UNKNOWN`); `None` keeps the old behaviour.

## 4. Receipts anchored to a signed checkpoint

- `verify_inclusion_receipt(..., trusted_root=..., trusted_size=...)` refuses a proof that reaches
  another root or exceeds the checkpoint size.
- RFC 9942 carries `tree_size`/`leaf_index` in the unprotected header; without a checkpoint the
  receipt proves inclusion in *some* signed tree, not in the one the verifier trusts.

## What none of these establish

- No external replication: the external-replication count is still 0.
- The 106 `zc` fixtures do not exercise the DID/cnf/parent_scope/issuer-chain branches; they are a
  regression result. `zc/branches/run_branches.py` and `run_branches_js.mjs` each cover all four
  with 17 exact-code cases (Python `BRANCHES 17/17`, Node `NODE-BRANCHES 17/17`), including a three-level issuer chain, a repeated-signer loop, and a parent_scope rewritten after signing (SIGNATURE_INVALID).
- No conformance claim against any draft, RFC or ITU-T text.
