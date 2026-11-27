# Changelog

## 1.2.0 — 2026-11-27

First public release. Everything below was previously run only on the author's machine; the published numbers remain first-party dry runs.

- Python and Node implementations, no shared code, same semantics.
- `selftest` 30 checks; every negative must fail for the stated reason and carry a stable code.
- Vector set 43 checks: 8 JCS vectors, 1 golden bundle, 21 negatives, 6 identifier-resolution cases, 7 revocation cases, 4 status-list (TSL-shaped) cases.
- Cross-implementation parity 11 checks; error-code agreement 21 codes.
- Absorbed from published drafts: status-list/TSL interop (bit width 1/2/4/8, zlib, out-of-range rejection), identifier-equals-key-thumbprint binding (RFC 7638), passport TTL ceiling 86400 s, local ceiling on revocation-list staleness 3600 s.
- Not implemented, and stated as such: post-quantum candidate algorithms, selective disclosure (SD-JWT), a strong equality between identifier and responsible subject.

## Unreleased

- Nothing yet.
