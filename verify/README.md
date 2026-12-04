# Verify the kit without installing anything

`check-kit.html` is one file. Open it in a browser, drop `interop-kit-cose-r12.zip` on it, and it
recomputes the digests from the bytes in your tab: WebCrypto for SHA-256, `DecompressionStream`
for deflate. No server, no upload, no dependency, no network request after the page loads.
Live copy: https://4mhpq75av81v1.doubao.link/app/app_17kb3rjxtv — the file here is the same bytes.

What it checks, in order:

1. the archive's SHA-256 against the value in the release notes (the only anchor outside the kit);
2. all 37 lines of `SHA256SUMS`, recomputed from the archive;
3. all 34 file digests in `EXPECTATIONS_FROZEN.json`, recomputed from the archive.

What it does **not** do: run a reader. It establishes that the file is the one that was published and
that nothing inside it moved. It says nothing about whether the 288 cases pass — that is what
`run.sh` plus `receipt.py` are for.

## Tests

```
python make_doctored.py interop-kit-cose-r12.zip kit_doctored.zip   # 22/22 -> 21/22 in one file
node test_core.mjs  interop-kit-cose-r12.zip kit_doctored.zip       # core, three cases
node test_page.mjs  interop-kit-cose-r12.zip kit_doctored.zip       # the page's own script, stub DOM
```

Expected: `RESULT clean=true doctored_caught=true wrong_hash_caught=true` and
`RESULT page_logic=ok`, both exit 0. Seen on Node 22 under Linux and Windows, 2026-12-04.

`test_page.mjs` runs the `<script>` taken from `check-kit.html` itself, so it tests what ships rather
than a copy. `core.js` is the same code, kept separate so it can be unit-tested.

## Check the timestamp with OpenSSL, not with our code

```
openssl ts -verify -in expectations.tsr -data EXPECTATIONS_FROZEN.json \
  -CAfile /etc/ssl/certs/ca-certificates.crt
```

prints `Verification: OK` on Debian/Ubuntu, and fails with `message imprint mismatch` if a single
byte of the frozen file changes. The kit ships the signer certificate (`tsa_cacert.pem`) but not its
issuers, so `-CAfile tsa_cacert.pem` alone returns `unable to get issuer certificate`; either use the
system store, or pass `verify/sectigo-tsa-chain.pem` with `-untrusted`. The chain there is
Sectigo Public Time Stamping Signer R37 -> CA R41 -> Root R46, fetched from Sectigo's AIA.
