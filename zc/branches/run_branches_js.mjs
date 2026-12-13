import crypto from "node:crypto";
process.env.LGD_NO_CLI = "1";
const { verifyPassport, jwtEncode, jwkThumbprint, PASSPORT_TYP } =
  await import("../../js/lgd_passport_ts.mjs");

const NOW = 1000;
const mk = () => crypto.generateKeyPairSync("ed25519");
const jwk = (pub) => pub.export({ format: "jwk" });
const issuer = mk(); const agent = mk();
const agentJwk = jwk(agent.publicKey); const thumb = jwkThumbprint(agentJwk);
const base = (extra = {}) => ({ iss: "https://i", sub: "agent:1", agent_jwk: agentJwk,
  key_thumbprint: thumb, controller: { id: "c" }, build: { digest: "sha256:a" },
  scope: ["read"], iat: NOW, exp: NOW + 60, jti: "x", ...extra });
const sign = (p) => jwtEncode(p, issuer.privateKey, PASSPORT_TYP, "k1");
const trust = { k1: issuer.publicKey };
const did = "did:web:alice.example";
const doc = { id: did, verificationMethod: [{ id: did + "#a", type: "JsonWebKey2020",
  controller: did, publicKeyJwk: agentJwk }] };
const code = (fn) => {
  try { const r = fn(); return r === undefined ? "ACCEPTED" : r; } catch (e) { return e.code || e.message; }
};
const rows = [];
const add = (id, got, expect) => rows.push({ id, got, expect, ok: got === expect });

add("did-ok", code(() => { const r = verifyPassport(sign(base({ subject_did: did })), trust, NOW, { [did]: doc });
  if (r.subject_did !== did) throw new Error("wrong subject"); return "OK"; }), "OK");
add("did-unresolved", code(() => verifyPassport(sign(base({ subject_did: did })), trust, NOW, {})), "DID_UNRESOLVED");
add("did-doc-mismatch", code(() => verifyPassport(sign(base({ subject_did: did })), trust, NOW,
  { [did]: { id: "did:web:x", verificationMethod: [] } })), "DID_DOCUMENT_MISMATCH");
add("did-key-not-bound", code(() => verifyPassport(sign(base({ subject_did: did })), trust, NOW,
  { [did]: { id: did, verificationMethod: [] } })), "DID_KEY_NOT_BOUND");
add("cnf-ok", code(() => { const r = verifyPassport(sign(base({ cnf: { jkt: thumb } })), trust, NOW);
  return r.cnf && r.cnf.jkt === thumb ? "OK" : "WRONG"; }), "OK");
add("cnf-mismatch", code(() => verifyPassport(sign(base({ cnf: { jkt: "AAA" } })), trust, NOW)), "CNF_MISMATCH");
add("cnf-malformed", code(() => verifyPassport(sign(base({ cnf: "nope" })), trust, NOW)), "CNF_MALFORMED");

let failed = 0;
for (const r of rows) { failed += r.ok ? 0 : 1;
  console.log((r.ok ? "ok   " : "FAIL ") + r.id.padEnd(22) + r.got + "  expect=" + r.expect); }
console.log("NODE-BRANCHES " + (rows.length - failed) + "/" + rows.length);
process.exit(failed ? 1 : 0);
