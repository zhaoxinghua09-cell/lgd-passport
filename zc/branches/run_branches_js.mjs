import crypto from "node:crypto";
process.env.LGD_NO_CLI = "1";
const { verifyPassport, verifyChain, issueDelegation, issueIssuerLink,
        jwtEncode, jwkThumbprint, PASSPORT_TYP } = await import("../../js/lgd_passport_ts.mjs");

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

// parent_scope: a hop declares the scope it narrows from; both directions are checked.
const root = mk(), child = mk();
const issuerKey = { privateKey: issuer.privateKey, kid: "k1" };
const rootPp = sign(base({ sub: "agent:root", scope: ["read", "pay", "admin"], jti: "r1" }));
const hop = (scope, parentScope) => issueDelegation(agent, "agent:root", child.publicKey,
                                                    "agent:child", scope, 30, "r1", NOW, parentScope);
add("narrow-ok", code(() => { const r = verifyChain(rootPp, [hop(["read"], ["read", "pay"])],
  ["read"], trust, NOW); return r.actor === "agent:child" ? "OK" : "WRONG"; }), "OK");
add("narrow-inflated", code(() => verifyChain(rootPp,
  [hop(["read"], ["read", "pay", "admin", "write"])], ["read"], trust, NOW)), "SCOPE_ESCALATION");
add("narrow-over-ceiling", code(() => verifyChain(rootPp,
  [hop(["read", "admin"], ["read"])], ["read"], trust, NOW)), "SCOPE_ESCALATION");

// parent_scope is covered by the hop's signature: rewriting it must be a signature failure.
const retag = (token, changes) => {
  const [h, p, s] = token.split(".");
  const body = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
  Object.assign(body, changes);
  return h + "." + Buffer.from(JSON.stringify(body)).toString("base64url") + "." + s;
};
add("narrow-parent-scope-tampered", code(() => verifyChain(rootPp,
  [retag(hop(["read"], ["read", "pay"]), { parent_scope: ["read", "pay", "admin"] })],
  ["read"], trust, NOW)), "SIGNATURE_INVALID");

// issuer chain: pinned root authorises an intermediate issuer.
const issuer2 = mk();
const link = issueIssuerLink(issuer.privateKey, "k1", "iss1", issuer2.publicKey, 86400, NOW);
const pp2 = jwtEncode(base({ sub: "agent:3" }), issuer2.privateKey, PASSPORT_TYP, "iss1");
add("issuer-ok", code(() => { const r = verifyPassport(pp2, { k1: issuer.publicKey }, NOW, null, [link]);
  return r.sub === "agent:3" ? "OK" : "WRONG"; }), "OK");
add("issuer-no-chain", code(() => verifyPassport(pp2, { k1: issuer.publicKey }, NOW)), "ISSUER_UNTRUSTED");
add("issuer-unpinned-root", code(() => verifyPassport(pp2, { other: issuer.publicKey }, NOW, null, [link])),
    "ISSUER_CHAIN_UNTRUSTED");
add("issuer-subject-mismatch", code(() => verifyPassport(pp2, { k1: issuer.publicKey }, NOW, null,
  [issueIssuerLink(issuer.privateKey, "k1", "iss2", issuer2.publicKey, 86400, NOW)])),
  "ISSUER_CHAIN_SUBJECT_MISMATCH");

// three levels: k1 -> iss1 -> iss2, passport signed by iss2
const issuer3 = mk();
const link2 = issueIssuerLink(issuer2.privateKey, "iss1", "iss2", issuer3.publicKey, 86400, NOW);
const pp3 = jwtEncode(base({ sub: "agent:4" }), issuer3.privateKey, PASSPORT_TYP, "iss2");
add("issuer-3-level", code(() => { const r = verifyPassport(pp3, { k1: issuer.publicKey }, NOW, null,
  [link, link2]); return r.sub === "agent:4" ? "OK" : "WRONG"; }), "OK");
const loopLink = issueIssuerLink(issuer2.privateKey, "iss1", "iss1", issuer2.publicKey, 86400, NOW);
add("issuer-loop", code(() => verifyPassport(pp3, { k1: issuer.publicKey }, NOW, null,
  [link, loopLink, loopLink])), "ISSUER_CHAIN_LOOP");

let failed = 0;
for (const r of rows) { failed += r.ok ? 0 : 1;
  console.log((r.ok ? "ok   " : "FAIL ") + r.id.padEnd(22) + r.got + "  expect=" + r.expect); }
console.log("NODE-BRANCHES " + (rows.length - failed) + "/" + rows.length);
process.exit(failed ? 1 : 0);
