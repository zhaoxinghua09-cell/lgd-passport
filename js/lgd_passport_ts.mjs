// lgd_passport_ts.mjs — lgd-passport 的第二实现（Node 22，只用 node:crypto）
//
// 与 Python 版（lgd-passport.py）逐条对齐：同一份 JCS 字节、同一套 JWT、
// 同一套 RFC 9421 签名基、同一套判定规则。存在的意义只有一个：
// 让"跨实现互验"这件事有读数，而不是只有一家说自己对。
//
// 用法：
//   node lgd_passport_ts.mjs demo
//   node lgd_passport_ts.mjs jcs  '<json>'         # 输出规范化字节（与 Python 对照）
//   node lgd_passport_ts.mjs issue out.json        # 造一份 bundle 交给 Python 验
//   node lgd_passport_ts.mjs verify in.json        # 验一份 Python 造的 bundle
//   node lgd_passport_ts.mjs tamper in.json out.json   # 改实体后仍签字（应被拒）

import crypto from "node:crypto";
import fs from "node:fs";
import zlib from "node:zlib";

const PASSPORT_TYP = "agent-passport+jwt";
const DELEGATION_TYP = "agent-delegation+jwt";
const MAX_FRESHNESS = 300;
const MAX_PASSPORT_TTL = 86400;
const STATUS_LIST_TYP = "statuslist+jwt";
const REQUIRED = ["content-digest", "agent-passport", "@method", "@target-uri"];

class Reject extends Error {
  constructor(msg, code = "UNSPECIFIED") {
    super(msg);
    this.code = code;
  }
}

// ---------------------------------------------------------------- 编码

const b64u = (buf) => Buffer.from(buf).toString("base64url");
const unb64u = (s) => Buffer.from(s, "base64url");

/** RFC 8785 子集：键按 UTF-16 码元排序、紧凑分隔符、数字按 ES 规则输出。 */
function jcs(v) {
  if (v === null || typeof v === "boolean") return String(v);
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new Reject("NaN/Infinity 不接受");
    if (Object.is(v, -0)) return "0";
    if (Number.isInteger(v) && Math.abs(v) < 1e16) return String(v);
    return String(v);
  }
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(jcs).join(",") + "]";
  if (typeof v === "object") {
    const keys = Object.keys(v).sort(); // JS 字符串比较即 UTF-16 码元序
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + jcs(v[k])).join(",") + "}";
  }
  throw new Reject("不支持的类型：" + typeof v);
}

const digestHeader = (body) =>
  "sha-256=:" + crypto.createHash("sha256").update(body).digest("base64") + ":";

// ---------------------------------------------------------------- 钥与 JWT

function newKey(kid) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  return { kid, privateKey, publicKey, jwk: publicKey.export({ format: "jwk" }) };
}

function pubFromJwk(jwk) {
  if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519") throw new Reject("jwk 不是 Ed25519/OKP", "JWK_UNSUPPORTED");
  return crypto.createPublicKey({ key: jwk, format: "jwk" });
}

function jwkThumbprint(jwk) {
  // RFC 7638：只取 crv/kty/x，JCS 再 sha256
  return b64u(crypto.createHash("sha256").update(Buffer.from(jcs({ crv: jwk.crv, kty: jwk.kty, x: jwk.x }))).digest());
}

function jwtEncode(payload, privateKey, typ, kid) {
  const head = jcs({ typ, alg: "EdDSA", kid });
  const body = jcs(payload);
  const parts = b64u(Buffer.from(head)) + "." + b64u(Buffer.from(body));
  const sig = crypto.sign(null, Buffer.from(parts), privateKey);
  return parts + "." + b64u(sig);
}

function jwtSigOnly(token, expectTyp, publicKey) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Reject("不是三段式 JWT", "JWT_MALFORMED");
  const head = JSON.parse(unb64u(parts[0]).toString("utf8"));
  if (head.typ !== expectTyp) throw new Reject("typ 不符：" + head.typ, "TYP_MISMATCH");
  if (head.alg !== "EdDSA") throw new Reject("alg 只接受 EdDSA，拒绝 " + head.alg, "ALG_NOT_ALLOWED");
  const ok = crypto.verify(null, Buffer.from(parts[0] + "." + parts[1]), publicKey, unb64u(parts[2]));
  if (!ok) throw new Reject("签名不成立", "SIGNATURE_INVALID");
  return JSON.parse(unb64u(parts[1]).toString("utf8"));
}

function jwtDecode(token, expectTyp, publicKey, now) {
  const body = jwtSigOnly(token, expectTyp, publicKey);
  if (Number(body.exp ?? 0) <= now) throw new Reject("过期：exp=" + body.exp + " now=" + now, "EXPIRED");
  if (Number(body.iat ?? 0) > now + 30) throw new Reject("iat 在未来", "IAT_IN_FUTURE");
  return body;
}

// ---------------------------------------------------------------- 护照 / 委派

function issuePassport(issuerKey, agentPub, agentId, controllerId, scopes, buildDigest, now, ttl = 3600) {
  return jwtEncode(
    {
      iss: "https://issuer.example",
      sub: agentId,
      agent_jwk: agentPub.export({ format: "jwk" }),
      key_thumbprint: jwkThumbprint(agentPub.export({ format: "jwk" })),
      controller: { id: controllerId },
      build: { digest: buildDigest },
      scope: [...scopes],
      iat: now,
      exp: now + ttl,
      jti: "pp_" + crypto.randomBytes(8).toString("hex"),
    },
    issuerKey.privateKey,
    PASSPORT_TYP,
    issuerKey.kid
  );
}

const ISSUER_CHAIN_TYP = "issuer-chain+jwt";

function issueIssuerLink(rootPriv, rootKid, issuerKid, issuerPub, ttl = 86400, now = Math.floor(Date.now() / 1000)) {
  return jwtEncode({ iss: rootKid, sub: issuerKid, jwk: issuerPub.export({ format: "jwk" }), iat: now, exp: now + ttl },
                   rootPriv, ISSUER_CHAIN_TYP, rootKid);
}

function verifyIssuerChain(links, trust, now) {
  if (!links || links.length === 0) throw new Reject("issuer 链为空", "ISSUER_CHAIN_EMPTY");
  let curKid = null, curPub = null;
  const seen = new Set();
  for (let i = 0; i < links.length; i++) {
    const head = JSON.parse(unb64u(links[i].split(".")[0]).toString("utf8"));
    if (seen.has(head.kid)) throw new Reject(`issuer 链出现重复签发者 '${head.kid}'（环）`, "ISSUER_CHAIN_LOOP");
    seen.add(head.kid);
    if (i === 0) {
      if (!(head.kid in trust)) throw new Reject(`issuer 链的根 '${head.kid}' 不在信任锚白名单`, "ISSUER_CHAIN_UNTRUSTED");
      curPub = trust[head.kid];
    } else if (head.kid !== curKid) {
      throw new Reject(`issuer 链断：第 ${i} 环由 '${head.kid}' 签，上一环授权的是 '${curKid}'`, "ISSUER_CHAIN_BROKEN");
    }
    const payload = jwtDecode(links[i], ISSUER_CHAIN_TYP, curPub, now);
    curKid = payload.sub;
    curPub = pubFromJwk(payload.jwk);
  }
  return [curKid, curPub];
}

function isDid(text) {
  if (typeof text !== "string" || text.includes("#") || /\s/.test(text)) return false;
  const parts = text.split(":");
  return parts.length >= 3 && parts[0] === "did" && parts.slice(1).every(Boolean);
}

function resolveDid(did, documents) {
  if (!isDid(did)) throw new Reject("subject_did 不是合法的 DID 语法（did:<method>:<id>，不得带 fragment）", "SUBJECT_DID_INVALID");
  if (!documents || typeof documents !== "object" || !(did in documents)) {
    throw new Reject(`没有 '${did}' 的可信 DID 文档：离线解析只认调用方提供的文档`, "DID_UNRESOLVED");
  }
  const doc = documents[did];
  if (!doc || doc.id !== did) throw new Reject("DID 文档的 id 与请求的 DID 不一致", "DID_DOCUMENT_MISMATCH");
  return doc;
}

function didDocumentBindsKey(doc, thumb) {
  for (const vm of doc.verificationMethod || []) {
    if (vm && vm.publicKeyJwk && jwkThumbprint(vm.publicKeyJwk) === thumb) return true;
  }
  return false;
}

function verifyPassport(token, trust, now, didDocuments = null, issuerChain = null) {
  const head = JSON.parse(unb64u(token.split(".")[0]).toString("utf8"));
  let body;
  if (issuerChain !== null && issuerChain !== undefined) {
    const [chainKid, chainPub] = verifyIssuerChain(issuerChain, trust, now);
    if (chainKid !== head.kid) throw new Reject(`issuer 链末端授权的是 '${chainKid}'，而护照由 '${head.kid}' 签`, "ISSUER_CHAIN_SUBJECT_MISMATCH");
    body = jwtDecode(token, PASSPORT_TYP, chainPub, now);
  } else {
    if (!(head.kid in trust)) throw new Reject(`签发方 '${head.kid}' 不在信任根白名单`, "ISSUER_UNTRUSTED");
    body = jwtDecode(token, PASSPORT_TYP, trust[head.kid], now);
  }
  if (Number(body.exp) - Number(body.iat) > MAX_PASSPORT_TTL) throw new Reject("护照寿命超过 86400s", "PASSPORT_TTL_EXCEEDED");
  for (const f of ["sub", "agent_jwk", "controller", "build", "scope", "jti"]) {
    if (!(f in body)) throw new Reject("缺必填段：" + f, "MISSING_FIELD");
  }
  if ("key_thumbprint" in body && body.key_thumbprint !== jwkThumbprint(body.agent_jwk)) {
    throw new Reject("key_thumbprint 与 agent_jwk 指纹不符", "KEY_THUMBPRINT_MISMATCH");
  }
  if ("cnf" in body) {
    const cnf = body.cnf;
    if (!cnf || typeof cnf !== "object" || !("jkt" in cnf)) {
      throw new Reject("cnf 必须是含 jkt 的对象（RFC 7800 / RFC 7638 指纹）", "CNF_MALFORMED");
    }
    if (cnf.jkt !== body.key_thumbprint) throw new Reject("cnf.jkt 与护照绑定的 holder 钥匙不一致", "CNF_MISMATCH");
  }
  if ("subject_did" in body && !isDid(body.subject_did)) {
    throw new Reject("subject_did 不是合法的 DID 语法（did:<method>:<id>，不得带 fragment）", "SUBJECT_DID_INVALID");
  }
  if ("subject_did" in body && didDocuments !== null && didDocuments !== undefined) {
    const doc = resolveDid(body.subject_did, didDocuments);
    const thumb = body.key_thumbprint || jwkThumbprint(body.agent_jwk);
    if (!didDocumentBindsKey(doc, thumb)) {
      throw new Reject("DID 文档没有绑定护照里的 agent 钥匙（key_thumbprint 不在任何 verificationMethod 中）", "DID_KEY_NOT_BOUND");
    }
  }
  return body;
}

function issueDelegation(parentKey, parentId, childPub, childId, scopes, ttl, rootJti, now, parentScope = null) {
  return jwtEncode(
    {
      iss: parentId,
      sub: childId,
      child_jwk: childPub.export({ format: "jwk" }),
      scope: [...scopes],
      root_jti: rootJti,
      iat: now,
      exp: now + ttl,
      ...(parentScope ? { parent_scope: [...parentScope] } : {}),
    },
    parentKey.privateKey,
    DELEGATION_TYP,
    parentId
  );
}

const covers = (parent, child) => child.every((c) => parent.includes(c));

function verifyChain(passportToken, chain, requestScope, trust, now) {
  const payload = verifyPassport(passportToken, trust, now);
  let curId = payload.sub;
  let curPub = pubFromJwk(payload.agent_jwk);
  let curScope = [...payload.scope];
  let curExp = Number(payload.exp);
  for (const tok of chain) {
    const hop = jwtDecode(tok, DELEGATION_TYP, curPub, now);
    if (hop.iss !== curId) throw new Reject(`委派链断：'${hop.iss}' 不是 '${curId}' 签的`, "CHAIN_BROKEN");
    if (hop.root_jti !== payload.jti) throw new Reject("root_jti 指错根", "CHAIN_ROOT_MISMATCH");
    if (!covers(curScope, hop.scope)) throw new Reject("扩权：" + JSON.stringify(hop.scope) + " 超出 " + JSON.stringify(curScope), "SCOPE_ESCALATION");
    if ("parent_scope" in hop) {
      if (!covers(curScope, hop.parent_scope)) {
        throw new Reject("声明的 parent_scope " + JSON.stringify(hop.parent_scope) + " 超出上级授予 " + JSON.stringify(curScope), "SCOPE_ESCALATION");
      }
      if (!covers(hop.parent_scope, hop.scope)) {
        throw new Reject("本跳 scope " + JSON.stringify(hop.scope) + " 超出自己声明的 parent_scope " + JSON.stringify(hop.parent_scope), "SCOPE_ESCALATION");
      }
    }
    if (Number(hop.exp) > curExp) throw new Reject("委派期超过上级", "DELEGATION_EXP_BEYOND_PARENT");
    curId = hop.sub;
    curPub = pubFromJwk(hop.child_jwk);
    curScope = [...hop.scope];
    curExp = Number(hop.exp);
  }
  if (!covers(curScope, requestScope)) throw new Reject("请求越权：" + JSON.stringify(requestScope) + " 不在 " + JSON.stringify(curScope) + " 内", "SCOPE_INSUFFICIENT");
  return { actor: curId, controller: payload.controller.id, granted: [...curScope].sort(), exp: curExp };
}

// ---------------------------------------------------------------- RFC 9421

function sigParams(comps, created, expires, keyid) {
  return (
    "(" + comps.map((c) => `"${c}"`).join(" ") + ")" +
    `;created=${created};expires=${expires};keyid="${keyid}";alg="ed25519"`
  );
}

function parseParams(text) {
  if (!text.startsWith("(")) throw new Reject("签名参数不是列表形式");
  const close = text.indexOf(")");
  const comps = text.slice(1, close).trim().split(/\s+/).map((c) => c.replace(/"/g, ""));
  if (!comps.length) throw new Reject("组件列表为空");
  const kv = {};
  for (const piece of text.slice(close + 1).split(";")) {
    const t = piece.trim();
    if (!t) continue;
    const i = t.indexOf("=");
    if (i < 0) throw new Reject("签名参数片段无等号：" + t);
    kv[t.slice(0, i).trim()] = t.slice(i + 1).trim().replace(/^"|"$/g, "");
  }
  return { comps, kv };
}

function sigBase(comps, values, paramsText) {
  const lines = [];
  for (const c of comps) {
    if (!(c in values)) throw new Reject("缺被覆盖的字段：" + c);
    lines.push(`"${c}": ${values[c]}`);
  }
  lines.push(`"@signature-params": ${paramsText}`);
  return Buffer.from(lines.join("\n"), "utf8");
}

function signRequest(agentKey, agentId, passportToken, chain, method, uri, body, now) {
  const headers = {
    "@method": method.toUpperCase(),
    "@target-uri": uri,
    "content-digest": digestHeader(body),
    "agent-passport": passportToken,
    "agent-delegation": chain.join(", "),
  };
  const params = sigParams(REQUIRED, now, now + MAX_FRESHNESS, agentId);
  const sig = crypto.sign(null, sigBase(REQUIRED, headers, params), agentKey.privateKey);
  return {
    "Signature-Input": "agent-passport=" + params,
    Signature: "agent-passport=:" + Buffer.from(sig).toString("base64") + ":",
    "content-digest": headers["content-digest"],
    "agent-passport": passportToken,
    "agent-delegation": chain.join(", "),
    keyid: agentId,
  };
}

function keyIndex(payload, chain) {
  const idx = { [payload.sub]: payload.agent_jwk };
  for (const tok of chain) {
    const hop = JSON.parse(unb64u(tok.split(".")[1]).toString("utf8"));
    idx[hop.sub] = hop.child_jwk;
  }
  return idx;
}

function requireStatusValid(status) {
  if (status === null || status === undefined) return null;
  const st = status.status;
  if (st === "REVOKED") throw new Reject(`撤销状态为 REVOKED（asof=${status.asof}）`, "REVOKED");
  if (st !== "VALID") throw new Reject(`撤销状态为 UNKNOWN（${status.reason || "no reason"}）：不得当作有效`, "STATUS_UNKNOWN");
  return "VALID";
}

function verifyRequest(req, method, uri, body, trust, now, revocation = null, status = null) {
  const si = req["Signature-Input"];
  const sg = req["Signature"];
  if (!si || !sg) throw new Reject("缺签名头", "SIGNATURE_HEADERS_MISSING");
  if (!si.startsWith("agent-passport=")) throw new Reject("签名标签不是 agent-passport", "SIGNATURE_TAG_UNKNOWN");
  const paramsText = si.slice("agent-passport=".length);
  const { comps, kv } = parseParams(paramsText);

  if (!kv.created || !kv.expires) throw new Reject("缺 created/expires", "FRESHNESS_PARAMS_MISSING");
  const created = Number(kv.created), expires = Number(kv.expires);
  if (expires < created || expires - created > MAX_FRESHNESS) throw new Reject(`新鲜度越界：窗口 ${expires - created}s`, "FRESHNESS_WINDOW_EXCEEDED");
  if (!(created - 30 <= now && now <= expires + 5)) throw new Reject(`签名不在生效窗口：created=${created} expires=${expires} now=${now}`, "FRESHNESS_OUT_OF_WINDOW");

  const missing = REQUIRED.filter((c) => !comps.includes(c));
  if (missing.length) throw new Reject("未覆盖必要字段：" + JSON.stringify(missing), "COVERAGE_MISSING");

  const pp = req["agent-passport"];
  if (!pp) throw new Reject("缺 agent-passport 头", "PASSPORT_HEADER_MISSING");
  const payload = verifyPassport(pp, trust, now);

  if (req["content-digest"] !== digestHeader(body)) throw new Reject("content-digest 与实体不符", "CONTENT_DIGEST_MISMATCH");

  const chain = (req["agent-delegation"] || "").split(", ").filter(Boolean);
  const keyid = kv.keyid;
  if (!keyid) throw new Reject("缺 keyid：说不清是谁签的", "KEYID_MISSING");
  const idx = keyIndex(payload, chain);
  if (!(keyid in idx)) throw new Reject(`keyid '${keyid}' 既不在护照里也不在委派链里`, "KEYID_UNKNOWN");

  const values = {
    "@method": method.toUpperCase(),
    "@target-uri": uri,
    "content-digest": req["content-digest"],
    "agent-passport": pp,
    "agent-delegation": req["agent-delegation"] || "",
  };
  const base = sigBase(comps, values, paramsText);
  const sig = Buffer.from(sg.slice(sg.indexOf(":") + 1, sg.lastIndexOf(":")), "base64");
  if (!crypto.verify(null, base, pubFromJwk(idx[keyid]), sig)) throw new Reject("请求签名不成立", "REQUEST_SIGNATURE_INVALID");

  const who = verifyChain(pp, chain, ["read", "pay:booking"], trust, now);
  if (who.actor !== keyid) throw new Reject(`签名者 '${keyid}' 不是授权链末端 '${who.actor}'`, "ACTOR_MISMATCH");
  if (revocation) checkRevoked({ actor: who.actor, root_jti: payload.jti }, revocation.entries || []);
  requireStatusValid(status);
  return { passport_jti: payload.jti, actor: who.actor, controller: who.controller, granted: who.granted, root_jti: payload.jti };
}


// ---------------------------------------------------------------- C1 标识可解析

const IDENT_RE = /^([a-z][a-z0-9-]{1,31}):([a-z0-9][a-z0-9._-]{0,63})$/;
const RESOLUTION_METHOD = "local-registry-v1";

function resolveIdentifier(ident, registry) {
  if (typeof ident !== "string") throw new Reject("标识不是字符串", "IDENTIFIER_MALFORMED");
  const m = IDENT_RE.exec(ident);
  if (!m) throw new Reject("标识不合语法：" + ident, "IDENTIFIER_MALFORMED");
  const [ns, local] = [m[1], m[2]];
  if (!(ident in registry)) throw new Reject(`命名空间 '${ns}' 下没有 '${local}' 的登记`, "IDENTIFIER_UNRESOLVABLE");
  const entry = registry[ident];
  if (entry.subject_type !== ns || !entry.controller) throw new Reject("登记项与标识不自洽：" + JSON.stringify(entry), "REGISTRY_ENTRY_INVALID");
  return { id: ident, subject_type: ns, local, controller: entry.controller, resolution_method: RESOLUTION_METHOD };
}

// ---------------------------------------------------------------- C6 吊销（离线可判）

const REVOCATION_TYP = "agent-revocation+jwt";
const MAX_REVOCATION_AGE = 3600;

function issueRevocationList(rootKey, rootKid, entries, issuedAt, maxAge) {
  return jwtEncode(
    { iss: rootKid, entries: [...entries], issued_at: issuedAt, max_age: maxAge,
      jti: "rl_" + crypto.randomBytes(8).toString("hex") },
    rootKey.privateKey, REVOCATION_TYP, rootKid);
}

function verifyRevocationList(token, trust, now, ceiling = MAX_REVOCATION_AGE) {
  const head = JSON.parse(unb64u(token.split(".")[0]).toString("utf8"));
  if (!(head.kid in trust)) throw new Reject(`清单签发方 '${head.kid}' 不在信任根白名单`, "ISSUER_UNTRUSTED");
  const body = jwtSigOnly(token, REVOCATION_TYP, trust[head.kid]);
  const issuedAt = Number(body.issued_at), maxAge = Number(body.max_age);
  if (maxAge > ceiling) throw new Reject(`清单自报陈旧上限 ${maxAge}s 超过本端可接受 ${ceiling}s`, "REVOCATION_MAX_AGE_TOO_LOOSE");
  if (issuedAt > now + 30) throw new Reject("清单签发时刻在未来", "IAT_IN_FUTURE");
  const cap = Math.min(maxAge, ceiling);
  if (now - issuedAt > cap) throw new Reject(`清单已陈旧：签发于 ${issuedAt}，now=${now}，上限 ${cap}s`, "REVOCATION_STALE");
  return body;
}

function checkRevoked(info, entries) {
  for (const e of entries) {
    if (e === info.actor || e === info.root_jti) throw new Reject(`主体 '${e}' 在撤销清单内`, "REVOKED");
  }
}



// ---------------------------------------------------------------- Token Status List（与 draft-le §7 互操作）

function verifyStatusList(token, trust, now) {
  const head = JSON.parse(unb64u(token.split(".")[0]).toString("utf8"));
  if (!(head.kid in trust)) throw new Reject(`状态清单签发方 '${head.kid}' 不在信任根白名单`, "ISSUER_UNTRUSTED");
  const body = jwtDecode(token, STATUS_LIST_TYP, trust[head.kid], now);
  if (!body.status_list || !body.status_list.lst) throw new Reject("状态清单缺 status_list.lst", "MISSING_FIELD");
  return body;
}

function statusListValue(body, index) {
  const sl = body.status_list;
  const bits = Number(sl.bits ?? 1);
  if (![1, 2, 4, 8].includes(bits)) throw new Reject("TSL bits 只接受 1/2/4/8", "STATUS_LIST_BAD_BITS");
  const raw = zlib.inflateSync(unb64u(sl.lst));
  if (bits === 8) {
    if (index >= raw.length) throw new Reject("下标超出清单范围", "STATUS_LIST_OUT_OF_RANGE");
    return raw[index];
  }
  const per = 8 / bits;
  const byteIdx = Math.floor(index / per);
  if (byteIdx >= raw.length) throw new Reject("下标超出清单范围", "STATUS_LIST_OUT_OF_RANGE");
  const shift = 8 - bits * ((index % per) + 1);
  return (raw[byteIdx] >> shift) & ((1 << bits) - 1);
}

function generateStatusList(issuerKey, issuerKid, size, invalidIndices, iat, ttl, bits = 1) {
  const per = 8 / bits;
  const raw = Buffer.alloc(Math.ceil(size / per));
  for (const i of invalidIndices) {
    const byteIdx = Math.floor(i / per);
    const shift = 8 - bits * ((i % per) + 1);
    raw[byteIdx] |= 1 << shift;
  }
  return jwtEncode({ iss: issuerKid, status_list: { bits, lst: b64u(zlib.deflateSync(raw)) }, iat, exp: iat + ttl },
    issuerKey.privateKey, STATUS_LIST_TYP, issuerKid);
}

function statusListCheck(body, index) {
  const v = statusListValue(body, index);
  if (v !== 0) throw new Reject(`下标 ${index} 状态为 ${v}（非 0 视为失效）`, "REVOKED");
  return 0;
}

// ---------------------------------------------------------------- 错误码对齐（供向量集逐条比对）

function codeOf(fn) {
  try { fn(); return "OK"; } catch (e) { return e instanceof Reject ? e.code : "NON_REJECT"; }
}

let doc_tsl = "";
function codes() {
  const t0 = 1795750000;
  const w = buildWorld(t0);
  const T = w.trust;
  const parts = w.passport.split(".");
  const pay = JSON.parse(unb64u(parts[1]).toString("utf8"));
  const rootJti = pay.jti;
  const forged = parts[0] + "." + b64u(Buffer.from(jcs({ ...pay, controller: { id: "org:evil" } }))) + "." + parts[2];
  const reg = { "agent:travel-main": { subject_type: "agent", controller: "org:acme-travel" },
                "agent:booking-sub": { subject_type: "agent", controller: "org:acme-travel" } };
  const h = JSON.parse(unb64u(parts[0]).toString("utf8"));
  const noneTok = b64u(Buffer.from(jcs({ ...h, alg: "none" }))) + "." + parts[1] + ".";
  const rl = issueRevocationList(w.issuer, "issuer.example", ["agent:someone-else"], t0, 600);
  const rlBody = verifyRevocationList(rl, T, t0);

  const rows = {
    "body-tampered": () => verifyRequest(w.req, w.method, w.uri, Buffer.from('{"amount":"1.00"}'), T, t0),
    "uri-swapped": () => verifyRequest(w.req, w.method, "https://evil.example/book", w.body, T, t0),
    "method-swapped": () => verifyRequest(w.req, "GET", w.uri, w.body, T, t0),
    "controller-tampered": () => verifyRequest({ ...w.req, "agent-passport": forged }, w.method, w.uri, w.body, T, t0),
    "expired-window": () => verifyRequest(w.req, w.method, w.uri, w.body, T, t0 + 3600),
    "freshness-600s": () => resign(w, sigParams(REQUIRED, t0, t0 + 600, w.sub.kid), REQUIRED, w.sub),
    "uncovered-digest": () => resign(w, sigParams(["agent-passport", "@method", "@target-uri"], t0, t0 + 120, w.sub.kid),
                                     ["agent-passport", "@method", "@target-uri"], w.sub),
    "keyid-impostor": () => resign(w, sigParams(REQUIRED, t0, t0 + 120, w.main.kid), REQUIRED, w.main),
    "alg-none": () => verifyPassport(noneTok, T, t0),
    "issuer-untrusted": () => verifyPassport(w.passport, {}, t0),
    "scope-admin": () => verifyChain(w.passport, w.chain, ["admin"], T, t0),
    "ident-malformed": () => resolveIdentifier("Agent:Booking", reg),
    "ident-unresolvable": () => resolveIdentifier("agent:ghost-sub", reg),
    "revocation-fresh": () => verifyRequest(w.req, w.method, w.uri, w.body, T, t0, rlBody),
    "revocation-stale": () => verifyRevocationList(rl, T, t0 + 7200),
    "revocation-max-age-loose": () => verifyRevocationList(issueRevocationList(w.issuer, "issuer.example", [], t0, 86400), T, t0),
    "revoked-actor": () => verifyRequest(w.req, w.method, w.uri, w.body, T, t0, { entries: ["agent:booking-sub"] }),
    "revoked-root": () => verifyRequest(w.req, w.method, w.uri, w.body, T, t0, { entries: [rootJti] }),
    "passport-ttl-exceeded": () => verifyPassport(issuePassport(w.issuer, w.main.publicKey, "agent:travel-main",
                                   "org:acme-travel", ["read"], "sha256:" + "aa".repeat(32), t0, 90000), T, t0),
    "key-thumbprint-mismatch": () => verifyPassport(
      jwtEncode({ ...pay, key_thumbprint: "AAA-not-this-key" }, w.issuer.privateKey, PASSPORT_TYP, "issuer.example"), T, t0),
    "tsl-revoked": () => statusListCheck(verifyStatusList(doc_tsl || generateStatusList(w.issuer, "issuer.example", 16, [3], t0, 600), T, t0), 3),
    "tsl-stale": () => verifyStatusList(doc_tsl || generateStatusList(w.issuer, "issuer.example", 16, [3], t0, 600), T, t0 + 7200),
  };
  for (const [k, fn] of Object.entries(rows)) console.log(k + "|" + codeOf(fn));
  return 0;
}


// ---------------------------------------------------------------- 吃别人给的向量数据（C1/C6）

function checkData(doc) {
  if (doc.c6tsl) doc_tsl = doc.c6tsl.token;
  const rows = [];
  const push = (ok, name, detail) => rows.push([ok ? "PASS" : "FAIL", name, detail]);
  const codeOf2 = (fn) => { try { fn(); return "OK"; } catch (e) { return e instanceof Reject ? e.code : "NON_REJECT"; } };

  // C1
  const c1 = doc.c1;
  for (const c of c1.cases) {
    const got = codeOf2(() => {
      const r = resolveIdentifier(c.id, c1.registry);
      const want = c.expect;
      if (!want) throw new Reject("用例没有 expect 也没有 expected_error_code", "VECTOR_MALFORMED");
      const keys = Object.keys(want);
      for (const k of keys) if (String(r[k]) !== String(want[k])) throw new Reject(`字段 ${k} 不符：${r[k]} ≠ ${want[k]}`, "VECTOR_EXPECT_MISMATCH");
      const fieldSet = Object.keys(r).sort().join(",");
      if (fieldSet !== c1.expected_field_set.slice().sort().join(",")) throw new Reject("解析结果字段集不符：" + fieldSet, "VECTOR_EXPECT_MISMATCH");
    });
    const want = c.expected_error_code || "OK";
    push(got === want, "C1 " + c.id + " → " + want, "code=" + got);
  }

  // C6
  const c6 = doc.c6;
  const trust = {};
  for (const [kid, jwk] of Object.entries(c6.trust)) trust[kid] = pubFromJwk(jwk);
  const g = doc.golden;
  const gBody = Buffer.from(g.body_b64, "base64");
  for (const ev of c6.evaluation) {
    let got;
    if (ev.kind === "list") {
      got = codeOf2(() => verifyRevocationList(c6.lists[ev.list], trust, ev.now));
    } else {
      let rev;
      if (ev.list) rev = verifyRevocationList(c6.lists[ev.list], trust, ev.now ?? g.now);
      else rev = { entries: ev.entries || [] };
      got = codeOf2(() => verifyRequest(g.req, g.method, g.uri, gBody, trust, g.now, rev));
    }
    const want = ev.expected_error_code || "OK";
    push(got === want, "C6 " + ev.name + " → " + want, "code=" + got);
  }
  if (doc.c6tsl) {
    const t = {};
    for (const [kid, jwk] of Object.entries(doc.c6tsl.trust)) t[kid] = pubFromJwk(jwk);
    for (const ev of doc.c6tsl.evaluation) {
      let got;
      if (ev.kind === "list") got = codeOf2(() => verifyStatusList(doc.c6tsl.token, t, ev.now));
      else got = codeOf2(() => statusListCheck(verifyStatusList(doc.c6tsl.token, t, doc.golden.now), ev.index));
      const want = ev.expected_error_code || "OK";
      push(got === want, "TSL " + ev.name + " → " + want, "code=" + got);
    }
  }
  for (const r of rows) console.log(r[0].padEnd(5) + " " + r[1] + " ".repeat(Math.max(2, 42 - r[1].length)) + " " + r[2]);
  const passed = rows.filter((r) => r[0] === "PASS").length;
  console.log(`\nRESULT: ${passed}/${rows.length} TS 侧消费同一份向量数据`);
  return passed === rows.length ? 0 : 1;
}

// ---------------------------------------------------------------- 场景 / CLI

function buildWorld(now, bodyOverride) {
  const issuer = newKey("issuer.example");
  const main = newKey("agent:travel-main");
  const sub = newKey("agent:booking-sub");
  const trust = { [issuer.kid]: issuer.publicKey };
  const passport = issuePassport(issuer, main.publicKey, main.kid, "org:acme-travel",
    ["read", "write", "pay:booking"], "sha256:" + "aa".repeat(32), now);
  const rootJti = JSON.parse(unb64u(passport.split(".")[1]).toString("utf8")).jti;
  const d1 = issueDelegation(main, main.kid, sub.publicKey, sub.kid, ["read", "pay:booking"], 1800, rootJti, now);
  const body = bodyOverride ?? Buffer.from(JSON.stringify({ hotel: "H-123", amount: "880.00" }, null, 0));
  const uri = "https://merchant.example/book";
  const req = signRequest(sub, sub.kid, passport, [d1], "POST", uri, body, now);
  return { now, trust, issuer, main, sub, passport, chain: [d1], body, req, uri, method: "POST" };
}

function bundleFrom(w) {
  const trust = {};
  for (const [kid, k] of Object.entries(w.trust)) trust[kid] = k.export({ format: "jwk" });
  return {
    trust,
    passport: w.passport,
    chain: w.chain,
    req: w.req,
    body_b64: Buffer.from(w.body).toString("base64"),
    uri: w.uri,
    method: w.method,
    now: w.now,
    note: "issued-by=ts",
  };
}

function worldFrom(b) {
  const trust = {};
  for (const [kid, jwk] of Object.entries(b.trust)) trust[kid] = pubFromJwk(jwk);
  // 请求签名用的是子 Agent 的私钥，验证侧不需要私钥——带进来只为 tamper 用
  return {
    trust,
    passport: b.passport,
    chain: b.chain,
    req: b.req,
    body: Buffer.from(b.body_b64, "base64"),
    uri: b.uri,
    method: b.method,
    now: b.now,
    sub: null,
    main: null,
  };
}

function negctl() {
  const rows = [];
  const t0 = 1795750000; // 固定时间，读数可复现
  const w = buildWorld(t0);
  const T = w.trust;

  const chk = (name, fn, wantReject, wantMsg) => {
    let ok, detail;
    try {
      fn();
      ok = !wantReject;
      detail = ok ? "通过" : "本该拒绝却通过了";
    } catch (e) {
      if (!(e instanceof Reject)) {
        ok = false; detail = "异常：" + e.message;
      } else {
        ok = wantReject;
        detail = ok ? "如期拒绝：" + e.message : "误拒：" + e.message;
        if (ok && wantMsg && !e.message.includes(wantMsg)) {
          ok = false; detail = "拒绝了，但不是这条理由：" + e.message;
        }
      }
    }
    rows.push([ok ? "PASS" : "FAIL", name, detail]);
  };

  const verifyW = (mut = {}) => {
    const x = { ...w, ...mut };
    return verifyRequest(x.req, x.method, x.uri, x.body, x.trust, x.now);
  };

  chk("正向：两跳委派 + 每请求离线验签", () => verifyW(), false);

  const parts = w.passport.split(".");
  const pay = JSON.parse(unb64u(parts[1]).toString("utf8"));
  const forged = parts[0] + "." + b64u(Buffer.from(jcs({ ...pay, controller: { id: "org:evil" } }))) + "." + parts[2];
  chk("篡改护照：责任主体被换成别人",
    () => verifyW({ req: { ...w.req, "agent-passport": forged } }), true, "签名不成立");

  chk("改实体：body 换了",
    () => verifyRequest(w.req, w.method, w.uri, Buffer.from('{"amount":"1.00"}'), w.trust, w.now),
    true, "content-digest");

  chk("过期：now + 3600",
    () => verifyW({ now: w.now + 3600 }), true, "签名不在生效窗口");

  chk("新鲜度越界：窗口 600s",
    () => resign(w, sigParams(REQUIRED, w.now, w.now + 600, w.sub.kid), REQUIRED, w.sub),
    true, "新鲜度");

  chk("漏覆盖：签名没覆盖 content-digest",
    () => resign(w, sigParams(["agent-passport", "@method", "@target-uri"], w.now, w.now + 120, w.sub.kid),
                ["agent-passport", "@method", "@target-uri"], w.sub),
    true, "未覆盖");

  chk("keyid 冒充：自称主 Agent",
    () => resign(w, sigParams(REQUIRED, w.now, w.now + 120, w.main.kid), REQUIRED, w.main),
    true, "授权链末端");

  const h = JSON.parse(unb64u(parts[0]).toString("utf8"));
  const noneTok = b64u(Buffer.from(jcs({ ...h, alg: "none" }))) + "." + parts[1] + ".";
  chk("alg 降级：header 写 none", () => verifyPassport(noneTok, T, w.now), true, "alg");

  for (const r of rows) console.log(r[0].padEnd(5) + " " + r[1] + " ".repeat(Math.max(2, 40 - r[1].length)) + " " + r[2]);
  const passed = rows.filter((r) => r[0] === "PASS").length;
  const ok = passed === rows.length;
  console.log(`\nRESULT: ${passed}/${rows.length} ${ok ? "TS 侧同样全部符合预期" : "有项不成立"}`);
  return ok ? 0 : 1;
}

function resign(w, paramsText, comps, key) {
  const values = {
    "@method": w.method.toUpperCase(),
    "@target-uri": w.uri,
    "content-digest": digestHeader(w.body),
    "agent-passport": w.passport,
    "agent-delegation": w.chain.join(", "),
  };
  const base = sigBase(comps, values, paramsText);
  const sig = crypto.sign(null, base, key.privateKey);
  const req = {
    ...w.req,
    "Signature-Input": "agent-passport=" + paramsText,
    Signature: "agent-passport=:" + Buffer.from(sig).toString("base64") + ":",
  };
  return verifyRequest(req, w.method, w.uri, w.body, w.trust, w.now);
}

function cli() {
const cmd = process.argv[2] || "demo";

try {
  if (cmd === "jcs") {
    const arg = process.argv[3];
    const raw = fs.existsSync(arg) ? fs.readFileSync(arg, "utf8") : arg;
    console.log(jcs(JSON.parse(raw)));
  } else if (cmd === "demo") {
    const w = buildWorld(Math.floor(Date.now() / 1000));
    const who = verifyRequest(w.req, w.method, w.uri, w.body, w.trust, w.now);
    console.log(`护照主体 : ${"agent:travel-main"}  ←  责任主体 org:acme-travel`);
    console.log(`委派      : agent:travel-main → agent:booking-sub   授权 read, pay:booking`);
    console.log(`请求验签  : POST ${w.uri}  → 通过`);
    console.log(`判定结果  : actor=${who.actor} controller=${who.controller} granted=${who.granted}`);
  } else if (cmd === "checkdata") {
    process.exitCode = checkData(JSON.parse(fs.readFileSync(process.argv[3], "utf8")));
  } else if (cmd === "codes") {
    process.exitCode = codes();
  } else if (cmd === "negctl") {
    process.exitCode = negctl();
  } else if (cmd === "issue") {
    const w = buildWorld(Math.floor(Date.now() / 1000));
    verifyRequest(w.req, w.method, w.uri, w.body, w.trust, w.now); // 先自证
    fs.writeFileSync(process.argv[3], JSON.stringify(bundleFrom(w), null, 2));
    console.log("wrote " + process.argv[3]);
  } else if (cmd === "verify") {
    const b = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
    const w = worldFrom(b);
    const who = verifyRequest(w.req, w.method, w.uri, w.body, w.trust, w.now);
    console.log(`OK actor=${who.actor} controller=${who.controller} granted=${who.granted.join(",")}`);
  } else if (cmd === "tamper") {
    const b = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
    b.body_b64 = Buffer.from(JSON.stringify({ hotel: "H-123", amount: "1.00" })).toString("base64");
    fs.writeFileSync(process.argv[4], JSON.stringify(b, null, 2));
    console.log("wrote " + process.argv[4]);
  } else {
    throw new Reject("未知命令：" + cmd);
  }
} catch (e) {
  if (e instanceof Reject) {
    console.error("REJECT: " + e.message);
    process.exit(2);
  }
  console.error("ERROR: " + (e && e.stack ? e.stack : e));
  process.exit(3);
}

}

// Importing this module must not run the demo. Callers that want the CLI get it by running the
// file; callers that only import set LGD_NO_CLI=1 (the branch runner does).
if (process.env.LGD_NO_CLI !== "1") cli();

export { verifyPassport, verifyChain, issueDelegation, issueIssuerLink,
         jwtEncode, jwkThumbprint, PASSPORT_TYP };
