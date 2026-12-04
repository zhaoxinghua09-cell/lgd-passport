// Verification core shared by the page and by the Node test harness.
// Deliberately dependency-free: WebCrypto for SHA-256, DecompressionStream for deflate.
// Nothing here trusts a server: every byte is read from the file the visitor dropped in.

const dec = new TextDecoder();

export async function sha256hex(bytes) {
  const d = await crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, '0')).join('');
}

/* ---------- ZIP: read the central directory, do not trust names or sizes ---------- */

function u16(v, o) { return v.getUint16(o, true); }
function u32(v, o) { return v.getUint32(o, true); }

export function listZip(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  // find End of Central Directory: 0x06054b50, scanning back over the optional comment
  let eocd = -1;
  const min = Math.max(0, bytes.length - 65557);
  for (let i = bytes.length - 22; i >= min; i--) {
    if (u32(dv, i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('not a zip: no end-of-central-directory record');
  const count = u16(dv, eocd + 10);
  let ptr = u32(dv, eocd + 16);
  if (count === 0xffff || ptr === 0xffffffff) {
    throw new Error('zip64 archives are not handled by this page');
  }
  const out = [];
  for (let i = 0; i < count; i++) {
    if (u32(dv, ptr) !== 0x02014b50) throw new Error('bad central directory at entry ' + i);
    const method = u16(dv, ptr + 10);
    const compSize = u32(dv, ptr + 20);
    const nameLen = u16(dv, ptr + 28);
    const extraLen = u16(dv, ptr + 30);
    const commentLen = u16(dv, ptr + 32);
    const localOff = u32(dv, ptr + 42);
    const name = new TextDecoder().decode(bytes.subarray(ptr + 46, ptr + 46 + nameLen));
    out.push({ name, method, compSize, localOff });
    ptr += 46 + nameLen + extraLen + commentLen;
  }
  return out;
}

function sliceEntry(bytes, e) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (u32(dv, e.localOff) !== 0x04034b50) throw new Error('bad local header for ' + e.name);
  const nameLen = u16(dv, e.localOff + 26);
  const extraLen = u16(dv, e.localOff + 28);
  const start = e.localOff + 30 + nameLen + extraLen;
  return bytes.subarray(start, start + e.compSize);
}

async function inflateRaw(u8) {
  const ds = new DecompressionStream('deflate-raw');
  const stream = new Blob([u8]).stream().pipeThrough(ds);
  const buf = await new Response(stream).arrayBuffer();
  return new Uint8Array(buf);
}

export async function readEntry(bytes, entry) {
  const raw = sliceEntry(bytes, entry);
  if (entry.method === 0) return raw;
  if (entry.method === 8) return await inflateRaw(raw);
  throw new Error('unsupported compression method ' + entry.method + ' for ' + entry.name);
}

/* ---------- the two text formats inside the kit ---------- */

export function parseSums(text) {
  const rows = [];
  for (const line of text.split('\n')) {
    const m = line.trim().match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
    if (m) rows.push({ hash: m[1].toLowerCase(), name: m[2].trim() });
  }
  return rows;
}

/* ---------- the whole check ---------- */

export async function verifyKit(bytes, opts = {}) {
  const wantZipSha = opts.expectedZipSha || null;
  const result = {
    zip: { bytes: bytes.length, sha256: await sha256hex(bytes), expected: wantZipSha, matches: null },
    entries: 0,
    sums: { listed: 0, verified: 0, mismatched: [], missing: [] },
    frozen: { present: false, listed: 0, verified: 0, mismatched: [], missing: [] },
    manifest: null,
    problems: [],
  };
  if (wantZipSha) result.zip.matches = result.zip.sha256 === wantZipSha;

  const list = listZip(bytes);
  result.entries = list.length;
  const byName = new Map(list.map(e => [e.name, e]));

  // the kit unpacks into one top directory; find the prefix rather than assuming it
  const sumsEntry = list.find(e => /(^|\/)SHA256SUMS$/.test(e.name));
  const frozenEntry = list.find(e => /(^|\/)EXPECTATIONS_FROZEN\.json$/.test(e.name));
  if (!sumsEntry) { result.problems.push('no SHA256SUMS inside the archive'); return result; }
  const prefix = sumsEntry.name.replace(/SHA256SUMS$/, '');

  const sums = parseSums(dec.decode(await readEntry(bytes, sumsEntry)).replace(/\r/g, ''));
  result.sums.listed = sums.length;
  for (const row of sums) {
    const e = byName.get(prefix + row.name);
    if (!e) { result.sums.missing.push(row.name); continue; }
    const got = await sha256hex(await readEntry(bytes, e));
    if (got === row.hash) result.sums.verified++;
    else result.sums.mismatched.push({ name: row.name, listed: row.hash, actual: got });
  }

  if (frozenEntry) {
    const frozen = JSON.parse(dec.decode(await readEntry(bytes, frozenEntry)));
    result.frozen.present = true;
    result.manifest = {
      tool: frozen.tool || null,
      honest_scope: frozen._honest_scope || null,
      suites: frozen.suites ? Object.fromEntries(Object.entries(frozen.suites).map(
        ([k, v]) => [k, v && v.totals ? v.totals : null])) : null,
    };
    const files = frozen.kit_files || {};
    result.frozen.listed = Object.keys(files).length;
    for (const [name, hash] of Object.entries(files)) {
      const e = byName.get(prefix + name);
      if (!e) { result.frozen.missing.push(name); continue; }
      const got = await sha256hex(await readEntry(bytes, e));
      if (got === hash) result.frozen.verified++;
      else result.frozen.mismatched.push({ name, listed: hash, actual: got });
    }
  } else {
    result.problems.push('no EXPECTATIONS_FROZEN.json inside the archive');
  }

  if (result.zip.matches === false) result.problems.push('this zip is not the published artifact');
  if (result.sums.mismatched.length) result.problems.push(result.sums.mismatched.length + ' file(s) differ from SHA256SUMS');
  if (result.frozen.mismatched.length) result.problems.push(result.frozen.mismatched.length + ' file(s) differ from the frozen expectations');
  return result;
}
