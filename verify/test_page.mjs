// Runs the shipped page's own <script> against a stub DOM, with a real zip on disk.
// Proves the page logic works, not only the core module. Requires node 18+.
import { readFileSync } from 'node:fs';

const here = new URL('.', import.meta.url);
const PAGE = new URL('check-kit.html', here);
const ZIP = process.argv[2];
const DOCTORED = process.argv[3];

const html = readFileSync(PAGE, 'utf8');
const m = html.match(/<script>([\s\S]*)<\/script>/);
if (!m) throw new Error('no <script> in the page');
let script = m[1] + '\nglobalThis.__handle = handle;\n';

const els = {};
function el(id) {
  if (!els[id]) els[id] = { id, className: '', textContent: '', style: {}, innerHTML: '',
    classList: { add(){}, remove(){} }, addEventListener(){}, appendChild(){},
    querySelector(){ return el(id + '-tbody'); }, click(){} };
  return els[id];
}
const document = { getElementById: el, createElement: () => ({ style:{}, href:'', download:'', click(){} }) };
const navigator = { userAgent: 'node-page-harness', language: 'en', hardwareConcurrency: 8,
                    clipboard: { writeText: async() => {} } };
if (!URL.createObjectURL) URL.createObjectURL = () => 'blob:x';
if (!URL.revokeObjectURL) URL.revokeObjectURL = () => {};

new Function('document','navigator','URL','Blob', script)(document, navigator, URL, Blob);

function fileOf(path, name) {
  const b = readFileSync(path);
  return { name, size: b.length, arrayBuffer: async () => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) };
}

await globalThis.__handle(fileOf(ZIP, 'interop-kit-cose-r12.zip'));
const good = { verdict: el('vTitle').textContent, r1: el('v1').textContent, r2: el('v2').textContent,
               r3: el('v3').textContent, receipt: el('receipt').textContent };
console.log('GOOD  ->', good.verdict, '|', good.r1, '|', good.r2, '|', good.r3);
const rec = JSON.parse(good.receipt);
console.log('  receipt', good.receipt.length, 'bytes; problems', JSON.stringify(rec.problems));

await globalThis.__handle(fileOf(DOCTORED, 'kit_doctored.zip'));
const bad = { verdict: el('vTitle').textContent, body: el('vBody').textContent };
console.log('BAD   ->', bad.verdict, '|', bad.body.slice(0, 110));

const ok = good.verdict.includes('byte for byte') && bad.verdict.includes('not the kit');
console.log('RESULT page_logic=' + (ok ? 'ok' : 'FAIL'));
process.exit(ok ? 0 : 1);
