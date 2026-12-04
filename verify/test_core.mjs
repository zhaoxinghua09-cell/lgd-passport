// Node harness for core.js: the same code the page runs.
// good zip -> clean; doctored zip (one quiet edit) -> caught; wrong published hash -> caught.
import { readFileSync } from 'node:fs';
import { verifyKit } from './core.js';

const ZIP = process.argv[2] || 'interop-kit-cose-r12.zip';
const DOCTORED = process.argv[3] || 'kit_doctored.zip';
const WANT = '38687eeb9288e17f385c548fefee80bfd5164c285a200cc314ff32e4ecd178f1';

function show(label, r) {
  console.log(`\n== ${label}`);
  console.log(`  zip ${r.zip.bytes} B  sha ${r.zip.sha256.slice(0, 16)}  matches_published=${r.zip.matches}`);
  console.log(`  entries ${r.entries}`);
  console.log(`  SHA256SUMS  ${r.sums.verified}/${r.sums.listed} ok  mismatched=${r.sums.mismatched.length}` +
              (r.sums.mismatched.length ? ' -> ' + r.sums.mismatched.map(m => m.name).join(', ') : ''));
  console.log(`  FROZEN      ${r.frozen.verified}/${r.frozen.listed} ok  mismatched=${r.frozen.mismatched.length}` +
              (r.frozen.mismatched.length ? ' -> ' + r.frozen.mismatched.map(m => m.name).join(', ') : ''));
  console.log(`  problems    ${r.problems.length ? r.problems.join(' | ') : 'none'}`);
  return r;
}

const good = show('the published r12 zip', await verifyKit(new Uint8Array(readFileSync(ZIP)), { expectedZipSha: WANT }));
let bad = null;
try { bad = show('a kit with one quiet edit (22/22 -> 21/22)', await verifyKit(new Uint8Array(readFileSync(DOCTORED)), { expectedZipSha: WANT })); }
catch (e) { console.log('\n== doctored zip\n  caught by: ' + e.message); }
const wrongHash = show('good zip, wrong published hash', await verifyKit(new Uint8Array(readFileSync(ZIP)), { expectedZipSha: '0'.repeat(64) }));

const clean = good.zip.matches === true && good.sums.verified === 37 && good.frozen.verified === 34 && good.problems.length === 0;
const caught = bad && bad.problems.length >= 2 && bad.sums.mismatched.length === 1;
const hashCaught = wrongHash.problems.some(p => p.includes('not the published artifact'));
console.log(`\nRESULT clean=${clean} doctored_caught=${caught} wrong_hash_caught=${hashCaught}`);
process.exit(clean && caught && hashCaught ? 0 : 1);
