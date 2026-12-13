/** AI-06: verify every recorded 243-row candidate blob against the *actual* commit tree. */
import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
function csv(raw: string): string[][] {
  const rows: string[][] = [];
  let current: string[] = [], field = '', quote = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (quote) {
      if (ch === '"' && raw[i + 1] === '"') {field += '"'; i++;}
      else if (ch === '"') quote = false;
      else field += ch;
    } else if (ch === '"') quote = true;
    else if (ch === ',') {current.push(field); field = '';}
    else if (ch === '\n') {
      current.push(field); if (current.some(Boolean)) rows.push(current);
      current = []; field = '';
    } else if (ch !== '\r') field += ch;
  }
  assert.equal(quote, false, 'Unterminated CSV quote');
  if (field || current.length) {current.push(field); rows.push(current);}
  return rows;
}
function commitBlobs(): Map<string, string> {
  const raw = execFileSync('git', ['ls-tree', '-r', '-z', 'HEAD']);
  const blobs = new Map<string,string>();
  for (const entry of raw.toString('utf8').split('\0').filter(Boolean)) {
    const match = /^\d+ blob ([a-f0-9]{40})\t(.+)$/.exec(entry);
    if (match) blobs.set(match[2]!, match[1]!);
  }
  return blobs;
}
test('243-row AI-05 CORE/Connection v2 matrix matches exact committed candidate Git blobs',()=>{
  // Optional exact-candidate evolution gate. No self-issued digest: the
  // evidence path and independently approved pin must be provided together.
  const evidencePath = process.env.NX_AI06_PROVENANCE_EVIDENCE;
  const evidencePin = process.env.NX_AI06_PROVENANCE_TRUSTED_SHA256;
  if (evidencePath !== undefined || evidencePin !== undefined) {
    assert.ok(evidencePath && evidencePin && /^[a-f0-9]{64}$/.test(evidencePin), 'external evidence and trusted SHA-256 required together');
    const head = execFileSync('git', ['--no-replace-objects','rev-parse','HEAD'], {encoding:'utf8'}).trim();
    const receipt = JSON.parse(execFileSync(process.execPath, ['scripts/ai06-provenance-v13.mjs','.',head,evidencePath,evidencePin], {encoding:'utf8',maxBuffer:16*1024*1024}));
    assert.equal(receipt.source, head);
    assert.equal(receipt.tree, execFileSync('git',['--no-replace-objects','rev-parse','HEAD^{tree}'],{encoding:'utf8'}).trim());
    assert.equal(receipt.rows, 533);
    assert.equal(receipt.gateRows, 2);
    assert.equal(receipt.productionAuthorized, false);
    assert.equal(receipt.coreEnabled, false);
    assert.equal(receipt.physicalEGRESS, 'NOT_RUN');
    assert.deepEqual(receipt.errors, []);
    assert.equal(receipt.verdict, 'SOURCE_PROVENANCE_ACCEPTED');
    assert.equal(receipt.acceptedRows, receipt.drifts.length);
    assert.equal(receipt.matched + receipt.drifts.length, 531);
    return;
  }

  const rows = csv(readFileSync(resolve('docs/coord/AI05_CORE_CONNECTION_V2_PRESERVATION.csv'),'utf8'));
  assert.deepEqual(rows.shift(), [
    'source', 'source_sha', 'path', 'source_blob_sha', 'integrated_blob_sha', 'classification']);
  assert.equal(rows.length,243,'No missing or silently added provenance rows');
  const blobs = commitBlobs();
  const byPath = new Map<string,string>();
  const SHA=/^[a-f0-9]{40}$/;
  for (const row of rows) {
    assert.equal(row.length,6,'Provenance row schema changed');
    const [source, sourceSha, path, original, integrated, classification] = row;
    assert.ok(source && SHA.test(sourceSha!), 'Missing source commit');
    assert.ok(SHA.test(original!) && SHA.test(integrated!), 'Missing full Git blob ID');
    assert.ok(path && !path.startsWith('/') && !path.includes('..') && !path.includes('\\'), 'Unsafe blob path');
    assert.equal(blobs.get(path!), integrated, 'Recorded candidate blob changed: ' + path);
    const prior=byPath.get(path!);
    if (prior) assert.equal(prior, integrated, 'Conflicting candidate blobs: ' + path);
    byPath.set(path!, integrated!);
    assert.ok(['EXACT_SOURCE_BLOB','EVOLVED','REFRESHED_1077_REVIEW_REQUIRED',
      'EXACT_LATEST_SECURITY_BLOB'].includes(classification!),
      'Unreviewed classification: ' + classification);
    if (classification === 'EXACT_SOURCE_BLOB')
      assert.equal(original, integrated,'Untrue exact source claim: '+path);
  }
  assert.equal(byPath.size,239,'Unexpected duplicate or missing path inventory');
});
