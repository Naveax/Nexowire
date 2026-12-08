import test from 'node:test';
import assert from 'node:assert/strict';
import {promises as fs,readFileSync} from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {captureHubCutoverReceiptReadOnly,assertHubCutoverReceiptUnchanged,
  SYSTEM_STATE_ROOT} from '../../src/hub/system-hub-state-cutover.js';

test('actual local receipt custody denies byte drift, same-byte replacement and oversized or linked receipt',async t=>{
 const root=await fs.mkdtemp(path.join(os.tmpdir(),'nx-cutover-receipt-'));
 t.after(()=>fs.rm(root,{recursive:true,force:true}));
 const file=path.join(root,'receipt.json'),alternate=path.join(root,'other.json');
 const raw={version:1,host:os.hostname(),sourceRoot:'C:\\Users\\LAB\\hub',destinationRoot:SYSTEM_STATE_ROOT,
   treeSha256:'a'.repeat(64),fileCount:5,totalBytes:1024,sqliteRecords:1,recoveryDirectoryPresent:false};
 const bytes=Buffer.from(JSON.stringify(raw),'utf8');
 await fs.writeFile(file,bytes,{flag:'wx'});
 const first=await captureHubCutoverReceiptReadOnly(file);
 assert.deepEqual(first.raw,raw);assert.equal(Object.isFrozen(first.raw),true);
 await assertHubCutoverReceiptUnchanged(file,first);
 await fs.writeFile(file,Buffer.concat([bytes,Buffer.from('\n')]));
 await assert.rejects(assertHubCutoverReceiptUnchanged(file,first),/MIGRATION_RECEIPT_CHANGED/);
 const second=await captureHubCutoverReceiptReadOnly(file);
 await fs.writeFile(alternate,Buffer.concat([bytes,Buffer.from('\n')]),{flag:'wx'});
 await fs.rename(file,path.join(root,'original.json'));
 await fs.rename(alternate,file);
 const replacement=await captureHubCutoverReceiptReadOnly(file);
 assert.equal(replacement.sha256,second.sha256);
 assert.notEqual(replacement.fileIdentity,second.fileIdentity);
 await assert.rejects(assertHubCutoverReceiptUnchanged(file,second),/MIGRATION_RECEIPT_CHANGED/);
 await fs.link(file,alternate);
 await assert.rejects(captureHubCutoverReceiptReadOnly(file),/MIGRATION_RECEIPT_UNTRUSTED/);
 await fs.unlink(alternate);
 await fs.truncate(file,1024*1024+1);
 await assert.rejects(captureHubCutoverReceiptReadOnly(file),/MIGRATION_RECEIPT_UNTRUSTED/);
 t.diagnostic('Actual receipt file identity and exact bytes; no authority or mutation grant');
});

test('production read-only cutover retains exact receipt through source and destination checks and hard mutation gates',()=>{
 const s=readFileSync(new URL('../../src/hub/system-hub-state-cutover.ts',import.meta.url),'utf8');
 const v=s.slice(s.indexOf('export async function verifyProtectedSystemHubCutoverReadOnly('));
 const first=v.indexOf('await captureHubCutoverReceiptReadOnly(SYSTEM_CUTOVER_RECEIPT)');
 const a=v.indexOf('const firstSource=await captureHubStateDigestReadOnly(source)');
 const b=v.indexOf('const nextDestination=await captureHubStateDigestReadOnly(SYSTEM_STATE_ROOT,true)');
 const final=v.indexOf('await assertHubCutoverReceiptUnchanged(SYSTEM_CUTOVER_RECEIPT,receipt)');
 assert.ok(first>=0&&first<a&&a<b&&b<final&&final<v.indexOf('return SYSTEM_STATE_ROOT'));
 assert.equal(v.split('await assertProtectedTargetDiskBudget(raw.totalBytes,source)').length-1,2);
 const startup=readFileSync(new URL('../../src/security/windows-machine-startup-admission.ts',import.meta.url),'utf8');
 assert.match(startup,/throw Error\('AI04_SIGNED_SQLITE_RECOVERY_AUTHORITY_REQUIRED'\)/);
 const prelogin=readFileSync(new URL('../../src/agent/windows-prelogin-lifecycle.ts',import.meta.url),'utf8');
 assert.match(prelogin.slice(prelogin.indexOf('export async function uninstallSystemAgentPrelogin')),/return assertPreloginIndependentRecoveryProvider\(\)/);
});
