'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
let check,createPublisher;
test.before(async()=>{
 ({assertTransferReceiptBytesV1:check}=await import('../../src/agent/transfer-receipt-cap.ts'));
 ({createWindowsProtectedTransferPublisher:createPublisher}=await import('../../src/agent/windows-protected-transfer-publisher.ts'));
});
test('exact UTF8 receipt extent and digest required by the actual adoption gate',()=>{
 const data=Buffer.from('é'.repeat(4096),'utf8'),sha=createHash('sha256').update(data).digest('hex');
 assert.equal(data.length,8192);
 assert.doesNotThrow(()=>check(data,8192,sha));
 assert.throws(()=>check(data,4096,sha),/TRANSFER_ORIGINAL_WRITER_BYTES_MISMATCH/);
 assert.throws(()=>check(data,8191,sha),/TRANSFER_ORIGINAL_WRITER_BYTES_MISMATCH/);
 assert.throws(()=>check(data,8193,sha),/TRANSFER_RECEIPT_TOO_LARGE/);
 const changed=Buffer.from(data);changed[0]^=1;
 assert.throws(()=>check(changed,8192,sha),/TRANSFER_ORIGINAL_WRITER_BYTES_MISMATCH/);
 assert.throws(()=>check(data,8192,'0'.repeat(64)),/TRANSFER_ORIGINAL_WRITER_BYTES_MISMATCH/);
});
test('protected factory rejects missing enrolled writer before runtime witness or authority',async()=>{
 let calls=0;
 const c={deviceId:'fixture-only',authority:{admit:async()=>{calls++;throw Error('unexpected admission');}},assertInstalledRuntime:async()=>{calls++;throw Error('unexpected runtime witness');}};
 await assert.rejects(createPublisher(c),process.platform==='win32'?/WINDOWS_TRANSFER_ORIGINAL_WRITER_REQUIRED/:/WINDOWS_TRANSFER_PROTECTED_BOOTSTRAP_REQUIRED/);
 assert.equal(calls,0);
});
