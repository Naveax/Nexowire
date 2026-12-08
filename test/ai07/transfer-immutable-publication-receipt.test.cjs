'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os');
const {createHash,randomUUID,generateKeyPairSync,sign}=require('node:crypto'),{DatabaseSync}=require('node:sqlite');
const sha=x=>createHash('sha256').update(x).digest('hex');
let Worker,Publisher,signingBytes,verifyReceipt;
test.before(async()=>{({DurableLargeTransfer:Worker}=await import('../../src/mcp/durable-large-transfer.ts'));({NativeTransferPublisher:Publisher,finalTransferSigningBytes:signingBytes,verifyNativeTransferReceipt:verifyReceipt}=await import('../../src/agent/native-transfer-publisher.ts'));});
async function fixture(fn){
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),'nx07-receipt-')),journal=path.join(dir,'journal.sqlite'),source=path.join(dir,'source'),target=path.join(dir,'target'),bytes=Buffer.from('receipt boundary');
 const keys=generateKeyPairSync('ed25519'),scope={ownerId:randomUUID(),projectId:'receipt-lab',sourceDeviceId:randomUUID(),targetDeviceId:randomUUID()},lease={epoch:1,token:sha('lease')};await fs.writeFile(source,bytes);
 const f={dispatches:0,writes:0,verifications:0,commits:0,recoveredCommits:0,nativeLookups:0,lookups:0,signs:0,persists:0,mode:'normal',commitId:randomUUID(),afterVerify:()=>{},afterHash:()=>{},receiptOut:r=>r,commitOut:c=>c,proofOut:p=>p};
 const commit=(b,r)=>({jobId:b.id,requestId:r.requestId,epoch:r.epoch,sha256:b.sha256,commitId:f.commitId});
 const authority={assertGrant:async()=>{},acquire:async()=>lease,assertCurrent:async()=>{},proveWriteNoEffect:async()=>false,
 verifyFinal:async(b,r)=>{f.verifications++;f.verified=r;assert.ok(Object.isFrozen(r));const ok=verifyReceipt(b,r,keys.publicKey);await f.afterVerify();return ok;},
 commitPublished:async(b,l,r)=>{f.commits++;assert.equal(r,f.verified);assert.ok(Object.isFrozen(r));assert.ok(verifyReceipt(b,r,keys.publicKey));assert.deepEqual(r,f.original);const c=commit(b,r);f.committed=c;return f.commitOut({...c});},
 recoverPublished:async(b,p)=>{f.lookups++;if(f.mode!=='committed')return undefined;return f.proofOut({receipt:{...f.original},commit:commit(b,f.original)});},
 recoverNativeReceipt:async()=>{f.nativeLookups++;return f.receiptOut({...f.original});},
 commitRecoveredPublication:async(b,p,r)=>{f.recoveredCommits++;assert.equal(r,f.verified);assert.ok(Object.isFrozen(r));assert.ok(verifyReceipt(b,r,keys.publicKey));assert.deepEqual(r,f.original);return f.commitOut(commit(b,r));}};
 const remote={limits:async()=>({maxHashBytes:1024,maxOffsetBytes:1024}),stat:async(_d,p)=>{try{return {type:'file',size:(await fs.stat(p)).size};}catch(e){if(e.code==='ENOENT')return undefined;throw e;}},
 hash:async(_d,p)=>{const hash=sha(await fs.readFile(p));if(p===target)await f.afterHash();return hash;},read:async(_d,p,at,n)=>{const b=await fs.readFile(p);return {sourceBytes:b.length,offsetBytes:at,bytesRead:n,contentBase64:b.subarray(at,at+n).toString('base64')};},
 writeFenced:async(b,l,p,base64,first)=>{f.writes++;const q=publisher(b);return q.writeFenced(b,l,p,base64,first);},
 publishFenced:async(b,l,p)=>{f.dispatches++;f.binding=b;f.intent=p;const r=await publisher(b).publishFenced(b,l,p);assert.ok(Object.isFrozen(r));assert.ok(verifyReceipt(b,r,keys.publicKey));assert.equal(r,f.persisted);f.original=r;if(f.mode==='lost')throw Error('lost publication receipt');return f.receiptOut({...r});}};
 function publisher(b){return new Publisher(b.targetDeviceId,{admit:async(_b,_l,p,effect,base64)=>{if(p.kind==='write')assert.equal(base64,bytes.toString('base64'));else assert.equal(base64,undefined);await effect();},resolveProtectedPaths:async()=>({stage:b.stagePath,target:b.targetPath}),flushDirectory:async d=>{const fd=await fs.open(d,'r');try{await fd.sync();}finally{await fd.close();}},signFinal:async data=>{f.signs++;return sign(null,data,keys.privateKey).toString('base64url');},persistFinalReceipt:async(_b,_p,r)=>{f.persists++;assert.ok(Object.isFrozen(r));f.persisted=r;}});}
 let w=new Worker(journal,remote,authority);
 try{const j=await w.create(scope,source,target);assert.equal((await w.step(j.id,scope)).state,'VERIFIED');f.step=()=>w.step(j.id,scope);f.recover=()=>w.recover(j.id,scope);f.reopen=()=>{w.close();w=new Worker(journal,remote,authority);};
 f.local=()=>{const db=new DatabaseSync(journal,{readOnly:true});try{return JSON.parse(db.prepare('SELECT body FROM durable_large_transfer WHERE id=?').get(j.id).body);}finally{db.close();}};
 f.lost=async()=>{f.mode='lost';await assert.rejects(f.step(),/TRANSFER_MUTATION_UNKNOWN/);assert.equal(f.local().state,'UNKNOWN');assert.equal(f.local().intent.requestId,f.original.requestId);f.reopen();};
 await fn(f);
 }finally{w.close();await fs.rm(dir,{recursive:true,force:true});}
}
test('normal actual signed publication snapshots before verify and reuses identical frozen receipt through commit',()=>fixture(async f=>{
 let raw;f.receiptOut=r=>(raw=r);f.afterVerify=async()=>{raw.proof='X'.repeat(86);raw.requestId=randomUUID();};f.afterHash=async()=>{raw.targetPath='mutated';raw.sha256='0'.repeat(64);};
 const v=await f.step();assert.equal(v.state,'COMPLETE');assert.equal(f.commits,1);assert.equal(f.verifications,1);assert.equal(f.local().commitId,f.commitId);assert.equal(f.dispatches,1);assert.equal(f.signs,1);assert.equal(f.persists,1);
}));
test('receipt accessor rejected without invocation; UNKNOWN survives restart and step never republishes',()=>fixture(async f=>{
 let gets=0;f.receiptOut=r=>{Object.defineProperty(r,'proof',{get(){gets++;return f.original.proof;}});return r;};
 await assert.rejects(f.step(),/TRANSFER_MUTATION_UNKNOWN/);assert.equal(gets,0);assert.equal(f.verifications,0);assert.equal(f.commits,0);const old=f.local();assert.equal(old.state,'UNKNOWN');assert.equal(old.intent.requestId,f.original.requestId);
 f.reopen();await assert.rejects(f.step(),/TRANSFER_RECONCILIATION_REQUIRED/);assert.deepEqual(f.local(),old);assert.equal(f.dispatches,1);
}));
test('committed recovery snapshots envelope receipt and commit before awaits, never redispatches',()=>fixture(async f=>{
 await f.lost();f.mode='committed';let pair;f.proofOut=p=>(pair=p);f.afterVerify=async()=>{pair.receipt.proof='X'.repeat(86);pair.commit.commitId=randomUUID();pair.commit.requestId=randomUUID();};f.afterHash=async()=>{pair.receipt={};pair.commit={commitId:'bad'};};
 const v=await f.recover();assert.equal(v.state,'COMPLETE');assert.equal(f.local().commitId,f.commitId);assert.equal(f.commits,0);assert.equal(f.recoveredCommits,0);assert.equal(f.nativeLookups,0);assert.equal(f.dispatches,1);
}));
test('persisted native receipt recovery reuses verified snapshot; commit accessor cannot clear original pending',()=>fixture(async f=>{
 await f.lost();let raw,gets=0;f.receiptOut=r=>(raw=r);f.afterVerify=async()=>{raw.proof='X'.repeat(86);raw.epoch=99;};f.commitOut=c=>{Object.defineProperty(c,'commitId',{get(){gets++;return f.commitId;}});return c;};
 const old=f.local();await assert.rejects(f.recover(),/TRANSFER_EXTERNAL_COMMIT_INVALID/);assert.equal(gets,0);assert.deepEqual(f.local(),old);assert.equal(f.recoveredCommits,1);assert.equal(f.dispatches,1);
 // Model the independent authority's persisted commit after a lost response.
 f.mode='committed';f.afterVerify=async()=>{};assert.equal((await f.recover()).state,'COMPLETE');assert.equal(f.local().commitId,f.commitId);assert.equal(f.recoveredCommits,1);assert.equal(f.dispatches,1);
}));
test('invalid signed receipt and recovery envelope accessor remain fail-closed without fallback',()=>fixture(async f=>{
 f.receiptOut=r=>({...r,proof:'A'.repeat(86)});await assert.rejects(f.step(),/TRANSFER_MUTATION_UNKNOWN/);assert.equal(f.verifications,1);assert.equal(f.commits,0);const old=f.local();
 f.mode='committed';let gets=0;f.proofOut=p=>{Object.defineProperty(p,'receipt',{get(){gets++;return p;}});return p;};
 await assert.rejects(f.recover(),/TRANSFER_PUBLICATION_UNRESOLVED/);assert.equal(gets,0);assert.equal(f.nativeLookups,0);assert.equal(f.recoveredCommits,0);assert.deepEqual(f.local(),old);assert.equal(f.dispatches,1);
}));
