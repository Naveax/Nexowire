'use strict';
const {test}=require('node:test');const assert=require('node:assert/strict');const {randomUUID,createHash}=require('node:crypto');
const {reviewTerminalCas,successor,transitionDigest,canonical}=require('./legacy-terminal-cas-orchestration-review.cjs');
const sha=s=>createHash('sha256').update(s).digest('hex');
function fixture(options={}){
 const authorityId=randomUUID(),storeId=randomUUID(),rowId=randomUUID(),ownerAccountId=randomUUID(),kind=options.kind??'TRANSFER_CLAIM',devices=kind==='TRANSFER_CLAIM'?[randomUUID(),randomUUID()]:[randomUUID()];
 const record={authorityId,storeId,kind,rowId,head:{sequence:'0',hash:'0'.repeat(64)},original:JSON.stringify({state:'ACTIVE',immutable:'original',legacy_terminal:null}),originalJob:kind==='TRANSFER_CLAIM'?'{"pending_id":"original"}':null,state:kind==='CORE_CLAIM'?'RESERVED':'ACTIVE',devices,terminal:null};
 let local=structuredClone(record),remote=structuredClone(record.head),staged,external,logs=[],connection=0,readCount=0,frozenReads=0;
 const f={authorityId,storeId,rowId,kind,logs,local:()=>local,remote:()=>remote,external:()=>external,record};
 f.pool={async connect(){const id=++connection;logs.push('connect'+id);return {async query(sql,args){
  if(sql.includes('read_legacy_terminal_record')){readCount++;logs.push('read'+id);const row=structuredClone(local);if(options.rowDrift&&readCount===2)row.original+=' ';if(options.readbackDrift&&id===2)row.originalJob+=' ';return {rows:[{record:row}]};}
  if(sql.includes('stage_legacy_terminal')){logs.push('stage');if(options.stageFails)throw Error('stage denied');const t=JSON.parse(args[0]);assert.equal(args[1],record.original);assert.equal(args[2],record.originalJob);assert.equal(successor(t),t.nextHash);staged=t;return {rows:[{head:t.nextHash}]};}
  if(sql==='COMMIT'){logs.push('commit');if(options.commitLost)throw Error('commit lost');const t=staged;local={...local,head:{sequence:String(BigInt(t.previousSequence)+1n),hash:t.nextHash},terminal:t,state:kind==='TRANSFER_CLAIM'?t.outcome:'RELEASED',original:JSON.stringify({...JSON.parse(local.original),state:kind==='TRANSFER_CLAIM'?t.outcome:'RELEASED',legacy_terminal:t})};}
  if(sql==='ROLLBACK')logs.push('rollback'+id);
  if(sql.includes(' AS same'))return {rows:[{same:!options.identityDrift}]};return {rows:[]};},release(destroy){logs.push('release'+id+':'+destroy);}};}};
 const receipt=(t,state)=>({state,transitionSha256:transitionDigest(t),head:state==='FROZEN_PENDING'?{sequence:t.previousSequence,hash:t.previousHash}:{sequence:String(BigInt(t.previousSequence)+1n),hash:t.nextHash}});
 f.boundary={async readFrozen(a,signal){assert.equal(a,authorityId);assert.ok(signal instanceof AbortSignal);logs.push('frozen');frozenReads++;return {authorityId,storeId,head:remote,state:'FROZEN',ownerAccountId:options.ownerDrift&&frozenReads===2?randomUUID():ownerAccountId,ownerEpoch:'2',directoryHead:'d'.repeat(64),frozenWitnessSha256:'f'.repeat(64),expiresMs:Date.now()+4000};},
 async verifyMutation(c,signal){assert.ok(signal instanceof AbortSignal);logs.push('verify');assert.deepEqual(c.devices,devices);return {decision:options.statusOnly?'TERMINAL_STATUS_ONLY':'TERMINAL_MUTATION_ONLY',challengeSha256:sha(canonical(c)),outcome:'NO_EFFECT',evidenceSha256:'e'.repeat(64),expiresMs:Date.now()+2000};},
 async prepareFrozenTerminal(t){logs.push('prepare');external=t;if(options.prepareLost)throw Error('prepare lost');return receipt(t,'FROZEN_PENDING');},
 async appendFrozenTerminal(t){logs.push('append');remote={sequence:String(BigInt(t.previousSequence)+1n),hash:t.nextHash};if(options.appendLost)throw Error('append lost');return receipt(t,'FROZEN_APPENDED');},
 async readTerminalCommit(t){logs.push('readback');return options.badReceipt?{...receipt(t,'FROZEN_APPENDED'),transitionSha256:'b'.repeat(64)}:receipt(t,'FROZEN_APPENDED');},
 async freezeUnknown(t){logs.push('freeze');assert.equal(t,external);if(options.freezeFails)throw Error('freeze unavailable');}};
 f.run=()=>reviewTerminalCas(f.pool,f.boundary,authorityId,kind,rowId);return f;
}
test('all three original record kinds stage on same head, readback only and no ACK',async()=>{for(const kind of ['HELPER_LEASE','CORE_CLAIM','TRANSFER_CLAIM']){const f=fixture({kind});const v=await f.run();assert.deepEqual(v,{status:'TERMINAL_RECORDED_FROZEN',head:f.remote()});assert.equal(f.local().originalJob,f.record.originalJob);assert.deepEqual(f.logs.filter(x=>['verify','prepare','stage','append','commit','readback'].includes(x)),['verify','prepare','stage','append','commit','readback']);}});
for(const [label,options,error,freeze] of [
 ['status-only proof is not mutation approval',{statusOnly:true},/APPROVAL_DENIED/,false],
 ['owner rotation denies before prepare',{ownerDrift:true},/PREPARE_DIVERGED/,false],
 ['row change denies before prepare',{rowDrift:true},/PREPARE_DIVERGED/,false],
 ['lost prepare freezes without SQL stage',{prepareLost:true},/prepare lost/,true],
 ['SQL stage error freezes pending',{stageFails:true},/stage denied/,true],
 ['lost append freezes and rolls back local transaction',{appendLost:true},/append lost/,true],
 ['ambiguous commit destroys connection and freezes',{commitLost:true},/commit lost/,true],
 ['readback drift denies status and freezes',{readbackDrift:true},/READBACK_DENIED/,true],
 ['invalid signed-transport receipt denies status',{badReceipt:true},/RECEIPT_DENIED/,true],
 ['immutable original comparison fails closed',{identityDrift:true},/READBACK_DENIED/,true],
 ['freeze RPC failure never changes unknown to success',{prepareLost:true,freezeFails:true},/prepare lost/,true],
])test(label,async()=>{const f=fixture(options);await assert.rejects(f.run(),error);assert.equal(f.logs.includes('freeze'),freeze);assert.equal(f.logs.filter(x=>x==='prepare').length,freeze?1:0);if(options.commitLost)assert.ok(f.logs.includes('release1:true'));if(options.prepareLost)assert.ok(!f.logs.includes('stage'));});
