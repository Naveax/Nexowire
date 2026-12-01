'use strict';
// REVIEW ONLY: no runtime entrypoint, deployment factory, signer or effect ACK.
// Models a terminal-only extension of the SAME V3 witness/head, not a second
// witness or ledger. Every boundary response must be independently authenticated
// by the real provider; this module's injected boundary is fixture-only today.
const {createHash,randomBytes}=require('node:crypto');
const sha=s=>createHash('sha256').update(s,'utf8').digest('hex');
const hex=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const uuid=s=>typeof s==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(s);
const sequence=s=>typeof s==='string'&&/^(0|[1-9][0-9]{0,18})$/.test(s)&&BigInt(s)<=9223372036854775807n;
const same=(a,b)=>canonical(a)===canonical(b);
function canonical(x){if(x===null||typeof x!=='object')return JSON.stringify(x);if(Array.isArray(x))return '['+x.map(canonical).join(',')+']';return '{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+canonical(x[k])).join(',')+'}';}
const exact=(o,keys)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));
const deny=code=>{throw Error(code);};
const states={HELPER_LEASE:['ACTIVE','COMMITTED'],CORE_CLAIM:['RESERVED','COMMITTED'],TRANSFER_CLAIM:['ACTIVE','UNKNOWN','SETTLED','SEALED']};
const boundFields=['authorityId','storeId','kind','rowId','originalSha256','jobSha256','originalState','previousSequence','previousHash'];
const tail=['outcome','evidenceSha256','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256'];
function successor(t){return sha(['nexowire.lifecycle.legacy-terminal.v1',...boundFields.map(k=>t[k]),String(BigInt(t.previousSequence)+1n),...tail.map(k=>t[k])].join('|'));}
const transitionDigest=t=>sha(canonical(['nexowire.lifecycle.legacy-terminal.pending.v1',t]));
function validRecord(r,authorityId,kind,rowId){
 if(!exact(r,['authorityId','storeId','head','kind','rowId','original','originalJob','state','devices','terminal'])||r.authorityId!==authorityId||r.kind!==kind||r.rowId!==rowId||!uuid(r.storeId)||!exact(r.head,['sequence','hash'])||!sequence(r.head.sequence)||!hex(r.head.hash)||typeof r.original!=='string'||Buffer.byteLength(r.original)>32768||!Array.isArray(r.devices)||r.devices.length!==(kind==='TRANSFER_CLAIM'?2:1)||!r.devices.every(uuid)||new Set(r.devices).size!==r.devices.length)deny('LEGACY_RECORD_DENIED');
 if(kind==='TRANSFER_CLAIM'?(typeof r.originalJob!=='string'||Buffer.byteLength(r.originalJob)>32768):r.originalJob!==null)deny('LEGACY_RECORD_DENIED');
 return r;
}
function assertFreshFrozen(f,r){
 if(!exact(f,['authorityId','storeId','head','state','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256','expiresMs'])||f.authorityId!==r.authorityId||f.storeId!==r.storeId||!same(f.head,r.head)||f.state!=='FROZEN'||!uuid(f.ownerAccountId)||!sequence(f.ownerEpoch)||f.ownerEpoch==='0'||!hex(f.directoryHead)||!hex(f.frozenWitnessSha256)||!Number.isSafeInteger(f.expiresMs)||f.expiresMs<=Date.now()||f.expiresMs>Date.now()+5000)deny('LEGACY_FROZEN_WITNESS_DENIED');
 return f;
}
function frozenIdentity(f){const {expiresMs,...identity}=f;return identity;}
// All provider operations have a local deadline and cooperative cancellation.
// This does NOT prove the remote operation stopped. Mutating calls that may
// have reached the provider are treated as UNKNOWN; never replay or thaw.
async function bounded(fn,ms=3000){const ac=new AbortController(),start=process.hrtime.bigint();let timer;try{const result=await Promise.race([new Promise((_,reject)=>{timer=setTimeout(()=>{reject(Error('LEGACY_TERMINAL_PROVIDER_TIMEOUT'));ac.abort();},ms);}),Promise.resolve().then(()=>fn(ac.signal))]);if(ac.signal.aborted||process.hrtime.bigint()-start>=BigInt(ms)*1000000n)deny('LEGACY_TERMINAL_PROVIDER_TIMEOUT');return result;}finally{clearTimeout(timer);ac.abort();}}
async function read(db,authorityId,kind,rowId){const v=await db.query('SELECT helper_selection.read_legacy_terminal_record($1,$2,$3) AS record',[authorityId,kind,rowId]);if(v.rows.length!==1)deny('LEGACY_RECORD_DENIED');return validRecord(v.rows[0].record,authorityId,kind,rowId);}
async function begin(pool){const db=await pool.connect();try{await db.query('BEGIN');await db.query("SET LOCAL statement_timeout='3000ms'");await db.query("SET LOCAL lock_timeout='2000ms'");await db.query("SET LOCAL idle_in_transaction_session_timeout='30000ms'");await db.query("SET LOCAL synchronous_commit='on'");return db;}catch(e){db.release(true);throw e;}}
function checkReceipt(v,t,state){if(!exact(v,['state','transitionSha256','head'])||v.state!==state||v.transitionSha256!==transitionDigest(t)||!same(v.head,state==='FROZEN_PENDING'?{sequence:t.previousSequence,hash:t.previousHash}:{sequence:String(BigInt(t.previousSequence)+1n),hash:t.nextHash}))deny('LEGACY_TERMINAL_RECEIPT_DENIED');}
/** Review-only sequence. The boundary must use registered independent signer
 * keys, mutation-specific owner consent, both endpoint proofs where applicable,
 * exact nonce/digests and a durable frozen external CAS. Never use old
 * TERMINAL_STATUS_ONLY proofs, a local DB flag, or this test fixture in runtime.
 * prepare/append must atomically compare the SAME authority/store/head/current
 * directory/frozen version, retain pending on lost replies, and never thaw.
 */
async function reviewTerminalCas(pool,boundary,authorityId,kind,rowId){
 if(!uuid(authorityId)||!uuid(rowId)||!Object.hasOwn(states,kind))deny('LEGACY_TERMINAL_SCOPE_DENIED');
 let db,transition,record,pendingAttempted=false,commitAttempted=false,committed=false,destroy=false;
 try{
  db=await begin(pool);record=await read(db,authorityId,kind,rowId);
  if(record.terminal!==null||!states[kind].includes(record.state)||BigInt(record.head.sequence)>=9223372036854775807n)deny('LEGACY_TERMINAL_ALREADY_OR_INVALID');
  const frozen=assertFreshFrozen(await bounded(s=>boundary.readFrozen(authorityId,s)),record);
  const challenge=Object.freeze({domain:'nexowire.lifecycle.legacy-terminal.mutation.v1',authorityId,storeId:record.storeId,kind,rowId,head:Object.freeze({...record.head}),originalSha256:sha(record.original),jobSha256:record.originalJob===null?'0'.repeat(64):sha(record.originalJob),devices:Object.freeze([...record.devices]),originalState:record.state,ownerAccountId:frozen.ownerAccountId,ownerEpoch:frozen.ownerEpoch,directoryHead:frozen.directoryHead,frozenWitnessSha256:frozen.frozenWitnessSha256,nonce:randomBytes(32).toString('hex')});
  // Verification-only boundary, must authenticate new mutation-specific consent
  // and signed permanent fence for the exact original, not produce a grant.
  const approval=await bounded(s=>boundary.verifyMutation(challenge,s));
  if(!exact(approval,['decision','challengeSha256','outcome','evidenceSha256','expiresMs'])||approval.decision!=='TERMINAL_MUTATION_ONLY'||approval.challengeSha256!==sha(canonical(challenge))||!['APPLIED','NO_EFFECT'].includes(approval.outcome)||!hex(approval.evidenceSha256)||!Number.isSafeInteger(approval.expiresMs)||approval.expiresMs<=Date.now()||approval.expiresMs>frozen.expiresMs)deny('LEGACY_TERMINAL_MUTATION_APPROVAL_DENIED');
  const after=assertFreshFrozen(await bounded(s=>boundary.readFrozen(authorityId,s)),record);
  if(!same(frozenIdentity(after),frozenIdentity(frozen))||approval.expiresMs<=Date.now()||!same(record,await read(db,authorityId,kind,rowId)))deny('LEGACY_TERMINAL_PREPARE_DIVERGED');
  const t={authorityId,storeId:record.storeId,kind,rowId,originalSha256:challenge.originalSha256,jobSha256:challenge.jobSha256,originalState:record.state,previousSequence:record.head.sequence,previousHash:record.head.hash,outcome:approval.outcome,evidenceSha256:approval.evidenceSha256,ownerAccountId:frozen.ownerAccountId,ownerEpoch:frozen.ownerEpoch,directoryHead:frozen.directoryHead,frozenWitnessSha256:frozen.frozenWitnessSha256};
  transition=Object.freeze({...t,nextHash:successor(t)});
  // Lost prepare acknowledgement is already UNKNOWN. Set flag BEFORE I/O.
  pendingAttempted=true;checkReceipt(await bounded(s=>boundary.prepareFrozenTerminal(transition,s)),transition,'FROZEN_PENDING');
  const staged=await db.query('SELECT helper_selection.stage_legacy_terminal($1::jsonb,$2,$3) AS head',[JSON.stringify(transition),record.original,record.originalJob]);
  if(staged.rows.length!==1||staged.rows[0].head!==transition.nextHash)deny('LEGACY_TERMINAL_STAGE_DENIED');
  checkReceipt(await bounded(s=>boundary.appendFrozenTerminal(transition,s)),transition,'FROZEN_APPENDED');
  commitAttempted=true;await db.query('COMMIT');committed=true;db.release(false);db=undefined;
  // Fresh transaction, same anchor, exact immutable original bytes compared by
  // PostgreSQL JSONB to avoid JS rounding any original bigint field.
  db=await begin(pool);const actual=await read(db,authorityId,kind,rowId);
  const expectedHead={sequence:String(BigInt(transition.previousSequence)+1n),hash:transition.nextHash};
  if(actual.storeId!==transition.storeId||!same(actual.head,expectedHead)||!same(actual.terminal,transition)||actual.state!==(kind==='TRANSFER_CLAIM'?transition.outcome:'RELEASED')||actual.originalJob!==record.originalJob||!same(actual.devices,record.devices))deny('LEGACY_TERMINAL_READBACK_DENIED');
  const comparison=await db.query("SELECT ($1::jsonb-ARRAY['state','legacy_terminal'])=($2::jsonb-ARRAY['state','legacy_terminal']) AS same",[actual.original,record.original]);
  if(comparison.rows.length!==1||comparison.rows[0].same!==true)deny('LEGACY_TERMINAL_READBACK_DENIED');
  const witness=assertFreshFrozen(await bounded(s=>boundary.readFrozen(authorityId,s)),actual);
  if(witness.ownerAccountId!==transition.ownerAccountId||witness.ownerEpoch!==transition.ownerEpoch||witness.directoryHead!==transition.directoryHead)deny('LEGACY_TERMINAL_READBACK_DENIED');
  checkReceipt(await bounded(s=>boundary.readTerminalCommit(transition,s)),transition,'FROZEN_APPENDED');
  await db.query('ROLLBACK');db.release(false);db=undefined;
  return Object.freeze({status:'TERMINAL_RECORDED_FROZEN',head:Object.freeze(expectedHead)});
 }catch(e){
  // Freeze before accepting another operation. No automatic retry, no ACK.
  // If a remote call timed out, provider MUST retain pending/frozen state even
  // if this explicit freeze request also fails. Actual provider is NOT_RUN.
  if(db){if(commitAttempted&&!committed)destroy=true;else try{await db.query('ROLLBACK');}catch{destroy=true;}db.release(destroy);db=undefined;}
  if(pendingAttempted)try{await bounded(s=>boundary.freezeUnknown(transition,s));}catch{/* remain UNKNOWN; never return success */}
  throw e;
 }
}
module.exports={reviewTerminalCas,successor,transitionDigest,canonical};
