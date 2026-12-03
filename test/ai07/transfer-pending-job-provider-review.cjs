'use strict';
// REVIEW ONLY: actual authenticated reconciliation client; no native effect
// callback, runtime grant, migration, new ledger or remote durable service.
const {createHash,createPublicKey,verify,randomBytes}=require('node:crypto');
const path=require('node:path');
const legacy=require('../ai02/legacy-terminal-cas-orchestration-review.cjs');
const {makeClient,originalText}=require('../ai02/legacy-terminal-provider-review.cjs');
const {canonical}=legacy;
const sha=x=>createHash('sha256').update(x).digest('hex'),digest=x=>sha(canonical(x));
const same=(a,b)=>canonical(a)===canonical(b);
const exact=(v,ks)=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===ks.length&&ks.every(k=>Object.hasOwn(v,k));
const hash=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const uuid=x=>typeof x==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(x)&&x!=='00000000-0000-0000-0000-000000000000';
const seq=x=>typeof x==='string'&&/^(0|[1-9][0-9]{0,18})$/.test(x)&&BigInt(x)<=9223372036854775807n;
const pos=x=>seq(x)&&x!=='0';
const safe=x=>Number.isSafeInteger(x)&&x>=0;
const raw=x=>typeof x==='string'&&Buffer.byteLength(x)<=32768;
const fresh=(n,max=Date.now()+5000)=>Number.isSafeInteger(n)&&n>Date.now()&&n<=max;
const deny=code=>{throw Error(code);};
const domain='nexowire.lifecycle.transfer-pending.provider.v1';
const sides=['TRANSFER_SOURCE','TRANSFER_TARGET'];
const first=['authorityId','storeId','jobId','requestId','jobSha256','claimSha256','terminalHead','planSha256','previousSequence','previousHash'];
const last=['evidenceSha256','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256'];
const successor=t=>sha(['nexowire.lifecycle.transfer-pending-job.v1',...first.map(k=>t[k]),String(BigInt(t.previousSequence)+1n),...last.map(k=>t[k])].join('|'));
const transitionDigest=t=>digest(['nexowire.lifecycle.transfer-pending-job.pending.v1',t]);
const prev=t=>({sequence:t.previousSequence,hash:t.previousHash});
const next=t=>({sequence:String(BigInt(t.previousSequence)+1n),hash:t.nextHash});
const validHead=h=>exact(h,['sequence','hash'])&&seq(h.sequence)&&hash(h.hash);
const cancelled=s=>{if(s?.aborted)deny('PENDING_JOB_CANCELLED');};
function signedKey(pem,pin){
 if(!hash(pin)||typeof pem!=='string'||!pem.startsWith('-----BEGIN PUBLIC KEY-----'))deny('PENDING_JOB_SIGNER_DENIED');
 const k=createPublicKey(pem);if(k.type!=='public'||k.asymmetricKeyType!=='ed25519'||sha(k.export({type:'spki',format:'der'}))!==pin)deny('PENDING_JOB_SIGNER_DENIED');return k;
}
function unpack(e,key){
 if(!exact(e,['payload','signature'])||typeof e.payload!=='string'||e.payload.length>32768||!/^[A-Za-z0-9_-]+$/.test(e.payload)||typeof e.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(e.signature))deny('PENDING_JOB_SIGNATURE_DENIED');
 const b=Buffer.from(e.payload,'base64url'),sig=Buffer.from(e.signature,'base64url');
 if(b.toString('base64url')!==e.payload||sig.length!==64||sig.toString('base64url')!==e.signature||!verify(null,b,key,sig))deny('PENDING_JOB_SIGNATURE_DENIED');
 const v=JSON.parse(b.toString('utf8'));if(!b.equals(Buffer.from(canonical(v))))deny('PENDING_JOB_SIGNATURE_DENIED');return v;
}
function setup(c,evidence){
 if(!c||!uuid(c.authorityId)||!uuid(c.storeId)||!uuid(c.directoryId)||!pos(c.directoryGeneration)||!uuid(c.restoreEpoch)||!hash(c.registrationSha256)||!exact(c.participants,sides)||!(evidence instanceof Uint8Array)||evidence.byteLength<32||evidence.byteLength>8192)deny('PENDING_JOB_CONFIG_DENIED');
 const configs=[c.witness,c.directory,...sides.map(s=>c.participants[s])];
 const pins=[c.originalSignerSpkiSha256,c.recoveryAckSpkiSha256,c.originalNativeSpkiSha256,c.originalTransferAuthoritySpkiSha256,...configs.map(x=>x?.signerSpkiSha256)];
 if(!pins.every(hash)||new Set(pins).size!==pins.length||configs.some(x=>pins.includes(x.serverSpkiSha256)))deny('PENDING_JOB_SIGNER_SEPARATION_DENIED');
 const nativeKey=signedKey(c.originalNativePublicKeyPem,c.originalNativeSpkiSha256),transferKey=signedKey(c.originalTransferAuthorityPublicKeyPem,c.originalTransferAuthoritySpkiSha256);
 const keys={witness:signedKey(c.witness.publicKeyPem,c.witness.signerSpkiSha256),directory:signedKey(c.directory.publicKeyPem,c.directory.signerSpkiSha256),...Object.fromEntries(sides.map(s=>[s,signedKey(c.participants[s].publicKeyPem,c.participants[s].signerSpkiSha256)]))};
 return Object.freeze({a:Object.freeze({...c}),nativeKey,transferKey,keys,evidence:Buffer.from(evidence).toString('base64url'),
 witness:makeClient(c.witness,'/v1/lifecycle/transition',c.authorityId,c.storeId,domain),
 directory:makeClient(c.directory,'/v1/lifecycle/owner-directory',c.authorityId,c.storeId,domain),
 writers:Object.freeze(Object.fromEntries(sides.map(s=>[s,makeClient(c.participants[s],'/v1/lifecycle/writer-evidence',c.authorityId,c.storeId,domain)])))});
}
function canonicalPath(p){
 return typeof p==='string'&&p.length<=4096&&/^[A-Z]:\\/i.test(p)&&p===path.win32.resolve(p)&&!p.includes('/')&&!p.slice(2).includes(':')&&!p.split('\\').slice(1).some(s=>!s||/[. ]$/.test(s)||/[\x00-\x1f<>:"/|?*]/.test(s)||/^(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)/i.test(s));
}
function original(r){
 const j=JSON.parse(r.job),c=JSON.parse(r.claim),b=j.binding,p=c.intent,t=c.legacy_terminal;
 if(!exact(j,['id','authority_id','owner_id','project_id','source_device_id','target_device_id','target_path_key','binding','epoch','lease_hash','confirmed_offset','stage_created','pending_id','state','final_receipt','final_commit'])||
 !exact(c,['request_id','job_id','claim_id','epoch','lease_hash','intent_hash','intent','state','legacy_terminal'])||
 !uuid(j.id)||j.authority_id!==r.authorityId||!uuid(j.owner_id)||!uuid(j.source_device_id)||!uuid(j.target_device_id)||!same(r.devices,[j.source_device_id,j.target_device_id])||j.source_device_id===j.target_device_id||
 !safe(j.epoch)||j.epoch<1||!safe(c.epoch)||c.epoch<1||c.epoch>j.epoch||!hash(j.lease_hash)||!hash(c.lease_hash)||(c.epoch===j.epoch&&c.lease_hash!==j.lease_hash)||
 !uuid(c.request_id)||!uuid(c.claim_id)||c.job_id!==j.id||j.pending_id!==c.request_id||!hash(c.intent_hash)||!safe(j.confirmed_offset)||typeof j.stage_created!=='boolean'||j.state!=='ACTIVE'||j.final_receipt!==null||j.final_commit!==null||!['APPLIED','NO_EFFECT'].includes(c.state))deny('PENDING_JOB_ORIGINAL_DENIED');
 if(!exact(b,['id','ownerId','projectId','sourceDeviceId','targetDeviceId','sourcePath','targetPath','stagePath','size','sha256'])||
 b.id!==j.id||b.ownerId!==j.owner_id||b.projectId!==j.project_id||typeof b.projectId!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,255}$/.test(b.projectId)||b.sourceDeviceId!==j.source_device_id||b.targetDeviceId!==j.target_device_id||
 ![b.sourcePath,b.targetPath,b.stagePath].every(canonicalPath)||!/^C:\\ProgramData\\/i.test(b.targetPath)||b.targetPath.toLowerCase().includes('.nexowire-upload-')||b.stagePath!==b.targetPath+'.nexowire-upload-'+b.id+'.part'||j.target_path_key!==b.targetPath.toLowerCase()||!safe(b.size)||!hash(b.sha256)||(b.size===0&&b.sha256!==sha('')))deny('PENDING_JOB_BINDING_DENIED');
 if(!exact(p,['kind','requestId','epoch','offset','length','sha256','dispatched'])||!['write','publish'].includes(p.kind)||p.requestId!==c.request_id||p.epoch!==c.epoch||p.dispatched!==true||!safe(p.offset)||!safe(p.length)||p.offset!==j.confirmed_offset||p.offset>b.size||p.length>65536||p.length>b.size-p.offset||!hash(p.sha256)||(p.offset>0&&!j.stage_created)||(p.kind==='publish'&&(p.offset!==b.size||p.length!==0||p.sha256!==b.sha256||!j.stage_created||c.epoch!==j.epoch))||(p.kind==='write'&&p.length===0&&(b.size!==0||p.offset!==0||j.stage_created||p.sha256!==b.sha256)))deny('PENDING_JOB_INTENT_DENIED');
 if(!exact(t,['authorityId','storeId','kind','rowId','originalSha256','jobSha256','originalState','previousSequence','previousHash','nextHash','outcome','evidenceSha256','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256'])||
 t.authorityId!==r.authorityId||t.storeId!==r.storeId||t.kind!=='TRANSFER_CLAIM'||t.rowId!==c.request_id||t.outcome!==c.state||!['ACTIVE','UNKNOWN','SETTLED','SEALED'].includes(t.originalState)||(t.originalState==='ACTIVE'&&t.outcome==='NO_EFFECT')||!uuid(t.ownerAccountId)||!pos(t.ownerEpoch)||!seq(t.previousSequence)||BigInt(t.previousSequence)+1n>BigInt(r.head.sequence)||!['originalSha256','jobSha256','previousHash','nextHash','evidenceSha256','directoryHead','frozenWitnessSha256'].every(k=>hash(t[k]))||legacy.successor(t)!==t.nextHash||t.previousHash===t.nextHash||t.jobSha256!==sha(r.job)||t.originalSha256!==sha(originalText(r.claim,t.originalState)))deny('PENDING_JOB_TERMINAL_HISTORY_DENIED');
 return {j,c,b,p,t};
}
function record(r,s,jid,rid){
 if(!exact(r,['authorityId','storeId','head','job','claim','devices'])||r.authorityId!==s.a.authorityId||r.storeId!==s.a.storeId||!validHead(r.head)||!raw(r.job)||!raw(r.claim)||!Array.isArray(r.devices)||r.devices.length!==2||!r.devices.every(uuid)||r.devices[0]===r.devices[1]||JSON.parse(r.job).id!==jid||JSON.parse(r.claim).request_id!==rid)deny('PENDING_JOB_RECORD_DENIED');return r;
}
function snapshot(v,s,expiry){
 if(!exact(v,['authorityId','storeId','head','state','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256','expiresMs'])||v.authorityId!==s.a.authorityId||v.storeId!==s.a.storeId||v.state!=='FROZEN'||!validHead(v.head)||!uuid(v.ownerAccountId)||!pos(v.ownerEpoch)||!hash(v.directoryHead)||!hash(v.frozenWitnessSha256)||!fresh(v.expiresMs,expiry))deny('PENDING_JOB_FROZEN_DENIED');return v;
}
const identity=f=>{const {expiresMs,...x}=f;return x;};
function challenge(r,o,f,nonce,consentDigest){
 return {domain:'nexowire.lifecycle.transfer-pending-job.mutation.v1',authorityId:r.authorityId,storeId:r.storeId,jobId:o.j.id,requestId:o.c.request_id,jobSha256:sha(r.job),claimSha256:sha(r.claim),terminalHead:o.t.nextHash,terminalSha256:legacy.transitionDigest(o.t),head:r.head,devices:r.devices,binding:o.b,intent:o.p,claimId:o.c.claim_id,claimEpoch:o.c.epoch,claimLeaseHash:o.c.lease_hash,intentSha256:o.c.intent_hash,jobEpoch:o.j.epoch,jobLeaseHash:o.j.lease_hash,outcome:o.c.state,confirmedOffset:o.j.confirmed_offset,stageCreated:o.j.stage_created,jobState:o.j.state,ownerAccountId:f.ownerAccountId,ownerEpoch:f.ownerEpoch,directoryHead:f.directoryHead,frozenWitnessSha256:f.frozenWitnessSha256,nonce,operatorEvidenceSha256:consentDigest};
}
function envelope(e,s,key,action,historical){
 const v=unpack(e,s.keys[key]);
 if(!exact(v,['domain','action','authorityId','storeId','nonce','requestSha256','issuedMs','expiresMs','result'])||v.domain!==domain||v.action!==action||v.authorityId!==s.a.authorityId||v.storeId!==s.a.storeId||!hash(v.nonce)||!hash(v.requestSha256)||!safe(v.issuedMs)||!safe(v.expiresMs)||v.issuedMs>Date.now()||v.expiresMs<=v.issuedMs||v.expiresMs-v.issuedMs>5000||(!historical&&!fresh(v.expiresMs)))deny('PENDING_JOB_ENVELOPE_DENIED');return v;
}
function directory(v,s,ch,decision,expiry,historical){
 if(!exact(v,['decision','challengeSha256','directoryId','directoryGeneration','restoreEpoch','registrationSha256','ownerAccountId','ownerEpoch','directoryHead','devices','originalNativeSpkiSha256','originalTransferAuthoritySpkiSha256','expiresMs'])||v.decision!==decision||v.challengeSha256!==digest(ch)||v.directoryId!==s.a.directoryId||v.directoryGeneration!==s.a.directoryGeneration||v.restoreEpoch!==s.a.restoreEpoch||v.registrationSha256!==s.a.registrationSha256||v.ownerAccountId!==ch.ownerAccountId||v.ownerEpoch!==ch.ownerEpoch||v.directoryHead!==ch.directoryHead||!same(v.devices,ch.devices)||v.originalNativeSpkiSha256!==s.a.originalNativeSpkiSha256||v.originalTransferAuthoritySpkiSha256!==s.a.originalTransferAuthoritySpkiSha256||!safe(v.expiresMs)||v.expiresMs>expiry||(!historical&&!fresh(v.expiresMs)))deny('PENDING_JOB_DIRECTORY_DENIED');
}
function claimHistory(v,ch,o){
 if(!exact(v,['challengeSha256','currentHead','terminal','receipt'])||v.challengeSha256!==digest(ch)||!same(v.currentHead,ch.head)||!same(v.terminal,o.t)||!exact(v.receipt,['state','transitionSha256','head'])||v.receipt.state!=='FROZEN_APPENDED'||v.receipt.transitionSha256!==legacy.transitionDigest(o.t)||!same(v.receipt.head,next(o.t)))deny('PENDING_JOB_TERMINAL_RECEIPT_DENIED');
 // This independent witness response attests the terminal receipt is an
 // ancestor of currentHead, not merely a local terminal-state observation.
}
// Verify only an archived exact response of the accepted transfer wire.
// Never call recover-commit/commit-recovered or reconstruct a lease token.
function verifyArchivedCommit(a,o,s,plan){
 const {b,p}=o;
 if(!exact(a,['request','response'])||!raw(a.request)||!exact(a.response,['payload','proof'])||!raw(a.response.payload)||typeof a.response.proof!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(a.response.proof))deny('PENDING_JOB_ARCHIVED_COMMIT_DENIED');
 const sig=Buffer.from(a.response.proof,'base64url');
 if(sig.length!==64||sig.toString('base64url')!==a.response.proof||!verify(null,Buffer.from(a.response.payload,'utf8'),s.transferKey,sig))deny('PENDING_JOB_ARCHIVED_COMMIT_SIGNATURE_DENIED');
 const req=JSON.parse(a.request),r=JSON.parse(a.response.payload),d='nexowire.large-transfer-authority.v1';
 const scope={ownerId:b.ownerId,projectId:b.projectId,sourceDeviceId:b.sourceDeviceId,targetDeviceId:b.targetDeviceId};
 if(!exact(req,['domain','authorityId','role','scope','action','nonce','args'])||req.domain!==d||req.authorityId!==s.a.authorityId||req.role!=='hub'||!same(req.scope,scope)||!['recover-commit','commit-recovered'].includes(req.action)||!hash(req.nonce)||
 !exact(r,['domain','authorityId','nonce','action','requestSha256','result'])||r.domain!==d||r.authorityId!==req.authorityId||r.nonce!==req.nonce||r.action!==req.action||r.requestSha256!==sha(a.request))deny('PENDING_JOB_ARCHIVED_COMMIT_DENIED');
 if(req.action==='recover-commit'){
  if(!same(req.args,{binding:b,intent:p})||!same(r.result,{receipt:plan.finalReceipt,commit:plan.finalCommit}))deny('PENDING_JOB_ARCHIVED_COMMIT_DENIED');
 }else if(!same(req.args,{binding:b,intent:p,receipt:plan.finalReceipt})||!same(r.result,plan.finalCommit))deny('PENDING_JOB_ARCHIVED_COMMIT_DENIED');
}
async function checkPlan(plan,o,s,nativeReceipt,afterSha256,archivedCommit){
 const {j,c,b,p}=o;
 if(!exact(plan,['outcome','offset','stageCreated','state','finalReceipt','finalCommit'])||plan.outcome!==c.state||!safe(plan.offset)||typeof plan.stageCreated!=='boolean')deny('PENDING_JOB_PLAN_DENIED');
 if(c.state==='NO_EFFECT'){
  if(plan.offset!==j.confirmed_offset||plan.stageCreated!==j.stage_created||plan.state!==j.state||plan.finalReceipt!==null||plan.finalCommit!==null||nativeReceipt!==null||archivedCommit!==null)deny('PENDING_JOB_NO_EFFECT_DENIED');return;
 }
 if(p.kind==='write'){
  if(plan.offset!==p.offset+p.length||plan.stageCreated!==true||plan.state!==j.state||plan.finalReceipt!==null||plan.finalCommit!==null||archivedCommit!==null)deny('PENDING_JOB_WRITE_DENIED');
 }else{
  const r=plan.finalReceipt,cm=plan.finalCommit;
  if(j.state!=='ACTIVE'||plan.offset!==p.offset||plan.stageCreated!==true||plan.state!=='COMPLETE'||!exact(r,['jobId','requestId','epoch','targetDeviceId','targetPath','size','sha256','proof'])||r.jobId!==b.id||r.requestId!==p.requestId||r.epoch!==p.epoch||r.targetDeviceId!==b.targetDeviceId||r.targetPath!==b.targetPath||r.size!==b.size||r.sha256!==b.sha256||!exact(cm,['jobId','requestId','epoch','sha256','commitId'])||cm.jobId!==b.id||cm.requestId!==p.requestId||cm.epoch!==p.epoch||cm.sha256!==b.sha256||!uuid(cm.commitId))deny('PENDING_JOB_PUBLICATION_DENIED');
  // Reuse the accepted native receipt verifier, not a replacement codec.
  const {verifyNativeTransferReceipt}=await import('../../src/agent/native-transfer-publisher.ts');
  if(!verifyNativeTransferReceipt(b,r,s.nativeKey))deny('PENDING_JOB_PUBLICATION_SIGNATURE_DENIED');
  verifyArchivedCommit(archivedCommit,o,s,plan);
 }
 // Existing write ACK alone is not a signed durable receipt. Require the
 // exact historical native durable proof; absence is a hard denial.
 const v=unpack(nativeReceipt,s.nativeKey),expected={domain:'nexowire.native-transfer.pending-durable.v1',authorityId:s.a.authorityId,storeId:s.a.storeId,jobId:b.id,requestId:p.requestId,claimId:c.claim_id,epoch:c.epoch,leaseHash:c.lease_hash,intentSha256:c.intent_hash,offset:p.offset,length:p.length,sha256:p.sha256,plan,durableStateSha256:afterSha256};
 if(!same(v,expected))deny('PENDING_JOB_DURABLE_RECEIPT_DENIED');
}
async function proofsChecked(bundle,s,ch,o,historical){
 if(!exact(bundle,['terminal','directory','source','target']))deny('PENDING_JOB_PROOFS_DENIED');
 const terminal=envelope(bundle.terminal,s,'witness','READ_PENDING_TERMINAL_CLAIM',historical);
 claimHistory(terminal.result,ch,o);
 const d=envelope(bundle.directory,s,'directory','VERIFY_PENDING_JOB_MUTATION',historical);
 directory(d.result,s,ch,'PENDING_JOB_MUTATION_ONLY',d.expiresMs,historical);
 let first,evidence,expires=Math.min(terminal.expiresMs,d.result.expiresMs),issued=Math.max(terminal.issuedMs,d.issuedMs);
 if(d.result.expiresMs<=d.issuedMs)deny('PENDING_JOB_PROOF_TIME_DENIED');
 if(terminal.requestSha256!==digest({domain,action:terminal.action,authorityId:s.a.authorityId,storeId:s.a.storeId,nonce:terminal.nonce,payload:{challenge:ch}}))deny('PENDING_JOB_TERMINAL_RECEIPT_DENIED');
 for(const [i,field] of ['source','target'].entries()){
  const v=envelope(bundle[field],s,sides[i],'READ_PENDING_JOB_FENCE',historical),p=v.result;
  if(!exact(p,['challengeSha256','writer','deviceId','permanentlyFenced','intentSha256','offset','length','sha256','beforeSha256','afterSha256','noWriteOrPublication','planSha256','nativeReceiptSha256','archivedCommitSha256','evidence','expiresMs'])||p.challengeSha256!==digest(ch)||p.writer!==sides[i]||p.deviceId!==ch.devices[i]||p.permanentlyFenced!==true||p.intentSha256!==o.c.intent_hash||p.offset!==o.p.offset||p.length!==o.p.length||p.sha256!==o.p.sha256||!hash(p.beforeSha256)||!hash(p.afterSha256)||!hash(p.planSha256)||!hash(p.nativeReceiptSha256)||!hash(p.archivedCommitSha256)||p.noWriteOrPublication!==(o.c.state==='NO_EFFECT')||!safe(p.expiresMs)||p.expiresMs>v.expiresMs||(!historical&&!fresh(p.expiresMs))||(o.c.state==='NO_EFFECT'&&p.beforeSha256!==p.afterSha256))deny('PENDING_JOB_FENCE_DENIED');
  if(p.expiresMs<=v.issuedMs||v.requestSha256!==digest({domain,action:v.action,authorityId:s.a.authorityId,storeId:s.a.storeId,nonce:v.nonce,payload:{challenge:ch,writer:sides[i],deviceId:ch.devices[i]}}))deny('PENDING_JOB_FENCE_DENIED');
  issued=Math.max(issued,v.issuedMs);
  // Each independent endpoint attests the same three evidence digests.
  // The actual artifacts are carried ONCE, by TARGET, to retain the exact
  // AI02 32KiB transport limit. SOURCE must verify, not echo, the evidence.
  const fact={beforeSha256:p.beforeSha256,afterSha256:p.afterSha256,planSha256:p.planSha256,nativeReceiptSha256:p.nativeReceiptSha256,archivedCommitSha256:p.archivedCommitSha256};
  if(first&&!same(first,fact))deny('PENDING_JOB_ENDPOINT_DISAGREEMENT');first=fact;expires=Math.min(expires,p.expiresMs);
  if(i===0){if(p.evidence!==null)deny('PENDING_JOB_EVIDENCE_SHAPE_DENIED');}
  else{
   if(!exact(p.evidence,['plan','nativeReceipt','archivedCommit'])||digest(p.evidence.plan)!==p.planSha256||digest(p.evidence.nativeReceipt)!==p.nativeReceiptSha256||digest(p.evidence.archivedCommit)!==p.archivedCommitSha256)deny('PENDING_JOB_EVIDENCE_DIGEST_DENIED');
   evidence=p.evidence;
  }
 }
 if(issued>=expires)deny('PENDING_JOB_PROOF_TIME_DENIED');
 await checkPlan(evidence.plan,o,s,evidence.nativeReceipt,first.afterSha256,evidence.archivedCommit);
 return {plan:evidence.plan,expires};
}
function transition(r,o,ch,plan,bundle){
 const x={authorityId:r.authorityId,storeId:r.storeId,jobId:o.j.id,requestId:o.c.request_id,jobSha256:sha(r.job),claimSha256:sha(r.claim),terminalHead:o.t.nextHash,planSha256:sha(canonical(plan)),previousSequence:r.head.sequence,previousHash:r.head.hash,evidenceSha256:digest(bundle),ownerAccountId:ch.ownerAccountId,ownerEpoch:ch.ownerEpoch,directoryHead:ch.directoryHead,frozenWitnessSha256:ch.frozenWitnessSha256};
 if(BigInt(x.previousSequence)>=9223372036854775807n)deny('PENDING_JOB_SEQUENCE_DENIED');return {...x,nextHash:successor(x)};
}
function receipt(v,t,state){
 if(!exact(v,['state','transitionSha256','head'])||v.state!==state||v.transitionSha256!==transitionDigest(t)||!same(v.head,state==='FROZEN_PENDING'?prev(t):next(t)))deny('PENDING_JOB_RECEIPT_DENIED');
}
async function begin(pool){
 const db=await pool.connect();try{await db.query('BEGIN');await db.query("SET LOCAL synchronous_commit='on'");await db.query("SET LOCAL statement_timeout='3000ms'");await db.query("SET LOCAL lock_timeout='2000ms'");await db.query("SET LOCAL idle_in_transaction_session_timeout='30000ms'");return db;}catch(e){db.release(true);throw e;}
}
async function read(db,s,jid,rid){
 const x=await db.query('SELECT helper_selection.read_pending_transfer_job($1,$2,$3) AS record',[s.a.authorityId,jid,rid]);if(x.rows.length!==1)deny('PENDING_JOB_RECORD_DENIED');return record(x.rows[0].record,s,jid,rid);
}
function verifyAfter(actual,before,t,plan){
 const j=JSON.parse(before.job),expected={...j,pending_id:null,confirmed_offset:plan.offset,stage_created:plan.stageCreated,state:plan.state,final_receipt:plan.finalReceipt,final_commit:plan.finalCommit};
 if(actual.authorityId!==before.authorityId||actual.storeId!==before.storeId||!same(actual.head,next(t))||actual.claim!==before.claim||!same(actual.devices,before.devices)||!same(JSON.parse(actual.job),expected))deny('PENDING_JOB_READBACK_DENIED');
}
async function stage(db,r,t,plan){
 const x=await db.query('SELECT helper_selection.stage_pending_transfer_job($1::jsonb,$2,$3,$4) AS head',[JSON.stringify(t),r.job,r.claim,canonical(plan)]);
 if(x.rows.length!==1||x.rows[0].head!==t.nextHash)deny('PENDING_JOB_STAGE_DENIED');
}
async function frozen(s,r,signal){
 const x=await s.witness('READ_FROZEN_PENDING_JOB_STATE',{},signal),f=snapshot(x.value,s,x.expiresMs);
 if(!same(f.head,r.head))deny('PENDING_JOB_FROZEN_DENIED');return f;
}
async function historical(s,r,jid,rid,signal){
 const x=await s.witness('READ_FROZEN_PENDING_JOB_HISTORY',{jobId:jid,requestId:rid,local:r.head,operatorEvidence:s.evidence},signal),v=x.value;
 if(!exact(v,['snapshot','transition','receipt','originalJob','originalClaim','challenge','proofs'])||!raw(v.originalJob)||!raw(v.originalClaim))deny('PENDING_JOB_HISTORY_DENIED');
 const t=v.transition,f=snapshot(v.snapshot,s,x.expiresMs);
 if(!exact(t,[...first,...last,'nextHash'])||t.authorityId!==r.authorityId||t.storeId!==r.storeId||t.jobId!==jid||t.requestId!==rid||!seq(t.previousSequence)||BigInt(t.previousSequence)>=9223372036854775807n||!validHead(prev(t))||!hash(t.nextHash)||!uuid(t.ownerAccountId)||!pos(t.ownerEpoch)||!hash(t.directoryHead)||!hash(t.frozenWitnessSha256)||!same(f.head,next(t))||f.frozenWitnessSha256!==transitionDigest(t)||(!same(r.head,prev(t))&&!same(r.head,next(t))))deny('PENDING_JOB_HISTORY_DENIED');
 const before=record({...r,head:prev(t),job:v.originalJob,claim:v.originalClaim},s,jid,rid),o=original(before),ch=v.challenge;
 if(!ch||!hash(ch.nonce)||!hash(ch.operatorEvidenceSha256)||!same(ch,challenge(before,o,t,ch.nonce,ch.operatorEvidenceSha256)))deny('PENDING_JOB_HISTORY_DENIED');
 const checked=await proofsChecked(v.proofs,s,ch,o,true);
 if(!same(t,transition(before,o,ch,checked.plan,v.proofs)))deny('PENDING_JOB_HISTORY_DENIED');
 receipt(v.receipt,t,'FROZEN_APPENDED');
 if(same(r.head,prev(t))){if(!same(r,before))deny('PENDING_JOB_HISTORY_DIVERGED');}else verifyAfter(r,before,t,checked.plan);
 return {t,before,plan:checked.plan,f};
}
function sameHistory(a,b){return same(a.t,b.t)&&same(a.before,b.before)&&same(a.plan,b.plan)&&same(identity(a.f),identity(b.f));}
async function cleanup(db,commitAttempted){if(!db)return;let destroy=commitAttempted;if(!destroy)try{await db.query('ROLLBACK');}catch{destroy=true;}db.release(destroy);}
async function postRead(pool,s,jid,rid,h,signal){
 let db=await begin(pool);try{const r=await read(db,s,jid,rid);verifyAfter(r,h.before,h.t,h.plan);const remote=await historical(s,r,jid,rid,signal);if(!sameHistory(h,remote))deny('PENDING_JOB_HISTORY_DIVERGED');cancelled(signal);await db.query('ROLLBACK');db.release(false);db=undefined;}finally{await cleanup(db,false);}
}
async function reconcilePendingJob(pool,c,jid,rid,evidence,signal){
 cancelled(signal);if(!uuid(jid)||!uuid(rid))deny('PENDING_JOB_SCOPE_DENIED');const s=setup(c,evidence);
 let db,attempted,commitAttempted=false;
 try{
  db=await begin(pool);const r=await read(db,s,jid,rid),o=original(r),f=await frozen(s,r,signal);
  const ch=challenge(r,o,f,randomBytes(32).toString('hex'),sha(Buffer.from(evidence)));
  const terminal=await s.witness('READ_PENDING_TERMINAL_CLAIM',{challenge:ch},signal);
  const d=await s.directory('VERIFY_PENDING_JOB_MUTATION',{challenge:ch,operatorEvidence:s.evidence},signal);
  const ac=new AbortController(),cancel=()=>ac.abort();signal?.addEventListener('abort',cancel,{once:true});if(signal?.aborted)cancel();
  let observations;
  try{observations=await Promise.all(sides.map((side,i)=>s.writers[side]('READ_PENDING_JOB_FENCE',{challenge:ch,writer:side,deviceId:r.devices[i]},ac.signal)));}finally{signal?.removeEventListener('abort',cancel);ac.abort();}
  const bundle={terminal:terminal.envelope,directory:d.envelope,source:observations[0].envelope,target:observations[1].envelope};
  const {plan,expires}=await proofsChecked(bundle,s,ch,o,false),after=await frozen(s,r,signal);
  if(!same(identity(f),identity(after))||!fresh(expires)||!fresh(f.expiresMs)||!same(r,await read(db,s,jid,rid)))deny('PENDING_JOB_PREPARE_DIVERGED');
  cancelled(signal);const t=transition(r,o,ch,plan,bundle);
  const live=c.pendingJobLiveCustody===undefined?null:await require('./pending-job-r6-custody-review.cjs').attach(db,t,c,signal);attempted=t;
  receipt((await s.witness('PREPARE_FROZEN_PENDING_JOB',{transition:t,challenge:ch,proofs:bundle,originalJob:r.job,originalClaim:r.claim,operatorEvidence:s.evidence},signal)).value,t,'FROZEN_PENDING');
  await stage(db,r,t,plan);if(live){verifyAfter(await read(db,s,jid,rid),r,t,plan);await live.staged();}cancelled(signal);if(!fresh(expires))deny('PENDING_JOB_PROOF_EXPIRED');
  receipt((await s.witness('APPEND_FROZEN_PENDING_JOB',{transition:t},signal)).value,t,'FROZEN_APPENDED');
  const staged=await read(db,s,jid,rid);verifyAfter(staged,r,t,plan);
  const h=await historical(s,staged,jid,rid,signal);
  if(!same(h.t,t)||!same(h.before,r)||!same(h.plan,plan)||h.f.ownerAccountId!==ch.ownerAccountId||h.f.ownerEpoch!==ch.ownerEpoch||h.f.directoryHead!==ch.directoryHead)deny('PENDING_JOB_HISTORY_DIVERGED');
  cancelled(signal);commitAttempted=true;await db.query('COMMIT');db.release(false);db=undefined;commitAttempted=false;
  await postRead(pool,s,jid,rid,h,signal);cancelled(signal);
  return Object.freeze({status:'PENDING_JOB_RECORDED_FROZEN',head:Object.freeze(next(t))});
 }catch(e){
  await cleanup(db,commitAttempted);
  // Parent cancellation must not suppress best-effort independent freeze.
  // The remote service MUST retain pending on ambiguous replies itself.
  if(attempted)try{const x=(await s.witness('FREEZE_PENDING_JOB_UNKNOWN',{transition:attempted})).value;if(!exact(x,['state','transitionSha256','head'])||x.state!=='FROZEN_UNKNOWN'||x.transitionSha256!==transitionDigest(attempted)||(!same(x.head,prev(attempted))&&!same(x.head,next(attempted))))deny('PENDING_JOB_FREEZE_DENIED');}catch{/* still UNKNOWN; never return success */}
  throw e;
 }
}
async function reconstructPendingJob(pool,c,jid,rid,evidence,signal){
 cancelled(signal);if(!uuid(jid)||!uuid(rid))deny('PENDING_JOB_SCOPE_DENIED');const s=setup(c,evidence);let db,commitAttempted=false;
 try{
  db=await begin(pool);const r=await read(db,s,jid,rid),h=await historical(s,r,jid,rid,signal),already=same(r.head,next(h.t));
  const ch={domain:'nexowire.lifecycle.transfer-pending-job.reconstruction.v1',authorityId:r.authorityId,storeId:r.storeId,jobId:jid,requestId:rid,local:r.head,transitionSha256:transitionDigest(h.t),devices:r.devices,ownerAccountId:h.f.ownerAccountId,ownerEpoch:h.f.ownerEpoch,directoryHead:h.f.directoryHead,nonce:randomBytes(32).toString('hex')};
  const d=await s.directory('VERIFY_PENDING_JOB_RECONSTRUCTION',{challenge:ch,operatorEvidence:s.evidence},signal);
  directory(d.value,s,ch,'PENDING_JOB_RECONSTRUCTION_ONLY',d.expiresMs,false);
  if(!sameHistory(h,await historical(s,r,jid,rid,signal))||!same(r,await read(db,s,jid,rid))||!fresh(d.value.expiresMs))deny('PENDING_JOB_HISTORY_DIVERGED');
  cancelled(signal);
  if(!already)await stage(db,h.before,h.t,h.plan);
  const local=await read(db,s,jid,rid);verifyAfter(local,h.before,h.t,h.plan);
  if(!sameHistory(h,await historical(s,local,jid,rid,signal))||!fresh(d.value.expiresMs))deny('PENDING_JOB_HISTORY_DIVERGED');
  cancelled(signal);if(already)await db.query('ROLLBACK');else{commitAttempted=true;await db.query('COMMIT');}
  db.release(false);db=undefined;commitAttempted=false;
  await postRead(pool,s,jid,rid,h,signal);cancelled(signal);
  return Object.freeze({status:'PENDING_JOB_RECORDED_FROZEN',head:Object.freeze(next(h.t)),reconstructed:!already});
 }catch(e){await cleanup(db,commitAttempted);throw e;}
}
module.exports={reconcilePendingJob,reconstructPendingJob,successor,transitionDigest,canonical};
