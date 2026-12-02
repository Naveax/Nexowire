'use strict';
// REVIEW ONLY. No production factory, migration, provisioning, signer, or effect.
// Same V3 authority/store/head and accepted stage_legacy_terminal SQL.
const {createHash,createPublicKey,randomBytes,verify,X509Certificate}=require('node:crypto');
const {request}=require('node:https');
const {checkServerIdentity}=require('node:tls');
const sha=x=>createHash('sha256').update(x).digest('hex');
const hash=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const uuid=x=>typeof x==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(x)&&x!=='00000000-0000-0000-0000-000000000000';
const seq=x=>typeof x==='string'&&/^(0|[1-9][0-9]{0,18})$/.test(x)&&BigInt(x)<=9223372036854775807n;
const pos=x=>seq(x)&&x!=='0';
const exact=(v,ks)=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===ks.length&&ks.every(k=>Object.hasOwn(v,k));
const deny=code=>{throw Error(code);};
function codec(){return require('./legacy-terminal-cas-orchestration-review.cjs');}
const canonical=v=>codec().canonical(v);
const same=(a,b)=>canonical(a)===canonical(b);
const digest=v=>sha(canonical(v));
const transitionDigest=t=>codec().transitionDigest(t);
const previous=t=>({sequence:t.previousSequence,hash:t.previousHash});
const next=t=>({sequence:String(BigInt(t.previousSequence)+1n),hash:t.nextHash});
const states={HELPER_LEASE:['ACTIVE','COMMITTED'],CORE_CLAIM:['RESERVED','COMMITTED'],TRANSFER_CLAIM:['ACTIVE','UNKNOWN','SETTLED','SEALED']};
// Until a protected helper-kind binding is added to the accepted challenge,
// require BOTH helper observers. Never infer runtime proof from deployment.
const writers={HELPER_LEASE:['HELPER_RUNTIME','HELPER_DEPLOYMENT'],CORE_CLAIM:['CORE_WRITER'],TRANSFER_CLAIM:['TRANSFER_SOURCE','TRANSFER_TARGET']};
const domain='nexowire.lifecycle.legacy-terminal.provider.v1';
const limit=32768;
function validHead(h){return exact(h,['sequence','hash'])&&seq(h.sequence)&&hash(h.hash);}
function validTime(exp,max=Date.now()+5000){return Number.isSafeInteger(exp)&&exp>Date.now()&&exp<=max;}
function checkTransition(t,authorityId,storeId){
 const keys=['authorityId','storeId','kind','rowId','originalSha256','jobSha256','originalState','previousSequence','previousHash','nextHash','outcome','evidenceSha256','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256'];
 if(!exact(t,keys)||t.authorityId!==authorityId||t.storeId!==storeId||!Object.hasOwn(states,t.kind)||!uuid(t.rowId)||!uuid(t.ownerAccountId)||!pos(t.ownerEpoch)||!seq(t.previousSequence)||BigInt(t.previousSequence)>=9223372036854775807n||!states[t.kind].includes(t.originalState)||!['APPLIED','NO_EFFECT'].includes(t.outcome)||!['originalSha256','jobSha256','previousHash','nextHash','evidenceSha256','directoryHead','frozenWitnessSha256'].every(k=>hash(t[k]))||(t.kind==='TRANSFER_CLAIM'&&t.originalState==='ACTIVE'&&t.outcome==='NO_EFFECT')||(t.kind!=='TRANSFER_CLAIM'&&t.jobSha256!=='0'.repeat(64))||codec().successor(t)!==t.nextHash||t.previousHash===t.nextHash)deny('TERMINAL_PROVIDER_TRANSITION_DENIED');
 return Object.freeze({...t});
}
function signedKey(c){
 if(!hash(c.signerSpkiSha256)||typeof c.publicKeyPem!=='string'||!c.publicKeyPem.startsWith('-----BEGIN PUBLIC KEY-----'))deny('TERMINAL_PROVIDER_PIN_DENIED');
 const key=createPublicKey(c.publicKeyPem);
 if(key.type!=='public'||key.asymmetricKeyType!=='ed25519'||sha(key.export({type:'spki',format:'der'}))!==c.signerSpkiSha256)deny('TERMINAL_PROVIDER_PIN_DENIED');
 return key;
}
/** Concrete cancel-aware mTLS transport, not evidence of remote durable commit.
 * Signals destroy the HTTP request; a remote mutation may already be durable. */
function makeClient(c,path,authorityId,storeId,wireDomain=domain){
 const cfg=Object.freeze({...c}),key=signedKey(cfg),url=new URL(cfg.endpoint),timeout=cfg.timeoutMs??2200;
 if(url.protocol!=='https:'||url.username||url.password||url.search||url.hash||url.pathname!==path||!hash(cfg.serverSpkiSha256)||cfg.serverSpkiSha256===cfg.signerSpkiSha256||!Number.isSafeInteger(timeout)||timeout<100||timeout>2500||typeof cfg.caPem!=='string'||typeof cfg.clientCertificatePem!=='string'||typeof cfg.clientKeyPem!=='string'||!cfg.caPem.includes('BEGIN CERTIFICATE')||!cfg.clientCertificatePem.includes('BEGIN CERTIFICATE')||!cfg.clientKeyPem.includes('PRIVATE KEY-----'))deny('TERMINAL_PROVIDER_CONFIG_DENIED');
 return async(action,payload,signal)=>{
  if(signal?.aborted)deny('TERMINAL_PROVIDER_CANCELLED');
  const req={domain:wireDomain,action,authorityId,storeId,nonce:randomBytes(32).toString('hex'),payload};
  const raw=Buffer.from(canonical(req));if(raw.length>limit)deny('TERMINAL_PROVIDER_SIZE_DENIED');
  const start=process.hrtime.bigint();
  const bytes=await new Promise((resolve,reject)=>{
   let http,timer,settled=false;
   const finish=(error,value)=>{if(settled)return;settled=true;clearTimeout(timer);signal?.removeEventListener('abort',cancel);if(error){http?.destroy();reject(Error(error));}else resolve(value);};
   const cancel=()=>finish('TERMINAL_PROVIDER_CANCELLED');
   signal?.addEventListener('abort',cancel,{once:true});
   if(signal?.aborted){cancel();return;}
   try{
    http=request(url,{method:'POST',agent:false,minVersion:'TLSv1.3',maxVersion:'TLSv1.3',rejectUnauthorized:true,ca:cfg.caPem,cert:cfg.clientCertificatePem,key:cfg.clientKeyPem,
     checkServerIdentity(host,cert){const err=checkServerIdentity(host,cert);if(err)return err;try{if(!cert.raw||sha(new X509Certificate(cert.raw).publicKey.export({type:'spki',format:'der'}))!==cfg.serverSpkiSha256)return Error('TERMINAL_PROVIDER_TLS_PIN_DENIED');}catch{return Error('TERMINAL_PROVIDER_TLS_PIN_DENIED');}},
     headers:{'content-type':'application/json','content-length':raw.length,connection:'close'}},res=>{
      if(settled){res.destroy();return;}
      const n=Number(res.headers['content-length']);
      if(res.statusCode!==200||res.headers['content-type']!=='application/json'||res.headers['transfer-encoding']||res.headers['content-encoding']||!Number.isSafeInteger(n)||n<1||n>limit){res.destroy();finish('TERMINAL_PROVIDER_HTTP_DENIED');return;}
      let received=0;const chunks=[];
      res.on('data',chunk=>{received+=chunk.length;if(received>n){res.destroy();finish('TERMINAL_PROVIDER_SIZE_DENIED');}else chunks.push(chunk);});
      res.once('error',()=>finish('TERMINAL_PROVIDER_UNKNOWN'));res.once('aborted',()=>finish('TERMINAL_PROVIDER_UNKNOWN'));
      res.once('end',()=>res.complete&&received===n?finish(undefined,Buffer.concat(chunks)):finish('TERMINAL_PROVIDER_UNKNOWN'));
     });
    http.once('error',()=>finish('TERMINAL_PROVIDER_UNKNOWN'));
    timer=setTimeout(()=>finish('TERMINAL_PROVIDER_TIMEOUT'),timeout);http.end(raw);
   }catch{finish('TERMINAL_PROVIDER_UNKNOWN');}
  });
  if(signal?.aborted||process.hrtime.bigint()-start>=BigInt(timeout)*1000000n)deny('TERMINAL_PROVIDER_LATE');
  let env,p,b,sig;
  try{env=JSON.parse(bytes.toString('utf8'));
   if(!exact(env,['payload','signature'])||typeof env.payload!=='string'||!/^[A-Za-z0-9_-]+$/.test(env.payload)||typeof env.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(env.signature))throw Error();
   b=Buffer.from(env.payload,'base64url');sig=Buffer.from(env.signature,'base64url');
   if(b.toString('base64url')!==env.payload||sig.toString('base64url')!==env.signature||sig.length!==64||!verify(null,b,key,sig))throw Error();
   p=JSON.parse(b.toString('utf8'));if(!b.equals(Buffer.from(canonical(p))))throw Error();
  }catch{return deny('TERMINAL_PROVIDER_SIGNATURE_DENIED');}
  const now=Date.now();
  if(!exact(p,['domain','action','authorityId','storeId','nonce','requestSha256','issuedMs','expiresMs','result'])||p.domain!==wireDomain||p.action!==action||p.authorityId!==authorityId||p.storeId!==storeId||p.nonce!==req.nonce||p.requestSha256!==sha(raw)||!Number.isSafeInteger(p.issuedMs)||p.issuedMs>now||!validTime(p.expiresMs)||p.expiresMs-p.issuedMs>5000||signal?.aborted||process.hrtime.bigint()-start>=BigInt(timeout)*1000000n)deny('TERMINAL_PROVIDER_BINDING_DENIED');
  return {value:p.result,envelope:Object.freeze(env),expiresMs:p.expiresMs};
 };
}
function snapshot(v,c,expiry){
 if(!exact(v,['authorityId','storeId','head','state','ownerAccountId','ownerEpoch','directoryHead','frozenWitnessSha256','expiresMs'])||v.authorityId!==c.authorityId||v.storeId!==c.storeId||v.state!=='FROZEN'||!validHead(v.head)||!uuid(v.ownerAccountId)||!pos(v.ownerEpoch)||!hash(v.directoryHead)||!hash(v.frozenWitnessSha256)||!validTime(v.expiresMs,expiry))deny('TERMINAL_PROVIDER_FROZEN_DENIED');
 return Object.freeze({...v,head:Object.freeze({...v.head})});
}
function receipt(v,t,state){if(!exact(v,['state','transitionSha256','head'])||v.state!==state||v.transitionSha256!==transitionDigest(t)||!same(v.head,state==='FROZEN_PENDING'?previous(t):next(t)))deny('TERMINAL_PROVIDER_RECEIPT_DENIED');return v;}
function checkDirectory(reply,c,challenge,decision){
 const v=reply.value;
 if(!exact(v,['decision','challengeSha256','directoryId','directoryGeneration','restoreEpoch','registrationSha256','ownerAccountId','ownerEpoch','directoryHead','devices','expiresMs'])||v.decision!==decision||v.challengeSha256!==digest(challenge)||v.directoryId!==c.directoryId||v.directoryGeneration!==c.directoryGeneration||v.restoreEpoch!==c.restoreEpoch||v.registrationSha256!==c.registrationSha256||v.ownerAccountId!==challenge.ownerAccountId||v.ownerEpoch!==challenge.ownerEpoch||v.directoryHead!==challenge.directoryHead||!same(v.devices,challenge.devices)||!validTime(v.expiresMs,reply.expiresMs))deny('TERMINAL_PROVIDER_DIRECTORY_DENIED');
 return v;
}
function setup(c,operatorEvidence){
 if(!c||!uuid(c.authorityId)||!uuid(c.storeId)||!uuid(c.directoryId)||!pos(c.directoryGeneration)||!uuid(c.restoreEpoch)||!hash(c.registrationSha256)||!hash(c.originalSignerSpkiSha256)||!hash(c.recoveryAckSpkiSha256)||!(operatorEvidence instanceof Uint8Array)||operatorEvidence.byteLength<32||operatorEvidence.byteLength>8192)deny('TERMINAL_PROVIDER_CONFIG_DENIED');
 const a=Object.freeze({...c}),names=[...new Set(Object.values(writers).flat())];
 if(!exact(a.participants,names))deny('TERMINAL_PROVIDER_WRITER_INVENTORY_DENIED');
 const configs=[a.witness,a.directory,...names.map(n=>a.participants[n])];
 const pins=[a.originalSignerSpkiSha256,a.recoveryAckSpkiSha256,...configs.map(x=>x?.signerSpkiSha256)];
 if(!pins.every(hash)||new Set(pins).size!==pins.length||configs.some(x=>pins.includes(x.serverSpkiSha256)))deny('TERMINAL_PROVIDER_SIGNER_SEPARATION_DENIED');
 const witness=makeClient(a.witness,'/v1/lifecycle/transition',a.authorityId,a.storeId),directory=makeClient(a.directory,'/v1/lifecycle/owner-directory',a.authorityId,a.storeId),participants=Object.fromEntries(names.map(n=>[n,makeClient(a.participants[n],'/v1/lifecycle/writer-evidence',a.authorityId,a.storeId)]));
 return {config:a,witness,directory,participants,evidence:Buffer.from(operatorEvidence).toString('base64url')};
}
function makeBoundary(c,operatorEvidence,parent){
 const {config:a,witness,directory,participants,evidence}=setup(c,operatorEvidence);
 let verified,attempted,prepared=false,lastFrozen;
 const linked=async(fn,signal)=>{
  const ac=new AbortController(),cancel=()=>ac.abort();
  parent?.addEventListener('abort',cancel,{once:true});signal?.addEventListener('abort',cancel,{once:true});
  if(parent?.aborted||signal?.aborted)cancel();
  try{if(ac.signal.aborted)deny('TERMINAL_PROVIDER_CANCELLED');const r=await fn(ac.signal);if(ac.signal.aborted)deny('TERMINAL_PROVIDER_CANCELLED');return r;}
  finally{parent?.removeEventListener('abort',cancel);signal?.removeEventListener('abort',cancel);ac.abort();}
 };
 const call=(action,payload,signal)=>linked(s=>witness(action,payload,s),signal);
 const dir=(action,payload,signal)=>linked(s=>directory(action,payload,s),signal);
 return Object.freeze({
  async readFrozen(authorityId,signal){if(authorityId!==a.authorityId)deny('TERMINAL_PROVIDER_SCOPE_DENIED');const r=await call('READ_FROZEN_TERMINAL_STATE',{},signal);lastFrozen=snapshot(r.value,a,r.expiresMs);return lastFrozen;},
  async verifyMutation(challenge,signal){
   if(challenge.authorityId!==a.authorityId||challenge.storeId!==a.storeId||!Object.hasOwn(writers,challenge.kind)||!uuid(challenge.rowId)||!Array.isArray(challenge.devices)||challenge.devices.length!==(challenge.kind==='TRANSFER_CLAIM'?2:1)||!challenge.devices.every(uuid)||new Set(challenge.devices).size!==challenge.devices.length)deny('TERMINAL_PROVIDER_SCOPE_DENIED');
   // Directory must validate actual external operator consent; no locally minted signature.
   if(!lastFrozen||!validTime(lastFrozen.expiresMs)||!same(challenge.head,lastFrozen.head)||challenge.ownerAccountId!==lastFrozen.ownerAccountId||challenge.ownerEpoch!==lastFrozen.ownerEpoch||challenge.directoryHead!==lastFrozen.directoryHead||challenge.frozenWitnessSha256!==lastFrozen.frozenWitnessSha256)deny('TERMINAL_PROVIDER_FROZEN_DENIED');
   const d=await dir('VERIFY_TERMINAL_MUTATION',{challenge,operatorEvidence:evidence},signal);
   const approval=checkDirectory(d,a,challenge,'TERMINAL_MUTATION_ONLY');
   const names=writers[challenge.kind];
   const observations=await Promise.all(names.map((writer,i)=>linked(s=>participants[writer]('READ_ORIGINAL_FENCE',{challenge,writer,deviceId:challenge.devices[challenge.kind==='TRANSFER_CLAIM'?i:0]},s),signal)));
   let outcome,expiresMs=Math.min(approval.expiresMs,lastFrozen.expiresMs);
   for(let i=0;i<names.length;i++){
    const v=observations[i].value,deviceId=challenge.devices[challenge.kind==='TRANSFER_CLAIM'?i:0];
    if(!exact(v,['challengeSha256','writer','deviceId','permanentlyFenced','outcome','evidenceSha256','expiresMs'])||v.challengeSha256!==digest(challenge)||v.writer!==names[i]||v.deviceId!==deviceId||v.permanentlyFenced!==true||!['APPLIED','NO_EFFECT'].includes(v.outcome)||(outcome!==undefined&&outcome!==v.outcome)||!hash(v.evidenceSha256)||!validTime(v.expiresMs,observations[i].expiresMs))deny('TERMINAL_PROVIDER_FENCE_DENIED');
    outcome=v.outcome;expiresMs=Math.min(expiresMs,v.expiresMs);
   }
   if(challenge.kind==='TRANSFER_CLAIM'&&challenge.originalState==='ACTIVE'&&outcome==='NO_EFFECT')deny('TERMINAL_PROVIDER_STATE_TRANSITION_DENIED');
   const proofs=Object.freeze({directory:d.envelope,observations:Object.freeze(observations.map(x=>x.envelope))});
   const evidenceSha256=digest(proofs);verified={challenge,proofs,outcome,evidenceSha256,expiresMs};
   return {decision:'TERMINAL_MUTATION_ONLY',challengeSha256:digest(challenge),outcome,evidenceSha256,expiresMs};
  },
  async prepareFrozenTerminal(input,signal){
   const t=checkTransition(input,a.authorityId,a.storeId),v=verified,h=v?.challenge;
   if(attempted||!h||!validTime(v.expiresMs)||t.kind!==h.kind||t.rowId!==h.rowId||t.originalSha256!==h.originalSha256||t.jobSha256!==h.jobSha256||t.originalState!==h.originalState||!same(previous(t),h.head)||t.ownerAccountId!==h.ownerAccountId||t.ownerEpoch!==h.ownerEpoch||t.directoryHead!==h.directoryHead||t.frozenWitnessSha256!==h.frozenWitnessSha256||t.outcome!==v.outcome||t.evidenceSha256!==v.evidenceSha256)deny('TERMINAL_PROVIDER_PREPARE_DENIED');
   attempted=t; // BEFORE I/O: never retry an ambiguous prepare.
   const r=receipt((await call('PREPARE_FROZEN_TERMINAL',{transition:t,challenge:h,proofs:v.proofs,operatorEvidence:evidence},signal)).value,t,'FROZEN_PENDING');prepared=true;return r;
  },
  async appendFrozenTerminal(input,signal){const t=checkTransition(input,a.authorityId,a.storeId);if(!prepared||!same(t,attempted))deny('TERMINAL_PROVIDER_APPEND_DENIED');prepared=false;return receipt((await call('APPEND_FROZEN_TERMINAL',{transition:t},signal)).value,t,'FROZEN_APPENDED');},
  async readTerminalCommit(input,signal){const t=checkTransition(input,a.authorityId,a.storeId);return receipt((await call('READ_FROZEN_TERMINAL_COMMIT',{transition:t},signal)).value,t,'FROZEN_APPENDED');},
  async freezeUnknown(input,signal){const t=checkTransition(input,a.authorityId,a.storeId);if(!attempted||!same(t,attempted))deny('TERMINAL_PROVIDER_FREEZE_DENIED');const r=(await witness('FREEZE_TERMINAL_UNKNOWN',{transition:t},signal)).value;if(!exact(r,['state','transitionSha256','head'])||r.state!=='FROZEN_UNKNOWN'||r.transitionSha256!==transitionDigest(t)||(!same(r.head,previous(t))&&!same(r.head,next(t))))deny('TERMINAL_PROVIDER_FREEZE_DENIED');},
 });
}
/** Exact historical original bytes after terminal update, preserving bigint,
 * nested JSON, escapes, ordering and whitespace. Only two top-level values
 * may change. A different PostgreSQL textual representation fails closed. */
function originalText(raw,state){
 if(typeof raw!=='string'||Buffer.byteLength(raw)>limit)deny('TERMINAL_RECONSTRUCT_ROW_DENIED');
 JSON.parse(raw);
 const skip=i=>{while(/\s/.test(raw[i]??'')&&i<raw.length)i++;return i;};
 const str=i=>{if(raw[i++]!=='"')deny('TERMINAL_RECONSTRUCT_ROW_DENIED');for(;i<raw.length;i++){if(raw[i]==='\\'){i++;continue;}if(raw[i]==='"')return i+1;}return deny('TERMINAL_RECONSTRUCT_ROW_DENIED');};
 const endValue=i=>{let depth=0;for(let j=i;j<raw.length;j++){const ch=raw[j];if(ch==='"'){j=str(j)-1;continue;}if(ch==='{'||ch==='[')depth++;else if(ch==='}'||ch===']'){if(depth===0)return j;depth--;}else if(ch===','&&depth===0)return j;}return deny('TERMINAL_RECONSTRUCT_ROW_DENIED');};
 let i=skip(0);if(raw[i++]!=='{')deny('TERMINAL_RECONSTRUCT_ROW_DENIED');const seen=new Set(),changes=[];
 while(true){i=skip(i);if(raw[i]==='}')break;const ke=str(i),name=JSON.parse(raw.slice(i,ke));if(seen.has(name))deny('TERMINAL_RECONSTRUCT_ROW_DENIED');seen.add(name);i=skip(ke);if(raw[i++]!==':')deny('TERMINAL_RECONSTRUCT_ROW_DENIED');const from=skip(i);let end=endValue(from);while(end>from&&/\s/.test(raw[end-1]))end--;JSON.parse(raw.slice(from,end));if(name==='state'||name==='legacy_terminal')changes.push([from,end,name==='state'?JSON.stringify(state):'null']);i=skip(end);if(raw[i]===','){i++;continue;}if(raw[i]==='}')break;deny('TERMINAL_RECONSTRUCT_ROW_DENIED');}
 if(changes.length!==2||skip(i+1)!==raw.length)deny('TERMINAL_RECONSTRUCT_ROW_DENIED');
 let out=raw;for(const [from,end,value] of changes.reverse())out=out.slice(0,from)+value+out.slice(end);return out;
}
async function begin(pool){const db=await pool.connect();try{await db.query('BEGIN');await db.query("SET LOCAL statement_timeout='3000ms'");await db.query("SET LOCAL lock_timeout='2000ms'");await db.query("SET LOCAL idle_in_transaction_session_timeout='30000ms'");await db.query("SET LOCAL synchronous_commit='on'");return db;}catch(e){db.release(true);throw e;}}
async function read(db,a,kind,rowId){const x=await db.query('SELECT helper_selection.read_legacy_terminal_record($1,$2,$3) AS record',[a.authorityId,kind,rowId]),r=x.rows[0]?.record;
 if(x.rows.length!==1||!exact(r,['authorityId','storeId','head','kind','rowId','original','originalJob','state','devices','terminal'])||r.authorityId!==a.authorityId||r.storeId!==a.storeId||r.kind!==kind||r.rowId!==rowId||!validHead(r.head)||typeof r.original!=='string'||Buffer.byteLength(r.original)>limit||!Array.isArray(r.devices)||r.devices.length!==(kind==='TRANSFER_CLAIM'?2:1)||!r.devices.every(uuid)||new Set(r.devices).size!==r.devices.length||(kind==='TRANSFER_CLAIM'?(typeof r.originalJob!=='string'||Buffer.byteLength(r.originalJob)>limit):r.originalJob!==null))deny('TERMINAL_RECONSTRUCT_ROW_DENIED');return r;}
function verifyRecord(r,t,atNext){
 if(r.kind!==t.kind||r.rowId!==t.rowId||r.authorityId!==t.authorityId||r.storeId!==t.storeId||!same(r.head,atNext?next(t):previous(t))||(r.originalJob===null?'0'.repeat(64):sha(r.originalJob))!==t.jobSha256)deny('TERMINAL_RECONSTRUCT_ROW_DENIED');
 if(atNext){if(!same(r.terminal,t)||r.state!==(t.kind==='TRANSFER_CLAIM'?t.outcome:'RELEASED')||sha(originalText(r.original,t.originalState))!==t.originalSha256)deny('TERMINAL_RECONSTRUCT_ROW_DENIED');}
 else if(r.terminal!==null||r.state!==t.originalState||sha(r.original)!==t.originalSha256)deny('TERMINAL_RECONSTRUCT_ROW_DENIED');
}
async function reconstructTerminalWithProviders(pool,c,kind,rowId,operatorEvidence,signal){
 if(!Object.hasOwn(states,kind)||!uuid(rowId)||signal?.aborted)deny('TERMINAL_RECONSTRUCT_SCOPE_DENIED');
 const {config:a,witness,directory,evidence}=setup(c,operatorEvidence);let db,commitAttempted=false,committed=false;
 const history=async r=>{const x=await witness('READ_FROZEN_TERMINAL_HISTORY',{local:r.head,kind,rowId,operatorEvidence:evidence},signal);const v=x.value;
  if(!exact(v,['snapshot','transition','receipt']))deny('TERMINAL_RECONSTRUCT_HISTORY_DENIED');
  const t=checkTransition(v.transition,a.authorityId,a.storeId),s=snapshot(v.snapshot,a,x.expiresMs);
  if(t.kind!==kind||t.rowId!==rowId||!same(s.head,next(t))||s.frozenWitnessSha256!==transitionDigest(t)||(!same(r.head,previous(t))&&!same(r.head,next(t))))deny('TERMINAL_RECONSTRUCT_HISTORY_DENIED');
  receipt(v.receipt,t,'FROZEN_APPENDED');return {t,s};};
 const identity=s=>{const {expiresMs,...v}=s;return v;};
 try{
  db=await begin(pool);const original=await read(db,a,kind,rowId),h=await history(original),t=h.t,already=same(original.head,next(t));
  verifyRecord(original,t,already);
  const challenge={domain:'nexowire.lifecycle.legacy-terminal.reconstruction.v1',authorityId:a.authorityId,storeId:a.storeId,kind,rowId,local:original.head,transitionSha256:transitionDigest(t),devices:original.devices,ownerAccountId:h.s.ownerAccountId,ownerEpoch:h.s.ownerEpoch,directoryHead:h.s.directoryHead,nonce:randomBytes(32).toString('hex')};
  const d=checkDirectory(await directory('VERIFY_TERMINAL_RECONSTRUCTION',{challenge,operatorEvidence:evidence},signal),a,challenge,'TERMINAL_RECONSTRUCTION_ONLY');
  const second=await history(original);
  if(!same(second.t,t)||!same(identity(second.s),identity(h.s))||!validTime(d.expiresMs)||!same(original,await read(db,a,kind,rowId))||signal?.aborted)deny('TERMINAL_RECONSTRUCT_DIVERGED');
  if(!already){const staged=await db.query('SELECT helper_selection.stage_legacy_terminal($1::jsonb,$2,$3) AS head',[JSON.stringify(t),original.original,original.originalJob]);if(staged.rows.length!==1||staged.rows[0].head!==t.nextHash)deny('TERMINAL_RECONSTRUCT_STAGE_DENIED');}
  // No PREPARE or APPEND: external head already records the immutable fact.
  const local=await read(db,a,kind,rowId);verifyRecord(local,t,true);
  const final=await history(local);if(!same(final.t,t)||!same(identity(final.s),identity(h.s))||!validTime(d.expiresMs)||signal?.aborted)deny('TERMINAL_RECONSTRUCT_DIVERGED');
  if(already)await db.query('ROLLBACK');else{commitAttempted=true;await db.query('COMMIT');committed=true;}
  db.release(false);db=undefined;commitAttempted=false;
  db=await begin(pool);const readback=await read(db,a,kind,rowId);verifyRecord(readback,t,true);
  const remote=await history(readback);if(!same(remote.t,t)||!same(identity(remote.s),identity(h.s))||signal?.aborted)deny('TERMINAL_RECONSTRUCT_READBACK_DENIED');
  await db.query('ROLLBACK');db.release(false);db=undefined;
  if(signal?.aborted)deny('TERMINAL_PROVIDER_CANCELLED');
  return Object.freeze({status:'TERMINAL_RECORDED_FROZEN',head:Object.freeze(next(t)),reconstructed:!already});
 }catch(e){if(db){let destroy=commitAttempted&&!committed;if(!destroy)try{await db.query('ROLLBACK');}catch{destroy=true;}db.release(destroy);}throw e;}
}
async function runTerminalCasWithProviders(pool,c,kind,rowId,operatorEvidence,signal){if(signal?.aborted)deny('TERMINAL_PROVIDER_CANCELLED');const result=await codec().reviewTerminalCas(pool,makeBoundary(c,operatorEvidence,signal),c.authorityId,kind,rowId);if(signal?.aborted)deny('TERMINAL_PROVIDER_CANCELLED');return result;}
/** Actual authenticated I/O for the existing V3 verifyLocked callback.
 * The accepted ProtectedRecoveryBoundaryEvidence MUST still verify every inner
 * signed proof against its exact scope and the common locked witness. This
 * reader does not implement admit(), issue an ACK, or synthesize writer facts. */
function createV3BoundaryProofReader(c,scope,authorizationEvidence){
 const inventory=['PRELOGIN_AGENT','NATIVE_AGENT','SYSTEM_HUB','BROKER','HELPER_RUNTIME','HELPER_DEPLOYMENT','MANUAL','SCHEDULER_FORWARD','SCHEDULER_RELEASE','TRANSFER_SOURCE','TRANSFER_TARGET','CORE_WRITER','OWNER_DIRECTORY'];
 if(!c||!uuid(c.authorityId)||!uuid(c.storeId)||!uuid(c.directoryId)||!pos(c.directoryGeneration)||!uuid(c.restoreEpoch)||!hash(c.registrationSha256)||!uuid(c.installationId)||!uuid(c.enrollmentId)||!exact(c.participants,inventory)||!scope||scope.authorityId!==c.authorityId||scope.storeId!==c.storeId||scope.signerSpkiSha256!==c.originalSignerSpkiSha256||!(authorizationEvidence instanceof Uint8Array)||authorizationEvidence.byteLength<32||authorizationEvidence.byteLength>8192)deny('V3_PROOF_PROVIDER_CONFIG_DENIED');
 const a=Object.freeze({...c}),reserved=[a.directory.signerSpkiSha256,a.originalSignerSpkiSha256,a.restoreWitnessSpkiSha256,a.recoveryAckSpkiSha256];
 if(!reserved.every(hash)||new Set(reserved).size!==reserved.length||a.participants.OWNER_DIRECTORY.signerSpkiSha256!==reserved[0])deny('V3_PROOF_PROVIDER_PIN_DENIED');
 for(const writer of inventory)if(writer!=='OWNER_DIRECTORY'&&reserved.includes(a.participants[writer].signerSpkiSha256))deny('V3_PROOF_PROVIDER_PIN_DENIED');
 const domain='nexowire.lifecycle.boundary.provider.v1',frozen=Object.freeze(JSON.parse(canonical(scope))),evidence=Buffer.from(authorizationEvidence).toString('base64url');
 const d=makeClient(a.directory,'/v1/lifecycle/owner-directory',a.authorityId,a.storeId,domain),clients=Object.fromEntries(inventory.map(w=>[w,makeClient(a.participants[w],'/v1/lifecycle/writer-evidence',a.authorityId,a.storeId,domain)]));
 const directoryKey=signedKey(a.directory),participantKeys=Object.fromEntries(inventory.map(w=>[w,signedKey(a.participants[w])]));
 const proof=(r,key,challenge,writer)=>{
  const e=r.value;if(!exact(e,['payload','signature'])||typeof e.payload!=='string'||!/^[A-Za-z0-9_-]+$/.test(e.payload)||typeof e.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(e.signature))deny('V3_PROOF_PROVIDER_FORMAT_DENIED');
  const bytes=Buffer.from(e.payload,'base64url'),sig=Buffer.from(e.signature,'base64url');
  if(bytes.toString('base64url')!==e.payload||sig.toString('base64url')!==e.signature||sig.length!==64||!verify(null,bytes,key,sig))deny('V3_PROOF_PROVIDER_SIGNATURE_DENIED');
  const p=JSON.parse(bytes.toString('utf8'));
  if(!bytes.equals(Buffer.from(canonical(p)))||p.nonce!==challenge.nonce||p.requestSha256!==digest(challenge)||p.authorityId!==a.authorityId||p.storeId!==a.storeId||p.scopeSha256!==challenge.scopeSha256||!Number.isSafeInteger(p.issuedMs)||p.issuedMs>Date.now()||!validTime(p.expiresMs,Math.min(r.expiresMs,frozen.deadlineMs))||p.expiresMs-p.issuedMs>5000)deny('V3_PROOF_PROVIDER_BINDING_DENIED');
  if(writer===undefined){if(p.domain!=='nexowire.lifecycle.owner-directory.v1'||p.directoryId!==a.directoryId||p.directoryGeneration!==a.directoryGeneration||p.restoreEpoch!==a.restoreEpoch||p.registrationSha256!==a.registrationSha256||p.installationId!==a.installationId||p.enrollmentId!==a.enrollmentId)deny('V3_PROOF_PROVIDER_DIRECTORY_REGISTRATION_DENIED');}
  else if(p.domain!=='nexowire.lifecycle.writer-fence.v1'||p.writer!==writer)deny('V3_PROOF_PROVIDER_WRITER_DENIED');
  // Accepted V3 verifier must still verify all owner/resource/fence fields.
  return Object.freeze({...e});
 };
 return async(challenge,signal)=>{
  if(!exact(challenge,['domain','authorityId','storeId','scopeSha256','head','nonce'])||challenge.domain!=='nexowire.lifecycle.boundary-evidence.v1'||challenge.authorityId!==a.authorityId||challenge.storeId!==a.storeId||challenge.scopeSha256!==digest(frozen)||!validHead(challenge.head)||!hash(challenge.nonce)||!Number.isSafeInteger(frozen.deadlineMs)||frozen.deadlineMs<=Date.now()||signal?.aborted)deny('V3_PROOF_PROVIDER_SCOPE_DENIED');
  const payload={challenge,scope:frozen,authorizationEvidence:evidence},ac=new AbortController(),cancel=()=>ac.abort();
  signal?.addEventListener('abort',cancel,{once:true});if(signal?.aborted)cancel();
  try{
   const [directory,...participants]=await Promise.all([d('READ_V3_DIRECTORY_PROOF',payload,ac.signal),...inventory.map(writer=>clients[writer]('READ_V3_WRITER_PROOF',{...payload,writer},ac.signal))]);
   if(ac.signal.aborted||frozen.deadlineMs<=Date.now())deny('V3_PROOF_PROVIDER_SCOPE_DENIED');
   return Object.freeze({directory:proof(directory,directoryKey,challenge),participants:Object.freeze(participants.map((p,i)=>proof(p,participantKeys[inventory[i]],challenge,inventory[i])))});
  }finally{signal?.removeEventListener('abort',cancel);ac.abort();}
 };
}
module.exports={runTerminalCasWithProviders,reconstructTerminalWithProviders,createV3BoundaryProofReader,makeBoundary,originalText,makeClient};
