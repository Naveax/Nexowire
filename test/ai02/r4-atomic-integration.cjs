'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),Module=require('node:module'),ts=require('typescript'),{Pool}=require('pg');
const {randomUUID,randomBytes}=require('node:crypto');
const repo=path.resolve(__dirname,'../..');
function compile(p,imports={}){const f=path.join(repo,'src/security',p);const out=ts.transpileModule(fs.readFileSync(f,'utf8'),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS},reportDiagnostics:true});assert.equal(out.diagnostics.length,0);const m=new Module(f,module);m.filename=f;const req=m.require.bind(m);m.require=id=>Object.hasOwn(imports,id)?imports[id]:req(id);m._compile(out.outputText,f);return m.exports;}
const wm=compile('recovery-provider-readback.ts'),lm=compile('recovery-legacy-admission.ts',{'./recovery-provider-readback.js':wm}),bm=compile('recovery-boundary-evidence.ts',{'./recovery-provider-readback.js':wm,'./recovery-legacy-admission.js':lm});
const {ProtectedRecoveryRuntimeAdmission}=compile('recovery-provider-runtime-admission.ts',{'./recovery-provider-readback.js':wm,'./recovery-boundary-evidence.js':bm,'./recovery-legacy-admission.js':lm});
(async()=>{
const d=JSON.parse(fs.readFileSync(0,'utf8')),r=d.registration,t=d.transition,raw=Buffer.from(d.raw,'base64url'),w=new wm.ProtectedRecoveryWitnessReadback(d.witness);
const c=new ProtectedRecoveryRuntimeAdmission({registration:r,evidence:{authorityId:r.authorityId,storeId:r.storeId,directory:d.directory,directoryId:r.directoryId,installationId:r.installationId,enrollmentId:r.enrollmentId,witness:w,participants:d.participants,originalAuthorizationSignerSpkiSha256:d.issuer.spkiSha256,restoreWitnessSpkiSha256:d.witness.witnessSpkiSha256,recoveryAckSpkiSha256:d.ack.spkiSha256},originalSigner:d.issuer,directory:d.directory,participants:d.participants,ack:d.ack,ackRegistration:d.ackRegistration,durableOperations:d.durableOperations});
const mode=process.argv[2],pool=new Pool(d.pg),makeAck=()=>({domain:'nexowire.recovery.consume-ack.v1',scope:t.scope,leaseId:t.leaseId,head:t.next,state:'CONSUMED',issuedMs:Date.now(),expiresMs:Math.min(t.scope.deadlineMs,Date.now()+2500)}),issue=signal=>c.requestCommittedAckForAudit(raw,t,makeAck(),signal);
let db;
try{
 if(mode==='runtime'){
  assert.deepEqual(await c.admit(raw),t.scope);
  const custody=await c.readAckCustody(raw);assert.equal(custody.effectAuthorized,false);assert.equal(custody.providerCustodyVerified,false);
  db=await pool.connect();await db.query('BEGIN');const f=await c.verifyLocked(db,raw,t.scope,t.previous);assert.equal(f.participants.length,13);assert.ok(f.expiresMs>Date.now());await db.query('ROLLBACK');db.release();db=undefined;
  console.log('R4_FOUR_ACTUAL_RUNTIME_RPC_AND_PG_LOCK PASS');
 }else if(mode==='stale'){await assert.rejects(c.admit(raw),/HTTP_DENIED/);console.log('R4_STALE_ORIGINAL_CONSENT_DENIED PASS');}
 else if(mode==='ordinary'){
  const op=d.operation,receipt=await c.reserveOrdinaryWriter(op);assert.equal(receipt.status,'PENDING');assert.equal(receipt.effectAuthorized,false);
  await assert.rejects(c.reserveOrdinaryWriter({...op,operationId:randomUUID(),operationNonce:randomBytes(32).toString('hex'),intentSha256:randomBytes(32).toString('hex')}),/HTTP_DENIED/);
  await assert.rejects(w.preparePending(t));
  const settled=await c.settleOrdinaryWriter(op,{reservationSha256:receipt.reservationSha256,outcome:'NO_EFFECT',terminalEvidenceSha256:'9'.repeat(64)});assert.equal(settled.status,'SETTLED');assert.equal(settled.effectAuthorized,false);
  await assert.rejects(c.reserveOrdinaryWriter(op),/HTTP_DENIED/);console.log('R4_DURABLE_ORDINARY_RESERVE_SETTLE_REPLAY PASS');
 }else if(mode==='consume'){
  await w.preparePending(t);
  await assert.rejects(issue(),/HTTP_DENIED/);
  db=await pool.connect();await db.query('BEGIN');await db.query("SET LOCAL synchronous_commit='on'");
  const res=await db.query('SELECT helper_selection.stage_recovery_consume($1::jsonb,$2,$3,$4,$5) AS id',[JSON.stringify(t.scope),t.leaseId,t.previous.sequence,t.previous.hash,t.next.hash]);assert.equal(res.rows[0].id,t.leaseId);
  await w.compareAndAppend(t);await assert.rejects(issue(),/HTTP_DENIED/);
  await db.query('COMMIT');db.release();db=undefined;
  const x=await c.inspectCommittedConsume(pool,raw,t);assert.equal(x.issuanceReserved,false);console.log('R4_UNCOMMITTED_OR_MISSING_PG_ISSUANCE_DENIED PASS');
 }else if(mode==='deny-issuance'){await assert.rejects(issue(),/HTTP_DENIED/);console.log('R4_STALE_COMMIT_EVIDENCE_NO_ISSUANCE PASS');}
 else if(mode==='issue'){const x=await issue();assert.equal(x.status,'ACK_ISSUED_ONCE_AUDIT_ONLY');assert.equal(x.effectAuthorized,false);assert.equal(x.ack,undefined);console.log('R4_ONCE_ACK_AUDIT_ONLY PASS');}
 else if(mode==='replay'){await assert.rejects(issue(),/HTTP_DENIED/);console.log('R4_REPLAY_DENIED PASS');}
 else if(mode==='cancel-lost'){
  const ac=new AbortController(),pending=issue(ac.signal);const rejected=assert.rejects(pending,/CANCELLED|abort/i);
  const start=Date.now();while(!fs.existsSync(d.marker)){assert.ok(Date.now()-start<2100,'signer not reached');await new Promise(r=>setTimeout(r,5));}
  ac.abort();await rejected;console.log('R4_ACTUAL_CLIENT_CANCELLATION_DURING_SIGNER PASS');
 }else throw Error('mode');
}finally{if(db)db.release(true);await pool.end();}
})().catch(e=>{console.error(e);process.exitCode=1});
