'use strict';
// Actual loopback TLS 1.3, pinned Ed25519 signatures, exact canonical verifier.
// Provider records and SQL lock are fixtures only; no durable-service custody.
const test=require('node:test'),assert=require('node:assert/strict');
const {createHash,generateKeyPairSync,randomUUID,sign,verify,X509Certificate}=require('node:crypto');
const {createServer}=require('node:https'),{execFileSync}=require('node:child_process');
const {mkdtempSync,readFileSync,writeFileSync,rmSync}=require('node:fs');
const {tmpdir}=require('node:os'),path=require('node:path'),Module=require('node:module'),ts=require('typescript');
function compile(p,imports={}){const f=path.resolve(__dirname,'../../src/security/'+p);const out=ts.transpileModule(readFileSync(f,'utf8'),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS},reportDiagnostics:true});assert.equal(out.diagnostics.length,0);const m=new Module(f,module);m.filename=f;const req=m.require.bind(m);m.require=id=>Object.hasOwn(imports,id)?imports[id]:req(id);m._compile(out.outputText,f);return m.exports;}
const installerIntentModule=compile('installer-ordinary-intent.ts');
const sharedClockModule=compile('recovery-runtime-clock.ts');
const witnessModule=compile('recovery-provider-readback.ts',{'./recovery-runtime-clock.js':sharedClockModule});
const legacy=compile('recovery-legacy-admission.ts',{'./recovery-provider-readback.js':witnessModule});
const verifier=compile('recovery-boundary-evidence.ts',{'./recovery-runtime-clock.js':sharedClockModule,'./recovery-provider-readback.js':witnessModule,'./recovery-legacy-admission.js':legacy});
const {ProtectedRecoveryRuntimeAdmission,prepareProtectedRecoveryRuntimeComposition,ProtectedRecoveryRebootAdmin,ProtectedSupervisorStatusPipe}=compile('recovery-provider-runtime-admission.ts',{'./installer-ordinary-intent.js':installerIntentModule,'./recovery-runtime-clock.js':sharedClockModule,'./recovery-provider-readback.js':witnessModule,'./recovery-boundary-evidence.js':verifier,'./recovery-legacy-admission.js':legacy});




const i=JSON.parse(readFileSync(process.argv[2],'utf8')),c=i.config;
c.evidence.witness=new witnessModule.ProtectedRecoveryWitnessReadback(c.witness);
if(i.action==='effect')c.durableOperations.supervisorStatusPipe=new ProtectedSupervisorStatusPipe(process.stdin,process.stdout,i.phase==='SETTLE'?'rollback-settle':i.phase==='CONSUME'?'rollback-consume':'ordinary');
if(i.action==='history')c.durableOperations.historicalSupervisorStatusPipe=new ProtectedSupervisorStatusPipe(process.stdin,process.stdout);
const p=new ProtectedRecoveryRuntimeAdmission(c);
(async()=>{
 let result;
 if(i.action==='effect'){
   const proof=Buffer.from(i.approval,'base64url');
   result=i.phase==='SETTLE'?await p.settleInstallerRollback(i.operation,proof):i.phase==='CONSUME'?await p.consumeInstallerRollbackForProtectedHost(i.operation,proof):await p.consumeInstallerEffectForProtectedHost(i.operation,proof,proof);
   assert.equal(result.effectAuthorized,false);
   assert.deepEqual(Object.keys(result).sort(),(i.phase==='SETTLE'?['effectAuthorized','purpose','reservationSha256','rollbackConsumptionSha256','rollbackOutcome','rollbackState','rollbackTerminalEvidenceSha256','status']:i.phase==='CONSUME'?['effectAuthorized','purpose','reservationSha256','rollbackConsumptionSha256','status']:['consumptionSha256','effectAuthorized','reservationSha256','status']));
   await assert.rejects(()=>i.phase==='SETTLE'?p.settleInstallerRollback(i.operation,proof):i.phase==='CONSUME'?p.consumeInstallerRollbackForProtectedHost(i.operation,proof):p.consumeOrdinaryEffectForProtectedHost(i.operation,proof,proof),/CHAIN_DENIED|SETTLEMENT_DENIED/);
   if(i.phase==='SETTLE')await assert.rejects(()=>p.consumeInstallerRollbackForProtectedHost(i.operation,proof),/CHAIN_DENIED/);
 }else if(i.action==='status'){
   result=await p.readOrdinaryWriterStatus(i.reservationSha256,i.scope.operationNonce);
 }else if(i.action==='history'){
   result=await p.settleHistoricalOrdinaryWriter(i.scope,i.settlement,Buffer.from(i.approval,'base64url'));
 }else throw Error('unexpected test action');
 process.stderr.write('NX_TS_DELIVERY_STATUS '+JSON.stringify(result)+'\n');
 // Keep the protected peer alive until owner cancellation; no extra frame on stdout.
 if(i.action!=='status')process.stdin.resume();
})().catch(e=>{console.error(e);process.exitCode=1;process.stdin.pause();});
