'use strict';
// Acceptance-only adapter for exact AI01 native rollback host. No effect executor.
// The production TypeScript runtime is loaded directly from the AI02 checkout.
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
if(i.action==='effect')c.durableOperations.supervisorStatusPipe=new ProtectedSupervisorStatusPipe(process.stdin,process.stdout,i.rollback?'rollback-consume':'ordinary');
if(i.action==='history')c.durableOperations.historicalSupervisorStatusPipe=new ProtectedSupervisorStatusPipe(process.stdin,process.stdout);
const p=new ProtectedRecoveryRuntimeAdmission(c);
(async()=>{
 let result;
 if(i.action==='effect'){
   const proof=Buffer.from(i.approval,'base64url');
   result=i.rollback?await p.consumeInstallerRollbackForProtectedHost(i.operation,proof):await p.consumeInstallerEffectForProtectedHost(i.operation,proof,proof);
   assert.equal(result.effectAuthorized,false);
   if(i.rollback)assert.equal(result.purpose,'INSTALLER_SAME_ATTEMPT_ROLLBACK');
   assert.deepEqual(Object.keys(result).sort(),(i.rollback?['effectAuthorized','purpose','reservationSha256','rollbackConsumptionSha256','status']:['consumptionSha256','effectAuthorized','reservationSha256','status']));
   await assert.rejects(()=>i.rollback?p.consumeInstallerRollbackForProtectedHost(i.operation,proof):p.consumeOrdinaryEffectForProtectedHost(i.operation,proof,proof),/CHAIN_DENIED/);
 }else if(i.action==='status'){
   result=await p.readOrdinaryWriterStatus(i.reservationSha256,i.scope.operationNonce);
 }else if(i.action==='history'){
   result=await p.settleHistoricalOrdinaryWriter(i.scope,i.settlement,Buffer.from(i.approval,'base64url'));
 }else throw Error('unexpected test action');
 process.stderr.write('NX_TS_DELIVERY_STATUS '+JSON.stringify(result)+'\n');
 // Keep the protected peer alive until owner cancellation; no extra frame on stdout.
 process.stdin.resume();
})().catch(e=>{console.error(e);process.exitCode=1;process.stdin.pause();});
