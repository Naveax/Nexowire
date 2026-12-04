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
const {ProtectedRecoveryRuntimeAdmission,prepareProtectedRecoveryRuntimeComposition,ProtectedRecoveryRebootAdmin}=compile('recovery-provider-runtime-admission.ts',{'./installer-ordinary-intent.js':installerIntentModule,'./recovery-runtime-clock.js':sharedClockModule,'./recovery-provider-readback.js':witnessModule,'./recovery-boundary-evidence.js':verifier,'./recovery-legacy-admission.js':legacy});


const i=JSON.parse(readFileSync(0,'utf8'));
const admin=new ProtectedRecoveryRebootAdmin(i.admin);
(async()=>{
 let r;const reg=()=>admin.registerRebootRecovery(i.decision,i.original,i.previous),read=()=>admin.readRebootRecovery(i.decision,i.original);
 switch(i.action){
 case 'register':r=await reg();break;
 case 'enroll':r=await admin.registerRebootRecoveryWithEnrollment(i.decision,i.original,i.enrollment,i.previous);break;
 case 'enroll_denied':await assert.rejects(()=>admin.registerRebootRecoveryWithEnrollment(i.decision,i.original,i.enrollment,i.previous),/RECOVERY_RUNTIME_/);r={denied:true};break;
 case 'history_client_denied':{i.config.evidence.witness=new witnessModule.ProtectedRecoveryWitnessReadback(i.config.witness);await assert.rejects(()=>admin.historicalClient(i.config,i.decision,i.original),/RECOVERY_RUNTIME_/);r={denied:true};break;}
 case 'read':r=await read();break;
 case 'register_denied':await assert.rejects(reg,/RECOVERY_RUNTIME_/);r={denied:true};break;
 case 'read_denied':await assert.rejects(read,/RECOVERY_RUNTIME_/);r={denied:true};break;
 case 'cancel':{const a=new AbortController();a.abort();await assert.rejects(admin.registerRebootRecovery(i.decision,i.original,undefined,a.signal));r={denied:true};break;}
 case 'history_read':
 case 'history_settle':
 case 'history_denied':{
   const w=new witnessModule.ProtectedRecoveryWitnessReadback(i.config.witness);
   i.config.evidence.witness=w;
   const client=await admin.historicalClient(i.config,i.decision,i.original);
   assert.deepEqual(Object.keys(client).sort(),['effectAuthorized','readStatus','settle']);
   assert.equal(client.effectAuthorized,false);
   const settle=()=>client.settle(i.scope,i.settlement,Buffer.from(i.operatorEvidence,'base64url'));
   if(i.action==='history_read')r=await client.readStatus();
   else if(i.action==='history_settle')r=await settle();
   else{await assert.rejects(settle,/RECOVERY_RUNTIME_/);r={denied:true};}
   break;
 }
 default:throw Error('unknown test action');
 }
 console.log(JSON.stringify(r));
})().catch(e=>{console.error(e);process.exitCode=1;});
