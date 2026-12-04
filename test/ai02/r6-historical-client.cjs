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
const {ProtectedRecoveryRuntimeAdmission,prepareProtectedRecoveryRuntimeComposition}=compile('recovery-provider-runtime-admission.ts',{'./installer-ordinary-intent.js':installerIntentModule,'./recovery-runtime-clock.js':sharedClockModule,'./recovery-provider-readback.js':witnessModule,'./recovery-boundary-evidence.js':verifier,'./recovery-legacy-admission.js':legacy});

const input=JSON.parse(readFileSync(0,'utf8'));
const {config,scope,status,settlement,action}=input;
const w=new witnessModule.ProtectedRecoveryWitnessReadback(config.witness);
config.evidence.witness=w;
// Explicit disposable acceptance configuration only; production client never reads env.
if(process.env.NX_TEST_PRECISE_CLOCK_PATH){const p=process.env.NX_TEST_PRECISE_CLOCK_PATH;config.preciseClock={modulePath:p,moduleSha256:createHash('sha256').update(readFileSync(p)).digest('hex')};}
const client=new ProtectedRecoveryRuntimeAdmission(config);
(async()=>{
 const op=()=>client.settleHistoricalOrdinaryWriter(scope,settlement,Buffer.from(input.operatorEvidence,'base64url'));
 let r;
 if(action==='read')r=await client.readOrdinaryWriterStatus(status.reservationSha256,status.operationNonce);
 else if(action==='settle')r=await op();
 else if(action==='bad_scope'){await assert.rejects(client.settleHistoricalOrdinaryWriter({...scope,bootId:config.registration.bootId},settlement,Buffer.from(input.operatorEvidence,'base64url')),/HISTORICAL_SETTLEMENT_DENIED/);r={denied:true};}
 else if(action==='cancelled'){const a=new AbortController();a.abort();await assert.rejects(client.readOrdinaryWriterStatus(status.reservationSha256,status.operationNonce,a.signal));r={denied:true};}
 else if(action==='denied'){await assert.rejects(op(),/RECOVERY_RUNTIME_/);r={denied:true};}
 else if(action==='status_denied'){await assert.rejects(client.readOrdinaryWriterStatus(status.reservationSha256,status.operationNonce),/RECOVERY_RUNTIME_/);r={denied:true};}
 else throw Error('unknown fixture action');
 console.log(JSON.stringify(r));
})().catch(e=>{console.error(e);process.exitCode=1;});
