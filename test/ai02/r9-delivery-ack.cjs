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





const i=JSON.parse(readFileSync(process.argv[2],'utf8')),c=i.config,ac=new AbortController();
c.evidence.witness=new witnessModule.ProtectedRecoveryWitnessReadback(c.witness);
// Fault injection only in this fixture: exact production pipe uses stdout.
const write=process.stdout.write.bind(process.stdout);
if(i.mode==='wrong_ack')process.stdout.write=(chunk,...args)=>{
 const raw=Buffer.from(chunk),q=JSON.parse(raw.toString('utf8'));
 if(q.command==='ACK_CONSUMPTION'){q.receiptSha256='1'.repeat(64);return write(Buffer.from(JSON.stringify(q)+'\n'),...args);}
 return write(chunk,...args);
};
if(i.mode==='cancel'){
 let pending=Buffer.alloc(0);
 process.stdin.on('data',chunk=>{
  pending=Buffer.concat([pending,chunk]);let n;
  while((n=pending.indexOf(10))>=0){const env=JSON.parse(pending.subarray(0,n));pending=pending.subarray(n+1);const body=JSON.parse(Buffer.from(env.payload,'base64url'));if(body.action==='CONSUME_ORDINARY_EFFECT')ac.abort();}
 });
}
const pipe=new ProtectedSupervisorStatusPipe(process.stdin,process.stdout);
c.durableOperations.supervisorStatusPipe=pipe;
const p=new ProtectedRecoveryRuntimeAdmission(c);
(async()=>{
 const proof=Buffer.from(i.approval,'base64url');
 const result=await p.consumeInstallerEffectForProtectedHost(i.operation,proof,proof,ac.signal);
 assert.equal(result.effectAuthorized,false);assert.equal(result.status,'CONSUMPTION_OBSERVED_UNKNOWN');
 assert.deepEqual(Object.keys(result).sort(),['consumptionSha256','effectAuthorized','reservationSha256','status']);
 await assert.rejects(()=>p.consumeInstallerEffectForProtectedHost(i.operation,proof,proof),/EFFECT_CHAIN_DENIED/);
 // Separate diagnostic stream, never put status on the private protocol pipe.
 process.stderr.write('NX_TS_STATUS '+JSON.stringify(result)+'\n');
})().catch(e=>{console.error(e);process.exitCode=1;pipe.invalidate();});
