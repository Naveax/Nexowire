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
const {ProtectedRecoveryRuntimeAdmission,prepareProtectedRecoveryRuntimeComposition,validateRecoveryRuntimeFreshness,checkRecoveryClockContinuity,createRecoveryRuntimeClock}=compile('recovery-provider-runtime-admission.ts',{'./installer-ordinary-intent.js':installerIntentModule,'./recovery-runtime-clock.js':sharedClockModule,'./recovery-provider-readback.js':witnessModule,'./recovery-boundary-evidence.js':verifier,'./recovery-legacy-admission.js':legacy});


const F=validateRecoveryRuntimeFreshness,C=checkRecoveryClockContinuity;
const v=(i,e)=>({issuedMs:i,expiresMs:e});
const sample=(wall,ns)=>({wallMs:wall,beforeNs:BigInt(ns),afterNs:BigInt(ns)});
test('deterministic old future-issued failure at measured 12ms offset, precise clock accepts unchanged valid envelope',()=>{
 const now=1796300370697,packet=v(now,now+2000);
 assert.throws(()=>F(packet,now-12),/FRESHNESS_DENIED:FUTURE_ISSUED/);
 assert.equal(F(packet,now),packet.expiresMs);
 assert.throws(()=>F(v(now+1,now+2001),now),/FUTURE_ISSUED/);
});
test('expiry, exact bound, original deadline, invalid timestamp and duration separately denied',()=>{
 assert.throws(()=>F(v(900,1000),1000),/EXPIRED/);
 assert.throws(()=>F(v(900,1101),1000,1100),/OVER_BOUND/);
 assert.equal(F(v(900,1100),1000,1100),1100);
 assert.throws(()=>F(v(1,5002),1000),/OVER_DURATION/);
 assert.throws(()=>F(v(900.1,1100),1000),/INVALID_TIMESTAMP/);
 assert.equal(F(v(1000,6000),1000),6000);
 assert.throws(()=>F(v(1000,6001),1000),/OVER_BOUND/);
});
test('wall-clock forward and rollback steps fail; monotonic projection cannot extend expiry',()=>{
 const a=sample(1000,0),b=sample(1100,100000000);
 assert.deepEqual(C(a,b),{now:1100,expiryNow:1100});
 assert.throws(()=>C(a,sample(900,100000000)),/CLOCK_STEP/);
 assert.throws(()=>C(a,sample(1400,100000000)),/CLOCK_STEP/);
 assert.throws(()=>C(a,sample(1050,100000000)),/CLOCK_STEP/);
 const c=C(a,sample(1099,100000000));
 assert.deepEqual(c,{now:1099,expiryNow:1100});
 assert.throws(()=>F(v(1000,1100),c.now,1100,c.expiryNow),/EXPIRED/);
 assert.throws(()=>F(v(1100,1200),c.now,1200,c.expiryNow),/FUTURE_ISSUED/);
});
test('OS clock source: no unprovisioned Windows fallback, exact local module pin',()=>{
 if(process.platform==='win32'){
  assert.throws(()=>createRecoveryRuntimeClock(),/PRECISE_CLOCK_REQUIRED/);
  const p=process.env.NX_TEST_PRECISE_CLOCK_PATH;assert.ok(p);
  assert.throws(()=>createRecoveryRuntimeClock({modulePath:p,moduleSha256:'0'.repeat(64)}),/PRECISE_CLOCK_PIN_DENIED/);
  const c=createRecoveryRuntimeClock({modulePath:p,moduleSha256:createHash('sha256').update(readFileSync(p)).digest('hex')});
  const first=c.sample(),next=c.checked(first);assert.ok(next.now>=first.wallMs);
 }else{
  const c=createRecoveryRuntimeClock();assert.ok(Math.abs(c.now()-Date.now())<=1);
 }
});
