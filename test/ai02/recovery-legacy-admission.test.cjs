// Isolated callback/transaction contract only. No production DB or listener.
const {test}=require('node:test'),assert=require('node:assert/strict');
const {readFileSync}=require('node:fs'),path=require('node:path'),Module=require('node:module');
const ts=require('typescript');
function compile(p,imports={}){const f=path.resolve(__dirname,'../../src/security/'+p);const out=ts.transpileModule(readFileSync(f,'utf8'),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS},reportDiagnostics:true});assert.equal(out.diagnostics.length,0);const m=new Module(f,module);m.filename=f;const req=m.require.bind(m);m.require=id=>Object.hasOwn(imports,id)?imports[id]:req(id);m._compile(out.outputText,f);return m.exports;}
const readback=compile('recovery-provider-readback.ts');
const {runLegacyObserver,assertOutsideLegacyObserver,withLegacyAdmissionLocked}=compile('recovery-legacy-admission.ts',{'./recovery-provider-readback.js':readback});
const {generateKeyPairSync,randomUUID,createHash}=require('node:crypto');
function fixture(){
 const k=generateKeyPairSync('ed25519'),pin=createHash('sha256').update(k.publicKey.export({format:'der',type:'spki'})).digest('hex');
 // Constructor-only credentials, no TLS call: current is a negative/status-only
 // mock here. Actual authenticated transport accepted separately in #1385.
 const w=new readback.ProtectedRecoveryWitnessReadback({authorityId:randomUUID(),storeId:randomUUID(),endpoint:'https://127.0.0.1:1/v1/lifecycle/readback',caPem:'-----BEGIN CERTIFICATE-----',clientCertificatePem:'-----BEGIN CERTIFICATE-----',clientKeyPem:'-----BEGIN PRIVATE KEY-----',serverSpkiSha256:'1'.repeat(64),witnessSpkiSha256:pin,recoveryAckSpkiSha256:'2'.repeat(64),witnessPublicKeyPem:k.publicKey.export({format:'pem',type:'spki'}).toString()});
 let state='UNANCHORED',anchored=false,reads=0,connects=0,failRollback=false;
 const log=[];w.current=async()=>{reads++;log.push('witness');return {state};};
 const pool={async connect(){connects++;log.push('connect');return {async query(sql){log.push(sql);if(sql.includes('FOR UPDATE'))return {rows:[{lifecycle_store_id:anchored?w.storeId:null,lifecycle_sequence:anchored?'1':null,lifecycle_head:anchored?'a'.repeat(64):null}]};if(sql==='ROLLBACK'&&failRollback)throw Error('rollback failed');return {rows:[]};},release(d){log.push('release:'+d);}};}};
 return {w,pool,log,state:v=>state=v,anchor:()=>anchored=true,reads:()=>reads,connects:()=>connects,failRollback:()=>failRollback=true};
}
test('preflight lock then witness then callback then witness then rollback',async()=>{const f=fixture();assert.equal(await withLegacyAdmissionLocked(f.pool,f.w,async()=>{f.log.push('observe');return 'status';}), 'status');assert.equal(f.reads(),2);assert.ok(f.log.indexOf('observe')>f.log.indexOf('witness'));assert.deepEqual(f.log.slice(-3),['witness','ROLLBACK','release:false']);});
test('anchored and pending deny before callback',async()=>{for(const anchor of [true,false]){const f=fixture();if(anchor)f.anchor();else f.state('PENDING');await assert.rejects(withLegacyAdmissionLocked(f.pool,f.w,async()=>assert.fail('observer called')),/NOT_ENROLLED/);assert.equal(f.reads(),anchor?0:1);}});
test('freeze between observations discards returned status',async()=>{const f=fixture();await assert.rejects(withLegacyAdmissionLocked(f.pool,f.w,async()=>{f.state('FROZEN');return true;}),/NOT_ENROLLED/);assert.equal(f.reads(),2);});
test('same or different pool reentry fails before connect',async()=>{const f=fixture(),g=fixture();for(const p of [f,g])await assert.rejects(withLegacyAdmissionLocked(f.pool,f.w,()=>withLegacyAdmissionLocked(p.pool,p.w,async()=>true)),/REENTRY_DENIED/);assert.equal(f.connects(),2);assert.equal(g.connects(),0);});
test('timeout aborts, destroys connection, discards late observer and denies late writer entry',async()=>{const f=fixture();let late,finish,signal;const entered=new Promise(r=>finish=r);const held=new Promise(r=>late=r);const result=withLegacyAdmissionLocked(f.pool,f.w,async s=>{signal=s;finish();await held;assert.throws(assertOutsideLegacyObserver,/REENTRY_DENIED/);await assert.rejects(withLegacyAdmissionLocked(f.pool,f.w,async()=>true),/REENTRY_DENIED/);return true;},20);await entered;await assert.rejects(result,/OBSERVER_TIMEOUT/);assert.equal(signal.aborted,true);assert.equal(f.reads(),1);assert.equal(f.log.at(-1),'release:true');late();await new Promise(r=>setTimeout(r,10));assert.equal(f.connects(),1);});
test('late rejected observer is handled, no unhandled rejection or permit',async()=>{let fail;const p=new Promise((_,r)=>fail=r);await assert.rejects(runLegacyObserver(()=>p,10),/TIMEOUT/);fail(Error('late'));await new Promise(r=>setTimeout(r,10));});
test('rollback failure destroys, never returns observed result',async()=>{const f=fixture();f.failRollback();await assert.rejects(withLegacyAdmissionLocked(f.pool,f.w,async()=>true),/rollback failed/);assert.equal(f.log.at(-1),'release:true');});
test('independent requests are not mistaken for same-chain recursive observers',async()=>{const a=fixture(),b=fixture();const results=await Promise.all([withLegacyAdmissionLocked(a.pool,a.w,async()=>1),withLegacyAdmissionLocked(b.pool,b.w,async()=>2)]);assert.deepEqual(results,[1,2]);});

test('already aborted parent refuses callback and pool access',async()=>{
 const f=fixture(),parent=new AbortController();parent.abort();
 await assert.rejects(withLegacyAdmissionLocked(f.pool,f.w,async()=>assert.fail('callback'),500,parent.signal),/OBSERVER_CANCELLED/);
 assert.equal(f.connects(),0);
});
test('parent cancellation propagates to nested transport; ignored abort cannot return success',async()=>{
 const {runCancellableReadOnlyObservation}=compile('recovery-legacy-admission.ts',{'./recovery-provider-readback.js':readback});
 const parent=new AbortController();let child,enter,finish;
 const entered=new Promise(r=>enter=r),held=new Promise(r=>finish=r);
 const result=runLegacyObserver(signal=>runCancellableReadOnlyObservation(async active=>{child=active;enter();await held;return true;},3000,signal),3000,parent.signal);
 await entered;parent.abort();await assert.rejects(result,/OBSERVER_CANCELLED/);assert.equal(child.aborted,true);
 finish();await new Promise(r=>setImmediate(r));
});
test('nested timeout aborts actual callback signal and discards its late success',async()=>{
 const {runCancellableReadOnlyObservation}=compile('recovery-legacy-admission.ts',{'./recovery-provider-readback.js':readback});
 let child,finish;const held=new Promise(r=>finish=r);
 const result=runCancellableReadOnlyObservation(async active=>{child=active;await held;return true;},20);
 await assert.rejects(result,/OBSERVER_TIMEOUT/);assert.equal(child.aborted,true);finish();
});
test('parent abort while holding common lock destroys connection; no successful status',async()=>{
 const f=fixture(),parent=new AbortController();let child,enter,finish;
 const entered=new Promise(r=>enter=r),held=new Promise(r=>finish=r);
 const result=withLegacyAdmissionLocked(f.pool,f.w,async active=>{child=active;enter();await held;return true;},5000,parent.signal);
 await entered;parent.abort();await assert.rejects(result,/OBSERVER_CANCELLED/);assert.equal(child.aborted,true);
 assert.equal(f.log.at(-1),'release:true');assert.equal(f.reads(),1);finish();
});
