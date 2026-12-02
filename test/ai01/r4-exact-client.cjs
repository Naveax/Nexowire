'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),Module=require('node:module'),ts=require('typescript');
const {randomUUID,randomBytes}=require('node:crypto');
const repo=path.resolve(__dirname,'../..');
function compile(p,imports={},source){const f=source||path.join(repo,'src/security',p);const out=ts.transpileModule(fs.readFileSync(f,'utf8'),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS},reportDiagnostics:true});assert.equal(out.diagnostics.length,0);const m=new Module(f,module);m.filename=f;const req=m.require.bind(m);m.require=id=>Object.hasOwn(imports,id)?imports[id]:req(id);m._compile(out.outputText,f);return m.exports;}
const wm=compile('recovery-provider-readback.ts'),lm=compile('recovery-legacy-admission.ts',{'./recovery-provider-readback.js':wm}),bm=compile('recovery-boundary-evidence.ts',{'./recovery-provider-readback.js':wm,'./recovery-legacy-admission.js':lm});
const {ProtectedRecoveryRuntimeAdmission}=compile('recovery-provider-runtime-admission.ts',{'./recovery-provider-readback.js':wm,'./recovery-boundary-evidence.js':bm,'./recovery-legacy-admission.js':lm},path.join(repo,'test/ai01/fixtures/recovery-provider-runtime-admission.ts.txt'));
(async()=>{
const d=JSON.parse(fs.readFileSync(0,'utf8')),r=d.registration,w=new wm.ProtectedRecoveryWitnessReadback(d.witness);
const c=new ProtectedRecoveryRuntimeAdmission({registration:r,evidence:{authorityId:r.authorityId,storeId:r.storeId,directory:d.directory,directoryId:r.directoryId,installationId:r.installationId,enrollmentId:r.enrollmentId,witness:w,participants:d.participants,originalAuthorizationSignerSpkiSha256:d.issuer.spkiSha256,restoreWitnessSpkiSha256:d.witness.witnessSpkiSha256,recoveryAckSpkiSha256:d.ack.spkiSha256},originalSigner:d.issuer,directory:d.directory,participants:d.participants,ack:d.ack,ackRegistration:d.ackRegistration,durableOperations:d.durableOperations});
if(d.preCancel){const ac=new AbortController();ac.abort();await assert.rejects(c.reserveOrdinaryWriter(d.operation,ac.signal),/abort/i);console.log(JSON.stringify({cancelled:true}));return;}
const result=d.settlement?await c.settleOrdinaryWriter(d.operation,d.settlement):await c.reserveOrdinaryWriter(d.operation);assert.equal(result.effectAuthorized,false);console.log(JSON.stringify(result));
})().catch(e=>{console.error(e.message);process.exitCode=1});
