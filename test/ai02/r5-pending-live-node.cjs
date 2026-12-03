'use strict';
const fs=require('node:fs'),path=require('node:path'),Module=require('node:module'),ts=require('typescript'),{Pool}=require('pg');
const assert=require('node:assert/strict');
const file=path.resolve(__dirname,'../../src/security/recovery-pending-job-custody.ts');
const compiled=ts.transpileModule(fs.readFileSync(file,'utf8'),{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS},reportDiagnostics:true});
assert.equal(compiled.diagnostics.length,0);
const m=new Module(file,module);m.filename=file;m._compile(compiled.outputText,file);
const {bindPendingJobCustodyLocked}=m.exports;
(async()=>{
 const lines=require('node:readline').createInterface({input:process.stdin,terminal:false})[Symbol.asyncIterator]();
 const d=JSON.parse((await lines.next()).value);
 const pool=new Pool(d.cfg),db=await pool.connect();
 try{
   await db.query('BEGIN');
   const r=await db.query('SELECT helper_selection.read_pending_transfer_job($1,$2,$3) AS record',[d.t.authorityId,d.t.jobId,d.t.requestId]);
   assert.equal(r.rows[0].record.job,d.j);assert.equal(r.rows[0].record.claim,d.c);
   await bindPendingJobCustodyLocked(db,d.t);
   console.log('MARKED');
   for await(const line of {[Symbol.asyncIterator]:()=>lines}){
     if(line==='STAGE'){
       const v=await db.query('SELECT helper_selection.stage_pending_transfer_job($1::jsonb,$2,$3,$4) AS head',[JSON.stringify(d.t),d.j,d.c,d.p]);
       assert.equal(v.rows[0].head,d.t.nextHash);
       const r2=(await db.query('SELECT helper_selection.read_pending_transfer_job($1,$2,$3) AS record',[d.t.authorityId,d.t.jobId,d.t.requestId])).rows[0].record;
       assert.equal(r2.head.hash,d.t.nextHash);assert.equal(JSON.parse(r2.job).pending_id,null);assert.equal(r2.claim,d.c);console.log('STAGED');
     }else if(line==='ROLLBACK'){await db.query('ROLLBACK');console.log('ROLLED_BACK');break;}
     else if(line==='COMMIT'){await db.query('COMMIT');console.log('COMMITTED');break;}
     else throw Error('unknown');
   }
 }finally{db.release(true);await pool.end();}
})().catch(e=>{console.error(e);process.exitCode=1});
