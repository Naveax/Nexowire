import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHash} from 'node:crypto';
import {scan,gates,schema as v1} from '../../scripts/ai06-provenance-v13.mjs';
import {historyGit,readCreationRow,observeCreation,verifyV14,schema,proofSchema} from '../../scripts/ai06-provenance-v14.mjs';
const hash=s=>createHash('sha256').update(s,'utf8').digest('hex');
const copy=x=>JSON.parse(JSON.stringify(x));
const header='source,source_sha,path_or_gate,source_blob_sha,candidate_blob_sha,classification,proof';
function fixture(t){
 const root=mkdtempSync(join(tmpdir(),'nx-ai06-v14-fixture-'));
 t.after(()=>rmSync(root,{recursive:true,force:true,maxRetries:4}));
 const git=(...args)=>execFileSync('git',['-C',root,...args],{encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim();
 const write=(p,s)=>writeFileSync(join(root,p),s,'utf8');
 const commit=(msg='fixture')=>{git('add','-A');git('commit','-qm',msg);return git('rev-parse','HEAD')};
 git('init','-q');git('config','user.name','AI06 fixture');git('config','user.email','fixture@example.invalid');git('config','core.autocrlf','false');git('config','core.hooksPath',join(root,'no-hooks'));
 write('seed.txt','seed\n');const original=commit('original');
 git('checkout','-qb','side');write('side.txt','side\n');const side=commit('side');
 git('checkout','-qb','donor',original);git('merge','--no-ff','--no-commit',side);
 write('created.txt','created\n');const creationCommit=commit('creation merge');
 write('created.txt','evolved\n');const donorTip=commit('donor evolution');
 git('checkout','-qb','main-fixture',original);write('main.txt','main\n');commit('main branch');
 git('merge','--no-ff','-m','import donor',donorTip);const importCommit=git('rev-parse','HEAD');
 write('created.txt','canonical\n');commit('canonical evolution');
 const hb=git('rev-parse','HEAD:created.txt');
 const rows=[['AI05_ROUND2',original,'created.txt','EVOLVED',hb,'EVOLVED','historical sentinel'],['RELEASE_GATE','N/A',gates[0],'N/A','N/A','MISSING','PRODUCTION_NO_GO'],['RELEASE_GATE','N/A',gates[1],'N/A','N/A','MISSING','PHYSICAL_CUTOVER_NO_GO']];
 write('matrix.csv',header+'\n'+rows.map(r=>r.map(x=>JSON.stringify(x)).join(',')).join('\n')+'\n');const anchor=commit('historical matrix');
 write('candidate.txt','candidate\n');const candidate=commit('candidate');
 const specs=[['matrix.csv',git('rev-parse',anchor+':matrix.csv'),3,header]],g=historyGit(root),report=scan(g,candidate,specs,anchor);
 const gap=report.errors.find(e=>e.code==='SENTINEL_SOURCE_PATH'),row=readCreationRow(g,gap,report,specs,anchor),route={creationCommit,donorTip,importCommit},creation=observeCreation(g,row,route,anchor,candidate);
 const proof={schema:proofSchema,candidateSource:candidate,candidateTree:report.tree,row,creationCommit,owner:'AI05',result:'PASS',scope:'SOURCE_PROVENANCE_ONLY',productionAuthorized:false,unresolvedGates:gates,invariants:['synthetic only'],testResults:[{name:'fixture',status:'PASS'}]};
 const raw=JSON.stringify(proof);write('proof.json',raw);const proofSource=commit('separate proof');
 const receipt={schema,candidateSource:candidate,candidateTree:report.tree,historicalSource:anchor,acceptanceScope:'SOURCE_PROVENANCE_ONLY',unresolvedGates:gates,productionAuthorized:false,records:[],creationRecords:[{row,route,creation,owner:'AI05',semanticReview:'ACCEPTED',scope:'SOURCE_PROVENANCE_ONLY',testEvidence:[{source:proofSource,tree:g.treeId(proofSource),path:'proof.json',sha256:hash(raw),owner:'AI05',format:proofSchema}]}]};
 const run=(r=receipt,p=report,pin=hash(JSON.stringify(r)))=>verifyV14(p,r,hash(JSON.stringify(r)),pin,g,{specs,anchor});
 return {g,report,receipt,run,original,side,creationCommit,donorTip,importCommit,anchor,candidate,proofSource,write,commit,proof,git,specs};
}
test('actual Git V14 creation evidence and fail-closed adversarial cases',async t=>{
 const f=fixture(t);
 await t.test('valid actual merge creation, second-parent import and complete changes',()=>{assert.equal(f.report.errors.length,1);const c=f.receipt.creationRecords[0].creation;assert.equal(c.parentTrees.length,2);assert.equal(c.importParents[1].source,f.donorTip);assert.equal(c.donorChain.length,1);assert.equal(c.canonicalChain.length,1);const r=f.run();assert.equal(r.verdict,'SOURCE_PROVENANCE_ACCEPTED');assert.equal(r.acceptedCreationRows,1);assert.equal(r.productionAuthorized,false)});
 await t.test('no receipt does not clear the gap',()=>assert.equal(verifyV14(f.report,null,null,null,f.g,{specs:f.specs,anchor:f.anchor}).verdict,'BLOCKED'));
 const mutations=[
 ['v1 cannot consume creation gap',r=>{r.schema=v1;delete r.creationRecords}],
 ['missing creation record',r=>r.creationRecords=[]],
 ['duplicate creation record',r=>r.creationRecords.push(copy(r.creationRecords[0]))],
 ['wrong matrix row',r=>r.creationRecords[0].row.line++],
 ['original source substitution',r=>r.creationRecords[0].row.originalSource=f.side],
 ['historical blob substitution',r=>r.creationRecords[0].row.historicalBlob='0'.repeat(40)],
 ['creation commit substitution',r=>r.creationRecords[0].route.creationCommit=f.donorTip],
 ['missing creation parent',r=>r.creationRecords[0].creation.parentTrees.pop()],
 ['wrong creation parent tree',r=>r.creationRecords[0].creation.parentTrees[0].tree='0'.repeat(40)],
 ['creation blob substitution',r=>r.creationRecords[0].creation.creationBlob='0'.repeat(40)],
 ['wrong import parent route',r=>r.creationRecords[0].route.donorTip=f.creationCommit],
 ['omitted donor change',r=>r.creationRecords[0].creation.donorChain=[]],
 ['omitted canonical change',r=>r.creationRecords[0].creation.canonicalChain=[]],
 ['wrong owner',r=>r.creationRecords[0].owner='AI01'],
 ['missing owner proof',r=>r.creationRecords[0].testEvidence=[]],
 ['wrong proof digest',r=>r.creationRecords[0].testEvidence[0].sha256='0'.repeat(64)],
 ['wrong proof tree',r=>r.creationRecords[0].testEvidence[0].tree=f.report.tree],
 ['duplicate owner proof',r=>r.creationRecords[0].testEvidence.push(copy(r.creationRecords[0].testEvidence[0]))],
 ['unresolved gate substitution',r=>r.unresolvedGates.pop()],
 ['production fabrication',r=>r.productionAuthorized=true],
 ['stale candidate replay',r=>r.candidateSource=f.anchor],
 ['unknown schema',r=>r.schema='unknown']
 ];
 for(const [name,mutate] of mutations)await t.test(name,()=>{const r=copy(f.receipt);mutate(r);const out=f.run(r);assert.equal(out.verdict,'BLOCKED');assert.equal(out.acceptedCreationRows,0);assert.equal(out.productionAuthorized,false)});
 await t.test('externally supplied digest mismatch cannot clear gap',()=>assert.equal(f.run(f.receipt,f.report,'0'.repeat(64)).verdict,'BLOCKED'));
 await t.test('source object unavailable is not path absence',()=>{const bad={...f.g,tree:s=>{if(s===f.original)throw Error('missing original object');return f.g.tree(s)}};assert.equal(verifyV14(f.report,f.receipt,hash(JSON.stringify(f.receipt)),hash(JSON.stringify(f.receipt)),bad,{specs:f.specs,anchor:f.anchor}).verdict,'BLOCKED')});
 await t.test('actual candidate sentinel content changed is denied',()=>{f.write('created.txt','new drift\n');const next=f.commit('sentinel drift');const p=scan(f.g,next,f.specs,f.anchor);const r=copy(f.receipt);r.candidateSource=next;r.candidateTree=p.tree;assert.equal(f.run(r,p).verdict,'BLOCKED')});
 await t.test('other preflight errors cannot be cleared by valid creation record',()=>{const p={...f.report,errors:[...f.report.errors,{code:'ORIGINAL_BLOB',path:'other'}]};assert.equal(f.run(f.receipt,p).verdict,'BLOCKED')});
});
