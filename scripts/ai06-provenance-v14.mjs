// AI06 V14: exact creation provenance for historical EVOLVED sentinels.
// No historical row edits; the full v2 envelope must be externally trusted.
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {scan,verify,makeGit,schema as v1,gates,matrices,historical,owners} from './ai06-provenance-v13.mjs';
const schema='nexowire.ai06.evolution.v2';
const proofSchema='nexowire.ai06.creation-owner-review.v1';
const sha=x=>typeof x==='string'&&/^[0-9a-f]{40}$/.test(x);
const digest=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const safe=p=>typeof p==='string'&&p.length>0&&!/[\x00-\x1f\x7f\\:]/.test(p)&&p.split('/').every(x=>x&&x!=='.'&&x!=='..');
const regular=x=>x&&x.type==='blob'&&['100644','100755'].includes(x.mode)&&sha(x.sha);
function canon(x){if(Array.isArray(x))return '['+x.map(canon).join(',')+']';if(x&&typeof x==='object')return '{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+canon(x[k])).join(',')+'}';return JSON.stringify(x)}
const equal=(x,y)=>canon(x)===canon(y);
const keys=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&equal(Object.keys(x).sort(),k.slice().sort());
function need(ok,reason){if(!ok)throw Error(reason)}
function historyGit(repo){
 const g=makeGit(repo),cache=new Map(),routeCache=new Map();
 const run=(...args)=>execFileSync('git',['--no-replace-objects','--literal-pathspecs','-C',repo,...args],{maxBuffer:128*1024*1024,env:{...process.env,GIT_NO_REPLACE_OBJECTS:'1',GIT_NO_LAZY_FETCH:'1'}});
 const parents=s=>{
  need(sha(s),'commit SHA');g.treeId(s);
  if(cache.has(s))return cache.get(s);
  const header=run('cat-file','commit',s).toString('utf8').split('\n\n',1)[0];
  const ps=header.split('\n').filter(x=>x.startsWith('parent ')).map(x=>x.slice(7));
  need(ps.every(sha)&&new Set(ps).size===ps.length,'parent object');cache.set(s,ps);return ps;
 };
 const pathChain=(anchor,head,p)=>{
  need(safe(p)&&sha(anchor)&&sha(head),'path chain input');
  const key=canon([anchor,head,p]);if(routeCache.has(key))return routeCache.get(key);
  need(run('rev-parse','--is-shallow-repository').toString().trim()==='false','full history required');
  const history=run('rev-list','--first-parent',head).toString().trim().split('\n');
  const at=history.indexOf(anchor);need(at>=0,'anchor not first-parent');
  const allowed=new Set(history.slice(0,at));let old=g.tree(anchor).get(p);
  need(regular(old),'missing chain start');
  const changes=[];
  if(anchor!==head){
   const list=run('log','--first-parent','--full-history','--no-renames','--no-ext-diff','--no-textconv','--format=%H','--reverse',anchor+'..'+head,'--',p).toString().trim().split('\n').filter(Boolean);
   need(new Set(list).size===list.length&&list.every(c=>allowed.has(c)),'path log not on segment');
   let order=at;
   for(const c of list){
    const idx=history.indexOf(c);need(idx<order,'path order');order=idx;
    const ps=parents(c),before=g.tree(ps[0]).get(p),now=g.tree(c).get(p);
    need(ps[0]===history[idx+1]&&regular(before)&&regular(now)&&equal(before,old)&&before.mode===now.mode,'chain parent/path/object');
    if(before.sha!==now.sha)changes.push({parent:ps[0],commit:c,before:before.sha,after:now.sha});
    old=now;
   }
  }
  need(equal(old,g.tree(head).get(p)),'chain endpoint');
  routeCache.set(key,changes);return changes;
 };
 return {...g,parents,pathChain};
}
function readCreationRow(g,gap,report,specs=matrices,anchor=historical){
 need(gap.code==='SENTINEL_SOURCE_PATH'&&safe(gap.path),'not a sentinel gap');
 const spec=specs.find(x=>x[0]===gap.matrix);
 need(spec&&spec[3].endsWith(',proof')&&Number.isInteger(gap.line)&&gap.line>=2&&gap.line<=spec[2]+1,'matrix identity');
 const entry=g.tree(report.source).get(spec[0]);
 need(regular(entry)&&entry.sha===spec[1],'matrix pin');
 const lines=g.blob(spec[1]).replace(/\r\n/g,'\n').replace(/\n$/,'').split('\n');
 need(lines[0]===spec[3]&&lines.length===spec[2]+1,'matrix inventory');
 const m=lines[gap.line-1].match(/^"((?:[^"]|"")*)","((?:[^"]|"")*)","((?:[^"]|"")*)","((?:[^"]|"")*)","((?:[^"]|"")*)","((?:[^"]|"")*)","((?:[^"]|"")*)"$/);
 need(m,'matrix row');
 const [label,originalSource,path,originalBlob,historicalBlob,classification,proof]=m.slice(1).map(v=>v.replace(/""/g,'"'));
 need(label&&path===gap.path&&sha(originalSource)&&originalBlob==='EVOLVED'&&classification==='EVOLVED'&&sha(historicalBlob)&&proof,'sentinel correspondence');
 // A missing commit is not evidence of an absent path. tree() must succeed.
 const sourceTree=g.tree(originalSource);
 need(!sourceTree.has(path),'source path actually exists');
 const before=g.tree(anchor).get(path),current=g.tree(report.source).get(path);
 need(regular(before)&&regular(current)&&before.sha===historicalBlob&&equal(before,current),'historical/current sentinel drift requires separate review');
 return {matrix:gap.matrix,line:gap.line,label,path,originalSource,originalBlob,historicalBlob,currentBlob:current.sha,classification,proof};
}
function observeCreation(g,row,route,anchor,candidate){
 need(keys(route,['creationCommit','donorTip','importCommit'])&&Object.values(route).every(sha),'creation route');
 const {creationCommit,donorTip,importCommit}=route,p=row.path;
 need(safe(p)&&sha(row.originalSource)&&!g.tree(row.originalSource).has(p),'source absence');
 const ps=g.parents(creationCommit);
 need(ps.length>0&&ps.includes(row.originalSource),'creation not directly descended from recorded source');
 const parentTrees=ps.map(s=>{need(!g.tree(s).has(p),'path existed in creation parent');return {source:s,tree:g.treeId(s)}});
 const created=g.tree(creationCommit).get(p);
 need(regular(created),'creation object');
 const donorChain=g.pathChain(creationCommit,donorTip,p);
 const tip=g.tree(donorTip).get(p),imported=g.tree(importCommit).get(p);
 need(regular(tip)&&equal(tip,imported),'import blob/mode');
 const ips=g.parents(importCommit);
 need(ips.length>=2&&ips.includes(donorTip),'donor is not actual import parent');
 const importParents=ips.map(s=>{
  const state=g.tree(s).get(p);
  need(s===donorTip||!state||equal(state,tip),'conflicting import parent');
  return {source:s,tree:g.treeId(s),blob:state?.sha??null,mode:state?.mode??null};
 });
 const canonicalChain=g.pathChain(importCommit,anchor,p),candidateChain=g.pathChain(anchor,candidate,p);
 const old=g.tree(anchor).get(p),now=g.tree(candidate).get(p);
 need(regular(old)&&old.sha===row.historicalBlob&&regular(now)&&now.sha===row.currentBlob&&equal(old,now)&&candidateChain.length===0,'sentinel candidate changed');
 return {creationCommit,creationTree:g.treeId(creationCommit),creationBlob:created.sha,creationMode:created.mode,parentTrees,donorTip,donorTree:g.treeId(donorTip),donorChain,importCommit,importTree:g.treeId(importCommit),importParents,importBlob:imported.sha,canonicalChain,candidateChain};
}
function checkProof(g,ref,row,creation,report){
 need(keys(ref,['source','tree','path','sha256','owner','format'])&&sha(ref.source)&&sha(ref.tree)&&safe(ref.path)&&digest(ref.sha256)&&ref.owner==='AI05'&&ref.format===proofSchema,'creation proof reference');
 const e=g.tree(ref.source).get(ref.path);
 need(regular(e)&&g.treeId(ref.source)===ref.tree,'creation proof tree/object');
 const raw=g.blob(e.sha);need(g.digest(raw)===ref.sha256,'creation proof bytes');
 const t=JSON.parse(raw);
 need(keys(t,['schema','candidateSource','candidateTree','row','creationCommit','owner','result','scope','productionAuthorized','unresolvedGates','invariants','testResults'])&&t.schema===proofSchema&&t.candidateSource===report.source&&t.candidateTree===report.tree&&equal(t.row,row)&&t.creationCommit===creation.creationCommit&&t.owner==='AI05'&&t.result==='PASS'&&t.scope==='SOURCE_PROVENANCE_ONLY'&&t.productionAuthorized===false&&equal(t.unresolvedGates,gates),'creation owner scope');
 need(Array.isArray(t.invariants)&&t.invariants.length>0&&t.invariants.every(x=>typeof x==='string'&&x.trim())&&Array.isArray(t.testResults)&&t.testResults.length>0&&t.testResults.every(x=>keys(x,['name','status'])&&typeof x.name==='string'&&x.name.trim()&&x.status==='PASS')&&new Set(t.testResults.map(x=>x.name)).size===t.testResults.length,'creation owner tests');
}
function verifyV14(report,receipt,rawDigest,trustedDigest,g,{specs=matrices,anchor=historical,ownerMap=owners}={}){
 if(!receipt||receipt.schema===v1)return {...verify(report,receipt,rawDigest,trustedDigest,g,ownerMap,anchor),acceptedCreationRows:0};
 const blocked=(errors)=>({...report,errors,acceptedRows:0,acceptedCreationRows:0,productionAuthorized:false,coreEnabled:false,physicalEGRESS:'NOT_RUN',verdict:'BLOCKED'});
 const errs=[...report.errors];
 const envelope=['schema','candidateSource','candidateTree','historicalSource','acceptanceScope','unresolvedGates','productionAuthorized','records','creationRecords'];
 if(!keys(receipt,envelope)||receipt.schema!==schema||!Array.isArray(receipt.creationRecords))return blocked([...errs,{code:'CREATION_SCHEMA'}]);
 if(!digest(trustedDigest)||rawDigest!==trustedDigest)return blocked([...errs,{code:'UNTRUSTED_EVIDENCE'}]);
 if(receipt.candidateSource!==report.source||receipt.candidateTree!==report.tree||receipt.historicalSource!==anchor||receipt.acceptanceScope!=='SOURCE_PROVENANCE_ONLY'||receipt.productionAuthorized!==false||!equal(receipt.unresolvedGates,gates))return blocked([...errs,{code:'CREATION_ENVELOPE'}]);
 const id=x=>canon([x.matrix,x.line,x.path]);
 const expected=new Map();
 for(const gap of report.errors.filter(e=>e.code==='SENTINEL_SOURCE_PATH'))expected.set(id(gap),gap);
 const resolved=new Set(),seen=new Set(),failures=[];
 for(const rec of receipt.creationRecords){
  try{
   need(keys(rec,['row','route','creation','owner','semanticReview','scope','testEvidence'])&&rec.row&&typeof rec.row==='object','creation record');
   const k=id(rec.row),gap=expected.get(k);
   need(gap&&!seen.has(k),'unknown/duplicate creation row');seen.add(k);
   const row=readCreationRow(g,gap,report,specs,anchor);
   need(equal(rec.row,row)&&rec.owner==='AI05'&&rec.semanticReview==='ACCEPTED'&&rec.scope==='SOURCE_PROVENANCE_ONLY','creation row/owner/scope');
   const observation=observeCreation(g,row,rec.route,anchor,report.source);
   need(equal(rec.creation,observation),'creation history correspondence');
   need(Array.isArray(rec.testEvidence)&&rec.testEvidence.length>0,'missing creation proof');
   const refs=new Set();
   for(const p of rec.testEvidence){
    const k=canon([p?.source,p?.path]);need(!refs.has(k),'duplicate creation proof');refs.add(k);
    checkProof(g,p,row,observation,report);
   }
   resolved.add(k);
  }catch(e){failures.push({code:'CREATION_EVIDENCE_UNVERIFIED',path:rec?.row?.path??'',detail:String(e)})}
 }
 for(const k of expected.keys())if(!resolved.has(k))failures.push({code:'CREATION_EVIDENCE_REQUIRED',path:expected.get(k).path});
 // The v1 projection is internal only. Its trust pin is the independently
 // supplied digest of the entire already-checked v2 envelope, not a new pin.
 const projection={...receipt,schema:v1};delete projection.creationRecords;
 const remaining=errs.filter(e=>e.code!=='SENTINEL_SOURCE_PATH'||!resolved.has(id(e)));
 const result=verify({...report,errors:[...remaining,...failures]},projection,rawDigest,trustedDigest,g,ownerMap,anchor);
 return {...result,acceptedCreationRows:result.verdict==='SOURCE_PROVENANCE_ACCEPTED'?resolved.size:0,validatedCreationRows:resolved.size};
}
function main(args){
 if(args.length!==2&&args.length!==4)throw Error('usage: node scripts/ai06-provenance-v14.mjs REPO SOURCE [EVIDENCE_JSON TRUSTED_SHA256]');
 const [repo,source,file,pin]=args,g=historyGit(repo),report=scan(g,source);
 let receipt=null,rawDigest=null;
 if(file){const bytes=readFileSync(file);rawDigest=createHash('sha256').update(bytes).digest('hex');receipt=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))}
 const out=verifyV14(report,receipt,rawDigest,pin,g);console.log(JSON.stringify(out,null,2));return out.verdict==='BLOCKED'?1:0;
}
export {historyGit,readCreationRow,observeCreation,verifyV14,schema,proofSchema,main};
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){try{process.exitCode=main(process.argv.slice(2))}catch(e){console.error(JSON.stringify({verdict:'BLOCKED',error:String(e),productionAuthorized:false}));process.exitCode=2}}
