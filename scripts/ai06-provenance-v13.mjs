// AI06 V13: independently trusted, exact-candidate provenance only.
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
const schema="nexowire.ai06.evolution.v1";
const gates=["gate://externally-atomic-revoke-dispatch-native-effect","gate://signed-sqlite-only-runtime-rollback-guard","physical-egress","production"];
const historical="5d03f105b5a67960f3a7d3468cf03a1fe061c7c2";
const matrices=[["docs/coord/AI05_ROUND2_SOURCE_PRESERVATION.csv","92bdfa748c9b9570c3ee035950f55fed5cefba2a",290,"source,source_sha,path_or_gate,source_blob_sha,candidate_blob_sha,classification,proof"],["docs/coord/AI05_CORE_CONNECTION_V2_PRESERVATION.csv","a08d6c7aa1c08c4968377aa927198b5cc6619111",243,"source,source_sha,path,source_blob_sha,integrated_blob_sha,classification"]];
const owners={"native/windows-job-owner.c":"AI01","package-lock.json":"AI04","package.json":"AI02","scripts/build-windows-job-owner.ps1":"AI02","scripts/build-windows-user-bundle.ts":"AI05","src/agent/postgres-broker-dispatch-authority.ts":"AI03"};
function sha(v){return typeof v==="string"&&/^[0-9a-f]{40}$/.test(v)}
function sha256(v){return typeof v==="string"&&/^[0-9a-f]{64}$/.test(v)}
function safe(p){return typeof p==="string"&&p.length>0&&!/[\x00-\x1f\x7f\\:]/.test(p)&&p.split("/").every(x=>x&&x!=="."&&x!=="..")}
function regular(x){return x&&x.type==="blob"&&["100644","100755"].includes(x.mode)&&sha(x.sha)}
function canonical(v){if(Array.isArray(v))return "["+v.map(canonical).join(",")+"]";if(v&&typeof v==="object")return "{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+canonical(v[k])).join(",")+"}";return JSON.stringify(v)}
function requireKeys(obj,keys){return obj&&typeof obj==="object"&&!Array.isArray(obj)&&canonical(Object.keys(obj).sort())===canonical(keys.slice().sort())}
function scan(g,source,specs=matrices,anchor=historical){
 const report={source,tree:g.treeId(source),rows:0,matched:0,originalVerified:0,sentinels:0,gateRows:0,drifts:[],errors:[]};
 const bad=(code,matrix,line,path)=>report.errors.push({code,matrix,line,path});
 const current=g.tree(source),baseline=g.tree(anchor),sources=new Map();
 for(const [matrix,pin,count,header] of specs){
  const entry=current.get(matrix);
  if(!regular(entry)||entry.sha!==pin){bad("MATRIX_PIN",matrix,0,matrix);continue}
  const raw=g.blob(pin),lines=raw.replace(/\r\n/g,"\n").replace(/\n$/,"").split("\n");
  if(lines.shift()!==header)bad("HEADER",matrix,1,matrix);
  if(lines.length!==count)bad("ROW_COUNT",matrix,0,matrix);
  const seen=new Set(),byPath=new Map(),foundGates=new Set(),round=header.endsWith(",proof");
  for(const [i,line] of lines.entries()){
   report.rows++;const n=i+2;
   const m=line.match(/^"((?:[^"]|"")*)","((?:[^"]|"")*)","((?:[^"]|"")*)","((?:[^"]|"")*)","((?:[^"]|"")*)","((?:[^"]|"")*)"(?:,"((?:[^"]|"")*)")?$/);
   if(!m||(round!== (m[7]!==undefined))){bad("ROW_FORMAT",matrix,n,"");continue}
   const [label,origSource,path,original,old,classification,proof]=m.slice(1).map(v=>v?.replace(/""/g,'"'));
   const key=canonical([label,origSource,path]);
   if(seen.has(key))bad("DUPLICATE_ROW",matrix,n,path);seen.add(key);
   if(path.startsWith("gate://")){
    report.gateRows++;const expected=path===gates[0]?"PRODUCTION_NO_GO":path===gates[1]?"PHYSICAL_CUTOVER_NO_GO":null;
    if(!round||!expected||foundGates.has(path)||label!=="RELEASE_GATE"||origSource!=="N/A"||original!=="N/A"||old!=="N/A"||classification!=="MISSING"||proof!==expected)bad("GATE",matrix,n,path);
    foundGates.add(path);continue;
   }
   if(!safe(path)||!label||!sha(origSource)||!sha(old)||!(sha(original)||(round&&original==="EVOLVED"&&classification==="EVOLVED"))){bad("IDENTITY",matrix,n,path);continue}
   if(!["EXACT_SOURCE_BLOB","EVOLVED","REFRESHED_1077_REVIEW_REQUIRED","EXACT_LATEST_SECURITY_BLOB",...(round?["UNIQUE"]:[])].includes(classification)||(round&&!proof))bad("CLASSIFICATION",matrix,n,path);
   if(classification==="EXACT_SOURCE_BLOB"&&original!==old)bad("FALSE_EXACT",matrix,n,path);
   if(byPath.has(path)&&byPath.get(path)!==old)bad("CONFLICT",matrix,n,path);byPath.set(path,old);
   if(!sources.has(origSource))try{sources.set(origSource,g.tree(origSource))}catch{sources.set(origSource,new Map())}
   const origin=sources.get(origSource).get(path);
   if(sha(original)){if(!regular(origin)||origin.sha!==original)bad("ORIGINAL_BLOB",matrix,n,path);else report.originalVerified++}
   else{report.sentinels++;if(!regular(origin))bad("SENTINEL_SOURCE_PATH",matrix,n,path)}
   const h=baseline.get(path);
   if(!regular(h)||h.sha!==old)bad("HISTORICAL_BLOB",matrix,n,path);
   const now=current.get(path);
   if(!regular(now))bad("CURRENT_OBJECT",matrix,n,path);
   if(regular(now)&&now.sha===old&&now.mode===h?.mode)report.matched++;
   else report.drifts.push({matrix,line:n,path,originalSource:origSource,originalBlob:original,historicalBlob:old,currentBlob:now?.sha??null,classification});
  }
  if(round&&(foundGates.size!==2||!foundGates.has(gates[0])||!foundGates.has(gates[1])))bad("MISSING_GATE",matrix,0,"");
  if(!round&&count===243&&byPath.size!==239)bad("PATH_COUNT",matrix,0,"");
 }
 return report;
}
function verify(report,receipt,rawDigest,trustedDigest,g,ownerMap=owners,anchor=historical){
 const errors=[...report.errors],bad=(code,path="")=>errors.push({code,path});
 const result={...report,errors,acceptedRows:0,productionAuthorized:false,coreEnabled:false,physicalEGRESS:"NOT_RUN",verdict:"BLOCKED"};
 if(!receipt){if(!report.drifts.length&&!errors.length)result.verdict="NO_DRIFT_OBSERVED";else bad("EVIDENCE_REQUIRED");return result}
 if(!sha256(trustedDigest)||rawDigest!==trustedDigest)bad("UNTRUSTED_EVIDENCE");
 if(!requireKeys(receipt,["schema","candidateSource","candidateTree","historicalSource","acceptanceScope","unresolvedGates","productionAuthorized","records"])) {bad("EVIDENCE_FORMAT");return result}
 if(receipt.schema!==schema)bad("SCHEMA");
 if(receipt.candidateSource!==report.source||receipt.candidateTree!==report.tree||!sha(report.source)||!sha(report.tree))bad("STALE_OR_WRONG_SOURCE_TREE");
 if(receipt.historicalSource!==anchor)bad("HISTORICAL_SOURCE");
 if(receipt.acceptanceScope!=="SOURCE_PROVENANCE_ONLY"||receipt.productionAuthorized!==false)bad("AUTHORIZATION");
 if(canonical(receipt.unresolvedGates)!==canonical(gates))bad("UNRESOLVED_GATES");
 if(!Array.isArray(receipt.records)){bad("RECORDS");return result}
 const expected=new Map();
 for(const row of report.drifts){if(!expected.has(row.path))expected.set(row.path,[]);expected.get(row.path).push(row)}
 const seen=new Set();
 for(const rec of receipt.records){
  if(!requireKeys(rec,["path","rows","owner","semanticReview","scope","chain","testEvidence"])) {bad("RECORD_FORMAT");continue}
  const p=rec.path,rows=expected.get(p);
  if(!safe(p)||!rows){bad("UNEXPECTED_PATH",p);continue}
  if(seen.has(p)){bad("DUPLICATE_EVIDENCE",p);continue}seen.add(p);
  const before=errors.length;
  if(canonical(rec.rows)!==canonical(rows))bad("ROW_CORRESPONDENCE",p);
  if(rec.owner!==ownerMap[p]||!ownerMap[p])bad("OWNER",p);
  if(rec.semanticReview!=="ACCEPTED"||rec.scope!=="SOURCE_PROVENANCE_ONLY")bad("SEMANTIC_SCOPE",p);
  if(!rows.every(r=>sha(r.originalBlob)&&sha(r.historicalBlob)&&sha(r.currentBlob)))bad("ROW_BLOB_FORMAT",p);
  try{
   const chain=g.chain(anchor,report.source,p);
   if(!Array.isArray(rec.chain)||!chain.length||canonical(chain)!==canonical(rec.chain)||chain[0].before!==rows[0].historicalBlob||chain.at(-1).after!==rows[0].currentBlob)bad("CHAIN",p);
  }catch{bad("CHAIN_UNVERIFIED",p)}
  if(!Array.isArray(rec.testEvidence)||!rec.testEvidence.length)bad("TEST_EVIDENCE_MISSING",p);
  else{
   const ids=new Set();
   for(const e of rec.testEvidence){
    if(!requireKeys(e,["source","tree","path","sha256","owner","format"])){bad("TEST_FORMAT",p);continue}
    const id=canonical([e.source,e.path]);
    if(ids.has(id))bad("DUPLICATE_TEST",p);ids.add(id);
    if(!sha(e.source)||!sha(e.tree)||!safe(e.path)||!sha256(e.sha256)||e.owner!==rec.owner||e.format!=="nexowire.ai06.owner-review.v1"){bad("TEST_IDENTITY",p);continue}
    try{
     const obj=g.tree(e.source).get(e.path);
     if(!regular(obj)||g.treeId(e.source)!==e.tree)throw Error("object/tree");
     const bytes=g.blob(obj.sha);
     if(g.digest(bytes)!==e.sha256)throw Error("digest");
     const t=JSON.parse(bytes);
     if(!requireKeys(t,["schema","candidateSource","candidateTree","path","owner","result","scope","productionAuthorized","unresolvedGates","invariants","testResults"])||t.schema!==e.format||t.candidateSource!==report.source||t.candidateTree!==report.tree||t.path!==p||t.owner!==rec.owner||t.result!=="PASS"||t.scope!=="SOURCE_PROVENANCE_ONLY"||t.productionAuthorized!==false||canonical(t.unresolvedGates)!==canonical(gates)||!Array.isArray(t.invariants)||!t.invariants.length||!t.invariants.every(x=>typeof x==="string"&&x.trim())||!Array.isArray(t.testResults)||!t.testResults.length||!t.testResults.every(x=>requireKeys(x,["name","status"])&&typeof x.name==="string"&&x.name.trim()&&x.status==="PASS")||new Set(t.testResults.map(x=>x.name)).size!==t.testResults.length)throw Error("scope");
    }catch{bad("TEST_EVIDENCE_UNVERIFIED",p)}
   }
  }
  if(errors.length===before)result.acceptedRows+=rows.length;
 }
 for(const p of expected.keys())if(!seen.has(p))bad("MISSING_EVOLUTION",p);
 if(!errors.length&&result.acceptedRows===report.drifts.length)result.verdict="SOURCE_PROVENANCE_ACCEPTED";
 return result;
}
function makeGit(repo) {
 const cache=new Map();
 const run=(...args)=>execFileSync('git',['--no-replace-objects','-C',repo,...args],{maxBuffer:128*1024*1024,env:{...process.env,GIT_NO_REPLACE_OBJECTS:'1',GIT_NO_LAZY_FETCH:'1'}});
 const commit=(s)=>{if(!sha(s)||run('cat-file','-t',s).toString().trim()!=='commit')throw Error('full commit required');return s};
 const treeId=(s)=>run('rev-parse',commit(s)+'^{tree}').toString().trim();
 const tree=(s)=>{commit(s);if(cache.has(s))return cache.get(s);const m=new Map();for(const line of run('ls-tree','-r','-z',s).toString('utf8').split('\0').filter(Boolean)){const i=line.indexOf('\t');const [mode,type,sha]=line.slice(0,i).split(' ');const p=line.slice(i+1);if(m.has(p))throw Error('duplicate tree path');m.set(p,{mode,type,sha});}cache.set(s,m);return m};
 const blob=(s)=>{if(!sha(s)||run('cat-file','-t',s).toString().trim()!=='blob')throw Error('blob required');return new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(run('cat-file','blob',s))};
 const chain=(anchor,head,p)=>{
  if(!safe(p))throw Error('unsafe path');commit(anchor);commit(head);
  if(run('rev-parse','--is-shallow-repository').toString().trim()!=='false')throw Error('full history required');
  const commits=run('rev-list','--first-parent',head).toString().trim().split('\n');
  const index=commits.indexOf(anchor);if(index<0)throw Error('historical anchor not on first-parent chain');
  let parent=anchor,old=tree(anchor).get(p);if(!regular(old))throw Error('historical object');
  const changes=[];
  for(const c of commits.slice(0,index).reverse()){
   if(run('rev-parse',c+'^1').toString().trim()!==parent)throw Error('parent');
   const now=tree(c).get(p);if(!regular(now)||now.mode!==old.mode)throw Error('unexpected object or mode');
   if(now.sha!==old.sha)changes.push({parent,commit:c,before:old.sha,after:now.sha});
   parent=c;old=now;
  }return changes;
 };
 return {treeId,tree,blob,chain,digest:s=>createHash('sha256').update(s,'utf8').digest('hex')};
}
function main(args){
 if(args.length!==2&&args.length!==4)throw Error('usage: node scripts/ai06-provenance-v13.mjs REPO SOURCE [EVIDENCE_JSON TRUSTED_SHA256]');
 const [repo,source,file,pin]=args;const g=makeGit(repo);
 const report=scan(g,source);let receipt=null,rawDigest=null;
 if(file){const raw=readFileSync(file);rawDigest=createHash('sha256').update(raw).digest('hex');receipt=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));}
 const v=verify(report,receipt,rawDigest,pin,g);console.log(JSON.stringify(v,null,2));return v.verdict==='BLOCKED'?1:0;
}
export {scan,verify,makeGit,main,schema,gates,matrices,historical,owners};
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){try{process.exitCode=main(process.argv.slice(2))}catch(e){console.error(JSON.stringify({verdict:'BLOCKED',error:String(e),productionAuthorized:false}));process.exitCode=2}}
