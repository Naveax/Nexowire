import test from 'node:test';
import assert from 'node:assert/strict';
import {verify,schema,gates} from '../../scripts/ai06-provenance-v13.mjs';
function runTests(){
 const s="1".repeat(40),t="2".repeat(40),h="3".repeat(40),o="4".repeat(40),a="5".repeat(40),b="6".repeat(40),c="7".repeat(40),proof="8".repeat(40),pt="9".repeat(40),pb="a".repeat(40),d="b".repeat(64);
 const row={matrix:"m",line:2,path:"a.txt",originalSource:o,originalBlob:a,historicalBlob:a,currentBlob:c,classification:"EXACT_SOURCE_BLOB"};
 const chain=[{parent:h,commit:b,before:a,after:b},{parent:b,commit:s,before:b,after:c}];
 const report={source:s,tree:t,rows:1,matched:0,originalVerified:1,sentinels:0,gateRows:2,drifts:[row],errors:[]};
 const evidence={schema:"nexowire.ai06.owner-review.v1",candidateSource:s,candidateTree:t,path:"a.txt",owner:"AI01",result:"PASS",scope:"SOURCE_PROVENANCE_ONLY",productionAuthorized:false,unresolvedGates:gates.slice(),invariants:["custody"],testResults:[{name:"case",status:"PASS"}]};
 const receipt={schema,candidateSource:s,candidateTree:t,historicalSource:h,acceptanceScope:"SOURCE_PROVENANCE_ONLY",unresolvedGates:gates.slice(),productionAuthorized:false,records:[{path:"a.txt",rows:[row],owner:"AI01",semanticReview:"ACCEPTED",scope:"SOURCE_PROVENANCE_ONLY",chain,testEvidence:[{source:proof,tree:pt,path:"review.json",sha256:d,owner:"AI01",format:evidence.schema}]}]};
 const cases=[
 ["exact valid",()=>{},true],
 ["original substitution",x=>x.r.records[0].rows[0].originalBlob=b],
 ["historical substitution",x=>x.r.records[0].rows[0].historicalBlob=b],
 ["current substitution",x=>x.r.records[0].rows[0].currentBlob=b],
 ["missing evolution commit",x=>x.r.records[0].chain.pop()],
 ["wrong parent",x=>x.r.records[0].chain[0].parent=o],
 ["wrong path",x=>x.r.records[0].path="b.txt"],
 ["duplicate evidence",x=>x.r.records.push(x.r.records[0])],
 ["conflicting evidence",x=>x.r.records.push({...x.r.records[0],owner:"AI03"})],
 ["missing historical CSV row",x=>x.p.errors.push({code:"ROW_COUNT"})],
 ["fake historical CSV row",x=>x.p.errors.push({code:"MATRIX_PIN"})],
 ["schema version",x=>x.r.schema="v99"],
 ["unsupported classification",x=>x.r.records[0].rows[0].classification="PASS"],
 ["hash mismatch",x=>x.raw="c".repeat(64)],
 ["source/tree mismatch",x=>x.r.records[0].testEvidence[0].tree=t],
 ["historical PASS replay",x=>x.e.candidateSource=h],
 ["unresolved gate as PASS",x=>x.r.unresolvedGates[0]="PASS"],
 ["path traversal",x=>x.r.records[0].path="../a.txt"],
 ["symlink object",x=>x.mode="120000"],
 ["stale candidate replay",x=>x.r.candidateSource=h],
 ["wrong owner",x=>x.r.records[0].owner="AI02"],
 ["multi-step chain break",x=>x.r.records[0].chain[1].before=a],
 ["production fabrication",x=>x.r.productionAuthorized=true],
 ["missing physical gate",x=>x.r.unresolvedGates.pop()],
 ["unknown proof format",x=>x.r.records[0].testEvidence[0].format="unknown"],
 ["missing evidence",x=>x.r.records=[]],
 ["test digest mismatch",x=>x.digest="c".repeat(64)],
 ["proof result failure",x=>x.e.testResults[0].status="FAIL"],
 ["duplicate test proof",x=>x.r.records[0].testEvidence.push(x.r.records[0].testEvidence[0])],
 ["untrusted external digest",x=>x.trusted="c".repeat(64)]
 ];
 const out=[];
 for(const [name,mutate,pass=false] of cases){
  const x={r:JSON.parse(JSON.stringify(receipt)),p:JSON.parse(JSON.stringify(report)),e:JSON.parse(JSON.stringify(evidence)),raw:d,trusted:d,digest:d,mode:"100644"};
  mutate(x);
  const g={chain:()=>chain,tree:()=>new Map([["review.json",{sha:pb,type:"blob",mode:x.mode}]]),treeId:()=>pt,blob:()=>JSON.stringify(x.e),digest:()=>x.digest};
  const v=verify(x.p,x.r,x.raw,x.trusted,g,{"a.txt":"AI01"},h);
  const ok=(v.verdict==="SOURCE_PROVENANCE_ACCEPTED")===pass&&!v.productionAuthorized&&!v.coreEnabled;
  out.push({name,ok,errors:v.errors.map(e=>e.code)});
 }
 return out;
}
for(const item of runTests())test(item.name,()=>assert.equal(item.ok,true,JSON.stringify(item.errors)));
