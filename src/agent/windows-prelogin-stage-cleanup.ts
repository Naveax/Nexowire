import {createHash} from 'node:crypto';
import {lstatSync,readFileSync,readdirSync,realpathSync,rmdirSync,unlinkSync} from 'node:fs';
import path from 'node:path';

const children=new Set(['launch.ps1','agent.json','agent-token.machine.dpapi.json','installation.json','state']);
type Identity=Readonly<{identity:string;sha256:string|null;directory:boolean}>;
const deny=():never=>{throw Error('PRELOGIN_AGENT_STAGING_NEEDS_MANUAL_RECOVERY');};

/** Local failed-stage cleanup only. No task deletion, provider grant or
 * terminal proof. The caller must hold the original creation inventory and
 * use the existing protected ACL and Scheduler visibility checks. */
export function capturePreloginStageObject(file:string,directory:boolean):Identity{
  const inspect=()=>{
    const s=lstatSync(file,{bigint:true});
    if(s.isSymbolicLink()||s.ino===0n||(directory?!s.isDirectory():!s.isFile()||s.nlink!==1n||s.size>1048576n))return deny();
    const canonical=realpathSync.native(file);
    if(process.platform==='win32'?path.resolve(canonical).toLowerCase()!==path.resolve(file).toLowerCase():canonical!==path.resolve(file))return deny();
    return {identity:[s.dev,s.ino,s.birthtimeNs].join(':'),stamp:[s.size,s.mtimeNs,s.ctimeNs].join(':')};
  };
  const a=inspect();
  const sha256=directory?null:createHash('sha256').update(readFileSync(file)).digest('hex');
  const b=inspect();
  if(a.identity!==b.identity||(!directory&&a.stamp!==b.stamp))return deny();
  return Object.freeze({identity:a.identity,sha256,directory});
}

export function removeFailedPreloginStage(root:string,original:Identity,recorded:ReadonlyMap<string,Identity>,
  assertTaskAbsent:()=>void,assertPrivateAcl:(file:string)=>void):void{
  const remaining=new Map(recorded);
  const match=(file:string,want:Identity)=>{
    assertPrivateAcl(file);
    const current=capturePreloginStageObject(file,want.directory);
    if(current.identity!==want.identity||current.sha256!==want.sha256)return deny();
  };
  const readback=()=>{
    assertTaskAbsent();
    assertPrivateAcl(path.dirname(root));
    match(root,original);
    const entries=readdirSync(root,{withFileTypes:true});
    if(entries.length!==remaining.size)return deny();
    for(const entry of entries){
      const want=remaining.get(entry.name);
      if(!children.has(entry.name)||!want||want.directory!==(entry.name==='state')||
         entry.isSymbolicLink()||(want.directory?!entry.isDirectory():!entry.isFile()))return deny();
      const file=path.join(root,entry.name);
      match(file,want);
      if(want.directory&&readdirSync(file).length!==0)return deny();
    }
  };
  if(!original.directory)return deny();
  // Validate the entire inventory before the first deletion. Unknown partial
  // writes, foreign files, hardlinks, nonempty state and ambiguous visibility
  // stay quarantined; do not manufacture a cleanup grant from a pathname.
  readback();
  for(const [name,want] of [...remaining]){
    readback();
    const file=path.join(root,name);
    match(file,want);
    assertTaskAbsent();
    // No recursive deletion: directory contents must remain empty.
    if(want.directory)rmdirSync(file);else unlinkSync(file);
    remaining.delete(name);
  }
  readback();
  rmdirSync(root);
  assertTaskAbsent();
}
