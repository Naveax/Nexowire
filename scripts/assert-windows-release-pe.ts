// Static AMD64 PE32+ acceptance only. Never authorizes a publisher or execution.
export function assertWindowsReleasePe(b:Buffer,kind:'exe'|'dll'='exe'):void {
  const need=(ok:unknown,why:string):void=>{if(!ok)throw Error('WINDOWS_RELEASE_PE_DENIED: '+why);};
  const bounds=(o:number,n:number)=>need(Number.isSafeInteger(o)&&Number.isSafeInteger(n)&&o>=0&&n>0&&o<=b.length-n,'file bounds');
  const u16=(o:number)=>{bounds(o,2);return b.readUInt16LE(o);};
  const u32=(o:number)=>{bounds(o,4);return b.readUInt32LE(o);};
  const u64=(o:number)=>{bounds(o,8);return b.readBigUInt64LE(o);};
  need(u16(0)===0x5a4d,'DOS');
  const p=u32(60),o=p+24;
  need(p>=64&&u32(p)===0x4550&&u16(p+4)===0x8664&&u16(o)===0x20b,'AMD64 PE32+');
  const count=u16(p+6),opt=u16(p+20),coff=u16(p+22);
  need((kind==='exe'||kind==='dll')&&count>0&&count<=96&&opt>=240&&(coff&0x2002)===(kind==='dll'?0x2002:2)&&(coff&1)===0,'executable/relocations');
  bounds(o,opt+40*count);
  const base=u64(o+24),size=u32(o+56),headers=u32(o+60),chars=u16(o+70);
  need(base>0n&&size>0&&headers>=o+opt+40*count&&headers<=b.length&&headers<=size,'image bounds');
  need((chars&0x4160)===0x4160,'GUARD_CF ASLR NX HIGHENTROPYVA');
  need(u32(o+108)>=16,'data directories');
  const sections=Array.from({length:count},(_,i)=>{
    const q=o+opt+40*i;
    const va=u32(q+12),vs=u32(q+8),rs=u32(q+16),raw=u32(q+20),flags=u32(q+36);
    need(va>=headers&&Math.max(vs,rs)>0&&va+Math.max(vs,rs)<=size,'section virtual bounds');
    if(rs){need(raw>=headers,'section raw header overlap');bounds(raw,rs);}
    return {va,vs,rs,raw,flags};
  });
  for(let i=0;i<sections.length;i++)for(let j=i+1;j<sections.length;j++){
    const a=sections[i]!,c=sections[j]!;
    need(a.va+Math.max(a.vs,a.rs)<=c.va||c.va+Math.max(c.vs,c.rs)<=a.va,'overlapping section RVA');
    if(a.rs&&c.rs)need(a.raw+a.rs<=c.raw||c.raw+c.rs<=a.raw,'overlapping section raw data');
  }
  function offset(r:number,n:number,exec=false):number{
    need(Number.isSafeInteger(r)&&Number.isSafeInteger(n)&&r>=0&&n>0&&r+n<=size,'RVA image bounds');
    const hits=sections.filter(s=>r>=s.va&&r+n<=s.va+Math.min(s.vs,s.rs));
    need(hits.length===1,'file-backed RVA');
    const s=hits[0]!;
    if(exec)need((s.flags&0x20000000)!==0,'non-executable GFID');
    const at=s.raw+r-s.va;bounds(at,n);return at;
  }
  const rva=(v:bigint):number=>{need(v>=base&&v-base<BigInt(size),'VA outside image');return Number(v-base);};
  const lc=u32(o+192),ls=u32(o+196);
  need(ls>=148,'load config absent/truncated');
  const q=offset(lc,ls);
  need(u32(q)>=148&&u32(q)<=ls,'load config declared size');
  const flags=u32(q+144),table=u64(q+128),entries=u64(q+136),stride=4+(flags>>>28);
  need((flags&0x500)===0x500,'CF_INSTRUMENTED/GFID table presence');
  need(entries>0n&&entries<=100000n,'GFID count');
  for(const field of [88,112,120])offset(rva(u64(q+field)),8);
  const tr=offset(rva(table),Number(entries)*stride);
  let previous=-1;
  for(let i=0;i<Number(entries);i++){
    const id=u32(tr+i*stride);
    need(id>previous,'GFID sorted unique');
    offset(id,1,true);previous=id;
  }
  offset(u32(o+152),u32(o+156)); // file-backed relocation directory
}
