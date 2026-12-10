import {createHash} from 'node:crypto';
import {assertReleaseReviewPaths} from './release-review-isolation.js';

const job='Nexowire/app/dist/native/windows-job-owner.exe';
const manifest='Nexowire/app/dist/native/windows-job-owner.sha256';
const hex=/^[a-f0-9]{64}$/;
type Row={name:string;length:number;sha256?:string|null};
type Receipt={archiveSha256:string;entries:Row[]};

/** Verify actual ZIP directory inventory and the two streamed member hashes.
 * A ZIP receipt is generated locally by the held-file reader below, never
 * accepted from an external publisher as authorization. */
export function assertWindowsReleaseArchiveReceipt(value:unknown,expectedJobDigest:string):string {
  const deny=(reason:string):never=>{throw Error('WINDOWS_RELEASE_ARCHIVE_DENIED: '+reason);};
  if(!hex.test(expectedJobDigest)||!value||typeof value!=='object')return deny('receipt');
  const r=value as Receipt;
  if(typeof r.archiveSha256!=='string'||!hex.test(r.archiveSha256)||!Array.isArray(r.entries)||r.entries.length===0||r.entries.length>100000)return deny('inventory');
  const seen=new Map<string,boolean>();
  let jobs=0,manifests=0;
  const manifestDigest=createHash('sha256').update(expectedJobDigest+'\n','utf8').digest('hex');
  for(const entry of r.entries){
    if(!entry||typeof entry.name!=='string'||!Number.isSafeInteger(entry.length)||entry.length<0)return deny('entry');
    const normalized=entry.name.replace(/\\/g,'/');
    const dir=normalized.endsWith('/');
    const name=dir?normalized.slice(0,-1):normalized;
    const parts=name.split('/');
    if(parts[0]!=='Nexowire'||(!dir&&parts.length<2)||parts.some(p=>!p||p==='.'||p==='..'||/[<>:"|?*\x00-\x1f]/.test(p)||/[. ]$/.test(p)||/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(p)))return deny('unsafe member path');
    if(dir&&entry.length!==0)return deny('directory data');
    assertReleaseReviewPaths([name]);
    const key=name.toLowerCase();
    if(seen.has(key))return deny('duplicate member');
    seen.set(key,dir);
    if(key===job.toLowerCase()){
      if(dir||name!==job||entry.length<=0||entry.sha256!==expectedJobDigest)return deny('Job member correspondence');
      jobs++;
    }
    if(key===manifest.toLowerCase()){
      if(dir||name!==manifest||entry.length!==65||entry.sha256!==manifestDigest)return deny('Job manifest correspondence');
      manifests++;
    }
  }
  for(const key of seen.keys()){
    const parts=key.split('/');
    for(let i=1;i<parts.length;i++)if(seen.get(parts.slice(0,i).join('/'))===false)return deny('file ancestor');
  }
  if(jobs!==1||manifests!==1)return deny('required members');
  return r.archiveSha256;
}

/** Windows PowerShell 5.1: inspect without extracting or executing members.
 * FileShare.Read excludes writers and deletion while hashing and reading
 * the SAME archive stream. Output is a local, bounded inventory receipt. */
export function windowsReleaseArchiveReadbackPowerShell(archive:string):string{
  const literal="'"+archive.replaceAll("'","''")+"'";
  return [
    "$ErrorActionPreference='Stop'",
    "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)",
    "Add-Type -AssemblyName System.IO.Compression",
    "Add-Type -AssemblyName System.IO.Compression.FileSystem",
    "$f=[IO.File]::Open("+literal+",[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)",
    "$h=[Security.Cryptography.SHA256]::Create()",
    "try {",
    "  $digest=[BitConverter]::ToString($h.ComputeHash($f)).Replace('-','').ToLowerInvariant()",
    "  $f.Position=0",
    "  $z=[IO.Compression.ZipArchive]::new($f,[IO.Compression.ZipArchiveMode]::Read,$true)",
    "  try {",
    "    if($z.Entries.Count -le 0 -or $z.Entries.Count -gt 100000){throw 'WINDOWS_RELEASE_ARCHIVE_COUNT'}",
    "    $rows=@(foreach($e in $z.Entries){",
    "      $name=$e.FullName.Replace('\\','/')",
    "      $memberHash=$null",
    "      if($name -ieq '"+job+"' -or $name -ieq '"+manifest+"'){",
    "        $stream=$e.Open(); try {$memberHash=[BitConverter]::ToString($h.ComputeHash($stream)).Replace('-','').ToLowerInvariant()} finally {$stream.Dispose()}",
    "      }",
    "      [pscustomobject]@{name=$e.FullName;length=$e.Length;sha256=$memberHash}",
    "    })",
    "    [pscustomobject]@{archiveSha256=$digest;entries=$rows}|ConvertTo-Json -Depth 4 -Compress",
    "  } finally {$z.Dispose()}",
    "} finally {$h.Dispose();$f.Dispose()}",
  ].join('\n');
}
