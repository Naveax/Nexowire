# Read-only exact ZIP inventory review. No extraction or lifecycle effects.
param([Parameter(Mandatory=$true)][string]$Archive,[Parameter(Mandatory=$true)][string]$ArchiveSha256,
 [Parameter(Mandatory=$true)][string]$Inventory,[Parameter(Mandatory=$true)][string]$InventorySha256)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$env:PSModulePath='C:\Windows\System32\WindowsPowerShell\v1.0\Modules'
Import-Module -Name 'C:\Windows\System32\WindowsPowerShell\v1.0\Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1' -ErrorAction Stop
Microsoft.PowerShell.Utility\Add-Type -AssemblyName System.IO.Compression
Microsoft.PowerShell.Utility\Add-Type -AssemblyName System.IO.Compression.FileSystem
function Deny([string]$reason='DENIED'){
 if($reason -notin @('DENIED','ALIAS','EXTRA','MISSING','DIGEST','TYPE','SIZE_LIMIT')){$reason='DENIED'}
 throw ('NATIVE_INSTALLER_ARCHIVE_CONTENT_'+$reason)
}
function SafePath([string]$name){
 if(!$name -or $name.Length -gt 1024 -or $name -match '[^\x20-\x7e]|[\\:*?"<>|]' -or !$name.StartsWith('Nexowire/',[StringComparison]::Ordinal)){Deny 'ALIAS'}
 foreach($part in $name.Split('/')){
  if(!$part -or $part -eq '.' -or $part -eq '..' -or $part.EndsWith('.') -or $part.EndsWith(' ') -or $part -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)'){Deny}
 }
}
function OpenRead([string]$p){
 if($p -notmatch '^[A-Za-z]:\\' -or [IO.Path]::GetFullPath($p) -cne $p){Deny}
 $cursor=$p
 while($cursor){if([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint){Deny};$parent=[IO.Path]::GetDirectoryName($cursor);if(!$parent -or $parent -eq $cursor){break};$cursor=$parent}
 return [IO.File]::Open($p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
}
function HashStream($stream){
 $h=[Security.Cryptography.SHA256]::Create()
 try{return [BitConverter]::ToString($h.ComputeHash($stream)).Replace('-','').ToLowerInvariant()}finally{$h.Dispose()}
}
$zipStream=$null;$invStream=$null;$zip=$null
try{
 if($ArchiveSha256 -cnotmatch '^[a-f0-9]{64}$' -or $InventorySha256 -cnotmatch '^[a-f0-9]{64}$'){Deny}
 $invStream=OpenRead $Inventory
 if($invStream.Length -lt 1 -or $invStream.Length -gt 8388608){Deny}
 if((HashStream $invStream) -cne $InventorySha256){Deny}
 $invStream.Position=0
 $reader=[IO.StreamReader]::new($invStream,[Text.UTF8Encoding]::new($false,$true),$false,4096,$true)
 try{$inv=$reader.ReadToEnd()|Microsoft.PowerShell.Utility\ConvertFrom-Json}finally{$reader.Dispose()}
 $expected=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
 $aliases=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($f in $inv.files){SafePath $f.path;if(!$aliases.Add($f.path) -or $f.sha256 -cnotmatch '^[a-f0-9]{64}$' -or $f.bytes -lt 0 -or $f.bytes -gt 128MB){Deny};$expected.Add($f.path,$f)}
 if($expected.Count -lt 1 -or $expected.Count -gt 25000){Deny}
 $zipStream=OpenRead $Archive
 if($zipStream.Length -gt 256MB){Deny 'SIZE_LIMIT'}
 if($zipStream.Length -lt 1 -or (HashStream $zipStream) -cne $ArchiveSha256){Deny}
 $zipStream.Position=0
 $zip=[IO.Compression.ZipArchive]::new($zipStream,[IO.Compression.ZipArchiveMode]::Read,$true)
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 $fileNames=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 $dirNames=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 $count=0;$files=0;$total=[long]0
 foreach($entry in $zip.Entries){
  $count++;if($count -gt 25000){Deny}
  $name=$entry.FullName;$dir=$name.EndsWith('/')
  if($dir){$name=$name.Substring(0,$name.Length-1)}
  if($name -eq 'Nexowire' -and $dir){}else{SafePath $name}
  if(!$seen.Add($name)){Deny 'ALIAS'}
  $mode=(([int]$entry.ExternalAttributes -shr 16) -band 61440)
  if(($entry.ExternalAttributes -band 1024) -or ($mode -ne 0 -and $mode -ne 32768 -and $mode -ne 16384)){Deny 'TYPE'}
  if($dir){
   if($entry.Length -ne 0 -or $mode -eq 32768 -or $fileNames.Contains($name)){Deny}
   [void]$dirNames.Add($name);continue
  }
  if($mode -eq 16384 -or $dirNames.Contains($name)){Deny 'TYPE'}
  if(!$expected.ContainsKey($name)){Deny 'EXTRA'}
  [void]$fileNames.Add($name)
  $f=$expected[$name]
  if($entry.Length -ne [long]$f.bytes -or $entry.Length -gt 128MB){Deny 'DIGEST'}
  $total+=$entry.Length;if($total -gt 1GB){Deny}
  $stream=$entry.Open();$h=[Security.Cryptography.SHA256]::Create()
  try{
   $buffer=New-Object byte[] 65536;$actual=[long]0
   while(($read=$stream.Read($buffer,0,$buffer.Length)) -gt 0){$actual+=$read;if($actual -gt $entry.Length){Deny};[void]$h.TransformBlock($buffer,0,$read,$buffer,0)}
   [void]$h.TransformFinalBlock($buffer,0,0)
   if($actual -ne $entry.Length -or ([BitConverter]::ToString($h.Hash).Replace('-','').ToLowerInvariant()) -cne $f.sha256){Deny 'DIGEST'}
  }finally{$h.Dispose();$stream.Dispose()}
  $files++
 }
 if($files -ne $expected.Count){Deny 'MISSING'}
 foreach($name in $seen){$parts=$name.Split('/');for($i=1;$i -lt $parts.Length;$i++){if($fileNames.Contains(($parts[0..($i-1)] -join '/'))){Deny}}}
 $zip.Dispose();$zip=$null
 $zipStream.Position=0;if((HashStream $zipStream) -cne $ArchiveSha256){Deny}
 $invStream.Position=0;if((HashStream $invStream) -cne $InventorySha256){Deny}
 Write-Output ('NATIVE_INSTALLER_ARCHIVE_CONTENT_MATCHED '+$files)
}finally{
 if($zip){$zip.Dispose()};if($zipStream){$zipStream.Dispose()};if($invStream){$invStream.Dispose()}
}
