# Unsigned candidate stage only; no installer, service registration, or release.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$OutputDirectory,
 [Parameter(Mandatory=$true)][string]$InstallerSourceRoot,[Parameter(Mandatory=$true)][string]$ClockSourceRoot,[switch]$CiBuildEvidence)
$ErrorActionPreference='Stop'
$repo=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$installer=(Resolve-Path $InstallerSourceRoot).Path
$clock=(Resolve-Path $ClockSourceRoot).Path
function Check-Exact([string]$root,[string]$path,[string]$sha){
 if((& git -C $root rev-parse "HEAD:$path").Trim() -cne $sha){throw "SOURCE_PIN_MISMATCH $path"}
 if((& git -C $root hash-object "--path=$path" (Join-Path $root $path)).Trim() -cne $sha){throw "WORKTREE_PIN_MISMATCH $path"}
}
Check-Exact $installer 'native/windows-native-installer.c' '198dec88934eb265f1827ae7d49c46b4e27f3e43'
Check-Exact $clock 'native/windows-recovery-precise-clock-load-custody.h' '907dd155901d9edb63891714d17d1df8a410a8ab'
$head=(& git -C $repo rev-parse HEAD).Trim()
if($head -cnotmatch '^[0-9a-f]{40}$'){throw 'SOURCE_HEAD_INVALID'}
foreach($p in @('native/windows-protected-supervisor-worker.c','native/windows-protected-supervisor-worker-launch.h','native/windows-protected-supervisor-service-custody.h','src/security/protected-supervisor-transport.py')){
 Check-Exact $repo $p ((& git -C $repo rev-parse "HEAD:$p").Trim())
}
$out=[IO.Path]::GetFullPath($OutputDirectory)
if(Test-Path -LiteralPath $out){throw 'OUTPUT_MUST_BE_NEW'}
$evidenceSession=$null
$evidenceComplete=$false
if($CiBuildEvidence){
 . (Join-Path $PSScriptRoot 'nx02-ci-build-evidence.ps1')
 $evidenceRoot=Assert-NxCiEvidenceOutput $repo 'supervisor' $out
 if($installer -ine $repo -or $clock -ine $repo){throw 'NX_CI_EVIDENCE_SOURCE_ROOT'}
}
$parent=Split-Path -Parent $out
if(-not (Test-Path -LiteralPath $parent -PathType Container)){throw 'OUTPUT_PARENT_MISSING'}
$work=Join-Path $parent ('.nx-supervisor-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try{
 $payload=Join-Path $work 'payload';New-Item -ItemType Directory -Path $payload|Out-Null
 $vswhere=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\Installer\vswhere.exe'
 $vs=(& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath|Select-Object -First 1)
 if(-not $vs){throw 'MSVC_NOT_FOUND'}
 $vc=Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
 $worker=Join-Path $payload 'windows-protected-supervisor-worker.exe'
 $bridge=Join-Path $work 'protected-loader-compile.c'
 [IO.File]::WriteAllLines($bridge,[string[]]@(
 '#define wmain nx_installer_review_entry_not_called',
 '#include "windows-native-installer.c"',
 '#undef wmain',
 '#include "windows-recovery-precise-clock-load-custody.h"',
 ('#include "'+(Join-Path $repo 'native/windows-protected-supervisor-worker-launch.h')+'"')
 ),[Text.Encoding]::ASCII)
 $batch=Join-Path $work 'build.cmd'
 $commands=@('@echo off',('call "'+$vc+'" >nul'),'if errorlevel 1 exit /b 1',
 ('cl.exe /nologo /W4 /WX /wd4505 /MT /O2 /utf-8 /GS /guard:cf /Fo:"'+(Join-Path $work 'worker.obj')+'" /Fe:"'+$worker+'" "'+(Join-Path $repo 'native/windows-protected-supervisor-worker.c')+'" bcrypt.lib advapi32.lib /link /GUARD:CF /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA'),
 'if errorlevel 1 exit /b 1',
 ('cl.exe /nologo /c /W4 /WX /wd4505 /MT /O2 /utf-8 /GS /guard:cf /I"'+(Join-Path $installer 'native')+'" /I"'+(Join-Path $clock 'native')+'" /I"'+(Join-Path $repo 'native')+'" /Fo:"'+(Join-Path $work 'protected-loader.obj')+'" "'+$bridge+'"'),
 'exit /b %errorlevel%')
 [IO.File]::WriteAllLines($batch,[string[]]$commands,[Text.Encoding]::ASCII)
 & cmd.exe /d /c $batch
 if($LASTEXITCODE -ne 0){throw 'SUPERVISOR_NATIVE_BUILD_FAILED'}
 Copy-Item -LiteralPath (Join-Path $repo 'src/security/protected-supervisor-transport.py') -Destination $payload
 Copy-Item -LiteralPath (Join-Path $repo 'native/windows-protected-supervisor-worker-launch.h') -Destination $payload
 Copy-Item -LiteralPath (Join-Path $repo 'native/windows-protected-supervisor-service-custody.h') -Destination $payload
 $files=@(Get-ChildItem -LiteralPath $payload -File | Sort-Object Name | ForEach-Object {
  [ordered]@{name=$_.Name;length=$_.Length;sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
 })
 if($files.Count -ne 4){throw 'PACKAGE_INVENTORY_MISMATCH'}
 $manifest=[ordered]@{domain='nexowire.protected-supervisor.staging.v1';sourceSha=$head;runtimeAuthorized=$false;effectAuthorized=$false;productionReady=$false;
  required=@('independent signed worker publisher enrollment','actual protected SCM identity and signed native runtime inventory custody','protected Node/Python process binding and independently verified manifest signature/anchor','signed complete Python and dependency inventory','independent effect issuer and durable consumption');files=$files}
 [IO.File]::WriteAllText((Join-Path $payload 'supervisor-staging-manifest.json'),($manifest|ConvertTo-Json -Depth 8 -Compress),[Text.UTF8Encoding]::new($false))
 Move-Item -LiteralPath $payload -Destination $out
 foreach($f in $files){if((Get-FileHash -LiteralPath (Join-Path $out $f.name) -Algorithm SHA256).Hash.ToLowerInvariant() -cne $f.sha256){throw 'PACKAGE_COPY_MISMATCH'}}
 Write-Host "NX_SUPERVISOR_PACKAGE_STAGE_PASS $head"
 foreach($f in $files){Write-Host "NX_SUPERVISOR_PACKAGE_FILE $($f.name) $($f.length) $($f.sha256)"}
 if($CiBuildEvidence){
  $evidenceSession=New-NxCiEvidenceSession $evidenceRoot 'supervisor'
  foreach($name in @('worker.obj','protected-loader.obj','build.cmd')){
   Copy-NxCiEvidenceFile $evidenceSession (Join-Path $work $name) ('supervisor-'+$name)
  }
  $evidenceComplete=$true
 }
}finally{
 try{Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction Stop}
 catch{
  if($CiBuildEvidence){Remove-NxCiEvidenceSession $evidenceSession}
  throw
 }
 if($CiBuildEvidence -and $null -ne $evidenceSession){
  try{
   # Only a complete copy set may publish; failure stays unpublished and is removed.
   if($evidenceComplete){Publish-NxCiEvidence $evidenceSession}
  }finally{Remove-NxCiEvidenceSession $evidenceSession}
 }
}
