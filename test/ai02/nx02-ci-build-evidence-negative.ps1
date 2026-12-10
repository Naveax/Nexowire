# Source-only preparation. Run only on an authorized disposable Windows test host.
# No compiler or native product binary is invoked by these tests.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$repo=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
. (Join-Path $repo 'scripts/nx02-ci-build-evidence.ps1')
$job=Join-Path $repo 'scripts/build-windows-job-owner.ps1'
$supervisor=Join-Path $repo 'scripts/build-windows-protected-supervisor.ps1'
function Denied([string]$Name,[scriptblock]$Action,[string]$Pattern){
  $caught=$null
  try{& $Action}catch{$caught=$_}
  if($null -eq $caught -or $caught.ToString() -notmatch $Pattern){throw "EXPECTED_DENIAL $Name $caught"}
  Write-Output "PASS $Name"
}
foreach($script in @($job,$supervisor,(Join-Path $repo 'scripts/nx02-ci-build-evidence.ps1'))){
  $tokens=$null;$errors=$null
  [void][Management.Automation.Language.Parser]::ParseFile($script,[ref]$tokens,[ref]$errors)
  if($errors.Count){throw "PARSE_ERROR $script $errors"}
}
$keys=@('GITHUB_ACTIONS','RUNNER_OS','RUNNER_ENVIRONMENT','GITHUB_WORKSPACE','RUNNER_TEMP','CL','_CL_','LINK','_LINK_')
$old=@{};foreach($key in $keys){$old[$key]=[Environment]::GetEnvironmentVariable($key)}
$base=Join-Path ([IO.Path]::GetTempPath()) ('nx02-evidence-tests-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base | Out-Null
try{
  foreach($key in @('CL','_CL_','LINK','_LINK_')){[Environment]::SetEnvironmentVariable($key,$null)}
  $env:GITHUB_ACTIONS='false';$env:RUNNER_OS='Windows';$env:RUNNER_ENVIRONMENT='github-hosted';$env:GITHUB_WORKSPACE=$repo;$env:RUNNER_TEMP=$base
  Denied 'non-hosted' {Get-NxCiBuildRoot $repo} 'HOSTED_ONLY'
  Denied 'evidence requires explicit MSVC' {& $job -OutputPath (Join-Path $base 'missing.exe') -CiBuildEvidence} 'MSVC_REQUIRED'
  Denied 'removed arbitrary export' {& $job -BuildEvidenceDirectory $base} 'parameter'
  $env:CL='/guard:cf-'
  Denied 'ambient compiler override' {& $job -MsvcOnly} 'MSVC_OPTION_OVERRIDE'
  Remove-Item Env:CL
  # Simulated absent MSVC with Zig discoverable: no command invocation is permitted.
  & {
    $script:zigProbeCount=0
    function Get-Command {param($Name,$ErrorAction);$script:zigProbeCount++;throw 'ZIG_PROBED'}
    function Test-Path {param($Path);if($Path -like '*vswhere.exe'){return $false};throw 'UNEXPECTED_PATH_PROBE'}
    Denied 'MSVC missing never fallback' {& $job -MsvcOnly} 'MSVC_ONLY_TOOLCHAIN_MISSING'
    if($script:zigProbeCount){throw 'ZIG_PROBED'}
  }
  $env:GITHUB_ACTIONS='true'
  $env:RUNNER_ENVIRONMENT='self-hosted'
  Denied 'self-hosted denied' {Get-NxCiBuildRoot $repo} 'HOSTED_ONLY'
  $env:RUNNER_ENVIRONMENT='github-hosted'
  $env:RUNNER_TEMP=$repo
  Denied 'workspace root denied' {Get-NxCiBuildRoot $repo} 'WORKSPACE_OVERLAP'
  $env:RUNNER_TEMP=(Join-Path $repo 'dist/src')
  Denied 'distribution path denied' {Get-NxCiBuildRoot $repo} 'WORKSPACE_OVERLAP'
  $env:RUNNER_TEMP='\\server\share'
  Denied 'UNC denied' {Get-NxCiBuildRoot $repo} 'UNSAFE_PATH'
  $env:RUNNER_TEMP=$base
  Denied 'volume root denied' {Get-NxCiLocalPath 'C:\'} 'VOLUME_ROOT'
  Denied 'ADS denied' {Get-NxCiLocalPath 'C:\x:stream'} 'UNSAFE_PATH'
  Denied 'relative traversal denied' {Get-NxCiLocalPath 'C:\x\..\y'} 'UNSAFE_PATH'
  $target=Join-Path $base 'target';$junction=Join-Path $base 'junction'
  New-Item -ItemType Directory -Path $target | Out-Null
  $child=Join-Path $target 'plain-child'
  New-Item -ItemType Directory -Path $child | Out-Null
  Assert-NxCiPlainDirectory $child
  Write-Output 'PASS plain directory and raw DirectoryInfo parent chain'
  $ordinaryFile=Join-Path $child 'plain-file.txt'
  [IO.File]::WriteAllText($ordinaryFile,'synthetic')
  Denied 'ordinary file denied as directory' {Assert-NxCiPlainDirectory $ordinaryFile} 'REPARSE_OR_DIRECTORY'
  New-Item -ItemType Junction -Path $junction -Target $target | Out-Null
  try{
    Denied 'reparse ancestor denied' {Assert-NxCiPlainDirectory $junction} 'REPARSE_OR_DIRECTORY'
    Denied 'plain child through reparse ancestor denied' {Assert-NxCiPlainDirectory (Join-Path $junction 'plain-child')} 'REPARSE_OR_DIRECTORY'
  }
  finally{[IO.Directory]::Delete($junction,$false)}
  $root=Initialize-NxCiBuildRoot $repo
  Denied 'root reuse denied' {Initialize-NxCiBuildRoot $repo} 'ROOT_EXISTS'
  Denied 'nonfixed output denied' {Assert-NxCiEvidenceOutput $repo 'job-owner' (Join-Path $base 'bad.exe')} 'EVIDENCE_OUTPUT'
  $source=Join-Path $root 'synthetic.txt';[IO.File]::WriteAllText($source,'synthetic evidence')
  $s=New-NxCiEvidenceSession $root 'job-owner'
  try{
    Denied 'unknown evidence name' {Copy-NxCiEvidenceFile $s $source '../escape.obj'} 'EVIDENCE_NAME'
    Copy-NxCiEvidenceFile $s $source 'job-owner.obj'
    Denied 'exclusive file create' {Copy-NxCiEvidenceFile $s $source 'job-owner.obj'} 'exist|already'
    Denied 'partial publish denied' {Publish-NxCiEvidence $s} 'INVENTORY'
    if(Test-Path -LiteralPath $s.Final){throw 'PARTIAL_PUBLISHED'}
  }finally{Remove-NxCiEvidenceSession $s}
  if(Test-Path -LiteralPath $s.Stage){throw 'PARTIAL_NOT_CLEANED'}
  $s=New-NxCiEvidenceSession $root 'job-owner'
  try{
    foreach($name in $s.Names){Copy-NxCiEvidenceFile $s $source $name}
    New-Item -ItemType Directory -Path $s.Final | Out-Null
    [IO.File]::WriteAllText((Join-Path $s.Final 'sentinel.txt'),'unchanged')
    Denied 'atomic destination collision' {Publish-NxCiEvidence $s} 'exist|already'
    if([IO.File]::ReadAllText((Join-Path $s.Final 'sentinel.txt')) -cne 'unchanged'){throw 'OVERWRITE'}
  }finally{Remove-NxCiEvidenceSession $s}
  [IO.File]::Delete((Join-Path $s.Final 'sentinel.txt'));[IO.Directory]::Delete($s.Final,$false)
  $s=New-NxCiEvidenceSession $root 'job-owner'
  try{
    foreach($name in $s.Names){Copy-NxCiEvidenceFile $s $source $name}
    Publish-NxCiEvidence $s
    if(!$s.Published -or (Test-Path -LiteralPath $s.Stage) -or @(Get-ChildItem -LiteralPath $s.Final -Force).Count -ne 2){throw 'PUBLISH_FAILED'}
    Denied 'published session immutable' {Copy-NxCiEvidenceFile $s $source 'job-owner.obj'} 'EVIDENCE_NAME'
    Denied 'completed capture reuse denied' {New-NxCiEvidenceSession $root 'job-owner'} 'EVIDENCE_EXISTS'
  }finally{Remove-NxCiEvidenceSession $s}
  Write-Output 'NX02_CI_EVIDENCE_NEGATIVE_TESTS_PASS'
}finally{
  foreach($key in $keys){[Environment]::SetEnvironmentVariable($key,$old[$key])}
  # Disposable root only, and only after checking that no reparse points remain.
  if(Test-Path -LiteralPath $base){
    if(@(Get-ChildItem -LiteralPath $base -Force -Recurse | Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}).Count){throw 'TEST_CLEANUP_UNSAFE'}
    Remove-Item -LiteralPath $base -Recurse -Force
  }
}
