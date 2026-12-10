# CI evidence only. Not an authorization boundary against the runner identity.
# Never accept a caller-selected evidence destination.
function Assert-NxCiPlainDirectory([string]$Path) {
  $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
  while($null -ne $item){
    # DirectoryInfo.Parent is a raw .NET object without the provider PSIsContainer note property.
    # Check the actual filesystem type and freshly queried attributes at every ancestor.
    if($item -isnot [IO.DirectoryInfo]){throw 'NX_CI_EVIDENCE_REPARSE_OR_DIRECTORY'}
    $item.Refresh()
    $attributes=$item.Attributes
    if(!$item.Exists -or -not ($attributes -band [IO.FileAttributes]::Directory) -or
       ($attributes -band [IO.FileAttributes]::ReparsePoint)){
      throw 'NX_CI_EVIDENCE_REPARSE_OR_DIRECTORY'
    }
    $item=$item.Parent
  }
}
function Get-NxCiLocalPath([string]$Path) {
  if([string]::IsNullOrWhiteSpace($Path) -or $Path -notmatch '^[A-Za-z]:[\\/]' -or
     $Path.Substring(2) -match '[:%!"^&|<>~\[\]*?\r\n]' -or $Path -match '(?:^|[\\/])(?:\.{1,2}|[^\\/]*[. ])(?:[\\/]|$)'){
    throw 'NX_CI_EVIDENCE_UNSAFE_PATH'
  }
  $full=[IO.Path]::GetFullPath($Path)
  if($full.Length -le 3){throw 'NX_CI_EVIDENCE_VOLUME_ROOT'}
  return $full.TrimEnd([char]92,[char]47)
}
function Get-NxCiBuildRoot([string]$Repo) {
  if($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_OS -cne 'Windows' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted'){
    throw 'NX_CI_EVIDENCE_HOSTED_ONLY'
  }
  $repoPath=Get-NxCiLocalPath $Repo
  $workspace=Get-NxCiLocalPath $env:GITHUB_WORKSPACE
  $temp=Get-NxCiLocalPath $env:RUNNER_TEMP
  if($repoPath -ine $workspace -or $temp -ieq $workspace -or
     $temp.StartsWith($workspace+'\',[StringComparison]::OrdinalIgnoreCase) -or
     $workspace.StartsWith($temp+'\',[StringComparison]::OrdinalIgnoreCase)){
    throw 'NX_CI_EVIDENCE_WORKSPACE_OVERLAP'
  }
  Assert-NxCiPlainDirectory $repoPath
  Assert-NxCiPlainDirectory $temp
  return (Join-Path $temp 'nx02-build-only')
}
function Get-NxCiAllowedSids {
  return @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value,'S-1-5-18','S-1-5-32-544')
}
function Assert-NxCiPrivateRoot([string]$Root) {
  Assert-NxCiPlainDirectory $Root
  $acl=Get-Acl -LiteralPath $Root
  $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
  if(!$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid.Value){
    throw 'NX_CI_EVIDENCE_ROOT_ACL'
  }
  $allowed=Get-NxCiAllowedSids
  foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
    if($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and $rule.IdentityReference.Value -notin $allowed){
      throw 'NX_CI_EVIDENCE_ROOT_ACL'
    }
  }
}
function Initialize-NxCiBuildRoot([string]$Repo) {
  $root=Get-NxCiBuildRoot $Repo
  if(Test-Path -LiteralPath $root){throw 'NX_CI_EVIDENCE_ROOT_EXISTS'}
  # New-Item without Force fails if the name exists; never reuse caller data.
  New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
  $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
  $acl=[Security.AccessControl.DirectorySecurity]::new()
  $acl.SetOwner($sid)
  $acl.SetAccessRuleProtection($true,$false)
  foreach($value in (Get-NxCiAllowedSids | Select-Object -Unique)){
    $identity=[Security.Principal.SecurityIdentifier]::new($value)
    $rule=[Security.AccessControl.FileSystemAccessRule]::new($identity,[Security.AccessControl.FileSystemRights]::FullControl,([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit),[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
    $acl.AddAccessRule($rule)
  }
  Set-Acl -LiteralPath $root -AclObject $acl -ErrorAction Stop
  Assert-NxCiPrivateRoot $root
  return $root
}
function Assert-NxCiEvidenceOutput([string]$Repo,[string]$Kind,[string]$Output) {
  $root=Get-NxCiBuildRoot $Repo
  Assert-NxCiPrivateRoot $root
  $name=switch -CaseSensitive ($Kind) {'supervisor' {'supervisor'} 'job-owner' {'windows-job-owner.exe'} default {throw 'NX_CI_EVIDENCE_KIND'}}
  if((Get-NxCiLocalPath $Output) -ine (Join-Path $root $name)){throw 'NX_CI_EVIDENCE_OUTPUT'}
  if(Test-Path -LiteralPath $Output){throw 'NX_CI_EVIDENCE_OUTPUT_EXISTS'}
  return $root
}
function Get-NxCiEvidenceNames([string]$Kind) {
  switch -CaseSensitive ($Kind){
    'supervisor' {return @('supervisor-worker.obj','supervisor-protected-loader.obj','supervisor-build.cmd')}
    'job-owner' {return @('job-owner.obj','job-owner-build.cmd')}
    default {throw 'NX_CI_EVIDENCE_KIND'}
  }
}
function New-NxCiEvidenceSession([string]$Root,[string]$Kind) {
  Assert-NxCiPrivateRoot $Root
  $names=Get-NxCiEvidenceNames $Kind
  $final=Join-Path $Root ('cfg-capture-'+$Kind)
  if(Test-Path -LiteralPath $final){throw 'NX_CI_EVIDENCE_EXISTS'}
  $stage=Join-Path $Root ('.cfg-pending-'+$Kind+'-'+[guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
  Assert-NxCiPlainDirectory $stage
  return [pscustomobject]@{Root=$Root;Stage=$stage;Final=$final;Names=$names;Published=$false}
}
function Assert-NxCiEvidenceFile([string]$Path) {
  Assert-NxCiPlainDirectory (Split-Path -Parent $Path)
  $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
  if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -le 0){
    throw 'NX_CI_EVIDENCE_FILE'
  }
}
function Copy-NxCiEvidenceFile($Session,[string]$Source,[string]$Name) {
  if($Session.Published -or $Name -cnotin $Session.Names){throw 'NX_CI_EVIDENCE_NAME'}
  Assert-NxCiPrivateRoot $Session.Root
  Assert-NxCiPlainDirectory $Session.Stage
  Assert-NxCiEvidenceFile $Source
  $dest=Join-Path $Session.Stage $Name
  $inputStream=$null;$outputStream=$null
  try{
    $inputStream=[IO.File]::Open($Source,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $outputStream=[IO.File]::Open($dest,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $inputStream.CopyTo($outputStream)
    $outputStream.Flush()
    if($inputStream.Length -ne $outputStream.Length -or $outputStream.Length -le 0){throw 'NX_CI_EVIDENCE_COPY'}
    $inputStream.Position=0;$outputStream.Position=0
    if((Get-FileHash -InputStream $inputStream -Algorithm SHA256).Hash -cne (Get-FileHash -InputStream $outputStream -Algorithm SHA256).Hash){throw 'NX_CI_EVIDENCE_COPY'}
  }finally{
    if($null -ne $outputStream){$outputStream.Dispose()}
    if($null -ne $inputStream){$inputStream.Dispose()}
  }
}
function Publish-NxCiEvidence($Session) {
  if($Session.Published){throw 'NX_CI_EVIDENCE_ALREADY_PUBLISHED'}
  Assert-NxCiPrivateRoot $Session.Root
  Assert-NxCiPlainDirectory $Session.Stage
  $actual=@(Get-ChildItem -LiteralPath $Session.Stage -Force)
  if($actual.Count -ne $Session.Names.Count -or @(Compare-Object ($actual.Name | Sort-Object) ($Session.Names | Sort-Object) -CaseSensitive).Count){
    throw 'NX_CI_EVIDENCE_INVENTORY'
  }
  foreach($name in $Session.Names){Assert-NxCiEvidenceFile (Join-Path $Session.Stage $name)}
  # Same-volume directory rename: fails on any existing destination, no merge or overwrite.
  [IO.Directory]::Move($Session.Stage,$Session.Final)
  $Session.Published=$true
}
function Remove-NxCiEvidenceSession($Session) {
  if($null -eq $Session -or $Session.Published){return}
  Assert-NxCiPrivateRoot $Session.Root
  Assert-NxCiPlainDirectory $Session.Stage
  # Only our fixed flat files, never recursive cleanup. On unexpected type/name,
  # quarantine the unpublished directory and fail closed instead of following it.
  $actual=@(Get-ChildItem -LiteralPath $Session.Stage -Force)
  foreach($item in $actual){
    if($item.Name -cnotin $Session.Names -or $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){
      throw 'NX_CI_EVIDENCE_CLEANUP_UNSAFE'
    }
  }
  foreach($item in $actual){[IO.File]::Delete($item.FullName)}
  [IO.Directory]::Delete($Session.Stage,$false)
}
