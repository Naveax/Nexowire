# Disposable Windows hosted ACL regression. No installer or product is executed.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$repo=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$source=Join-Path $repo 'scripts/Install-Nexowire-SystemHubRuntime.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ('PARSE_ERROR '+$errors)}
$functions=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Assert-PrivateTree'},$true))
if($functions.Count -ne 1){throw 'PRIVATE_TREE_FUNCTION_MISSING'}
# Import only the actual source function; never dot-source the installer.
. ([scriptblock]::Create($functions[0].Extent.Text))
$admin=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$untrusted=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
$rights=[Security.AccessControl.FileSystemRights]
$allow=[Security.AccessControl.AccessControlType]::Allow
$root=Join-Path $env:RUNNER_TEMP ('nx04-private-acl-'+[guid]::NewGuid().ToString('N'))
function Set-TestAcl([string]$target,[Security.AccessControl.FileSystemRights]$grant,[bool]$isDirectory){
  $acl=if($isDirectory){[Security.AccessControl.DirectorySecurity]::new()}else{[Security.AccessControl.FileSecurity]::new()}
  $acl.SetOwner($admin)
  $acl.SetAccessRuleProtection($true,$false)
  foreach($sid in @($admin,$system)){
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,$rights::FullControl,$allow))
  }
  $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($untrusted,$grant,$allow))
  Set-Acl -LiteralPath $target -AclObject $acl -ErrorAction Stop
  $read=Get-Acl -LiteralPath $target
  if($read.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $admin.Value){throw 'FIXTURE_OWNER'}
  $rules=@($read.GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier])|Where-Object {$_.IdentityReference.Value -eq $untrusted.Value -and $_.AccessControlType -eq $allow})
  if($rules.Count -ne 1 -or ($rules[0].FileSystemRights -band $grant) -ne $grant){throw 'FIXTURE_ACE_MISSING'}
}
function Assert-Denied([string]$name){
  $caught=$null
  try{Assert-PrivateTree $root}catch{$caught=$_}
  if($null -eq $caught -or $caught.Exception.Message -cne 'AI01_TARGET_WRITABLE_BY_UNTRUSTED_ACCOUNT'){throw "EXPECTED_DENIAL $name $caught"}
  Write-Output "PASS $name"
}
if($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows'){throw 'DISPOSABLE_HOSTED_ONLY'}
New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
try{
  Set-TestAcl $root $rights::ReadAndExecute $true
  $leaf=Join-Path $root 'fixture.txt'
  [IO.File]::WriteAllText($leaf,'synthetic fixture')
  Set-TestAcl $leaf $rights::ReadAndExecute $false
  Assert-PrivateTree $root
  Write-Output 'PASS read-only ACE allowed'
  foreach($right in @($rights::DeleteSubdirectoriesAndFiles,$rights::WriteAttributes,$rights::WriteExtendedAttributes,$rights::Delete,$rights::ChangePermissions,$rights::TakeOwnership,$rights::WriteData,$rights::AppendData)){
    Set-TestAcl $root $right $true
    Assert-Denied ("directory "+$right)
  }
  Set-TestAcl $root $rights::ReadAndExecute $true
  foreach($right in @($rights::WriteAttributes,$rights::WriteExtendedAttributes,$rights::Delete,$rights::ChangePermissions,$rights::TakeOwnership,$rights::WriteData,$rights::AppendData)){
    Set-TestAcl $leaf $right $false
    Assert-Denied ("file "+$right)
  }
  Set-TestAcl $leaf $rights::ReadAndExecute $false
  Assert-PrivateTree $root
  Write-Output 'PASS restored read-only fixture'
  Write-Output 'NX04_SYSTEM_PRIVATE_ACL_17_PASS'
}finally{
  # Only remove the two objects created by this isolated test.
  if(Test-Path -LiteralPath $root){
    $leaf=Join-Path $root 'fixture.txt'
    if(Test-Path -LiteralPath $leaf){[IO.File]::Delete($leaf)}
    [IO.Directory]::Delete($root,$false)
  }
}
