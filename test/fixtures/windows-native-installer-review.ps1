param([Parameter(Mandatory=$true)][string]$Installer)
$ErrorActionPreference='Stop'
if($env:OS -ne 'Windows_NT'){throw 'WINDOWS_FIXTURE_REQUIRED'}
$Installer=(Resolve-Path -LiteralPath $Installer).Path
$root=Join-Path ([IO.Path]::GetTempPath()) ('nx-native-installer-fixture-'+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($root)|Out-Null
function Hash([string]$p){(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()}
function Check([string]$name,[string[]]$arguments,[int]$expected,[string]$message){
  # Native child has no authority or access to any production path.
  $old=$ErrorActionPreference
  try{$ErrorActionPreference='Continue';$output=@(& $Installer @arguments 2>&1);$rc=$LASTEXITCODE}finally{$ErrorActionPreference=$old}
  if($rc -ne $expected -or (($output|Out-String).Trim() -ne $message)){throw "$name unexpected rc=$rc output=$output"}
  Write-Output "PASS $name"
}
try{
  $target=Join-Path $root 'target.exe';$rollback=Join-Path $root 'rollback.exe'
  Copy-Item -LiteralPath $Installer -Destination $target
  Copy-Item -LiteralPath $Installer -Destination $rollback
  $f=[IO.File]::Open($rollback,[IO.FileMode]::Append);try{$f.WriteByte(1)}finally{$f.Dispose()}
  $extra=@();$extraFiles=@()
  foreach($name in @('target.json','target.sig','target.zip','rollback.json','rollback.sig','rollback.zip')){
    $p=Join-Path $root $name
    [IO.File]::WriteAllText($p,"inert-$name",[Text.UTF8Encoding]::new($false))
    $extraFiles+= $p;$extra+=@($p,(Hash $p))
  }
  $all=@($Installer,$target,$rollback)+$extraFiles
  $before=@{};foreach($p in $all){$before[$p]=Hash $p}
  $der='1'*64;$thumb='2'*40;$subject='CN=fixture only'
  $valid=@('--review',(Hash $Installer),$der,$thumb,$subject,$target,(Hash $target),$der,$thumb,$subject,$rollback,(Hash $rollback),$der,$thumb,$subject)+$extra
  Check 'clean_install_denied' @('--install') 20 'NATIVE_INSTALLER_FORWARD_AUTHORITY_REQUIRED'
  Check 'update_denied' @('--update') 20 'NATIVE_INSTALLER_FORWARD_AUTHORITY_REQUIRED'
  Check 'interrupted_install_no_resume' @('--resume') 21 'NATIVE_INSTALLER_TERMINAL_RECONCILIATION_REQUIRED'
  Check 'no_automatic_rollback' @('--rollback') 21 'NATIVE_INSTALLER_TERMINAL_RECONCILIATION_REQUIRED'
  Check 'uninstall_denied' @('--uninstall') 22 'NATIVE_INSTALLER_COORDINATED_UNINSTALL_REQUIRED'
  Check 'no_arbitrary_command_or_flags' @('--install','--force') 2 'NATIVE_INSTALLER_INPUT_INVALID'
  Check 'missing_rollback' @('--review') 2 'NATIVE_INSTALLER_INPUT_INVALID'
  $bad=$valid.Clone();$bad[1]='0'*64;Check 'self_post_signing_digest_mismatch' $bad 3 'NATIVE_INSTALLER_ARTIFACT_UNVERIFIED'
  $bad=$valid.Clone();$bad[6]='0'*64;Check 'target_digest_mismatch' $bad 3 'NATIVE_INSTALLER_ARTIFACT_UNVERIFIED'
  $bad=$valid.Clone();$bad[11]='0'*64;Check 'rollback_digest_mismatch' $bad 3 'NATIVE_INSTALLER_ARTIFACT_UNVERIFIED'
  $bad=$valid.Clone();$bad[11]=$bad[6];Check 'rollback_identical' $bad 2 'NATIVE_INSTALLER_ROLLBACK_IDENTICAL'
  $bad=$valid.Clone();$bad[20]='0'*64;Check 'target_archive_digest_mismatch' $bad 3 'NATIVE_INSTALLER_ARTIFACT_UNVERIFIED'
  $bad=$valid.Clone();$bad[26]='0'*64;Check 'rollback_archive_digest_mismatch' $bad 3 'NATIVE_INSTALLER_ARTIFACT_UNVERIFIED'
  $bad=$valid.Clone();$bad[22]='0'*64;Check 'rollback_manifest_digest_mismatch' $bad 3 'NATIVE_INSTALLER_ARTIFACT_UNVERIFIED'
  $bad=$valid.Clone();$bad[2]='xyz';Check 'malformed_publisher_pin' $bad 2 'NATIVE_INSTALLER_POLICY_INVALID'
  Check 'matching_bytes_unsigned_native_rejected' $valid 4 'NATIVE_INSTALLER_SIGNATURE_OR_TIMESTAMP_DENIED'
  $lock=[IO.File]::Open($rollback,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
  try{Check 'exclusive_rollback_handle_denied' $valid 3 'NATIVE_INSTALLER_ARTIFACT_UNVERIFIED'}finally{$lock.Dispose()}
  foreach($p in $all){if((Hash $p) -ne $before[$p]){throw 'FIXTURE_BYTES_CHANGED'}}
  if(@(Get-ChildItem -LiteralPath $root -Force).Count -ne 8){throw 'FIXTURE_FILESET_CHANGED'}
  Write-Output 'PASS all_fixture_bytes_preserved'
  Write-Output 'NATIVE_INSTALLER_FIXTURE 18 PASS; productionApproved=false; signedPositive=NOT_RUN; mutation=NOT_RUN'
}finally{Remove-Item -LiteralPath $root -Recurse -Force}
