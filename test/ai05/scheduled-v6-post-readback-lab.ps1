# Disposable hosted Windows LAB only. No production task/launcher or process.
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if($env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_OS -cne 'Windows' -or $env:NX_AI05_DISPOSABLE_SCHEDULER_LAB -cne '1'){throw 'DISPOSABLE_RUNNER_REQUIRED'}
$name='Nexowire Prelogin Agent'
$stage='Nexowire controlled prelogin agent v1 '+[guid]::NewGuid().ToString()
$marker=$stage+' install-attempt:'+[guid]::NewGuid().ToString()
function Read-ExactLabTask {
  try{return $folder.GetTask($name)}catch{
    $e=$_.Exception;while($null -ne $e.InnerException){$e=$e.InnerException}
    if([int]$e.HResult -ne -2147024894){throw}
    return $null
  }
}
Write-Host 'AI05_LAB_COM_CONNECT_BEGIN'
$s=New-Object -ComObject 'Schedule.Service'
$s.Connect()
$folder=$s.GetFolder('\')
if($null -ne (Read-ExactLabTask)){throw 'AI05_LAB_TASK_ALREADY_EXISTS'}
Write-Host 'AI05_LAB_ABSENCE_VERIFIED'
try{
  $action=New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Argument '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\ProgramData\Nexowire\system-agent\launch.ps1"'
  $trigger=New-ScheduledTaskTrigger -AtStartup
  $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  $settings=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew
  $settings.Enabled=$false
  Register-ScheduledTask -TaskPath '\' -TaskName $name -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description $marker|Out-Null
  $r=Read-ExactLabTask
  if($null -eq $r -or $r.Enabled -ne $false -or [int]$r.GetInstances(0).Count -ne 0 -or $r.Definition.RegistrationInfo.Description -cne $marker){throw 'AI05_LAB_NOT_INERT'}
  $sha=[Security.Cryptography.SHA256]::Create()
  try{$digest=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes([string]$r.Xml)))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
  $env:NX_AI05_LAB_STAGE_MARKER=$stage
  $env:NX_AI05_LAB_RECEIPT_MARKER=$marker
  $env:NX_AI05_LAB_DEFINITION_SHA256=$digest
  Write-Host 'AI05_LAB_DISABLED_TASK_READY'
  node --import tsx --test test/ai05/scheduled-v6-post-readback-freshness.test.mjs
  if($LASTEXITCODE -ne 0){throw 'POST_READBACK_FRESHNESS_FAILED'}
}finally{
  $r=Read-ExactLabTask
  if($null -ne $r){
    if($r.Definition.RegistrationInfo.Description -cne $marker -or $r.Enabled -ne $false -or [int]$r.GetInstances(0).Count -ne 0){throw 'AI05_LAB_CLEANUP_UNKNOWN'}
    $folder.DeleteTask($name,0)
  }
  if($null -ne (Read-ExactLabTask)){throw 'AI05_LAB_CLEANUP_FAILED'}
  Write-Host 'AI05_LAB_DISABLED_TASK_CLEANUP PASS'
}
