# Windows hosted CI only. Exact AI03 V11 SQL, disposable loopback PG.
# V12: wait for process exit, never inherited-pipe EOF. Keep private raw logs.
param([Parameter(Mandatory=$true)][string]$Ai03Root,[Parameter(Mandatory=$true)][string]$ArtifactDir,[switch]$RunnerReliabilityOnly,[string]$PinnedPgBin)
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows'){throw 'NX11_DISPOSABLE_HOST_REQUIRED'}
$root=Join-Path $env:RUNNER_TEMP ('nx11-pg-'+[guid]::NewGuid().ToString('N'))
$journal=Join-Path $ArtifactDir 'runner-phases.jsonl'
if(Test-Path -LiteralPath $journal){throw 'NX12_RECEIPT_ALREADY_EXISTS'}
$helper=Join-Path $PSScriptRoot 'windows-pg-command.py'
$python=(Get-Command python.exe -CommandType Application | Select-Object -First 1).Source
$attempted=@()
$cleanupOk=$true
$bin=$null
function Write-Phase([string]$Phase,[string]$Event,[string]$Status){
  $line=([ordered]@{phase=$Phase;event=$Event;status=$Status}|ConvertTo-Json -Compress)
  [IO.File]::AppendAllText($journal,$line+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
  Write-Host ('NX12_PHASE '+$line)
}
function Run-Native {
  param([string]$Phase,[string]$Exe,[string[]]$Arguments,[int]$TimeoutSec=30,[int[]]$AllowedExitCodes=@(0),[switch]$KillTree,[switch]$CaptureFailure)
  $exePath=if($Exe -eq 'python.exe'){$python}else{Join-Path $bin $Exe}
  $stem=Join-Path $root ('cmd-'+[guid]::NewGuid().ToString('N'))
  $specPath=$stem+'.json'
  if($Exe -ceq 'psql.exe'){$Arguments=@('-v','VERBOSITY=sqlstate')+@($Arguments)}
  [ordered]@{phase=$Phase;exe=$exePath;args=@($Arguments);cwd=(Get-Location).ProviderPath;timeout=$TimeoutSec;killTree=$KillTree.IsPresent;journal=$journal} |
    ConvertTo-Json -Depth 5 -Compress | Set-Content -LiteralPath $specPath -Encoding utf8
  # No native pipeline; helper gives the subprocess real private file handles.
  # Out-Host is intentionally not used here. Only helper phase JSON is public.
  $psi=[Diagnostics.ProcessStartInfo]::new()
  $psi.FileName=$python
  $psi.UseShellExecute=$false
  $psi.ArgumentList.Add($helper)
  $psi.ArgumentList.Add($specPath)
  $process=[Diagnostics.Process]::Start($psi)
  if(!$process){throw "NX12_SUPERVISOR_START_FAILED $Phase"}
  try{
    if(!$process.WaitForExit(($TimeoutSec+25)*1000)){
      $script:cleanupOk=$false
      Write-Phase $Phase 'SUPERVISOR' 'TIMEOUT'
      try{$process.Kill($true);$null=$process.WaitForExit(5000)}catch{}
      throw "NX12_SUPERVISOR_TIMEOUT $Phase"
    }
    if($process.ExitCode -ne 0 -or !(Test-Path -LiteralPath ($stem+'.result'))){$script:cleanupOk=$false;Write-Phase $Phase 'SUPERVISOR' 'FAILED';throw "NX12_SUPERVISOR_FAILED $Phase"}
  }finally{$process.Dispose()}
  $r=Get-Content -LiteralPath ($stem+'.result') -Raw|ConvertFrom-Json
  if($r.status -cne 'EXITED'){$script:cleanupOk=$false}
  $ok=$r.status -ceq 'EXITED' -and $AllowedExitCodes -contains $r.exitCode
  if(!$ok -and !$CaptureFailure){throw "NX12_COMMAND_FAILED $Phase status=$($r.status) exit=$($r.exitCode)"}
  return [pscustomobject]@{Ok=$ok;Status=$r.status;ExitCode=$r.exitCode;Stdout=($stem+'.out')}
}
function Free-Port {
  $s=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
  try{$s.Start();return $s.LocalEndpoint.Port}finally{$s.Stop()}
}
function Ready-Cluster($c){
  $ready=$false
  for($i=1;$i -le 5;$i++){
    $r=Run-Native -Phase ($c.name+'.ready.'+$i) -Exe 'pg_isready.exe' -Arguments @('-h','127.0.0.1','-p',"$($c.port)",'-U','nx_fixture_admin','-d','postgres','-t','3') -TimeoutSec 5 -AllowedExitCodes @(0,1,2)
    if($r.ExitCode -eq 0){$ready=$true;break}
    Start-Sleep -Milliseconds 250
  }
  if(!$ready){throw "NX12_PG_NOT_READY $($c.name)"}
  # The ephemeral port is not identity: prove the server is our exact data dir.
  $r=Run-Native -Phase ($c.name+'.identity') -Exe 'psql.exe' -Arguments @('-X','-w','-h','127.0.0.1','-p',"$($c.port)",'-U','nx_fixture_admin','-d','postgres','-Atq','-v','ON_ERROR_STOP=1','-c','SHOW data_directory') -TimeoutSec 10
  $actual=[IO.Path]::GetFullPath((Get-Content -LiteralPath $r.Stdout -Raw).Trim())
  $expected=[IO.Path]::GetFullPath($c.dir)
  if(![string]::Equals($actual,$expected,[StringComparison]::OrdinalIgnoreCase)){throw "NX12_PG_IDENTITY_DENIED $($c.name)"}
  $v=Run-Native -Phase ($c.name+'.version') -Exe 'psql.exe' -Arguments @('-X','-w','-h','127.0.0.1','-p',"$($c.port)",'-U','nx_fixture_admin','-d','postgres','-Atq','-v','ON_ERROR_STOP=1','-c','SHOW server_version_num') -TimeoutSec 10
  $serverVersion=(Get-Content -LiteralPath $v.Stdout -Raw).Trim()
  if($serverVersion -cnotmatch '^[0-9]{5,6}$' -or [int]$serverVersion -ne $script:pgVersionNum){throw "NX13_PG_SERVER_VERSION_DIVERGED $($c.name)"}
  Write-Phase ($c.name+'.version') 'CHECK' 'SERVER_VERSION_MATCH'
  Write-Phase ($c.name+'.readiness') 'CHECK' 'READY_EXACT_DATA_DIR'
}
function Stop-Cluster($c){
  # Includes a start that timed out before returning to the caller.
  $r=Run-Native -Phase ($c.name+'.cleanup.before') -Exe 'pg_ctl.exe' -Arguments @('-D',$c.dir,'status') -TimeoutSec 8 -AllowedExitCodes @(0,3)
  if($r.ExitCode -eq 0){
    $null=Run-Native -Phase ($c.name+'.cleanup.stop') -Exe 'pg_ctl.exe' -Arguments @('-D',$c.dir,'-m','immediate','-w','-t','10','stop') -TimeoutSec 15
  }
  for($i=1;$i -le 2;$i++){
    $s=Run-Native -Phase ($c.name+'.cleanup.status.'+$i) -Exe 'pg_ctl.exe' -Arguments @('-D',$c.dir,'status') -TimeoutSec 8 -AllowedExitCodes @(0,3)
    $p=Run-Native -Phase ($c.name+'.cleanup.port.'+$i) -Exe 'pg_isready.exe' -Arguments @('-h','127.0.0.1','-p',"$($c.port)",'-t','3') -TimeoutSec 5 -AllowedExitCodes @(0,1,2)
    if($s.ExitCode -ne 3 -or $p.ExitCode -ne 2){throw "NX12_PG_STOP_UNCONFIRMED $($c.name)"}
    if($i -eq 1){Start-Sleep -Milliseconds 250}
  }
  Write-Phase ($c.name+'.cleanup') 'CHECK' 'STOP_CONFIRMED'
}
New-Item -ItemType Directory -Path $root|Out-Null
try{
  [IO.File]::WriteAllText((Join-Path $root 'fixture.marker'),"NX11_DISPOSABLE_ONLY"+[char]10)
  Write-Phase 'runner' 'BEGIN' 'DISPOSABLE'
  if($RunnerReliabilityOnly -and [string]::IsNullOrWhiteSpace($PinnedPgBin)){throw 'NX14_PINNED_PG_REQUIRED'}
  $binCandidates=@()
  if($env:PGBIN){$binCandidates+=@($env:PGBIN)}
  $cmd=Get-Command initdb.exe -ErrorAction SilentlyContinue
  if($cmd){$binCandidates+=@(Split-Path $cmd.Source)}
  $binCandidates+=@(Get-ChildItem 'C:\Program Files\PostgreSQL' -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object {Join-Path $_.FullName 'bin'})
  $binCandidates+=@(Get-ChildItem 'C:\tools\postgresql' -Directory -ErrorAction SilentlyContinue | ForEach-Object {Join-Path $_.FullName 'bin'})
  if($RunnerReliabilityOnly){$binCandidates=@((Resolve-Path -LiteralPath $PinnedPgBin).Path)}
  $bin=$binCandidates|Where-Object {(Test-Path (Join-Path $_ 'initdb.exe')) -and (Test-Path (Join-Path $_ 'pg_ctl.exe')) -and (Test-Path (Join-Path $_ 'pg_restore.exe')) -and (Test-Path (Join-Path $_ 'pg_isready.exe')) -and (Test-Path (Join-Path $_ 'psql.exe')) -and (Test-Path (Join-Path $_ 'pg_dump.exe'))}|Select-Object -First 1
  if(!$bin){throw 'NX11_POSTGRESQL_BINARIES_NOT_PROVISIONED'}
  Get-ChildItem Env: |Where-Object {$_.Name -like 'PG*'}|ForEach-Object {Remove-Item "Env:$($_.Name)"}
  $env:PATH=$bin+';'+$env:PATH
  $env:PGCONNECT_TIMEOUT='3'
  $primary=Free-Port
  do {$external=Free-Port}while($external -eq $primary)
  $clusters=@(@{name='primary';port=$primary;dir=(Join-Path $root 'primary')},@{name='external';port=$external;dir=(Join-Path $root 'external')})
  $versionResult=Run-Native -Phase 'pg.version' -Exe 'initdb.exe' -Arguments @('--version') -TimeoutSec 8
  $versionText=(Get-Content -LiteralPath $versionResult.Stdout -Raw).Trim()
  if($versionText -cnotmatch '^initdb \(PostgreSQL\) ([1-9][0-9]?)\.([0-9]{1,3})(?:[ ]+[^\r\n]*)?$'){throw 'NX13_PG_VERSION_UNCONFIRMED'}
  $pgMajor=[int]$Matches[1];$pgMinor=[int]$Matches[2]
  if($pgMajor -lt 10){throw 'NX13_PG_VERSION_UNSUPPORTED'}
  $script:pgVersionNum=$pgMajor*10000+$pgMinor
  if($RunnerReliabilityOnly -and $script:pgVersionNum -ne 160016){throw 'NX14_PG_VERSION_PIN_DRIFT'}
  Write-Phase 'pg.version' 'CHECK' ("POSTGRESQL_"+$pgMajor+"."+$pgMinor)
  foreach($c in $clusters){
    $null=Run-Native -Phase ($c.name+'.initdb') -Exe 'initdb.exe' -Arguments @('-D',$c.dir,'-U','nx_fixture_admin','--auth=trust','--locale=C','--encoding=UTF8') -TimeoutSec 45
    $attempted+=@($c)
    $null=Run-Native -Phase ($c.name+'.start') -Exe 'pg_ctl.exe' -Arguments @('-D',$c.dir,'-l',(Join-Path $root ($c.name+'.log')),'-o',("-c listen_addresses=127.0.0.1 -p "+$c.port),'-w','-t','20','start') -TimeoutSec 30
    Ready-Cluster $c
  }
  Push-Location $Ai03Root
  try{
    $script:sqlIndex=0
    function Sql([int]$port,[string]$statement){
      $script:sqlIndex++
      $null=Run-Native -Phase ('sql.role.'+$script:sqlIndex) -Exe 'psql.exe' -Arguments @('-X','-w','-h','127.0.0.1','-p',"$port",'-U','nx_fixture_admin','-d','postgres','-v','ON_ERROR_STOP=1','-c',$statement) -TimeoutSec 30
    }
    function Migration([int]$port,[string]$file){
      $null=Run-Native -Phase ('migration.'+$file) -Exe 'psql.exe' -Arguments @('-X','-w','-h','127.0.0.1','-p',"$port",'-U','nx_fixture_admin','-d','postgres','-v','ON_ERROR_STOP=1','-f',("sql/"+$file+".sql")) -TimeoutSec 30
    }
    foreach($f in @('core-broker-dispatch-authority','helper-selection-authority','core-broker-dispatch-credentials','core-broker-dispatch-credential-fence','large-transfer-authority')){Migration $primary $f}
    Sql $primary 'CREATE ROLE nx_lifecycle_sql_owner NOLOGIN; CREATE ROLE nx_lifecycle_consume NOLOGIN; CREATE ROLE nx_lifecycle_reconcile NOLOGIN; CREATE ROLE nx_fixture_consume LOGIN; CREATE ROLE nx_fixture_reconcile LOGIN; GRANT nx_lifecycle_consume TO nx_fixture_consume; GRANT nx_lifecycle_reconcile TO nx_fixture_reconcile;'
    Migration $primary 'helper-selection-lifecycle-review'
    foreach($f in @('agent-monotonic-witness','agent-witness-delegation','agent-witness-lifecycle','agent-witness-scheduled-v6','agent-witness-terminal','agent-witness-primary-settlement','agent-witness-primary-authorization-v10')){Migration $external $f}
    Sql $primary 'CREATE ROLE nx_lifecycle_ack_observer NOLOGIN; CREATE ROLE nx_fixture_ack LOGIN; GRANT nx_lifecycle_ack_observer TO nx_fixture_ack;'
    Migration $primary 'recovery-ack-issuance-lock-review'
    Sql $primary 'GRANT USAGE ON SCHEMA helper_selection TO nx_lifecycle_ack_observer; GRANT EXECUTE ON FUNCTION helper_selection.lock_exact_consume_for_ack(jsonb,uuid,bigint,text) TO nx_lifecycle_ack_observer;'
    Sql $primary 'CREATE ROLE nx_transfer_settlement_owner NOLOGIN; CREATE ROLE nx_transfer_settlement NOLOGIN; CREATE ROLE nx_fixture_transfer_settle LOGIN; GRANT nx_transfer_settlement TO nx_fixture_transfer_settle;'
    Migration $primary 'transfer-primary-settlement-v8'
    Migration $primary 'transfer-primary-settlement-v9'
    Sql $primary 'CREATE ROLE nx_fixture_guest LOGIN; CREATE SCHEMA nx_transfer_crypto; CREATE EXTENSION pgcrypto WITH SCHEMA nx_transfer_crypto;'
    Migration $primary 'transfer-primary-settlement-v10'
    Migration $primary 'transfer-primary-settlement-v11'
    if($RunnerReliabilityOnly){
      Write-Phase 'runner.reliability' 'CHECK' 'MIGRATIONS_COMPLETED_NATIVE_E2E_NOT_RUN'
      return
    }
    $clock=Join-Path $ArtifactDir 'nx_recovery_clock.node'
    $pin=(Get-FileHash $clock -Algorithm SHA256).Hash.ToLowerInvariant()
    $r=Run-Native -Phase 'windows.e2e' -Exe 'python.exe' -Arguments @('-u','test/ai01/v11-windows-pg.py',(Join-Path $ArtifactDir 'original_receipt_writer.node'),(Join-Path $ArtifactDir 'native-v11-lab-host.exe'),'test/ai01/v11-windows-pg.mjs',$ArtifactDir,$clock,$pin,$root,"$primary","$external") -TimeoutSec 240 -KillTree -CaptureFailure
    # Publish ONLY the exact allowed marker set, never raw exception text or SQL.
    $expected=@()
    foreach($scenario in @('positive','restore','lost')){
      $expected+=@("NX11_PASS actual_windows_pg_$scenario","NX11_PASS exact_once_settlement_$scenario","NX11_PASS original_handle_retained_$scenario","NX11_PASS valid_format_wrong_confirmation_denied_$scenario")
    }
    $expected+=@('NX11_PASS restored_primary_before_finish_denied_no_native_dispatch','NX11_PASS lost_finish_ack_retains_original_and_proof','NX11_PASS repeated_fresh_readonly_observation','NX11_PASS exact_raw_terminal_proof_native_hash')
    $markers=@()
    $totals=@()
    $unexpectedCount=0
    if(Test-Path -LiteralPath $r.Stdout){
      $lines=@(Get-Content -LiteralPath $r.Stdout)
      $markers=@($lines|Where-Object {$expected -ccontains $_})
      $totals=@($lines|Where-Object {$_ -ceq 'NX11_TOTAL 16'})
      $unexpectedCount=@($lines|Where-Object {($_ -cmatch '^NX11_PASS ' -and $expected -cnotcontains $_) -or ($_ -cmatch '^NX11_TOTAL ' -and $_ -cne 'NX11_TOTAL 16')}).Count
    }
    $complete=$r.Ok -and $unexpectedCount -eq 0 -and $markers.Count -eq 16 -and @($markers|Sort-Object -Unique).Count -eq 16 -and $totals.Count -eq 1
    $tapName=if($complete){'windows-pg.tap'}else{'windows-pg.partial.tap'}
    [IO.File]::WriteAllLines((Join-Path $ArtifactDir $tapName),[string[]]($markers+$totals),[Text.UTF8Encoding]::new($false))
    foreach($line in $markers+$totals){Write-Host $line}
    if(!$complete){Write-Phase 'windows.e2e.markers' 'CHECK' 'UNCONFIRMED';throw "NX12_WINDOWS_E2E_UNCONFIRMED status=$($r.Status) exit=$($r.ExitCode)"}
    Write-Phase 'windows.e2e.markers' 'CHECK' 'EXACT_16'
  }finally{Pop-Location}
}finally{
  foreach($c in $attempted){
    try{Stop-Cluster $c}catch{$cleanupOk=$false;Write-Phase ($c.name+'.cleanup') 'CHECK' 'UNCONFIRMED'}
  }
  # Never publish raw private logs or delete a directory while its server
  # may still be live. The hosted VM is disposable; failed cleanup is visible.
  if($cleanupOk){
    try{Remove-Item -LiteralPath $root -Force -Recurse -ErrorAction Stop;Write-Phase 'runner.cleanup' 'END' 'ROOT_REMOVED'}
    catch{$cleanupOk=$false;Write-Phase 'runner.cleanup' 'END' 'ROOT_REMOVE_FAILED'}
  }else{Write-Phase 'runner.cleanup' 'END' 'ROOT_RETAINED_PRIVATE'}
  if(Test-Path -LiteralPath $journal){
    $digest=(Get-FileHash -LiteralPath $journal -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText((Join-Path $ArtifactDir 'runner-phases.sha256'),$digest+'  runner-phases.jsonl'+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
  }
  if(!$cleanupOk){throw 'NX12_DISPOSABLE_CLEANUP_UNCONFIRMED'}
}
