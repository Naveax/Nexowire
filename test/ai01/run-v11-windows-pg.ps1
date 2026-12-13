# Windows hosted CI only, exact AI03 V11 migrations, independent disposable clusters.
param([Parameter(Mandatory=$true)][string]$Ai03Root,[Parameter(Mandatory=$true)][string]$ArtifactDir)
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows'){throw 'NX11_DISPOSABLE_HOST_REQUIRED'}
$root=Join-Path $env:RUNNER_TEMP ('nx11-pg-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root|Out-Null
[IO.File]::WriteAllText((Join-Path $root 'fixture.marker'),"NX11_DISPOSABLE_ONLY"+[char]10)
$binCandidates=@()
if($env:PGBIN){$binCandidates+=@($env:PGBIN)}
$cmd=Get-Command initdb.exe -ErrorAction SilentlyContinue
if($cmd){$binCandidates+=@(Split-Path $cmd.Source)}
$binCandidates+=@(Get-ChildItem 'C:\Program Files\PostgreSQL' -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object {Join-Path $_.FullName 'bin'})
$binCandidates+=@(Get-ChildItem 'C:\tools\postgresql' -Directory -ErrorAction SilentlyContinue | ForEach-Object {Join-Path $_.FullName 'bin'})
$bin=$binCandidates|Where-Object {(Test-Path (Join-Path $_ 'initdb.exe')) -and (Test-Path (Join-Path $_ 'pg_ctl.exe')) -and (Test-Path (Join-Path $_ 'pg_restore.exe'))}|Select-Object -First 1
if(!$bin){throw 'NX11_POSTGRESQL_BINARIES_NOT_PROVISIONED'}
Get-ChildItem Env: |Where-Object {$_.Name -like 'PG*'}|ForEach-Object {Remove-Item "Env:$($_.Name)"}
$env:PATH=$bin+';'+$env:PATH
function Run-Native([string]$exe,[string[]]$arguments){
  & $exe @arguments | Out-Host
  if($LASTEXITCODE -ne 0){throw "NX11_NATIVE_FAILED $exe exit=$LASTEXITCODE"}
}
function Free-Port {
  $s=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
  try{$s.Start();return $s.LocalEndpoint.Port}finally{$s.Stop()}
}
$primary=Free-Port
do {$external=Free-Port}while($external -eq $primary)
$clusters=@(@{name='primary';port=$primary},@{name='external';port=$external})
$started=@()
try{
  Run-Native 'initdb.exe' @('--version')
  foreach($c in $clusters){
    $dir=Join-Path $root $c.name
    Run-Native 'initdb.exe' @('-D',$dir,'-U','nx_fixture_admin','--auth=trust','--locale=C','--encoding=UTF8')
    Run-Native 'pg_ctl.exe' @('-D',$dir,'-l',(Join-Path $root ($c.name+'.log')),'-o',("-c listen_addresses=127.0.0.1 -p "+$c.port),'-w','start')
    $started+=@($dir)
  }
  Push-Location $Ai03Root
  try{
    function Sql([int]$port,[string]$statement){Run-Native 'psql.exe' @('-X','-w','-h','127.0.0.1','-p',"$port",'-U','nx_fixture_admin','-d','postgres','-v','ON_ERROR_STOP=1','-c',$statement)}
    function Migration([int]$port,[string]$file){Run-Native 'psql.exe' @('-X','-w','-h','127.0.0.1','-p',"$port",'-U','nx_fixture_admin','-d','postgres','-v','ON_ERROR_STOP=1','-f',("sql/"+$file+".sql"))}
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
    $clock=Join-Path $ArtifactDir 'nx_recovery_clock.node'
    $pin=(Get-FileHash $clock -Algorithm SHA256).Hash.ToLowerInvariant()
    & python -u test/ai01/v11-windows-pg.py (Join-Path $ArtifactDir 'original_receipt_writer.node') (Join-Path $ArtifactDir 'native-v11-lab-host.exe') test/ai01/v11-windows-pg.mjs $ArtifactDir $clock $pin $root $primary $external | Tee-Object -FilePath (Join-Path $ArtifactDir 'windows-pg.tap')
    if($LASTEXITCODE -ne 0){throw 'NX11_WINDOWS_PG_FAILED'}
    $markers=@(Get-Content (Join-Path $ArtifactDir 'windows-pg.tap')|Where-Object {$_ -match '^NX11_PASS '})
    if($markers.Count -ne 16 -or @($markers|Sort-Object -Unique).Count -ne 16){throw 'NX11_SCOPE_MISMATCH'}
  }finally{Pop-Location}
}finally{
  foreach($dir in $started){try{& pg_ctl.exe -D $dir -m immediate -w stop | Out-Host}catch{}}
  # Logs may include disposable SQL key material; do NOT publish them.
  if(Test-Path $root){Remove-Item -LiteralPath $root -Force -Recurse -ErrorAction SilentlyContinue}
}
