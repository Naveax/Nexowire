param([Parameter(Mandatory=$true)][string]$ArtifactDir)
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows'){throw 'NX14_DISPOSABLE_HOST_REQUIRED'}
$root=Join-Path $env:RUNNER_TEMP 'nx02-v14-pg16-pinned'
if(Test-Path -LiteralPath $root){throw 'NX14_PG_ROOT_EXISTS'}
$null=New-Item -ItemType Directory -Path $root
$zip=Join-Path $root 'pg.zip'
$url='https://get.enterprisedb.com/postgresql/postgresql-16.16-4-windows-x64-binaries.zip'
$expected='0e826c1a89861d42ebd2cbbb39a98a6ee500e5a4777851b28649351813a9dd96'
try{
  Invoke-WebRequest -Uri $url -OutFile $zip -TimeoutSec 180 -MaximumRedirection 3
  $actual=(Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
  if($actual -cne $expected){throw 'NX14_PG_ARCHIVE_HASH_MISMATCH'}
  $bytes=(Get-Item -LiteralPath $zip).Length
  Expand-Archive -LiteralPath $zip -DestinationPath (Join-Path $root 'expanded')
  $bin=Join-Path $root 'expanded/pgsql/bin'
  foreach($exe in @('initdb.exe','postgres.exe','pg_ctl.exe','pg_isready.exe','psql.exe','pg_dump.exe','pg_restore.exe')){
    if(!(Test-Path -LiteralPath (Join-Path $bin $exe) -PathType Leaf)){throw 'NX14_PG_BINARY_MISSING'}
  }
  $rec=[ordered]@{version='16.16';build='16.16-4';sha256=$actual;bytes=$bytes;status='VERIFIED_ARCHIVE'}
  [IO.File]::WriteAllText((Join-Path $ArtifactDir 'pg-distribution.json'),($rec|ConvertTo-Json -Compress),[Text.UTF8Encoding]::new($false))
  Remove-Item -LiteralPath $zip -Force
  return $bin
}catch{throw 'NX14_PINNED_PG_PROVISION_UNCONFIRMED'}
