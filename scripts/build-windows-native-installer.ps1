# Build unsigned native installer candidate only. Never sign or install.
param([Parameter(Mandatory=$true)][string]$OutputPath,[string]$FixtureOutputPath='')
$ErrorActionPreference='Stop'
if($env:OS -ne 'Windows_NT'){throw 'WINDOWS_BUILD_REQUIRED'}
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$source=Join-Path $root 'native\windows-native-installer.c'
$output=[IO.Path]::GetFullPath($OutputPath)
if([IO.Path]::GetExtension($output) -ine '.exe' -or (Test-Path -LiteralPath $output)){throw 'NEW_EXE_OUTPUT_REQUIRED'}
$parent=Split-Path -Parent $output
if(!(Test-Path -LiteralPath $parent -PathType Container)){throw 'OUTPUT_DIRECTORY_REQUIRED'}
$vswhere=Join-Path (Get-Item 'Env:ProgramFiles(x86)').Value 'Microsoft Visual Studio\Installer\vswhere.exe'
$install=@(& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)
if($LASTEXITCODE -ne 0 -or $install.Count -ne 1){throw 'MSVC_X64_REQUIRED'}
$vcvars=Join-Path $install[0] 'VC\Auxiliary\Build\vcvars64.bat'
$obj=Join-Path $parent ('nx-installer-'+[guid]::NewGuid().ToString('N')+'.obj')
$batch=Join-Path $parent ('nx-build-'+[guid]::NewGuid().ToString('N')+'.cmd')
$fixtureSource=Join-Path $root 'test\fixtures\windows-native-installer-cancel.c'
$fixtureObj=Join-Path $parent ('nx-installer-fixture-'+[guid]::NewGuid().ToString('N')+'.obj')
$fixtureOutput=''
if($FixtureOutputPath){
  $fixtureOutput=[IO.Path]::GetFullPath($FixtureOutputPath)
  if([IO.Path]::GetExtension($fixtureOutput) -ine '.exe' -or $fixtureOutput -ieq $output -or (Split-Path -Parent $fixtureOutput) -ine $parent -or (Test-Path -LiteralPath $fixtureOutput)){throw 'NEW_DISPOSABLE_FIXTURE_OUTPUT_REQUIRED'}
}
foreach($p in @($vcvars,$source,$obj,$output,$batch,$fixtureSource,$fixtureObj,$fixtureOutput)){
  if($p -match '[%"!^&|<>\r\n]'){throw 'UNSAFE_BUILD_PATH'}
}
try{
  $commands=@('@echo off',('call "'+$vcvars+'" >nul'),'if errorlevel 1 exit /b 11',
    ('cl.exe /nologo /std:c11 /O2 /MT /W4 /WX /utf-8 /guard:cf /DUNICODE /D_UNICODE /Fo:"'+$obj+'" /Fe:"'+$output+'" "'+$source+'" /link /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /SUBSYSTEM:CONSOLE wintrust.lib crypt32.lib bcrypt.lib'),
    'if errorlevel 1 exit /b 12')
  if($fixtureOutput){$commands+=('cl.exe /nologo /std:c11 /O2 /MT /W4 /WX /utf-8 /guard:cf /DUNICODE /D_UNICODE /Fo:"'+$fixtureObj+'" /Fe:"'+$fixtureOutput+'" "'+$fixtureSource+'" /link /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /SUBSYSTEM:CONSOLE wintrust.lib crypt32.lib bcrypt.lib')
    $commands+='if errorlevel 1 exit /b 13'}
  $commands+='exit /b %errorlevel%'
  [IO.File]::WriteAllLines($batch,$commands,[Text.Encoding]::ASCII)
  & cmd.exe /d /c $batch
  if($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $output -PathType Leaf)){throw 'NATIVE_INSTALLER_BUILD_FAILED'}
  if($fixtureOutput -and !(Test-Path -LiteralPath $fixtureOutput -PathType Leaf)){throw 'NATIVE_INSTALLER_FIXTURE_BUILD_FAILED'}
  # Unsigned build digest is deliberately NOT named a post-signing manifest.
  Write-Output ('NATIVE_INSTALLER_UNSIGNED_BUILD_SHA256 '+(Get-FileHash -LiteralPath $output -Algorithm SHA256).Hash.ToLowerInvariant())
}finally{
  foreach($p in @($batch,$obj,$fixtureObj)){if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force}}
}
