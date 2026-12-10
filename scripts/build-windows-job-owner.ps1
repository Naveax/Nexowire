# Build Windows Job owner from reviewed source. No binary is committed.
param([string]$OutputPath = '',[string]$BuildEvidenceDirectory = '')
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows build only.' }
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$source = Join-Path $root 'native\windows-job-owner.c'
if (!$OutputPath) { $OutputPath = Join-Path $root 'native\windows-job-owner.exe' }
$OutputPath = [IO.Path]::GetFullPath($OutputPath)
$zig = Get-Command 'zig.exe' -ErrorAction SilentlyContinue
if ($zig) {
  & $zig.Source cc -O2 -target x86_64-windows-gnu -o $OutputPath $source -lshell32 -lkernel32 -ladvapi32
  if ($LASTEXITCODE -ne 0) { throw "Zig helper build failed: $LASTEXITCODE" }
} else {
  $x86 = (Get-Item 'Env:ProgramFiles(x86)').Value
  $vswhere = Join-Path $x86 'Microsoft Visual Studio\Installer\vswhere.exe'
  if (!(Test-Path $vswhere)) { throw 'Neither Zig nor Microsoft Visual C++ is available.' }
  $installs = @(& $vswhere -all -products '*' -requires 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64' -property installationPath)
  if ($installs.Count -eq 0) { throw 'MSVC C++ tools not installed.' }
  $obj = Join-Path $root 'native\windows-job-owner.obj'
  # A batch file avoids nested cmd.exe quoting rewritten by Windows PowerShell 5.1.
  # Reject batch metacharacters in paths; do not reinterpret user paths as commands.
  foreach ($item in @($source, $obj, $OutputPath, $root)) {
    if ($item -match '[%"!^\r\n]') { throw 'MSVC build path contains unsafe batch syntax.' }
  }
  $compiled = $false
  $failedInstalls = @()
  foreach ($install in $installs) {
    $vcvars = Join-Path $install 'VC\Auxiliary\Build\vcvars64.bat'
    if (!(Test-Path -LiteralPath $vcvars -PathType Leaf)) { $failedInstalls += 'Missing vcvars: ' + $install; continue }
    if ($vcvars -match '[%"!^\r\n]') { $failedInstalls += 'Unsafe vcvars path: ' + $install; continue }
    $batchPath = Join-Path $root ('native\job-build-' + [guid]::NewGuid().ToString('N') + '.cmd')
    $batch = @(
      '@echo off'
      ('call "' + $vcvars + '" >nul')
      'if errorlevel 1 exit /b 11'
      ('cl.exe /nologo /O2 /W4 /WX /utf-8 /GS /guard:cf /Fo:"' + $obj + '" /Fe:"' + $OutputPath + '" "' + $source + '" shell32.lib kernel32.lib advapi32.lib /link /GUARD:CF /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA')
      'exit /b %errorlevel%'
    )
    try {
      [IO.File]::WriteAllLines($batchPath, $batch, [Text.Encoding]::ASCII)
      & cmd.exe /d /c $batchPath
      $result = $LASTEXITCODE
      if ($result -eq 0 -and (Test-Path -LiteralPath $OutputPath -PathType Leaf)) {
        Write-Output "MSVC helper built using: $install"
        if($BuildEvidenceDirectory){
          $evidence=(Resolve-Path -LiteralPath $BuildEvidenceDirectory).Path
          foreach($name in @('job-owner-build.cmd','job-owner.obj')){
            if(Test-Path -LiteralPath (Join-Path $evidence $name)){throw 'BUILD_EVIDENCE_EXISTS'}
          }
          Copy-Item -LiteralPath $batchPath -Destination (Join-Path $evidence 'job-owner-build.cmd')
          Copy-Item -LiteralPath $obj -Destination (Join-Path $evidence 'job-owner.obj')
        }
        $compiled = $true
        break
      }
      $failedInstalls += ($install + ' (exit ' + $result + ')')
    } finally {
      if (Test-Path -LiteralPath $batchPath) { Remove-Item -LiteralPath $batchPath -Force }
    }
  }
  if (!$compiled) { throw ('MSVC helper build failed for every discovered toolchain: ' + ($failedInstalls -join '; ')) }
}
if (!(Test-Path $OutputPath)) { throw 'Native helper output missing.' }
# A build-produced checksum detects helper-only replacement. It does not
# authenticate the publisher: the release signer gate remains required.
$sha = (Get-FileHash -LiteralPath $OutputPath -Algorithm SHA256).Hash.ToLowerInvariant()
$manifest = [IO.Path]::ChangeExtension($OutputPath, '.sha256')
[IO.File]::WriteAllText($manifest, $sha + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
# Isolated test-only binary, NEVER included in the installed Agent bundle.
# The fixture may create one synthetic suspended cmd.exe and terminates
# it by the precise CreateProcessW handle if breakaway is unexpectedly allowed.
$fixture = Join-Path $root 'test\fixtures\windows-job-breakaway-attempt.c'
$fixtureExe = Join-Path $root 'test\fixtures\windows-job-breakaway-attempt.exe'
if ($zig) {
  & $zig.Source cc -O2 -target x86_64-windows-gnu -o $fixtureExe $fixture -lkernel32
  if ($LASTEXITCODE -ne 0) { throw "Windows breakaway test fixture compile failed: $LASTEXITCODE" }
} else {
  $obj = Join-Path $root 'test\fixtures\windows-job-breakaway-attempt.obj'
  $build = '"' + $vcvars + '" >nul && cl.exe /nologo /O2 /W4 /utf-8 /Fo:"' +
    $obj + '" /Fe:"' + $fixtureExe + '" "' + $fixture + '" kernel32.lib'
  & cmd.exe /d /s /c $build
  if ($LASTEXITCODE -ne 0) { throw "Windows breakaway MSVC fixture compile failed: $LASTEXITCODE" }
}
if (!(Test-Path -LiteralPath $fixtureExe)) { throw 'Windows breakaway test fixture missing' }

# Isolated hostile-nested parent Job fixture; no production binary changed.
$nestedSrc = Join-Path $root 'test\fixtures\windows-job-hostile-nested.c'
$nestedExe = Join-Path $root 'test\fixtures\windows-job-hostile-nested.exe'
if ($zig) {
  & $zig.Source cc -O2 -target x86_64-windows-gnu -o $nestedExe $nestedSrc -lkernel32
  if ($LASTEXITCODE -ne 0) { throw "Hostile nested Job fixture compiler failed: $LASTEXITCODE" }
} else {
  $nestedObj = Join-Path $root 'test\fixtures\windows-job-hostile-nested.obj'
  $nestedCmd = '"' + $vcvars + '" >nul && cl.exe /nologo /O2 /W4 /utf-8 /Fo:"' +
    $nestedObj + '" /Fe:"' + $nestedExe + '" "' + $nestedSrc + '" kernel32.lib'
  & cmd.exe /d /s /c $nestedCmd
  if ($LASTEXITCODE -ne 0) { throw "Hostile nested Job MSVC fixture failed: $LASTEXITCODE" }
}
if (!(Test-Path -LiteralPath $nestedExe)) { throw 'Hostile nested Job fixture missing' }


# Real token-boundary fixture, never packaged with Nexowire.
# If Windows does not provide a linked medium token, the runtime test
# reports BLOCKED instead of manufacturing a medium-integrity identity.
$mediumSrc = Join-Path $root 'test\fixtures\windows-job-medium-dup-probe.c'
$mediumExe = Join-Path $root 'test\fixtures\windows-job-medium-dup-probe.exe'
if ($zig) {
  & $zig.Source cc -O2 -target x86_64-windows-gnu -municode -o $mediumExe $mediumSrc -lkernel32 -ladvapi32
  if ($LASTEXITCODE -ne 0) { throw "Medium-vs-high fixture build failed: $LASTEXITCODE" }
} else {
  $obj = Join-Path $root 'test\fixtures\windows-job-medium-dup-probe.obj'
  $command = '"' + $vcvars + '" >nul && cl.exe /nologo /O2 /W4 /utf-8 /Fo:"' +
    $obj + '" /Fe:"' + $mediumExe + '" "' + $mediumSrc +
    '" /link /SUBSYSTEM:CONSOLE kernel32.lib advapi32.lib'
  & cmd.exe /d /s /c $command
  if ($LASTEXITCODE -ne 0) { throw "Medium-vs-high fixture MSVC build failed: $LASTEXITCODE" }
}
if (!(Test-Path -LiteralPath $mediumExe)) { throw 'Missing medium-vs-high fixture' }

Write-Output "Windows Job helper built: $OutputPath"
