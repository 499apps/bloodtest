# BloodTest Single Local Verification Command (runs all CI checks locally)
# Runs: blood load/check/lint/test --all-reaching, builds all 4 binaries (incl. bloodtest-test-harness),
# runs the 6 non-N2 Node suites in parallel, and runs N2 (8 processes x 50 rounds).
$ErrorActionPreference = "Stop"

if (-not (Get-Command blood -ErrorAction SilentlyContinue) -and (Test-Path "$env:LOCALAPPDATA\Programs\Blood\bin")) {
  $env:PATH = "$env:LOCALAPPDATA\Programs\Blood\bin;" + $env:PATH
}
if (-not (Get-Command clang -ErrorAction SilentlyContinue) -and (Test-Path "C:\Program Files\LLVM\bin")) {
  $env:PATH = "C:\Program Files\LLVM\bin;" + $env:PATH
}
if (-not $env:LIB -and (Test-Path "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.41.34120\lib\x64")) {
  $env:LIB = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.41.34120\lib\x64;C:\Program Files (x86)\Windows Kits\10\Lib\10.0.22621.0\um\x64;C:\Program Files (x86)\Windows Kits\10\Lib\10.0.22621.0\ucrt\x64"
}

$totalSw = [System.Diagnostics.Stopwatch]::StartNew()
function Step-Time($label, [scriptblock]$action) {
  Write-Host "=== $label ==="
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  & $action
  $sw.Stop()
  Write-Host ("  [{0}] {1:N2}s" -f $label, $sw.Elapsed.TotalSeconds)
}

Step-Time "1/4 Blood load, check & lint" {
  blood load .
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  blood check
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  blood lint
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

New-Item -ItemType Directory -Force -Path target | Out-Null
$tmpExe = Join-Path $env:TEMP "bloodtest.exe"
$tmpDaemon = Join-Path $env:TEMP "bloodtest-daemon.exe"
$tmpFb = Join-Path $env:TEMP "bloodtest-feedbuild.exe"
$tmpHarness = Join-Path $env:TEMP "bloodtest-test-harness.exe"

Step-Time "2/4 Build CLI, daemon, feedbuild & test harness" {
  foreach ($p in @($tmpExe, $tmpDaemon, $tmpFb, $tmpHarness)) {
    if (Test-Path $p) { Remove-Item $p -Force }
  }
  blood build bt_cli.main -o $tmpExe
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  blood build bt_daemon.main -o $tmpDaemon
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  blood build bt_feedbuild.main -o $tmpFb
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  blood build bt_cli.harness.main -o $tmpHarness
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$env:BLOODTEST_BIN = $tmpExe
$env:BLOODTEST_DAEMON_BIN = $tmpDaemon
$env:BLOODTEST_FEEDBUILD_BIN = $tmpFb
$env:BLOODTEST_HARNESS_BIN = $tmpHarness

Step-Time "3/4 Blood unit/fuzz tests || Parallel Node test suites" {
  $btOut = Join-Path $env:TEMP "blood-test-stdout.log"
  $btErr = Join-Path $env:TEMP "blood-test-stderr.log"
  $bloodExe = (Get-Command blood).Source
  $btSw = [System.Diagnostics.Stopwatch]::StartNew()
  $btProc = Start-Process -FilePath $bloodExe -ArgumentList @("test", "--all-reaching") -WorkingDirectory (Get-Location).Path -NoNewWindow -RedirectStandardOutput $btOut -RedirectStandardError $btErr -PassThru
  $null = $btProc.Handle
  $nodeSw = [System.Diagnostics.Stopwatch]::StartNew()
  node scripts/run-node-tests-parallel.mjs `
    tests/safety-r1.test.mjs `
    tests/gate0b-reliability.test.mjs `
    tests/security-r2.test.mjs `
    tests/cve-feed.test.mjs `
    tests/backend.test.mjs `
    tests/ui-ux.test.mjs
  $nodeEc = $LASTEXITCODE
  $nodeSw.Stop()
  if (-not $btProc.HasExited) { $btProc.WaitForExit() }
  $btSw.Stop()
  $btSec = if ($btProc.StartTime -and $btProc.ExitTime) { ($btProc.ExitTime - $btProc.StartTime).TotalSeconds } else { $btSw.Elapsed.TotalSeconds }
  $btEc = if ($null -eq $btProc.ExitCode) { 1 } else { [int]$btProc.ExitCode }
  Write-Host "=== blood test --all-reaching (exit=$btEc) ==="
  if (Test-Path $btOut) { Get-Content -Path $btOut }
  if (Test-Path $btErr) {
    $errText = Get-Content -Path $btErr
    if ($errText) { $errText | ForEach-Object { Write-Host $_ } }
  }
  Write-Host ("  [blood test --all-reaching] {0:N2}s (exit={1})" -f $btSec, $btEc)
  Write-Host ("  [parallel Node suites] {0:N2}s (exit={1})" -f $nodeSw.Elapsed.TotalSeconds, $nodeEc)
  Remove-Item -Force -ErrorAction SilentlyContinue $btOut, $btErr
  if ($btEc -ne 0) { exit $btEc }
  if ($nodeEc -ne 0) { exit $nodeEc }
}

Step-Time "4/4 N2 vault key concurrency race (8 processes x 50 rounds)" {
  $env:BLOODTEST_N2_ROUNDS = "50"
  node --test tests/gate0b-n2-race.test.mjs
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$totalSw.Stop()
Write-Host ("ALL LOCAL CHECKS PASSED in {0:N2}s." -f $totalSw.Elapsed.TotalSeconds)
