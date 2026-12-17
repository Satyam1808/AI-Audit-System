# ============================================================================
#  AI System Audit Tool — PowerShell Launcher
#  Starts the Audit Engine (Python), LLM Backend (Node) and Dashboard (React)
#  as separate child processes, then streams their logs to one console.
# ============================================================================

$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot

# Node loads backend/.env itself, but the Python engine does not. Import only
# the shared service-authentication settings so both children receive exactly
# the same values. Explicit process-environment values remain authoritative;
# secrets are never written to launcher output.
function Import-BackendSharedEnvironment {
    $envPath = Join-Path $Root "backend/.env"
    if (-not (Test-Path $envPath)) { return }
    $lines = @(Get-Content -LiteralPath $envPath)
    foreach ($name in @('AUDIT_API_KEY', 'ENGINE_SERVICE_TOKEN')) {
        if ($null -ne [Environment]::GetEnvironmentVariable($name, 'Process')) { continue }
        $entries = @($lines | Where-Object { $_ -match "^$name=" })
        if ($entries.Count -eq 0) { continue }
        $value = ($entries[-1] -split '=', 2)[1].Trim()
        if ($value.Length -ge 2 -and (
            ($value.StartsWith('"') -and $value.EndsWith('"')) -or
            ($value.StartsWith("'") -and $value.EndsWith("'"))
        )) {
            $value = $value.Substring(1, $value.Length - 2)
        }
        [Environment]::SetEnvironmentVariable($name, $value, 'Process')
    }
}
Import-BackendSharedEnvironment

Write-Host ""
Write-Host " ============================================================" -ForegroundColor Cyan
Write-Host "   AI SYSTEM AUDIT PLATFORM - STARTUP" -ForegroundColor Cyan
Write-Host " ============================================================" -ForegroundColor Cyan
Write-Host ""

# Run preflight in a separate PowerShell process so its exit code cannot terminate
# an interactive host. No component is started when a required check fails.
$preflightPath = Join-Path $Root "scripts\verify-stack.ps1"
Write-Host " Running preflight checks..." -ForegroundColor Yellow
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $preflightPath
$preflightExitCode = $LASTEXITCODE
if ($preflightExitCode -ne 0) {
    Write-Host " Startup aborted. Fix the failed preflight checks and try again." -ForegroundColor Red
    Write-Host " Host startup requires MongoDB on 127.0.0.1:27017; see docs/LOCAL-STARTUP.md." -ForegroundColor Yellow
    exit $preflightExitCode
}

# Resolve Python (prefer virtualenv if present)
$pythonExe = if (Test-Path (Join-Path $Root ".venv\Scripts\python.exe")) {
    Join-Path $Root ".venv\Scripts\python.exe"
} else {
    "python.exe"
}

# MongoDB is the shared system of record for Node and Python. Respect an
# explicitly supplied URI (including authentication/options); only supply the
# local default when the caller did not configure one.
if ([string]::IsNullOrWhiteSpace($env:MONGODB_URI)) {
    $env:MONGODB_URI = "mongodb://127.0.0.1:27017/ai-audit-llm"
}

# Resolve npm (.cmd is required by Start-Process on Windows)
$npmCmd = if (Get-Command "npm.cmd" -ErrorAction SilentlyContinue) {
    (Get-Command "npm.cmd").Source
} else {
    "npm.cmd"
}

# Never stop a process merely because it owns a platform port. Preflight rejects
# occupied ports and leaves identification/remediation to the operator.

# Prepare log files
$engineLog = Join-Path $Root "_engine.log"
$engineErr = Join-Path $Root "_engine.err.log"
$backendLog = Join-Path $Root "_backend.log"
$backendErr = Join-Path $Root "_backend.err.log"
$frontendLog = Join-Path $Root "_frontend.log"
$frontendErr = Join-Path $Root "_frontend.err.log"

$logFiles = @($engineLog, $backendLog, $frontendLog)
foreach ($f in @($engineLog, $engineErr, $backendLog, $backendErr, $frontendLog, $frontendErr)) {
    try {
        Set-Content -Path $f -Value "" -Force -ErrorAction SilentlyContinue
    } catch {}
}

function Start-Components {
    # 1. Audit Engine (Python / FastAPI)
    $engine = Start-Process -FilePath $pythonExe -ArgumentList "run.py" `
        -WorkingDirectory (Join-Path $Root "audit-engine") `
        -RedirectStandardOutput $engineLog `
        -RedirectStandardError $engineErr `
        -PassThru -WindowStyle Hidden

    # 2. LLM Backend (Node / Express)
    $backend = Start-Process -FilePath $npmCmd -ArgumentList "start" `
        -WorkingDirectory (Join-Path $Root "backend") `
        -RedirectStandardOutput $backendLog `
        -RedirectStandardError $backendErr `
        -PassThru -WindowStyle Hidden

    # 3. Dashboard UI (React)
    $frontend = Start-Process -FilePath $npmCmd -ArgumentList "start" `
        -WorkingDirectory (Join-Path $Root "frontend") `
        -RedirectStandardOutput $frontendLog `
        -RedirectStandardError $frontendErr `
        -PassThru -WindowStyle Hidden

    return @($engine, $backend, $frontend)
}

Write-Host " Starting components..." -ForegroundColor Yellow
Write-Host "   Python : $pythonExe" -ForegroundColor DarkGray
Write-Host "   npm    : $npmCmd" -ForegroundColor DarkGray

$procs = Start-Components

Write-Host ""
Write-Host "   [1] Audit Engine Core   -> http://localhost:8000   (PID $($procs[0].Id))" -ForegroundColor Green
Write-Host "   [2] LLM Backend Service -> http://localhost:5000   (PID $($procs[1].Id))" -ForegroundColor Green
Write-Host "   [3] Audit Dashboard UI  -> http://localhost:3000   (PID $($procs[2].Id))" -ForegroundColor Green
Write-Host ""
Write-Host "   Logs streaming below. Press Ctrl+C to stop all components." -ForegroundColor DarkGray
Write-Host ""

try {
    Get-Content -Path $logFiles -Wait -Tail 20 -ErrorAction SilentlyContinue
}
finally {
    Write-Host "`n Shutting down components..." -ForegroundColor Yellow
    foreach ($p in $procs) {
        if ($p -and -not $p.HasExited) {
            # Tree-kill to terminate child node/uvicorn processes as well
            & taskkill.exe /PID $p.Id /T /F 2>$null
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        }
    }
    Write-Host " Done." -ForegroundColor Green
}
