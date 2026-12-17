# ============================================================================
#  Preflight verification - checks every prerequisite before launch.
#  Usage:  powershell -ExecutionPolicy Bypass -File scripts/verify-stack.ps1
# ============================================================================

$Root = Split-Path -Parent $PSScriptRoot
$Pass = 0
$Fail = 0
$Warn = 0

function Check {
    param([string]$Name, [bool]$Result, [string]$Hint = "")
    if ($Result) {
        Write-Host ("  [OK]   " + $Name) -ForegroundColor Green
        $script:Pass++
    }
    else {
        Write-Host ("  [FAIL] " + $Name + $(if ($Hint) { "  -> $Hint" })) -ForegroundColor Red
        $script:Fail++
    }
}

function Warn {
    param([string]$Name)
    Write-Host ("  [WARN] " + $Name) -ForegroundColor Yellow
    $script:Warn++
}

Write-Host ""
Write-Host " ============================================================" -ForegroundColor Cyan
Write-Host "   PREFLIGHT CHECK - AI System Audit Platform" -ForegroundColor Cyan
Write-Host " ============================================================" -ForegroundColor Cyan
Write-Host ""

# -- Runtimes -------------------------------------------------------------
Write-Host " Runtimes" -ForegroundColor DarkGray

$python = Get-Command python -ErrorAction SilentlyContinue
Check "python on PATH" ([bool]$python) "Install Python 3.10+ from python.org"

$node = Get-Command node -ErrorAction SilentlyContinue
Check "node on PATH" ([bool]$node) "Install Node.js 18+ from nodejs.org"

$npm = Get-Command npm -ErrorAction SilentlyContinue
Check "npm on PATH" ([bool]$npm) "Comes bundled with Node.js"

$docker = Get-Command docker -ErrorAction SilentlyContinue
if ($docker) {
    Check "docker on PATH" $true
}
else {
    Warn "docker not found - external scanner tools that require Docker will be unavailable"
}

# -- Python packages ------------------------------------------------------
Write-Host " Python dependencies" -ForegroundColor DarkGray

function Test-PythonImport {
    param([string]$Package)

    $null = & python -c "import $Package" 2>$null
    return ($LASTEXITCODE -eq 0)
}

if ($python) {
    foreach ($pkg in @("fastapi", "uvicorn", "httpx", "pydantic")) {
        Check "python package: $pkg" (Test-PythonImport $pkg) "pip install -r audit-engine/requirements.txt"
    }
}

# -- Node modules ---------------------------------------------------------
Write-Host " Node modules" -ForegroundColor DarkGray

Check "backend/node_modules" (Test-Path (Join-Path $Root "backend/node_modules")) `
    "cd backend && npm install"
Check "frontend/node_modules" (Test-Path (Join-Path $Root "frontend/node_modules")) `
    "cd frontend && npm install"

# -- Critical files -------------------------------------------------------
Write-Host " Critical files" -ForegroundColor DarkGray

Check "frontend/src/App.css" (Test-Path (Join-Path $Root "frontend/src/App.css")) `
    "missing stylesheet - the React build will fail without it"
Check "backend/.env present" (Test-Path (Join-Path $Root "backend/.env")) `
    "copy backend/.env.example -> backend/.env and set ENCRYPTION_KEY"
$configValidator = Join-Path $Root "backend/config/validate-host-config.js"
$configValid = $false
if ($node -and (Test-Path (Join-Path $Root "backend/.env")) -and (Test-Path $configValidator)) {
    $null = & node $configValidator 2>$null
    $configValid = ($LASTEXITCODE -eq 0)
}
Check "backend encryption, session, and gateway secrets" $configValid `
    "run 'node backend/config/validate-host-config.js' for the affected setting names; no secret values are printed"
Check "audit-engine/engine/main.py" (Test-Path (Join-Path $Root "audit-engine/engine/main.py")) $null

# -- Reachability ---------------------------------------------------------
Write-Host " Service reachability" -ForegroundColor DarkGray

function PortOpen([int]$Port) {
    try {
        $c = New-Object Net.Sockets.TcpClient
        $t = $c.BeginConnect("127.0.0.1", $Port, $null, $null)
        $done = $t.AsyncWaitHandle.WaitOne(700)
        if ($done) { $c.EndConnect($t) | Out-Null; $c.Close(); return $true }
        $c.Close()
    }
    catch { }
    return $false
}

$mongoUp = PortOpen 27017
$engUp   = PortOpen 8000
$beUp    = PortOpen 5000
$feUp    = PortOpen 3000

Check "MongoDB (127.0.0.1:27017) reachable" $mongoUp `
    "Start a host MongoDB before launch; deploy/docker-compose.yml does not publish a host port."
Check "Audit Engine port (8000) free" (-not $engUp) `
    "Stop or reconfigure the existing listener; startup will not kill it."
Check "LLM Backend port (5000) free" (-not $beUp) `
    "Stop or reconfigure the existing listener; startup will not kill it."
Check "Dashboard port (3000) free" (-not $feUp) `
    "Stop or reconfigure the existing listener; startup will not kill it."

# -- Summary --------------------------------------------------------------
Write-Host ""
Write-Host " ============================================================" -ForegroundColor Cyan
Write-Host ("  RESULT: {0} passed, {1} failed, {2} warnings" -f $Pass, $Fail, $Warn) -ForegroundColor Cyan
Write-Host " ============================================================" -ForegroundColor Cyan
Write-Host ""

if ($Fail -gt 0) {
    exit 1
}
Write-Host "  All critical checks passed. Ready to launch." -ForegroundColor Green
exit 0
