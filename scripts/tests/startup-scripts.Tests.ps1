# Static and mocked checks for local startup tooling. This test never invokes a
# launcher, opens a port, or starts/stops a service or process.
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$VerifyPath = Join-Path $Root 'scripts\verify-stack.ps1'
$LauncherPath = Join-Path $Root 'start-platform.ps1'
$BatchPath = Join-Path $Root 'start-platform.bat'
$DocPath = Join-Path $Root 'docs\LOCAL-STARTUP.md'
$script:Passed = 0
$script:Failed = 0

function Assert-True {
    param([bool]$Condition, [string]$Name)

    if ($Condition) {
        $script:Passed++
        Write-Host "  [OK]   $Name" -ForegroundColor Green
    }
    else {
        $script:Failed++
        Write-Host "  [FAIL] $Name" -ForegroundColor Red
    }
}

$verifyTokens = $null
$verifyErrors = $null
$verifyAst = [System.Management.Automation.Language.Parser]::ParseFile(
    $VerifyPath, [ref]$verifyTokens, [ref]$verifyErrors)
$launcherTokens = $null
$launcherErrors = $null
$null = [System.Management.Automation.Language.Parser]::ParseFile(
    $LauncherPath, [ref]$launcherTokens, [ref]$launcherErrors)

$verifyText = Get-Content -LiteralPath $VerifyPath -Raw
$launcherText = Get-Content -LiteralPath $LauncherPath -Raw
$batchText = Get-Content -LiteralPath $BatchPath -Raw
$docText = Get-Content -LiteralPath $DocPath -Raw

Write-Host 'PowerShell syntax' -ForegroundColor Cyan
Assert-True ($verifyErrors.Count -eq 0) 'verify-stack.ps1 parses without errors'
Assert-True ($launcherErrors.Count -eq 0) 'start-platform.ps1 parses without errors'

Write-Host 'Mocked Python import handling' -ForegroundColor Cyan
$importFunction = $verifyAst.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Test-PythonImport'
}, $true)
Assert-True ($null -ne $importFunction) 'verify-stack.ps1 defines Test-PythonImport'

if ($null -ne $importFunction) {
    $savedLastExitCode = $global:LASTEXITCODE
    try {
        Invoke-Expression $importFunction.Extent.Text
        $script:MockPythonExitCode = 0
        $script:MockPythonCode = $null
        function python {
            Write-Output 'unexpected import output'
            $script:MockPythonCode = $args[1]
            $global:LASTEXITCODE = $script:MockPythonExitCode
        }

        $script:MockPythonExitCode = 1
        $failedImport = Test-PythonImport -Package 'fastapi'
        Assert-True ($failedImport -eq $false) 'nonzero import exit code fails despite unexpected stdout'
        Assert-True ($script:MockPythonCode -eq 'import fastapi') 'the requested package is imported'

        $script:MockPythonExitCode = 0
        $successfulImport = Test-PythonImport -Package 'fastapi'
        Assert-True ($successfulImport -eq $true) 'zero import exit code passes despite unexpected stdout'
    }
    finally {
        Remove-Item Function:\python -ErrorAction SilentlyContinue
        Remove-Item Function:\Test-PythonImport -ErrorAction SilentlyContinue
        $global:LASTEXITCODE = $savedLastExitCode
    }
}

Write-Host 'Preflight requirements' -ForegroundColor Cyan
Assert-True ($verifyText -notmatch '\$null\s*-ne\s*\(\s*&\s*python') 'import success is not inferred from output'
Assert-True ($verifyText.Contains('audit-engine/engine/main.py')) 'the current engine entry point is checked'
Assert-True (-not $verifyText.Contains('audit-engine/app/main.py')) 'the obsolete engine path is absent'
Assert-True ($verifyText.Contains('backend/config/validate-host-config.js') -and $verifyText.Contains('backend encryption, session, and gateway secrets')) 'local secret validation is a required preflight check'

$mongoChecks = @($verifyAst.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.CommandAst] -and
        $node.GetCommandName() -eq 'Check' -and
        $node.Extent.Text -match 'MongoDB'
}, $true))
Assert-True ($mongoChecks.Count -eq 1) 'MongoDB reachability is a required Check'
Assert-True ($verifyText -notmatch 'Warn\s+"MongoDB') 'MongoDB failure is not downgraded to a warning'
Assert-True ($verifyText -match 'if\s*\(\$Fail\s*-gt\s*0\)\s*\{\s*exit\s+1') 'any failed required check exits nonzero'

Write-Host 'Launcher safeguards' -ForegroundColor Cyan
$batchPreflight = $batchText.IndexOf('verify-stack.ps1', [System.StringComparison]::Ordinal)
$batchLaunch = $batchText.IndexOf('start "AI Audit Engine"', [System.StringComparison]::Ordinal)
Assert-True ($batchPreflight -ge 0 -and $batchLaunch -gt $batchPreflight) 'batch launcher runs preflight before components'
Assert-True ($batchText.Contains('if errorlevel 1')) 'batch launcher aborts on preflight failure'
$batchApiKeyImport = $batchText.IndexOf('if "%%A"=="AUDIT_API_KEY"', [System.StringComparison]::Ordinal)
$batchServiceTokenImport = $batchText.IndexOf('if "%%A"=="ENGINE_SERVICE_TOKEN"', [System.StringComparison]::Ordinal)
Assert-True ($batchApiKeyImport -ge 0 -and $batchServiceTokenImport -ge 0 -and $batchApiKeyImport -lt $batchLaunch -and $batchServiceTokenImport -lt $batchLaunch) 'batch launcher shares both gateway secrets before engine launch'
Assert-True ($batchText -notmatch 'docker\s+compose.*mongodb') 'batch launcher does not recommend host-inaccessible Compose MongoDB'

$launcherPreflight = $launcherText.IndexOf('verify-stack.ps1', [System.StringComparison]::Ordinal)
$launcherLaunch = $launcherText.IndexOf('$procs = Start-Components', [System.StringComparison]::Ordinal)
Assert-True ($launcherPreflight -ge 0 -and $launcherLaunch -gt $launcherPreflight) 'PowerShell launcher runs preflight before components'
Assert-True ($launcherText.Contains('$preflightExitCode -ne 0')) 'PowerShell launcher aborts on preflight failure'
$sharedImport = $launcherText.IndexOf('Import-BackendSharedEnvironment', [System.StringComparison]::Ordinal)
Assert-True ($sharedImport -ge 0 -and $sharedImport -lt $launcherPreflight -and $launcherText.Contains("'AUDIT_API_KEY', 'ENGINE_SERVICE_TOKEN'")) 'PowerShell launcher shares gateway secrets before preflight and launch'
Assert-True ($launcherText.Contains("[Environment]::GetEnvironmentVariable(`$name, 'Process')")) 'explicit process-environment gateway values take precedence'
Assert-True ($launcherText -notmatch 'Stop-PortListener|Get-NetTCPConnection') 'launcher does not discover port owners to kill them'
if ($launcherLaunch -ge 0) {
    $beforeLaunch = $launcherText.Substring(0, $launcherLaunch)
    Assert-True ($beforeLaunch -notmatch 'taskkill|Stop-Process') 'launcher never kills processes before startup'
}
else {
    Assert-True $false 'launcher startup section is identifiable'
}

Write-Host 'Documentation' -ForegroundColor Cyan
Assert-True ($docText.Contains('127.0.0.1:27017')) 'host-accessible MongoDB endpoint is documented'
Assert-True ($docText.Contains('does not publish port 27017 on the host')) 'Compose host-port limitation is documented'
Assert-True ($docText.Contains('startup-scripts.Tests.ps1')) 'isolated test command is documented'
Assert-True ($docText.Contains('AUDIT_API_KEY') -and $docText.Contains('ENGINE_SERVICE_TOKEN') -and $docText.Contains('validate-host-config.js')) 'shared gateway secrets and safe validation are documented'

Write-Host ''
Write-Host ("RESULT: {0} passed, {1} failed" -f $script:Passed, $script:Failed) -ForegroundColor Cyan
if ($script:Failed -gt 0) {
    exit 1
}
exit 0
