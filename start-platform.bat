@echo off
REM ===========================================================================
REM  AI System Audit Tool — One-Click Windows Launcher
REM  Starts: 1) Audit Engine (Python/FastAPI)   :8000
REM          2) LLM Backend  (Node/Express)     :5000
REM          3) Dashboard UI (React)            :3000
REM ===========================================================================
setlocal EnableExtensions EnableDelayedExpansion

set "ROOT=%~dp0"
cd /d "%ROOT%"

echo.
echo  ============================================================
echo    AI SYSTEM AUDIT PLATFORM - STARTUP
echo  ============================================================
echo.
REM Share the backend's service-authentication settings with the Python engine.
REM Explicit environment values win. @echo off ensures secrets are not echoed.
if exist "%ROOT%backend\.env" (
    for /f "usebackq tokens=1,* delims==" %%A in ("%ROOT%backend\.env") do (
        if "%%A"=="AUDIT_API_KEY" if not defined AUDIT_API_KEY set "AUDIT_API_KEY=%%~B"
        if "%%A"=="ENGINE_SERVICE_TOKEN" if not defined ENGINE_SERVICE_TOKEN set "ENGINE_SERVICE_TOKEN=%%~B"
    )
)

echo  Running preflight checks...
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ROOT%scripts\verify-stack.ps1"
if errorlevel 1 (
    echo.
    echo  Startup aborted. Fix the failed preflight checks and try again.
    echo  Host startup requires MongoDB on 127.0.0.1:27017.
    echo  See docs\LOCAL-STARTUP.md for details.
    pause
    endlocal
    exit /b 1
)

REM ── 1. Audit Engine (Python) ──────────────────────────────────────────────
if exist "%ROOT%.venv\Scripts\python.exe" (
    set "PYTHON_CMD=%ROOT%.venv\Scripts\python.exe"
) else (
    set "PYTHON_CMD=python"
)
start "AI Audit Engine" cmd /k "cd /d "%ROOT%audit-engine" && "!PYTHON_CMD!" run.py"

REM ── 2. LLM Backend (Node/Express) ─────────────────────────────────────────
start "LLM Backend" cmd /k "cd /d "%ROOT%backend" && npm start"

REM ── 3. Dashboard UI (React) ───────────────────────────────────────────────
start "Audit Dashboard" cmd /k "cd /d "%ROOT%frontend" && npm start"

echo.
echo  Launched three windows:
echo    [1] Audit Engine Core   -^> http://localhost:8000
echo    [2] LLM Backend Service -^> http://localhost:5000
echo    [3] Audit Dashboard UI  -^> http://localhost:3000
echo.
echo  Note: MongoDB must already be running on the host at 127.0.0.1:27017.
echo        These launchers do not start MongoDB. See docs\LOCAL-STARTUP.md.
echo.
pause
endlocal
