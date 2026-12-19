@echo off
rem ============================================================
rem  OpenBase test script (Windows)
rem  Runs the automated test suite (21 integration tests covering
rem  database, auth, API generation, policies, storage, IoT,
rem  MQTT, WebSockets, webhooks, jobs and backups).
rem ============================================================
setlocal
cd /d "%~dp0"

where go >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Go was not found on PATH. Install from https://go.dev/dl/
    exit /b 1
)

echo === OpenBase test suite ===
echo.
go vet . || exit /b 1
go test -count=1 -v .
if errorlevel 1 (
    echo.
    echo [FAIL] Some tests failed. See the output above.
    exit /b 1
)
echo.
echo All tests passed.
endlocal
