@echo off
rem ============================================================
rem  OpenBase launcher (Windows)
rem  Starts OpenBase in the foreground. First run opens the
rem  setup wizard at http://localhost:8080
rem ============================================================
cd /d "%~dp0"

if not exist openbase.exe (
    echo openbase.exe not found. Run BUILD.bat first.
    exit /b 1
)

echo Starting OpenBase... Dashboard: http://localhost:8080
echo Press Ctrl+C to stop.
openbase.exe %*
