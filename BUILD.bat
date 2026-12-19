@echo off
rem ============================================================
rem  OpenBase build script (Windows)
rem  Checks for Go, downloads dependencies and builds openbase.exe
rem  with the embedded dashboard frontend.
rem ============================================================
setlocal
cd /d "%~dp0"

echo.
echo === OpenBase build ===
echo.

where go >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Go was not found on PATH.
    echo.
    echo Install Go 1.22 or newer from https://go.dev/dl/ and re-open
    echo this terminal, then run BUILD.bat again.
    exit /b 1
)

for /f "tokens=3" %%v in ('go version') do set GOVER=%%v
echo [1/3] Using Go %GOVER%

echo [2/3] Downloading dependencies ^(modernc.org/sqlite, x/crypto, paho.mqtt^)...
go mod download
if errorlevel 1 (
    echo [ERROR] Failed to download dependencies. Check your internet connection.
    exit /b 1
)

echo [3/3] Building openbase.exe ^(frontend is embedded automatically^)...
set CGO_ENABLED=0
go build -trimpath -ldflags "-s -w" -o openbase.exe .
if errorlevel 1 (
    echo.
    echo [ERROR] Build failed. The compiler output above shows the exact errors.
    exit /b 1
)

echo.
echo Build succeeded: openbase.exe
echo Run it with RUN.bat (or: openbase.exe)
echo.
endlocal
