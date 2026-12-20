@echo off
cd /d "%~dp0"
title SnakeCat - Malaysian Financial CTI & Infrastructure Correlation Platform
color 0B
echo ==============================================================================
echo    _____ _   _          _  ______ _____      _______ 
echo   / ____^| \ ^| ^|   /\   ^| ^|/ /  ____/ ____^|  /\_^|__   __^|
echo  ^| (___ ^|  \^| ^|  /  \  ^| ' /^| ^|__ ^| ^|      /  \  ^| ^|   
echo   \___ \^| . ` ^| / /\ \ ^|  ^< ^|  __^|^| ^|     / /\ \ ^| ^|   
echo   ____) ^| ^|\  ^|/ ____ \^| . \^| ^|___^| ^|____/ ____ \^| ^|   
echo  ^|_____/^|_^| \_/_/    \_\_^|\_\______\_____/_/    \_\_^|   
echo.
echo   MALAYSIAN FINANCIAL CYBER THREAT INTELLIGENCE PLATFORM
echo   Dataset-Driven Financial Cyber Threat Intelligence & Graph Correlation
echo ==============================================================================
echo.

echo [1/4] Checking Node.js Runtime...
node -v >nul 2>&1
if %errorlevel% neq 0 (
    color 0C
    echo [ERROR] Node.js is not found on your system!
    echo Please install Node.js from: https://nodejs.org/
    pause
    exit /b 1
)
for /f "tokens=*" %%v in ('node -v') do echo       Found Node.js %%v - OK

echo.
echo [2/4] Verifying Project Dependencies...
if not exist "node_modules\" (
    echo       node_modules not found. Running npm install...
    call npm install
) else (
    echo       node_modules already verified.
)

echo.
echo [3/4] Checking Port 3000 Availability...
for /f "tokens=5" %%a in ('netstat -aon 2^>nul ^| findstr ":3000" ^| findstr "LISTENING"') do (
    taskkill /F /PID %%a >nul 2>&1
)
echo       Port 3000 is ready and dedicated to SnakeCat.

echo.
echo [4/4] Starting SnakeCat Server on http://localhost:3000 ...
echo       * Your default web browser will open AUTOMATICALLY once ready!
echo ==============================================================================
echo.

start "" powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "$try=0; while($try -lt 60){ try { $r=Invoke-WebRequest -Uri 'http://localhost:3000' -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop; if($r.StatusCode -eq 200){ Start-Process 'http://localhost:3000'; exit } } catch { Start-Sleep -Milliseconds 600 }; $try++ }"

call npm run dev
