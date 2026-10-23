@echo off
title Cyber Sentinel - Capstone Defense Production Launcher
color 0B
cls
echo ======================================================================
echo    CYBER SENTINEL - ENTERPRISE SOC DEFENSE PLATFORM
echo ======================================================================
echo    Initializing backend server (Port 5000) & frontend UI (Port 5173)...
echo.
echo    [DEFAULT DEMONSTRATION CREDENTIALS]
echo    Lead Admin Email    : admin@sentinel.local
echo    Lead Admin Password : Admin@Sentinel2026!
echo.
echo    [SERVICES]
echo    - Backend API & WebSocket Engine : http://localhost:5000
echo    - Mission Command Web Console    : http://localhost:5173
echo ======================================================================
echo.

start "" "http://localhost:5173"
npm run dev
pause
