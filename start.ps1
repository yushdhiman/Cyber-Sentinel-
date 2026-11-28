# ============================================================
# Cyber Sentinel — Bulletproof Startup Script
# Works in any condition: port conflicts, permission issues,
# stale lock files, missing node_modules, etc.
# Usage: Right-click -> Run with PowerShell  OR  .\start.ps1
# ============================================================

$ErrorActionPreference = "SilentlyContinue"
$ROOT = $PSScriptRoot

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  CYBER SENTINEL — Starting up..." -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

# ── 1. Fix permissions on frontend folder ───────────────────
Write-Host "`n[1/6] Fixing file permissions..." -ForegroundColor Yellow
attrib -R "$ROOT\frontend\*" /S /D 2>$null
$user = $env:USERNAME
if ($user) {
    icacls "$ROOT\frontend" /grant "${user}:F" /T /Q 2>$null
}

# ── 2. Clean stale Vite timestamp / lock files ──────────────
Write-Host "[2/6] Cleaning stale Vite cache files..." -ForegroundColor Yellow
Remove-Item "$ROOT\frontend\vite.config.js.timestamp*" -Force -ErrorAction SilentlyContinue
Remove-Item "$env:TEMP\cyber-sentinel-vite-cache\deps\*" -Force -Recurse -ErrorAction SilentlyContinue

# ── 3. Kill processes on ports 5001 and 5173 ────────────────
Write-Host "[3/6] Freeing ports 5001 and 5173..." -ForegroundColor Yellow
foreach ($port in @(5001, 5173, 5174, 5175)) {
    $pids = netstat -ano 2>$null | Select-String ":$port\s" | ForEach-Object {
        ($_ -split '\s+')[-1]
    } | Where-Object { $_ -match '^\d+$' } | Select-Object -Unique
    foreach ($pid in $pids) {
        if ($pid -and $pid -ne "0") {
            Stop-Process -Id $pid -Force -ErrorAction SilentlyContinue
        }
    }
}
Start-Sleep -Milliseconds 500

# ── 4. Install dependencies if node_modules missing ─────────
Write-Host "[4/6] Checking dependencies..." -ForegroundColor Yellow
if (-not (Test-Path "$ROOT\node_modules")) {
    Write-Host "  Installing root dependencies..." -ForegroundColor Gray
    npm install --prefix "$ROOT" --silent
}
if (-not (Test-Path "$ROOT\frontend\node_modules")) {
    Write-Host "  Installing frontend dependencies..." -ForegroundColor Gray
    npm install --prefix "$ROOT\frontend" --silent
}
if (-not (Test-Path "$ROOT\backend\node_modules")) {
    Write-Host "  Installing backend dependencies..." -ForegroundColor Gray
    npm install --prefix "$ROOT\backend" --silent
}

# ── 5. Start Backend ─────────────────────────────────────────
Write-Host "[5/6] Starting backend on port 5001..." -ForegroundColor Yellow
$backend = Start-Process -FilePath "node" `
    -ArgumentList "$ROOT\backend\src\server.js" `
    -WorkingDirectory "$ROOT\backend" `
    -PassThru -WindowStyle Minimized
Write-Host "  Backend PID: $($backend.Id)" -ForegroundColor Gray

# Wait up to 10s for backend to be ready
$ready = $false
for ($i = 0; $i -lt 20; $i++) {
    Start-Sleep -Milliseconds 500
    try {
        $r = Invoke-WebRequest -Uri "http://localhost:5001/api/health" -TimeoutSec 1 -UseBasicParsing -ErrorAction Stop
        if ($r.StatusCode -eq 200) { $ready = $true; break }
    } catch {}
}
if ($ready) {
    Write-Host "  Backend is ready!" -ForegroundColor Green
} else {
    Write-Host "  Backend starting (may take a moment)..." -ForegroundColor Gray
}

# ── 6. Start Frontend ────────────────────────────────────────
Write-Host "[6/6] Starting frontend on port 5173..." -ForegroundColor Yellow
$frontend = Start-Process -FilePath "npm" `
    -ArgumentList "--prefix `"$ROOT`" run dev:frontend" `
    -WorkingDirectory "$ROOT" `
    -PassThru -WindowStyle Normal
Write-Host "  Frontend PID: $($frontend.Id)" -ForegroundColor Gray

# Wait for Vite to be ready
Start-Sleep -Seconds 4

Write-Host ""
Write-Host "============================================================" -ForegroundColor Green
Write-Host "  CYBER SENTINEL IS RUNNING!" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
Write-Host "  Frontend : http://localhost:5173" -ForegroundColor White
Write-Host "  Backend  : http://localhost:5001" -ForegroundColor White
Write-Host "  API      : http://localhost:5001/api/health" -ForegroundColor White
Write-Host ""
Write-Host "  Press Ctrl+C or close this window to stop." -ForegroundColor Gray
Write-Host "============================================================" -ForegroundColor Green

# Open browser
Start-Sleep -Seconds 2
Start-Process "http://localhost:5173"

# Keep script alive so processes are visible
Wait-Process -Id $frontend.Id -ErrorAction SilentlyContinue
