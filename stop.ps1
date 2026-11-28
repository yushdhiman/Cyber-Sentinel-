# Cyber Sentinel — Stop Script
# Kills all running backend and frontend processes
Write-Host "Stopping Cyber Sentinel..." -ForegroundColor Yellow
foreach ($port in @(5001, 5173, 5174, 5175)) {
    $pids = netstat -ano 2>$null | Select-String ":$port\s" | ForEach-Object {
        ($_ -split '\s+')[-1]
    } | Where-Object { $_ -match '^\d+$' } | Select-Object -Unique
    foreach ($pid in $pids) {
        if ($pid -and $pid -ne "0") {
            Stop-Process -Id $pid -Force -ErrorAction SilentlyContinue
            Write-Host "  Stopped PID $pid (port $port)" -ForegroundColor Gray
        }
    }
}
Write-Host "Done." -ForegroundColor Green
