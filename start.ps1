$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RootDir

$VenvUvicorn = Join-Path $RootDir ".venv\Scripts\uvicorn.exe"
if (Test-Path $VenvUvicorn) {
    $Uvicorn = $VenvUvicorn
} else {
    $Uvicorn = "uvicorn"
}

$Procs = @()

try {
    Write-Host "Starting Member 1: SCADA Telemetry Microservice (port 8001)..."
    $Procs += Start-Process -FilePath $Uvicorn -ArgumentList "scada_service.main:app --host 0.0.0.0 --port 8001" -WorkingDirectory $RootDir -PassThru -NoNewWindow

    Write-Host "Starting Member 2: Data Gateway / Room 1 (port 8002)..."
    $Procs += Start-Process -FilePath $Uvicorn -ArgumentList "data_gateway.main:app --host 0.0.0.0 --port 8002" -WorkingDirectory $RootDir -PassThru -NoNewWindow

    Write-Host "Starting Member 3: Control Gateway & Policy Engine (port 8000)..."
    $Procs += Start-Process -FilePath $Uvicorn -ArgumentList "control_gateway.main:app --host 0.0.0.0 --port 8000" -WorkingDirectory $RootDir -PassThru -NoNewWindow

    Write-Host "Starting Member 4: React RBAC Dashboard (port 5173)..."
    $Procs += Start-Process -FilePath "cmd.exe" -ArgumentList "/c npm --prefix `"$RootDir\frontend`" run dev" -WorkingDirectory $RootDir -PassThru -NoNewWindow

    Write-Host ""
    Write-Host "All services launched:"
    Write-Host "  Dashboard (M4):       http://localhost:5173"
    Write-Host "  Control Gateway (M3): http://localhost:8000/docs"
    Write-Host "  SCADA Service (M1):   http://localhost:8001/docs"
    Write-Host "  Data Gateway (M2):    http://localhost:8002/docs"
    Write-Host "Press Ctrl+C to stop all services."

    while ($true) {
        Start-Sleep -Seconds 1
    }
}
finally {
    Write-Host ""
    Write-Host "Stopping Industrial Guard services..."
    foreach ($p in $Procs) {
        if ($p -and -not $p.HasExited) {
            cmd.exe /c "taskkill /PID $($p.Id) /T /F >nul 2>&1"
        }
    }
}
