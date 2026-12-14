# Start PhishLens in the background. Closing this window does not stop it.
$ErrorActionPreference = "Continue"
Set-Location $PSScriptRoot

$envFile = Join-Path $PSScriptRoot ".env"
if ((Test-Path $envFile) -and -not $env:PHISHLENS_PUBLISH_PORT) {
    foreach ($line in Get-Content $envFile) {
        if ($line -match '^\s*PHISHLENS_PUBLISH_PORT\s*=\s*(\d+)\s*$') {
            $env:PHISHLENS_PUBLISH_PORT = $Matches[1]
        }
    }
}

cmd /c "docker info >nul 2>&1"
if ($LASTEXITCODE -ne 0) {
    Write-Host "Docker Desktop is not running. Open it, wait until it is ready, then run .\start.ps1 again."
    exit 1
}

function Test-FreePort([int]$Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $wait = $client.BeginConnect("127.0.0.1", $Port, $null, $null)
        $connected = $wait.AsyncWaitHandle.WaitOne(300, $false)
        if (-not $connected) {
            return $true
        }
        $client.EndConnect($wait)
        return $false
    } catch {
        return $true
    } finally {
        $client.Close()
    }
}

$candidates = @(8000, 8010, 8011, 8020)
if ($env:PHISHLENS_PUBLISH_PORT) {
    $candidates = @([int]$env:PHISHLENS_PUBLISH_PORT)
}

$started = $false
foreach ($port in $candidates) {
    if (-not (Test-FreePort $port)) {
        Write-Host "Port $port is already in use."
        continue
    }
    $env:PHISHLENS_PUBLISH_PORT = "$port"
    cmd /c "docker compose up -d --build"
    if ($LASTEXITCODE -eq 0) {
        Write-Host "PhishLens is running at http://127.0.0.1:$port"
        Write-Host "It keeps running after you close this window. Stop it with: docker compose down"
        $started = $true
        break
    }
}

if (-not $started) {
    Write-Host "PhishLens did not start. Free one of these ports and run .\start.ps1 again: $($candidates -join ', ')"
    exit 1
}
