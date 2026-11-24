# One-shot launcher: starts Docker Desktop if needed, builds and runs the whole stack
# (Aegis + PostgreSQL + Redis), waits until it answers, prints the link and opens it.
#   .\run.ps1            start (or update) and open the browser
#   .\run.ps1 -Down      stop everything
#   .\run.ps1 -Logs      follow the app logs after starting
#   .\run.ps1 -Rebuild   force an image rebuild (only needed after code changes)
#   .\run.ps1 -Mail      also start Mailpit (inbox at http://localhost:8025)
param([switch]$Down, [switch]$Logs, [switch]$Mail, [switch]$NoBrowser, [switch]$Rebuild)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

function Fail($msg) { Write-Host "`n  $msg`n" -ForegroundColor Red; exit 1 }

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Fail 'Docker is not installed. Install Docker Desktop from docker.com, then run this again.'
}

# 1. Docker engine up?
docker info *> $null
if ($LASTEXITCODE -ne 0) {
    $dd = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'
    if (-not (Test-Path $dd)) { Fail 'Docker is installed but not running. Start it and run this again.' }
    Write-Host 'Starting Docker Desktop...' -ForegroundColor Cyan
    Start-Process $dd
    $deadline = (Get-Date).AddMinutes(3)
    do {
        Start-Sleep -Seconds 3
        docker info *> $null
    } while ($LASTEXITCODE -ne 0 -and (Get-Date) -lt $deadline)
    if ($LASTEXITCODE -ne 0) { Fail 'Docker did not become ready within 3 minutes.' }
}

$compose = @('compose')
if ($Mail) { $compose += @('--profile', 'mail') }

if ($Down) {
    docker @compose down
    exit $LASTEXITCODE
}

# 2. .env with a generated database password on first run
if (-not (Test-Path .env)) {
    $bytes = New-Object byte[] 24
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $pw = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    $lines = Get-Content .env.example | ForEach-Object { if ($_ -match '^POSTGRES_PASSWORD=') { "POSTGRES_PASSWORD=$pw" } else { $_ } }
    [IO.File]::WriteAllLines((Join-Path $PSScriptRoot '.env'), $lines)
    Write-Host 'Created .env with a random database password.' -ForegroundColor Cyan
}

$port = 8000
$m = Select-String -Path .env -Pattern '^\s*PORT=(\d+)' | Select-Object -First 1
if ($m) { $port = [int]$m.Matches[0].Groups[1].Value }
$url = "http://localhost:$port"

# 3. Start. Reuse the existing image and containers; build only if the image is missing (or -Rebuild).
docker image inspect aegis:latest *> $null
$haveImage = ($LASTEXITCODE -eq 0)
if ($Rebuild -or -not $haveImage) {
    Write-Host 'Building the Aegis image (first time only)...' -ForegroundColor Cyan
    docker @compose up --build -d --pull missing
} else {
    Write-Host 'Using the existing image (no rebuild, no download).' -ForegroundColor Cyan
    docker @compose up -d --no-build --pull never
}
if ($LASTEXITCODE -ne 0) { Fail 'docker compose failed, see the output above.' }

# 4. Wait for the app
Write-Host 'Waiting for Aegis to answer...' -ForegroundColor Cyan
$ready = $false
for ($i = 0; $i -lt 90; $i++) {
    try {
        Invoke-WebRequest "$url/api/auth/status" -UseBasicParsing -TimeoutSec 3 | Out-Null
        $ready = $true; break
    } catch { Start-Sleep -Seconds 2 }
}
if (-not $ready) {
    docker @compose logs --tail 40 app
    Fail "Aegis did not respond at $url. Last log lines are above."
}

Write-Host "`n  Aegis is running:  $url" -ForegroundColor Green
if ($Mail) { Write-Host '  Mailpit inbox:     http://localhost:8025' -ForegroundColor Green }
Write-Host "  Stop it with:      .\run.ps1 -Down`n"
if (-not $NoBrowser) { Start-Process $url }
if ($Logs) { docker @compose logs -f app }
