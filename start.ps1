[CmdletBinding()]
param(
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $ProjectRoot

Write-Host "Starting SecureLens..." -ForegroundColor Magenta

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Host "Docker Desktop is not installed. Run setup.ps1 after installing it."
    exit 1
}

try {
    docker info *> $null
} catch {
    Write-Host "Docker Desktop is not running. Start it and try again."
    exit 1
}

if (-not (Get-Command ollama -ErrorAction SilentlyContinue)) {
    Write-Host "Ollama is not installed. Run setup.ps1 for instructions."
    exit 1
}

if (-not (Get-Process -Name "ollama" -ErrorAction SilentlyContinue)) {
    Start-Process -FilePath "ollama" -ArgumentList "serve" -WindowStyle Hidden
    Start-Sleep -Seconds 3
}

$InstalledModels = ollama list 2>$null | Out-String
if ($InstalledModels -notmatch "qwen2\.5-coder:3b") {
    Write-Host "The required qwen2.5-coder:3b model is missing. Run setup.ps1 while online."
    exit 1
}

docker compose up --detach --build

$Port = 8765
if (Test-Path -LiteralPath ".env") {
    $PortLine = Get-Content -LiteralPath ".env" | Where-Object { $_ -match '^SECURELENS_PORT=' } | Select-Object -First 1
    if ($PortLine) { $Port = [int](($PortLine -split '=', 2)[1]) }
}
$Url = "http://localhost:$Port"

for ($Attempt = 0; $Attempt -lt 30; $Attempt++) {
    try {
        $Response = Invoke-WebRequest -Uri "$Url/api/config" -UseBasicParsing -TimeoutSec 2
        if ($Response.StatusCode -eq 200) { break }
    } catch {
        Start-Sleep -Seconds 1
    }
}

Write-Host "SecureLens is available at $Url" -ForegroundColor Magenta
Write-Host "Use .\stop.ps1 to stop the local application."
if (-not $NoBrowser) {
    Start-Process $Url
}
