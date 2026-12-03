[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $ProjectRoot

Write-Host ""
Write-Host "SecureLens setup" -ForegroundColor Magenta
Write-Host "Preparing the offline local security auditor." -ForegroundColor White
Write-Host ""

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Host "Docker Desktop is required but was not found." -ForegroundColor White
    Write-Host "Install Docker Desktop, start it, and run this script again."
    exit 1
}

try {
    docker info *> $null
    if ($LASTEXITCODE -ne 0) { throw "Docker did not respond." }
} catch {
    Write-Host "Docker Desktop is installed but is not running." -ForegroundColor White
    Write-Host "Start Docker Desktop and run this script again."
    exit 1
}

if (-not (Test-Path -LiteralPath ".env")) {
    Copy-Item -LiteralPath ".env.example" -Destination ".env"
    Write-Host "Created local configuration from .env.example."
}

$ConfigJson = docker compose config --format json
if ($LASTEXITCODE -ne 0) { throw "Could not resolve the Docker Compose configuration." }
$Runtime = ($ConfigJson | Out-String | ConvertFrom-Json).services.securelens.environment
if ([string]$Runtime.AI_ENABLED -notmatch '^(0|false|no|off)$') {
    $Model = ([string]$Runtime.OLLAMA_MODEL).Trim()
    if ($Model -match '(:cloud|-cloud)$') { throw "Select a locally installed model in OLLAMA_MODEL." }
    if ($Model -notmatch ':[^/]+$') { $Model = "$($Model):latest" }
    $OllamaPort = ([uri]$Runtime.OLLAMA_URL).Port
    $TagsUrl = "http://127.0.0.1:$OllamaPort/api/tags"
    $SavedHost = $env:OLLAMA_HOST
    $SavedCloud = $env:OLLAMA_NO_CLOUD
    try {
        $env:OLLAMA_HOST = "127.0.0.1:$OllamaPort"
        $env:OLLAMA_NO_CLOUD = "1"
        $Tags = $null
        try { $Tags = Invoke-RestMethod -Uri $TagsUrl -TimeoutSec 2 } catch {}
        if ($null -eq $Tags -and -not (Get-Process -Name "ollama" -ErrorAction SilentlyContinue)) {
            if (-not (Get-Command ollama -ErrorAction SilentlyContinue)) {
                throw "Ollama is required. Install and start Ollama, then run setup again."
            }
            Write-Host "Starting the local Ollama service..."
            Start-Process -FilePath "ollama" -ArgumentList "serve" -WindowStyle Hidden
            for ($Attempt = 0; $Attempt -lt 10; $Attempt++) {
                try {
                    $Tags = Invoke-RestMethod -Uri $TagsUrl -TimeoutSec 2
                    break
                } catch { Start-Sleep -Seconds 1 }
            }
        }
        if ($null -eq $Tags) { throw "Ollama is not responding at $TagsUrl." }
        $InstalledModels = $Tags.models | Where-Object { -not $_.remote_host -and -not $_.remote_model }
        if ($Model -cnotin $InstalledModels.name) {
            if (-not (Get-Command ollama -ErrorAction SilentlyContinue)) {
                throw "The model $Model is missing and the Ollama CLI is unavailable."
            }
            Write-Host "Downloading $Model. This one-time step requires internet access."
            ollama pull $Model
            if ($LASTEXITCODE -ne 0) { throw "Ollama could not download $Model." }
        }
    } finally {
        $env:OLLAMA_HOST = $SavedHost
        $env:OLLAMA_NO_CLOUD = $SavedCloud
    }
}

Write-Host "Building the restricted SecureLens container..."
docker compose build
if ($LASTEXITCODE -ne 0) { throw "SecureLens could not build the Docker image." }

Write-Host ""
Write-Host "Setup completed." -ForegroundColor Magenta
Write-Host "Run .\start.ps1 or double-click start.bat to launch SecureLens."
