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
} catch {
    Write-Host "Docker Desktop is installed but is not running." -ForegroundColor White
    Write-Host "Start Docker Desktop and run this script again."
    exit 1
}

if (-not (Get-Command ollama -ErrorAction SilentlyContinue)) {
    Write-Host "Ollama is required but was not found." -ForegroundColor White
    Write-Host "Install Ollama from https://ollama.com/download/windows and run this script again."
    Write-Host "No software was installed automatically."
    exit 1
}

$OllamaProcess = Get-Process -Name "ollama" -ErrorAction SilentlyContinue
if (-not $OllamaProcess) {
    Write-Host "Starting the local Ollama service..."
    Start-Process -FilePath "ollama" -ArgumentList "serve" -WindowStyle Hidden
    Start-Sleep -Seconds 3
}

Write-Host "Checking the local model..."
$InstalledModels = ollama list 2>$null | Out-String
if ($InstalledModels -notmatch "qwen2\.5-coder:3b") {
    Write-Host "Downloading qwen2.5-coder:3b. This one-time step requires internet access."
    ollama pull qwen2.5-coder:3b
}

if (-not (Test-Path -LiteralPath ".env")) {
    Copy-Item -LiteralPath ".env.example" -Destination ".env"
    Write-Host "Created local configuration from .env.example."
}

Write-Host "Building the restricted SecureLens container..."
docker compose build

Write-Host ""
Write-Host "Setup completed." -ForegroundColor Magenta
Write-Host "Run .\start.ps1 or double-click start.bat to launch SecureLens."
