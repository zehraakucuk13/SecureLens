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

docker compose up --detach --no-build --pull never --wait --wait-timeout 60
if ($LASTEXITCODE -ne 0) {
    throw "SecureLens could not start. Check Docker, the prepared securelens:local image, and the Compose output."
}

$Binding = docker compose port securelens 8000
if ($LASTEXITCODE -ne 0 -or [string]$Binding -notmatch ':(\d+)\s*$') {
    throw "Could not determine the published SecureLens port."
}
$Url = "http://127.0.0.1:$($Matches[1])"

$Health = Invoke-RestMethod -Uri "$Url/api/health" -TimeoutSec 5
if ($Health.ai_enabled -and -not $Health.ollama.reachable -and
    (Get-Command ollama -ErrorAction SilentlyContinue) -and
    -not (Get-Process -Name "ollama" -ErrorAction SilentlyContinue)) {
    $SavedCloud = $env:OLLAMA_NO_CLOUD
    try {
        $env:OLLAMA_NO_CLOUD = "1"
        Start-Process -FilePath "ollama" -ArgumentList "serve" -WindowStyle Hidden
    } finally {
        $env:OLLAMA_NO_CLOUD = $SavedCloud
    }
    for ($Attempt = 0; $Attempt -lt 5; $Attempt++) {
        Start-Sleep -Seconds 1
        $Health = Invoke-RestMethod -Uri "$Url/api/health" -TimeoutSec 5
        if ($Health.ollama.reachable) { break }
    }
}

Write-Host "SecureLens is available at $Url" -ForegroundColor Magenta
if ($Health.ai_enabled -and -not $Health.ollama.reachable) {
    Write-Warning "The WebUI is ready. Ollama is unreachable; only static and RAG analysis are available."
} elseif ($Health.ai_enabled -and -not $Health.ollama.model_available) {
    Write-Warning "The WebUI is ready. The configured model $($Health.ollama.model) is missing."
}
Write-Host "Use .\stop.ps1 to stop the local application."
if (-not $NoBrowser) {
    Start-Process $Url
}
