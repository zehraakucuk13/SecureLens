[CmdletBinding()]
param(
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $ProjectRoot

Write-Host "Starting SecureLens..." -ForegroundColor Magenta

function Get-DockerEngineType {
    try {
        $EngineType = docker info --format "{{.OSType}}" 2>$null
        if ($LASTEXITCODE -eq 0) {
            return ([string]$EngineType).Trim()
        }
    } catch {
        # Docker can write to stderr while the engine is starting.
    }
}

$Docker = Get-Command docker -ErrorAction SilentlyContinue
if (-not $Docker) {
    throw "Docker CLI was not found. Install Docker Desktop, then open a new terminal and run setup.ps1."
}

$EngineType = Get-DockerEngineType
if (-not $EngineType) {
    Write-Host "Waiting for the Docker Desktop Linux engine..."
    if (-not (Get-Process -Name "Docker Desktop" -ErrorAction SilentlyContinue)) {
        $DockerApplication = if ($Docker.CommandType -eq "Alias") { $Docker.ResolvedCommand } else { $Docker }
        $Desktop = @(
            if ($DockerApplication.CommandType -eq "Application") {
                Join-Path (Split-Path -Parent $DockerApplication.Source) "..\..\Docker Desktop.exe"
            }
            Join-Path $env:ProgramFiles "Docker\Docker\Docker Desktop.exe"
            Join-Path $env:LOCALAPPDATA "Programs\DockerDesktop\Docker Desktop.exe"
        ) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if (-not $Desktop) {
            throw "Docker Desktop could not be located. Open it from the Start menu, then run start.bat again."
        }
        Start-Process -FilePath $Desktop -WindowStyle Hidden
    }

    $Deadline = [DateTime]::UtcNow.AddMinutes(2)
    do {
        Start-Sleep -Seconds 2
        $EngineType = Get-DockerEngineType
    } until ($EngineType -or [DateTime]::UtcNow -ge $Deadline)
}

if (-not $EngineType) {
    throw "Docker did not become ready within two minutes. Check Docker Desktop for prompts or errors, then run start.bat again."
}
if ($EngineType -ne "linux") {
    throw "SecureLens requires Linux containers. Switch Docker Desktop to Linux containers, then run start.bat again."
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
