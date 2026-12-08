[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

function Confirm-Disconnected {
    param([string]$Stage)
    $Adapters = @(Get-NetAdapter -Physical -ErrorAction Stop)
    Write-Host "$Stage physical adapters:"
    foreach ($Adapter in $Adapters) {
        Write-Host "  $($Adapter.Name): $($Adapter.Status)"
    }
    if ($Adapters.Status -contains "Up") {
        throw "A physical network adapter is still connected. Turn off Wi-Fi and unplug any Ethernet cable."
    }
}

$Log = Join-Path $PSScriptRoot "data\offline-test-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"
Start-Transcript -Path $Log | Out-Null
$Result = 1
try {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        $DockerCli = @(
            (Join-Path $env:LOCALAPPDATA "Programs\DockerDesktop\resources\bin\docker.exe")
            (Join-Path $env:ProgramFiles "Docker\Docker\resources\bin\docker.exe")
        ) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if (-not $DockerCli) { throw "Docker Desktop executable could not be found." }
        Set-Alias -Name docker -Value $DockerCli
    }
    if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
        throw "Python is required for the CPU acceptance tests."
    }

    $ComposeJson = docker compose config --format json
    if ($LASTEXITCODE -ne 0) { throw "Could not read the local Compose configuration." }
    $Service = ($ComposeJson | Out-String | ConvertFrom-Json).services.securelens
    $WebPort = ($Service.ports | Where-Object { $_.target -eq 8000 } | Select-Object -First 1).published
    docker image inspect $Service.image --format "{{.Id}}" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Docker must be running with the prepared SecureLens image." }
    Write-Host "Cached Docker image ready: $($Service.image)"

    [void](Read-Host "Turn off Wi-Fi and disconnect any Ethernet cable. Keep Docker and Ollama running, then press Enter")
    Confirm-Disconnected "Before startup"

    $Running = docker compose ps -q --status running securelens
    if ($LASTEXITCODE -ne 0) { throw "Could not check the SecureLens container." }
    if ($Running) {
        $History = Invoke-RestMethod "http://127.0.0.1:$WebPort/api/scans?limit=100" -TimeoutSec 5
        if ($History.scans | Where-Object { $_.status -in "queued", "running" }) {
            throw "Wait for the current SecureLens scans to finish before restarting the container."
        }
        docker compose stop securelens
        if ($LASTEXITCODE -ne 0) { throw "Could not stop the SecureLens container for the offline startup check." }
    }

    .\start.ps1 -NoBrowser
    $env:SECURELENS_LIVE_TEST = "1"
    $env:SECURELENS_TEST_PORT = [string]$WebPort
    $env:SECURELENS_TEST_OLLAMA_PORT = [string]([uri]$Service.environment.OLLAMA_URL).Port
    $ErrorActionPreference = "Continue"
    python -B -m unittest discover -s tests -p test_live_delivery.py -v 2>&1 |
        ForEach-Object { Write-Host $_ }
    $Result = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    Confirm-Disconnected "After tests"
    Write-Host "Acceptance test exit code: $Result"
} catch {
    Write-Host $_.Exception.Message
    $Result = 1
} finally {
    Stop-Transcript | Out-Null
    Write-Host "Report: $Log"
}
exit $Result
