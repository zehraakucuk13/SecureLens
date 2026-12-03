[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $ProjectRoot

docker compose down
if ($LASTEXITCODE -ne 0) { throw "SecureLens could not stop. Check the Docker Compose output." }
Write-Host "SecureLens has stopped. Local reports remain in the Docker volume." -ForegroundColor Magenta
