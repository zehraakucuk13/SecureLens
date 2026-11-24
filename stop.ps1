[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $ProjectRoot

docker compose down
Write-Host "SecureLens has stopped. Local reports remain in the Docker volume." -ForegroundColor Magenta
