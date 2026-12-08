param(
    [string]$RepoPath = (Split-Path -Parent $PSScriptRoot),
    [switch]$Prod,
    [switch]$Remove,
    [string]$Name = "EcommerceComplianceMcp"
)

$ErrorActionPreference = "Stop"
$runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"

if ($Remove) {
    if (Get-ItemProperty -Path $runKey -Name $Name -ErrorAction SilentlyContinue) {
        Remove-ItemProperty -Path $runKey -Name $Name
        Write-Output "removed=$Name"
    }
    else {
        Write-Output "not-found=$Name"
    }
    return
}

$launcher = Join-Path $RepoPath "scripts\wsl-docker-up.ps1"
if (-not (Test-Path -LiteralPath $launcher)) {
    throw "Launcher not found: $launcher"
}

$powershell = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
$arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$launcher`""
if ($Prod) {
    $arguments += " -Prod"
}
$command = "`"$powershell`" $arguments"

if (-not (Test-Path -LiteralPath $runKey)) {
    New-Item -Path $runKey -Force | Out-Null
}
New-ItemProperty -Path $runKey -Name $Name -Value $command -PropertyType String -Force | Out-Null

Write-Output "installed=$Name"
Write-Output "command=$command"
Write-Output "note=run at next user logon; test now with: $command"
