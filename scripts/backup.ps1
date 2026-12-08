param(
    [string]$RepoPath = (Split-Path -Parent $PSScriptRoot),
    [string]$OutputDir = "",
    [int]$Keep = 7,
    [switch]$IncludeSecrets
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $RepoPath)) {
    throw "RepoPath not found: $RepoPath"
}
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $RepoPath "backups"
}
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$stage = Join-Path $env:TEMP "ecom-backup-$stamp"
New-Item -ItemType Directory -Force -Path $stage | Out-Null

try {
    foreach ($name in @("docker-compose.yml", "docker-compose.prod.yml", "docker-compose.wsl.yml", "Dockerfile", "README.md")) {
        $src = Join-Path $RepoPath $name
        if (Test-Path -LiteralPath $src) {
            Copy-Item -LiteralPath $src -Destination $stage
        }
    }
    foreach ($name in @("rules", "deploy", "docs")) {
        $src = Join-Path $RepoPath $name
        if (Test-Path -LiteralPath $src) {
            Copy-Item -LiteralPath $src -Destination $stage -Recurse
        }
    }
    $example = Join-Path $RepoPath ".env.example"
    if (Test-Path -LiteralPath $example) {
        Copy-Item -LiteralPath $example -Destination $stage
    }
    if ($IncludeSecrets) {
        $envFile = Join-Path $RepoPath ".env"
        if (-not (Test-Path -LiteralPath $envFile)) {
            throw "-IncludeSecrets was set but .env does not exist"
        }
        Copy-Item -LiteralPath $envFile -Destination $stage
    }

    $zip = Join-Path $OutputDir "ecommerce-compliance-backup-$stamp.zip"
    Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip -CompressionLevel Optimal
    $size = [math]::Round((Get-Item -LiteralPath $zip).Length / 1KB, 1)
    Write-Output "backup=$zip size_kb=$size secrets=$([bool]$IncludeSecrets)"

    $old = Get-ChildItem -LiteralPath $OutputDir -Filter "ecommerce-compliance-backup-*.zip" |
        Sort-Object LastWriteTime -Descending |
        Select-Object -Skip $Keep
    foreach ($item in $old) {
        Remove-Item -LiteralPath $item.FullName -Force
        Write-Output "pruned=$($item.FullName)"
    }
}
finally {
    if (Test-Path -LiteralPath $stage) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
