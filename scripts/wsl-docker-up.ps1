# 在 Windows 登录后启动 WSL2 里的 Docker，并用一个常驻 WSL 会话保持容器运行。
# 由启动文件夹中的快捷方式调用；不需要管理员权限。
[CmdletBinding()]
param(
    [string]$Distro = "Ubuntu",
    [string]$RepoPath = (Split-Path -Parent $PSScriptRoot),
    [switch]$Prod
)

$ErrorActionPreference = "Stop"

function Invoke-Wsl {
    param([string]$Command)
    & wsl.exe -d $Distro -u root -e bash -lc $Command
    if ($LASTEXITCODE -ne 0) {
        throw "WSL 命令失败（exit $LASTEXITCODE）：$Command"
    }
}

$wslRepo = (& wsl.exe -d $Distro -u root -e wslpath -a $RepoPath).Trim()
if (-not $wslRepo) {
    throw "无法解析 WSL 路径：$RepoPath"
}

while ($true) {
    try {
        Invoke-Wsl "service docker start >/dev/null 2>&1 || true"

        $ready = $false
        for ($i = 0; $i -lt 30; $i++) {
            & wsl.exe -d $Distro -u root -e docker info *> $null
            if ($LASTEXITCODE -eq 0) {
                $ready = $true
                break
            }
            Start-Sleep -Seconds 1
        }
        if (-not $ready) {
            throw "Docker daemon 未在 30 秒内就绪"
        }

        if ($Prod) {
            Invoke-Wsl "cd '$wslRepo' && docker compose -f docker-compose.prod.yml up -d"
        }
        else {
            Invoke-Wsl "cd '$wslRepo' && docker compose -f docker-compose.yml -f docker-compose.wsl.yml --profile mcp up -d"
        }

        # 这个前台进程让 WSL 发行版保持运行；退出后外层循环会自动重启。
        Invoke-Wsl "exec sleep infinity"
    }
    catch {
        Write-Warning $_.Exception.Message
        Start-Sleep -Seconds 10
    }
}
