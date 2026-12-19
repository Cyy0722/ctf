# 启用 WSL2 并安装 Ubuntu（需要管理员权限，装完需重启）
# 用法：右键“使用 PowerShell 运行”
$ErrorActionPreference = "Stop"
Write-Host "== 检查 WSL ==" -ForegroundColor Cyan
try { wsl.exe --status } catch { Write-Host "WSL 未启用，开始安装" }

if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    Write-Host "启用 WSL 功能..." -ForegroundColor Yellow
    dism.exe /online /enable-feature /featurename:Microsoft-Windows-Subsystem-Linux /all /norestart
    dism.exe /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart
    Write-Host "需要重启后再运行本脚本。" -ForegroundColor Yellow
    exit 0
}

$dists = (wsl.exe -l -q) -split "`r?`n" | Where-Object { $_.Trim() -ne "" }
if (-not $dists) {
    Write-Host "安装 Ubuntu..." -ForegroundColor Yellow
    wsl.exe --install -d Ubuntu
    Write-Host "装完请设置用户名密码，然后重启终端。" -ForegroundColor Yellow
    exit 0
}

Write-Host "已安装的发行版： $($dists -join ', ')" -ForegroundColor Green
Write-Host "检查 bash / python3 ..."
wsl.exe bash -c "command -v bash && command -v python3 && python3 -V"
Write-Host "完成。回到 pwnkit 目录执行： pwnkit.cmd doctor" -ForegroundColor Green
