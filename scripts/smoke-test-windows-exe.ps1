# 真实 Windows 64位环境下对编译产出的正式版 OfficeClean.exe 进行全模式实机运行冒烟验证
$ErrorActionPreference = "Stop"

$ExePath = Resolve-Path "dist-windows-beta\OfficeClean_绿色便携版\OfficeClean.exe"
$PortableDir = Split-Path -Parent $ExePath
$DataDir = Join-Path $PortableDir "OfficeClean_Data"

Write-Host "==> [实机冒烟 1/3] 启动无头定时清理模式 (--silent-clean)..." -ForegroundColor Cyan
$p1 = Start-Process -FilePath $ExePath -ArgumentList "--silent-clean" -WorkingDirectory $PortableDir -Wait -PassThru
if ($p1.ExitCode -ne 0) {
    throw "OfficeClean.exe --silent-clean 异常退出，ExitCode=$($p1.ExitCode)"
}

$LeaseFile = Join-Path $DataDir ".lease_token"
if (-Not (Test-Path $LeaseFile)) {
    throw "首次启动后未生成本地 180 天有效期签名锚点文件: $LeaseFile"
}
$RegLease = (Get-ItemProperty -Path "HKCU:\Software\OfficeClean" -Name "LeaseToken" -ErrorAction Stop).LeaseToken
if ([string]::IsNullOrWhiteSpace($RegLease) -or ($RegLease -notmatch "^\d+:\d+:[0-9a-f]{64}$")) {
    throw "注册表 180 天有效期签名锚点格式校验失败: $RegLease"
}
Write-Host "  ✓ 180天有效期双锚点 (注册表 HKCU + 本地签名文件) 实机生成与 BLAKE3 签名格式验证通过！" -ForegroundColor Green

Write-Host "==> [实机冒烟 2/3] 启动无头闲时查重探针模式 (--idle-dedup)..." -ForegroundColor Cyan
$p2 = Start-Process -FilePath $ExePath -ArgumentList "--idle-dedup" -WorkingDirectory $PortableDir -Wait -PassThru
if ($p2.ExitCode -ne 0) {
    throw "OfficeClean.exe --idle-dedup 异常退出，ExitCode=$($p2.ExitCode)"
}
Write-Host "  ✓ 无头闲时查重探针实机运行退出码 0 验证通过！" -ForegroundColor Green

Write-Host "==> [实机冒烟 3/3] 启动完整图形界面主程序 (Tauri v2 + WebView2 GUI)..." -ForegroundColor Cyan
$gui = Start-Process -FilePath $ExePath -WorkingDirectory $PortableDir -PassThru
Start-Sleep -Seconds 6
if ($gui.HasExited) {
    throw "OfficeClean.exe 图形界面主程序启动后闪退！ExitCode=$($gui.ExitCode)"
}
$gui.Refresh()
$memMb = [math]::Round($gui.WorkingSet64 / 1MB, 2)
Write-Host "  ✓ OfficeClean.exe GUI 主进程稳定存活运行中 (PID=$($gui.Id), 实测主进程工作集内存=${memMb} MB)！" -ForegroundColor Green

Stop-Process -Id $gui.Id -Force
Start-Sleep -Milliseconds 500
# 清理便携测试目录在构建期间留下的临时运行数据，确保上传到 Release 的便携版目录 100% 纯净！
if (Test-Path $DataDir) {
    Remove-Item -Recurse -Force $DataDir
}
Write-Host "==> 正式版 OfficeClean.exe 三大运行模式实机验证 100% 通过，且已重置纯净分发目录！" -ForegroundColor Green
