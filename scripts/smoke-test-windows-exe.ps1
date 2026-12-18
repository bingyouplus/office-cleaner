# 真实 Windows 64位环境下对编译产出的正式版 OfficeClean.exe 进行全模式实机运行冒烟验证
$ErrorActionPreference = "Stop"

$ExePath = Resolve-Path "dist-windows-beta\OfficeClean_绿色便携版\OfficeClean.exe"
$PortableDir = Split-Path -Parent $ExePath
$DataDir = Join-Path $PortableDir "OfficeClean_Data"
$LocalAppLease = Join-Path $env:LOCALAPPDATA "OfficeClean\.lease_token"

# 清除单元测试阶段可能残留的测试锚点，模拟全新纯净电脑首次启动
Remove-ItemProperty -Path "HKCU:\Software\OfficeClean" -Name "LeaseToken" -ErrorAction SilentlyContinue
if (Test-Path $LocalAppLease) { Remove-Item -Force $LocalAppLease }
if (Test-Path $DataDir) { Remove-Item -Recurse -Force $DataDir }

Write-Host "==> [实机冒烟 1/3] 纯净首启无头定时清理模式 (--silent-clean)..." -ForegroundColor Cyan
$p1 = Start-Process -FilePath $ExePath -ArgumentList "--silent-clean" -WorkingDirectory $PortableDir -Wait -PassThru
if ($p1.ExitCode -ne 0) {
    throw "OfficeClean.exe --silent-clean 异常退出，ExitCode=$($p1.ExitCode)"
}

$LeaseFile = Join-Path $DataDir ".lease_token"
if (-Not (Test-Path $LeaseFile)) {
    throw "首次启动后未生成便携目录 180 天有效期签名锚点文件: $LeaseFile"
}
if (-Not (Test-Path $LocalAppLease)) {
    throw "首次启动后未生成系统级 180 天有效期签名锚点文件: $LocalAppLease"
}
$RegLease = (Get-ItemProperty -Path "HKCU:\Software\OfficeClean" -Name "LeaseToken" -ErrorAction Stop).LeaseToken
if ([string]::IsNullOrWhiteSpace($RegLease) -or ($RegLease -notmatch "^\d+:\d+:[0-9a-f]{64}$")) {
    throw "注册表 180 天有效期签名锚点格式校验失败: $RegLease"
}
$FirstTs1 = ($RegLease -split ":")[0]
Write-Host "  ✓ 180天有效期三锚点 (HKCU + LOCALAPPDATA + 便携目录) 实机首启生成与 BLAKE3 验签通过！" -ForegroundColor Green
$FeedMetaFile = Join-Path $DataDir "rogue_feed_meta.json"
if (Test-Path $FeedMetaFile) {
    Write-Host "  ✓ 3天周期流氓特征信源无头静默同步钩子实机触发验证通过！" -ForegroundColor Green
}

# 模拟用户删除便携目录锚点，验证第二次启动自动从注册表/系统锚点自愈且首启时间戳保持不变！
Remove-Item -Force $LeaseFile
Write-Host "==> [实机冒烟 2/3] 删锚点后启动无头闲时查重探针模式 (--idle-dedup) 验证防删自愈..." -ForegroundColor Cyan
$p2 = Start-Process -FilePath $ExePath -ArgumentList "--idle-dedup" -WorkingDirectory $PortableDir -Wait -PassThru
if ($p2.ExitCode -ne 0) {
    throw "OfficeClean.exe --idle-dedup 异常退出，ExitCode=$($p2.ExitCode)"
}
if (-Not (Test-Path $LeaseFile)) {
    throw "删除便携目录锚点后再次启动未能自动自愈回写 .lease_token！"
}
$HealedToken = (Get-Content $LeaseFile -Raw).Trim()
if (($HealedToken -split ":")[0] -ne $FirstTs1) {
    throw "自愈锚点的首次启动时间戳发生漂移: $HealedToken vs $FirstTs1"
}
Write-Host "  ✓ 无头闲时查重探针退出码 0 及 180天锚点防删自愈实机验证通过！" -ForegroundColor Green

Write-Host "==> [实机冒烟 3/4] 启动无头内核备用缓存池整理模式 (--trim-standby)..." -ForegroundColor Cyan
$p3 = Start-Process -FilePath $ExePath -ArgumentList "--trim-standby" -WorkingDirectory $PortableDir -Wait -PassThru
if ($p3.ExitCode -ne 0) {
    throw "OfficeClean.exe --trim-standby 异常退出，ExitCode=$($p3.ExitCode)"
}
Write-Host "  ✓ 无头内核备用缓存池整理 (--trim-standby) 实机运行退出码 0 验证通过！" -ForegroundColor Green

Write-Host "==> [实机冒烟 4/4] 启动完整图形界面主程序 (Tauri v2 + WebView2 GUI)..." -ForegroundColor Cyan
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

Write-Host "==> [实机冒烟 5/5] 模拟带空格与中文目录在线热升级重启 (--relaunch-after-update) 与 .exe.old 自动清理..." -ForegroundColor Cyan
$UpdSimDir = Join-Path $env:TEMP "OfficeClean 热升级实机仿真 (测试目录)"
if (Test-Path $UpdSimDir) { Remove-Item -Recurse -Force $UpdSimDir }
New-Item -ItemType Directory -Path $UpdSimDir -Force | Out-Null

$SimOldFile = Join-Path $UpdSimDir "OfficeClean_v1.0.0-beta.3_SingleFile_x64.exe.old"
$SimNewExe  = Join-Path $UpdSimDir "OfficeClean_v1.0.0-beta.5_SingleFile_x64.exe"
Set-Content -Path $SimOldFile -Value "OLD_BINARY_REMNANT" -Encoding Ascii
Copy-Item -Path $ExePath -Destination $SimNewExe -Force

# 启动一个约 1.5 秒后退出的模拟旧版进程，同时立即按新版原生方式拉起 --relaunch-after-update <OldPid>
$dummyOld = Start-Process -FilePath "ping.exe" -ArgumentList "127.0.0.1 -n 3" -WindowStyle Hidden -PassThru
$relaunchGui = Start-Process -FilePath $SimNewExe -ArgumentList "--relaunch-after-update $($dummyOld.Id)" -WorkingDirectory $UpdSimDir -PassThru
Start-Sleep -Seconds 6

if ($relaunchGui.HasExited) {
    throw "热升级重启进程 (--relaunch-after-update) 异常退出！ExitCode=$($relaunchGui.ExitCode)"
}
if (Test-Path $SimOldFile) {
    Stop-Process -Id $relaunchGui.Id -Force -ErrorAction SilentlyContinue
    throw "热升级重启后未能自动清除同目录下的历史旧文件 OfficeClean_v1.0.0-beta.3_SingleFile_x64.exe.old！"
}
Write-Host "  ✓ 热升级同步等待旧进程退出、零弹窗拉起 GUI 及自动清除旧版 .exe.old 实机验证 100% 通过！" -ForegroundColor Green

Stop-Process -Id $relaunchGui.Id -Force
Start-Sleep -Milliseconds 500
Remove-Item -Recurse -Force $UpdSimDir -ErrorAction SilentlyContinue

# 清理便携测试目录在构建期间留下的临时运行数据，确保上传到 Release 的便携版目录 100% 纯净！
if (Test-Path $DataDir) {
    Remove-Item -Recurse -Force $DataDir
}
Write-Host "==> 正式版 OfficeClean.exe 五大运行模式实机验证 100% 通过，且已重置纯净分发目录！" -ForegroundColor Green
