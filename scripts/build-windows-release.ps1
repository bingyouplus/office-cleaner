# Windows 一键编译并整理「绿色单文件版 + 标准安装包版」双产物脚本
# 用法（在项目根目录 PowerShell 执行）：
#   powershell -ExecutionPolicy Bypass -File .\scripts\build-windows-release.ps1

$ErrorActionPreference = "Stop"

Write-Host "==> [1/3] 开始构建前端与 Tauri Release 产物..." -ForegroundColor Cyan
npm run tauri:build

$ReleaseDir = "dist-windows-beta"
$PortableDir = Join-Path $ReleaseDir "OfficeClean_绿色便携版"
New-Item -ItemType Directory -Force -Path $PortableDir | Out-Null

Write-Host "==> [2/3] 提取绿色单文件版..." -ForegroundColor Cyan
$RawExe = "src-tauri\target\release\office-cleaner.exe"
if (-Not (Test-Path $RawExe)) {
    throw "未找到编译产物: $RawExe"
}
Copy-Item $RawExe -Destination (Join-Path $PortableDir "OfficeClean.exe") -Force
Set-Content -Path (Join-Path $PortableDir "portable.flag") -Value "Keep config and logs in local OfficeClean_Data folder" -Encoding UTF8

Write-Host "==> [3/3] 提取 NSIS 标准安装包..." -ForegroundColor Cyan
$NsisDir = "src-tauri\target\release\bundle\nsis"
if (Test-Path $NsisDir) {
    Get-ChildItem -Path $NsisDir -Filter "*-setup.exe" | ForEach-Object {
        Copy-Item $_.FullName -Destination (Join-Path $ReleaseDir $_.Name) -Force
    }
}

Write-Host ""
Write-Host "构建完成！双形态产物已输出至 $ReleaseDir 目录：" -ForegroundColor Green
Write-Host "  1. 绿色便携版（单 exe + portable.flag）：$PortableDir\OfficeClean.exe"
Write-Host "  2. 标准安装包（支持自动固定目录与开始菜单卸载）：$ReleaseDir\*-setup.exe"
