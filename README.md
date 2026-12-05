# 办公清道夫 OfficeClean (Beta v0.1.0)

专为高频使用 **AutoCAD（及中望/浩辰CAD）、WPS Office、Microsoft Office** 的办公人员设计的 **Windows C 盘安全定期清理工具**，基于 **Rust + Tauri v2 + React** 构建。

---

## 核心特性（Beta 版）

1. **办公原件零误删硬隔离**
   - 底层安全引擎硬编码锁定保护 `.dwg / .dxf / .ctb / .docx / .xlsx / .pptx / .wps / .et / .dps / .pdf / .pst / .ost` 等全部图纸、文档、打印样式与邮件数据，即便用户将正式文件临时解压在 `%TEMP%` 也绝不删除。
   - 自动保护正在编辑时的隐藏锁文件（`~$*.docx`、`*.dwl`、`*.dwl2`）。
2. **CAD / WPS / Office 专项深度适配**
   - **CAD 专项**：安全清理退出后残留的 `.ac$` 交换碎片、Autodesk WebServices/CER 崩溃日志；对 `.sv$` 自动保存快照默认保留最近 7 天（仅作为谨慎项可选清理）。
   - **WPS 专项**：清理 `WPS Office\cache`、`ksohtml`、`logs`；对 `office6\backup` 历史备份默认保留近 14 天。
   - **Office 专项**：清理 `Wef` 加载项缓存、`OTele` 遥测日志；对 `UnsavedFiles` 自动恢复残留保留近 14 天。
   - **办公沟通与浏览器**：仅定向清理 Edge/Chrome 静态网页缓存及微信/企微/钉钉/飞书小程序与 CEF 缓存，**绝不触碰账号密码、Cookie 登录态与聊天记录**。
   - **系统与显卡缓存**：`%TEMP%` 过期垃圾、CrashDumps 崩溃转储、DirectX / NVIDIA / AMD 着色器缓存、C 盘回收站。
3. **进程占用自动避让锁**
   - 实时检测 `acad.exe`、`wps.exe`、`winword.exe`、`excel.exe` 等进程；软件运行期间自动触发保护提醒，后台定时清理自动跳过正在运行的办公软件。
4. **0 常驻内存的定期自动清理**
   - 对接 **Windows 原生任务计划程序（Task Scheduler）**（UTF-16LE XML + `LeastPrivilege` 免管理员弹窗注册 + `StartWhenAvailable` 关机错过时间开机自动补执行）。
   - 定时触发时以 `office-cleaner.exe --silent-clean` 纯 Rust 无窗口模式毫秒级执行，不启动 WebView 界面，不打扰画图与办公。
5. **同时支持「绿色单文件」与「轻量安装包」双形态**
   - **绿色便携单文件**：编译生成的 `office-cleaner.exe` 已内嵌全部前端界面与规则库（约 6~9 MB）；同目录放置 `portable.flag` 即进入纯绿色模式，且内置**定时任务路径漂移自动检测与一键修复**。
   - **NSIS 安装包**：支持当前用户免 UAC 一键安装至固定目录（`%LOCALAPPDATA%\Programs\OfficeClean`），彻底消除文件被随手移动导致定时清理失效的问题。

---

## 在 Windows 系统上的开发环境准备与调试步骤

将整个 `office-cleaner` 文件夹复制到 Windows 10 / Windows 11 电脑后，按以下步骤即可直接运行调试与打包：

### 1. 环境依赖（若尚未安装）
1. **Node.js**（推荐 v20 或 v22 LTS）：`https://nodejs.org/`
2. **Rust 工具链** + **Visual Studio C++ Build Tools**：
   - 安装 [Visual Studio C++ 生成工具](https://visualstudio.microsoft.com/zh-hans/visual-cpp-build-tools/)（勾选「使用 C++ 的桌面开发」）。
   - 安装 Rust：`https://rustup.rs/`（默认 `x86_64-pc-windows-msvc`）。
3. **WebView2 Runtime**：Windows 10（新版）和 Windows 11 系统已原生自带，无需额外安装。

### 2. 本地启动开发调试模式（热更新）
在项目根目录打开 PowerShell 或终端：
```powershell
# 安装前端依赖
npm install

# 启动 Tauri 桌面窗口调试（前端修改实时热更新，Rust 修改自动重编译）
npm run tauri:dev
```

### 3. 单独测试后台静默清理命令行模式
编译后可在终端验证任务计划程序调用的无窗口静默模式：
```powershell
.\src-tauri\target\debug\office-cleaner.exe --silent-clean
```
并在 Windows「任务计划程序 (`taskschd.msc`)」中查看名为 `OfficeClean_AutoCleanup` 的计划任务。

### 4. 一键打包「绿色单文件 + NSIS 安装包」双版本
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-windows-release.ps1
```
打包完成后会在项目根目录下的 `dist-windows-beta/` 生成：
- `OfficeClean_绿色便携版\OfficeClean.exe`（纯单文件可执行程序 + `portable.flag`）
- `OfficeClean_0.1.0-beta.1_x64-setup.exe`（NSIS 中文安装包）

---

## 目录结构说明

```text
office-cleaner/
├── src/                        # React + TypeScript 前端界面
│   ├── App.tsx                 # 四大核心视图（一键清理 / 定期任务 / 空间诊断 / 日志白名单）
│   ├── api.ts                  # Tauri IPC 调用封装
│   ├── types.ts                # 前后端对齐的数据结构定义
│   ├── utils.ts                # 字节格式化、分类与安全等级元数据
│   └── styles.css              # Windows 11 办公清爽风格样式
├── src-tauri/                  # Rust 核心后端与 Tauri v2 配置
│   ├── src/
│   │   ├── main.rs             # 入口：区分 GUI 模式与 `--silent-clean` 静默清理模式
│   │   ├── lib.rs              # Tauri Command 注册与异步线程调度
│   │   ├── rules.rs            # CAD / WPS / Office 专项声明式规则与后缀硬保护黑名单
│   │   ├── scanner.rs          # 环境变量/通配路径展开、安全过滤、C盘大文件扫描
│   │   ├── cleaner.rs          # 回收站分批清理 / 直接清理、运行进程避让锁
│   │   ├── scheduler.rs        # Windows `schtasks` UTF-16LE XML 无黑框注册与路径漂移检测
│   │   ├── system.rs           # C盘容量、进程检测、Win32 回收站 API、办公目录搬家顾问
│   │   ├── config.rs           # 绿色便携/标准模式配置与清理日志持久化
│   │   └── models.rs           # Rust 端数据模型
│   ├── capabilities/default.json
│   ├── icons/                  # 应用图标 (RGBA PNG + Windows ICO)
│   ├── Cargo.toml
│   └── tauri.conf.json         # 单文件与 NSIS currentUser 安装包配置
└── scripts/
    ├── generate-icons.mjs      # 零外部依赖图标生成脚本
    └── build-windows-release.ps1 # Windows 双形态产物打包脚本
```
