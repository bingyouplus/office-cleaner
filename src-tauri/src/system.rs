use crate::config::resolve_data_dir;
use crate::models::{DiskSpaceInfo, OfficeStorageAdvisorItem, RunningAppAlert};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use sysinfo::{Disks, ProcessesToUpdate, System};
use walkdir::WalkDir;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

/// 获取 C 盘空间使用详情及当前运行模式
pub fn get_c_drive_info() -> DiskSpaceInfo {
    let disks = Disks::new_with_refreshed_list();
    let mut total_bytes: u64 = 0;
    let mut available_bytes: u64 = 0;
    let mut found_drive = "C:\\".to_string();

    for disk in &disks {
        let mount = disk.mount_point().to_string_lossy().to_uppercase();
        if mount.starts_with("C:") {
            total_bytes = disk.total_space();
            available_bytes = disk.available_space();
            found_drive = disk.mount_point().to_string_lossy().to_string();
            break;
        }
    }

    // 兜底：若在非标准挂载环境未匹配到 C:，取第一块主磁盘
    if total_bytes == 0 {
        if let Some(first) = disks.iter().next() {
            total_bytes = first.total_space();
            available_bytes = first.available_space();
            found_drive = first.mount_point().to_string_lossy().to_string();
        }
    }

    let used_bytes = total_bytes.saturating_sub(available_bytes);
    let used_percent = if total_bytes > 0 {
        (used_bytes as f64 / total_bytes as f64) * 100.0
    } else {
        0.0
    };

    let (data_dir, is_portable_mode) = resolve_data_dir();
    let current_exe_path = std::env::current_exe()
        .map(|p| {
            p.to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_string()
        })
        .unwrap_or_default();

    DiskSpaceInfo {
        drive: found_drive,
        total_bytes,
        available_bytes,
        used_bytes,
        used_percent: (used_percent * 10.0).round() / 10.0,
        is_portable_mode,
        current_exe_path,
        data_dir_path: data_dir.to_string_lossy().to_string(),
    }
}

/// 获取当前系统正在运行的进程名集合（统一转为小写，例如 "acad.exe", "wps.exe"）
pub fn get_running_process_names() -> HashSet<String> {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    sys.processes()
        .values()
        .map(|p| p.name().to_string_lossy().to_lowercase())
        .collect()
}

/// 针对办公人群重点关注软件（CAD / WPS / Office / 浏览器）生成运行状态安全提醒
pub fn detect_office_running_alerts(running: &HashSet<String>) -> Vec<RunningAppAlert> {
    let watched: &[(&[&str], &str, &str)] = &[
        (
            &["acad.exe", "accoreconsole.exe", "zwcad.exe", "gcad.exe"],
            "CAD 制图软件 (AutoCAD / 中望 / 浩辰)",
            "检测到正在画图！软件已自动启用保护锁，跳过正在使用的 CAD 临时交换文件；建议先 Ctrl+S 保存图纸。",
        ),
        (
            &["wps.exe", "et.exe", "wpp.exe", "wpspdf.exe"],
            "WPS Office 办公套件",
            "WPS 正在运行中，正在编辑的文档缓存会被系统句柄保护跳过；若需深度清理 WPS 缓存建议先保存并退出 WPS。",
        ),
        (
            &["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"],
            "Microsoft Office (Word / Excel / PPT / Outlook)",
            "Office 组件正在运行，未保存文档恢复文件及活动缓存已受保护。",
        ),
        (
            &["msedge.exe", "chrome.exe"],
            "Edge / Chrome 浏览器",
            "浏览器正在打开状态，部分锁定的网页缓存块可能无法彻底释放，关闭浏览器后清理效果更佳。",
        ),
    ];

    let mut alerts = Vec::new();
    for (procs, label, advice) in watched {
        if let Some(hit) = procs.iter().find(|p| running.contains(**p)) {
            alerts.push(RunningAppAlert {
                app_label: (*label).to_string(),
                process_name: (*hit).to_string(),
                advice: (*advice).to_string(),
            });
        }
    }
    alerts
}

/// 查询 C 盘回收站体积与条目数
#[cfg(target_os = "windows")]
pub fn query_c_recycle_bin() -> (u64, usize) {
    use windows_sys::Win32::Foundation::S_OK;
    use windows_sys::Win32::UI::Shell::{SHQueryRecycleBinW, SHQUERYRBINFO};

    unsafe {
        let mut info: SHQUERYRBINFO = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHQUERYRBINFO>() as u32;
        let root: Vec<u16> = "C:\\\0".encode_utf16().collect();
        let hr = SHQueryRecycleBinW(root.as_ptr(), &mut info);
        if hr == S_OK {
            let bytes = info.i64Size.max(0) as u64;
            let count = info.i64NumItems.max(0) as usize;
            return (bytes, count);
        }
    }
    (0, 0)
}

#[cfg(not(target_os = "windows"))]
pub fn query_c_recycle_bin() -> (u64, usize) {
    (0, 0)
}

/// 清空 C 盘回收站
#[cfg(target_os = "windows")]
pub fn empty_c_recycle_bin() -> Result<(), String> {
    use windows_sys::Win32::Foundation::S_OK;
    use windows_sys::Win32::UI::Shell::{
        SHEmptyRecycleBinW, SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND,
    };

    let (bytes, count) = query_c_recycle_bin();
    if bytes == 0 && count == 0 {
        return Ok(());
    }

    unsafe {
        let root: Vec<u16> = "C:\\\0".encode_utf16().collect();
        let flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
        let hr = SHEmptyRecycleBinW(std::ptr::null_mut(), root.as_ptr(), flags);
        if hr == S_OK {
            Ok(())
        } else {
            Err(format!("清空回收站返回状态码: 0x{:X}", hr))
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn empty_c_recycle_bin() -> Result<(), String> {
    Ok(())
}

/// 在 Windows 资源管理器中打开目录或选中指定文件
pub fn reveal_in_explorer(target_path: &str) -> Result<(), String> {
    let path = Path::new(target_path);
    if !path.exists() {
        if let Some(parent) = path.parent() {
            if parent.exists() {
                return open_dir_in_explorer(parent);
            }
        }
        return Err(format!("路径不存在: {target_path}"));
    }

    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let mut cmd = std::process::Command::new("explorer.exe");
        if path.is_file() {
            // explorer.exe 自解析命令行：使用 raw_arg 保证含空格目录（如 WeChat Files / WPS Cloud Files）精准定位选中文件
            cmd.raw_arg(format!("/select,\"{}\"", path.display()));
        } else {
            cmd.raw_arg(format!("\"{}\"", path.display()));
        }
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.spawn().map_err(|e| format!("无法打开资源管理器: {e}"))?;
        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = path;
        Err("仅在 Windows 系统下支持打开资源管理器".into())
    }
}

#[allow(dead_code)]
fn open_dir_in_explorer(dir: &Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let mut cmd = std::process::Command::new("explorer.exe");
        cmd.arg(dir.as_os_str());
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.spawn().map_err(|e| format!("无法打开文件夹: {e}"))?;
        return Ok(());
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = dir;
        Err("仅在 Windows 系统下支持打开文件夹".into())
    }
}

/// 通过父目录枚举安全读取被内核独占锁定的系统文件（如 C:\hiberfil.sys）大小，避免 ERROR_SHARING_VIOLATION
pub fn locked_root_file_size(file_name_lower: &str) -> Option<u64> {
    if let Ok(entries) = std::fs::read_dir("C:\\") {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().eq_ignore_ascii_case(file_name_lower) {
                if let Ok(meta) = entry.metadata() {
                    return Some(meta.len());
                }
            }
        }
    }
    None
}

fn quick_dir_size(dir: &Path, max_files: usize) -> u64 {
    if dir.to_string_lossy().eq_ignore_ascii_case("C:\\hiberfil.sys") {
        return locked_root_file_size("hiberfil.sys").unwrap_or(0);
    }
    if !dir.exists() {
        return 0;
    }
    if dir.is_file() {
        return dir.metadata().map(|m| m.len()).unwrap_or(0);
    }
    let mut total: u64 = 0;
    for (idx, entry) in WalkDir::new(dir)
        .max_depth(6)
        .follow_links(false)
        .into_iter()
        .flatten()
        .enumerate()
    {
        if idx > max_files {
            break;
        }
        if entry.file_type().is_file() {
            if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// 办公专享：扫描「不能盲目删除、但常占几十 GB 且适合在软件设置中迁移到 D 盘」的四大空间大户
pub fn inspect_office_storage_advisors() -> Vec<OfficeStorageAdvisorItem> {
    let user_profile = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".into());
    let appdata = std::env::var("APPDATA").unwrap_or_else(|_| format!("{user_profile}\\AppData\\Roaming"));
    let local_appdata =
        std::env::var("LOCALAPPDATA").unwrap_or_else(|_| format!("{user_profile}\\AppData\\Local"));

    let candidates: Vec<(&str, PathBuf, &str)> = vec![
        (
            "WPS 云文档本地同步目录 (WPS Cloud Files)",
            PathBuf::from(format!("{user_profile}\\WPS Cloud Files")),
            "存放云文档本地副本，请勿直接暴力删除！可在「WPS 设置 -> 云文档设置」中将存储位置一键迁移至 D 盘。",
        ),
        (
            "WPS 本地自动备份库 (office6\\backup)",
            PathBuf::from(format!("{appdata}\\Kingsoft\\office6\\backup")),
            "存放历次修改文档备份。除了在本软件勾选清理 14 天前旧备份外，建议在「WPS -> 备份中心 -> 设置」改到 D 盘。",
        ),
        (
            "微信工作文件接收目录 (WeChat Files)",
            PathBuf::from(format!("{user_profile}\\Documents\\WeChat Files")),
            "包含大量群聊图纸、合同 PDF 与视频。建议打开「微信设置 -> 文件管理 -> 更改」，无损自动迁移至 D 盘。",
        ),
        (
            "企业微信工作目录 (WXWork)",
            PathBuf::from(format!("{user_profile}\\Documents\\WXWork")),
            "包含办公往来图纸与报表原件。可在「企业微信设置 -> 文档/文件管理」将文件存储路径改到非系统盘。",
        ),
        (
            "Autodesk 本地应用数据与材质缓存",
            PathBuf::from(format!("{local_appdata}\\Autodesk")),
            "建议打开 AutoCAD 输入 OPTIONS（选项）->「文件」页，将「自动保存文件位置」指向 D:\\CAD_AutoSave。",
        ),
        (
            "Windows 系统休眠文件 (hiberfil.sys)",
            PathBuf::from("C:\\hiberfil.sys"),
            "台式办公机若不使用「休眠」功能，管理员命令行执行 `powercfg /h /type reduced` 可立省约 40%~100% 内存等额空间。",
        ),
    ];

    candidates
        .into_iter()
        .map(|(name, path, advice)| {
            let is_hiber = path.to_string_lossy().eq_ignore_ascii_case("C:\\hiberfil.sys");
            let size_bytes = quick_dir_size(&path, 15_000);
            let exists = if is_hiber { size_bytes > 0 } else { path.exists() };
            OfficeStorageAdvisorItem {
                app_name: name.to_string(),
                path: path.to_string_lossy().to_string(),
                size_bytes,
                advice: advice.to_string(),
                exists,
            }
        })
        .collect()
}
