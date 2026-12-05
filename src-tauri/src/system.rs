use crate::models::{resolve_data_dir, DiskSpaceInfo, OfficeStorageAdvisorItem, RunningAppAlert};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use sysinfo::{Disks, ProcessesToUpdate, System};
use walkdir::WalkDir;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

pub fn clean_exe_path() -> String {
    std::env::current_exe()
        .map(|p| p.to_string_lossy().trim_start_matches(r"\\?\").to_string())
        .unwrap_or_default()
}

/// 将后台定时清理进程切换为 NT 内核空闲级 CPU / 内存页 / 磁盘 I/O 优先级
pub fn enter_background_io_mode() {
    #[cfg(target_os = "windows")]
    unsafe {
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcess, SetPriorityClass, PROCESS_MODE_BACKGROUND_BEGIN,
        };
        let _ = SetPriorityClass(GetCurrentProcess(), PROCESS_MODE_BACKGROUND_BEGIN);
    }
}

pub fn get_c_drive_info() -> DiskSpaceInfo {
    let disks = Disks::new_with_refreshed_list();
    let d = disks
        .iter()
        .find(|x| x.mount_point().to_string_lossy().to_uppercase().starts_with("C:"))
        .or_else(|| disks.iter().next());

    let (drive, total_bytes, available_bytes) = d
        .map(|x| (x.mount_point().to_string_lossy().into_owned(), x.total_space(), x.available_space()))
        .unwrap_or_else(|| ("C:\\".into(), 0, 0));

    let used_bytes = total_bytes.saturating_sub(available_bytes);
    let used_percent = if total_bytes > 0 { ((used_bytes as f64 / total_bytes as f64) * 1000.0).round() / 10.0 } else { 0.0 };
    let (data_dir, is_portable_mode) = resolve_data_dir();

    DiskSpaceInfo {
        drive, total_bytes, available_bytes, used_bytes, used_percent, is_portable_mode,
        current_exe_path: clean_exe_path(),
        data_dir_path: data_dir.to_string_lossy().into_owned(),
    }
}

pub fn get_running_process_names() -> HashSet<String> {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    sys.processes().values().map(|p| p.name().to_string_lossy().to_ascii_lowercase()).collect()
}

pub fn detect_office_running_alerts(running: &HashSet<String>) -> Vec<RunningAppAlert> {
    const WATCHED: &[(&[&str], &str, &str)] = &[
        (&["acad.exe", "accoreconsole.exe", "zwcad.exe", "gcad.exe"], "CAD 制图软件 (AutoCAD / 中望 / 浩辰)", "检测到正在画图！已自动锁定关联临时目录，建议随时 Ctrl+S 保存图纸。"),
        (&["wps.exe", "et.exe", "wpp.exe", "wpspdf.exe"], "WPS Office 办公套件", "WPS 正在运行，关联缓存与备份已启用运行保护锁。"),
        (&["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"], "Microsoft Office 套件", "Office 正在运行，未保存文档恢复区与活动缓存已受保护。"),
    ];
    WATCHED.iter().filter_map(|(procs, label, advice)| {
        procs.iter().find(|p| running.contains(**p)).map(|hit| RunningAppAlert {
            app_label: (*label).into(), process_name: (*hit).into(), advice: (*advice).into(),
        })
    }).collect()
}

pub fn query_c_recycle_bin() -> (u64, usize) {
    #[cfg(target_os = "windows")]
    unsafe {
        use windows_sys::Win32::Foundation::S_OK;
        use windows_sys::Win32::UI::Shell::{SHQueryRecycleBinW, SHQUERYRBINFO};
        let mut info: SHQUERYRBINFO = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHQUERYRBINFO>() as u32;
        let root: [u16; 4] = [b'C' as u16, b':' as u16, b'\\' as u16, 0];
        if SHQueryRecycleBinW(root.as_ptr(), &mut info) == S_OK {
            return (info.i64Size.max(0) as u64, info.i64NumItems.max(0) as usize);
        }
    }
    (0, 0)
}

pub fn empty_c_recycle_bin() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::S_OK;
        use windows_sys::Win32::UI::Shell::{
            SHEmptyRecycleBinW, SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND,
        };
        let (b, c) = query_c_recycle_bin();
        if b == 0 && c == 0 { return Ok(()); }
        unsafe {
            let root: [u16; 4] = [b'C' as u16, b':' as u16, b'\\' as u16, 0];
            let hr = SHEmptyRecycleBinW(std::ptr::null_mut(), root.as_ptr(), SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);
            if hr != S_OK { return Err(format!("清空回收站返回码: 0x{hr:X}")); }
        }
    }
    Ok(())
}

pub fn reveal_in_explorer(target_path: &str) -> Result<(), String> {
    let p = Path::new(target_path);
    let actual = if p.exists() { p } else if let Some(par) = p.parent().filter(|x| x.exists()) { par } else {
        return Err(format!("路径不存在: {target_path}"));
    };
    #[cfg(target_os = "windows")]
    {
        let mut cmd = std::process::Command::new("explorer.exe");
        let arg = if actual.is_file() { format!("/select,\"{}\"", actual.display()) } else { format!("\"{}\"", actual.display()) };
        cmd.raw_arg(arg).creation_flags(0x0800_0000).spawn().map_err(|e| format!("打开资源管理器失败: {e}"))?;
        return Ok(());
    }
    #[cfg(not(target_os = "windows"))]
    { let _ = actual; Err("仅支持 Windows".into()) }
}

pub fn locked_root_file_size(name_ci: &str) -> Option<u64> {
    std::fs::read_dir("C:\\").ok()?.flatten()
        .find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(name_ci))
        .and_then(|e| e.metadata().ok()).map(|m| m.len())
}

pub fn is_reparse_or_cloud_meta(meta: &std::fs::Metadata) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        (meta.file_attributes() & (0x0000_0400 | 0x0000_1000 | 0x0040_0000 | 0x0000_0004)) != 0
    }
    #[cfg(not(target_os = "windows"))]
    meta.file_type().is_symlink()
}

pub fn inspect_office_storage_advisors() -> Vec<OfficeStorageAdvisorItem> {
    let up = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".into());
    let ad = std::env::var("APPDATA").unwrap_or_else(|_| format!("{up}\\AppData\\Roaming"));
    let lad = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| format!("{up}\\AppData\\Local"));
    let list = vec![
        ("WPS 云文档本地同步目录", PathBuf::from(format!("{up}\\WPS Cloud Files")), "请勿暴力删除！可在「WPS 设置 -> 云文档设置」一键迁移至 D 盘。"),
        ("WPS 本地自动备份目录", PathBuf::from(format!("{ad}\\Kingsoft\\office6\\backup")), "可在「WPS -> 备份中心 -> 设置」将备份路径改到 D 盘。"),
        ("微信工作文件目录 (WeChat Files)", PathBuf::from(format!("{up}\\Documents\\WeChat Files")), "可在「微信设置 -> 文件管理 -> 更改」无损自动迁移至 D 盘。"),
        ("企业微信目录 (WXWork)", PathBuf::from(format!("{up}\\Documents\\WXWork")), "可在「企业微信设置 -> 文档/文件管理」迁移存储位置。"),
        ("Autodesk 本地数据与缓存", PathBuf::from(format!("{lad}\\Autodesk")), "建议在 AutoCAD 输入 OPTIONS ->「文件」，将自动保存路径指向 D 盘。"),
        ("Windows 休眠镜像 (hiberfil.sys)", PathBuf::from("C:\\hiberfil.sys"), "台式机若不用休眠，管理员执行 `powercfg /h /type reduced` 可省数 GB 空间。"),
    ];
    std::thread::scope(|s| {
        list.into_iter().map(|(app, path, advice)| s.spawn(move || {
            let (exists, size_bytes) = if path.to_string_lossy().eq_ignore_ascii_case("C:\\hiberfil.sys") {
                let sz = locked_root_file_size("hiberfil.sys").unwrap_or(0); (sz > 0, sz)
            } else if path.exists() {
                let sz = WalkDir::new(&path).max_depth(6).follow_links(false).into_iter().flatten().take(20_000)
                    .filter(|e| e.file_type().is_file()).filter_map(|e| e.metadata().ok())
                    .filter(|m| !is_reparse_or_cloud_meta(m)).map(|m| m.len()).sum();
                (true, sz)
            } else { (false, 0) };
            OfficeStorageAdvisorItem { app_name: app.into(), path: path.to_string_lossy().into_owned(), size_bytes, advice: advice.into(), exists }
        })).collect::<Vec<_>>().into_iter().filter_map(|h| h.join().ok()).collect()
    })
}
