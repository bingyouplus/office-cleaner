use crate::models::{resolve_data_dir, DiskSpaceInfo, OfficeStorageAdvisorItem, RunningAppAlert};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use sysinfo::{Disks, ProcessesToUpdate, System};
use walkdir::WalkDir;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

/// 通用零锁多核工作窃取并行折叠器（供扫描、极速删除、WPS 并行搬家统一复用）
pub fn par_fold<T, S, Init, Work, Merge>(items: &[T], init: Init, work: Work, merge: Merge) -> S
where
    T: Sync,
    S: Send,
    Init: Fn() -> S + Sync,
    Work: Fn(&mut S, &T) + Sync,
    Merge: Fn(S, S) -> S,
{
    if items.is_empty() {
        return init();
    }
    let workers = std::thread::available_parallelism()
        .map_or(4, |n| n.get().clamp(2, 8))
        .min(items.len());
    let cur = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        (0..workers)
            .map(|_| {
                let cur_r = &cur;
                scope.spawn(|| {
                    let mut acc = init();
                    loop {
                        let i = cur_r.fetch_add(1, Ordering::Relaxed);
                        if i >= items.len() { break; }
                        work(&mut acc, &items[i]);
                    }
                    acc
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .filter_map(|h| h.join().ok())
            .fold(init(), merge)
    })
}

/// 多核极速清空目录（仅在遭遇 PermissionDenied 时按需摘除只读属性重试，零多余 stat 调用）
pub fn remove_dir_fast(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    for e in WalkDir::new(dir).follow_links(false).contents_first(true).into_iter().flatten() {
        let is_reparse_dir = e.metadata().map_or(false, |m| m.is_dir() && is_reparse_or_dehydrated(&m));
        if is_reparse_dir {
            dirs.push(e.into_path());
        } else if e.file_type().is_file() || e.file_type().is_symlink() {
            files.push(e.into_path());
        } else if e.file_type().is_dir() {
            dirs.push(e.into_path());
        }
    }
    par_fold(&files, || (), |_, p| {
        if fs::remove_file(p).is_err() {
            if let Ok(m) = fs::symlink_metadata(p) {
                let mut perm = m.permissions();
                if perm.readonly() {
                    perm.set_readonly(false);
                    let _ = fs::set_permissions(p, perm);
                    let _ = fs::remove_file(p);
                }
            }
        }
    }, |_, _| ());
    for d in dirs {
        let _ = fs::remove_dir(&d);
    }
    if dir.exists() {
        fs::remove_dir_all(dir).map_err(|e| format!("清理目录失败 {}: {e}", dir.display()))?;
    }
    Ok(())
}

pub fn clean_exe_path() -> String {
    std::env::current_exe()
        .map(|p| p.to_string_lossy().trim_start_matches(r"\\?\").to_string())
        .unwrap_or_default()
}

pub fn enter_background_io_mode() {
    #[cfg(target_os = "windows")]
    unsafe {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, SetPriorityClass, PROCESS_MODE_BACKGROUND_BEGIN};
        let _ = SetPriorityClass(GetCurrentProcess(), PROCESS_MODE_BACKGROUND_BEGIN);
    }
}

pub fn get_c_drive_info() -> DiskSpaceInfo {
    let disks = Disks::new_with_refreshed_list();
    let d = disks.iter().find(|x| x.mount_point().to_string_lossy().to_uppercase().starts_with("C:")).or_else(|| disks.iter().next());
    let (drive, total_bytes, available_bytes) = d
        .map(|x| (x.mount_point().to_string_lossy().into_owned(), x.total_space(), x.available_space()))
        .unwrap_or_else(|| ("C:\\".into(), 0, 0));
    let used_bytes = total_bytes.saturating_sub(available_bytes);
    let used_percent = if total_bytes > 0 { ((used_bytes as f64 / total_bytes as f64) * 1000.0).round() / 10.0 } else { 0.0 };
    let (data_dir, is_portable_mode) = resolve_data_dir();
    DiskSpaceInfo {
        drive, total_bytes, available_bytes, used_bytes, used_percent, is_portable_mode,
        current_exe_path: clean_exe_path(), data_dir_path: data_dir.to_string_lossy().into_owned(),
    }
}

pub fn get_running_process_names() -> HashSet<String> {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    sys.processes().values().map(|p| p.name().to_string_lossy().to_ascii_lowercase()).collect()
}

pub fn detect_office_running_alerts(running: &HashSet<String>) -> Vec<RunningAppAlert> {
    const WATCHED: &[(&[&str], &str, &str)] = &[
        (&["acad.exe", "accoreconsole.exe", "zwcad.exe", "gcad.exe"], "CAD 制图软件", "检测到正在画图！已自动锁定关联临时目录，建议随时 Ctrl+S 保存图纸。"),
        (&["wps.exe", "et.exe", "wpp.exe", "wpspdf.exe"], "WPS Office 套件", "WPS 正在运行，关联缓存与备份已启用保护锁。"),
        (&["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"], "Microsoft Office 套件", "Office 正在运行，未保存恢复区与活动缓存已受保护。"),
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
        use windows_sys::Win32::UI::Shell::{SHEmptyRecycleBinW, SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND};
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
    fs::read_dir("C:\\").ok()?.flatten()
        .find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(name_ci))
        .and_then(|e| e.metadata().ok()).map(|m| m.len())
}

/// 区分「仅重解析点/云盘脱机占位符」与「带 SYSTEM 属性的普通文件（如 desktop.ini）」
pub fn is_reparse_or_dehydrated(meta: &fs::Metadata) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        // REPARSE_POINT(0x400) | OFFLINE(0x1000) | RECALL_ON_DATA_ACCESS(0x400000)
        (meta.file_attributes() & (0x0000_0400 | 0x0000_1000 | 0x0040_0000)) != 0
    }
    #[cfg(not(target_os = "windows"))]
    meta.file_type().is_symlink()
}

pub fn is_reparse_or_cloud_meta(meta: &fs::Metadata) -> bool {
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
    let lad = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| format!("{up}\\AppData\\Local"));
    let list = [
        ("微信工作文件目录 (WeChat Files)", PathBuf::from(format!("{up}\\Documents\\WeChat Files")), "可在「微信设置 -> 文件管理 -> 更改」无损自动迁移至 D 盘。"),
        ("企业微信目录 (WXWork)", PathBuf::from(format!("{up}\\Documents\\WXWork")), "可在「企业微信设置 -> 文档/文件管理」迁移存储位置。"),
        ("Autodesk 本地数据与缓存", PathBuf::from(format!("{lad}\\Autodesk")), "建议在 AutoCAD 输入 OPTIONS ->「文件」，将自动保存路径指向 D 盘。"),
        ("Windows 休眠镜像 (hiberfil.sys)", PathBuf::from("C:\\hiberfil.sys"), "台式机若不用休眠，管理员执行 `powercfg /h /type reduced` 可省数 GB 空间。"),
    ];
    par_fold(&list, Vec::new, |acc, (app, path, advice)| {
        let (exists, size_bytes) = if path.to_string_lossy().eq_ignore_ascii_case("C:\\hiberfil.sys") {
            let sz = locked_root_file_size("hiberfil.sys").unwrap_or(0); (sz > 0, sz)
        } else if path.exists() {
            let sz = WalkDir::new(path).max_depth(6).follow_links(false).into_iter().flatten().take(20_000)
                .filter(|e| e.file_type().is_file()).filter_map(|e| e.metadata().ok())
                .filter(|m| !is_reparse_or_dehydrated(m)).map(|m| m.len()).sum();
            (true, sz)
        } else { (false, 0) };
        acc.push(OfficeStorageAdvisorItem { app_name: (*app).into(), path: path.to_string_lossy().into_owned(), size_bytes, advice: (*advice).into(), exists });
    }, |mut a, mut b| { a.append(&mut b); a })
}
