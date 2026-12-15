use crate::deepcare::run_elevated_cmd_sync;
use crate::models::{
    append_history, load_config, AwakeGuardStatus, CleanReport, CompactAppItem, MemTrimResult,
    OrphanAppDataItem, RuleCleanDetail, SimpleCleanResult,
};
#[cfg(target_os = "windows")]
use crate::optimizer::{win_reg, HiveKind, SavedRegVal};
use crate::system::{
    clean_exe_path, get_c_drive_info, is_excluded, is_reparse_or_dehydrated,
    par_fold, parse_excluded, read_junction_target, verify_dir_writable,
};
use chrono::{Datelike, Local, TimeZone};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sysinfo::{ProcessesToUpdate, System};
use walkdir::WalkDir;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
mod win_pt {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_SET_QUOTA: u32 = 0x0100;

    const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
    const TOKEN_QUERY: u32 = 0x0008;
    const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;
    const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 80;

    pub const ES_CONTINUOUS: u32 = 0x8000_0000;
    pub const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
    pub const ES_DISPLAY_REQUIRED: u32 = 0x0000_0002;
    pub const ES_AWAYMODE_REQUIRED: u32 = 0x0000_0040;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Luid {
        low_part: u32,
        high_part: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct LuidAndAttributes {
        luid: Luid,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenPrivileges1 {
        privilege_count: u32,
        privileges: [LuidAndAttributes; 1],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
        fn K32EmptyWorkingSet(h_process: isize) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
        fn GetCompressedFileSizeW(lp_file_name: *const u16, lp_file_size_high: *mut u32) -> u32;
        fn GetLastError() -> u32;
        pub fn SetThreadExecutionState(es_flags: u32) -> u32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process_handle: isize, desired_access: u32, token_handle: *mut isize) -> i32;
        fn LookupPrivilegeValueW(lp_system_name: *const u16, lp_name: *const u16, lp_luid: *mut Luid) -> i32;
        fn AdjustTokenPrivileges(
            token_handle: isize,
            disable_all: i32,
            new_state: *const TokenPrivileges1,
            buffer_length: u32,
            previous_state: *mut TokenPrivileges1,
            return_length: *mut u32,
        ) -> i32;
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtSetSystemInformation(info_class: u32, info: *const u32, info_len: u32) -> i32;
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn empty_process_working_set(pid: u32) -> bool {
        unsafe {
            let mut h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SET_QUOTA, 0, pid);
            if h == 0 {
                h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA, 0, pid);
            }
            if h == 0 {
                return false;
            }
            let ok = K32EmptyWorkingSet(h) != 0;
            let _ = CloseHandle(h);
            ok
        }
    }

    unsafe fn enable_token_privilege(priv_name: &str) -> bool {
        let mut h_tok: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut h_tok) == 0 {
            return false;
        }
        let mut luid = Luid { low_part: 0, high_part: 0 };
        let w = to_wide_null(priv_name);
        let ok = if LookupPrivilegeValueW(std::ptr::null(), w.as_ptr(), &mut luid) != 0 {
            let tp = TokenPrivileges1 {
                privilege_count: 1,
                privileges: [LuidAndAttributes { luid, attributes: SE_PRIVILEGE_ENABLED }],
            };
            AdjustTokenPrivileges(h_tok, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut()) != 0
                && GetLastError() == 0
        } else {
            false
        };
        let _ = CloseHandle(h_tok);
        ok
    }

    /// 调用 Windows 原生内核 NtSetSystemInformation(SystemMemoryListInformation) 清空陈旧 Standby 备用缓存池
    pub fn purge_kernel_standby_list() -> bool {
        unsafe {
            let _ = enable_token_privilege("SeIncreaseQuotaPrivilege");
            if !enable_token_privilege("SeProfileSingleProcessPrivilege") {
                return false;
            }
            // 2 = MemoryEmptyWorkingSets, 3 = MemoryFlushModifiedList, 5 = MemoryPurgeLowPriorityStandbyList, 4 = MemoryPurgeStandbyList
            let mut any_ok = false;
            for cmd in [2u32, 3u32, 5u32, 4u32] {
                if NtSetSystemInformation(SYSTEM_MEMORY_LIST_INFORMATION, &cmd, std::mem::size_of::<u32>() as u32) == 0 {
                    any_ok = true;
                }
            }
            any_ok
        }
    }

    pub fn physical_size_on_disk(p: &Path, logical_len: u64) -> u64 {
        if logical_len == 0 {
            return 0;
        }
        let s = p.to_string_lossy();
        let clean = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{rest}")
        } else if let Some(rest) = s.strip_prefix(r"\\?\") {
            rest.to_string()
        } else {
            s.into_owned()
        };
        let w = to_wide_null(&clean);
        unsafe {
            let mut high: u32 = 0;
            let low = GetCompressedFileSizeW(w.as_ptr(), &mut high);
            if low == 0xFFFF_FFFF && GetLastError() != 0 {
                return logical_len;
            }
            let phys = ((high as u64) << 32) | (low as u64);
            phys.min(logical_len)
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod win_pt {
    use std::path::Path;
    pub const ES_CONTINUOUS: u32 = 0x8000_0000;
    pub const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
    pub const ES_DISPLAY_REQUIRED: u32 = 0x0000_0002;
    pub const ES_AWAYMODE_REQUIRED: u32 = 0x0000_0040;
    pub fn empty_process_working_set(_pid: u32) -> bool { false }
    pub fn purge_kernel_standby_list() -> bool { false }
    pub fn physical_size_on_disk(_p: &Path, logical_len: u64) -> u64 { logical_len }
    pub unsafe fn SetThreadExecutionState(_es_flags: u32) -> u32 { 0 }
}

// ============================================================================
// 项目 1：长期开机「物理内存 & 系统备用缓存池 (Standby List) 无损秒级整理回血」(Mem Reduct 同款)
// ============================================================================

pub fn run_headless_standby_trim() {
    let _ = win_pt::purge_kernel_standby_list();
}

pub fn trim_system_memory(deep_standby: bool) -> Result<MemTrimResult, String> {
    let mut sys = System::new();
    sys.refresh_memory();
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let total_mem = sys.total_memory().max(1);
    let before_used = sys.used_memory();
    let before_avail = sys.available_memory();
    let before_percent = ((before_used as f64 / total_mem as f64) * 1000.0).round() / 10.0;

    let self_pid = std::process::id();
    let mut trimmed_processes = 0usize;

    for (spid, proc_info) in sys.processes() {
        let pid = spid.as_u32();
        if pid <= 4 || pid == self_pid {
            continue;
        }
        let low = proc_info.name().to_string_lossy().to_ascii_lowercase();
        // 保护桌面窗口合成器与实时音频服务，避免画面瞬闪或语音爆音
        if matches!(low.as_str(), "dwm.exe" | "audiodg.exe" | "csrss.exe" | "smss.exe" | "lsass.exe") {
            continue;
        }
        if win_pt::empty_process_working_set(pid) {
            trimmed_processes += 1;
        }
    }

    let mut standby_purged = win_pt::purge_kernel_standby_list();
    if deep_standby && !standby_purged {
        let exe = clean_exe_path();
        if !exe.is_empty() {
            let cmd = format!("\"{exe}\" --trim-standby");
            if run_elevated_cmd_sync(&cmd, 20_000).is_ok() {
                standby_purged = true;
            }
        }
    }

    std::thread::sleep(Duration::from_millis(380));
    sys.refresh_memory();
    let after_used = sys.used_memory();
    let after_avail = sys.available_memory();
    let after_percent = ((after_used as f64 / total_mem as f64) * 1000.0).round() / 10.0;

    let freed_used = before_used.saturating_sub(after_used);
    let gained_avail = after_avail.saturating_sub(before_avail);
    let freed_ram_bytes = freed_used.max(gained_avail);

    let mode_tag = if standby_purged {
        "进程空闲工作集 + 内核 Standby 备用缓存池深度整理"
    } else {
        "免提权进程空闲工作集极速收缩"
    };

    let message = format!(
        "已完成{mode_tag}（整理 {trimmed_processes} 个活跃进程，100% 未关闭任何软件），物理内存占用率由 {before_percent}% 降至 {after_percent}%！"
    );

    Ok(MemTrimResult {
        before_used_bytes: before_used,
        after_used_bytes: after_used,
        freed_ram_bytes,
        before_percent,
        after_percent,
        trimmed_processes,
        standby_purged,
        message,
    })
}

// ============================================================================
// 项目 2：C 盘大型专业软件「系统原生 WOF 透明无损压缩 (XPRESS8K)」与 WinSxS 组件库瘦身
// ============================================================================

const ALREADY_COMPRESSED_EXTS: &[&str] = &[
    "zip", "7z", "rar", "gz", "tgz", "bz2", "xz", "zst", "cab", "msi", "msix", "appx",
    "mp4", "mkv", "mov", "avi", "wmv", "flv", "webm", "mp3", "aac", "flac", "ogg", "m4a",
    "jpg", "jpeg", "png", "webp", "gif", "heic", "avif", "woff", "woff2",
];

fn is_forbidden_compact_dir(dir: &Path) -> bool {
    let norm = dir
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    if norm.len() <= 3 {
        return true;
    }
    const FORBIDDEN_EXACT: &[&str] = &[
        "c:",
        r"c:\windows",
        r"c:\program files",
        r"c:\program files (x86)",
        r"c:\programdata",
        r"c:\users",
        r"c:\recovery",
        r"c:\boot",
        r"c:\$recycle.bin",
        r"c:\system volume information",
    ];
    if FORBIDDEN_EXACT.iter().any(|&f| norm == f) {
        return true;
    }
    const FORBIDDEN_PREFIXES: &[&str] = &[
        r"c:\windows\",
        r"c:\program files\windowsapps",
        r"c:\program files\windows defender",
        r"c:\program files (x86)\windows defender",
        r"c:\program files\modifiablewindowsapps",
        r"c:\recovery\",
        r"c:\boot\",
        r"c:\system volume information\",
    ];
    FORBIDDEN_PREFIXES.iter().any(|&p| norm.starts_with(p))
}

fn classify_app_vendor_tag(folder_name: &str) -> &'static str {
    let low = folder_name.to_ascii_lowercase();
    if low.contains("autodesk") || low.contains("autocad") || low.contains("revit") || low.contains("zwsoft") || low.contains("zwcad") || low.contains("gstar") || low.contains("tangent") || low.contains("pkpm") || low.contains("yjk") {
        "CAD / BIM 设计主程序（强烈推荐透明压缩）"
    } else if low.contains("adobe") || low.contains("photoshop") || low.contains("acrobat") || low.contains("sketchup") || low.contains("rhino") {
        "图形与版式设计套件（高压缩比收益）"
    } else if low.contains("kingsoft") || low.contains("wps") || low.contains("microsoft office") || low == "office" {
        "日常办公核心套件（安全无损瘦身）"
    } else if low.contains("visual studio") || low.contains("jetbrains") || low.contains("dotnet") {
        "开发运行环境组件"
    } else {
        "C 盘大型应用程序目录"
    }
}

fn measure_compact_dir_stats(dir: &Path, running_exe_prefixes: &[String]) -> Option<CompactAppItem> {
    if !dir.is_dir() || read_junction_target(dir).is_some() {
        return None;
    }
    if let Ok(sm) = fs::symlink_metadata(dir) {
        if is_reparse_or_dehydrated(&sm) {
            return None;
        }
    }

    let mut logical_bytes = 0u64;
    let mut physical_bytes = 0u64;
    let mut est_further_save_bytes = 0u64;

    for e in WalkDir::new(dir).max_depth(14).follow_links(false).into_iter().flatten() {
        if !e.file_type().is_file() {
            continue;
        }
        let Ok(m) = e.metadata() else { continue };
        let len = m.len();
        if len == 0 || is_reparse_or_dehydrated(&m) {
            continue;
        }
        let phys = win_pt::physical_size_on_disk(e.path(), len);
        logical_bytes = logical_bytes.saturating_add(len);
        physical_bytes = physical_bytes.saturating_add(phys);

        // 对尚未压缩且不属于已压缩多媒体/归档格式的文件保守估算 ~33% WOF XPRESS8K 空间收益
        if len >= 8192 && phys >= len.saturating_mul(94) / 100 {
            let ext = e
                .path()
                .extension()
                .and_then(|x| x.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !ALREADY_COMPRESSED_EXTS.iter().any(|&c| c == ext) {
                est_further_save_bytes = est_further_save_bytes.saturating_add(len * 33 / 100);
            }
        }
    }

    let saved_bytes = logical_bytes.saturating_sub(physical_bytes);
    let ratio_percent = if logical_bytes > 0 {
        ((saved_bytes as f64 / logical_bytes as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };
    let is_compressed = logical_bytes >= 64 * 1024 && physical_bytes <= logical_bytes.saturating_mul(88) / 100;

    let norm_dir = format!(
        "{}\\",
        dir.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_ascii_lowercase()
    );
    let active_running = running_exe_prefixes.iter().any(|ex| ex.starts_with(&norm_dir));
    let requires_admin = verify_dir_writable(dir).is_err();
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| dir.to_string_lossy().into_owned());
    let tag = classify_app_vendor_tag(&name).to_string();

    Some(CompactAppItem {
        name,
        path: dir.to_string_lossy().into_owned(),
        tag,
        logical_bytes,
        physical_bytes,
        saved_bytes,
        est_further_save_bytes,
        ratio_percent,
        is_compressed,
        active_running,
        requires_admin,
    })
}

fn collect_running_exe_paths() -> Vec<String> {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    sys.processes()
        .values()
        .filter_map(|p| p.exe().map(|x| x.to_string_lossy().replace('/', "\\").to_ascii_lowercase()))
        .collect()
}

pub fn scan_compactable_apps() -> Vec<CompactAppItem> {
    let mut bases = vec![
        PathBuf::from(r"C:\Program Files"),
        PathBuf::from(r"C:\Program Files (x86)"),
    ];
    if let Ok(lad) = std::env::var("LOCALAPPDATA") {
        bases.push(PathBuf::from(lad).join("Programs"));
    }

    let mut candidates = Vec::new();
    let mut seen = HashSet::new();
    for b in bases {
        let Ok(rd) = fs::read_dir(&b) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if !p.is_dir() || is_forbidden_compact_dir(&p) {
                continue;
            }
            let key = p.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
            if seen.insert(key) {
                candidates.push(p);
            }
        }
    }

    let running_exes = collect_running_exe_paths();
    let min_logical = 100 * 1024 * 1024; // >= 100 MB 的大型软件目录才展示，保持列表清爽聚焦

    let mut items: Vec<CompactAppItem> = par_fold(
        &candidates,
        Vec::new,
        |acc, dir| {
            if let Some(item) = measure_compact_dir_stats(dir, &running_exes) {
                if item.logical_bytes >= min_logical {
                    acc.push(item);
                }
            }
        },
        |mut a, b| {
            a.extend(b);
            a
        },
    );

    items.sort_by(|a, b| {
        b.est_further_save_bytes
            .max(b.saved_bytes)
            .cmp(&a.est_further_save_bytes.max(a.saved_bytes))
            .then_with(|| b.logical_bytes.cmp(&a.logical_bytes))
    });
    items.truncate(25);
    items
}

pub fn inspect_compact_dir(target_dir: &str) -> Result<CompactAppItem, String> {
    let trimmed = target_dir.trim().trim_matches('"');
    let p = PathBuf::from(trimmed);
    if !p.is_dir() {
        return Err("所选软件目录不存在".into());
    }
    let low = p.to_string_lossy().to_ascii_lowercase();
    if !low.starts_with("c:\\") {
        return Err("透明压缩瘦身仅针对系统盘 (C:\\) 上的大型软件目录".into());
    }
    if is_forbidden_compact_dir(&p) {
        return Err("为保障操作系统底层引导安全，禁止对 Windows 系统核心根目录执行压缩，请选择具体的第三方应用软件目录（如 Autodesk、Adobe 等）。".into());
    }
    let running_exes = collect_running_exe_paths();
    measure_compact_dir_stats(&p, &running_exes)
        .ok_or_else(|| "该目录为软链接跳转点或无法读取，已自动跳过".into())
}

pub(crate) fn execute_wof_compact_on_dir(
    dir: &Path,
    compress: bool,
    allow_non_c_for_test: bool,
) -> Result<(CompactAppItem, SimpleCleanResult), String> {
    if !dir.is_dir() {
        return Err("目标软件目录不存在".into());
    }
    let dir_str = dir.to_string_lossy().replace('/', "\\");
    if !allow_non_c_for_test && !dir_str.to_ascii_lowercase().starts_with("c:\\") {
        return Err("仅支持对 C 盘软件目录执行透明无损压缩".into());
    }
    if is_forbidden_compact_dir(dir) {
        return Err("禁止对 Windows 系统核心目录执行压缩操作".into());
    }
    if read_junction_target(dir).is_some() {
        return Err("该目录已通过软链接搬迁至其他盘，不占用 C 盘空间，无需压缩".into());
    }

    let t0 = Instant::now();
    let running_exes = collect_running_exe_paths();
    let before = measure_compact_dir_stats(dir, &running_exes)
        .ok_or_else(|| "无法读取目标目录空间信息".to_string())?;

    let direct_writable = verify_dir_writable(dir).is_ok();

    #[cfg(target_os = "windows")]
    {
        if direct_writable {
            if compress {
                let _ = std::process::Command::new("compact.exe")
                    .args(["/C", &format!("/S:{dir_str}"), "/A", "/I", "/F", "/EXE:XPRESS8K"])
                    .creation_flags(0x0800_0000)
                    .output()
                    .map_err(|e| format!("调用系统 compact.exe 失败: {e}"))?;
            } else {
                let _ = std::process::Command::new("compact.exe")
                    .args(["/U", &format!("/S:{dir_str}"), "/A", "/I", "/F", "/EXE"])
                    .creation_flags(0x0800_0000)
                    .output();
                let _ = std::process::Command::new("compact.exe")
                    .args(["/U", &format!("/S:{dir_str}"), "/A", "/I", "/F"])
                    .creation_flags(0x0800_0000)
                    .output();
            }
        } else {
            let cmd = if compress {
                format!(r#"compact.exe /C /S:"{dir_str}" /A /I /F /EXE:XPRESS8K >nul 2>&1"#)
            } else {
                format!(r#"compact.exe /U /S:"{dir_str}" /A /I /F /EXE >nul 2>&1 & compact.exe /U /S:"{dir_str}" /A /I /F >nul 2>&1"#)
            };
            run_elevated_cmd_sync(&cmd, 600_000)?;
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = direct_writable;
        return Err("仅支持 Windows 系统".into());
    }

    let after = measure_compact_dir_stats(dir, &running_exes)
        .ok_or_else(|| "操作后重新统计目录体积失败".to_string())?;

    let freed = if compress {
        before.physical_bytes.saturating_sub(after.physical_bytes)
    } else {
        0
    };

    if compress && freed > 0 && !allow_non_c_for_test {
        let _ = append_history(CleanReport {
            finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            duration_ms: t0.elapsed().as_millis() as u64,
            trigger_mode: "wof_compact".into(),
            freed_bytes: freed,
            deleted_count: 1,
            skipped_count: 0,
            skipped_running_rules: vec![],
            use_recycle_bin: false,
            details: vec![RuleCleanDetail {
                rule_id: "wof_xpress8k".into(),
                rule_name: format!("软件透明无损压缩 ({})", after.name),
                freed_bytes: freed,
                deleted_count: 1,
                skipped_count: 0,
            }],
        });
    }

    let message = if compress {
        format!(
            "已完成「{}」WOF XPRESS8K 透明无损压缩！软件逻辑路径与功能 100% 不变，当前总累计节省比例 {}%（本次新腾出 C 盘物理空间 {} B）",
            after.name, after.ratio_percent, freed
        )
    } else {
        format!("已将「{}」完整无损解压恢复为原始未压缩状态！", after.name)
    };

    Ok((
        after,
        SimpleCleanResult {
            freed_bytes: freed,
            deleted_count: usize::from(freed > 0),
            skipped_count: 0,
            message,
        },
    ))
}

pub fn compact_app_directory(target_dir: &str, compress: bool) -> Result<(CompactAppItem, SimpleCleanResult), String> {
    let trimmed = target_dir.trim().trim_matches('"');
    execute_wof_compact_on_dir(Path::new(trimmed), compress, false)
}

pub fn clean_winsxs_store() -> Result<SimpleCleanResult, String> {
    let t0 = Instant::now();
    let before_free = get_c_drive_info().available_bytes;
    let cmd = "Dism.exe /Online /Cleanup-Image /StartComponentCleanup /Quiet";
    run_elevated_cmd_sync(cmd, 600_000)?;
    std::thread::sleep(Duration::from_millis(400));
    let after_free = get_c_drive_info().available_bytes;
    let freed = after_free.saturating_sub(before_free);

    if freed > 0 {
        let _ = append_history(CleanReport {
            finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            duration_ms: t0.elapsed().as_millis() as u64,
            trigger_mode: "deep_giant".into(),
            freed_bytes: freed,
            deleted_count: 1,
            skipped_count: 0,
            skipped_running_rules: vec![],
            use_recycle_bin: false,
            details: vec![RuleCleanDetail {
                rule_id: "winsxs_cleanup".into(),
                rule_name: "微软官方 WinSxS 陈旧被取代组件库收拢".into(),
                freed_bytes: freed,
                deleted_count: 1,
                skipped_count: 0,
            }],
        });
    }

    Ok(SimpleCleanResult {
        freed_bytes: freed,
        deleted_count: usize::from(freed > 0),
        skipped_count: 0,
        message: "已完成微软官方 DISM 组件库安全收拢（所有已被新版补丁取代的旧版 WinSxS 冗余组件已合并清理，当前系统功能 100% 完好）".into(),
    })
}

// ============================================================================
// 项目 3：已卸载老软件遗留「AppData 孤儿大目录」六层防误删智能清扫 (BCUninstaller 同款)
// ============================================================================

const PROTECTED_APPDATA_VENDORS: &[&str] = &[
    "microsoft", "windows", "packages", "connecteddevicesplatform", "comms", "d3dscache",
    "fontcache", "identities", "publishers", "temp", "tmp", "low", "virtualstore",
    "internet explorer", "edge", "onedrive", "squirreltemp", "cef", "webview", "crashdumps",
    "package cache", "assembly", "application data", "desktop", "start menu", "templates",
    "ssh", "gnupg", "certificates", "crypto",
    // 硬件与驱动厂商
    "nvidia", "nvidia corporation", "amd", "ati", "intel", "realtek", "logitech", "wacom",
    "huion", "synaptics", "dolby", "hp", "dell", "lenovo", "asus", "brother", "canon", "epson",
    // 办公、设计院与主流协同软件生态白名单
    "officeclean", "autodesk", "acad", "autocad", "revit", "zwsoft", "zwcad", "gstarsoft",
    "gstarcad", "tangent", "tarch", "yjk", "pkpm", "sketchup", "trimble", "mcneel", "rhino",
    "kingsoft", "wps", "tencent", "wechat", "wxwork", "weixin", "qq", "dingtalk", "feishu",
    "lark", "bytedance", "google", "mozilla", "apple", "apple computer", "adobe", "foxit",
    "7-zip", "winrar", "bandizip", "everything", "voidtools", "sunlogin", "oray", "todesk",
    "baidu", "baidunetdisk", "aliyun", "sangfor", "qianxin", "360", "huorong", "sysdiag",
    // 常见开发运行库
    "python", "pip", "npm", "npm-cache", "node", "nodejs", "yarn", "pnpm", "cargo", "rustup",
    "go-build", "jetbrains", "code", "vscode", "git", "github", "docker", "programs",
];

fn normalize_token(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

fn is_vendor_protected(folder_name: &str, active_tokens: &HashSet<String>) -> bool {
    let low = folder_name.trim().to_ascii_lowercase();
    if low.is_empty() || low.starts_with('.') {
        return true;
    }
    if PROTECTED_APPDATA_VENDORS.iter().any(|&v| low == v || low.starts_with(&format!("{v} ")) || low.starts_with(&format!("{v}."))) {
        return true;
    }
    let norm = normalize_token(&low);
    if norm.len() < 3 {
        return true;
    }
    if active_tokens.contains(&low) || active_tokens.contains(&norm) {
        return true;
    }
    // 双向子串锚定：若已安装软件名包含该目录词根（如已装 "Foxit PDF Editor" -> 保护 "Foxit Software"）
    active_tokens.iter().any(|tok| {
        tok.len() >= 4 && (tok.contains(&norm) || (norm.len() >= 5 && norm.contains(tok)))
    })
}

fn add_anchor_phrase(tokens: &mut HashSet<String>, phrase: &str) {
    let trimmed = phrase.trim();
    if trimmed.is_empty() {
        return;
    }
    let low = trimmed.to_ascii_lowercase();
    tokens.insert(low.clone());
    let full_norm = normalize_token(&low);
    if full_norm.len() >= 3 {
        tokens.insert(full_norm);
    }
    for word in low.split(|c: char| !c.is_alphanumeric()) {
        if word.chars().count() >= 4
            && !matches!(word, "corp" | "corporation" | "inc" | "ltd" | "co" | "software" | "studio" | "tech" | "technology" | "setup" | "program" | "files" | "users" | "appdata" | "local" | "roaming")
        {
            tokens.insert(word.to_string());
        }
    }
}

pub fn collect_installed_and_active_app_tokens() -> HashSet<String> {
    let mut tokens = HashSet::new();

    // 锚点 1：注册表三大 Uninstall 已安装软件清单 (DisplayName / Publisher / InstallLocation / UninstallString)
    #[cfg(target_os = "windows")]
    {
        const UNINSTALL_PATHS: &[(HiveKind, &str)] = &[
            (HiveKind::Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (HiveKind::Hklm, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (HiveKind::Hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        ];
        for &(hive, base_key) in UNINSTALL_PATHS {
            for sk in win_reg::enum_subkeys(hive, base_key) {
                add_anchor_phrase(&mut tokens, &sk);
                let full = format!(r"{base_key}\{sk}");
                for field in ["DisplayName", "Publisher", "InstallLocation", "UninstallString"] {
                    if let SavedRegVal::Sz(val) = win_reg::query_value(hive, &full, field) {
                        add_anchor_phrase(&mut tokens, &val);
                        if let Some(fname) = Path::new(val.trim_matches('"')).file_name() {
                            add_anchor_phrase(&mut tokens, &fname.to_string_lossy());
                        }
                    }
                }
            }
        }
    }

    // 锚点 2：Program Files / Program Files (x86) / Local\Programs 现存程序目录
    let mut prog_dirs = vec![
        PathBuf::from(r"C:\Program Files"),
        PathBuf::from(r"C:\Program Files (x86)"),
    ];
    if let Ok(lad) = std::env::var("LOCALAPPDATA") {
        prog_dirs.push(PathBuf::from(lad).join("Programs"));
    }
    for pd in prog_dirs {
        if let Ok(rd) = fs::read_dir(pd) {
            for e in rd.flatten() {
                add_anchor_phrase(&mut tokens, &e.file_name().to_string_lossy());
            }
        }
    }

    // 锚点 3：桌面与开始菜单快捷方式 (.lnk 名称，自动保护免安装绿色便携软件！)
    let mut lnk_roots = Vec::new();
    if let Ok(ap) = std::env::var("APPDATA") {
        lnk_roots.push(PathBuf::from(ap).join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        lnk_roots.push(PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    if let Ok(up) = std::env::var("USERPROFILE") {
        lnk_roots.push(PathBuf::from(up).join("Desktop"));
    }
    for lr in lnk_roots {
        if !lr.is_dir() { continue; }
        for e in WalkDir::new(lr).max_depth(3).follow_links(false).into_iter().flatten() {
            if let Some(stem) = e.path().file_stem() {
                add_anchor_phrase(&mut tokens, &stem.to_string_lossy());
            }
        }
    }

    // 锚点 4：当前正在运行的所有进程名及所属目录名
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    for p in sys.processes().values() {
        let pname = p.name().to_string_lossy();
        add_anchor_phrase(&mut tokens, pname.trim_end_matches(".exe"));
        if let Some(par) = p.exe().and_then(|x| x.parent()).and_then(|d| d.file_name()) {
            add_anchor_phrase(&mut tokens, &par.to_string_lossy());
        }
    }

    tokens
}

pub fn scan_orphaned_appdata_with_anchors(
    roots: &[(&str, PathBuf)],
    active_tokens: &HashSet<String>,
    min_inactive_days: u32,
    min_size_bytes: u64,
    excluded_raw: &[String],
) -> Vec<OrphanAppDataItem> {
    let excluded = parse_excluded(excluded_raw);
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let cutoff_secs = now_secs.saturating_sub((min_inactive_days as u64).saturating_mul(86_400));

    let mut items = Vec::new();

    for (scope_label, root_dir) in roots {
        let Ok(rd) = fs::read_dir(root_dir) else { continue };
        for entry in rd.flatten() {
            let dir_path = entry.path();
            if !dir_path.is_dir() || is_excluded(&dir_path, &excluded) || read_junction_target(&dir_path).is_some() {
                continue;
            }
            if let Ok(sm) = fs::symlink_metadata(&dir_path) {
                if is_reparse_or_dehydrated(&sm) {
                    continue;
                }
            }
            let folder_name = entry.file_name().to_string_lossy().into_owned();
            if is_vendor_protected(&folder_name, active_tokens) {
                continue;
            }

            let mut newest_mtime = 0u64;
            let mut total_bytes = 0u64;
            let mut file_count = 0usize;
            let mut disqualified = false;

            for sub in WalkDir::new(&dir_path).max_depth(10).follow_links(false).into_iter().flatten() {
                if !sub.file_type().is_file() {
                    continue;
                }
                let Ok(m) = sub.metadata() else { continue };
                if is_reparse_or_dehydrated(&m) {
                    continue;
                }
                if let Ok(mt) = m.modified().and_then(|t| t.duration_since(UNIX_EPOCH).map_err(|_| std::io::Error::from(std::io::ErrorKind::Other))) {
                    let ts = mt.as_secs();
                    if ts > newest_mtime {
                        newest_mtime = ts;
                    }
                    // 子树内任何文件近期有读写活动 -> 说明软件仍在使用，立即短路保护跳过！
                    if newest_mtime > cutoff_secs {
                        disqualified = true;
                        break;
                    }
                }
                let len = m.len();
                total_bytes = total_bytes.saturating_add(len);
                file_count += 1;

                // 锚点 5：若目录自身包含大于 250KB 的可执行主程序（非卸载器），视作免安装绿色软件予以保护！
                if len >= 250 * 1024 {
                    let fname_low = sub.file_name().to_string_lossy().to_ascii_lowercase();
                    if fname_low.ends_with(".exe")
                        && !fname_low.contains("unins")
                        && !fname_low.contains("crash")
                        && !fname_low.contains("updater")
                    {
                        disqualified = true;
                        break;
                    }
                }
            }

            if disqualified || total_bytes < min_size_bytes || newest_mtime > cutoff_secs {
                continue;
            }

            let inactive_days = now_secs.saturating_sub(newest_mtime) / 86_400;
            items.push(OrphanAppDataItem {
                name: folder_name,
                path: dir_path.to_string_lossy().into_owned(),
                scope_label: (*scope_label).to_string(),
                size_bytes: total_bytes,
                file_count,
                last_active_ts: newest_mtime as i64,
                inactive_days,
            });
        }
    }

    items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    items
}

fn default_appdata_roots() -> Vec<(&'static str, PathBuf)> {
    let mut roots = Vec::new();
    if let Ok(ap) = std::env::var("APPDATA") {
        roots.push(("AppData\\Roaming 配置残留", PathBuf::from(ap)));
    }
    if let Ok(lad) = std::env::var("LOCALAPPDATA") {
        roots.push(("AppData\\Local 本地数据残留", PathBuf::from(lad)));
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        roots.push(("ProgramData 公共数据残留", PathBuf::from(pd)));
    }
    roots
}

pub fn scan_orphaned_appdata(min_inactive_days: u32) -> Vec<OrphanAppDataItem> {
    let cfg = load_config();
    let active_tokens = collect_installed_and_active_app_tokens();
    let roots = default_appdata_roots();
    scan_orphaned_appdata_with_anchors(
        &roots,
        &active_tokens,
        min_inactive_days.max(14),
        10 * 1024 * 1024, // 默认仅展示 >= 10 MB 的大体积孤儿残留目录
        &cfg.excluded_paths,
    )
}

pub fn clean_orphaned_appdata(paths: &[String]) -> Result<SimpleCleanResult, String> {
    if paths.is_empty() {
        return Ok(SimpleCleanResult { freed_bytes: 0, deleted_count: 0, skipped_count: 0, message: "未勾选需要清理的孤儿残留目录".into() });
    }
    let t0 = Instant::now();
    let cfg = load_config();
    let excluded = parse_excluded(&cfg.excluded_paths);
    let active_tokens = collect_installed_and_active_app_tokens();
    let allowed_parents: Vec<String> = default_appdata_roots()
        .into_iter()
        .map(|(_, p)| p.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_ascii_lowercase())
        .collect();

    let mut freed = 0u64;
    let mut deleted = 0usize;
    let mut skipped = 0usize;

    for raw in paths {
        let p = PathBuf::from(raw);
        if !p.is_dir() || is_excluded(&p, &excluded) || read_junction_target(&p).is_some() {
            skipped += 1;
            continue;
        }
        let parent_norm = p
            .parent()
            .map(|par| par.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_ascii_lowercase())
            .unwrap_or_default();
        let fname = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();

        if !allowed_parents.iter().any(|ap| ap == &parent_norm) || is_vendor_protected(&fname, &active_tokens) {
            skipped += 1;
            continue;
        }

        let sz: u64 = WalkDir::new(&p)
            .max_depth(10)
            .follow_links(false)
            .into_iter()
            .flatten()
            .filter(|e| e.file_type().is_file())
            .filter_map(|e| e.metadata().ok())
            .map(|m| m.len())
            .sum();

        if trash::delete(&p).is_ok() {
            freed = freed.saturating_add(sz);
            deleted += 1;
        } else {
            skipped += 1;
        }
    }

    if deleted > 0 {
        let _ = append_history(CleanReport {
            finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            duration_ms: t0.elapsed().as_millis() as u64,
            trigger_mode: "orphan_appdata".into(),
            freed_bytes: freed,
            deleted_count: deleted,
            skipped_count: skipped,
            skipped_running_rules: vec![],
            use_recycle_bin: true,
            details: vec![RuleCleanDetail {
                rule_id: "orphan_appdata".into(),
                rule_name: "清理已卸载老软件遗留 AppData 孤儿目录".into(),
                freed_bytes: freed,
                deleted_count: deleted,
                skipped_count: skipped,
            }],
        });
    }

    Ok(SimpleCleanResult {
        freed_bytes: freed,
        deleted_count: deleted,
        skipped_count: skipped,
        message: format!("已将 {deleted} 个已卸载软件遗留的孤儿目录移入 Windows 回收站（随时可还原）"),
    })
}

// ============================================================================
// 项目 5：下班挂机渲染 / 批量晒图 / 传大图「临时防休眠断网锁」(PowerToys Awake 同款单线程亲和保活)
// ============================================================================

struct AwakeInternal {
    until_ts: i64,
    keep_screen_on: bool,
    mode_label: String,
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn awake_hub() -> &'static Arc<(Mutex<AwakeInternal>, Condvar)> {
    static HUB: OnceLock<Arc<(Mutex<AwakeInternal>, Condvar)>> = OnceLock::new();
    HUB.get_or_init(|| {
        let pair = Arc::new((
            Mutex::new(AwakeInternal {
                until_ts: 0,
                keep_screen_on: false,
                mode_label: String::new(),
            }),
            Condvar::new(),
        ));
        let worker_pair = Arc::clone(&pair);
        // 关键内核约束：Win32 SetThreadExecutionState(ES_CONTINUOUS) 绑定在调用线程生命周期上！
        // 必须由同一条专属常驻控制线程统一加锁与释放锁，确保倒计时到点或手动关闭时 100% 精准解除内核电源请求。
        std::thread::Builder::new()
            .name("oc-awake-guard".into())
            .spawn(move || {
                let (mtx, cv) = &*worker_pair;
                let mut was_holding_lock = false;
                loop {
                    let mut st = match mtx.lock() {
                        Ok(g) => g,
                        Err(e) => e.into_inner(),
                    };
                    let now = now_unix_secs();
                    if st.until_ts > now {
                        let mut flags = win_pt::ES_CONTINUOUS | win_pt::ES_SYSTEM_REQUIRED | win_pt::ES_AWAYMODE_REQUIRED;
                        if st.keep_screen_on {
                            flags |= win_pt::ES_DISPLAY_REQUIRED;
                        }
                        unsafe {
                            let _ = win_pt::SetThreadExecutionState(flags);
                        }
                        was_holding_lock = true;
                        let wait_secs = (st.until_ts - now).min(20).max(1) as u64;
                        let _ = cv.wait_timeout(st, Duration::from_secs(wait_secs));
                    } else {
                        if st.until_ts != 0 {
                            st.until_ts = 0;
                            st.mode_label.clear();
                        }
                        if was_holding_lock {
                            unsafe {
                                let _ = win_pt::SetThreadExecutionState(win_pt::ES_CONTINUOUS);
                            }
                            was_holding_lock = false;
                        }
                        st = match cv.wait(st) {
                            Ok(g) => g,
                            Err(e) => e.into_inner(),
                        };
                        let _ = st;
                    }
                }
            })
            .ok();
        pair
    })
}

pub fn get_awake_status() -> AwakeGuardStatus {
    let (mtx, _) = &**awake_hub();
    let Ok(st) = mtx.lock() else {
        return AwakeGuardStatus {
            active: false,
            keep_screen_on: false,
            mode_label: String::new(),
            until_ts: 0,
            remaining_secs: 0,
        };
    };
    let now = now_unix_secs();
    if st.until_ts > now {
        AwakeGuardStatus {
            active: true,
            keep_screen_on: st.keep_screen_on,
            mode_label: st.mode_label.clone(),
            until_ts: st.until_ts,
            remaining_secs: (st.until_ts - now) as u64,
        }
    } else {
        AwakeGuardStatus {
            active: false,
            keep_screen_on: false,
            mode_label: String::new(),
            until_ts: 0,
            remaining_secs: 0,
        }
    }
}

fn next_morning_830_ts() -> i64 {
    let now_local = Local::now();
    let today_830 = Local
        .with_ymd_and_hms(now_local.year(), now_local.month(), now_local.day(), 8, 30, 0)
        .single();
    if let Some(t) = today_830 {
        if now_local < t && (t.timestamp() - now_local.timestamp()) >= 1800 {
            return t.timestamp();
        }
        return t.timestamp() + 86_400;
    }
    now_unix_secs() + 12 * 3600
}

pub fn set_awake_guard(minutes: u32, until_morning: bool, keep_screen_on: bool) -> AwakeGuardStatus {
    let (mtx, cv) = &**awake_hub();
    if let Ok(mut st) = mtx.lock() {
        let now = now_unix_secs();
        if until_morning {
            st.until_ts = next_morning_830_ts();
            st.keep_screen_on = keep_screen_on;
            st.mode_label = "保活至次日 08:30（通宵挂机专用）".into();
        } else if minutes > 0 {
            let clamped = minutes.min(24 * 60) as i64;
            st.until_ts = now + clamped * 60;
            st.keep_screen_on = keep_screen_on;
            st.mode_label = if minutes >= 60 && minutes % 60 == 0 {
                format!("定时挂机保活 {} 小时", minutes / 60)
            } else {
                format!("定时挂机保活 {} 分钟", minutes)
            };
        } else {
            st.until_ts = 0;
            st.keep_screen_on = false;
            st.mode_label.clear();
        }
        cv.notify_all();
    }
    std::thread::sleep(Duration::from_millis(30));
    get_awake_status()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_orphan_appdata_six_layer_protection_and_detection() {
        let base = std::env::temp_dir().join(format!("oc_orphan_sim_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let roaming = base.join("Roaming");
        fs::create_dir_all(&roaming).unwrap();

        let old_time = SystemTime::now() - Duration::from_secs(150 * 86_400);

        let make_aged_file = |path: &Path, size: usize, mtime: SystemTime| {
            if let Some(p) = path.parent() {
                fs::create_dir_all(p).unwrap();
            }
            let f = fs::OpenOptions::new().create(true).write(true).truncate(true).open(path).unwrap();
            f.set_len(size as u64).unwrap();
            let _ = f.set_modified(mtime);
        };

        // 1) 真正已卸载 150 天无任何关联的旧试用软件残留 -> 必须精准检出！
        let orphan_dir = roaming.join("LegacyPdfTrialPro2023");
        make_aged_file(&orphan_dir.join("cache.dat"), 2 * 1024 * 1024, old_time);

        // 2) 设计院核心白名单厂商 (Autodesk) 即使很久没动 -> 必须 100% 保护豁免！
        let cad_dir = roaming.join("Autodesk");
        make_aged_file(&cad_dir.join("old_template.dwt"), 2 * 1024 * 1024, old_time);

        // 3) 当前注册表/安装目录仍存在的软件 (InstalledPlotterSuite) -> 必须 100% 保护豁免！
        let inst_dir = roaming.join("InstalledPlotterSuite");
        make_aged_file(&inst_dir.join("config.bin"), 2 * 1024 * 1024, old_time);

        // 4) 免安装绿色软件（目录内自身包含 >=250KB 的 .exe 主程序）-> 必须 100% 保护豁免！
        let green_dir = roaming.join("PortableCalcTool");
        make_aged_file(&green_dir.join("PortableCalc.exe"), 400 * 1024, old_time);
        make_aged_file(&green_dir.join("data.pak"), 2 * 1024 * 1024, old_time);

        // 5) 根目录很老但深层子文件今天刚被读写过的活跃软件 -> 必须短路保护豁免！
        let recent_dir = roaming.join("SubtreeActiveHelper");
        make_aged_file(&recent_dir.join("old.bin"), 2 * 1024 * 1024, old_time);
        make_aged_file(&recent_dir.join("logs/today.log"), 1024, SystemTime::now());

        let mut active_tokens = HashSet::new();
        add_anchor_phrase(&mut active_tokens, "InstalledPlotterSuite Professional");

        let hits = scan_orphaned_appdata_with_anchors(
            &[("AppData\\Roaming 配置残留", roaming.clone())],
            &active_tokens,
            90,
            1024 * 1024,
            &[],
        );

        assert_eq!(hits.len(), 1, "五种仿真目录中只能唯一检出真正已卸载的孤儿目录，实际检出: {:?}", hits);
        assert_eq!(hits[0].name, "LegacyPdfTrialPro2023");
        assert!(hits[0].inactive_days >= 140);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_live_windows_wof_xpress8k_transparent_compression_mem_trim_and_awake() {
        // 跨平台验证 Awake 防休眠定时器状态机启动与即时关闭
        let st_on = set_awake_guard(120, false, false);
        assert!(st_on.active && st_on.remaining_secs > 7000 && !st_on.keep_screen_on);
        let st_morning = set_awake_guard(0, true, true);
        assert!(st_morning.active && st_morning.keep_screen_on && st_morning.remaining_secs >= 1700);
        let st_off = set_awake_guard(0, false, false);
        assert!(!st_off.active && st_off.remaining_secs == 0);

        // Windows 64位实机验证：WOF XPRESS8K 原生透明无损压缩 + GetCompressedFileSizeW 物理空间下降 + BLAKE3 100% 无损一致 + 内存无损整理！
        #[cfg(target_os = "windows")]
        {
            let wof_dir = std::env::temp_dir().join(format!("oc_wof_sim_{}", std::process::id()));
            let _ = fs::remove_dir_all(&wof_dir);
            fs::create_dir_all(&wof_dir).unwrap();

            // 构造 4MB 模拟典型可执行程序/DLL 段结构的高度可压缩二进制内容
            let mut payload = Vec::with_capacity(4 * 1024 * 1024);
            for i in 0..(4 * 1024) {
                payload.extend_from_slice(&[0x4Du8, 0x5A, (i & 0xFF) as u8, 0x00]);
                payload.extend_from_slice(&[0x90u8; 1020]);
            }
            let dll_file = wof_dir.join("SimulatedCadEngine.dll");
            fs::write(&dll_file, &payload).unwrap();
            let orig_hash = blake3::hash(&fs::read(&dll_file).unwrap());

            let (after_comp, comp_res) = execute_wof_compact_on_dir(&wof_dir, true, true).unwrap();
            assert!(
                after_comp.physical_bytes < after_comp.logical_bytes / 2,
                "WOF XPRESS8K 透明压缩后磁盘物理占用 ({}) 必须显著小于逻辑大小 ({})",
                after_comp.physical_bytes,
                after_comp.logical_bytes
            );
            assert!(comp_res.freed_bytes > 2 * 1024 * 1024);
            assert!(after_comp.is_compressed);
            // 验证压缩状态下直接读取文件字节 100% 透明无损一致！
            assert_eq!(blake3::hash(&fs::read(&dll_file).unwrap()), orig_hash);

            let (after_decomp, _) = execute_wof_compact_on_dir(&wof_dir, false, true).unwrap();
            assert!(!after_decomp.is_compressed, "一键无损解压后物理体积应恢复未压缩状态");
            assert_eq!(blake3::hash(&fs::read(&dll_file).unwrap()), orig_hash);
            let _ = fs::remove_dir_all(&wof_dir);

            // 实机测试 Mem Reduct 同款免提权进程工作集无损收缩
            let mem_res = trim_system_memory(false).unwrap();
            assert!(mem_res.trimmed_processes > 0, "实机内存无损整理应成功收缩多个进程空闲工作集");
            assert!(mem_res.before_used_bytes > 0 && mem_res.after_used_bytes > 0);
        }
    }
}
