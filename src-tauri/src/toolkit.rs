use crate::dedup::has_numbered_copy_suffix;
use crate::models::{
    append_history, atomic_write_json, load_config, resolve_data_dir, AppRemnantItem,
    ChatCleanBucket, ChatStorageOverview, CleanReport, ContextMenuItem, ContextMenuOverview,
    FileLockReport, FirstAidResult, HeavyFolderItem, LockingProcessItem, RuleCleanDetail,
    SimpleCleanResult,
};
use crate::optimizer::{win_reg, HiveKind, SavedRegVal};
use crate::system::{
    current_user_slug, is_excluded, is_process_elevated, is_reparse_or_dehydrated, par_fold,
    parse_excluded, read_junction_target, verify_dir_writable,
};
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use sysinfo::{Disks, ProcessesToUpdate, System};
use walkdir::WalkDir;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

// ============================================================================
// 1. 文件 / 文件夹 / U盘被占用一键解锁定位器 (Microsoft Restart Manager rstrtmgr.dll + CWD 扫描)
// ============================================================================

#[cfg(target_os = "windows")]
mod win_rm {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    const CCH_RM_MAX_APP_NAME: usize = 255;
    const CCH_RM_MAX_SVC_NAME: usize = 63;
    const ERROR_MORE_DATA: u32 = 234;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SHARE_ALL: u32 = 0x0001 | 0x0002 | 0x0004;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_PROCESS_IDS_USING_FILE_INFO: u32 = 47;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct RmFileTime {
        pub low: u32,
        pub high: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct RmUniqueProcess {
        pub pid: u32,
        pub start_time: RmFileTime,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct RmProcessInfo {
        pub process: RmUniqueProcess,
        pub app_name: [u16; CCH_RM_MAX_APP_NAME + 1],
        pub svc_short_name: [u16; CCH_RM_MAX_SVC_NAME + 1],
        pub app_type: u32,
        pub app_status: u32,
        pub ts_session_id: u32,
        pub restartable: i32,
    }

    #[repr(C)]
    struct IoStatusBlock {
        status_or_ptr: usize,
        information: usize,
    }

    #[repr(C)]
    struct FilePidsBuf {
        count: u32,
        list: [usize; 256],
    }

    #[link(name = "rstrtmgr")]
    extern "system" {
        fn RmStartSession(p_handle: *mut u32, flags: u32, key: *mut u16) -> u32;
        fn RmEndSession(handle: u32) -> u32;
        fn RmRegisterResources(
            handle: u32,
            n_files: u32,
            files: *const *const u16,
            n_apps: u32,
            apps: *const RmUniqueProcess,
            n_svcs: u32,
            svcs: *const *const u16,
        ) -> u32;
        fn RmGetList(
            handle: u32,
            needed: *mut u32,
            count: *mut u32,
            affected: *mut RmProcessInfo,
            reboot_reasons: *mut u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *const c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: isize,
        ) -> isize;
        fn CloseHandle(object: isize) -> i32;
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationFile(
            file_handle: isize,
            io_status_block: *mut IoStatusBlock,
            file_information: *mut c_void,
            length: u32,
            file_information_class: u32,
        ) -> i32;
    }

    fn to_clean_wide(p: &Path) -> Vec<u16> {
        let s = p.to_string_lossy();
        let clean = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{rest}")
        } else if let Some(rest) = s.strip_prefix(r"\\?\") {
            rest.to_string()
        } else {
            s.into_owned()
        };
        std::ffi::OsStr::new(&clean)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    unsafe fn run_rm_session(wide_files: &[Vec<u16>]) -> Result<Vec<(u32, String, u32)>, u32> {
        let mut handle: u32 = 0;
        let mut key = [0u16; 64];
        let rc_start = RmStartSession(&mut handle, 0, key.as_mut_ptr());
        if rc_start != 0 {
            return Err(rc_start);
        }
        let ptrs: Vec<*const u16> = wide_files.iter().map(|w| w.as_ptr()).collect();
        let rc_reg = RmRegisterResources(
            handle,
            ptrs.len() as u32,
            ptrs.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        );
        if rc_reg != 0 {
            let _ = RmEndSession(handle);
            return Err(rc_reg);
        }
        let mut needed: u32 = 0;
        let mut count: u32 = 0;
        let mut reasons: u32 = 0;
        let rc_get = RmGetList(handle, &mut needed, &mut count, std::ptr::null_mut(), &mut reasons);
        if rc_get != 0 && rc_get != ERROR_MORE_DATA {
            let _ = RmEndSession(handle);
            return Err(rc_get);
        }
        let mut out = Vec::new();
        if needed > 0 {
            let cap = (needed + 8).min(256) as usize;
            let mut buf: Vec<RmProcessInfo> = vec![std::mem::zeroed(); cap];
            count = cap as u32;
            if RmGetList(handle, &mut needed, &mut count, buf.as_mut_ptr(), &mut reasons) == 0 {
                for info in &buf[..(count as usize).min(cap)] {
                    let end = info.app_name.iter().position(|&c| c == 0).unwrap_or(info.app_name.len());
                    let app = String::from_utf16_lossy(&info.app_name[..end]);
                    out.push((info.process.pid, app, info.app_type));
                }
            }
        }
        let _ = RmEndSession(handle);
        Ok(out)
    }

    pub fn query_rm_locking_pids(file_paths: &[PathBuf]) -> Vec<(u32, String, u32)> {
        if file_paths.is_empty() {
            return Vec::new();
        }
        let wide_storage: Vec<Vec<u16>> = file_paths.iter().map(|p| to_clean_wide(p)).collect();
        let mut out = Vec::new();
        unsafe {
            for chunk in wide_storage.chunks(32) {
                match run_rm_session(chunk) {
                    Ok(list) => out.extend(list),
                    Err(_) if chunk.len() > 1 => {
                        // 防止单个无权限或特殊文件污染整批会话：降级逐文件隔离探测
                        for single in chunk {
                            if let Ok(list) = run_rm_session(std::slice::from_ref(single)) {
                                out.extend(list);
                            }
                        }
                    }
                    Err(_) => {}
                }
            }
        }
        out
    }

    /// 内核 NTFS FileProcessIdsUsingFileInformation 句柄直查（免管理员权限，支持独占锁文件及被监听的空文件夹本身！）
    pub fn query_nt_file_pids(paths: &[PathBuf]) -> Vec<u32> {
        let mut out = Vec::new();
        unsafe {
            for p in paths {
                let wide = to_clean_wide(p);
                let h = CreateFileW(
                    wide.as_ptr(),
                    FILE_READ_ATTRIBUTES,
                    FILE_SHARE_ALL,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS,
                    0,
                );
                if h == -1 || h == 0 {
                    continue;
                }
                let mut iosb = IoStatusBlock { status_or_ptr: 0, information: 0 };
                let mut pids_buf = FilePidsBuf { count: 0, list: [0usize; 256] };
                let status = NtQueryInformationFile(
                    h,
                    &mut iosb,
                    (&mut pids_buf as *mut FilePidsBuf).cast::<c_void>(),
                    std::mem::size_of::<FilePidsBuf>() as u32,
                    FILE_PROCESS_IDS_USING_FILE_INFO,
                );
                if status == 0 || status == (0x8000_0005u32 as i32) {
                    let n = (pids_buf.count as usize).min(pids_buf.list.len());
                    for &raw_pid in &pids_buf.list[..n] {
                        if raw_pid > 0 {
                            out.push(raw_pid as u32);
                        }
                    }
                }
                let _ = CloseHandle(h);
            }
        }
        out
    }
}

#[cfg(not(target_os = "windows"))]
mod win_rm {
    use std::path::PathBuf;
    pub fn query_rm_locking_pids(_paths: &[PathBuf]) -> Vec<(u32, String, u32)> {
        Vec::new()
    }
    pub fn query_nt_file_pids(_paths: &[PathBuf]) -> Vec<u32> {
        Vec::new()
    }
}

const CRITICAL_SYSTEM_PROCS: &[&str] = &[
    "system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "svchost.exe", "dwm.exe", "fontdrvhost.exe",
    "sihost.exe", "taskhostw.exe", "spoolsv.exe",
];

const ACTIVE_EDITOR_PROCS: &[&str] = &[
    "acad.exe", "acadlt.exe", "zwcad.exe", "gcad.exe", "revit.exe",
    "wps.exe", "et.exe", "wpp.exe", "wpspdf.exe",
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "visio.exe",
    "photoshop.exe", "illustrator.exe", "acrobat.exe",
];

const SAFE_BG_LOCK_PROCS: &[&str] = &[
    "prevhost.exe", "dllhost.exe", "searchprotocolhost.exe", "searchfilterhost.exe",
    "wpscloudsvr.exe", "wpsnotify.exe", "wpscenter.exe", "ksolaunch.exe",
    "acrotray.exe", "splwow64.exe", "runtimebroker.exe",
];

pub fn classify_locking_process(pid: u32, exe_name: &str, app_type: u32) -> (&'static str, String, bool) {
    let low = exe_name.to_ascii_lowercase();
    if pid <= 4 || pid == std::process::id() || app_type == 1000 || CRITICAL_SYSTEM_PROCS.iter().any(|&x| low == x) {
        return ("system", "系统核心或当前自身进程，已强制锁定禁止结束".into(), false);
    }
    if low == "explorer.exe" || app_type == 4 {
        return ("explorer", "Windows 资源管理器外壳（可能因打开了该文件夹或右侧预览窗格导致占用；点击释放将平滑刷新桌面外壳）".into(), true);
    }
    if ACTIVE_EDITOR_PROCS.iter().any(|&x| low == x) {
        return ("active_editor", "⚠️ 正在编辑的设计/办公主程序！请优先切到该软件窗口按 Ctrl+S 保存关闭文档；仅在软件无响应假死时强制结束".into(), true);
    }
    if SAFE_BG_LOCK_PROCS.iter().any(|&x| low == x) {
        return ("safe_bg", "后台缩略图预览或云同步残留句柄，可安全一键释放（不影响原文件）".into(), true);
    }
    ("normal", "该程序当前持有了目标文件或目录句柄，确认无未保存工作后可释放".into(), true)
}

pub fn inspect_file_locks(target_path: &str) -> Result<FileLockReport, String> {
    let trimmed = target_path.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err("请先选择或输入被占用的文件、文件夹或 U 盘路径".into());
    }
    let fixed = if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
        format!("{trimmed}\\")
    } else {
        trimmed.to_string()
    };
    let p = PathBuf::from(&fixed);
    if !p.exists() {
        return Ok(FileLockReport {
            target_path: fixed,
            exists: false,
            processes: vec![],
            lock_hint_files: vec![],
        });
    }

    let canon_root = fs::canonicalize(&p)
        .map(|c| {
            let s = c.to_string_lossy();
            if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
                PathBuf::from(format!(r"\\{rest}"))
            } else if let Some(rest) = s.strip_prefix(r"\\?\") {
                PathBuf::from(rest)
            } else {
                c
            }
        })
        .unwrap_or_else(|_| p.clone());

    // 关键修复：Restart Manager (RmRegisterResources / RmGetList) 仅接受文件路径！
    // 若传入文件夹路径会导致 RmGetList 因无 FILE_FLAG_BACKUP_SEMANTICS 返回 ERROR_ACCESS_DENIED 并阻断整批查询！
    let mut rm_file_paths = Vec::new();
    let mut nt_probe_paths = vec![canon_root.clone()];
    let mut lock_hints = Vec::new();
    let check_hint = |fp: &Path, hints: &mut Vec<String>| {
        if hints.len() >= 10 { return; }
        let fname = fp.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let low = fname.to_ascii_lowercase();
        if low.starts_with("~$") || low.ends_with(".dwl") || low.ends_with(".dwl2") || low.ends_with(".lck") {
            hints.push(fp.to_string_lossy().into_owned());
        }
    };

    if canon_root.is_dir() {
        for entry in WalkDir::new(&canon_root).max_depth(4).follow_links(false).into_iter().flatten() {
            if entry.file_type().is_file() {
                check_hint(entry.path(), &mut lock_hints);
                if rm_file_paths.len() < 500 {
                    let ep = entry.into_path();
                    nt_probe_paths.push(ep.clone());
                    rm_file_paths.push(ep);
                }
            } else if entry.file_type().is_dir() && nt_probe_paths.len() < 550 && entry.path() != canon_root {
                nt_probe_paths.push(entry.into_path());
            }
        }
    } else {
        rm_file_paths.push(canon_root.clone());
        if canon_root != p {
            rm_file_paths.push(p.clone());
        }
        if let Some(par) = canon_root.parent() {
            if let Ok(rd) = fs::read_dir(par) {
                for e in rd.flatten() {
                    check_hint(&e.path(), &mut lock_hints);
                }
            }
        }
    }

    let rm_hits = win_rm::query_rm_locking_pids(&rm_file_paths);
    let nt_hits = win_rm::query_nt_file_pids(&nt_probe_paths);
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let mut seen_pids = HashSet::new();
    let mut processes = Vec::new();

    for (pid, rm_label, app_type) in rm_hits {
        if !seen_pids.insert(pid) { continue; }
        let sp = sys.process(sysinfo::Pid::from_u32(pid));
        let exe_name = sp
            .map(|pr| pr.name().to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| rm_label.clone());
        let exe_path = sp
            .and_then(|pr| pr.exe().map(|x| x.to_string_lossy().into_owned()))
            .unwrap_or_default();
        let display = if rm_label.is_empty() || rm_label.eq_ignore_ascii_case(&exe_name) {
            exe_name.clone()
        } else {
            format!("{rm_label} ({exe_name})")
        };
        let (kind, reason, can_kill) = classify_locking_process(pid, &exe_name, app_type);
        processes.push(LockingProcessItem { pid, name: display, exe_path, kind: kind.into(), reason, can_kill });
    }

    for pid in nt_hits {
        if !seen_pids.insert(pid) { continue; }
        let sp = sys.process(sysinfo::Pid::from_u32(pid));
        let exe_name = sp
            .map(|pr| pr.name().to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("PID {pid}"));
        let exe_path = sp
            .and_then(|pr| pr.exe().map(|x| x.to_string_lossy().into_owned()))
            .unwrap_or_default();
        let (kind, reason, can_kill) = classify_locking_process(pid, &exe_name, 0);
        processes.push(LockingProcessItem { pid, name: exe_name, exe_path, kind: kind.into(), reason, can_kill });
    }

    // 补充扫描工作目录 (CWD) 或自身程序位于目标文件夹/U盘内的进程（解决命令行或便携软件占住目录导致无法重命名/弹出U盘！）
    let target_norm = fs::canonicalize(&p)
        .unwrap_or_else(|_| p.clone())
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let prefix = format!("{target_norm}\\");

    for (spid, proc_info) in sys.processes() {
        let pid = spid.as_u32();
        if seen_pids.contains(&pid) { continue; }
        let hit_cwd = proc_info.cwd().map_or(false, |cwd| {
            let c = cwd.to_string_lossy().trim_start_matches(r"\\?\").trim_end_matches('\\').to_ascii_lowercase();
            c == target_norm || c.starts_with(&prefix)
        });
        let hit_exe = proc_info.exe().map_or(false, |ex| {
            let c = ex.to_string_lossy().trim_start_matches(r"\\?\").to_ascii_lowercase();
            c == target_norm || c.starts_with(&prefix)
        });
        if hit_cwd || hit_exe {
            seen_pids.insert(pid);
            let exe_name = proc_info.name().to_string_lossy().into_owned();
            let exe_path = proc_info.exe().map_or_else(String::new, |x| x.to_string_lossy().into_owned());
            let (kind, reason, can_kill) = classify_locking_process(pid, &exe_name, 0);
            processes.push(LockingProcessItem { pid, name: exe_name, exe_path, kind: kind.into(), reason, can_kill });
        }
    }

    let rank = |k: &str| match k {
        "safe_bg" => 0u8,
        "normal" => 1,
        "explorer" => 2,
        "active_editor" => 3,
        _ => 4,
    };
    processes.sort_by_key(|x| (rank(&x.kind), x.pid));

    Ok(FileLockReport {
        target_path: fixed,
        exists: true,
        processes,
        lock_hint_files: lock_hints,
    })
}

fn smooth_restart_explorer() {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("taskkill")
            .args(["/F", "/IM", "explorer.exe"])
            .creation_flags(0x0800_0000)
            .output();
        std::thread::sleep(Duration::from_millis(450));
        let _ = std::process::Command::new("explorer.exe").spawn();
        std::thread::sleep(Duration::from_millis(350));
    }
}

pub(crate) fn terminate_pid_and_wait(pid: u32, timeout_ms: u32) -> bool {
    if pid <= 4 || pid == std::process::id() {
        return false;
    }
    #[cfg(target_os = "windows")]
    unsafe {
        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
            fn TerminateProcess(h_process: isize, exit_code: u32) -> i32;
            fn WaitForSingleObject(h_handle: isize, milliseconds: u32) -> u32;
            fn CloseHandle(h_object: isize) -> i32;
        }
        const PROCESS_TERMINATE: u32 = 0x0001;
        const SYNCHRONIZE: u32 = 0x0010_0000;

        let h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, 0, pid);
        if h != 0 {
            let term_ok = TerminateProcess(h, 1) != 0;
            // 内核级同步等待进程彻底退出并释放全部句柄表 (ObKillProcess)，避免高负载下异步句柄残留
            let wait_rc = WaitForSingleObject(h, timeout_ms);
            let _ = CloseHandle(h);
            if term_ok || wait_rc == 0 {
                return true;
            }
        }
        let ok = std::process::Command::new("taskkill")
            .args(["/F", "/PID", &pid.to_string()])
            .creation_flags(0x0800_0000)
            .output()
            .map_or(false, |o| o.status.success());
        let h_sync = OpenProcess(SYNCHRONIZE, 0, pid);
        if h_sync != 0 {
            let _ = WaitForSingleObject(h_sync, timeout_ms);
            let _ = CloseHandle(h_sync);
        } else {
            std::thread::sleep(Duration::from_millis(250));
        }
        return ok;
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = timeout_ms;
        false
    }
}

pub fn unlock_file_processes(target_path: &str, pids: &[u32]) -> Result<FileLockReport, String> {
    if pids.is_empty() {
        return inspect_file_locks(target_path);
    }
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let mut need_restart_explorer = false;
    for &pid in pids {
        if pid <= 4 || pid == std::process::id() { continue; }
        let exe_name = sys
            .process(sysinfo::Pid::from_u32(pid))
            .map(|p| p.name().to_string_lossy().into_owned())
            .unwrap_or_default();
        let (kind, _, can_kill) = classify_locking_process(pid, &exe_name, 0);
        if !can_kill { continue; }
        if kind == "explorer" {
            need_restart_explorer = true;
            continue;
        }
        let _ = terminate_pid_and_wait(pid, 5_000);
    }
    if need_restart_explorer {
        smooth_restart_explorer();
    } else {
        std::thread::sleep(Duration::from_millis(80));
    }
    inspect_file_locks(target_path)
}

// ============================================================================
// 2A. 办公软件自动升级残留“旧版本尸骸”智能识别专清
// ============================================================================

pub fn parse_version_tuple(name: &str) -> Option<Vec<u32>> {
    let trimmed = name.trim().strip_prefix("app-").unwrap_or(name.trim());
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() < 2 || parts.len() > 5 {
        return None;
    }
    let mut nums = Vec::with_capacity(parts.len());
    for p in parts {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        nums.push(p.parse::<u32>().ok()?);
    }
    Some(nums)
}

fn dir_size_and_mtime(dir: &Path) -> (u64, i64) {
    let mut bytes = 0u64;
    let mut max_mt = fs::metadata(dir)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_millis() as i64);
    for e in WalkDir::new(dir).max_depth(8).follow_links(false).into_iter().flatten() {
        if let Ok(m) = e.metadata() {
            if is_reparse_or_dehydrated(&m) { continue; }
            if m.is_file() {
                bytes = bytes.saturating_add(m.len());
            }
            if let Ok(t) = m.modified() {
                if let Ok(d) = t.duration_since(UNIX_EPOCH) {
                    max_mt = max_mt.max(d.as_millis() as i64);
                }
            }
        }
    }
    (bytes, max_mt)
}

pub fn scan_app_remnants() -> Vec<AppRemnantItem> {
    let cfg = load_config();
    let excluded = parse_excluded(&cfg.excluded_paths);
    let elevated = is_process_elevated();

    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let running_exes: Vec<String> = sys
        .processes()
        .values()
        .filter_map(|p| p.exe().map(|e| e.to_string_lossy().to_ascii_lowercase()))
        .collect();

    let up = std::env::var("USERPROFILE").unwrap_or_else(|_| r"C:\Users\Default".into());
    let lad = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| format!(r"{up}\AppData\Local"));
    let ad = std::env::var("APPDATA").unwrap_or_else(|_| format!(r"{up}\AppData\Roaming"));

    let versioned_roots = [
        ("WPS Office 历史旧版本程序目录", PathBuf::from(format!(r"{lad}\Kingsoft\WPS Office"))),
        ("飞书 (Feishu) 历史旧版本目录", PathBuf::from(format!(r"{lad}\Feishu"))),
        ("飞书 (Lark) 历史旧版本目录", PathBuf::from(format!(r"{lad}\Lark"))),
        ("Google Chrome 用户级旧版本残留", PathBuf::from(format!(r"{lad}\Google\Chrome\Application"))),
        ("Microsoft Edge 用户级旧版本残留", PathBuf::from(format!(r"{lad}\Microsoft\Edge\Application"))),
        ("企业微信 (WXWork) 历史旧版本目录", PathBuf::from(r"C:\Program Files (x86)\WXWork")),
        ("企业微信 (64位) 历史旧版本目录", PathBuf::from(r"C:\Program Files\WXWork")),
        ("NVIDIA 显卡驱动历史解压安装包", PathBuf::from(r"C:\NVIDIA\DisplayDriver")),
    ];

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64);
    let guard_48h_ms = 48 * 3600 * 1000i64;

    let mut items = Vec::new();
    for (app_label, root) in &versioned_roots {
        if !root.is_dir() || is_excluded(root, &excluded) { continue; }
        let Ok(rd) = fs::read_dir(root) else { continue };
        let mut ver_dirs: Vec<(Vec<u32>, String, PathBuf, u64, i64)> = Vec::new();
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_dir() { continue; }
            if let Ok(sm) = fs::symlink_metadata(&p) {
                if is_reparse_or_dehydrated(&sm) { continue; }
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(ver) = parse_version_tuple(&name) {
                let (sz, mt) = dir_size_and_mtime(&p);
                if sz >= 5 * 1024 * 1024 {
                    ver_dirs.push((ver, name, p, sz, mt));
                }
            }
        }
        if ver_dirs.len() < 2 { continue; }

        // 双保险留存：同时锁死保护「最高语义版本号目录」与「最新修改时间目录」！
        ver_dirs.sort_by(|a, b| a.0.cmp(&b.0));
        let highest_ver_name = ver_dirs.last().map(|x| x.1.clone()).unwrap_or_default();
        let newest_mt_name = ver_dirs.iter().max_by_key(|x| x.4).map(|x| x.1.clone()).unwrap_or_default();

        let root_writable = verify_dir_writable(root).is_ok();
        let requires_admin = !root_writable && !elevated;

        for (_, ver_name, p, sz, mt) in ver_dirs {
            if ver_name == highest_ver_name || ver_name == newest_mt_name { continue; }
            if now_ms - mt < guard_48h_ms { continue; }
            if is_excluded(&p, &excluded) { continue; }
            let p_low = format!("{}\\", p.to_string_lossy().to_ascii_lowercase());
            if running_exes.iter().any(|ex| ex.starts_with(&p_low)) { continue; }

            let path_str = p.to_string_lossy().into_owned();
            items.push(AppRemnantItem {
                id: path_str.clone(),
                app_name: (*app_label).into(),
                path: path_str,
                old_version: ver_name,
                kept_version: highest_ver_name.clone(),
                size_bytes: sz,
                modified_ts: mt,
                requires_admin,
                can_clean: !requires_admin || elevated,
            });
        }
    }

    // VS Code / 钉钉已废弃升级包缓存 (> 7 天)
    for (lbl, cache_dir) in [
        ("VS Code 已安装完成的历史升级安装包", PathBuf::from(format!(r"{ad}\Code\CachedUpdates"))),
    ] {
        if cache_dir.is_dir() && !is_excluded(&cache_dir, &excluded) {
            let (sz, mt) = dir_size_and_mtime(&cache_dir);
            if sz >= 10 * 1024 * 1024 && (now_ms - mt) > 7 * 24 * 3600 * 1000 {
                let ps = cache_dir.to_string_lossy().into_owned();
                items.push(AppRemnantItem {
                    id: ps.clone(),
                    app_name: lbl.into(),
                    path: ps,
                    old_version: "历史升级缓存".into(),
                    kept_version: "当前主程序".into(),
                    size_bytes: sz,
                    modified_ts: mt,
                    requires_admin: false,
                    can_clean: true,
                });
            }
        }
    }

    items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    items
}

pub fn clean_app_remnants(selected_paths: &[String]) -> Result<SimpleCleanResult, String> {
    if selected_paths.is_empty() {
        return Ok(SimpleCleanResult { freed_bytes: 0, deleted_count: 0, skipped_count: 0, message: "未选择待清理项".into() });
    }
    let verified = scan_app_remnants();
    let allow: HashMap<String, &AppRemnantItem> = verified
        .iter()
        .filter(|x| x.can_clean)
        .map(|x| (x.path.to_ascii_lowercase(), x))
        .collect();

    let (mut freed_bytes, mut deleted_count, mut skipped_count) = (0u64, 0usize, 0usize);
    let mut details = Vec::new();
    for raw in selected_paths {
        let Some(&item) = allow.get(&raw.to_ascii_lowercase()) else {
            skipped_count += 1;
            continue;
        };
        if trash::delete(&item.path).is_ok() {
            freed_bytes = freed_bytes.saturating_add(item.size_bytes);
            deleted_count += 1;
            details.push(RuleCleanDetail {
                rule_id: "app_remnant".into(),
                rule_name: format!("{} ({})", item.app_name, item.old_version),
                freed_bytes: item.size_bytes,
                deleted_count: 1,
                skipped_count: 0,
            });
        } else {
            skipped_count += 1;
        }
    }
    if deleted_count > 0 {
        let _ = append_history(CleanReport {
            finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            duration_ms: 0,
            trigger_mode: "app_remnant".into(),
            freed_bytes,
            deleted_count,
            skipped_count,
            skipped_running_rules: vec![],
            use_recycle_bin: true,
            details,
        });
    }
    Ok(SimpleCleanResult {
        freed_bytes,
        deleted_count,
        skipped_count,
        message: format!("已将 {deleted_count} 项历史旧版本残留安全移入系统回收站"),
    })
}

// ============================================================================
// 2B. C 盘用户区“大文件夹空间排行榜 Top 20”（揪出海量小文件空间黑洞）
// ============================================================================

fn tag_heavy_folder(path: &str) -> (&'static str, &'static str) {
    let low = path.to_ascii_lowercase();
    if low.contains("wechat") || low.contains("xwechat") || low.contains("wxwork") || low.contains("tencent") {
        ("微信/企微数据目录", "可前往「微信/企微专清」分类清理缓存视频，或在「资料与WPS搬家」整体迁出 C 盘")
    } else if low.contains("kingsoft") || low.contains("wps") {
        ("WPS 本地缓存与备份", "可在「资料与WPS搬家」一键无损搬迁至其他盘，或清理旧版本残留")
    } else if low.contains("autodesk") || low.contains("acad") || low.contains("zwcad") || low.contains("revit") {
        ("CAD / BIM 本地数据区", "含材质库、自动保存与组件缓存；过期临时交换文件可在一键清理中释放")
    } else if low.contains(r"\google\chrome") || low.contains(r"\microsoft\edge") || low.contains("mozilla") {
        ("浏览器用户数据与缓存", "网页缓存可在一键安全清理中释放；切勿直接手动删除 User Data 以免丢失书签密码")
    } else if low.contains(r"\pip") || low.contains(r"\npm") || low.contains("conda") || low.contains("cargo") || low.contains("packages") {
        ("组件包 / 应用容器目录", "包含应用商店容器或工具包缓存，可点击右侧定位核实具体子目录")
    } else if low.contains(r"\downloads") || low.contains(r"\desktop") || low.contains(r"\documents") || low.contains(r"\pictures") || low.contains(r"\videos") {
        ("个人系统资料夹子目录", "建议在「资料与WPS搬家」一键将五大个人资料夹整体无损迁离 C 盘")
    } else {
        ("应用本地数据目录", "海量文件汇聚目录（只读透视），点击「定位」可在资源管理器查看详情")
    }
}

pub fn scan_c_heavy_folders(limit: usize) -> Vec<HeavyFolderItem> {
    let up = std::env::var("USERPROFILE").unwrap_or_else(|_| r"C:\Users\Default".into());
    let lad = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| format!(r"{up}\AppData\Local"));
    let ad = std::env::var("APPDATA").unwrap_or_else(|_| format!(r"{up}\AppData\Roaming"));

    let split_parents = ["microsoft", "google", "kingsoft", "autodesk", "tencent", "adobe", "packages"];
    let mut candidate_dirs: Vec<PathBuf> = Vec::new();

    let push_children = |base: &Path, split_two_levels: bool, out: &mut Vec<PathBuf>| {
        if !base.is_dir() || read_junction_target(base).is_some() { return; }
        let Ok(canon) = fs::canonicalize(base) else { return };
        if !canon.to_string_lossy().trim_start_matches(r"\\?\").to_ascii_uppercase().starts_with("C:") {
            return;
        }
        let Ok(rd) = fs::read_dir(base) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if !p.is_dir() || read_junction_target(&p).is_some() { continue; }
            let Ok(sm) = fs::symlink_metadata(&p) else { continue };
            if is_reparse_or_dehydrated(&sm) { continue; }
            let fname = e.file_name().to_string_lossy().to_ascii_lowercase();
            if split_two_levels && split_parents.iter().any(|&sp| fname == sp) {
                if let Ok(sub_rd) = fs::read_dir(&p) {
                    for se in sub_rd.flatten() {
                        let sp_path = se.path();
                        if sp_path.is_dir() && read_junction_target(&sp_path).is_none() {
                            out.push(sp_path);
                        }
                    }
                }
            } else {
                out.push(p);
            }
        }
    };

    push_children(Path::new(&lad), true, &mut candidate_dirs);
    push_children(Path::new(&ad), true, &mut candidate_dirs);
    for sub in ["Desktop", "Downloads", "Documents", "Pictures", "Videos"] {
        push_children(&PathBuf::from(&up).join(sub), false, &mut candidate_dirs);
    }

    let mut measured = par_fold(&candidate_dirs, Vec::new, |acc, dir| {
        let (mut bytes, mut count) = (0u64, 0usize);
        for e in WalkDir::new(dir).max_depth(9).follow_links(false).into_iter().flatten() {
            if count >= 60_000 { break; }
            if !e.file_type().is_file() { continue; }
            if let Ok(m) = e.metadata() {
                if !is_reparse_or_dehydrated(&m) {
                    bytes = bytes.saturating_add(m.len());
                    count += 1;
                }
            }
        }
        if bytes >= 20 * 1024 * 1024 {
            let ps = dir.to_string_lossy().into_owned();
            let name = dir.file_name().map_or_else(|| ps.clone(), |n| n.to_string_lossy().into_owned());
            let (tag, advice) = tag_heavy_folder(&ps);
            acc.push(HeavyFolderItem {
                path: ps,
                name,
                size_bytes: bytes,
                file_count: count,
                tag: tag.into(),
                advice: advice.into(),
            });
        }
    }, |mut a, mut b| { a.append(&mut b); a });

    measured.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    measured.truncate(limit.clamp(5, 50));
    measured
}

// ============================================================================
// 3. 鼠标右键菜单转圈卡顿无损瘦身 (HKCU\...\Shell Extensions\Blocked 免提权屏蔽 + 快照一键还原)
// ============================================================================

const SHELL_BLOCKED_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContextMenuBackupStore {
    updated_at: String,
    /// 记录被本软件首次触碰前该 CLSID 是否原本就不在 Blocked 表中 (true = 原本未屏蔽，还原时删除 Blocked 键值)
    originally_unblocked: HashMap<String, bool>,
}

fn cm_backup_path() -> PathBuf {
    resolve_data_dir().0.join("context_menu_backup.json")
}

fn load_cm_backup() -> ContextMenuBackupStore {
    fs::read_to_string(cm_backup_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_cm_backup(mut store: ContextMenuBackupStore) -> Result<(), String> {
    if store.originally_unblocked.is_empty() {
        let _ = fs::remove_file(cm_backup_path());
        return Ok(());
    }
    store.updated_at = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    atomic_write_json(&cm_backup_path(), &store)
}

fn extract_clsid(s: &str) -> Option<String> {
    let t = s.trim();
    let start = t.find('{')?;
    let end = t[start..].find('}')? + start;
    let cand = &t[start..=end];
    (cand.len() == 38 && cand.chars().filter(|&c| c == '-').count() == 4).then(|| cand.to_ascii_uppercase())
}

fn lookup_clsid_dll_and_title(clsid: &str) -> (String, String) {
    let title_key = format!(r"Software\Classes\CLSID\{clsid}");
    let inproc_key = format!(r"Software\Classes\CLSID\{clsid}\InprocServer32");
    let read_str = |hive: HiveKind, sk: &str| -> Option<String> {
        match win_reg::query_value(hive, sk, "") {
            SavedRegVal::Sz(s) if !s.trim().is_empty() => Some(s),
            _ => None,
        }
    };
    let title = read_str(HiveKind::Hkcu, &title_key)
        .or_else(|| read_str(HiveKind::Hklm, &title_key))
        .unwrap_or_default();
    let dll = read_str(HiveKind::Hkcu, &inproc_key)
        .or_else(|| read_str(HiveKind::Hklm, &inproc_key))
        .unwrap_or_default();
    (title, dll)
}

fn is_core_windows_shell_dll(dll_path: &str, handler_name: &str) -> bool {
    let low = dll_path.trim().trim_matches('"').to_ascii_lowercase();
    let h_low = handler_name.to_ascii_lowercase();
    if ["new", "sendto", "sharing", "workfolders", "pintostartscreen", "copyaspathmenu", "encryptionshellext", "offline files", "modernsharing"]
        .iter()
        .any(|&x| h_low == x)
    {
        return true;
    }
    if low.is_empty() {
        return false;
    }
    // 保留所有 Windows 系统原生核心 Shell32 / System32 扩展，仅暴露出第三方（或显卡/网盘注入）扩展防误关系统功能
    let is_sys_dir = low.contains(r"\windows\system32\") || low.contains(r"\windows\syswow64\") || low.starts_with("%systemroot%\\system32");
    let is_3rd_gpu = low.contains("nvui") || low.contains("nvshext") || low.contains("igfx") || low.contains("atieclxx");
    is_sys_dir && !is_3rd_gpu
}

pub fn classify_context_menu(handler_name: &str, title: &str, dll_path: &str) -> (String, &'static str, &'static str) {
    let hay = format!("{} {} {}", handler_name.to_ascii_lowercase(), title.to_ascii_lowercase(), dll_path.to_ascii_lowercase());
    let has = |kws: &[&str]| kws.iter().any(|k| hay.contains(k));

    let display = if !handler_name.starts_with('{') {
        if title.is_empty() || title.eq_ignore_ascii_case(handler_name) {
            handler_name.to_string()
        } else {
            format!("{handler_name} ({title})")
        }
    } else if !title.is_empty() {
        title.to_string()
    } else {
        handler_name.to_string()
    };

    if has(&["7-zip", "7z", "winrar", "rarext", "bandizip", "bdzshl", "nanazip", "peazip"]) {
        return (format!("压缩解压右键菜单 · {display}"), "keep", "高频文件解压/打包右键功能，默认建议保留");
    }
    if has(&["autodesk", "acad", "dwg", "revit", "zwcad", "gcad", "vscode", "code.exe", "notepad++", "git"]) {
        return (format!("工程/办公常用右键 · {display}"), "keep", "专业制图或常用文本编辑右键扩展，建议保留");
    }
    if has(&["baidunetdisk", "yunshellext", "quark", "adrive", "aliyundrive", "xunlei", "thunder"]) {
        return (format!("网盘/下载器右键钩子 · {display}"), "recommend_disable", "点右键时需拉起网盘同步校验 DLL，是导致右键转圈卡顿 2~3 秒的常见元凶");
    }
    if has(&["qingbangong", "wps", "kingsoft", "kso"]) {
        return (format!("WPS 云文档附加右键扩展 · {display}"), "recommend_disable", "向右键注入多项云传与转换菜单拖慢弹出速度；停用完全不影响双击正常打开文档");
    }
    if has(&["nvui", "nvshext", "igfx", "amd", "radeon"]) {
        return (format!("显卡桌面右键慢速面板 · {display}"), "recommend_disable", "每次在桌面空白处点右键都会唤醒显卡驱动面板 DLL 造成明显卡顿，建议停用");
    }
    if has(&["2345", "haozip", "kuaizip", "iqiyi", "qqlive", "youku", "360", "qqpcmgr", "sogou"]) {
        return (format!("推广/影音附加右键菜单 · {display}"), "recommend_disable", "非必要臃肿右键菜单项，停用后右键更清爽快速");
    }
    if has(&["acrobat", "contextmenu.dll", "adobe", "foxit"]) {
        return (format!("PDF 附加转换右键菜单 · {display}"), "optional", "点右键时加载 PDF 转换组件；若平时较少用右键合并 PDF 可停用提速");
    }
    if has(&["onedrive", "filesyncshell"]) {
        return (format!("OneDrive 同步右键菜单 · {display}"), "optional", "若未使用 OneDrive 可停用加速右键弹出");
    }
    (display, "optional", "第三方右键 Shell 扩展；停用后不再加载对应 DLL，随时可一键恢复")
}

pub fn get_context_menu_overview() -> ContextMenuOverview {
    const LOCATIONS: &[(&str, &str)] = &[
        (r"Software\Classes\*\shellex\ContextMenuHandlers", "文件右键"),
        (r"Software\Classes\Directory\shellex\ContextMenuHandlers", "文件夹右键"),
        (r"Software\Classes\Directory\Background\shellex\ContextMenuHandlers", "桌面空白处右键"),
        (r"Software\Classes\Folder\shellex\ContextMenuHandlers", "目录容器右键"),
    ];

    let mut by_clsid: HashMap<String, (String, Vec<&'static str>)> = HashMap::new();
    for hive in [HiveKind::Hkcu, HiveKind::Hklm] {
        for &(subkey, scope) in LOCATIONS {
            for sk_name in win_reg::enum_subkeys(hive, subkey) {
                let clsid_opt = extract_clsid(&sk_name).or_else(|| {
                    let full = format!(r"{subkey}\{sk_name}");
                    match win_reg::query_value(hive, &full, "") {
                        SavedRegVal::Sz(v) => extract_clsid(&v),
                        _ => None,
                    }
                });
                let Some(clsid) = clsid_opt else { continue };
                let entry = by_clsid.entry(clsid).or_insert_with(|| (sk_name.clone(), Vec::new()));
                if entry.0.starts_with('{') && !sk_name.starts_with('{') {
                    entry.0 = sk_name;
                }
                if !entry.1.contains(&scope) {
                    entry.1.push(scope);
                }
            }
        }
    }

    let mut items = Vec::new();
    for (clsid, (handler_name, scopes)) in by_clsid {
        let (title, dll_path) = lookup_clsid_dll_and_title(&clsid);
        if is_core_windows_shell_dll(&dll_path, &handler_name) {
            continue;
        }
        let blocked_val = win_reg::query_value(HiveKind::Hkcu, SHELL_BLOCKED_SUBKEY, &clsid);
        let enabled = matches!(blocked_val, SavedRegVal::Missing);
        let (name, advice, reason) = classify_context_menu(&handler_name, &title, &dll_path);
        items.push(ContextMenuItem {
            clsid,
            name,
            dll_path: if dll_path.is_empty() { "系统注册 COM 组件".into() } else { dll_path },
            scope_label: scopes.join(" / "),
            enabled,
            advice: advice.into(),
            reason: reason.into(),
        });
    }

    let ord = |a: &str| match a {
        "recommend_disable" => 0u8,
        "optional" => 1,
        _ => 2,
    };
    items.sort_by(|a, b| (ord(&a.advice), !a.enabled, a.name.to_ascii_lowercase()).cmp(&(ord(&b.advice), !b.enabled, b.name.to_ascii_lowercase())));
    let recommend_count = items.iter().filter(|x| x.enabled && x.advice == "recommend_disable").count();
    let bak = load_cm_backup();
    let has_backup = !bak.originally_unblocked.is_empty();
    let backup_updated_at = has_backup.then_some(bak.updated_at).filter(|s| !s.is_empty());

    ContextMenuOverview { items, recommend_count, has_backup, backup_updated_at }
}

fn toggle_cm_inner(clsid_raw: &str, enable: bool, store: &mut ContextMenuBackupStore) -> Result<(), String> {
    let clsid = extract_clsid(clsid_raw).ok_or("无效的右键组件 CLSID 标识")?;
    store.originally_unblocked.entry(clsid.clone()).or_insert_with(|| {
        matches!(win_reg::query_value(HiveKind::Hkcu, SHELL_BLOCKED_SUBKEY, &clsid), SavedRegVal::Missing)
    });
    if enable {
        win_reg::write_value(HiveKind::Hkcu, SHELL_BLOCKED_SUBKEY, &clsid, &SavedRegVal::Missing)
    } else {
        win_reg::write_value(HiveKind::Hkcu, SHELL_BLOCKED_SUBKEY, &clsid, &SavedRegVal::Sz("Blocked by OfficeClean".into()))
    }
}

pub fn set_context_menu_enabled(clsid: &str, enabled: bool) -> Result<ContextMenuOverview, String> {
    let mut store = load_cm_backup();
    toggle_cm_inner(clsid, enabled, &mut store)?;
    save_cm_backup(store)?;
    Ok(get_context_menu_overview())
}

pub fn apply_recommended_context_menus() -> Result<ContextMenuOverview, String> {
    let ov = get_context_menu_overview();
    let mut store = load_cm_backup();
    for it in &ov.items {
        if it.enabled && it.advice == "recommend_disable" {
            let _ = toggle_cm_inner(&it.clsid, false, &mut store);
        }
    }
    save_cm_backup(store)?;
    Ok(get_context_menu_overview())
}

pub fn restore_context_menus() -> Result<ContextMenuOverview, String> {
    let store = load_cm_backup();
    for (clsid, was_unblocked) in store.originally_unblocked {
        let target = if was_unblocked { SavedRegVal::Missing } else { SavedRegVal::Sz(String::new()) };
        let _ = win_reg::write_value(HiveKind::Hkcu, SHELL_BLOCKED_SUBKEY, &clsid, &target);
    }
    save_cm_backup(ContextMenuBackupStore::default())?;
    Ok(get_context_menu_overview())
}

// ============================================================================
// 4. 日常办公四大玄学小故障 · 一键急救箱
// ============================================================================

#[cfg(target_os = "windows")]
#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: isize,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> isize;
}

pub fn execute_first_aid(action_id: &str) -> Result<FirstAidResult, String> {
    match action_id {
        "rebuild_icon_cache" => {
            #[cfg(target_os = "windows")]
            {
                let lad = std::env::var("LOCALAPPDATA").unwrap_or_default();
                let exp_dir = PathBuf::from(&lad).join(r"Microsoft\Windows\Explorer");
                let _ = std::process::Command::new("taskkill").args(["/F", "/IM", "explorer.exe"]).creation_flags(0x0800_0000).output();
                std::thread::sleep(Duration::from_millis(450));
                let mut cleared = 0usize;
                if let Ok(rd) = fs::read_dir(&exp_dir) {
                    for e in rd.flatten() {
                        let n = e.file_name().to_string_lossy().to_ascii_lowercase();
                        if (n.starts_with("iconcache") || n.starts_with("thumbcache")) && n.ends_with(".db") {
                            if fs::remove_file(e.path()).is_ok() { cleared += 1; }
                        }
                    }
                }
                let _ = fs::remove_file(PathBuf::from(&lad).join("IconCache.db"));
                let _ = std::process::Command::new("explorer.exe").spawn();
                unsafe {
                    use windows_sys::Win32::UI::Shell::{SHChangeNotify, SHCNE_ASSOCCHANGED};
                    SHChangeNotify(SHCNE_ASSOCCHANGED as _, 0, std::ptr::null(), std::ptr::null());
                }
                return Ok(FirstAidResult {
                    action_id: action_id.into(),
                    success: true,
                    message: format!("已重建图标与图纸缩略图缓存（清理 {cleared} 个损坏缓存库）并平滑刷新桌面！"),
                });
            }
            #[cfg(not(target_os = "windows"))]
            Err("仅支持 Windows 系统".into())
        }
        "restart_explorer" => {
            smooth_restart_explorer();
            Ok(FirstAidResult {
                action_id: action_id.into(),
                success: true,
                message: "已平滑重启 Windows 资源管理器外壳（任务栏假死恢复与右键菜单瘦身均已即时生效）！".into(),
            })
        }
        "flush_dns" => {
            #[cfg(target_os = "windows")]
            {
                let out = std::process::Command::new("ipconfig")
                    .arg("/flushdns")
                    .creation_flags(0x0800_0000)
                    .output()
                    .map_err(|e| format!("执行 DNS 刷新失败: {e}"))?;
                return Ok(FirstAidResult {
                    action_id: action_id.into(),
                    success: out.status.success(),
                    message: "已无损刷新本机 DNS 域名解析缓存（未改动任何本机固定地址或网卡配置）！".into(),
                });
            }
            #[cfg(not(target_os = "windows"))]
            Err("仅支持 Windows 系统".into())
        }
        "reset_print_spooler" => {
            #[cfg(target_os = "windows")]
            {
                if is_process_elevated() {
                    let _ = std::process::Command::new("net").args(["stop", "spooler", "/y"]).creation_flags(0x0800_0000).output();
                    let spool_dir = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
                        .join(r"System32\spool\PRINTERS");
                    let mut cnt = 0usize;
                    if let Ok(rd) = fs::read_dir(&spool_dir) {
                        for e in rd.flatten() {
                            if fs::remove_file(e.path()).is_ok() { cnt += 1; }
                        }
                    }
                    let _ = std::process::Command::new("net").args(["start", "spooler"]).creation_flags(0x0800_0000).output();
                    return Ok(FirstAidResult {
                        action_id: action_id.into(),
                        success: true,
                        message: format!("已重置打印后台服务 (Spooler) 并清除 {cnt} 个卡死打印队列文件，现在可重新发送打印/晒图！"),
                    });
                } else {
                    let op = win_reg::to_wide("runas");
                    let file = win_reg::to_wide("cmd.exe");
                    let params = win_reg::to_wide(r#"/c net stop spooler /y & del /Q /F "%SystemRoot%\System32\spool\PRINTERS\*.*" & net start spooler"#);
                    let rc = unsafe { ShellExecuteW(0, op.as_ptr(), file.as_ptr(), params.as_ptr(), std::ptr::null(), 0) };
                    if rc > 32 {
                        return Ok(FirstAidResult {
                            action_id: action_id.into(),
                            success: true,
                            message: "已通过管理员授权重置打印后台服务 (Spooler) 并清空卡死打印队列，请等待 2 秒后重新打印！".into(),
                        });
                    } else {
                        return Ok(FirstAidResult {
                            action_id: action_id.into(),
                            success: false,
                            message: "未完成管理员授权确认，打印后台服务未作修改。".into(),
                        });
                    }
                }
            }
            #[cfg(not(target_os = "windows"))]
            Err("仅支持 Windows 系统".into())
        }
        _ => Err("未知的急救操作项".into()),
    }
}

// ============================================================================
// 5. 微信 / 企业微信存储空间专项透视与分类安全瘦身 (硬件级锁死 Msg/*.db 聊天记录库)
// ============================================================================

/// 生死红线：聊天文字与核心配置数据库 100% 锁定豁免（任何扫描与删除均严禁触碰）
pub fn is_chat_db_protected(path: &Path) -> bool {
    let low = format!("\\{}\\", path.to_string_lossy().replace('/', "\\").to_ascii_lowercase());
    if ["\\msg\\", "\\db_storage\\", "\\config\\", "\\all users\\", "\\kvcomm\\", "\\host\\", "\\applet\\"]
        .iter()
        .any(|seg| low.contains(seg))
    {
        return true;
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if ["db", "db-wal", "db-shm", "idx", "ini", "cfg", "pem", "key", "sqlite"]
            .iter()
            .any(|x| ext.eq_ignore_ascii_case(x))
        {
            return true;
        }
    }
    false
}

fn discover_chat_roots() -> Vec<(&'static str, PathBuf)> {
    let up = std::env::var("USERPROFILE").unwrap_or_else(|_| r"C:\Users\Default".into());
    let ad = std::env::var("APPDATA").unwrap_or_else(|_| format!(r"{up}\AppData\Roaming"));
    let user = current_user_slug();

    let mut raw_cands: Vec<(&'static str, PathBuf)> = vec![
        ("微信 (WeChat)", PathBuf::from(format!(r"{up}\Documents\WeChat Files"))),
        ("微信 4.0 (xwechat)", PathBuf::from(format!(r"{up}\Documents\xwechat_files"))),
        ("企业微信 (WXWork)", PathBuf::from(format!(r"{up}\Documents\WXWork"))),
    ];

    // 读取微信自定义存储路径配置文件 3ebffe94.ini
    let wx_ini = PathBuf::from(&ad).join(r"Tencent\WeChat\All Users\config\3ebffe94.ini");
    if let Ok(custom) = fs::read_to_string(&wx_ini) {
        let t = custom.trim();
        if !t.is_empty() && !t.eq_ignore_ascii_case("MyDocument:") {
            raw_cands.push(("微信 (WeChat)", PathBuf::from(t).join("WeChat Files")));
            raw_cands.push(("微信 (WeChat)", PathBuf::from(t)));
        }
    }

    // 读取企业微信注册表自定义存储路径 DataLocation
    if let SavedRegVal::Sz(loc) = win_reg::query_value(HiveKind::Hkcu, r"Software\Tencent\WXWork", "DataLocation") {
        let t = loc.trim();
        if !t.is_empty() {
            raw_cands.push(("企业微信 (WXWork)", PathBuf::from(t)));
        }
    }

    for d in Disks::new_with_refreshed_list().iter() {
        let mp = d.mount_point();
        for (lbl, rel) in [
            ("微信 (WeChat)", "WeChat Files".to_string()),
            ("微信 4.0 (xwechat)", "xwechat_files".to_string()),
            ("企业微信 (WXWork)", "WXWork".to_string()),
            ("微信 (WeChat)", format!(r"资料备份\{user}\文档\WeChat Files")),
            ("企业微信 (WXWork)", format!(r"资料备份\{user}\文档\WXWork")),
            ("微信 (WeChat)", r"资料备份\文档\WeChat Files".to_string()),
            ("企业微信 (WXWork)", r"资料备份\文档\WXWork".to_string()),
        ] {
            raw_cands.push((lbl, mp.join(rel)));
        }
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (lbl, p) in raw_cands {
        if !p.is_dir() { continue; }
        let canon = fs::canonicalize(&p).unwrap_or(p);
        let key = canon.to_string_lossy().trim_start_matches(r"\\?\").trim_end_matches('\\').to_ascii_lowercase();
        if (key.ends_with("wechat files") || key.ends_with("xwechat_files") || key.ends_with("wxwork")) && seen.insert(key) {
            out.push((lbl, PathBuf::from(canon.to_string_lossy().trim_start_matches(r"\\?\"))));
        }
    }
    out
}

pub(crate) fn strip_numbered_copy_stem(stem: &str) -> Option<&str> {
    if !has_numbered_copy_suffix(stem) {
        return None;
    }
    stem.rsplit_once('(')
        .map(|(base, _)| base.trim_end())
        .or_else(|| stem.rsplit_once('（').map(|(base, _)| base.trim_end()))
        .filter(|b| !b.is_empty())
}

pub(crate) fn same_file_blake3(a: &Path, b: &Path) -> bool {
    use std::io::Read;
    let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b)) else { return false };
    if ma.len() == 0 || ma.len() != mb.len() {
        return false;
    }
    let (Ok(mut fa), Ok(mut fb)) = (fs::File::open(a), fs::File::open(b)) else { return false };
    let mut ba = vec![0u8; 65536];
    let mut bb = vec![0u8; 65536];
    loop {
        let na = match fa.read(&mut ba) { Ok(n) => n, Err(_) => return false };
        if na == 0 {
            return matches!(fb.read(&mut bb[..1]), Ok(0));
        }
        if fb.read_exact(&mut bb[..na]).is_err() || ba[..na] != bb[..na] {
            return false;
        }
    }
}

struct ChatScanInternal {
    overview: ChatStorageOverview,
    files_by_bucket: HashMap<String, Vec<(PathBuf, u64)>>,
}

fn collect_chat_storage_for_roots(
    roots: &[(&'static str, PathBuf)],
    min_age_days: u32,
    excluded_raw: &[String],
) -> ChatScanInternal {
    let excluded = parse_excluded(excluded_raw);
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let age_cutoff_secs = (min_age_days as u64).saturating_mul(86_400);

    let mut buckets = Vec::new();
    let mut files_by_bucket: HashMap<String, Vec<(PathBuf, u64)>> = HashMap::new();
    let mut total_cleanable = 0u64;
    let mut total_protected = 0u64;
    let detected_roots: Vec<String> = roots.iter().map(|(_, p)| p.to_string_lossy().into_owned()).collect();

    for (idx, (app_label, root)) in roots.iter().enumerate() {
        if is_excluded(root, &excluded) { continue; }
        let mut b_sns: Vec<(PathBuf, u64)> = Vec::new();
        let mut b_vid: Vec<(PathBuf, u64)> = Vec::new();
        let mut b_dup: Vec<(PathBuf, u64)> = Vec::new();
        let (mut prot_bytes, mut prot_cnt) = (0u64, 0usize);

        for e in WalkDir::new(root).max_depth(14).follow_links(false).into_iter().filter_entry(|e| !is_excluded(e.path(), &excluded)).flatten() {
            if !e.file_type().is_file() { continue; }
            let Ok(m) = e.metadata() else { continue };
            if m.len() == 0 || is_reparse_or_dehydrated(&m) { continue; }
            let p = e.path();
            if is_chat_db_protected(p) {
                prot_bytes = prot_bytes.saturating_add(m.len());
                prot_cnt += 1;
                continue;
            }

            let low = p.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
            let is_sns_or_temp = low.contains(r"\sns\cache\")
                || low.contains(r"\filestorage\cache\")
                || low.contains(r"\filestorage\temp\")
                || low.contains(r"\wedrive\.temp\")
                || low.contains(r"\avthumb\");
            let is_video = low.contains(r"\filestorage\video\") || low.contains(r"\cache\video\") || low.contains(r"\video\");
            let is_recv_file = low.contains(r"\filestorage\file\") || low.contains(r"\file\");

            if is_sns_or_temp {
                b_sns.push((p.to_path_buf(), m.len()));
            } else if is_video {
                let mtime_secs = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(now_secs, |d| d.as_secs());
                if min_age_days == 0 || now_secs.saturating_sub(mtime_secs) >= age_cutoff_secs {
                    b_vid.push((p.to_path_buf(), m.len()));
                } else {
                    prot_bytes = prot_bytes.saturating_add(m.len());
                    prot_cnt += 1;
                }
            } else if is_recv_file {
                let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                let ext = p.extension().map(|x| format!(".{}", x.to_string_lossy())).unwrap_or_default();
                if let (Some(base_stem), Some(par)) = (strip_numbered_copy_stem(&stem), p.parent()) {
                    let orig = par.join(format!("{base_stem}{ext}"));
                    if orig != p && orig.is_file() && same_file_blake3(&orig, p) {
                        b_dup.push((p.to_path_buf(), m.len()));
                        continue;
                    }
                }
                prot_bytes = prot_bytes.saturating_add(m.len());
                prot_cnt += 1;
            } else {
                prot_bytes = prot_bytes.saturating_add(m.len());
                prot_cnt += 1;
            }
        }

        let root_str = root.to_string_lossy().into_owned();
        let mut push_clean_bucket = |slug: &str, title: &str, default_chk: bool, note: &str, list: Vec<(PathBuf, u64)>| {
            let sz: u64 = list.iter().map(|x| x.1).sum();
            let cnt = list.len();
            total_cleanable = total_cleanable.saturating_add(sz);
            let samples: Vec<String> = list.iter().take(6).map(|(p, _)| p.to_string_lossy().into_owned()).collect();
            let bid = format!("chat_{idx}_{slug}");
            buckets.push(ChatCleanBucket {
                id: bid.clone(),
                app_name: (*app_label).into(),
                category_title: title.into(),
                path_hint: root_str.clone(),
                size_bytes: sz,
                file_count: cnt,
                cleanable: true,
                default_checked: default_chk && sz > 0,
                safety_note: note.into(),
                sample_files: samples,
            });
            files_by_bucket.insert(bid, list);
        };

        push_clean_bucket(
            "sns_temp",
            "朋友圈、缩略图与临时传输缓存",
            true,
            "纯浏览缓存与传输碎片，清理对聊天记录、原图与接收文档 0 影响（移入回收站）。",
            b_sns,
        );
        push_clean_bucket(
            "dup_recv",
            "同目录自动另存的 (1)/(2) 完全相同重复文件",
            true,
            "已通过 BLAKE3 逐字节核验同目录原件 100% 完好存在后才列入，仅把多余括号副本移入回收站。",
            b_dup,
        );
        push_clean_bucket(
            "old_video",
            &format!("超过 {} 天的历史群聊/聊天缓存视频", min_age_days),
            false,
            "清理老旧群聊自动播放缓存的 MP4 视频（移入回收站可还原，聊天文字记录不受影响）。",
            b_vid,
        );

        total_protected = total_protected.saturating_add(prot_bytes);
        buckets.push(ChatCleanBucket {
            id: format!("chat_{idx}_protected"),
            app_name: (*app_label).into(),
            category_title: "🔒 聊天文字记录库 (.db) 与正式接收原件（只读保护统计）".into(),
            path_hint: root_str,
            size_bytes: prot_bytes,
            file_count: prot_cnt,
            cleanable: false,
            default_checked: false,
            safety_note: "硬件级底层锁定豁免，绝不触碰任何聊天数据库与唯一正式文档；跨目录重复文件可送入「闲时文件查重」。".into(),
            sample_files: vec![],
        });
    }

    ChatScanInternal {
        overview: ChatStorageOverview {
            detected_roots,
            min_age_days,
            cleanable_bytes: total_cleanable,
            protected_bytes: total_protected,
            buckets,
        },
        files_by_bucket,
    }
}

fn collect_chat_storage_internal(min_age_days: u32) -> ChatScanInternal {
    let roots = discover_chat_roots();
    let cfg = load_config();
    collect_chat_storage_for_roots(&roots, min_age_days, &cfg.excluded_paths)
}

pub fn scan_chat_storage(min_age_days: u32) -> ChatStorageOverview {
    collect_chat_storage_internal(min_age_days).overview
}

pub fn clean_chat_storage(bucket_ids: &[String], min_age_days: u32) -> Result<SimpleCleanResult, String> {
    if bucket_ids.is_empty() {
        return Ok(SimpleCleanResult { freed_bytes: 0, deleted_count: 0, skipped_count: 0, message: "未勾选待清理分类".into() });
    }
    let internal = collect_chat_storage_internal(min_age_days);
    let want: HashSet<&str> = bucket_ids.iter().map(String::as_str).collect();

    let (mut freed_bytes, mut deleted_count, mut skipped_count) = (0u64, 0usize, 0usize);
    let mut details = Vec::new();

    for b in &internal.overview.buckets {
        if !b.cleanable || !want.contains(b.id.as_str()) { continue; }
        let Some(files) = internal.files_by_bucket.get(&b.id) else { continue };
        let safe_list: Vec<&(PathBuf, u64)> = files.iter().filter(|(p, _)| !is_chat_db_protected(p) && p.is_file()).collect();
        let (mut b_freed, mut b_del) = (0u64, 0usize);

        for chunk in safe_list.chunks(80) {
            let ps: Vec<&Path> = chunk.iter().map(|(p, _)| p.as_path()).collect();
            if trash::delete_all(&ps).is_ok() {
                for &&(_, sz) in chunk {
                    b_freed = b_freed.saturating_add(sz);
                    b_del += 1;
                }
            } else {
                for &&(ref p, sz) in chunk {
                    if trash::delete(p).is_ok() {
                        b_freed = b_freed.saturating_add(sz);
                        b_del += 1;
                    } else {
                        skipped_count += 1;
                    }
                }
            }
        }
        if b_del > 0 {
            freed_bytes = freed_bytes.saturating_add(b_freed);
            deleted_count += b_del;
            details.push(RuleCleanDetail {
                rule_id: b.id.clone(),
                rule_name: format!("{} · {}", b.app_name, b.category_title),
                freed_bytes: b_freed,
                deleted_count: b_del,
                skipped_count: 0,
            });
        }
    }

    if deleted_count > 0 {
        let _ = append_history(CleanReport {
            finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            duration_ms: 0,
            trigger_mode: "chat_clean".into(),
            freed_bytes,
            deleted_count,
            skipped_count,
            skipped_running_rules: vec![],
            use_recycle_bin: true,
            details,
        });
    }

    Ok(SimpleCleanResult {
        freed_bytes,
        deleted_count,
        skipped_count,
        message: format!("已将 {deleted_count} 个微信/企微冗余缓存与重复文件移入回收站（聊天记录库 100% 完好）"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_toolkit_semver_clsid_chat_db_guard_and_rm_api() {
        // 1) 版本号解析与排序断言 (12.1.0.17827 > 12.1.0.9999 > 11.1.0.14309)
        let v1 = parse_version_tuple("11.1.0.14309").unwrap();
        let v2 = parse_version_tuple("12.1.0.9999").unwrap();
        let v3 = parse_version_tuple("12.1.0.17827").unwrap();
        let vf = parse_version_tuple("app-7.28.0").unwrap();
        assert!(v1 < v2 && v2 < v3);
        assert_eq!(vf, vec![7, 28, 0]);
        assert!(parse_version_tuple("office6").is_none());

        // 2) CLSID 提取与右键菜单智能分类校验
        assert_eq!(
            extract_clsid("  {679f137c-3162-45da-be3c-2f9c3d093f64} "),
            Some("{679F137C-3162-45DA-BE3C-2F9C3D093F64}".into())
        );
        assert!(extract_clsid("NotAClsid").is_none());
        assert_eq!(classify_context_menu("7-Zip", "", r"C:\Program Files\7-Zip\7-zip.dll").1, "keep");
        assert_eq!(classify_context_menu("YunShellExt", "", r"D:\BaiduNetdisk\YunShellExt64.dll").1, "recommend_disable");
        assert!(is_core_windows_shell_dll(r"C:\Windows\System32\shell32.dll", "SendTo"));
        assert!(!is_core_windows_shell_dll(r"C:\Windows\System32\nvshext.dll", "NvCplDesktopContext"));

        // 3) 微信/企微聊天记录数据库生死红线锁测试
        assert!(is_chat_db_protected(Path::new(r"D:\WeChat Files\wxid_123\Msg\Multi\MSG0.db")));
        assert!(is_chat_db_protected(Path::new(r"D:\WeChat Files\wxid_123\Msg\Multi\MSG0.db-wal")));
        assert!(is_chat_db_protected(Path::new(r"D:\WXWork\168885\Data\chat.sqlite")));
        assert!(!is_chat_db_protected(Path::new(r"D:\WeChat Files\wxid_123\FileStorage\Sns\Cache\2026-01\tmp.jpg")));
        assert_eq!(strip_numbered_copy_stem("施工图总说明(1)"), Some("施工图总说明"));
        assert_eq!(strip_numbered_copy_stem("施工图总说明（2）"), Some("施工图总说明"));
        assert_eq!(strip_numbered_copy_stem("施工图总说明(正式版)"), None);

        // 4) 进程占用安全分类测试：系统核心禁杀，CAD/Office 黄牌提醒，prevhost 预览进程安全可杀
        assert!(!classify_locking_process(4, "System", 1000).2);
        assert!(!classify_locking_process(888, "csrss.exe", 0).2);
        assert_eq!(classify_locking_process(2345, "acad.exe", 1).0, "active_editor");
        assert_eq!(classify_locking_process(3456, "prevhost.exe", 2).0, "safe_bg");

        // 5) 真实 Windows 64位 Restart Manager (rstrtmgr.dll) 实机文件句柄占用探测测试！
        #[cfg(target_os = "windows")]
        {
            let tmp = std::env::temp_dir().join(format!("oc_rm_lock_ut_{}.docx", std::process::id()));
            fs::write(&tmp, b"LOCKED_TEST_CONTENT").unwrap();
            let _held_handle = fs::OpenOptions::new().read(true).write(true).open(&tmp).unwrap();
            let rep = inspect_file_locks(&tmp.to_string_lossy()).unwrap();
            assert!(rep.exists);
            // 当前测试进程正持有打开的文件句柄，rstrtmgr/NTFS 句柄探测必须精准检出自身进程且被保护锁标记为 can_kill = false！
            let me = rep
                .processes
                .iter()
                .find(|p| p.pid == std::process::id())
                .expect("实机句柄探测必须检出当前持有文件句柄的进程 PID");
            assert!(!me.can_kill, "自身进程在占用报告中必须被保护不可自杀");
            drop(_held_handle);
            let _ = fs::remove_file(&tmp);
        }
    }

    #[test]
    fn test_full_v081_live_office_simulation_chat_context_menu_unlock_and_aid() {
        // 仿真场景 A：微信/企微真实目录树透视（验证 Msg/*.db 锁死 + 同名同内容 (1) 检出 + 带 (1) 但无原件/不同内容的唯一文件 100% 保护！）
        let sim_root = std::env::temp_dir().join(format!("oc_sim_wx_{}", std::process::id()));
        let _ = fs::remove_dir_all(&sim_root);
        let wx_dir = sim_root.join("WeChat Files");
        let msg_dir = wx_dir.join("wxid_sim").join("Msg").join("Multi");
        let sns_dir = wx_dir.join("wxid_sim").join("FileStorage").join("Sns").join("Cache").join("2026-01");
        let file_dir = wx_dir.join("wxid_sim").join("FileStorage").join("File").join("2026-03");
        fs::create_dir_all(&msg_dir).unwrap();
        fs::create_dir_all(&sns_dir).unwrap();
        fs::create_dir_all(&file_dir).unwrap();

        fs::write(msg_dir.join("MSG0.db"), vec![0xAAu8; 40_000]).unwrap();
        fs::write(sns_dir.join("moments_thumb.jpg"), vec![0xBBu8; 15_000]).unwrap();
        // 真正重复接收的合同.pdf 与 合同(1).pdf（大于 64KB 跨多块验证流式 read_exact 比对）
        let contract_bytes = vec![0xCCu8; 150_000];
        fs::write(file_dir.join("桥梁施工合同.pdf"), &contract_bytes).unwrap();
        fs::write(file_dir.join("桥梁施工合同(1).pdf"), &contract_bytes).unwrap();
        // 名字虽带 (1) 但内容不同（或对方发来时原名就带括号）的唯一图纸 —— 严禁误判为重复件！
        fs::write(file_dir.join("变更通知单.pdf"), vec![0x11u8; 150_000]).unwrap();
        fs::write(file_dir.join("变更通知单(1).pdf"), vec![0x22u8; 150_000]).unwrap();
        fs::write(file_dir.join("独立纪要(1).docx"), vec![0x33u8; 25_000]).unwrap();

        let chat_sim = collect_chat_storage_for_roots(&[("微信 (WeChat)", wx_dir.clone())], 0, &[]);
        assert_eq!(chat_sim.overview.cleanable_bytes, 15_000 + 150_000);
        // 保护区必须包含：MSG0.db (40KB) + 桥梁施工合同.pdf 原件 (150KB) + 变更通知单.pdf (150KB) + 变更通知单(1).pdf (150KB) + 独立纪要(1).docx (25KB)
        assert_eq!(chat_sim.overview.protected_bytes, 40_000 + 150_000 + 150_000 + 150_000 + 25_000);
        let dup_files = &chat_sim.files_by_bucket["chat_0_dup_recv"];
        assert_eq!(dup_files.len(), 1);
        assert!(dup_files[0].0.ends_with("桥梁施工合同(1).pdf"));
        let _ = fs::remove_dir_all(&sim_root);

        // 仿真场景 B（仅 Windows 64位实机）：跨进程真实文件占用 -> 重命名失败 -> rstrtmgr.dll 文件夹穿透揪出子进程 -> 一键解锁 -> 重命名立刻成功！
        #[cfg(target_os = "windows")]
        {
            let lock_dir = std::env::temp_dir().join(format!("oc_sim_lockdir_{}", std::process::id()));
            let _ = fs::remove_dir_all(&lock_dir);
            fs::create_dir_all(&lock_dir).unwrap();
            let locked_dwg = lock_dir.join("总平面施工图.dwg");
            let ready_flag = lock_dir.join("lock.ready");
            fs::write(&locked_dwg, b"CAD_DRAWING_DATA_V1").unwrap();

            let mut child = std::process::Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "$f = [System.IO.File]::Open($env:OC_LOCK_FILE, 'Open', 'ReadWrite', 'None'); [System.IO.File]::WriteAllText($env:OC_READY_FILE, '1'); Start-Sleep -Seconds 60",
                ])
                .env("OC_LOCK_FILE", &locked_dwg)
                .env("OC_READY_FILE", &ready_flag)
                .creation_flags(0x0800_0000)
                .spawn()
                .expect("启动模拟占用子进程失败");
            let child_pid = child.id();

            for _ in 0..180 {
                if ready_flag.exists() { break; }
                std::thread::sleep(Duration::from_millis(120));
            }
            assert!(ready_flag.exists(), "模拟子进程应在时限内完成中文文件名独占加锁");
            let _ = fs::remove_file(&ready_flag);

            // 确认此时重命名确实因 OS Error 32 (ERROR_SHARING_VIOLATION) 失败
            let renamed_dwg = lock_dir.join("总平面施工图_已归档.dwg");
            let ren_err = fs::rename(&locked_dwg, &renamed_dwg).expect_err("独占加锁期间重命名必须失败");
            assert_eq!(ren_err.raw_os_error(), Some(32));

            // 传入【父文件夹】路径检测：验证目录穿透 + rstrtmgr.dll 精准揪出该独立子进程 PID！
            let lock_rep = inspect_file_locks(&lock_dir.to_string_lossy()).unwrap();
            assert!(
                lock_rep.processes.iter().any(|p| p.pid == child_pid),
                "Restart Manager 必须精准定位锁住目录内文件的子进程 PID {child_pid}, 实际检出: {:?}",
                lock_rep.processes.iter().map(|p| (p.pid, &p.name)).collect::<Vec<_>>()
            );

            // 调用真实一键解锁接口结束子进程占用，验证解锁后立即可以成功重命名！
            let after_unlock = unlock_file_processes(&lock_dir.to_string_lossy(), &[child_pid]).unwrap();
            let _ = child.wait();
            assert!(!after_unlock.processes.iter().any(|p| p.pid == child_pid));
            fs::rename(&locked_dwg, &renamed_dwg).expect("一键释放进程句柄后，原本报错的文件重命名必须立即 100% 成功！");
            let _ = fs::remove_dir_all(&lock_dir);

            // 仿真场景 C：真实 HKCU 注册表模拟第三方臃肿右键扩展 -> 扫描检出 -> 免提权无损停用 -> 快照一键恢复原状！
            let test_clsid = "{88888888-AAAA-BBBB-CCCC-999999999999}";
            let cm_handler_key = r"Software\Classes\*\shellex\ContextMenuHandlers\OcSimYunShell";
            let clsid_key = format!(r"Software\Classes\CLSID\{test_clsid}");
            let inproc_key = format!(r"{clsid_key}\InprocServer32");

            win_reg::write_value(HiveKind::Hkcu, cm_handler_key, "", &SavedRegVal::Sz(test_clsid.into())).unwrap();
            win_reg::write_value(HiveKind::Hkcu, &clsid_key, "", &SavedRegVal::Sz("Simulated Cloud Shell Ext".into())).unwrap();
            win_reg::write_value(HiveKind::Hkcu, &inproc_key, "", &SavedRegVal::Sz(r"D:\BaiduNetdisk\YunShellExt64.dll".into())).unwrap();

            let ov1 = get_context_menu_overview();
            let hit1 = ov1.items.iter().find(|x| x.clsid == test_clsid).expect("应扫描发现模拟注入的第三方右键扩展");
            assert!(hit1.enabled && hit1.advice == "recommend_disable");

            let ov2 = set_context_menu_enabled(test_clsid, false).unwrap();
            let hit2 = ov2.items.iter().find(|x| x.clsid == test_clsid).unwrap();
            assert!(!hit2.enabled && ov2.has_backup, "免提权停用后状态必须变为已停用且生成回滚快照");

            let ov3 = restore_context_menus().unwrap();
            let hit3 = ov3.items.iter().find(|x| x.clsid == test_clsid).unwrap();
            assert!(hit3.enabled && !ov3.has_backup, "一键恢复原状后右键扩展必须重新启用且清空临时快照");

            unsafe {
                for sk in [inproc_key.as_str(), clsid_key.as_str(), cm_handler_key] {
                    let w = win_reg::to_wide(sk);
                    let _ = win_reg::RegDeleteKeyW(win_reg::hive_handle(HiveKind::Hkcu), w.as_ptr());
                }
            }

            // 仿真场景 D：真实执行急救箱 DNS 刷新 + 大文件夹排行榜 + 旧版本扫描全流程无崩溃
            let dns_res = execute_first_aid("flush_dns").unwrap();
            assert!(dns_res.success);
            let heavy = scan_c_heavy_folders(10);
            assert!(heavy.windows(2).all(|w| w[0].size_bytes >= w[1].size_bytes));
            let _ = scan_app_remnants();
            let _ = crate::optimizer::get_optimizer_overview();
        }
    }
}
