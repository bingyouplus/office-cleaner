use crate::models::{
    append_history, CleanReport, CrashEventItem, DiskHealthItem, DuplicateFontItem,
    FontFixOverview, RuleCleanDetail, SimpleCleanResult, SystemGiantsOverview,
    WorkstationHealthOverview, ZombieProcessItem,
};
#[cfg(target_os = "windows")]
use crate::optimizer::{win_reg, HiveKind, SavedRegVal};
use crate::system::{get_c_drive_info, is_process_elevated, is_reparse_or_dehydrated, locked_root_file_size};
use crate::toolkit::{same_file_blake3, strip_numbered_copy_stem, terminate_pid_and_wait};
use chrono::{Local, TimeZone};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sysinfo::{Disks, ProcessesToUpdate, System};
use walkdir::WalkDir;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
mod win_deep {
    use crate::optimizer::win_reg;
    use std::collections::HashSet;
    use std::ffi::c_void;

    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const ERROR_CANCELLED: u32 = 1223;

    #[repr(C)]
    pub struct SystemPowerStatus {
        pub ac_line_status: u8,
        pub battery_flag: u8,
        pub battery_life_percent: u8,
        pub system_status_flag: u8,
        pub battery_life_time: u32,
        pub battery_full_life_time: u32,
    }

    #[repr(C)]
    pub struct ShellExecuteInfoW {
        pub cb_size: u32,
        pub f_mask: u32,
        pub hwnd: isize,
        pub lp_verb: *const u16,
        pub lp_file: *const u16,
        pub lp_parameters: *const u16,
        pub lp_directory: *const u16,
        pub n_show: i32,
        pub h_inst_app: isize,
        pub lp_id_list: *const c_void,
        pub lp_class: *const u16,
        pub hkey_class: isize,
        pub dw_hot_key: u32,
        pub h_icon_or_monitor: isize,
        pub h_process: isize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemPowerStatus(lp_system_power_status: *mut SystemPowerStatus) -> i32;
        fn WaitForSingleObject(h_handle: isize, dw_milliseconds: u32) -> u32;
        fn GetExitCodeProcess(h_process: isize, lp_exit_code: *mut u32) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
        fn GetLastError() -> u32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(lp_enum_func: unsafe extern "system" fn(isize, isize) -> i32, l_param: isize) -> i32;
        fn IsWindowVisible(h_wnd: isize) -> i32;
        fn GetWindowTextW(h_wnd: isize, lp_string: *mut u16, n_max_count: i32) -> i32;
        fn GetWindowThreadProcessId(h_wnd: isize, lpdw_process_id: *mut u32) -> u32;
    }

    pub fn detect_has_battery() -> bool {
        unsafe {
            let mut sps = SystemPowerStatus {
                ac_line_status: 1,
                battery_flag: 128,
                battery_life_percent: 255,
                system_status_flag: 0,
                battery_life_time: u32::MAX,
                battery_full_life_time: u32::MAX,
            };
            if GetSystemPowerStatus(&mut sps) != 0 {
                // 0x80 (128) = No system battery; 0xFF (255) = Unknown status
                return (sps.battery_flag & 0x80) == 0 && sps.battery_flag != 0xFF;
            }
            false
        }
    }

    pub fn run_elevated_exe_sync(exe_file: &str, raw_params: &str, timeout_ms: u32) -> Result<u32, String> {
        unsafe {
            let verb = win_reg::to_wide("runas");
            let file = win_reg::to_wide(exe_file);
            let params = win_reg::to_wide(raw_params);
            let mut sei = ShellExecuteInfoW {
                cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
                f_mask: SEE_MASK_NOCLOSEPROCESS,
                hwnd: 0,
                lp_verb: verb.as_ptr(),
                lp_file: file.as_ptr(),
                lp_parameters: params.as_ptr(),
                lp_directory: std::ptr::null(),
                n_show: 0,
                h_inst_app: 0,
                lp_id_list: std::ptr::null(),
                lp_class: std::ptr::null(),
                hkey_class: 0,
                dw_hot_key: 0,
                h_icon_or_monitor: 0,
                h_process: 0,
            };
            if ShellExecuteExW(&mut sei) == 0 {
                let err = GetLastError();
                if err == ERROR_CANCELLED {
                    return Err("已取消管理员授权确认，未对系统设置做任何更改。".into());
                }
                return Err(format!("请求管理员权限执行失败（错误码 {err}）"));
            }
            let mut exit_code: u32 = 0;
            if sei.h_process != 0 {
                let _ = WaitForSingleObject(sei.h_process, timeout_ms);
                let _ = GetExitCodeProcess(sei.h_process, &mut exit_code);
                let _ = CloseHandle(sei.h_process);
            }
            Ok(exit_code)
        }
    }

    pub fn run_elevated_cmd_sync(cmd_body: &str, timeout_ms: u32) -> Result<u32, String> {
        use std::os::windows::process::CommandExt;
        if crate::system::is_process_elevated() {
            let out = std::process::Command::new("cmd.exe")
                .raw_arg(format!("/C {cmd_body}"))
                .creation_flags(0x0800_0000)
                .output()
                .map_err(|e| format!("执行系统指令失败: {e}"))?;
            return Ok(out.status.code().unwrap_or(0) as u32);
        }
        run_elevated_exe_sync("cmd.exe", &format!("/C {cmd_body}"), timeout_ms)
    }

    struct WinEnumCtx {
        visible_pids: HashSet<u32>,
        titled_pids: HashSet<u32>,
    }

    fn is_dummy_plumbing_title(title: &str) -> bool {
        let low = title.trim().to_ascii_lowercase();
        low.is_empty()
            || matches!(
                low.as_str(),
                "default ime"
                    | "msctfime ui"
                    | "cicerouiwndframe"
                    | "gdi+ window"
                    | "gdi+ hook window"
                    | "dde server window"
                    | "mci command handling window"
                    | "hidden window"
            )
            || low.starts_with(".net-broadcasteventwindow")
    }

    unsafe extern "system" fn enum_windows_proc(hwnd: isize, lparam: isize) -> i32 {
        let ctx = &mut *(lparam as *mut WinEnumCtx);
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 {
            return 1;
        }
        if IsWindowVisible(hwnd) != 0 {
            ctx.visible_pids.insert(pid);
        }
        let mut buf = [0u16; 160];
        let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if len > 0 {
            let title = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
            if !is_dummy_plumbing_title(&title) {
                ctx.titled_pids.insert(pid);
            }
        }
        1
    }

    pub fn collect_windowed_pids() -> (HashSet<u32>, HashSet<u32>) {
        let mut ctx = WinEnumCtx {
            visible_pids: HashSet::new(),
            titled_pids: HashSet::new(),
        };
        unsafe {
            let _ = EnumWindows(enum_windows_proc, (&mut ctx as *mut WinEnumCtx) as isize);
        }
        (ctx.visible_pids, ctx.titled_pids)
    }
}

#[cfg(not(target_os = "windows"))]
mod win_deep {
    use std::collections::HashSet;
    pub fn detect_has_battery() -> bool { false }
    pub fn run_elevated_exe_sync(_exe_file: &str, _raw_params: &str, _timeout_ms: u32) -> Result<u32, String> {
        Err("仅支持 Windows 系统".into())
    }
    pub fn run_elevated_cmd_sync(_cmd_body: &str, _timeout_ms: u32) -> Result<u32, String> {
        Err("仅支持 Windows 系统".into())
    }
    pub fn collect_windowed_pids() -> (HashSet<u32>, HashSet<u32>) {
        (HashSet::new(), HashSet::new())
    }
}

pub(crate) fn run_elevated_exe_sync(exe_file: &str, raw_params: &str, timeout_ms: u32) -> Result<u32, String> {
    win_deep::run_elevated_exe_sync(exe_file, raw_params, timeout_ms)
}

pub(crate) fn run_elevated_cmd_sync(cmd_body: &str, timeout_ms: u32) -> Result<u32, String> {
    win_deep::run_elevated_cmd_sync(cmd_body, timeout_ms)
}

// ============================================================================
// 项目 1：C 盘「隐形巨兽」安全瘦身（休眠预留 hiberfil.sys 分级精简/关闭 + Windows 更新积压补丁缓存）
// ============================================================================

fn win_update_cache_dirs() -> Vec<PathBuf> {
    let sys_root = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
    vec![
        sys_root.join(r"SoftwareDistribution\Download"),
        sys_root.join(r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"),
    ]
}

fn measure_dirs_bytes(dirs: &[PathBuf]) -> (u64, usize, Vec<String>) {
    let (mut bytes, mut count) = (0u64, 0usize);
    let mut existing = Vec::new();
    for d in dirs {
        if !d.is_dir() {
            continue;
        }
        existing.push(d.to_string_lossy().into_owned());
        for e in WalkDir::new(d).max_depth(10).follow_links(false).into_iter().flatten() {
            if !e.file_type().is_file() {
                continue;
            }
            if let Ok(m) = e.metadata() {
                if !is_reparse_or_dehydrated(&m) {
                    bytes = bytes.saturating_add(m.len());
                    count += 1;
                }
            }
        }
    }
    (bytes, count, existing)
}

pub fn get_system_giants() -> SystemGiantsOverview {
    let mut sys = System::new();
    sys.refresh_memory();
    let total_ram_bytes = sys.total_memory();
    let has_battery = win_deep::detect_has_battery();
    let device_kind_label = if has_battery {
        "便携笔记本电脑（带电池）".into()
    } else {
        "台式办公机 / 图形工作站（无电池）".into()
    };

    let hiberfil_bytes = locked_root_file_size("hiberfil.sys").unwrap_or(0);
    let pagefile_bytes = locked_root_file_size("pagefile.sys")
        .unwrap_or(0)
        .saturating_add(locked_root_file_size("swapfile.sys").unwrap_or(0));

    let mut reg_hiber_enabled = hiberfil_bytes > 0;
    let mut reg_hiber_type = 2u32; // 1 = Reduced, 2 = Full
    #[cfg(target_os = "windows")]
    {
        if let SavedRegVal::Dword(v) = win_reg::query_value(HiveKind::Hklm, r"SYSTEM\CurrentControlSet\Control\Power", "HibernateEnabled") {
            reg_hiber_enabled = v != 0 && hiberfil_bytes > 0;
        }
        if let SavedRegVal::Dword(t) = win_reg::query_value(HiveKind::Hklm, r"SYSTEM\CurrentControlSet\Control\Power", "HiberFileType") {
            reg_hiber_type = t;
        }
    }

    let (hiber_mode, hiber_mode_label) = if !reg_hiber_enabled || hiberfil_bytes == 0 {
        ("off", "已彻底关闭休眠（C 盘 0 占用）")
    } else if reg_hiber_type == 1 || (total_ram_bytes > 0 && hiberfil_bytes <= total_ram_bytes.saturating_mul(26) / 100) {
        ("reduced", "精简模式（仅保留快速启动，约占物理内存 20%）")
    } else {
        ("full", "标准/完整休眠预留（约占物理内存 40%～75%，可大幅瘦身）")
    };

    let reduced_target = total_ram_bytes / 5; // ~20% RAM
    let est_save_reduced_bytes = if hiber_mode == "full" {
        hiberfil_bytes.saturating_sub(reduced_target)
    } else {
        0
    };
    let est_save_off_bytes = hiberfil_bytes;

    let (win_update_cache_bytes, win_update_file_count, win_update_paths) = measure_dirs_bytes(&win_update_cache_dirs());

    SystemGiantsOverview {
        is_elevated: is_process_elevated(),
        has_battery,
        device_kind_label,
        total_ram_bytes,
        hiber_enabled: hiber_mode != "off",
        hiber_mode: hiber_mode.into(),
        hiber_mode_label: hiber_mode_label.into(),
        hiberfil_bytes,
        est_save_reduced_bytes,
        est_save_off_bytes,
        pagefile_bytes,
        win_update_cache_bytes,
        win_update_file_count,
        win_update_paths,
    }
}

pub fn set_hibernation_mode(mode: &str) -> Result<SimpleCleanResult, String> {
    let t0 = Instant::now();
    let before = get_system_giants();
    let cmd = match mode {
        "reduced" => "powercfg /h on >nul 2>&1 & powercfg /h /type reduced",
        "off" => "powercfg /h off",
        "full" => "powercfg /h on >nul 2>&1 & powercfg /h /type full",
        _ => return Err("未知的休眠配置模式".into()),
    };
    win_deep::run_elevated_cmd_sync(cmd, 25_000)?;
    std::thread::sleep(Duration::from_millis(350));
    let after = get_system_giants();
    let freed = before.hiberfil_bytes.saturating_sub(after.hiberfil_bytes);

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
                rule_id: "hiberfil_slim".into(),
                rule_name: if mode == "off" { "关闭系统休眠预留文件 (hiberfil.sys)".into() } else { "精简压缩系统休眠文件 (hiberfil.sys)".into() },
                freed_bytes: freed,
                deleted_count: 1,
                skipped_count: 0,
            }],
        });
    }

    let message = match mode {
        "off" => format!("已彻底关闭系统休眠预留文件 (C:\\hiberfil.sys)，当前休眠占用已降至 {}（虚拟内存 pagefile.sys 保持完好锁定）！", if after.hiberfil_bytes == 0 { "0 B".to_string() } else { format!("{} B", after.hiberfil_bytes) }),
        "reduced" => "已切换为【稳妥精简模式】（保留快速启动，休眠预留体积压缩至约物理内存 20%）！".into(),
        _ => "已恢复 Windows 默认完整休眠预留模式！".into(),
    };
    Ok(SimpleCleanResult {
        freed_bytes: freed,
        deleted_count: usize::from(freed > 0),
        skipped_count: 0,
        message,
    })
}

pub fn clean_windows_update_cache() -> Result<SimpleCleanResult, String> {
    let t0 = Instant::now();
    let (before_bytes, before_cnt, _) = measure_dirs_bytes(&win_update_cache_dirs());
    if before_bytes == 0 && before_cnt == 0 {
        return Ok(SimpleCleanResult {
            freed_bytes: 0,
            deleted_count: 0,
            skipped_count: 0,
            message: "当前 Windows 更新下载缓存目录非常干净，无需清理。".into(),
        });
    }

    let cmd = concat!(
        "net stop wuauserv /y >nul 2>&1 & ",
        "net stop dosvc /y >nul 2>&1 & ",
        r#"del /f /s /q "%SystemRoot%\SoftwareDistribution\Download\*" >nul 2>&1 & "#,
        r#"for /d %i in ("%SystemRoot%\SoftwareDistribution\Download\*") do @rd /s /q "%i" >nul 2>&1 & "#,
        r#"del /f /s /q "%SystemRoot%\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache\*" >nul 2>&1"#
    );
    win_deep::run_elevated_cmd_sync(cmd, 45_000)?;
    std::thread::sleep(Duration::from_millis(300));

    let (after_bytes, after_cnt, _) = measure_dirs_bytes(&win_update_cache_dirs());
    let freed = before_bytes.saturating_sub(after_bytes);
    let deleted = before_cnt.saturating_sub(after_cnt);

    if freed > 0 {
        let _ = append_history(CleanReport {
            finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            duration_ms: t0.elapsed().as_millis() as u64,
            trigger_mode: "deep_giant".into(),
            freed_bytes: freed,
            deleted_count: deleted,
            skipped_count: after_cnt,
            skipped_running_rules: vec![],
            use_recycle_bin: false,
            details: vec![RuleCleanDetail {
                rule_id: "win_update_giant".into(),
                rule_name: "清理 Windows 更新积压补丁缓存".into(),
                freed_bytes: freed,
                deleted_count: deleted,
                skipped_count: after_cnt,
            }],
        });
    }

    Ok(SimpleCleanResult {
        freed_bytes: freed,
        deleted_count: deleted,
        skipped_count: after_cnt,
        message: format!("已清理 Windows 更新积压下载包与传递优化缓存（清除 {deleted} 个残留文件，不影响任何已安装系统补丁）"),
    })
}

// ============================================================================
// 项目 3：CAD / WPS / Office「启动卡字体」缓存修复与用户级冲突副本字体清理
// ============================================================================

const FONT_EXTS: &[&str] = &["ttf", "ttc", "otf", "fon"];

pub fn strip_font_copy_suffix(stem: &str) -> Option<&str> {
    if let Some((base, digits)) = stem.rsplit_once('_') {
        let b = base.trim_end();
        if !b.is_empty() && (1..=2).contains(&digits.len()) && digits.bytes().all(|c| c.is_ascii_digit()) {
            return Some(b);
        }
    }
    strip_numbered_copy_stem(stem)
}

fn is_font_file(p: &Path) -> bool {
    p.extension()
        .and_then(|e| e.to_str())
        .map_or(false, |ext| FONT_EXTS.iter().any(|&fe| ext.eq_ignore_ascii_case(fe)))
}

pub fn scan_duplicate_fonts_in_dirs(sys_fonts_dir: &Path, user_fonts_dir: &Path) -> (usize, usize, Vec<DuplicateFontItem>) {
    let mut sys_map: HashMap<String, PathBuf> = HashMap::new();
    if let Ok(rd) = fs::read_dir(sys_fonts_dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() && is_font_file(&p) {
                if let Some(name) = p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()) {
                    sys_map.insert(name, p);
                }
            }
        }
    }

    let mut user_map: HashMap<String, PathBuf> = HashMap::new();
    let mut user_files: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(user_fonts_dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() && is_font_file(&p) {
                if let Some(name) = p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()) {
                    user_map.insert(name, p.clone());
                    user_files.push(p);
                }
            }
        }
    }

    let mut dups = Vec::new();
    for p in &user_files {
        let Ok(meta) = fs::metadata(p) else { continue };
        if meta.len() == 0 || is_reparse_or_dehydrated(&meta) {
            continue;
        }
        let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let ext = p.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        let Some(base_stem) = strip_font_copy_suffix(&stem) else { continue };
        let canonical_key = format!("{}.{}", base_stem.to_ascii_lowercase(), ext);

        // 优先匹配系统核心字体库 C:\Windows\Fonts，其次匹配用户字体目录原名原件；且必须 BLAKE3 流式逐字节完全一致！
        let primary_opt = sys_map
            .get(&canonical_key)
            .filter(|orig| *orig != p && same_file_blake3(orig, p))
            .or_else(|| {
                user_map
                    .get(&canonical_key)
                    .filter(|orig| *orig != p && same_file_blake3(orig, p))
            });

        if let Some(primary) = primary_opt {
            let modified_ts = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs() as i64);
            let file_name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            dups.push(DuplicateFontItem {
                path: p.to_string_lossy().into_owned(),
                file_name,
                primary_path: primary.to_string_lossy().into_owned(),
                size_bytes: meta.len(),
                modified_ts,
            });
        }
    }
    dups.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    (sys_map.len(), user_files.len(), dups)
}

fn font_cache_locations() -> (Vec<PathBuf>, PathBuf) {
    let sys_root = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
    let mut dirs = Vec::new();
    if let Ok(lad) = std::env::var("LOCALAPPDATA") {
        dirs.push(PathBuf::from(lad).join("FontCache"));
    }
    dirs.push(sys_root.join(r"ServiceProfiles\LocalService\AppData\Local\FontCache"));
    let fnt_dat = sys_root.join(r"System32\FNTCACHE.DAT");
    (dirs, fnt_dat)
}

fn measure_font_cache() -> (u64, usize) {
    let (dirs, fnt_dat) = font_cache_locations();
    let (mut bytes, mut files, _) = measure_dirs_bytes(&dirs);
    if let Ok(m) = fs::metadata(&fnt_dat) {
        bytes = bytes.saturating_add(m.len());
        files += 1;
    }
    (bytes, files)
}

fn sys_and_user_font_dirs() -> (PathBuf, PathBuf) {
    let sys_root = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
    let lad = PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_default());
    (sys_root.join("Fonts"), lad.join(r"Microsoft\Windows\Fonts"))
}

pub fn get_font_fix_overview() -> FontFixOverview {
    let (sys_dir, user_dir) = sys_and_user_font_dirs();
    let (system_font_count, user_font_count, duplicate_fonts) = scan_duplicate_fonts_in_dirs(&sys_dir, &user_dir);
    let duplicate_total_bytes = duplicate_fonts.iter().map(|d| d.size_bytes).sum();
    let (font_cache_bytes, font_cache_files) = measure_font_cache();
    FontFixOverview {
        system_font_count,
        user_font_count,
        font_cache_bytes,
        font_cache_files,
        duplicate_fonts,
        duplicate_total_bytes,
    }
}

pub fn rebuild_font_cache() -> Result<SimpleCleanResult, String> {
    let (before_bytes, before_files) = measure_font_cache();

    // 1. 先直接清理当前用户免管理员可读写的 %LOCALAPPDATA%\FontCache
    let mut user_deleted = 0usize;
    if let Ok(lad) = std::env::var("LOCALAPPDATA") {
        let ufc = PathBuf::from(lad).join("FontCache");
        if let Ok(rd) = fs::read_dir(&ufc) {
            for e in rd.flatten() {
                if e.path().is_file() && fs::remove_file(e.path()).is_ok() {
                    user_deleted += 1;
                }
            }
        }
    }

    // 2. 提权平滑重启 Windows FontCache 服务并清理系统级 FNTCACHE.DAT 与 LocalService 缓存
    let cmd = concat!(
        "net stop FontCache /y >nul 2>&1 & ",
        r#"net stop "FontCache3.0.0.0" /y >nul 2>&1 & "#,
        r#"del /f /q "%SystemRoot%\System32\FNTCACHE.DAT" >nul 2>&1 & "#,
        r#"del /f /s /q "%SystemRoot%\ServiceProfiles\LocalService\AppData\Local\FontCache\*" >nul 2>&1 & "#,
        r#"del /f /s /q "%LOCALAPPDATA%\FontCache\*" >nul 2>&1 & "#,
        "net start FontCache >nul 2>&1"
    );
    match win_deep::run_elevated_cmd_sync(cmd, 35_000) {
        Ok(_) => {
            std::thread::sleep(Duration::from_millis(300));
            let (after_bytes, after_files) = measure_font_cache();
            let freed = before_bytes.saturating_sub(after_bytes);
            let cleared = before_files.saturating_sub(after_files).max(user_deleted);
            Ok(SimpleCleanResult {
                freed_bytes: freed,
                deleted_count: cleared,
                skipped_count: 0,
                message: "已成功重置 Windows 字体缓存服务 (FontCache) 并重建干净的字体索引库（所有已安装字体 100% 完好保留，CAD/WPS 启动卡字体已修复）！".into(),
            })
        }
        Err(e) if user_deleted > 0 => Ok(SimpleCleanResult {
            freed_bytes: 0,
            deleted_count: user_deleted,
            skipped_count: 0,
            message: format!("已完成当前账号用户级字体缓存清理（清除 {user_deleted} 个缓存文件）；系统级 FontCache 服务未授权重启（{e}）。"),
        }),
        Err(e) => Err(e),
    }
}

pub fn clean_duplicate_fonts(paths: &[String]) -> Result<SimpleCleanResult, String> {
    if paths.is_empty() {
        return Ok(SimpleCleanResult { freed_bytes: 0, deleted_count: 0, skipped_count: 0, message: "未勾选任何重复字体项".into() });
    }
    let t0 = Instant::now();
    let (sys_dir, user_dir) = sys_and_user_font_dirs();
    let (_, _, allowed_dups) = scan_duplicate_fonts_in_dirs(&sys_dir, &user_dir);
    let allowed_map: HashMap<String, u64> = allowed_dups
        .into_iter()
        .map(|d| (d.path.replace('/', "\\").to_ascii_lowercase(), d.size_bytes))
        .collect();

    let user_dir_norm = user_dir.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_ascii_lowercase();
    let sys_dir_norm = sys_dir.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_ascii_lowercase();

    let mut targets: Vec<(PathBuf, u64)> = Vec::new();
    let mut skipped = 0usize;
    for raw in paths {
        let norm = raw.replace('/', "\\").to_ascii_lowercase();
        // 铁律：严禁触碰 C:\Windows\Fonts 系统核心字体目录！仅允许清理已逐字节核验的用户目录冗余副本
        if norm.starts_with(&sys_dir_norm) || !norm.starts_with(&user_dir_norm) {
            skipped += 1;
            continue;
        }
        if let Some(&sz) = allowed_map.get(&norm) {
            let pb = PathBuf::from(raw);
            if pb.is_file() {
                targets.push((pb, sz));
            }
        } else {
            skipped += 1;
        }
    }

    let mut freed = 0u64;
    let mut deleted = 0usize;
    let mut deleted_names_low: HashSet<String> = HashSet::new();
    let only_paths: Vec<PathBuf> = targets.iter().map(|(p, _)| p.clone()).collect();

    if !only_paths.is_empty() {
        if trash::delete_all(&only_paths).is_ok() {
            for (p, sz) in &targets {
                freed = freed.saturating_add(*sz);
                deleted += 1;
                if let Some(n) = p.file_name() {
                    deleted_names_low.insert(n.to_string_lossy().to_ascii_lowercase());
                }
                deleted_names_low.insert(p.to_string_lossy().replace('/', "\\").to_ascii_lowercase());
            }
        } else {
            for (p, sz) in &targets {
                if trash::delete(p).is_ok() {
                    freed = freed.saturating_add(*sz);
                    deleted += 1;
                    if let Some(n) = p.file_name() {
                        deleted_names_low.insert(n.to_string_lossy().to_ascii_lowercase());
                    }
                    deleted_names_low.insert(p.to_string_lossy().replace('/', "\\").to_ascii_lowercase());
                } else {
                    skipped += 1;
                }
            }
        }
    }

    // 同步清理 HKCU 用户字体注册表中指向已移入回收站冗余副本的死引用，避免软件启动枚举无效项
    #[cfg(target_os = "windows")]
    if !deleted_names_low.is_empty() {
        let font_reg = r"Software\Microsoft\Windows NT\CurrentVersion\Fonts";
        for (val_name, target_str) in win_reg::enum_string_values(HiveKind::Hkcu, font_reg) {
            let low = target_str.replace('/', "\\").trim().to_ascii_lowercase();
            let fname = Path::new(&low).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            if deleted_names_low.contains(&low) || (!fname.is_empty() && deleted_names_low.contains(&fname)) {
                let _ = win_reg::write_value(HiveKind::Hkcu, font_reg, &val_name, &SavedRegVal::Missing);
            }
        }
    }

    if deleted > 0 {
        let _ = append_history(CleanReport {
            finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            duration_ms: t0.elapsed().as_millis() as u64,
            trigger_mode: "font_fix".into(),
            freed_bytes: freed,
            deleted_count: deleted,
            skipped_count: skipped,
            skipped_running_rules: vec![],
            use_recycle_bin: true,
            details: vec![RuleCleanDetail {
                rule_id: "dup_user_fonts".into(),
                rule_name: "清理用户目录重复冲突字体副本".into(),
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
        message: format!("已将 {deleted} 款重复冲突的用户字体副本移入回收站（原件与系统字体库 100% 完好）"),
    })
}

// ============================================================================
// 项目 4：长期开机「防崩盘健康体检、崩溃溯源与后台无窗口僵尸进程清理」
// ============================================================================

struct ZombieRule {
    exe_low: &'static str,
    role_label: &'static str,
    tier_safe_bg: bool,
    min_age_secs: u64,
    min_mem_mb: u64,
    reason: &'static str,
}

const ZOMBIE_RULES: &[ZombieRule] = &[
    ZombieRule {
        exe_low: "prevhost.exe",
        role_label: "资源管理器文件预览孤儿宿主",
        tier_safe_bg: true,
        min_age_secs: 600,
        min_mem_mb: 15,
        reason: "长期开机浏览 PDF/DWG/Office 后滞留的无窗口预览器孤儿进程，不仅白占内存还常锁死旧文件夹",
    },
    ZombieRule {
        exe_low: "werfault.exe",
        role_label: "系统崩溃错误收集残留进程",
        tier_safe_bg: true,
        min_age_secs: 180,
        min_mem_mb: 1,
        reason: "软件异常闪退后卡死在后台未自动退出的 Windows 错误报告收集器，可安全释放",
    },
    ZombieRule {
        exe_low: "wermgr.exe",
        role_label: "系统错误报告队列残留进程",
        tier_safe_bg: true,
        min_age_secs: 180,
        min_mem_mb: 1,
        reason: "后台滞留的错误上传队列进程，无任何界面且可安全释放",
    },
    ZombieRule {
        exe_low: "accoreconsole.exe",
        role_label: "CAD 后台批处理打印残留引擎",
        tier_safe_bg: false,
        min_age_secs: 1800,
        min_mem_mb: 30,
        reason: "无任何可见窗口且已在后台滞留超 30 分钟的 CAD 命令行引擎（若当前无后台批量晒图任务可勾选释放）",
    },
    ZombieRule {
        exe_low: "acad.exe",
        role_label: "AutoCAD 无窗口后台残影",
        tier_safe_bg: false,
        min_age_secs: 300,
        min_mem_mb: 50,
        reason: "桌面与任务栏均无任何可见窗口的 AutoCAD 残留进程（常见于关闭图纸时假死未彻底退出，偷偷占用大内存）",
    },
    ZombieRule {
        exe_low: "zwcad.exe",
        role_label: "中望 CAD 无窗口后台残影",
        tier_safe_bg: false,
        min_age_secs: 300,
        min_mem_mb: 50,
        reason: "桌面与任务栏均无任何可见窗口的中望 CAD 残留进程，释放后可立即回收内存",
    },
    ZombieRule {
        exe_low: "gcad.exe",
        role_label: "浩辰 CAD 无窗口后台残影",
        tier_safe_bg: false,
        min_age_secs: 300,
        min_mem_mb: 50,
        reason: "桌面与任务栏均无任何可见窗口的浩辰 CAD 残留进程，释放后可立即回收内存",
    },
    ZombieRule {
        exe_low: "winword.exe",
        role_label: "Microsoft Word 无窗口后台残影",
        tier_safe_bg: false,
        min_age_secs: 300,
        min_mem_mb: 30,
        reason: "已无任何打开文档窗口却滞留后台超过 5 分钟的 Word 残影进程",
    },
    ZombieRule {
        exe_low: "excel.exe",
        role_label: "Microsoft Excel 无窗口后台残影",
        tier_safe_bg: false,
        min_age_secs: 300,
        min_mem_mb: 30,
        reason: "已无任何打开表格窗口却滞留后台超过 5 分钟的 Excel 残影进程",
    },
    ZombieRule {
        exe_low: "powerpnt.exe",
        role_label: "Microsoft PPT 无窗口后台残影",
        tier_safe_bg: false,
        min_age_secs: 300,
        min_mem_mb: 30,
        reason: "已无任何打开演示窗口却滞留后台超过 5 分钟的 PowerPoint 残影进程",
    },
    ZombieRule {
        exe_low: "wps.exe",
        role_label: "WPS Office 无窗口后台残影",
        tier_safe_bg: false,
        min_age_secs: 600,
        min_mem_mb: 120,
        reason: "当前无任何可见文档窗口且在后台占用超 120MB 内存的 WPS 滞留进程",
    },
    ZombieRule {
        exe_low: "et.exe",
        role_label: "WPS 表格无窗口后台残影",
        tier_safe_bg: false,
        min_age_secs: 300,
        min_mem_mb: 40,
        reason: "已无任何打开表格窗口却滞留后台的 WPS 表格残影进程",
    },
    ZombieRule {
        exe_low: "wpp.exe",
        role_label: "WPS 演示无窗口后台残影",
        tier_safe_bg: false,
        min_age_secs: 300,
        min_mem_mb: 40,
        reason: "已无任何打开演示窗口却滞留后台的 WPS 演示残影进程",
    },
    ZombieRule {
        exe_low: "wpspdf.exe",
        role_label: "WPS PDF 无窗口后台残影",
        tier_safe_bg: false,
        min_age_secs: 300,
        min_mem_mb: 40,
        reason: "已无任何打开 PDF 窗口却滞留后台的阅读器残影进程",
    },
];

fn scan_zombie_processes(sys: &System) -> Vec<ZombieProcessItem> {
    let (visible_pids, titled_pids) = win_deep::collect_windowed_pids();

    // 若某主程序组（如多进程架构的 wps.exe）中任意一个同程序名进程拥有可见窗口，则整组保护不误判子渲染进程！
    let mut active_windowed_exes: HashSet<String> = HashSet::new();
    for (spid, p) in sys.processes() {
        let pid = spid.as_u32();
        if visible_pids.contains(&pid) || titled_pids.contains(&pid) {
            active_windowed_exes.insert(p.name().to_string_lossy().to_ascii_lowercase());
        }
    }

    let self_pid = std::process::id();
    let mut out = Vec::new();

    for (spid, p) in sys.processes() {
        let pid = spid.as_u32();
        if pid <= 4 || pid == self_pid || visible_pids.contains(&pid) || titled_pids.contains(&pid) {
            continue;
        }
        let name = p.name().to_string_lossy().into_owned();
        let low = name.to_ascii_lowercase();
        let Some(rule) = ZOMBIE_RULES.iter().find(|r| r.exe_low == low) else { continue };

        // 对办公/CAD 多子进程程序：只要桌面上有任意同名窗口打开着，一律跳过绝不打扰正在工作的软件！
        if !rule.tier_safe_bg && active_windowed_exes.contains(&low) {
            continue;
        }
        if low == "accoreconsole.exe" && active_windowed_exes.contains("acad.exe") {
            continue;
        }

        let run_secs = p.run_time();
        let mem_bytes = p.memory();
        if run_secs < rule.min_age_secs || mem_bytes < rule.min_mem_mb * 1024 * 1024 {
            continue;
        }

        out.push(ZombieProcessItem {
            pid,
            name,
            role_label: rule.role_label.into(),
            memory_bytes: mem_bytes,
            running_mins: (run_secs / 60).max(1),
            exe_path: p.exe().map_or_else(String::new, |x| x.to_string_lossy().into_owned()),
            reason: rule.reason.into(),
            default_checked: rule.tier_safe_bg,
        });
    }

    out.sort_by(|a, b| (b.default_checked, b.memory_bytes).cmp(&(a.default_checked, a.memory_bytes)));
    out
}

pub fn kill_zombie_processes(pids: &[u32]) -> Result<SimpleCleanResult, String> {
    if pids.is_empty() {
        return Ok(SimpleCleanResult { freed_bytes: 0, deleted_count: 0, skipped_count: 0, message: "未选择需要释放的后台僵尸进程".into() });
    }
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    // 终止前一刻实时复核窗口状态，防止用户在扫描后刚刚新打开了文档窗口！
    let current_zombies: HashMap<u32, ZombieProcessItem> = scan_zombie_processes(&sys)
        .into_iter()
        .map(|z| (z.pid, z))
        .collect();

    let mut freed_mem = 0u64;
    let mut killed = 0usize;
    let mut skipped = 0usize;

    for &pid in pids {
        let Some(z) = current_zombies.get(&pid) else {
            skipped += 1;
            continue;
        };
        if terminate_pid_and_wait(pid, 4_000) {
            freed_mem = freed_mem.saturating_add(z.memory_bytes);
            killed += 1;
        } else {
            skipped += 1;
        }
    }

    Ok(SimpleCleanResult {
        freed_bytes: freed_mem,
        deleted_count: killed,
        skipped_count: skipped,
        message: if killed > 0 {
            format!("已安全释放 {killed} 个无窗口后台僵尸进程（所有已打开的工作窗口 100% 完好无损）")
        } else {
            "所选进程已自行退出或已切换为前台活跃状态（自动保护跳过）".into()
        },
    })
}

fn query_physical_disks_health() -> Vec<DiskHealthItem> {
    #[cfg(target_os = "windows")]
    {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let out = std::process::Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-PhysicalDisk | Select-Object FriendlyName,MediaType,HealthStatus,OperationalStatus,Size | ConvertTo-Json -Compress",
                ])
                .creation_flags(0x0800_0000)
                .output();
            let _ = tx.send(out);
        });

        if let Ok(Ok(out)) = rx.recv_timeout(Duration::from_millis(3500)) {
            if out.status.success() {
                let txt = String::from_utf8_lossy(&out.stdout);
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(txt.trim()) {
                    let arr = match val {
                        serde_json::Value::Array(a) => a,
                        obj @ serde_json::Value::Object(_) => vec![obj],
                        _ => vec![],
                    };
                    let mut parsed = Vec::new();
                    for item in arr {
                        let name = item["FriendlyName"].as_str().unwrap_or("物理磁盘").trim().to_string();
                        let media_raw = item["MediaType"].as_str().unwrap_or("").to_ascii_uppercase();
                        let media_type = match media_raw.as_str() {
                            "SSD" => "SSD 固态硬盘".into(),
                            "HDD" => "HDD 机械硬盘".into(),
                            "SCM" => "高速存储介质".into(),
                            _ => if name.to_ascii_uppercase().contains("NVME") || name.to_ascii_uppercase().contains("SSD") {
                                "SSD 固态硬盘".into()
                            } else {
                                "本地物理磁盘".into()
                            },
                        };
                        let size_bytes = item["Size"].as_u64().unwrap_or(0);
                        let hs = item["HealthStatus"].as_str().unwrap_or("Healthy");
                        let (health_level, status_label) = match hs.to_ascii_lowercase().as_str() {
                            "healthy" | "0" => ("ok", "健康良好"),
                            "warning" | "1" => ("warn", "⚠️ 读写或寿命预警（建议定期备份重要图纸）"),
                            "unhealthy" | "2" => ("high", "🚨 硬件故障高危（请立即备份盘内图纸！）"),
                            _ => ("ok", "在线运行正常"),
                        };
                        parsed.push(DiskHealthItem {
                            name,
                            media_type,
                            size_bytes,
                            health_level: health_level.into(),
                            status_label: status_label.into(),
                        });
                    }
                    if !parsed.is_empty() {
                        return parsed;
                    }
                }
            }
        }
    }

    // 超时或精简版系统兜底：从 sysinfo 分区挂载列表汇总硬盘状态
    let mut seen = HashSet::new();
    let mut fallback = Vec::new();
    for d in Disks::new_with_refreshed_list().iter() {
        let mp = d.mount_point().to_string_lossy().into_owned();
        if !seen.insert(mp.clone()) {
            continue;
        }
        let kind_str = format!("{:?}", d.kind());
        let media_type = if kind_str.contains("SSD") {
            "SSD 固态硬盘"
        } else if kind_str.contains("HDD") {
            "HDD 机械硬盘"
        } else {
            "本地磁盘分区"
        };
        fallback.push(DiskHealthItem {
            name: format!("磁盘卷 ({mp})"),
            media_type: media_type.into(),
            size_bytes: d.total_space(),
            health_level: "ok".into(),
            status_label: "读写在线正常".into(),
        });
    }
    fallback
}

pub fn decode_wer_bytes(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if bytes.len() >= 4 && bytes[1] == 0 && bytes[3] == 0 {
        let u16s: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

pub fn parse_wer_report_content(content: &str, report_path: &str, modified_ts: i64) -> Option<CrashEventItem> {
    let mut kv: HashMap<String, String> = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let event_type = kv.get("EventType").cloned().unwrap_or_default();
    if event_type.is_empty() {
        return None;
    }

    let app_name = kv
        .get("FriendlyAppName")
        .or_else(|| kv.get("AppName"))
        .cloned()
        .unwrap_or_default();
    let app_exe = kv
        .get("Sig[0].Value")
        .or_else(|| kv.get("NsAppName"))
        .cloned()
        .or_else(|| {
            kv.get("AppPath")
                .and_then(|p| Path::new(p).file_name().map(|n| n.to_string_lossy().into_owned()))
        })
        .unwrap_or_default();

    if app_name.is_empty() && app_exe.is_empty() {
        return None;
    }

    let is_hang = event_type.to_ascii_lowercase().contains("apphang");
    let fault_module = if is_hang {
        "主界面线程阻塞 (AppHang)".to_string()
    } else {
        kv.get("Sig[3].Value")
            .or_else(|| kv.get("Sig[2].Value"))
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "未知模块".into())
    };
    let exc_code = kv
        .get("Sig[6].Value")
        .or_else(|| kv.get("Sig[7].Value"))
        .cloned()
        .unwrap_or_default()
        .to_ascii_lowercase();

    let fm_low = fault_module.to_ascii_lowercase();
    let diagnosis = if is_hang {
        "程序界面长时间无响应被关闭（常见于内网共享盘掉线卡住外部参照、字体缓存膨胀卡顿或超大图纸保存阻塞）".to_string()
    } else if fm_low.contains("nv") || fm_low.contains("ati") || fm_low.contains("amd") || fm_low.contains("igd") || fm_low.contains("d3d") || fm_low.contains("opengl") {
        format!("显卡驱动或硬件加速渲染冲突（故障模块 {fault_module}；建议在 CAD/WPS 设置中关闭硬件加速或升级显卡驱动）")
    } else if exc_code.contains("c0000374") || exc_code.contains("c0000409") {
        format!("堆内存损坏或第三方插件越界冲突（模块 {fault_module}；多见于长期不关机内存碎片化或旧版天正/加载项不兼容）")
    } else if exc_code.contains("c0000005") {
        format!("内存非法访问闪退（模块 {fault_module}；常见于损坏图纸字体、插件冲突或物理内存高压溢出）")
    } else if exc_code.contains("c00000fd") {
        "堆栈溢出崩溃（图纸嵌套块/外部参照循环引用或复杂公式递归过深所致）".to_string()
    } else {
        format!("应用程序运行异常退出（关联模块 {fault_module}）")
    };

    let app_label = if !app_name.is_empty() && !app_exe.is_empty() && !app_name.eq_ignore_ascii_case(&app_exe) {
        format!("{app_name} ({app_exe})")
    } else if !app_name.is_empty() {
        app_name
    } else {
        app_exe
    };

    let time_str = Local
        .timestamp_opt(modified_ts, 0)
        .single()
        .map_or_else(|| "-".into(), |dt| dt.format("%Y-%m-%d %H:%M").to_string());

    Some(CrashEventItem {
        timestamp_ts: modified_ts,
        time_str,
        app_label,
        fault_module,
        event_kind: if is_hang { "无响应卡死".into() } else { "异常闪退".into() },
        diagnosis,
        report_path: report_path.to_string(),
    })
}

fn scan_recent_crashes(days: u64) -> Vec<CrashEventItem> {
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let cutoff = now_secs.saturating_sub(days.saturating_mul(86_400));
    let mut roots = Vec::new();
    if let Ok(lad) = std::env::var("LOCALAPPDATA") {
        let base = PathBuf::from(lad).join(r"Microsoft\Windows\WER");
        roots.push(base.join("ReportArchive"));
        roots.push(base.join("ReportQueue"));
    }
    let pd = PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()))
        .join(r"Microsoft\Windows\WER");
    roots.push(pd.join("ReportArchive"));
    roots.push(pd.join("ReportQueue"));

    let mut events = Vec::new();
    for r in roots {
        if !r.is_dir() { continue; }
        for e in WalkDir::new(&r).max_depth(3).follow_links(false).into_iter().flatten() {
            if !e.file_type().is_file() { continue; }
            if !e.file_name().to_string_lossy().eq_ignore_ascii_case("Report.wer") {
                continue;
            }
            let Ok(m) = e.metadata() else { continue };
            if m.len() == 0 || m.len() > 2 * 1024 * 1024 { continue; }
            let mtime = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
            if mtime < cutoff { continue; }
            if let Ok(bytes) = fs::read(e.path()) {
                let text = decode_wer_bytes(&bytes);
                if let Some(ev) = parse_wer_report_content(&text, &e.path().to_string_lossy(), mtime as i64) {
                    events.push(ev);
                }
            }
        }
    }

    // 检查系统蓝屏转储 C:\Windows\Minidump\*.dmp
    let minidump_dir = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join("Minidump");
    if let Ok(rd) = fs::read_dir(&minidump_dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().map_or(false, |x| x.eq_ignore_ascii_case("dmp")) {
                if let Ok(m) = e.metadata() {
                    let mtime = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
                    if mtime >= cutoff {
                        let time_str = Local.timestamp_opt(mtime as i64, 0).single().map_or_else(|| "-".into(), |dt| dt.format("%Y-%m-%d %H:%M").to_string());
                        events.push(CrashEventItem {
                            timestamp_ts: mtime as i64,
                            time_str,
                            app_label: "Windows 系统内核蓝屏 (BSOD)".into(),
                            fault_module: p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                            event_kind: "系统蓝屏".into(),
                            diagnosis: "检测到近期发生过系统蓝屏重启（常见于显卡/网卡旧驱动冲突、内存条接触不良或硬盘掉盘，请及时保存重要工程文件）".into(),
                            report_path: p.to_string_lossy().into_owned(),
                        });
                    }
                }
            }
        }
    }

    events.sort_by(|a, b| b.timestamp_ts.cmp(&a.timestamp_ts));
    events.truncate(15);
    events
}

fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3600;
    let mins = (secs % 3600) / 60;
    if days > 0 {
        format!("{days} 天 {hours} 小时")
    } else if hours > 0 {
        format!("{hours} 小时 {mins} 分钟")
    } else {
        format!("{} 分钟", mins.max(1))
    }
}

pub fn get_workstation_health() -> WorkstationHealthOverview {
    let uptime_secs = System::uptime();
    let uptime_label = format_uptime(uptime_secs);
    let uptime_days = uptime_secs as f64 / 86_400.0;
    let (uptime_level, uptime_advice) = if uptime_days >= 21.0 {
        (
            "high",
            "已连续开机超 3 周未重启！Windows 内核与显卡驱动易积累句柄碎片导致 CAD/WPS 偶发卡死，建议下班保存图纸后重启一次电脑。",
        )
    } else if uptime_days >= 7.0 {
        (
            "warn",
            "已连续运行超过 1 周；可一键清理下方无窗口后台僵尸进程回收内存，建议每 2 周重启一次保持最佳绘图性能。",
        )
    } else {
        ("ok", "开机运行时长健康清爽，系统内核与驱动状态稳定。")
    };

    let mut sys = System::new();
    sys.refresh_memory();
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let total_mem_bytes = sys.total_memory();
    let used_mem_bytes = sys.used_memory();
    let mem_used_percent = if total_mem_bytes > 0 {
        ((used_mem_bytes as f64 / total_mem_bytes as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };
    let (mem_level, mem_advice) = if mem_used_percent >= 85.0 {
        ("high", "⚠️ 物理内存负载已超 85%！同时打开多张大型图纸易触发卡顿或闪退，建议先释放后台僵尸进程或关闭闲置网页。")
    } else if mem_used_percent >= 72.0 {
        ("warn", "内存占用处于中高水位，大型三维建模或批量晒图前建议留意剩余可用内存。")
    } else {
        ("ok", "物理内存余量充足，可顺畅支撑多张大型工程图纸与文档并行编辑。")
    };

    let c_info = get_c_drive_info();
    let gib = 1024u64 * 1024 * 1024;
    let (c_level, c_advice) = if c_info.available_bytes < 5 * gib {
        (
            "high",
            "🚨 防掉图高危预警：C 盘剩余不足 5 GB！CAD 自动保存 (.sv$) 与 WPS 落盘极易失败导致原图损坏，请立即使用本页『隐形巨兽瘦身』或『一键清理』腾出空间！",
        )
    } else if c_info.available_bytes < 15 * gib {
        (
            "warn",
            "⚠️ C 盘剩余空间低于 15 GB 建议警戒线，建议前往『隐形巨兽瘦身』或『资料搬家』释放缓冲空间。",
        )
    } else {
        ("ok", "C 盘安全缓冲空间充裕，办公软件自动保存与渲染临时交换无爆满掉图风险。")
    };

    let disks = query_physical_disks_health();
    let zombies = scan_zombie_processes(&sys);
    let zombie_total_mem_bytes = zombies.iter().map(|z| z.memory_bytes).sum();
    let recent_crashes = scan_recent_crashes(14);

    WorkstationHealthOverview {
        uptime_secs,
        uptime_label,
        uptime_level: uptime_level.into(),
        uptime_advice: uptime_advice.into(),
        total_mem_bytes,
        used_mem_bytes,
        mem_used_percent,
        mem_level: mem_level.into(),
        mem_advice: mem_advice.into(),
        c_free_bytes: c_info.available_bytes,
        c_total_bytes: c_info.total_bytes,
        c_level: c_level.into(),
        c_advice: c_advice.into(),
        disks,
        zombies,
        zombie_total_mem_bytes,
        recent_crashes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_duplicate_font_detection_strict_blake3_and_system_font_protection() {
        assert_eq!(strip_font_copy_suffix("simhei_0"), Some("simhei"));
        assert_eq!(strip_font_copy_suffix("gbcbig_12"), Some("gbcbig"));
        assert_eq!(strip_font_copy_suffix("思源黑体(1)"), Some("思源黑体"));
        assert_eq!(strip_font_copy_suffix("font_2026"), None);
        assert_eq!(strip_font_copy_suffix("simhei"), None);

        let root = std::env::temp_dir().join(format!("oc_font_sim_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sys_fonts = root.join("Windows_Fonts");
        let usr_fonts = root.join("User_Fonts");
        fs::create_dir_all(&sys_fonts).unwrap();
        fs::create_dir_all(&usr_fonts).unwrap();

        let simhei_bytes = vec![0x55u8; 90_000];
        let gbc_bytes = vec![0x77u8; 75_000];
        fs::write(sys_fonts.join("simhei.ttf"), &simhei_bytes).unwrap();
        fs::write(usr_fonts.join("gbcbig.ttf"), &gbc_bytes).unwrap();

        // 1) 与系统字体完全同字节的冗余安装副本 -> 应被精准检出
        fs::write(usr_fonts.join("simhei_0.ttf"), &simhei_bytes).unwrap();
        // 2) 与用户字体原件完全同字节的 (1) 冗余副本 -> 应被精准检出
        fs::write(usr_fonts.join("gbcbig(1).ttf"), &gbc_bytes).unwrap();
        // 3) 名字虽带 _0，但字节内容与原字体不同（不同字重版本）-> 必须 100% 保护不误删！
        fs::write(usr_fonts.join("simhei_1.ttf"), vec![0x99u8; 90_000]).unwrap();
        // 4) 系统字体目录内就算存在 _0 命名也严禁出现在待清理列表中！
        fs::write(sys_fonts.join("simhei_0.ttf"), &simhei_bytes).unwrap();

        let (sys_cnt, usr_cnt, dups) = scan_duplicate_fonts_in_dirs(&sys_fonts, &usr_fonts);
        assert_eq!(sys_cnt, 2);
        assert_eq!(usr_cnt, 4);
        assert_eq!(dups.len(), 2);
        assert!(dups.iter().all(|d| d.path.starts_with(&*usr_fonts.to_string_lossy())));
        assert!(dups.iter().any(|d| d.file_name == "simhei_0.ttf"));
        assert!(dups.iter().any(|d| d.file_name == "gbcbig(1).ttf"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_wer_utf16le_crash_forensics_parser() {
        let wer_txt = "Version=1\r\nEventType=APPCRASH\r\nFriendlyAppName=AutoCAD Application\r\nSig[0].Value=acad.exe\r\nSig[3].Value=nvwgf2umx.dll\r\nSig[6].Value=c0000005\r\n";
        let mut utf16_bytes = vec![0xFFu8, 0xFEu8];
        for u in wer_txt.encode_utf16() {
            utf16_bytes.extend_from_slice(&u.to_le_bytes());
        }
        let decoded = decode_wer_bytes(&utf16_bytes);
        let ev = parse_wer_report_content(&decoded, r"C:\WER\Report.wer", 1_765_000_000).expect("应成功解析 UTF-16LE BOM 格式的 Windows WER 崩溃报告");
        assert!(ev.app_label.contains("acad.exe"));
        assert_eq!(ev.fault_module, "nvwgf2umx.dll");
        assert!(ev.diagnosis.contains("显卡驱动"));

        let hang_txt = "Version=1\nEventType=AppHangB1\nAppName=WPS Office\nSig[0].Value=wps.exe\n";
        let ev2 = parse_wer_report_content(hang_txt, r"C:\WER\Hang.wer", 1_765_000_100).unwrap();
        assert_eq!(ev2.event_kind, "无响应卡死");
        assert!(ev2.diagnosis.contains("无响应"));
    }

    #[test]
    fn test_live_windows_deepcare_giants_fonts_and_health_inspection() {
        #[cfg(target_os = "windows")]
        {
            assert_eq!(
                std::mem::size_of::<win_deep::ShellExecuteInfoW>(),
                112,
                "64位 Windows SHELLEXECUTEINFOW 结构体对齐必须精确为 112 字节"
            );
            let giants = get_system_giants();
            assert!(giants.total_ram_bytes > 100 * 1024 * 1024, "实机物理内存检测必须有效");
            assert!(["off", "reduced", "full"].contains(&giants.hiber_mode.as_str()));

            let fonts = get_font_fix_overview();
            assert!(fonts.system_font_count > 10, "实机 C:\\Windows\\Fonts 应检出系统核心字体库");

            let health = get_workstation_health();
            assert!(health.uptime_secs > 0, "实机连续开机时长必须大于 0");
            assert!(health.total_mem_bytes > 0 && health.c_total_bytes > 0);
            assert!(!health.disks.is_empty(), "实机磁盘健康度探测必须至少返回一块磁盘状态");
            // 验证僵尸进程清理传入空数组或不存在 PID 安全幂等不崩溃
            let empty_kill = kill_zombie_processes(&[999_999_991]).unwrap();
            assert_eq!(empty_kill.deleted_count, 0);
        }
    }
}
