use crate::models::{
    append_history, CleanReport, RuleCleanDetail, TargetDriveOption, WpsFolderStatus,
    WpsRelocateResult, WpsRelocationOverview,
};
use crate::system::{get_running_process_names, is_reparse_or_dehydrated, par_fold, remove_dir_fast};
use chrono::Local;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Instant;
use sysinfo::Disks;
use walkdir::WalkDir;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

const WPS_BLOCKERS: &[&str] = &["wps.exe", "et.exe", "wpp.exe", "wpspdf.exe", "wpsoffice.exe", "wpsupdate.exe", "wpssetup.exe"];
const WPS_DAEMONS: &[&str] = &["wpscloudsvr.exe", "ksolaunch.exe", "wpscenter.exe", "wpsnotify.exe", "qingbangong.exe"];

type SpecRow = (&'static str, &'static str, &'static str, &'static str, PathBuf, &'static str);

fn wps_specs() -> Vec<SpecRow> {
    let up = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".into());
    let ad = std::env::var("APPDATA").unwrap_or_else(|_| format!("{up}\\AppData\\Roaming"));
    let lad = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| format!("{up}\\AppData\\Local"));
    vec![
        ("wps_local_cloud", "cloud_sync", "WPS_Cloud_Files_Local", "WPS 云文档与网盘核心缓存 (AppData\\Local\\...\\WPS Cloud Files)", PathBuf::from(format!("{lad}\\Kingsoft\\WPS Cloud Files")), "官方改法：打开「此电脑 -> WPS网盘」右上角「··· -> 同步与设置 -> 存储位置 -> 更改位置」；或点击右侧「一键搬迁」。"),
        ("wps_user_cloud", "cloud_sync", "WPS_Cloud_Files_User", "WPS 个人目录云同步文件夹 (Users\\...\\WPS Cloud Files)", PathBuf::from(format!("{up}\\WPS Cloud Files")), "官方改法：托盘右键 WPS 云图标 ->「同步与设置 -> 云盘设置 -> 更改位置」；或点击右侧「一键搬迁」。"),
        ("wps_drive_mount", "cloud_sync", "WPSDrive_Sync", "WPS 云盘映射目录 (WPSDrive)", PathBuf::from(format!("{up}\\WPSDrive")), "若内含云端按需脱机虚拟占位文件，将自动拦截软链接搬家并引导在 WPS 网盘设置内迁移。"),
        ("wps_roaming_backup", "local_backup", "WPS_Office6_Backup", "WPS 本地文档自动备份库 (office6\\backup)", PathBuf::from(format!("{ad}\\Kingsoft\\office6\\backup")), "官方「备份中心」改路径不会搬走旧备份；点击右侧「一键搬迁」可连同全部历史备份整体迁出 C 盘。"),
        ("wps_local_backup", "local_backup", "WPS_Data_Backup", "WPS 新版组件数据备份区 (office6\\data\\backup)", PathBuf::from(format!("{lad}\\Kingsoft\\WPS Office\\office6\\data\\backup")), "存放自动恢复与历史副本，可通过右侧「一键搬迁」释放 C 盘空间。"),
    ]
}

fn bak_of(p: &Path) -> PathBuf {
    p.with_file_name(format!("{}._oc_bak", p.file_name().map_or_else(|| "wps".into(), |s| s.to_string_lossy())))
}

fn read_junction_target(path: &Path) -> Option<String> {
    #[cfg(target_os = "windows")]
    if junction::exists(path).unwrap_or(false) {
        if let Ok(t) = junction::get_target(path) {
            return Some(t.to_string_lossy().trim_start_matches(r"\??\").trim_start_matches(r"\\?\").to_string());
        }
    }
    fs::symlink_metadata(path).ok().filter(|m| m.file_type().is_symlink())
        .and_then(|_| fs::read_link(path).ok()).map(|t| t.to_string_lossy().into_owned())
}

fn list_target_drives() -> Vec<TargetDriveOption> {
    let mut out: Vec<TargetDriveOption> = Disks::new_with_refreshed_list().iter()
        .filter(|d| !d.mount_point().to_string_lossy().to_ascii_uppercase().starts_with("C:")
            && !d.is_removable() && d.available_space() > 512 * 1024 * 1024
            && d.file_system().to_string_lossy().eq_ignore_ascii_case("NTFS"))
        .map(|d| TargetDriveOption { mount_point: d.mount_point().to_string_lossy().into_owned(), available_bytes: d.available_space(), total_bytes: d.total_space() })
        .collect();
    out.sort_by(|a, b| b.available_bytes.cmp(&a.available_bytes));
    out.dedup_by(|a, b| a.mount_point.eq_ignore_ascii_case(&b.mount_point));
    out
}

pub fn inspect_wps_relocation() -> WpsRelocationOverview {
    let running = get_running_process_names();
    let editor_running = WPS_BLOCKERS.iter().filter(|&&p| running.contains(p)).map(|&s| s.into()).collect();
    let daemon_running = WPS_DAEMONS.iter().filter(|&&p| running.contains(p)).map(|&s| s.into()).collect();
    let specs = wps_specs();

    let mut folders = par_fold(&specs, Vec::new, |acc, (id, kind, _, title, path, guide)| {
        let bak = bak_of(path);
        if fs::symlink_metadata(path).is_err() && bak.exists() { let _ = fs::rename(&bak, path); }
        if fs::symlink_metadata(path).is_err() { return; }

        let (mut bytes, mut count, mut stubs, mut broken) = (0u64, 0usize, false, false);
        let migrated_target = read_junction_target(path);
        if let Some(ref t) = migrated_target {
            broken = !Path::new(t).exists();
        } else {
            for e in WalkDir::new(path).follow_links(false).into_iter().flatten() {
                if e.path() == path { continue; }
                if e.file_type().is_symlink() { stubs = true; continue; }
                if let Ok(m) = e.metadata() {
                    if is_reparse_or_dehydrated(&m) { stubs = true; }
                    else if m.is_file() { bytes = bytes.saturating_add(m.len()); count += 1; }
                }
            }
        }
        acc.push(WpsFolderStatus {
            id: (*id).into(), kind: (*kind).into(), title: (*title).into(), path: path.to_string_lossy().into_owned(),
            c_drive_bytes: bytes, file_count: count, already_migrated: migrated_target.is_some(),
            target_broken: broken, has_cloud_stubs: stubs, migrated_target, manual_guide: (*guide).into(),
        });
    }, |mut a, mut b| { a.append(&mut b); a });

    folders.sort_by_key(|f| specs.iter().position(|s| s.0 == f.id).unwrap_or(99));
    let total_c_bytes: u64 = folders.iter().filter(|f| !f.already_migrated).map(|f| f.c_drive_bytes).sum();
    let lad = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let wps_installed_on_c = !folders.is_empty() || [format!("{lad}\\Kingsoft\\WPS Office"), "C:\\Program Files\\Kingsoft\\WPS Office".into(), "C:\\Program Files (x86)\\Kingsoft\\WPS Office".into()].iter().any(|p| Path::new(p).exists());

    WpsRelocationOverview { wps_installed_on_c, total_c_bytes, should_alert: total_c_bytes >= 100 * 1024 * 1024, editor_running, daemon_running, target_drives: list_target_drives(), folders }
}

fn stop_wps_daemons_gracefully() {
    #[cfg(target_os = "windows")]
    {
        let running = get_running_process_names();
        let active: Vec<&str> = WPS_DAEMONS.iter().copied().filter(|d| running.contains(*d)).collect();
        if active.is_empty() { return; }
        for &d in &active { let _ = std::process::Command::new("taskkill").args(["/IM", d]).creation_flags(0x0800_0000).output(); }
        std::thread::sleep(std::time::Duration::from_millis(350));
        let still = get_running_process_names();
        let mut forced = false;
        for &d in &active {
            if still.contains(d) { let _ = std::process::Command::new("taskkill").args(["/F", "/IM", d]).creation_flags(0x0800_0000).output(); forced = true; }
        }
        if forced { std::thread::sleep(std::time::Duration::from_millis(350)); }
    }
}

pub fn repair_broken_wps_junction(folder_id: &str) -> Result<WpsRelocationOverview, String> {
    let (_, _, _, _, path, _) = wps_specs().into_iter().find(|s| s.0 == folder_id).ok_or("未知 WPS 目录标识")?;
    if let Some(t) = read_junction_target(&path) {
        if Path::new(&t).exists() { return Err("目标目录正常存在，无需修复".into()); }
        #[cfg(target_os = "windows")]
        let _ = junction::delete(&path);
        let _ = fs::remove_dir(&path);
        fs::create_dir_all(&path).map_err(|e| format!("重建本地空目录失败: {e}"))?;
    }
    Ok(inspect_wps_relocation())
}

pub fn relocate_wps_folder(folder_id: &str, target_drive: &str) -> Result<WpsRelocateResult, String> {
    let start = Instant::now();
    let (id, _, slug, _, src_path, _) = wps_specs().into_iter().find(|c| c.0 == folder_id).ok_or("未知 WPS 目录标识")?;
    if fs::symlink_metadata(&src_path).is_err() { return Err("源目录不存在".into()); }
    if read_junction_target(&src_path).is_some() { return Err("该目录已完成软链接搬迁".into()); }

    let running = get_running_process_names();
    let blockers: Vec<&str> = WPS_BLOCKERS.iter().copied().filter(|p| running.contains(*p)).collect();
    if !blockers.is_empty() { return Err(format!("检测到 WPS 窗口或升级程序正在运行（{}），请先保存并关闭后再执行搬迁！", blockers.join(", "))); }
    stop_wps_daemons_gracefully();

    let drive = list_target_drives().into_iter().find(|d| d.mount_point.eq_ignore_ascii_case(target_drive.trim()))
        .ok_or_else(|| format!("目标盘符 {target_drive} 不可用（需为本地固定 NTFS 分区）"))?;

    let (mut rel_dirs, mut files, mut total_src_bytes) = (Vec::new(), Vec::new(), 0u64);
    for res in WalkDir::new(&src_path).follow_links(false) {
        let e = res.map_err(|err| format!("扫描源目录失败: {err}"))?;
        let rel = e.path().strip_prefix(&src_path).map_err(|err| err.to_string())?;
        if rel.as_os_str().is_empty() { continue; }
        let meta = e.metadata().map_err(|err| format!("读取属性失败 {}: {err}", e.path().display()))?;
        if e.file_type().is_symlink() || is_reparse_or_dehydrated(&meta) {
            return Err("该目录内含云盘按需脱机虚拟占位文件或嵌套软链接，请使用 WPS 客户端内置「更改位置」迁移。".into());
        }
        if meta.is_dir() { rel_dirs.push(rel.to_path_buf()); }
        else if meta.is_file() { total_src_bytes = total_src_bytes.saturating_add(meta.len()); files.push((e.path().to_path_buf(), rel.to_path_buf(), meta.len())); }
    }
    if drive.available_bytes < total_src_bytes.saturating_add(256 * 1024 * 1024) { return Err("目标盘剩余空间不足（需预留 256 MB 余量）".into()); }

    let base = PathBuf::from(&drive.mount_point).join("WPS_Moved_Data");
    let dst = if base.join(slug).exists() { base.join(format!("{slug}_{}", Local::now().format("%Y%m%d_%H%M%S"))) } else { base.join(slug) };
    fs::create_dir_all(&dst).map_err(|e| format!("创建目标根目录失败: {e}"))?;
    for d in &rel_dirs { if let Err(e) = fs::create_dir_all(dst.join(d)) { let _ = remove_dir_fast(&dst); return Err(format!("创建目标子目录失败: {e}")); } }

    let failed = AtomicBool::new(false);
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let (copied_count, copied_bytes) = par_fold(&files, || (0usize, 0u64), |acc, (src_f, rel_f, expected)| {
        if failed.load(Ordering::Relaxed) { return; }
        match fs::copy(src_f, dst.join(rel_f)) {
            Ok(n) if n == *expected => { acc.0 += 1; acc.1 = acc.1.saturating_add(n); }
            res => {
                failed.store(true, Ordering::Relaxed);
                if let Ok(mut g) = first_err.lock() { g.get_or_insert_with(|| format!("复制校验异常 {}: {:?}", src_f.display(), res.err())); }
            }
        }
    }, |a, b| (a.0 + b.0, a.1.saturating_add(b.1)));

    if failed.load(Ordering::Relaxed) || copied_count != files.len() || copied_bytes != total_src_bytes {
        let _ = remove_dir_fast(&dst);
        return Err(format!("{}（已安全回滚，C盘原文件毫发无损）", first_err.into_inner().ok().flatten().unwrap_or_else(|| "迁移字节校验不一致".into())));
    }

    let bak = bak_of(&src_path);
    if bak.exists() { let _ = remove_dir_fast(&bak); }
    if let Err(e) = fs::rename(&src_path, &bak) {
        let _ = remove_dir_fast(&dst);
        return Err(format!("仍有后台进程占用 WPS 文件无法切换（{e}），原数据毫发无损。"));
    }

    #[cfg(target_os = "windows")]
    let j_res = junction::create(&dst, &src_path);
    #[cfg(not(target_os = "windows"))]
    let j_res: std::io::Result<()> = Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "Windows only"));
    if let Err(e) = j_res {
        let _ = fs::remove_dir(&src_path); let _ = fs::rename(&bak, &src_path); let _ = remove_dir_fast(&dst);
        return Err(format!("建立目录联接失败，已无损回滚原目录: {e}"));
    }

    let _ = remove_dir_fast(&bak);
    let duration_ms = start.elapsed().as_millis() as u64;
    let _ = append_history(CleanReport {
        finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(), duration_ms, trigger_mode: "wps_relocate".into(),
        freed_bytes: copied_bytes, deleted_count: copied_count, skipped_count: 0, skipped_running_rules: vec![], use_recycle_bin: false,
        details: vec![RuleCleanDetail { rule_id: id.into(), rule_name: format!("WPS 无损搬迁至 {}", dst.display()), freed_bytes: copied_bytes, deleted_count: copied_count, skipped_count: 0 }],
    });
    Ok(WpsRelocateResult { folder_id: id.into(), new_target_path: dst.to_string_lossy().into_owned(), freed_c_bytes: copied_bytes, moved_files: copied_count, duration_ms, overview: inspect_wps_relocation() })
}
