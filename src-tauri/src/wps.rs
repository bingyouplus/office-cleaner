use crate::models::{
    append_history, CleanReport, RuleCleanDetail, WpsFolderStatus,
    WpsRelocateResult, WpsRelocationOverview,
};
use crate::system::{
    copy_dir_parallel_verified, get_running_process_names, humanize_io_err, is_reparse_or_dehydrated,
    list_non_c_ntfs_drives, par_fold, read_junction_target, remove_dir_fast, resolve_user_isolated_root,
};
use chrono::Local;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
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
        ("wps_local_cloud", "cloud_sync", "WPS_Cloud_Files_Local", "WPS 云文档与网盘核心缓存 (AppData\\Local\\...\\WPS Cloud Files)", PathBuf::from(format!("{lad}\\Kingsoft\\WPS Cloud Files")), "官方改法：「此电脑 -> WPS网盘 -> 同步与设置 -> 存储位置」更改；或点击右侧「一键搬迁」。"),
        ("wps_user_cloud", "cloud_sync", "WPS_Cloud_Files_User", "WPS 个人目录云同步文件夹 (Users\\...\\WPS Cloud Files)", PathBuf::from(format!("{up}\\WPS Cloud Files")), "官方改法：托盘右键 WPS 云图标 ->「云盘设置 -> 更改位置」；或点击右侧「一键搬迁」。"),
        ("wps_drive_mount", "cloud_sync", "WPSDrive_Sync", "WPS 云盘映射目录 (WPSDrive)", PathBuf::from(format!("{up}\\WPSDrive")), "若内含云端按需脱机虚拟占位文件，将自动拦截软链接搬家并引导在 WPS 内迁移。"),
        ("wps_roaming_backup", "local_backup", "WPS_Office6_Backup", "WPS 本地文档自动备份库 (office6\\backup)", PathBuf::from(format!("{ad}\\Kingsoft\\office6\\backup")), "官方「备份中心」改路径不搬旧备份；点击右侧「一键搬迁」可连同历史备份整体迁出 C 盘。"),
        ("wps_local_backup", "local_backup", "WPS_Data_Backup", "WPS 新版组件数据备份区 (office6\\data\\backup)", PathBuf::from(format!("{lad}\\Kingsoft\\WPS Office\\office6\\data\\backup")), "存放自动恢复与历史副本，可通过右侧「一键搬迁」释放 C 盘空间。"),
    ]
}

fn bak_of(p: &Path) -> PathBuf {
    p.with_file_name(format!("{}._oc_bak", p.file_name().map_or_else(|| "wps".into(), |s| s.to_string_lossy())))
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
    let target_drives = list_non_c_ntfs_drives(512 * 1024 * 1024)
        .into_iter()
        .filter(|d| resolve_user_isolated_root(&d.mount_point, "WPS_Moved_Data").1)
        .collect();
    WpsRelocationOverview { wps_installed_on_c, total_c_bytes, should_alert: total_c_bytes >= 100 * 1024 * 1024, editor_running, daemon_running, target_drives, folders }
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
    let current = inspect_wps_relocation();
    if !current.editor_running.is_empty() {
        return Err(format!("检测到 WPS 窗口或升级程序正在运行（{}），请先保存并关闭后再执行搬迁！", current.editor_running.join(", ")));
    }
    let folder_stat = current.folders.iter().find(|f| f.id == folder_id).ok_or("未找到该 WPS 目录")?;
    if folder_stat.already_migrated { return Err("该目录已完成软链接搬迁".into()); }
    let (_, _, slug, _, src_path, _) = wps_specs().into_iter().find(|c| c.0 == folder_id).ok_or("未知标识")?;
    let drive = current.target_drives.iter().find(|d| d.mount_point.eq_ignore_ascii_case(target_drive.trim()))
        .ok_or_else(|| format!("目标盘符 {target_drive} 不可用"))?;
    if drive.available_bytes < folder_stat.c_drive_bytes.saturating_add(256 * 1024 * 1024) {
        return Err("目标盘剩余空间不足（需预留 256 MB 余量）".into());
    }

    let (base, writable, block_reason) = resolve_user_isolated_root(&drive.mount_point, "WPS_Moved_Data");
    if !writable {
        return Err(format!("目标盘 {} 当前系统账号无写入权限：{}", drive.mount_point, block_reason.unwrap_or_else(|| "拒绝访问".into())));
    }
    stop_wps_daemons_gracefully();
    let dst = if base.join(slug).exists() { base.join(format!("{slug}_{}", Local::now().format("%Y%m%d_%H%M%S"))) } else { base.join(slug) };

    let (copied_count, copied_bytes) = match copy_dir_parallel_verified(&src_path, &dst, false, |_| false) {
        Ok(ok) => ok,
        Err(e) => { let _ = remove_dir_fast(&dst); return Err(format!("{e}（已回滚，C盘原文件完好）")); }
    };

    let bak = bak_of(&src_path);
    if bak.exists() { let _ = remove_dir_fast(&bak); }
    if let Err(e) = fs::rename(&src_path, &bak) {
        let _ = remove_dir_fast(&dst);
        return Err(format!("仍有后台进程占用 WPS 文件无法切换（{}），原数据毫发无损。", humanize_io_err(&e)));
    }

    #[cfg(target_os = "windows")]
    let j_res = junction::create(&dst, &src_path);
    #[cfg(not(target_os = "windows"))]
    let j_res: std::io::Result<()> = Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "Windows only"));
    if let Err(e) = j_res {
        let _ = fs::remove_dir(&src_path); let _ = fs::rename(&bak, &src_path); let _ = remove_dir_fast(&dst);
        return Err(format!("建立目录联接失败，已无损回滚原目录: {}", humanize_io_err(&e)));
    }

    let _ = remove_dir_fast(&bak);
    let duration_ms = start.elapsed().as_millis() as u64;
    let _ = append_history(CleanReport {
        finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(), duration_ms, trigger_mode: "wps_relocate".into(),
        freed_bytes: copied_bytes, deleted_count: copied_count, skipped_count: 0, skipped_running_rules: vec![], use_recycle_bin: false,
        details: vec![RuleCleanDetail { rule_id: folder_id.into(), rule_name: format!("WPS 无损搬迁至 {}", dst.display()), freed_bytes: copied_bytes, deleted_count: copied_count, skipped_count: 0 }],
    });
    Ok(WpsRelocateResult { folder_id: folder_id.into(), new_target_path: dst.to_string_lossy().into_owned(), freed_c_bytes: copied_bytes, moved_files: copied_count, duration_ms, overview: inspect_wps_relocation() })
}
