use crate::models::{
    append_history, CleanReport, DriveFitOption, RuleCleanDetail, UserFolderItem,
    UserFoldersOverview, UserFoldersRelocateResult,
};
use crate::system::{
    clean_exe_path, copy_dir_parallel_verified, current_user_slug, get_running_process_names,
    humanize_io_err, is_process_elevated, is_reparse_or_dehydrated, list_non_c_ntfs_drives,
    par_fold, read_junction_target, remove_dir_fast, resolve_user_isolated_root, verify_dir_writable,
};
use chrono::Local;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::WalkDir;

const PROFILE_BLOCKING_APPS: &[(&str, &str)] = &[
    ("acad.exe", "AutoCAD"), ("acadlt.exe", "AutoCAD LT"), ("zwcad.exe", "中望CAD"), ("gcad.exe", "浩辰CAD"),
    ("wps.exe", "WPS文字"), ("et.exe", "WPS表格"), ("wpp.exe", "WPS演示"), ("wpspdf.exe", "WPS PDF"),
    ("winword.exe", "Word"), ("excel.exe", "Excel"), ("powerpnt.exe", "PowerPoint"), ("outlook.exe", "Outlook"),
    ("wechat.exe", "微信"), ("weixin.exe", "微信(新版)"), ("wxwork.exe", "企业微信"),
    ("dingtalk.exe", "钉钉"), ("lark.exe", "飞书"), ("feishu.exe", "飞书"), ("qq.exe", "QQ"), ("tim.exe", "TIM"),
    ("msedge.exe", "Edge浏览器"), ("chrome.exe", "Chrome浏览器"), ("firefox.exe", "Firefox浏览器"),
    ("360se.exe", "360浏览器"), ("360chrome.exe", "360极速浏览器"), ("qqbrowser.exe", "QQ浏览器"),
];

#[derive(Clone, Copy)]
enum KnownKind { Documents, Desktop, Downloads, Pictures, Favorites }

impl KnownKind {
    const ALL: [Self; 5] = [Self::Documents, Self::Desktop, Self::Downloads, Self::Pictures, Self::Favorites];
    fn info(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Documents => ("documents", "文档", "Documents"),
            Self::Desktop => ("desktop", "桌面", "Desktop"),
            Self::Downloads => ("downloads", "下载", "Downloads"),
            Self::Pictures => ("pictures", "图片", "Pictures"),
            Self::Favorites => ("favorites", "收藏夹", "Favorites"),
        }
    }
}

#[cfg(target_os = "windows")]
fn known_guid(kind: KnownKind) -> &'static windows_sys::core::GUID {
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_Favorites, FOLDERID_Pictures,
    };
    match kind {
        KnownKind::Documents => &FOLDERID_Documents,
        KnownKind::Desktop => &FOLDERID_Desktop,
        KnownKind::Downloads => &FOLDERID_Downloads,
        KnownKind::Pictures => &FOLDERID_Pictures,
        KnownKind::Favorites => &FOLDERID_Favorites,
    }
}

fn resolve_folder_path(kind: KnownKind) -> PathBuf {
    #[cfg(target_os = "windows")]
    unsafe {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::System::Com::CoTaskMemFree;
        use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;
        let mut raw: *mut u16 = std::ptr::null_mut();
        if SHGetKnownFolderPath(known_guid(kind), 0, std::ptr::null_mut(), &mut raw) == 0 && !raw.is_null() {
            let len = (0..).take_while(|&i| *raw.offset(i) != 0).count();
            let os = OsString::from_wide(std::slice::from_raw_parts(raw, len));
            CoTaskMemFree(raw as *mut _);
            return PathBuf::from(os);
        }
    }
    let up = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".into());
    PathBuf::from(up).join(kind.info().2)
}

fn set_known_folder(kind: KnownKind, new_target: &Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    unsafe {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::SHSetKnownFolderPath;
        let wide: Vec<u16> = new_target.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let hr = SHSetKnownFolderPath(known_guid(kind), 0, std::ptr::null_mut(), wide.as_ptr());
        return if hr == 0 { Ok(()) } else { Err(format!("更新系统文件夹位置失败 (0x{hr:X})")) };
    }
    #[cfg(not(target_os = "windows"))]
    { let _ = (kind, new_target); Err("仅支持 Windows".into()) }
}

fn notify_shell_refresh() {
    #[cfg(target_os = "windows")]
    unsafe {
        use windows_sys::Win32::UI::Shell::{SHChangeNotify, SHCNE_ASSOCCHANGED};
        SHChangeNotify(SHCNE_ASSOCCHANGED as _, 0, std::ptr::null(), std::ptr::null());
    }
}

fn is_win_legacy_junction(e: &walkdir::DirEntry) -> bool {
    e.depth() == 1 && ["my music", "my pictures", "my videos", "我的音乐", "我的图片", "我的视频"]
        .iter().any(|x| e.file_name().to_string_lossy().eq_ignore_ascii_case(x))
}

fn is_on_c(p: &str) -> bool { p.trim_start_matches(r"\\?\").to_ascii_uppercase().starts_with("C:") }
fn bak_of(p: &Path) -> PathBuf {
    p.with_file_name(format!("{}._oc_prof_bak", p.file_name().map_or_else(|| "dir".into(), |s| s.to_string_lossy())))
}

pub fn inspect_user_folders() -> UserFoldersOverview {
    let running = get_running_process_names();
    let mut active_apps: Vec<String> = PROFILE_BLOCKING_APPS.iter()
        .filter(|&&(p, _)| running.contains(p)).map(|&(_, l)| l.to_string()).collect();
    active_apps.sort();
    active_apps.dedup();

    let exe_norm = clean_exe_path().to_ascii_lowercase();
    let mut folders = par_fold(&KnownKind::ALL, Vec::new, |acc, &kind| {
        let (key, cn, _) = kind.info();
        let cur_path = resolve_folder_path(kind);
        let bak = bak_of(&cur_path);
        if fs::symlink_metadata(&cur_path).is_err() && bak.exists() { let _ = fs::rename(&bak, &cur_path); }

        let cur_str = cur_path.to_string_lossy().into_owned();
        let jt = read_junction_target(&cur_path);
        let eff = jt.as_deref().unwrap_or(&cur_str);
        let on_c_drive = is_on_c(eff);
        let low = cur_str.to_ascii_lowercase();
        let onedrive_managed = on_c_drive && (low.contains("\\onedrive\\") || low.contains("\\onedrive - ") || low.ends_with("\\onedrive"));

        let (mut size_bytes, mut file_count, mut has_cloud_stubs) = (0u64, 0usize, false);
        if on_c_drive && cur_path.exists() {
            for e in WalkDir::new(&cur_path).follow_links(false).into_iter().filter_entry(|e| !is_win_legacy_junction(e)).flatten() {
                if e.path() == cur_path { continue; }
                if e.file_type().is_symlink() { has_cloud_stubs = true; continue; }
                if let Ok(m) = e.metadata() {
                    if is_reparse_or_dehydrated(&m) { has_cloud_stubs = true; }
                    else if m.is_file() { size_bytes = size_bytes.saturating_add(m.len()); file_count += 1; }
                }
            }
        }
        acc.push((key, UserFolderItem {
            id: key.into(), name: cn.into(), current_path: eff.to_string(),
            on_c_drive, size_bytes, file_count, onedrive_managed, has_cloud_stubs,
        }));
    }, |mut a, mut b| { a.append(&mut b); a });

    folders.sort_by_key(|(k, _)| KnownKind::ALL.iter().position(|x| x.info().0 == *k).unwrap_or(99));
    let items: Vec<UserFolderItem> = folders.into_iter().map(|(_, v)| v).collect();
    let total_c_bytes: u64 = items.iter().filter(|i| i.on_c_drive).map(|i| i.size_bytes).sum();
    let count_on_c = items.iter().filter(|i| i.on_c_drive).count();
    let required_bytes = total_c_bytes.saturating_add(512 * 1024 * 1024);

    let mut drives: Vec<DriveFitOption> = list_non_c_ntfs_drives(0).into_iter().map(|d| {
        let (target_buf, writable, probe_err) = resolve_user_isolated_root(&d.mount_point, "资料备份");
        let target_root = target_buf.to_string_lossy().into_owned();
        let space_ok = d.available_bytes >= required_bytes;
        let can_fit = writable && space_ok;
        let block_reason = if !writable {
            probe_err
        } else if !space_ok {
            Some("可用空间或当前用户磁盘配额不足".into())
        } else {
            None
        };
        DriveFitOption {
            mount_point: d.mount_point, target_root, available_bytes: d.available_bytes,
            total_bytes: d.total_bytes, writable, block_reason, can_fit,
        }
    }).collect();
    drives.sort_by(|a, b| b.can_fit.cmp(&a.can_fit).then_with(|| b.writable.cmp(&a.writable)).then_with(|| b.available_bytes.cmp(&a.available_bytes)));

    let self_in_source = !exe_norm.is_empty() && items.iter().filter(|i| i.on_c_drive).any(|i| exe_norm.starts_with(&format!("{}\\", i.current_path.trim_end_matches(['\\', '/']).to_ascii_lowercase())));
    let onedrive_folders = items.iter().filter(|i| i.on_c_drive && (i.onedrive_managed || i.has_cloud_stubs)).map(|i| i.name.clone()).collect();

    UserFoldersOverview {
        current_user: current_user_slug(),
        is_elevated: is_process_elevated(),
        any_on_c: count_on_c > 0, count_on_c, total_c_bytes, required_bytes,
        self_in_source, onedrive_folders, active_apps, drives, folders: items,
    }
}

pub fn relocate_all_user_folders(target_drive: &str) -> Result<UserFoldersRelocateResult, String> {
    let start = Instant::now();
    let st = inspect_user_folders();
    if !st.any_on_c { return Err("五大个人资料夹均已在非 C 盘，无需迁移。".into()); }
    if st.self_in_source { return Err("当前运行的单文件程序位于待迁移的桌面或下载目录内，请先移至其他盘后再执行！".into()); }
    if !st.onedrive_folders.is_empty() { return Err(format!("检测到「{}」正被 OneDrive 接管备份，请先在 OneDrive 设置关闭备份后再迁！", st.onedrive_folders.join("、"))); }
    if !st.active_apps.is_empty() { return Err(format!("请先保存并关闭正在运行的关联程序：{}", st.active_apps.join("、"))); }

    let chosen = st.drives.iter().find(|d| d.mount_point.eq_ignore_ascii_case(target_drive.trim())).ok_or("目标盘符不可用（若为云盘或虚拟映射盘已自动拦截）")?;
    if !chosen.writable {
        return Err(format!(
            "当前系统账号「{}」对目标盘 {} 无写入权限（{}）。多用户系统下个人资料搬家无需管理员权限，但若该盘符被管理员限制了普通用户写入，请更换其他本地盘符或由管理员放开该盘写入权限。",
            st.current_user, chosen.mount_point, chosen.block_reason.as_deref().unwrap_or("拒绝访问")
        ));
    }
    if !chosen.can_fit { return Err("所选盘符剩余可用空间（或当前账号磁盘配额）不足以存放待迁资料".into()); }

    let backup_root = PathBuf::from(&chosen.target_root);
    fs::create_dir_all(&backup_root).map_err(|e| format!("创建用户专属备份目录 {} 失败：{}", backup_root.display(), humanize_io_err(&e)))?;

    // 前置全量原子预检：在搬动第 1 个文件之前，预先一次性校验并创建全部待迁子目录，杜绝迁移一半因权限或配额中止！
    let mut pending = Vec::new();
    let mut newly_created = Vec::new();
    for kind in KnownKind::ALL {
        let (_, cn, _) = kind.info();
        let src = resolve_folder_path(kind);
        if let Some(jt) = read_junction_target(&src) {
            if !is_on_c(&jt) { let _ = set_known_folder(kind, Path::new(&jt)); continue; }
        } else if !is_on_c(&src.to_string_lossy()) {
            continue;
        }
        let dst = backup_root.join(cn);
        let existed = dst.exists();
        if let Err(e) = fs::create_dir_all(&dst).and_then(|_| verify_dir_writable(&dst)) {
            for created in newly_created.into_iter().rev() { let _ = fs::remove_dir(&created); }
            return Err(format!("预检目标目录 {} 失败（未改动任何 C 盘原文件）：{}", dst.display(), humanize_io_err(&e)));
        }
        if !existed { newly_created.push(dst.clone()); }
        pending.push((kind, src, dst, existed));
    }

    let (mut total_freed, mut total_files, mut migrated_names, mut details) = (0u64, 0usize, Vec::new(), Vec::new());

    let flush_done = |details: &[RuleCleanDetail], migrated: &[String], freed: u64, files: usize, err_msg: String| -> String {
        if !details.is_empty() {
            notify_shell_refresh();
            let _ = append_history(CleanReport {
                finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                duration_ms: start.elapsed().as_millis() as u64, trigger_mode: "profile_relocate".into(),
                freed_bytes: freed, deleted_count: files, skipped_count: 0,
                skipped_running_rules: vec![], use_recycle_bin: false, details: details.to_vec(),
            });
            format!("已完成「{}」迁移，但在下一步暂停：{err_msg}", migrated.join("、"))
        } else {
            err_msg
        }
    };

    for (kind, src, dst, existed) in pending {
        let (key, cn, _) = kind.info();
        if !src.exists() {
            if let Err(e) = set_known_folder(kind, &dst) {
                return Err(flush_done(&details, &migrated_names, total_freed, total_files, e));
            }
            migrated_names.push(cn.to_string());
            continue;
        }

        let (cnt, bytes) = match copy_dir_parallel_verified(&src, &dst, true, is_win_legacy_junction) {
            Ok(ok) => ok,
            Err(e) => {
                if !existed { let _ = remove_dir_fast(&dst); }
                return Err(flush_done(&details, &migrated_names, total_freed, total_files, format!("「{cn}」{e}（该目录原C盘文件完好无损）")));
            }
        };

        let bak = bak_of(&src);
        if bak.exists() { let _ = remove_dir_fast(&bak); }
        if let Err(e) = fs::rename(&src, &bak) {
            if !existed { let _ = remove_dir_fast(&dst); }
            return Err(flush_done(&details, &migrated_names, total_freed, total_files, format!("「{cn}」仍有文件被占用无法切换（{}），请关闭打开的文件夹窗口后重试；原数据完好。", humanize_io_err(&e))));
        }

        #[cfg(target_os = "windows")]
        let j_res = junction::create(&dst, &src);
        #[cfg(not(target_os = "windows"))]
        let j_res: std::io::Result<()> = Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "Windows only"));
        if let Err(e) = j_res {
            let _ = fs::remove_dir(&src); let _ = fs::rename(&bak, &src);
            if !existed { let _ = remove_dir_fast(&dst); }
            return Err(flush_done(&details, &migrated_names, total_freed, total_files, format!("建立「{cn}」目录联接失败，已无损回滚: {}", humanize_io_err(&e))));
        }

        if let Err(e) = set_known_folder(kind, &dst) {
            #[cfg(target_os = "windows")]
            let _ = junction::delete(&src);
            let _ = fs::remove_dir(&src); let _ = fs::rename(&bak, &src);
            if !existed { let _ = remove_dir_fast(&dst); }
            return Err(flush_done(&details, &migrated_names, total_freed, total_files, format!("更新「{cn}」系统位置失败，已自动回滚: {e}")));
        }

        let _ = remove_dir_fast(&bak);
        total_freed = total_freed.saturating_add(bytes);
        total_files += cnt;
        migrated_names.push(cn.to_string());
        details.push(RuleCleanDetail { rule_id: format!("prof_{key}"), rule_name: format!("系统「{cn}」迁至 {}", dst.display()), freed_bytes: bytes, deleted_count: cnt, skipped_count: 0 });
    }

    notify_shell_refresh();
    let duration_ms = start.elapsed().as_millis() as u64;
    if !details.is_empty() {
        let _ = append_history(CleanReport {
            finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(), duration_ms, trigger_mode: "profile_relocate".into(),
            freed_bytes: total_freed, deleted_count: total_files, skipped_count: 0, skipped_running_rules: vec![], use_recycle_bin: false, details,
        });
    }
    Ok(UserFoldersRelocateResult {
        target_backup_root: backup_root.to_string_lossy().into_owned(), migrated_folders: migrated_names,
        freed_c_bytes: total_freed, moved_files: total_files, duration_ms, overview: inspect_user_folders(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_inspect_user_folders_and_wps_inspection_no_panic() {
        let ov = inspect_user_folders();
        assert_eq!(ov.folders.len(), 5);
        assert!(ov.folders.iter().all(|f| !f.current_path.is_empty()));
        let wps_ov = crate::wps::inspect_wps_relocation();
        assert!(wps_ov.total_c_bytes == wps_ov.folders.iter().filter(|f| !f.already_migrated).map(|f| f.c_drive_bytes).sum::<u64>());
    }
}
