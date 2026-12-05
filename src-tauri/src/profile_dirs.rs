use crate::models::{
    append_history, CleanReport, DriveFitOption, RuleCleanDetail, UserFolderItem,
    UserFoldersOverview, UserFoldersRelocateResult,
};
use crate::system::{
    clean_exe_path, get_running_process_names, is_reparse_or_dehydrated, par_fold, remove_dir_fast,
};
use chrono::Local;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Instant;
use sysinfo::Disks;
use walkdir::WalkDir;

/// 迁移个人主目录（含文档\WeChat Files、桌面图纸、浏览器下载）前必须提醒关闭的关联软件列表
const PROFILE_BLOCKING_APPS: &[(&str, &str)] = &[
    ("acad.exe", "AutoCAD"),
    ("zwcad.exe", "中望CAD"),
    ("gcad.exe", "浩辰CAD"),
    ("wps.exe", "WPS文字"),
    ("et.exe", "WPS表格"),
    ("wpp.exe", "WPS演示"),
    ("wpspdf.exe", "WPS PDF"),
    ("winword.exe", "Word"),
    ("excel.exe", "Excel"),
    ("powerpnt.exe", "PowerPoint"),
    ("outlook.exe", "Outlook"),
    ("wechat.exe", "微信"),
    ("weixin.exe", "微信(新版)"),
    ("wxwork.exe", "企业微信"),
    ("dingtalk.exe", "钉钉"),
    ("lark.exe", "飞书"),
    ("feishu.exe", "飞书"),
    ("qq.exe", "QQ"),
    ("msedge.exe", "Edge浏览器"),
    ("chrome.exe", "Chrome浏览器"),
    ("firefox.exe", "Firefox浏览器"),
    ("360se.exe", "360浏览器"),
    ("qqbrowser.exe", "QQ浏览器"),
];

#[derive(Clone, Copy)]
enum KnownKind {
    Documents,
    Desktop,
    Downloads,
    Pictures,
    Favorites,
}

impl KnownKind {
    const ALL: [Self; 5] = [
        Self::Documents,
        Self::Desktop,
        Self::Downloads,
        Self::Pictures,
        Self::Favorites,
    ];

    fn key(self) -> &'static str {
        match self {
            Self::Documents => "documents",
            Self::Desktop => "desktop",
            Self::Downloads => "downloads",
            Self::Pictures => "pictures",
            Self::Favorites => "favorites",
        }
    }

    /// 统一存放在 `<目标盘>:\资料备份\` 下的对应中文子目录名
    fn cn_name(self) -> &'static str {
        match self {
            Self::Documents => "文档",
            Self::Desktop => "桌面",
            Self::Downloads => "下载",
            Self::Pictures => "图片",
            Self::Favorites => "收藏夹",
        }
    }

    fn fallback_en(self) -> &'static str {
        match self {
            Self::Documents => "Documents",
            Self::Desktop => "Desktop",
            Self::Downloads => "Downloads",
            Self::Pictures => "Pictures",
            Self::Favorites => "Favorites",
        }
    }
}

#[cfg(target_os = "windows")]
fn get_known_folder_path(kind: KnownKind) -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_Favorites,
        FOLDERID_Pictures, SHGetKnownFolderPath,
    };

    let guid = match kind {
        KnownKind::Documents => &FOLDERID_Documents,
        KnownKind::Desktop => &FOLDERID_Desktop,
        KnownKind::Downloads => &FOLDERID_Downloads,
        KnownKind::Pictures => &FOLDERID_Pictures,
        KnownKind::Favorites => &FOLDERID_Favorites,
    };

    unsafe {
        let mut raw: *mut u16 = std::ptr::null_mut();
        let hr = SHGetKnownFolderPath(guid, 0, std::ptr::null_mut(), &mut raw);
        if hr == 0 && !raw.is_null() {
            let len = (0..).take_while(|&i| *raw.offset(i) != 0).count();
            let slice = std::slice::from_raw_parts(raw, len);
            let os = OsString::from_wide(slice);
            CoTaskMemFree(raw as *mut _);
            return Some(PathBuf::from(os));
        }
    }
    None
}

#[cfg(not(target_os = "windows"))]
fn get_known_folder_path(kind: KnownKind) -> Option<PathBuf> {
    let up = std::env::var("USERPROFILE").ok()?;
    Some(PathBuf::from(up).join(kind.fallback_en()))
}

#[cfg(target_os = "windows")]
fn set_known_folder_path(kind: KnownKind, new_target: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_Favorites,
        FOLDERID_Pictures, SHSetKnownFolderPath,
    };

    let guid = match kind {
        KnownKind::Documents => &FOLDERID_Documents,
        KnownKind::Desktop => &FOLDERID_Desktop,
        KnownKind::Downloads => &FOLDERID_Downloads,
        KnownKind::Pictures => &FOLDERID_Pictures,
        KnownKind::Favorites => &FOLDERID_Favorites,
    };
    let wide: Vec<u16> = new_target.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    unsafe {
        let hr = SHSetKnownFolderPath(guid, 0, std::ptr::null_mut(), wide.as_ptr());
        if hr == 0 {
            Ok(())
        } else {
            Err(format!("更新系统已知文件夹位置失败 (HRESULT: 0x{hr:X})"))
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn set_known_folder_path(_kind: KnownKind, _new_target: &Path) -> Result<(), String> {
    Err("仅支持在 Windows 系统执行位置重定向".into())
}

fn notify_shell_refresh() {
    #[cfg(target_os = "windows")]
    unsafe {
        use windows_sys::Win32::UI::Shell::{SHChangeNotify, SHCNE_ASSOCCHANGED};
        SHChangeNotify(SHCNE_ASSOCCHANGED as _, 0, std::ptr::null(), std::ptr::null());
    }
}

fn is_win_legacy_doc_junction(entry: &walkdir::DirEntry) -> bool {
    entry.depth() == 1 && {
        let n = entry.file_name().to_string_lossy();
        ["my music", "my pictures", "my videos", "我的音乐", "我的图片", "我的视频"]
            .iter()
            .any(|x| n.eq_ignore_ascii_case(x))
    }
}

fn resolve_folder_current_path(kind: KnownKind) -> PathBuf {
    get_known_folder_path(kind).unwrap_or_else(|| {
        let up = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".into());
        PathBuf::from(up).join(kind.fallback_en())
    })
}

fn read_junction_real_target(path: &Path) -> Option<String> {
    #[cfg(target_os = "windows")]
    if junction::exists(path).unwrap_or(false) {
        if let Ok(t) = junction::get_target(path) {
            return Some(t.to_string_lossy().trim_start_matches(r"\??\").trim_start_matches(r"\\?\").to_string());
        }
    }
    None
}

fn is_path_on_c(p: &str) -> bool {
    p.trim_start_matches(r"\\?\").to_ascii_uppercase().starts_with("C:")
}

fn is_onedrive_path(p: &str) -> bool {
    let low = p.to_ascii_lowercase();
    low.contains("\\onedrive\\") || low.contains("\\onedrive - ") || low.ends_with("\\onedrive")
}

fn bak_of(p: &Path) -> PathBuf {
    p.with_file_name(format!("{}._oc_prof_bak", p.file_name().map_or_else(|| "dir".into(), |s| s.to_string_lossy())))
}

/// 并发检测「文档、桌面、下载、图片、收藏夹」五大用户核心目录的位置、容量、OneDrive冲突及各盘符可容纳状态
pub fn inspect_user_folders() -> UserFoldersOverview {
    let running = get_running_process_names();
    let mut active_apps: Vec<String> = PROFILE_BLOCKING_APPS
        .iter()
        .filter(|&&(proc_name, _)| running.contains(proc_name))
        .map(|&(_, label)| label.to_string())
        .collect();
    active_apps.sort();
    active_apps.dedup();

    let exe_norm = clean_exe_path().to_ascii_lowercase();
    let kinds = KnownKind::ALL;

    let mut folders = par_fold(&kinds, Vec::new, |acc, &kind| {
        let cur_path = resolve_folder_current_path(kind);
        // 断电自愈保护：若原路径缺失且 ._oc_prof_bak 完好则自动恢复
        let bak = bak_of(&cur_path);
        if fs::symlink_metadata(&cur_path).is_err() && bak.exists() {
            let _ = fs::rename(&bak, &cur_path);
        }

        let cur_str = cur_path.to_string_lossy().into_owned();
        let j_target = read_junction_real_target(&cur_path);
        let effective_path = j_target.as_deref().unwrap_or(&cur_str);
        let on_c_drive = is_path_on_c(effective_path);
        let onedrive_managed = on_c_drive && is_onedrive_path(&cur_str);

        let (mut size_bytes, mut file_count, mut has_cloud_stubs) = (0u64, 0usize, false);
        if on_c_drive && cur_path.exists() {
            let walker = WalkDir::new(&cur_path).follow_links(false).into_iter()
                .filter_entry(|e| !is_win_legacy_doc_junction(e));
            for e in walker.flatten() {
                if e.path() == cur_path { continue; }
                if e.file_type().is_symlink() { has_cloud_stubs = true; continue; }
                if let Ok(m) = e.metadata() {
                    if is_reparse_or_dehydrated(&m) {
                        has_cloud_stubs = true;
                    } else if m.is_file() {
                        size_bytes = size_bytes.saturating_add(m.len());
                        file_count += 1;
                    }
                }
            }
        }

        acc.push((kind.key(), UserFolderItem {
            id: kind.key().into(),
            name: kind.cn_name().into(),
            current_path: effective_path.to_string(),
            on_c_drive,
            size_bytes,
            file_count,
            onedrive_managed,
            has_cloud_stubs,
        }));
    }, |mut a, mut b| { a.append(&mut b); a });

    folders.sort_by_key(|(k, _)| KnownKind::ALL.iter().position(|x| x.key() == *k).unwrap_or(99));
    let items: Vec<UserFolderItem> = folders.into_iter().map(|(_, v)| v).collect();

    let total_c_bytes: u64 = items.iter().filter(|i| i.on_c_drive).map(|i| i.size_bytes).sum();
    let count_on_c = items.iter().filter(|i| i.on_c_drive).count();
    // 预留 512 MB 安全磁盘余量
    let required_bytes = total_c_bytes.saturating_add(512 * 1024 * 1024);

    // 扫描全部非 C: 固定本地 NTFS 分区，并计算每个盘是否放得下（供前端清晰展示可选盘与空间不足盘）
    let mut drives: Vec<DriveFitOption> = Disks::new_with_refreshed_list()
        .iter()
        .filter(|d| {
            let mp = d.mount_point().to_string_lossy();
            !mp.to_ascii_uppercase().starts_with("C:")
                && !d.is_removable()
                && d.file_system().to_string_lossy().eq_ignore_ascii_case("NTFS")
        })
        .map(|d| {
            let avail = d.available_space();
            let mp = d.mount_point().to_string_lossy().into_owned();
            let target_root = PathBuf::from(&mp).join("资料备份").to_string_lossy().into_owned();
            DriveFitOption {
                mount_point: mp,
                target_root,
                available_bytes: avail,
                total_bytes: d.total_space(),
                can_fit: avail >= required_bytes,
            }
        })
        .collect();
    drives.sort_by(|a, b| b.can_fit.cmp(&a.can_fit).then_with(|| b.available_bytes.cmp(&a.available_bytes)));
    drives.dedup_by(|a, b| a.mount_point.eq_ignore_ascii_case(&b.mount_point));

    // 检查当前单文件 exe 是否正放在待迁移的「桌面」或「下载」目录中运行
    let self_in_source = !exe_norm.is_empty() && items.iter().filter(|i| i.on_c_drive).any(|i| {
        let p = i.current_path.trim_end_matches(['\\', '/']).to_ascii_lowercase();
        exe_norm.starts_with(&format!("{p}\\"))
    });

    let onedrive_folders: Vec<String> = items
        .iter()
        .filter(|i| i.on_c_drive && (i.onedrive_managed || i.has_cloud_stubs))
        .map(|i| i.name.clone())
        .collect();

    UserFoldersOverview {
        any_on_c: count_on_c > 0,
        count_on_c,
        total_c_bytes,
        required_bytes,
        self_in_source,
        onedrive_folders,
        active_apps,
        drives,
        folders: items,
    }
}

/// 遇到目标文件夹已存在同名旧文件时自动改名保留，绝不静默覆盖用户历史备份
fn safe_dest_file_path(dst_dir: &Path, rel: &Path, src_len: u64) -> Option<PathBuf> {
    let candidate = dst_dir.join(rel);
    if let Ok(existing) = fs::metadata(&candidate) {
        if existing.len() == src_len {
            return None; // 已存在完全相同大小的同名文件，跳过重复覆盖但计入成功
        }
        let stem = candidate.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into());
        let ext = candidate.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
        return Some(candidate.with_file_name(format!("{stem}_原C盘迁入{ext}")));
    }
    Some(candidate)
}

/// 将所有仍在 C 盘的系统资料夹一次性打包整体迁移至 `<所选盘符>:\资料备份\{文档,桌面,下载,图片,收藏夹}`
pub fn relocate_all_user_folders(target_drive: &str) -> Result<UserFoldersRelocateResult, String> {
    let start = Instant::now();
    let status = inspect_user_folders();

    if !status.any_on_c {
        return Err("五大个人资料文件夹均已在非 C 盘位置，无需重复迁移。".into());
    }
    if status.self_in_source {
        return Err("当前运行的 OfficeClean 程序正位于待迁移的桌面或下载目录内，会被系统锁定！请先将本程序移到其他位置（或安装安装包版）再执行迁移。".into());
    }
    if !status.onedrive_folders.is_empty() {
        return Err(format!(
            "检测到「{}」正被 OneDrive 云同步备份接管（或含云端脱机占位文件）！请先在右下角 OneDrive「设置 -> 同步和备份 -> 管理备份」关闭备份后再执行迁移，防止云端冲突丢稿。",
            status.onedrive_folders.join("、")
        ));
    }
    if !status.active_apps.is_empty() {
        return Err(format!(
            "迁移前请先保存并关闭以下正在运行的软件（防止文件占用损坏或微信聊天记录异常）：{}",
            status.active_apps.join("、")
        ));
    }

    let chosen = status
        .drives
        .iter()
        .find(|d| d.mount_point.eq_ignore_ascii_case(target_drive.trim()))
        .ok_or_else(|| format!("未找到目标盘符 {target_drive}（需为本地固定 NTFS 分区）"))?;

    if !chosen.can_fit {
        return Err(format!(
            "所选磁盘 {} 剩余空间不足（需至少预留安全容量后可用，当前可用仅 {} B）",
            chosen.mount_point, chosen.available_bytes
        ));
    }

    let backup_root = PathBuf::from(&chosen.mount_point).join("资料备份");
    fs::create_dir_all(&backup_root).map_err(|e| format!("无法在目标盘创建「资料备份」总目录: {e}"))?;

    let mut total_freed = 0u64;
    let mut total_files = 0usize;
    let mut migrated_names = Vec::new();
    let mut details = Vec::new();

    for kind in KnownKind::ALL {
        let src_path = resolve_folder_current_path(kind);
        let src_str = src_path.to_string_lossy().into_owned();
        if let Some(jt) = read_junction_real_target(&src_path) {
            if !is_path_on_c(&jt) {
                // 软链接已指向非 C 盘，仅确保系统 Shell KnownFolder 同步指向新目录即可
                let _ = set_known_folder_path(kind, Path::new(&jt));
                continue;
            }
        } else if !is_path_on_c(&src_str) {
            continue;
        }

        let dst_dir = backup_root.join(kind.cn_name());
        let dst_existed_before = dst_dir.exists();
        fs::create_dir_all(&dst_dir).map_err(|e| format!("创建 {} 失败: {e}", dst_dir.display()))?;

        if !src_path.exists() {
            // 原 C 盘目录尚不存在（如全新系统未建收藏夹），直接重定向系统位置即可
            set_known_folder_path(kind, &dst_dir)?;
            migrated_names.push(kind.cn_name().to_string());
            continue;
        }

        // 1. 单遍扫描清单并自动跳过系统内置 My Music/Pictures/Videos 兼容空联接
        let (mut rel_dirs, mut files, mut folder_bytes) = (Vec::new(), Vec::new(), 0u64);
        let walker = WalkDir::new(&src_path).follow_links(false).into_iter()
            .filter_entry(|e| !is_win_legacy_doc_junction(e));
        for res in walker {
            let e = res.map_err(|err| format!("读取「{}」失败（请确认已关闭占用程序）: {err}", kind.cn_name()))?;
            let rel = e.path().strip_prefix(&src_path).map_err(|err| err.to_string())?;
            if rel.as_os_str().is_empty() { continue; }
            let meta = e.metadata().map_err(|err| format!("读取文件属性失败 {}: {err}", e.path().display()))?;
            if e.file_type().is_symlink() || is_reparse_or_dehydrated(&meta) {
                return Err(format!("「{}」内含嵌套软链接或云脱机占位文件，已中止以保护数据安全。", kind.cn_name()));
            }
            if meta.is_dir() {
                rel_dirs.push(rel.to_path_buf());
            } else if meta.is_file() {
                folder_bytes = folder_bytes.saturating_add(meta.len());
                files.push((e.path().to_path_buf(), rel.to_path_buf(), meta.len()));
            }
        }

        for d in &rel_dirs {
            fs::create_dir_all(dst_dir.join(d))
                .map_err(|e| format!("创建子目录失败 {}: {e}", dst_dir.join(d).display()))?;
        }

        // 2. 8 核并行拷贝 + 同名冲突防覆盖保护 + 100% 数量与字节校验
        let failed = AtomicBool::new(false);
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        let (copied_cnt, copied_bytes) = par_fold(&files, || (0usize, 0u64), |acc, (src_f, rel_f, expected)| {
            if failed.load(Ordering::Relaxed) { return; }
            match safe_dest_file_path(&dst_dir, rel_f, *expected) {
                None => { acc.0 += 1; acc.1 = acc.1.saturating_add(*expected); }
                Some(target_f) => match fs::copy(src_f, &target_f) {
                    Ok(n) if n == *expected => { acc.0 += 1; acc.1 = acc.1.saturating_add(n); }
                    res => {
                        failed.store(true, Ordering::Relaxed);
                        if let Ok(mut g) = first_err.lock() {
                            g.get_or_insert_with(|| format!("「{}」中文件被占用或校验异常 {}: {:?}", kind.cn_name(), src_f.display(), res.err()));
                        }
                    }
                },
            }
        }, |a, b| (a.0 + b.0, a.1.saturating_add(b.1)));

        if failed.load(Ordering::Relaxed) || copied_cnt != files.len() || copied_bytes != folder_bytes {
            if !dst_existed_before { let _ = remove_dir_fast(&dst_dir); }
            return Err(format!(
                "{}（C盘原「{}」文件夹完好无损，请关闭占用程序后重试）",
                first_err.into_inner().ok().flatten().unwrap_or_else(|| "拷贝字节数不一致".into()),
                kind.cn_name()
            ));
        }

        // 3. 同卷原子重命名探测句柄锁（若有任何句柄未释放，NTFS 内核在此直接拒绝，绝不误删半个目录）
        let bak = bak_of(&src_path);
        if bak.exists() { let _ = remove_dir_fast(&bak); }
        if let Err(e) = fs::rename(&src_path, &bak) {
            if !dst_existed_before { let _ = remove_dir_fast(&dst_dir); }
            return Err(format!(
                "「{}」内仍有文件正被资源管理器或后台程序占用无法切换位置（{e}），请关闭所有打开的文件夹窗口后重试；原数据毫发无损。",
                kind.cn_name()
            ));
        }

        // 4. 双保险第一重：在原 C 盘路径建立免提权透明 NTFS 目录联接（保障微信 WeChat Files 与 CAD 历史路径 100% 不断链）
        #[cfg(target_os = "windows")]
        let j_res = junction::create(&dst_dir, &src_path);
        #[cfg(not(target_os = "windows"))]
        let j_res: std::io::Result<()> = Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "Windows only"));

        if let Err(e) = j_res {
            let _ = fs::remove_dir(&src_path);
            let _ = fs::rename(&bak, &src_path);
            if !dst_existed_before { let _ = remove_dir_fast(&dst_dir); }
            return Err(format!("为「{}」建立透明目录映射失败，已自动无损回滚原目录: {e}", kind.cn_name()));
        }

        // 5. 双保险第二重：调用 Windows Shell 官方 SHSetKnownFolderPath 将系统默认位置正式指向 `<盘符>:\资料备份\<中文名>`
        if let Err(e) = set_known_folder_path(kind, &dst_dir) {
            #[cfg(target_os = "windows")]
            let _ = junction::delete(&src_path);
            let _ = fs::remove_dir(&src_path);
            let _ = fs::rename(&bak, &src_path);
            return Err(format!("更新「{}」系统位置注册表失败，已自动回滚原目录: {e}", kind.cn_name()));
        }

        // 6. 并行极速清空 C 盘旧备份副本，真正腾出物理空间
        let _ = remove_dir_fast(&bak);

        total_freed = total_freed.saturating_add(copied_bytes);
        total_files += copied_cnt;
        migrated_names.push(kind.cn_name().to_string());
        details.push(RuleCleanDetail {
            rule_id: format!("profile_{}", kind.key()),
            rule_name: format!("系统「{}」迁至 {}", kind.cn_name(), dst_dir.display()),
            freed_bytes: copied_bytes,
            deleted_count: copied_cnt,
            skipped_count: 0,
        });
    }

    // 通知 Windows 资源管理器立即刷新桌面与左侧导航栏路径（无需强杀 explorer.exe 闪屏）
    notify_shell_refresh();

    let duration_ms = start.elapsed().as_millis() as u64;
    let target_backup_root = backup_root.to_string_lossy().into_owned();
    if !details.is_empty() {
        let _ = append_history(CleanReport {
            finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            duration_ms,
            trigger_mode: "profile_relocate".into(),
            freed_bytes: total_freed,
            deleted_count: total_files,
            skipped_count: 0,
            skipped_running_rules: vec![],
            use_recycle_bin: false,
            details,
        });
    }

    Ok(UserFoldersRelocateResult {
        target_backup_root,
        migrated_folders: migrated_names,
        freed_c_bytes: total_freed,
        moved_files: total_files,
        duration_ms,
        overview: inspect_user_folders(),
    })
}
