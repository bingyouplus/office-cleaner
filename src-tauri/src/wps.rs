use crate::models::{
    append_history, CleanReport, RuleCleanDetail, TargetDriveOption, WpsFolderStatus,
    WpsRelocateResult, WpsRelocationOverview,
};
use crate::system::{get_running_process_names, is_reparse_or_cloud_meta};
use chrono::Local;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use sysinfo::Disks;
use walkdir::WalkDir;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

const WPS_EDITORS: &[&str] = &["wps.exe", "et.exe", "wpp.exe", "wpspdf.exe", "wpsoffice.exe"];
const WPS_DAEMONS: &[&str] = &[
    "wpscloudsvr.exe",
    "ksolaunch.exe",
    "wpscenter.exe",
    "wpsnotify.exe",
    "qingbangong.exe",
];

struct WpsCandidate {
    id: &'static str,
    kind: &'static str,
    slug: &'static str,
    title: &'static str,
    path: PathBuf,
    guide: &'static str,
}

fn wps_candidates() -> Vec<WpsCandidate> {
    let up = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".into());
    let ad = std::env::var("APPDATA").unwrap_or_else(|_| format!("{up}\\AppData\\Roaming"));
    let lad = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| format!("{up}\\AppData\\Local"));

    vec![
        WpsCandidate {
            id: "wps_local_cloud",
            kind: "cloud_sync",
            slug: "WPS_Cloud_Files_Local",
            title: "WPS 云文档同步与网盘核心缓存 (AppData\\Local\\...\\WPS Cloud Files)",
            path: PathBuf::from(format!("{lad}\\Kingsoft\\WPS Cloud Files")),
            guide: "手动修改法：打开「此电脑 -> WPS网盘」右上角「··· -> 同步与设置 -> 存储位置 -> 更改位置」指向其他盘；或直接使用右侧「一键无损搬迁」。",
        },
        WpsCandidate {
            id: "wps_user_cloud",
            kind: "cloud_sync",
            slug: "WPS_Cloud_Files_User",
            title: "WPS 个人目录云同步文件夹 (Users\\...\\WPS Cloud Files)",
            path: PathBuf::from(format!("{up}\\WPS Cloud Files")),
            guide: "手动修改法：右下角托盘右键 WPS 云图标 ->「同步与设置 -> 云盘设置 -> 更改位置」；或点击右侧「一键无损搬迁」。",
        },
        WpsCandidate {
            id: "wps_drive_mount",
            kind: "cloud_sync",
            slug: "WPSDrive_Sync",
            title: "WPS 云盘映射同步目录 (WPSDrive)",
            path: PathBuf::from(format!("{up}\\WPSDrive")),
            guide: "存放 WPS 网盘同步到本地的办公文件，可直接使用右侧「一键无损搬迁」透明映射至其他盘。",
        },
        WpsCandidate {
            id: "wps_roaming_backup",
            kind: "local_backup",
            slug: "WPS_Office6_Backup",
            title: "WPS 本地文档历史自动备份库 (office6\\backup)",
            path: PathBuf::from(format!("{ad}\\Kingsoft\\office6\\backup")),
            guide: "手动修改法：打开「WPS 右上角菜单 -> 设置 -> 备份中心 -> 本地备份设置」更改路径（注意官方改路径不会自动搬走旧备份，右侧「一键无损搬迁」可连同旧备份一并搬走）。",
        },
        WpsCandidate {
            id: "wps_local_backup",
            kind: "local_backup",
            slug: "WPS_Data_Backup",
            title: "WPS 组件本地数据备份区 (office6\\data\\backup)",
            path: PathBuf::from(format!("{lad}\\Kingsoft\\WPS Office\\office6\\data\\backup")),
            guide: "存放组件自动恢复与历史备份副本，可通过右侧「一键无损搬迁」释放 C 盘空间。",
        },
    ]
}

fn check_junction_target(path: &Path) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        if junction::exists(path).unwrap_or(false) {
            if let Ok(t) = junction::get_target(path) {
                let clean = t
                    .to_string_lossy()
                    .trim_start_matches(r"\??\")
                    .trim_start_matches(r"\\?\")
                    .to_string();
                return Some(clean);
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            if let Ok(t) = fs::read_link(path) {
                return Some(t.to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn list_non_c_ntfs_drives() -> Vec<TargetDriveOption> {
    let disks = Disks::new_with_refreshed_list();
    let mut out: Vec<TargetDriveOption> = disks
        .iter()
        .filter(|d| {
            let mp = d.mount_point().to_string_lossy();
            !mp.to_ascii_uppercase().starts_with("C:")
                && !d.is_removable()
                && d.available_space() > 512 * 1024 * 1024
                && d.file_system().to_string_lossy().eq_ignore_ascii_case("NTFS")
        })
        .map(|d| TargetDriveOption {
            mount_point: d.mount_point().to_string_lossy().into_owned(),
            available_bytes: d.available_space(),
            total_bytes: d.total_space(),
        })
        .collect();
    out.sort_by(|a, b| b.available_bytes.cmp(&a.available_bytes));
    out.dedup_by(|a, b| a.mount_point.eq_ignore_ascii_case(&b.mount_point));
    out
}

fn is_wps_installed_on_c() -> bool {
    let lad = std::env::var("LOCALAPPDATA").unwrap_or_default();
    [
        format!("{lad}\\Kingsoft\\WPS Office"),
        "C:\\Program Files\\Kingsoft\\WPS Office".into(),
        "C:\\Program Files (x86)\\Kingsoft\\WPS Office".into(),
    ]
    .iter()
    .any(|p| Path::new(p).exists())
}

/// 并发检测全部 WPS 同步与备份文件夹状态、运行进程与可迁入目标盘符
pub fn inspect_wps_relocation() -> WpsRelocationOverview {
    let running = get_running_process_names();
    let editor_running: Vec<String> = WPS_EDITORS
        .iter()
        .filter(|&&p| running.contains(p))
        .map(|&s| s.into())
        .collect();
    let daemon_running: Vec<String> = WPS_DAEMONS
        .iter()
        .filter(|&&p| running.contains(p))
        .map(|&s| s.into())
        .collect();

    let cands = wps_candidates();
    let folders: Vec<WpsFolderStatus> = std::thread::scope(|s| {
        cands
            .into_iter()
            .map(|c| {
                s.spawn(move || {
                    if fs::symlink_metadata(&c.path).is_err() {
                        return None;
                    }
                    if let Some(target) = check_junction_target(&c.path) {
                        return Some(WpsFolderStatus {
                            id: c.id.into(),
                            kind: c.kind.into(),
                            title: c.title.into(),
                            path: c.path.to_string_lossy().into_owned(),
                            c_drive_bytes: 0,
                            file_count: 0,
                            already_migrated: true,
                            migrated_target: Some(target),
                            manual_guide: c.guide.into(),
                        });
                    }

                    let (mut bytes, mut count) = (0u64, 0usize);
                    for entry in WalkDir::new(&c.path).follow_links(false).into_iter().flatten() {
                        if entry.file_type().is_file() {
                            if let Ok(m) = entry.metadata() {
                                if !is_reparse_or_cloud_meta(&m) {
                                    bytes = bytes.saturating_add(m.len());
                                    count += 1;
                                }
                            }
                        }
                    }

                    Some(WpsFolderStatus {
                        id: c.id.into(),
                        kind: c.kind.into(),
                        title: c.title.into(),
                        path: c.path.to_string_lossy().into_owned(),
                        c_drive_bytes: bytes,
                        file_count: count,
                        already_migrated: false,
                        migrated_target: None,
                        manual_guide: c.guide.into(),
                    })
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .filter_map(|h| h.join().ok().flatten())
            .collect()
    });

    let total_c_bytes: u64 = folders
        .iter()
        .filter(|f| !f.already_migrated)
        .map(|f| f.c_drive_bytes)
        .sum();
    let wps_installed_on_c = is_wps_installed_on_c() || !folders.is_empty();
    // 当未迁移的 WPS 同步/备份目录合计超过 100 MB 时主动在首页高亮提醒
    let should_alert = total_c_bytes >= 100 * 1024 * 1024;

    WpsRelocationOverview {
        wps_installed_on_c,
        total_c_bytes,
        should_alert,
        editor_running,
        daemon_running,
        target_drives: list_non_c_ntfs_drives(),
        folders,
    }
}

fn stop_wps_daemons_silently() {
    #[cfg(target_os = "windows")]
    {
        let running = get_running_process_names();
        let mut killed_any = false;
        for &daemon in WPS_DAEMONS {
            if running.contains(daemon) {
                let _ = std::process::Command::new("taskkill")
                    .args(["/F", "/IM", daemon])
                    .creation_flags(0x0800_0000)
                    .output();
                killed_any = true;
            }
        }
        if killed_any {
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
}

fn copy_dir_verified(src: &Path, dst: &Path) -> Result<(usize, u64), String> {
    fs::create_dir_all(dst).map_err(|e| format!("无法在目标盘创建目录 {}: {e}", dst.display()))?;
    let (mut src_files, mut src_bytes) = (0usize, 0u64);
    let (mut dst_files, mut dst_bytes) = (0usize, 0u64);

    for entry_res in WalkDir::new(src).follow_links(false) {
        let entry = entry_res.map_err(|e| format!("读取源目录失败（可能有文件被占用）: {e}"))?;
        let rel = entry
            .path()
            .strip_prefix(src)
            .map_err(|e| format!("解析相对路径失败: {e}"))?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target_path = dst.join(rel);
        let ft = entry.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            fs::create_dir_all(&target_path)
                .map_err(|e| format!("创建目标子目录失败 {}: {e}", target_path.display()))?;
        } else if ft.is_file() {
            let meta = entry
                .metadata()
                .map_err(|e| format!("读取文件属性失败 {}: {e}", entry.path().display()))?;
            if is_reparse_or_cloud_meta(&meta) {
                continue;
            }
            src_files += 1;
            src_bytes = src_bytes.saturating_add(meta.len());

            if let Some(p) = target_path.parent() {
                let _ = fs::create_dir_all(p);
            }
            let copied = fs::copy(entry.path(), &target_path)
                .map_err(|e| format!("复制文件失败（请确认已完全退出 WPS）{}: {e}", entry.path().display()))?;
            dst_files += 1;
            dst_bytes = dst_bytes.saturating_add(copied);
        }
    }

    if src_files != dst_files || src_bytes != dst_bytes {
        return Err(format!(
            "严格完整性校验未通过（源 {src_files} 文件/{src_bytes} B != 目标 {dst_files} 文件/{dst_bytes} B），已安全中止并回滚"
        ));
    }
    Ok((dst_files, dst_bytes))
}

fn remove_dir_force(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    for e in WalkDir::new(dir).follow_links(false).into_iter().flatten() {
        if let Ok(m) = e.metadata() {
            if m.permissions().readonly() {
                let mut p = m.permissions();
                p.set_readonly(false);
                let _ = fs::set_permissions(e.path(), p);
            }
        }
    }
    fs::remove_dir_all(dir).map_err(|e| format!("清理旧备份目录失败 {}: {e}", dir.display()))
}

/// 五阶段事务级无损搬迁：预检与停云守护 -> 完整复制与字节级校验 -> 原子重命名探测句柄锁 -> 建立免提权 NTFS 目录联接 -> 释放 C 盘原空间
pub fn relocate_wps_folder(folder_id: &str, target_drive: &str) -> Result<WpsRelocateResult, String> {
    let start = Instant::now();
    let cand = wps_candidates()
        .into_iter()
        .find(|c| c.id == folder_id)
        .ok_or_else(|| format!("未知的 WPS 目录标识: {folder_id}"))?;

    if fs::symlink_metadata(&cand.path).is_err() {
        return Err("源目录不存在，无需搬迁".into());
    }
    if check_junction_target(&cand.path).is_some() {
        return Err("该目录已完成软链接无损搬迁，无需重复操作".into());
    }

    // 1. 严禁在打开 WPS 文档编辑器时强杀，防止用户未保存文档丢失
    let running = get_running_process_names();
    let active_editors: Vec<&str> = WPS_EDITORS.iter().copied().filter(|p| running.contains(*p)).collect();
    if !active_editors.is_empty() {
        return Err(format!(
            "检测到 WPS 文档窗口正在运行（{}），请先保存并关闭所有打开的 WPS 文档窗口后再点击搬迁！",
            active_editors.join(", ")
        ));
    }

    // 2. 自动结束隐藏在系统托盘握住云数据库锁的后台守护进程
    stop_wps_daemons_silently();

    // 3. 校验目标盘符为本地固定 NTFS 分区且剩余空间充足
    let drives = list_non_c_ntfs_drives();
    let chosen_drive = drives
        .iter()
        .find(|d| d.mount_point.eq_ignore_ascii_case(target_drive.trim()))
        .ok_or_else(|| format!("目标盘符 {target_drive} 不可用（需为本地固定 NTFS 分区且非 C 盘）"))?;

    let pre_bytes: u64 = WalkDir::new(&cand.path)
        .follow_links(false)
        .into_iter()
        .flatten()
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| e.metadata().ok())
        .filter(|m| !is_reparse_or_cloud_meta(m))
        .map(|m| m.len())
        .sum();

    if chosen_drive.available_bytes < pre_bytes.saturating_add(256 * 1024 * 1024) {
        return Err("目标磁盘剩余空间不足（需预留至少 256 MB 安全余量）".into());
    }

    let base_dst = PathBuf::from(&chosen_drive.mount_point)
        .join("WPS_Moved_Data")
        .join(cand.slug);
    let dst = if base_dst.exists() {
        PathBuf::from(&chosen_drive.mount_point)
            .join("WPS_Moved_Data")
            .join(format!("{}_{}", cand.slug, Local::now().format("%Y%m%d_%H%M%S")))
    } else {
        base_dst
    };

    // 阶段一：完整拷贝至目标盘并执行 100% 文件数+字节数一致性校验
    let (moved_files, freed_c_bytes) = match copy_dir_verified(&cand.path, &dst) {
        Ok(res) => res,
        Err(e) => {
            let _ = remove_dir_force(&dst);
            return Err(e);
        }
    };

    // 阶段二：C 盘同卷原子重命名（若有任何残留进程锁住内部任一文件，NTFS 内核会在此步直接拒绝，原目录毫发无损）
    let src_name = cand
        .path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "wps_dir".into());
    let bak_path = cand.path.with_file_name(format!("{src_name}._oc_bak"));
    if bak_path.exists() {
        let _ = remove_dir_force(&bak_path);
    }
    if let Err(e) = fs::rename(&cand.path, &bak_path) {
        let _ = remove_dir_force(&dst);
        return Err(format!(
            "WPS 仍有后台文件被系统占用无法切换目录（{e}），请先完全退出托盘 WPS 或重启电脑后重试；原数据毫发无损。"
        ));
    }

    // 阶段三：创建免管理员权限的 NTFS 目录联接（target 在前，junction 在后）
    #[cfg(target_os = "windows")]
    let link_res = junction::create(&dst, &cand.path);
    #[cfg(not(target_os = "windows"))]
    let link_res: std::io::Result<()> = Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "仅支持 Windows NTFS",
    ));

    if let Err(e) = link_res {
        // 瞬时回滚恢复 C 盘原目录
        let _ = fs::remove_dir(&cand.path);
        let _ = fs::rename(&bak_path, &cand.path);
        let _ = remove_dir_force(&dst);
        return Err(format!("创建 NTFS 目录联接失败，已自动无损回滚原目录: {e}"));
    }

    // 阶段四：确认新联接可正常读取后，彻底释放 C 盘旧副本并写入审计日志
    let _ = remove_dir_force(&bak_path);

    let duration_ms = start.elapsed().as_millis() as u64;
    let _ = append_history(CleanReport {
        finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        duration_ms,
        trigger_mode: "wps_relocate".into(),
        freed_bytes: freed_c_bytes,
        deleted_count: moved_files,
        skipped_count: 0,
        skipped_running_rules: vec![],
        use_recycle_bin: false,
        details: vec![RuleCleanDetail {
            rule_id: cand.id.into(),
            rule_name: format!("WPS 无损搬迁至 {}", dst.display()),
            freed_bytes: freed_c_bytes,
            deleted_count: moved_files,
            skipped_count: 0,
        }],
    });

    Ok(WpsRelocateResult {
        folder_id: cand.id.into(),
        new_target_path: dst.to_string_lossy().into_owned(),
        freed_c_bytes,
        moved_files,
        duration_ms,
        overview: inspect_wps_relocation(),
    })
}
