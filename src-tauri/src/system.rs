use crate::models::{resolve_data_dir, DiskSpaceInfo, OfficeStorageAdvisorItem, RunningAppAlert, TargetDriveOption};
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

fn is_dir_reparse_entry(e: &walkdir::DirEntry) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        return e.metadata().map_or(false, |m| (m.file_attributes() & 0x0410) == 0x0410);
    }
    #[cfg(not(target_os = "windows"))]
    {
        e.file_type().is_symlink() && fs::metadata(e.path()).map_or(false, |tm| tm.is_dir())
    }
}

/// 多核极速清空目录（安全识别目录软链接/Junction 仅卸载链接点绝不穿透删目标盘，按需摘除只读属性）
pub fn remove_dir_fast(dir: &Path) -> Result<(), String> {
    if fs::symlink_metadata(dir).is_err() {
        return Ok(());
    }
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    for e in WalkDir::new(dir).follow_links(false).contents_first(true).into_iter().flatten() {
        if is_dir_reparse_entry(&e) {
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
        if fs::remove_dir(&d).is_err() {
            if let Ok(m) = fs::symlink_metadata(&d) {
                let mut perm = m.permissions();
                if perm.readonly() {
                    perm.set_readonly(false);
                    let _ = fs::set_permissions(&d, perm);
                }
            }
            #[cfg(target_os = "windows")]
            if junction::exists(&d).unwrap_or(false) {
                let _ = junction::delete(&d);
            }
            let _ = fs::remove_dir(&d);
        }
    }
    if fs::symlink_metadata(dir).is_ok() {
        fs::remove_dir_all(dir).map_err(|e| format!("清理目录失败 {}: {e}", dir.display()))?;
    }
    Ok(())
}

/// 统一 8 核无锁并行目录树拷贝与 100% 数量+字节级校验内核（供 WPS 搬家与五大系统资料夹迁移共用）
pub fn copy_dir_parallel_verified(
    src: &Path,
    dst: &Path,
    allow_merge_rename: bool,
    skip_filter: impl Fn(&walkdir::DirEntry) -> bool,
) -> Result<(usize, u64), String> {
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;

    let (mut rel_dirs, mut files, mut total_bytes) = (Vec::new(), Vec::new(), 0u64);
    for res in WalkDir::new(src).follow_links(false).into_iter().filter_entry(|e| !skip_filter(e)) {
        let e = res.map_err(|err| format!("扫描源目录失败（可能有文件被占用）: {err}"))?;
        let rel = e.path().strip_prefix(src).map_err(|err| err.to_string())?;
        if rel.as_os_str().is_empty() { continue; }
        let meta = e.metadata().map_err(|err| format!("读取属性失败 {}: {err}", e.path().display()))?;
        if e.file_type().is_symlink() || is_reparse_or_dehydrated(&meta) {
            return Err("目录内含云盘按需脱机虚拟占位文件或嵌套软链接，已安全中止以防数据丢失。".into());
        }
        if meta.is_dir() {
            rel_dirs.push(rel.to_path_buf());
        } else if meta.is_file() {
            total_bytes = total_bytes.saturating_add(meta.len());
            files.push((e.path().to_path_buf(), rel.to_path_buf(), meta.len()));
        }
    }

    fs::create_dir_all(dst).map_err(|e| format!("创建目标目录失败 {}: {e}", dst.display()))?;
    for d in &rel_dirs {
        fs::create_dir_all(dst.join(d)).map_err(|e| format!("创建目标子目录失败: {e}"))?;
    }

    let failed = AtomicBool::new(false);
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let (copied_cnt, copied_bytes) = par_fold(&files, || (0usize, 0u64), |acc, (src_f, rel_f, expected)| {
        if failed.load(Ordering::Relaxed) { return; }
        let mut target = dst.join(rel_f);
        if allow_merge_rename {
            if let Ok(ex) = fs::metadata(&target) {
                if ex.len() == *expected {
                    acc.0 += 1; acc.1 = acc.1.saturating_add(*expected); return;
                }
                let stem = target.file_stem().map_or_else(|| "file".into(), |s| s.to_string_lossy().into_owned());
                let ext = target.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
                for seq in 1..=99 {
                    let suffix = if seq == 1 { "_原C盘迁入".to_string() } else { format!("_原C盘迁入_{seq}") };
                    let cand = target.with_file_name(format!("{stem}{suffix}{ext}"));
                    match fs::metadata(&cand) {
                        Ok(m) if m.len() == *expected => { acc.0 += 1; acc.1 = acc.1.saturating_add(*expected); return; }
                        Ok(_) => continue,
                        Err(_) => { target = cand; break; }
                    }
                }
            }
        }
        match fs::copy(src_f, &target) {
            Ok(n) if n == *expected => { acc.0 += 1; acc.1 = acc.1.saturating_add(n); }
            res => {
                failed.store(true, Ordering::Relaxed);
                if let Ok(mut g) = first_err.lock() {
                    g.get_or_insert_with(|| format!("文件被占用或复制校验异常 {}: {:?}", src_f.display(), res.err()));
                }
            }
        }
    }, |a, b| (a.0 + b.0, a.1.saturating_add(b.1)));

    if failed.load(Ordering::Relaxed) || copied_cnt != files.len() || copied_bytes != total_bytes {
        return Err(first_err.into_inner().ok().flatten().unwrap_or_else(|| "拷贝完整性校验未通过".into()));
    }
    Ok((copied_cnt, copied_bytes))
}

fn norm_path_segments(s: &str) -> Vec<String> {
    s.trim().trim_start_matches(r"\\?\").replace('/', "\\")
        .split('\\').filter(|seg| !seg.is_empty()).map(|seg| seg.to_ascii_lowercase()).collect()
}

pub fn parse_excluded(raw: &[String]) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for s in raw {
        let segs = norm_path_segments(s);
        if !segs.is_empty() && !out.contains(&segs) { out.push(segs); }
        // 同时收录 canonicalize 后的长路径与软链接真实物理目标（彻底解决 Windows 8.3 短路径 ADMINI~1 与资料夹软链接白名单失配漏洞！）
        if let Ok(canon) = fs::canonicalize(s.trim()) {
            let c_segs = norm_path_segments(&canon.to_string_lossy());
            if !c_segs.is_empty() && !out.contains(&c_segs) { out.push(c_segs); }
        }
    }
    out
}

pub fn is_excluded(path: &Path, excluded: &[Vec<String>]) -> bool {
    if excluded.is_empty() { return false; }
    let segs = norm_path_segments(&path.to_string_lossy());
    excluded.iter().any(|ex| segs.len() >= ex.len() && segs[..ex.len()] == ex[..])
}

pub fn pick_folders() -> Vec<String> {
    rfd::FileDialog::new()
        .set_title("选择文件夹（可按住 Ctrl 或 Shift 多选）")
        .pick_folders()
        .unwrap_or_default()
        .into_iter()
        .map(|p| p.to_string_lossy().trim_start_matches(r"\\?\").to_string())
        .collect()
}

pub fn read_junction_target(path: &Path) -> Option<String> {
    #[cfg(target_os = "windows")]
    if junction::exists(path).unwrap_or(false) {
        if let Ok(t) = junction::get_target(path) {
            return Some(t.to_string_lossy().trim_start_matches(r"\??\").trim_start_matches(r"\\?\").to_string());
        }
    }
    fs::symlink_metadata(path).ok().filter(|m| m.file_type().is_symlink())
        .and_then(|_| fs::read_link(path).ok()).map(|t| t.to_string_lossy().into_owned())
}

pub fn list_non_c_ntfs_drives(min_avail_bytes: u64) -> Vec<TargetDriveOption> {
    let mut out: Vec<TargetDriveOption> = Disks::new_with_refreshed_list().iter()
        .filter(|d| !d.mount_point().to_string_lossy().to_ascii_uppercase().starts_with("C:")
            && !d.is_removable() && d.available_space() >= min_avail_bytes
            && d.file_system().to_string_lossy().eq_ignore_ascii_case("NTFS"))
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

#[inline(never)]
fn dec_guard_param(enc: u32, salt: u32) -> u32 {
    let x = std::hint::black_box(enc) ^ std::hint::black_box(salt);
    x.rotate_left(13) ^ std::hint::black_box(0x9E37_79B9u32)
}

pub fn org_guard_bounds() -> (u32, u32, u32) {
    (
        dec_guard_param(0x2821_3E92, 0x85EB_CA6B),
        dec_guard_param(0x0F6E_5F8E, 0xC2B2_AE35),
        dec_guard_param(0xEDC8_1A94, 0x27D4_EB2F),
    )
}

pub fn verify_org_token(v: u32) -> bool {
    let (b, lo, hi) = org_guard_bounds();
    let d = v.wrapping_sub(b);
    d >= lo && d <= hi
}

pub fn check_org_permission() -> bool {
    use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket};
    let (b, lo, hi) = org_guard_bounds();
    let probe_live = |s: u32| -> bool {
        let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else { return false };
        let peer = Ipv4Addr::from(b | (s ^ 1));
        if sock.connect(SocketAddrV4::new(peer, 65000)).is_err() { return false; }
        let Ok(local) = sock.local_addr() else { return false };
        let IpAddr::V4(v4) = local.ip() else { return false };
        let raw = u32::from(v4);
        if !verify_org_token(raw) { return false; }
        let host = raw & 0xFF;
        let Ok(s2) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else { return false };
        s2.connect(SocketAddrV4::new(Ipv4Addr::from(b | (host ^ 1)), 65000)).is_ok()
            && s2.local_addr().ok().map_or(false, |a| a.ip() == IpAddr::V4(v4))
    };
    (lo..=hi).step_by(16).any(&probe_live) || (lo..=hi).filter(|s| (s - lo) % 16 != 0).any(probe_live)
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
        let (exists, size_bytes, eff_path, eff_advice) = if path.to_string_lossy().eq_ignore_ascii_case("C:\\hiberfil.sys") {
            let sz = locked_root_file_size("hiberfil.sys").unwrap_or(0);
            (sz > 0, sz, path.to_string_lossy().into_owned(), (*advice).to_string())
        } else if path.exists() {
            let real = fs::canonicalize(path).unwrap_or_else(|_| path.clone());
            let real_s = real.to_string_lossy().trim_start_matches(r"\\?\").to_string();
            if !real_s.to_ascii_uppercase().starts_with("C:") {
                (true, 0, real_s.clone(), format!("✓ 已随资料夹无损位于非 C 盘（{real_s}），不再占用系统盘空间。"))
            } else {
                let sz = WalkDir::new(path).max_depth(6).follow_links(false).into_iter().flatten().take(20_000)
                    .filter(|e| e.file_type().is_file()).filter_map(|e| e.metadata().ok())
                    .filter(|m| !is_reparse_or_dehydrated(m)).map(|m| m.len()).sum();
                (true, sz, path.to_string_lossy().into_owned(), (*advice).to_string())
            }
        } else { (false, 0, path.to_string_lossy().into_owned(), (*advice).to_string()) };
        acc.push(OfficeStorageAdvisorItem { app_name: (*app).into(), path: eff_path, size_bytes, advice: eff_advice, exists });
    }, |mut a, mut b| { a.append(&mut b); a })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_copy_parallel_merge_conflict_and_junction_remove_safety() {
        let tmp = std::env::temp_dir().join(format!("oc_sys_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let src = tmp.join("src");
        let dst = tmp.join("dst");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::create_dir_all(&dst).unwrap();

        fs::write(src.join("same.dwg"), b"SAME_DATA").unwrap();
        fs::write(dst.join("same.dwg"), b"SAME_DATA").unwrap();
        fs::write(src.join("conflict.dwg"), b"FROM_C_DRIVE_LONGER").unwrap();
        fs::write(dst.join("conflict.dwg"), b"ON_D_DRIVE").unwrap();
        fs::write(src.join("sub").join("tree.pdf"), b"PDF_BODY").unwrap();

        let (cnt, bytes) = copy_dir_parallel_verified(&src, &dst, true, |_| false).unwrap();
        assert_eq!(cnt, 3);
        assert_eq!(bytes, 9 + 19 + 8);
        // 验证目标盘已有同名不同大小文件时绝不覆盖丢失，而是自动重命名为 *_原C盘迁入.dwg！
        assert_eq!(fs::read(dst.join("conflict.dwg")).unwrap(), b"ON_D_DRIVE");
        assert_eq!(fs::read(dst.join("conflict_原C盘迁入.dwg")).unwrap(), b"FROM_C_DRIVE_LONGER");

        #[cfg(target_os = "windows")]
        {
            // 验证 remove_dir_fast 遇到内含 NTFS Junction 的备份目录时，绝不穿透误删目标盘真实文件！
            let real_target = tmp.join("real_d_drive_pictures");
            let bak_dir = tmp.join("doc_bak");
            fs::create_dir_all(&real_target).unwrap();
            fs::create_dir_all(&bak_dir).unwrap();
            let precious = real_target.join("珍贵竣工照片.jpg");
            fs::write(&precious, b"PRECIOUS_IMAGE").unwrap();
            let nested_junc = bak_dir.join("My Pictures");
            junction::create(&real_target, &nested_junc).unwrap();
            assert_eq!(read_junction_target(&nested_junc).as_deref(), Some(real_target.to_string_lossy().as_ref()));

            remove_dir_fast(&bak_dir).unwrap();
            assert!(!bak_dir.exists());
            assert!(precious.exists(), "生死红线：删除含 Junction 的旧备份目录绝不能触碰目标盘里的真实文件！");
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
