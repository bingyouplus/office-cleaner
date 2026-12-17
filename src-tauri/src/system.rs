use crate::models::{resolve_data_dir, DiskSpaceInfo, OfficeStorageAdvisorItem, RunningAppAlert, TargetDriveOption};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use sysinfo::{Disks, ProcessesToUpdate, System};
use walkdir::WalkDir;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
extern "system" {
    fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
    fn QueryDosDeviceW(lp_device_name: *const u16, lp_target_path: *mut u16, ucch_max: u32) -> u32;
    fn GetDiskFreeSpaceExW(
        lp_directory_name: *const u16,
        lp_free_bytes_available_to_caller: *mut u64,
        lp_total_number_of_bytes: *mut u64,
        lp_total_number_of_free_bytes: *mut u64,
    ) -> i32;
}

#[cfg(target_os = "windows")]
#[link(name = "shell32")]
extern "system" {
    fn IsUserAnAdmin() -> i32;
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct NetResourceW {
    dw_scope: u32,
    dw_type: u32,
    dw_display_type: u32,
    dw_usage: u32,
    lp_local_name: *const u16,
    lp_remote_name: *const u16,
    lp_comment: *const u16,
    lp_provider: *const u16,
}

#[cfg(target_os = "windows")]
#[link(name = "mpr")]
extern "system" {
    fn WNetAddConnection2W(
        lp_net_resource: *const NetResourceW,
        lp_password: *const u16,
        lp_user_name: *const u16,
        dw_flags: u32,
    ) -> u32;
    fn WNetGetConnectionW(lp_local_name: *const u16, lp_remote_name: *mut u16, lpn_length: *mut u32) -> u32;
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct CredFileTime {
    dw_low_date_time: u32,
    dw_high_date_time: u32,
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct WinCredentialW {
    flags: u32,
    cred_type: u32,
    target_name: *mut u16,
    comment: *mut u16,
    last_written: CredFileTime,
    credential_blob_size: u32,
    credential_blob: *mut u8,
    persist: u32,
    attribute_count: u32,
    attributes: *mut core::ffi::c_void,
    target_alias: *mut u16,
    user_name: *mut u16,
}

#[cfg(target_os = "windows")]
#[link(name = "advapi32")]
extern "system" {
    fn CredEnumerateW(
        filter: *const u16,
        flags: u32,
        count: *mut u32,
        credentials: *mut *mut *mut WinCredentialW,
    ) -> i32;
    fn CredFree(buffer: *const core::ffi::c_void);
}

/// 统一规范化 Windows 本地与局域网 SMB/UNC 路径：
/// 彻底修复 `fs::canonicalize` / `rfd` 返回 `\\?\UNC\192.168.76.252\share` 时被误截断为无效相对路径 `UNC\192.168.76.252\share` 的核心 Bug，
/// 同时自动兼容 `smb://IP/共享`、`//IP/共享` 以及旧配置残留的 `UNC\IP\共享` 格式。
pub fn clean_win_path(raw: &str) -> String {
    let t = raw.trim().trim_matches('"');
    if t.is_empty() {
        return String::new();
    }
    let tb = t.as_bytes();
    if tb.len() > 6 && tb[..6].eq_ignore_ascii_case(b"smb://") {
        let rest = t[6..].trim_start_matches('/').replace('/', "\\");
        return format!(r"\\{rest}");
    }
    if tb.len() >= 8 && (tb[..8].eq_ignore_ascii_case(br"\\?\UNC\") || tb[..8].eq_ignore_ascii_case(br"\??\UNC\")) {
        return format!(r"\\{}", &t[8..]);
    }
    if let Some(rest) = t.strip_prefix(r"\\?\").or_else(|| t.strip_prefix(r"\??\")) {
        return rest.to_string();
    }
    if tb.len() > 4 && (tb[..4].eq_ignore_ascii_case(b"UNC\\") || tb[..4].eq_ignore_ascii_case(b"UNC/")) {
        let rest = t[4..].replace('/', "\\");
        if rest.contains('\\') && !Path::new(t).exists() {
            return format!(r"\\{rest}");
        }
    }
    #[cfg(target_os = "windows")]
    if t.starts_with("//") {
        let rest = t.trim_start_matches('/').replace('/', "\\");
        return format!(r"\\{rest}");
    }
    t.to_string()
}

pub fn extract_unc_host(path_str: &str) -> Option<String> {
    let clean = clean_win_path(path_str).replace('/', "\\");
    let rest = clean.strip_prefix(r"\\")?;
    let host = rest.split('\\').find(|s| !s.is_empty())?;
    (host != "." && host != "?").then(|| host.to_string())
}

pub fn extract_unc_share_root(path_str: &str) -> Option<String> {
    let clean = clean_win_path(path_str).replace('/', "\\");
    let rest = clean.strip_prefix(r"\\")?;
    let mut it = rest.split('\\').filter(|s| !s.is_empty());
    let server = it.next()?;
    let share = it.next()?;
    if server == "." || server == "?" {
        return None;
    }
    Some(format!(r"\\{server}\{share}"))
}

pub fn is_bare_unc_server_only(path_str: &str) -> bool {
    let clean = clean_win_path(path_str).replace('/', "\\");
    if let Some(rest) = clean.strip_prefix(r"\\") {
        let segs: Vec<&str> = rest.split('\\').filter(|s| !s.is_empty()).collect();
        return segs.len() == 1 && segs[0] != "." && segs[0] != "?";
    }
    false
}

pub fn cred_target_matches_host(target_raw: &str, host: &str) -> bool {
    let t = target_raw.trim().to_ascii_lowercase();
    let h = host.trim().to_ascii_lowercase();
    if t.is_empty() || h.is_empty() {
        return false;
    }
    let stripped = t
        .rsplit_once("target=")
        .map(|(_, rhs)| rhs)
        .unwrap_or(t.as_str())
        .trim_start_matches('\\');
    stripped == h || stripped.starts_with(&format!("{h}\\")) || stripped.starts_with(&format!("{h}/"))
}

#[cfg(target_os = "windows")]
unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 4096 && *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

/// 从 Windows 凭据管理器 (`CredEnumerateW`) 查询目标 NAS 主机（如 `192.168.76.252`）已保存的凭据用户名（绝不落盘或外泄密码）
#[cfg(target_os = "windows")]
fn find_windows_cred_for_host(host: &str) -> Option<(String, Option<Vec<u16>>)> {
    unsafe {
        let mut count: u32 = 0;
        let mut arr_ptr: *mut *mut WinCredentialW = std::ptr::null_mut();
        if CredEnumerateW(std::ptr::null(), 0, &mut count, &mut arr_ptr) == 0 || arr_ptr.is_null() {
            return None;
        }
        let mut matched: Option<(u8, String, Option<Vec<u16>>)> = None;
        for i in 0..(count as usize) {
            let c_ptr = *arr_ptr.add(i);
            if c_ptr.is_null() {
                continue;
            }
            let cred = &*c_ptr;
            let target = pwstr_to_string(cred.target_name);
            if !cred_target_matches_host(&target, host) {
                continue;
            }
            let user = pwstr_to_string(cred.user_name);
            if user.trim().is_empty() {
                continue;
            }
            // DOMAIN_PASSWORD (2) 优先级最高，其次 GENERIC (1)
            let prio = if cred.cred_type == 2 { 0u8 } else { 1u8 };
            let blob_w = if cred.credential_blob_size >= 2
                && cred.credential_blob_size <= 1024
                && cred.credential_blob_size % 2 == 0
                && !cred.credential_blob.is_null()
            {
                let u16_len = (cred.credential_blob_size / 2) as usize;
                let bytes = std::slice::from_raw_parts(cred.credential_blob, cred.credential_blob_size as usize);
                let mut v = Vec::with_capacity(u16_len + 1);
                for ch in bytes.chunks_exact(2) {
                    let u = u16::from_le_bytes([ch[0], ch[1]]);
                    if u != 0 {
                        v.push(u);
                    }
                }
                v.push(0);
                Some(v)
            } else {
                None
            };
            if matched.as_ref().map_or(true, |(best_p, _, _)| prio < *best_p) {
                matched = Some((prio, user, blob_w));
            }
        }
        CredFree(arr_ptr as *const core::ffi::c_void);
        matched.map(|(_, u, b)| (u, b))
    }
}

pub fn lookup_windows_stored_cred_user(host: &str) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        return find_windows_cred_for_host(host).map(|(mut u, mut b)| {
            if let Some(ref mut v) = b {
                v.fill(0);
            }
            // 若形如 "192.168.76.252\zhangsan"，提取干净易读的用户名同时保留域前缀兼容展示
            if let Some((prefix, short)) = u.split_once('\\') {
                if prefix.eq_ignore_ascii_case(host) && !short.trim().is_empty() {
                    u = short.trim().to_string();
                }
            }
            u
        });
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = host;
        None
    }
}

pub fn humanize_win_err_code(code: i32, raw_fallback: &str) -> String {
    match code {
        5 => "拒绝访问（错误码 5：当前 Windows 凭据中的 NAS 账号无该目录访问或删除权限）".into(),
        19 => "目标目录处于只读保护状态（错误码 19：当前 NAS 账号对该目录仅只读权限）".into(),
        32 | 33 => "文件或文件夹正被其他程序或同事打开占用（错误码 32）".into(),
        39 | 112 => "目标磁盘或当前 NAS 账号空间配额已满（错误码 112）".into(),
        53 => "找不到局域网 NAS 路径（错误码 53：请检查 NAS 192.168.76.252 等服务器是否在线及网络连通性）".into(),
        64 => "指定的局域网 NAS 连接已中断（错误码 64）".into(),
        67 => "找不到该 NAS 共享文件夹名称（错误码 67：请核对共享名拼写，格式如 \\\\192.168.76.252\\共享名\\文件夹）".into(),
        86 | 1326 => "Windows 凭据中的 NAS 用户名或密码校验未通过（错误码 1326：请在系统「凭据管理器 -> Windows 凭据」核对更新）".into(),
        1219 => "同一台 NAS 已用另一个账号保持连接（错误码 1219）".into(),
        1314 => "当前系统账号缺少所需特权（错误码 1314）".into(),
        1909 => "该 NAS 登录账号已被安全策略临时锁定（错误码 1909）".into(),
        2250 => "该网络映射连接已断开或不存在（错误码 2250）".into(),
        _ => {
            if raw_fallback.contains("FormatMessageW") || raw_fallback.contains("15105") || raw_fallback.is_empty() {
                format!("系统或网络文件操作失败（错误码 {code}）")
            } else {
                format!("{raw_fallback}（错误码 {code}）")
            }
        }
    }
}

/// 将 Windows 原生 I/O 错误（含缺失语言包导致的 FormatMessageW 15105 乱码）转译为清晰可读的中文诊断
pub fn humanize_io_err(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(code) => humanize_win_err_code(code, &e.to_string()),
        None => e.to_string(),
    }
}

pub fn is_process_elevated() -> bool {
    #[cfg(target_os = "windows")]
    unsafe {
        return IsUserAnAdmin() != 0;
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

/// 提取当前登录 Windows 用户名安全目录标识，实现多用户同机独立隔离存储（免管理员权限、互不串改或锁死）
pub fn current_user_slug() -> String {
    let raw = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("USERPROFILE")
                .ok()
                .and_then(|p| Path::new(&p).file_name().map(|n| n.to_string_lossy().into_owned()))
        })
        .unwrap_or_else(|| "User".into());
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| if "<>:\"/\\|?*".contains(c) || c.is_control() { '_' } else { c })
        .collect::<String>()
        .trim_matches(['.', ' '])
        .to_string();
    if cleaned.is_empty() { "User".into() } else { cleaned }
}

/// 零残留真实写权限探针：验证当前系统账号在指定已存在目录内是否具备创建子目录权限
pub fn verify_dir_writable(existing_dir: &Path) -> std::io::Result<()> {
    static PROBE_SEQ: AtomicUsize = AtomicUsize::new(0);
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let probe = existing_dir.join(format!(".oc_wprobe_{}_{seq}", std::process::id()));
    fs::create_dir(&probe)?;
    let _ = fs::remove_dir(&probe);
    Ok(())
}

fn deepest_existing_ancestor(mut p: &Path) -> Option<&Path> {
    loop {
        if p.exists() { return Some(p); }
        p = p.parent()?;
    }
}

/// 为当前系统用户解析多账号隔离的专属迁移根目录：
/// 优先使用 `X:\<base_folder>\<当前用户名>`；若 `X:\<base_folder>` 已被本机其他用户创建且设置了排他 NTFS 权限（导致 OS Error 5），
/// 自动无感回退至盘符根级 `X:\<base_folder>_<当前用户名>`，使普通标准用户在多用户电脑上也无需管理员权限即可顺畅搬家！
pub fn resolve_user_isolated_root(mount_point: &str, base_folder: &str) -> (PathBuf, bool, Option<String>) {
    let user = current_user_slug();
    let root = PathBuf::from(mount_point);
    let primary = root.join(base_folder).join(&user);
    let fallback = root.join(format!("{base_folder}_{user}"));

    // 若用户之前已成功启用 fallback 目录，优先沿用保持一致
    if fallback.exists() && !primary.exists() && verify_dir_writable(&fallback).is_ok() {
        return (fallback, true, None);
    }
    if let Some(anc) = deepest_existing_ancestor(&primary) {
        if verify_dir_writable(anc).is_ok() {
            return (primary, true, None);
        }
    }
    if let Some(anc2) = deepest_existing_ancestor(&fallback) {
        match verify_dir_writable(anc2) {
            Ok(()) => return (fallback, true, None),
            Err(e) => return (primary, false, Some(humanize_io_err(&e))),
        }
    }
    (primary, false, Some("目标盘符路径不存在或不可访问".into()))
}

/// 通用零锁多核工作窃取并行折叠器（支持按本地磁盘/局域网 NAS 自定义最大并发度，防打满 NAS 机械盘寻道）
pub fn par_fold_limit<T, S, Init, Work, Merge>(
    items: &[T],
    max_workers: usize,
    init: Init,
    work: Work,
    merge: Merge,
) -> S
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
    let cap = max_workers.max(1);
    let workers = std::thread::available_parallelism()
        .map_or(4, |n| n.get().clamp(1, 8))
        .min(cap)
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

pub fn par_fold<T, S, Init, Work, Merge>(items: &[T], init: Init, work: Work, merge: Merge) -> S
where
    T: Sync,
    S: Send,
    Init: Fn() -> S + Sync,
    Work: Fn(&mut S, &T) + Sync,
    Merge: Fn(S, S) -> S,
{
    par_fold_limit(items, 8, init, work, merge)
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
        fs::remove_dir_all(dir).map_err(|e| format!("清理目录失败 {}: {}", dir.display(), humanize_io_err(&e)))?;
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
        let e = res.map_err(|err| format!("扫描源目录失败：{}", err.io_error().map_or_else(|| err.to_string(), humanize_io_err)))?;
        let rel = e.path().strip_prefix(src).map_err(|err| err.to_string())?;
        if rel.as_os_str().is_empty() { continue; }
        let meta = e.metadata().map_err(|err| format!("读取属性失败 {}: {}", e.path().display(), err.io_error().map_or_else(|| err.to_string(), humanize_io_err)))?;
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

    fs::create_dir_all(dst).map_err(|e| format!("创建目标目录失败 {}: {}", dst.display(), humanize_io_err(&e)))?;
    for d in &rel_dirs {
        fs::create_dir_all(dst.join(d)).map_err(|e| format!("创建目标子目录失败 {}: {}", dst.join(d).display(), humanize_io_err(&e)))?;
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
            Ok(n) => {
                failed.store(true, Ordering::Relaxed);
                if let Ok(mut g) = first_err.lock() {
                    g.get_or_insert_with(|| format!("文件写入字节数不完整 {} ({n}/{expected})", src_f.display()));
                }
            }
            Err(err) => {
                failed.store(true, Ordering::Relaxed);
                if let Ok(mut g) = first_err.lock() {
                    g.get_or_insert_with(|| format!("复制文件失败 {} → {}: {}", src_f.display(), target.display(), humanize_io_err(&err)));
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
    clean_win_path(s)
        .replace('/', "\\")
        .split('\\')
        .filter(|seg| !seg.is_empty())
        .map(|seg| seg.to_ascii_lowercase())
        .collect()
}

pub fn parse_excluded(raw: &[String]) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for s in raw {
        let cleaned = clean_win_path(s);
        let segs = norm_path_segments(&cleaned);
        if !segs.is_empty() && !out.contains(&segs) { out.push(segs); }
        if let Some(unc) = resolve_mapped_drive_to_unc(&cleaned) {
            let u_segs = norm_path_segments(&unc);
            if !u_segs.is_empty() && !out.contains(&u_segs) { out.push(u_segs); }
        }
        // 同时收录 canonicalize 后的长路径与软链接真实物理目标（彻底解决 Windows 8.3 短路径 ADMINI~1 与资料夹软链接白名单失配漏洞！）
        if let Ok(canon) = fs::canonicalize(&cleaned) {
            let c_segs = norm_path_segments(&canon.to_string_lossy());
            if !c_segs.is_empty() && !out.contains(&c_segs) { out.push(c_segs); }
        }
    }
    out
}

pub fn is_excluded(path: &Path, excluded: &[Vec<String>]) -> bool {
    if excluded.is_empty() { return false; }
    let p_str = clean_win_path(&path.to_string_lossy());
    let segs = norm_path_segments(&p_str);
    if excluded.iter().any(|ex| segs.len() >= ex.len() && segs[..ex.len()] == ex[..]) {
        return true;
    }
    if let Some(unc) = resolve_mapped_drive_to_unc(&p_str) {
        let u_segs = norm_path_segments(&unc);
        if excluded.iter().any(|ex| u_segs.len() >= ex.len() && u_segs[..ex.len()] == ex[..]) {
            return true;
        }
    }
    false
}

pub fn pick_folders() -> Vec<String> {
    rfd::FileDialog::new()
        .set_title("选择文件夹（支持本机磁盘与局域网 NAS 共享目录，可按住 Ctrl/Shift 多选）")
        .pick_folders()
        .unwrap_or_default()
        .into_iter()
        .map(|p| clean_win_path(&p.to_string_lossy()))
        .collect()
}

pub fn pick_single_file() -> Option<String> {
    rfd::FileDialog::new()
        .set_title("选择文件")
        .pick_file()
        .map(|p| clean_win_path(&p.to_string_lossy()))
}

pub fn read_junction_target(path: &Path) -> Option<String> {
    #[cfg(target_os = "windows")]
    if junction::exists(path).unwrap_or(false) {
        if let Ok(t) = junction::get_target(path) {
            return Some(clean_win_path(&t.to_string_lossy()));
        }
    }
    fs::symlink_metadata(path).ok().filter(|m| m.file_type().is_symlink())
        .and_then(|_| fs::read_link(path).ok()).map(|t| clean_win_path(&t.to_string_lossy()))
}

/// 解析网络映射盘符（如 `Z:\设计部\图纸`）对应的真实 SMB UNC 路径（如 `\\192.168.76.252\share\设计部\图纸`），
/// 同时支持普通桌面会话 `WNetGetConnectionW` 与管理员提权会话下的 `HKCU\Network\<盘符>\RemotePath` 注册表回退穿透！
pub fn resolve_mapped_drive_to_unc(path_str: &str) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        let clean = clean_win_path(path_str).replace('/', "\\");
        let bytes = clean.as_bytes();
        if bytes.len() < 2 || bytes[1] != b':' || !bytes[0].is_ascii_alphabetic() {
            return None;
        }
        let letter = (bytes[0] as char).to_ascii_uppercase();
        let rest = clean[2..].trim_start_matches('\\');
        let local_w: [u16; 3] = [letter as u16, b':' as u16, 0];
        let mut remote_base: Option<String> = None;
        unsafe {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            if WNetGetConnectionW(local_w.as_ptr(), buf.as_mut_ptr(), &mut len) == 0 {
                let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                let s = String::from_utf16_lossy(&buf[..end]).trim().trim_end_matches('\\').to_string();
                if s.starts_with(r"\\") {
                    remote_base = Some(s);
                }
            }
        }
        if remote_base.is_none() {
            use crate::optimizer::{win_reg, HiveKind, SavedRegVal};
            let subkey = format!(r"Network\{letter}");
            if let SavedRegVal::Sz(s) = win_reg::query_value(HiveKind::Hkcu, &subkey, "RemotePath") {
                let trimmed = s.trim().trim_end_matches('\\');
                if trimmed.starts_with(r"\\") {
                    remote_base = Some(trimmed.to_string());
                }
            }
        }
        return remote_base.map(|base| {
            if rest.is_empty() { base } else { format!(r"{base}\{rest}") }
        });
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = path_str;
        None
    }
}

pub fn is_network_path(path: &Path) -> bool {
    let clean = clean_win_path(&path.to_string_lossy());
    if clean.starts_with(r"\\") || clean.starts_with("//") {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        let bytes = clean.as_bytes();
        if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
            let root_w: [u16; 4] = [bytes[0].to_ascii_uppercase() as u16, b':' as u16, b'\\' as u16, 0];
            // DRIVE_REMOTE == 4
            if unsafe { GetDriveTypeW(root_w.as_ptr()) } == 4 {
                return true;
            }
            if resolve_mapped_drive_to_unc(&clean).is_some() {
                return true;
            }
        }
    }
    false
}

/// 枚举当前用户已挂载的局域网映射网络驱动器（供查重页面快捷一键添加）
pub fn list_mounted_network_drives() -> Vec<(String, String)> {
    let mut out = Vec::new();
    #[cfg(target_os = "windows")]
    {
        for b in b'D'..=b'Z' {
            let drive = format!("{}:\\", b as char);
            let root_w: [u16; 4] = [b as u16, b':' as u16, b'\\' as u16, 0];
            let dtype = unsafe { GetDriveTypeW(root_w.as_ptr()) };
            if dtype == 4 {
                let unc = resolve_mapped_drive_to_unc(&drive).unwrap_or_default();
                out.push((drive, unc));
            } else if let Some(unc) = resolve_mapped_drive_to_unc(&drive) {
                out.push((drive, unc));
            }
        }
    }
    out
}

/// 自动唤醒当前进程对目标 NAS 共享的 SMB 会话：
/// 若当前进程会话尚未建立连接（例如休眠重连或管理员提权隔离了普通桌面会话），自动调用 `WNetAddConnection2W`
/// 指示 Windows LSASS 直接携带「Windows 凭据管理器」中已保存的目标 NAS（如 `192.168.76.252`）用户名与密码完成无感挂载认证。
/// 返回在 Windows 凭据管理器中识别到的该 NAS 凭据用户名（若有）。
pub fn ensure_smb_share_connected(path_str: &str) -> Option<String> {
    let mut unc = clean_win_path(path_str);
    if !unc.starts_with(r"\\") {
        if let Some(mapped_unc) = resolve_mapped_drive_to_unc(&unc) {
            unc = mapped_unc;
        }
    }
    let host = extract_unc_host(&unc)?;
    let cred_user = lookup_windows_stored_cred_user(&host);
    let Some(share_root) = extract_unc_share_root(&unc) else {
        return cred_user;
    };

    if fs::read_dir(&unc).is_ok() || fs::read_dir(&share_root).is_ok() {
        return cred_user;
    }

    #[cfg(target_os = "windows")]
    {
        let to_w = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
        let remote_w = to_w(&share_root);
        let nr = NetResourceW {
            dw_scope: 0,
            dw_type: 1, // RESOURCETYPE_DISK
            dw_display_type: 0,
            dw_usage: 0,
            lp_local_name: std::ptr::null(),
            lp_remote_name: remote_w.as_ptr(),
            lp_comment: std::ptr::null(),
            lp_provider: std::ptr::null(),
        };
        // 第 1 步：传入 (NULL, NULL)，由系统 MPR + LSASS 自动调取 Windows 凭据管理器中该 IP/主机的凭据建立连接
        let rc = unsafe { WNetAddConnection2W(&nr, std::ptr::null(), std::ptr::null(), 0) };
        if rc != 0 {
            // 第 2 步：若凭据被存为可读通用凭据 Blob，则内存态瞬时提取连接并立即擦零
            if let Some((u_raw, Some(mut pass_w))) = find_windows_cred_for_host(&host) {
                let user_w = to_w(&u_raw);
                unsafe {
                    let _ = WNetAddConnection2W(&nr, pass_w.as_ptr(), user_w.as_ptr(), 0);
                }
                pass_w.fill(0);
            }
        }
    }
    cred_user
}

#[cfg(target_os = "windows")]
fn query_real_fixed_drive_space(mount_str: &str) -> Option<(u64, u64)> {
    let bytes = mount_str.trim().as_bytes();
    if bytes.len() < 2 || bytes[1] != b':' || !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    let letter = bytes[0].to_ascii_uppercase() as u16;
    let root_w: [u16; 4] = [letter, b':' as u16, b'\\' as u16, 0];
    let dev_w: [u16; 3] = [letter, b':' as u16, 0];
    unsafe {
        // DRIVE_FIXED == 3：过滤移动U盘(2)、网络映射盘(4)、光驱(5)、内存盘(6)
        if GetDriveTypeW(root_w.as_ptr()) != 3 {
            return None;
        }
        let mut buf = [0u16; 512];
        let n = QueryDosDeviceW(dev_w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) as usize;
        if n > 0 {
            let end = buf[..n].iter().position(|&c| c == 0).unwrap_or(n);
            let target = String::from_utf16_lossy(&buf[..end]).to_ascii_lowercase();
            // 过滤 SUBST 虚拟目录映射盘 (\??\) 以及 WPS网盘/Dokan/CBFS 等伪装为本地 NTFS 的云盘虚拟驱动！
            if target.starts_with(r"\??\")
                || ["dokan", "cbfs", "wps", "webdav", "lanman", "mup", "clouddisk"]
                    .iter()
                    .any(|v| target.contains(v))
            {
                return None;
            }
        }
        let (mut caller_avail, mut total, mut total_free) = (0u64, 0u64, 0u64);
        if GetDiskFreeSpaceExW(root_w.as_ptr(), &mut caller_avail, &mut total, &mut total_free) != 0 {
            return Some((caller_avail, total));
        }
    }
    None
}

pub fn list_non_c_ntfs_drives(min_avail_bytes: u64) -> Vec<TargetDriveOption> {
    let mut out: Vec<TargetDriveOption> = Disks::new_with_refreshed_list()
        .iter()
        .filter_map(|d| {
            let mp = d.mount_point().to_string_lossy().into_owned();
            if mp.to_ascii_uppercase().starts_with("C:")
                || d.is_removable()
                || !d.file_system().to_string_lossy().eq_ignore_ascii_case("NTFS")
            {
                return None;
            }
            #[cfg(target_os = "windows")]
            let (avail, total) = query_real_fixed_drive_space(&mp)?;
            #[cfg(not(target_os = "windows"))]
            let (avail, total) = (d.available_space(), d.total_space());
            if avail < min_avail_bytes {
                return None;
            }
            Some(TargetDriveOption { mount_point: mp, available_bytes: avail, total_bytes: total })
        })
        .collect();
    out.sort_by(|a, b| b.available_bytes.cmp(&a.available_bytes));
    out.dedup_by(|a, b| a.mount_point.eq_ignore_ascii_case(&b.mount_point));
    out
}

pub const AUTH_VALIDITY_SECS: i64 = 180 * 86_400;
const LEASE_MAC_KEY: &[u8; 32] = b"YueJian2Yuan_OfficeClean_180Days";

pub fn sign_lease_pair(first_ts: i64, max_seen_ts: i64) -> String {
    let payload = format!("oc-lease-v1:{first_ts}:{max_seen_ts}");
    blake3::keyed_hash(LEASE_MAC_KEY, payload.as_bytes()).to_hex().to_string()
}

pub fn encode_lease_token(first_ts: i64, max_seen_ts: i64) -> String {
    format!("{first_ts}:{max_seen_ts}:{}", sign_lease_pair(first_ts, max_seen_ts))
}

pub fn decode_lease_token(raw: &str) -> Option<(i64, i64)> {
    let mut parts = raw.trim().splitn(3, ':');
    let first_ts = parts.next()?.parse::<i64>().ok()?;
    let max_seen_ts = parts.next()?.parse::<i64>().ok()?;
    let sig = parts.next()?;
    if first_ts <= 1_600_000_000 || max_seen_ts < first_ts {
        return None;
    }
    let expected = sign_lease_pair(first_ts, max_seen_ts);
    (sig.len() == expected.len() && sig.eq_ignore_ascii_case(&expected)).then_some((first_ts, max_seen_ts))
}

pub fn is_lease_valid_at(first_ts: i64, max_seen_ts: i64, now_ts: i64) -> bool {
    if first_ts <= 0 {
        return false;
    }
    let eff_now = now_ts.max(max_seen_ts);
    eff_now >= first_ts && eff_now.saturating_sub(first_ts) <= AUTH_VALIDITY_SECS
}

fn lease_file_anchors() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(lad) = std::env::var_os("LOCALAPPDATA") {
        paths.push(PathBuf::from(lad).join("OfficeClean").join(".lease_token"));
    }
    let active = resolve_data_dir().0.join(".lease_token");
    if !paths.contains(&active) {
        paths.push(active);
    }
    paths
}

fn persist_lease_anchors(first_ts: i64, max_seen_ts: i64) {
    let tok = encode_lease_token(first_ts, max_seen_ts);
    #[cfg(target_os = "windows")]
    {
        use crate::optimizer::{win_reg, HiveKind, SavedRegVal};
        let _ = win_reg::write_value(HiveKind::Hkcu, r"Software\OfficeClean", "LeaseToken", &SavedRegVal::Sz(tok.clone()));
    }
    for p in lease_file_anchors() {
        if let Some(par) = p.parent() {
            let _ = fs::create_dir_all(par);
        }
        let _ = fs::write(&p, &tok);
    }
}

/// 首次启动起算 180 天有效期核验（解除一切网络环境限制，支持离线/外场/多场景，防删目录重置与系统时间回拨篡改）
pub fn check_org_permission() -> bool {
    use std::sync::{Mutex, OnceLock};
    use std::time::{SystemTime, UNIX_EPOCH};

    static CACHE: OnceLock<Mutex<Option<(i64, i64)>>> = OnceLock::new();
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    if now_ts <= 1_600_000_000 {
        return false;
    }

    let mtx = CACHE.get_or_init(|| Mutex::new(None));
    let Ok(mut guard) = mtx.lock() else { return false };

    if let Some((first_ts, ref mut max_ts)) = *guard {
        if now_ts > *max_ts + 3600 {
            *max_ts = now_ts;
            persist_lease_anchors(first_ts, *max_ts);
        }
        return is_lease_valid_at(first_ts, *max_ts, now_ts);
    }

    let mut valid_records: Vec<(i64, i64)> = Vec::new();
    let mut saw_tampered = false;
    let mut anchor_count = 0usize;

    #[cfg(target_os = "windows")]
    {
        use crate::optimizer::{win_reg, HiveKind, SavedRegVal};
        if let SavedRegVal::Sz(s) = win_reg::query_value(HiveKind::Hkcu, r"Software\OfficeClean", "LeaseToken") {
            if !s.trim().is_empty() {
                anchor_count += 1;
                match decode_lease_token(&s) {
                    Some(pair) => valid_records.push(pair),
                    None => saw_tampered = true,
                }
            }
        }
    }

    for p in lease_file_anchors() {
        if let Ok(s) = fs::read_to_string(&p) {
            if !s.trim().is_empty() {
                anchor_count += 1;
                match decode_lease_token(&s) {
                    Some(pair) => valid_records.push(pair),
                    None => saw_tampered = true,
                }
            }
        }
    }

    if valid_records.is_empty() {
        if saw_tampered {
            return false;
        }
        // 首次启动：初始化 180 天有效期锚点
        persist_lease_anchors(now_ts, now_ts);
        *guard = Some((now_ts, now_ts));
        return true;
    }

    let expected_anchors = lease_file_anchors().len() + usize::from(cfg!(target_os = "windows"));
    let first_ts = valid_records.iter().map(|r| r.0).min().unwrap_or(now_ts);
    let prev_max = valid_records.iter().map(|r| r.1).max().unwrap_or(first_ts);
    let next_max = prev_max.max(now_ts);
    if saw_tampered || valid_records.len() < anchor_count.max(expected_anchors) || next_max > prev_max + 3600 {
        persist_lease_anchors(first_ts, next_max);
    }
    *guard = Some((first_ts, next_max));
    is_lease_valid_at(first_ts, next_max, now_ts)
}

pub fn clean_exe_path() -> String {
    std::env::current_exe()
        .map(|p| clean_win_path(&p.to_string_lossy()))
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
    let cleaned = clean_win_path(target_path);
    let _ = ensure_smb_share_connected(&cleaned);
    let mut p_buf = PathBuf::from(&cleaned);
    if !p_buf.exists() {
        if let Some(unc) = resolve_mapped_drive_to_unc(&cleaned) {
            let _ = ensure_smb_share_connected(&unc);
            let u_buf = PathBuf::from(&unc);
            if u_buf.exists() {
                p_buf = u_buf;
            }
        }
    }
    let p = p_buf.as_path();
    let actual = if p.exists() { p } else if let Some(par) = p.parent().filter(|x| x.exists()) { par } else {
        return Err(format!("路径不存在或当前凭据账号无访问权限: {cleaned}"));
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
            let real_s = clean_win_path(&real.to_string_lossy());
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

    #[test]
    fn test_multi_user_isolated_root_and_humanized_error() {
        let tmp = std::env::temp_dir().join(format!("oc_mu_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let slug = current_user_slug();
        assert!(!slug.is_empty());
        let (target, writable, reason) = resolve_user_isolated_root(&tmp.to_string_lossy(), "资料备份");
        assert!(writable, "临时目录写探针应可写: {reason:?}");
        assert!(target.ends_with(&slug));
        // 验证零残留：探针不应在磁盘遗留任何空文件夹
        assert!(!tmp.join("资料备份").exists());

        let err5 = std::io::Error::from_raw_os_error(5);
        let msg5 = humanize_io_err(&err5);
        assert!(msg5.contains("拒绝访问") && !msg5.contains("FormatMessageW"));

        // 验证 \\?\UNC\192.168.76.252\... 扩展网络路径、smb://、以及历史破损 UNC\ 路径的零损还原！
        assert_eq!(
            clean_win_path(r"\\?\UNC\192.168.76.252\设计院共享\市政组"),
            r"\\192.168.76.252\设计院共享\市政组"
        );
        assert_eq!(
            clean_win_path(r"\\?\D:\资料备份\图纸"),
            r"D:\资料备份\图纸"
        );
        assert_eq!(
            clean_win_path("smb://192.168.76.252/设计院共享/市政组"),
            r"\\192.168.76.252\设计院共享\市政组"
        );
        assert_eq!(
            clean_win_path(r"UNC\192.168.76.252\设计院共享\市政组"),
            r"\\192.168.76.252\设计院共享\市政组"
        );
        assert_eq!(
            extract_unc_host(r"\\192.168.76.252\设计院共享\市政组").as_deref(),
            Some("192.168.76.252")
        );
        assert_eq!(
            extract_unc_share_root(r"\\192.168.76.252\设计院共享\市政组\2026").as_deref(),
            Some(r"\\192.168.76.252\设计院共享")
        );
        assert!(is_bare_unc_server_only(r"\\192.168.76.252"));
        assert!(is_bare_unc_server_only(r"\\192.168.76.252\"));
        assert!(!is_bare_unc_server_only(r"\\192.168.76.252\设计院共享"));
        assert!(cred_target_matches_host("Domain:target=192.168.76.252", "192.168.76.252"));
        assert!(cred_target_matches_host("192.168.76.252", "192.168.76.252"));
        assert!(cred_target_matches_host(r"\\192.168.76.252\share", "192.168.76.252"));
        assert!(!cred_target_matches_host("192.168.76.25", "192.168.76.252"));

        // 64 位 Windows 真机验证 CredEnumerateW 凭据枚举 ABI 安全零崩溃（并用 cmdkey 临时写入一条测试凭据再立即清理）
        #[cfg(target_os = "windows")]
        {
            let test_host = "192.168.76.252.octest.local";
            let add_ok = std::process::Command::new("cmdkey")
                .args([&format!("/add:{test_host}"), "/user:er_yuan_tester", "/pass:OcTest_123!"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if add_ok {
                let found_user = lookup_windows_stored_cred_user(test_host);
                let _ = std::process::Command::new("cmdkey")
                    .args([&format!("/delete:{test_host}")])
                    .output();
                assert_eq!(found_user.as_deref(), Some("er_yuan_tester"));
            } else {
                let _ = lookup_windows_stored_cred_user("192.168.76.252");
            }
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
