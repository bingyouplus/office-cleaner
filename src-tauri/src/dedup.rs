use crate::models::{
    append_history, atomic_write_json, load_config, resolve_data_dir, CleanReport, DedupConfig,
    DedupDeleteResult, DedupDirCheck, DedupOverview, DedupPresetDir, DedupProgress, DedupReport,
    DupFileItem, DupGroup, RuleCleanDetail,
};
use crate::scheduler::query_dedup_task_exists;
use crate::system::{
    clean_win_path, current_user_slug, ensure_smb_share_connected, enter_background_io_mode,
    extract_unc_host, humanize_io_err, is_bare_unc_server_only, is_excluded, is_network_path,
    is_reparse_or_dehydrated, list_mounted_network_drives, lookup_windows_stored_cred_user,
    par_fold_limit, parse_excluded, resolve_mapped_drive_to_unc,
};
use chrono::{Local, Timelike};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};
use sysinfo::{Disks, System};
use walkdir::WalkDir;

const CAD_CONFIG_EXTS: &[&str] = &["ctb", "stb", "pc3", "pmp", "shx", "vlx", "lsp", "fas", "arx", "lin", "pat"];
const CAD_DRAWING_EXTS: &[&str] = &["dwg", "dxf", "dwt", "dws", "rvt", "rfa", "skp", "dgn"];

/// 默认自动跳过的系统保护目录及群晖/威联通/TrueNAS 快照与网络回收站隐藏目录（防止误扫几十份历史快照导致卡死与假阳性重复）
const SKIP_DIR_NAMES: &[&str] = &[
    "$recycle.bin",
    "system volume information",
    "config.msi",
    "recovery",
    "msocache",
    "$extend",
    "windows",
    "program files",
    "program files (x86)",
    "appdata",
    "node_modules",
    ".git",
    "officeclean_data",
    "#recycle",
    "#snapshot",
    "@eadir",
    "@recycle",
    "@recently-snapshot",
    "@tmp",
    ".synologyworkingdirectory",
    ".zfs",
    "~snapshot",
    ".trash-1000",
    "_officeclean_查重暂存",
];

static MANUAL_CANCEL: AtomicBool = AtomicBool::new(false);
static LIVE_PROGRESS: OnceLock<Mutex<DedupProgress>> = OnceLock::new();

fn progress_slot() -> &'static Mutex<DedupProgress> {
    LIVE_PROGRESS.get_or_init(|| Mutex::new(DedupProgress::default()))
}

pub fn get_dedup_progress() -> DedupProgress {
    progress_slot().lock().map(|g| g.clone()).unwrap_or_default()
}

pub fn cancel_dedup_scan() {
    MANUAL_CANCEL.store(true, Ordering::Relaxed);
}

fn update_progress(f: impl FnOnce(&mut DedupProgress)) {
    if let Ok(mut g) = progress_slot().lock() {
        f(&mut g);
    }
}

struct ProgressGuard;
impl Drop for ProgressGuard {
    fn drop(&mut self) {
        update_progress(|p| {
            p.running = false;
        });
    }
}

#[derive(Serialize, Deserialize, Default)]
struct HashCacheStore {
    entries: HashMap<String, String>,
}

fn cache_path() -> PathBuf {
    resolve_data_dir().0.join("dedup_cache.json")
}
fn report_path() -> PathBuf {
    resolve_data_dir().0.join("dedup_report.json")
}

fn load_hash_cache() -> HashMap<String, String> {
    fs::read_to_string(cache_path())
        .ok()
        .and_then(|s| serde_json::from_str::<HashCacheStore>(&s).ok())
        .map(|c| c.entries)
        .unwrap_or_default()
}
fn save_hash_cache(entries: HashMap<String, String>) {
    let _ = atomic_write_json(&cache_path(), &HashCacheStore { entries });
}
pub fn load_dedup_report() -> Option<DedupReport> {
    fs::read_to_string(report_path()).ok().and_then(|s| serde_json::from_str(&s).ok())
}

pub fn get_user_idle_secs() -> u64 {
    #[cfg(target_os = "windows")]
    unsafe {
        use windows_sys::Win32::System::SystemInformation::GetTickCount;
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
        let mut lii = LASTINPUTINFO { cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32, dwTime: 0 };
        if GetLastInputInfo(&mut lii) != 0 {
            return (GetTickCount().wrapping_sub(lii.dwTime) as u64) / 1000;
        }
    }
    0
}

pub fn is_in_time_window(now_mins: u16, all_day: bool, start_hhmm: &str, end_hhmm: &str) -> bool {
    if all_day {
        return true;
    }
    let parse = |s: &str| -> Option<u16> {
        let (h, m) = s.trim().split_once(':')?;
        let (h, m) = (h.parse::<u16>().ok()?, m.parse::<u16>().ok()?);
        (h < 24 && m < 60).then_some(h * 60 + m)
    };
    let (Some(st), Some(ed)) = (parse(start_hhmm), parse(end_hhmm)) else { return true };
    if st <= ed { now_mins >= st && now_mins <= ed } else { now_mins >= st || now_mins <= ed }
}

fn is_cpu_busy() -> bool {
    let mut sys = System::new();
    sys.refresh_cpu_usage();
    std::thread::sleep(Duration::from_millis(220));
    sys.refresh_cpu_usage();
    sys.global_cpu_usage() > 25.0
}

/// 仅对本机固定磁盘且物理硬链接数 >= 2 (`nNumberOfLinks >= 2`) 的文件提取物理 FileID：
/// 局域网 SMB/Linux NAS（如 Btrfs 多子卷或 Samba 虚拟卷）可能返回 0 或跨子卷重复 inode，禁用 FileID 排重可 100% 防止真实重复文件漏检。
#[cfg(target_os = "windows")]
fn physical_hardlink_id(file: &File, is_net: bool) -> Option<(u32, u64)> {
    if is_net {
        return None;
    }
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
    unsafe {
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        if GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) != 0 && info.nNumberOfLinks >= 2 {
            let idx = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
            if info.dwVolumeSerialNumber != 0 && idx != 0 {
                return Some((info.dwVolumeSerialNumber, idx));
            }
        }
    }
    None
}

#[cfg(not(target_os = "windows"))]
fn physical_hardlink_id(file: &File, is_net: bool) -> Option<(u32, u64)> {
    if is_net {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(m) = file.metadata() {
            if m.nlink() >= 2 && m.ino() != 0 {
                return Some((m.dev() as u32, m.ino()));
            }
        }
    }
    None
}

fn read_chunk_exact_or_eof(f: &mut File, mut buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while !buf.is_empty() {
        match f.read(buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                buf = &mut buf[n..];
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn compute_prehash_and_id(path: &Path, size: u64, is_net: bool) -> Option<([u8; 32], Option<(u32, u64)>)> {
    let mut f = File::open(path).ok()?;
    let fid = physical_hardlink_id(&f, is_net);
    if size <= 8192 {
        let mut buf = [0u8; 8192];
        let n = read_chunk_exact_or_eof(&mut f, &mut buf[..size as usize]).ok()?;
        return Some((*blake3::hash(&buf[..n]).as_bytes(), fid));
    }
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 4096];
    let n1 = read_chunk_exact_or_eof(&mut f, &mut buf).ok()?;
    hasher.update(&buf[..n1]);
    f.seek(SeekFrom::Start(size - 4096)).ok()?;
    let n2 = read_chunk_exact_or_eof(&mut f, &mut buf).ok()?;
    hasher.update(&buf[..n2]);
    Some((*hasher.finalize().as_bytes(), fid))
}

fn compute_full_blake3(
    path: &Path,
    is_net: bool,
    abort_on_input: bool,
    aborted: &AtomicBool,
) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    // 局域网 NAS 采用 256KB 大块顺序读取以充分利用 SMB2/3 Large-MTU 吞吐，本地采用 64KB
    let mut buf = vec![0u8; if is_net { 262_144 } else { 65_536 }];
    let mut chunks = 0usize;
    loop {
        if aborted.load(Ordering::Relaxed) || MANUAL_CANCEL.load(Ordering::Relaxed) {
            aborted.store(true, Ordering::Relaxed);
            return None;
        }
        if abort_on_input && chunks > 0 && chunks % 32 == 0 && get_user_idle_secs() < 4 {
            aborted.store(true, Ordering::Relaxed);
            return None;
        }
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        chunks += 1;
    }
    Some(hasher.finalize().to_hex().to_string())
}

pub fn has_numbered_copy_suffix(stem: &str) -> bool {
    let inner = stem
        .strip_suffix(')')
        .and_then(|s| s.rsplit_once('(').map(|(_, n)| n))
        .or_else(|| stem.strip_suffix('）').and_then(|s| s.rsplit_once('（').map(|(_, n)| n)));
    inner.map_or(false, |n| {
        let t = n.trim();
        !t.is_empty() && t.len() <= 4 && t.bytes().all(|b| b.is_ascii_digit())
    })
}

/// 目录保护优先级（越小越优先保留）：0=正式项目/NAS归档目录, 1=桌面, 2=微信/企微/QQ聊天接收区, 3=下载/Temp临时区
pub fn location_tier(path: &str) -> u8 {
    let p = format!("\\{}\\", path.replace('/', "\\").to_ascii_lowercase());
    if p.contains("\\downloads\\") || p.contains("\\下载\\") || p.contains("\\temp\\") || p.contains("\\tmp\\") {
        3
    } else if p.contains("\\wechat files\\")
        || p.contains("\\xwechat_files\\")
        || p.contains("\\wxwork\\")
        || p.contains("\\tencent files\\")
        || p.contains("\\filestorage\\")
    {
        2
    } else if p.contains("\\desktop\\") || p.contains("\\桌面\\") {
        1
    } else {
        0
    }
}

fn file_name_of(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

pub fn copy_suffix_rank(path: &str) -> u8 {
    let stem = Path::new(file_name_of(path))
        .file_stem()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if stem.contains(" - 副本")
        || stem.contains("副本")
        || stem.contains(" - copy")
        || stem.contains("_copy")
        || stem.ends_with(" copy")
    {
        2
    } else if has_numbered_copy_suffix(&stem) {
        1
    } else {
        0
    }
}

pub fn classify_group_category(path: &str) -> &'static str {
    let ext = Path::new(file_name_of(path)).extension().and_then(|e| e.to_str()).unwrap_or("");
    let any = |list: &[&str]| list.iter().any(|x| ext.eq_ignore_ascii_case(x));
    if any(CAD_DRAWING_EXTS)
        || any(CAD_CONFIG_EXTS)
        || any(&[
            "rte", "nwd", "nwc", "nwf", "ifc", "3dm", "step", "stp", "iges", "igs", "stl", "obj",
            "fbx", "max", "prt", "sldprt", "sldasm", "slddrw",
        ])
    {
        "cad"
    } else if any(&[
        "doc", "docx", "docm", "dot", "dotx", "wps", "wpt", "xls", "xlsx", "xlsm", "xlsb", "xlt",
        "xltx", "et", "ett", "csv", "ppt", "pptx", "pptm", "pps", "ppsx", "pot", "potx", "dps",
        "dpt", "rtf", "odt", "ods", "odp", "vsd", "vsdx", "mpp", "one", "xmind", "mmap",
    ]) {
        "office"
    } else if any(&[
        "pdf", "ofd", "caj", "epub", "mobi", "chm", "txt", "md", "log", "xml", "json", "yaml",
        "yml", "ini", "html", "htm", "mht", "mhtml",
    ]) {
        "pdf_doc"
    } else if any(&[
        "jpg", "jpeg", "png", "gif", "bmp", "webp", "heic", "heif", "avif", "ico", "jfif", "tif",
        "tiff", "psd", "psb", "ai", "eps", "svg", "cdr", "indd", "raw", "cr2", "cr3", "nef",
        "arw", "dng", "tga", "exr",
    ]) {
        "image"
    } else if any(&[
        "mp4", "mov", "mkv", "avi", "wmv", "flv", "webm", "m4v", "mpg", "mpeg", "3gp", "ts",
        "mts", "m2ts", "rm", "rmvb", "vob", "ogv", "asf", "f4v", "swf",
    ]) {
        "video"
    } else if any(&[
        "mp3", "wav", "flac", "aac", "m4a", "ogg", "wma", "ape", "opus", "amr", "aiff", "mid",
        "midi", "pcm",
    ]) {
        "audio"
    } else if any(&[
        "zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "zst", "cab", "iso", "dmg", "img",
        "wim", "gho", "exe", "msi", "msix", "appx", "apk", "bat", "cmd",
    ]) {
        "archive"
    } else {
        "other"
    }
}

fn parent_norm(path: &str) -> String {
    let norm = path.replace('/', "\\").to_ascii_lowercase();
    norm.rsplit_once('\\').map(|(dir, _)| dir.to_string()).unwrap_or_default()
}

fn keeper_election_key(c: &Cand) -> (u8, u8, i64, i64, usize, &str) {
    (
        location_tier(&c.path),
        copy_suffix_rank(&c.path),
        c.mtime_ms,
        c.ctime_ms,
        c.path.len(),
        c.path.as_str(),
    )
}

fn is_forbidden_system_root(canon_lower: &str) -> bool {
    let clean = canon_lower.trim_end_matches(['\\', '/']);
    matches!(
        clean,
        "c:" | "c:\\windows" | "c:\\program files" | "c:\\program files (x86)" | "c:\\programdata"
    ) || clean.starts_with("c:\\windows\\")
        || clean.starts_with("c:\\program files\\")
        || clean.starts_with("c:\\program files (x86)\\")
}

struct ResolvedRoot {
    prune_key: String,
    walk_path: PathBuf,
    is_network: bool,
}

fn inspect_and_resolve_dir(raw: &str) -> Result<(ResolvedRoot, DedupDirCheck), DedupDirCheck> {
    let cleaned = clean_win_path(raw);
    let fixed = if cleaned.len() == 2 && cleaned.as_bytes()[1] == b':' {
        format!("{cleaned}\\")
    } else {
        cleaned.clone()
    };
    let norm_str = if cfg!(windows) { fixed.replace('/', "\\") } else { fixed };

    if is_bare_unc_server_only(&norm_str) {
        let host = extract_unc_host(&norm_str).unwrap_or_default();
        let cred_user = lookup_windows_stored_cred_user(&host);
        let msg = format!(
            "路径「{norm_str}」仅填写了 NAS 服务器 IP/主机名，请补充具体的共享文件夹名称（例如：{}\\共享文件夹名）。",
            norm_str.trim_end_matches('\\')
        );
        return Err(DedupDirCheck {
            input_path: raw.trim().to_string(),
            resolved_path: norm_str,
            is_network: true,
            reachable: false,
            cred_user,
            status_label: "需补充共享文件夹名".into(),
            detail: msg,
        });
    }

    let mapped_unc = resolve_mapped_drive_to_unc(&norm_str);
    let mut is_net = norm_str.starts_with(r"\\") || mapped_unc.is_some() || is_network_path(Path::new(&norm_str));
    let mut cred_user = extract_unc_host(mapped_unc.as_deref().unwrap_or(&norm_str))
        .and_then(|h| lookup_windows_stored_cred_user(&h));

    let mut walk_path = PathBuf::from(&norm_str);
    if is_net {
        if let Some(u) = ensure_smb_share_connected(&norm_str) {
            cred_user = Some(u);
        }
        // 若以管理员提权运行时映射盘符 Z:\ 在当前会话不可见，自动无感穿透至 HKCU\Network 对应的 \\192.168.76.252\... UNC 真实路径！
        if fs::read_dir(&walk_path).is_err() {
            if let Some(ref unc) = mapped_unc {
                if let Some(u) = ensure_smb_share_connected(unc) {
                    cred_user = Some(u);
                }
                if fs::read_dir(unc).is_ok() {
                    walk_path = PathBuf::from(unc);
                }
            }
        }
    }

    match fs::read_dir(&walk_path) {
        Err(e) => {
            let who = cred_user
                .as_deref()
                .map(|u| format!("（Windows 凭据账号：{u}）"))
                .unwrap_or_default();
            let detail = if is_net {
                format!("无法读取局域网 NAS 目录「{}」{who}：{}", walk_path.display(), humanize_io_err(&e))
            } else {
                format!("无法读取本地目录「{}」：{}", walk_path.display(), humanize_io_err(&e))
            };
            Err(DedupDirCheck {
                input_path: raw.trim().to_string(),
                resolved_path: walk_path.to_string_lossy().into_owned(),
                is_network: is_net,
                reachable: false,
                cred_user,
                status_label: if is_net { "NAS 无读取权限或未连通".into() } else { "目录不存在或无权限".into() },
                detail,
            })
        }
        Ok(_) => {
            if !is_net {
                // 本地磁盘解析 NTFS Junction 软链接（确保迁移后的 C:\Users\...\Downloads 仍能穿透查重）
                let canon = fs::canonicalize(&walk_path).unwrap_or_else(|_| walk_path.clone());
                let resolved_str = clean_win_path(&canon.to_string_lossy());
                if resolved_str.starts_with(r"\\") {
                    is_net = true;
                    if cred_user.is_none() {
                        cred_user = extract_unc_host(&resolved_str).and_then(|h| lookup_windows_stored_cred_user(&h));
                    }
                }
                let clean_lower = resolved_str.trim_end_matches(['\\', '/']).to_ascii_lowercase();
                if !is_net && is_forbidden_system_root(&clean_lower) {
                    return Err(DedupDirCheck {
                        input_path: raw.trim().to_string(),
                        resolved_path: resolved_str,
                        is_network: false,
                        reachable: false,
                        cred_user: None,
                        status_label: "系统核心保护目录".into(),
                        detail: "为保护系统与软件正常运行，禁止对 C 盘根目录、Windows 或 Program Files 系统目录查重；请选择下载、桌面、微信接收目录、资料备份或局域网 NAS 文件夹。".into(),
                    });
                }
                walk_path = if resolved_str.ends_with(':') {
                    PathBuf::from(format!("{resolved_str}\\"))
                } else {
                    PathBuf::from(&resolved_str)
                };
            }

            let resolved_display = walk_path.to_string_lossy().into_owned();
            let key_base = if is_net {
                mapped_unc
                    .as_deref()
                    .unwrap_or(&resolved_display)
                    .replace('/', "\\")
                    .trim_end_matches('\\')
                    .to_ascii_lowercase()
            } else {
                resolved_display.trim_end_matches(['\\', '/']).to_ascii_lowercase()
            };
            let sep = if is_net || cfg!(windows) { '\\' } else { std::path::MAIN_SEPARATOR };
            let prune_key = format!("{key_base}{sep}");

            let status_label = if is_net {
                match cred_user.as_deref() {
                    Some(u) => format!("🌐 NAS 已连通（Windows 凭据：{u}）"),
                    None => "🌐 局域网 NAS 已连通".into(),
                }
            } else {
                "本地磁盘 · 正常可读".into()
            };
            let detail = if is_net {
                "按当前登录的 NAS 凭据账号权限自动查重（无权子目录自动跳过；清理副本直接由 NAS 按账号权限执行删除）".into()
            } else {
                "清理副本将安全移入本机 Windows 回收站".into()
            };

            Ok((
                ResolvedRoot { prune_key, walk_path, is_network: is_net },
                DedupDirCheck {
                    input_path: raw.trim().to_string(),
                    resolved_path: resolved_display,
                    is_network: is_net,
                    reachable: true,
                    cred_user,
                    status_label,
                    detail,
                },
            ))
        }
    }
}

pub fn inspect_dedup_dirs(raw_dirs: &[String]) -> Vec<DedupDirCheck> {
    raw_dirs
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|raw| match inspect_and_resolve_dir(raw) {
            Ok((_, chk)) => chk,
            Err(chk) => chk,
        })
        .collect()
}

fn dedup_roots(raw_dirs: &[String]) -> Result<(Vec<(PathBuf, bool)>, Vec<String>), String> {
    let non_empty: Vec<&String> = raw_dirs.iter().filter(|s| !s.trim().is_empty()).collect();
    if non_empty.is_empty() {
        return Err("请先添加至少一个有效查重文件夹".into());
    }
    let mut valid: Vec<ResolvedRoot> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    for raw in non_empty {
        match inspect_and_resolve_dir(raw) {
            Ok((root, _)) => valid.push(root),
            Err(chk) => warnings.push(chk.detail),
        }
    }
    if valid.is_empty() {
        return Err(warnings.join("；"));
    }
    valid.sort_by(|a, b| a.prune_key.len().cmp(&b.prune_key.len()));
    let mut pruned: Vec<ResolvedRoot> = Vec::new();
    for r in valid {
        if !pruned.iter().any(|p| r.prune_key.starts_with(&p.prune_key)) {
            pruned.push(r);
        }
    }
    Ok((pruned.into_iter().map(|r| (r.walk_path, r.is_network)).collect(), warnings))
}

fn meta_mtime_ms(m: &fs::Metadata) -> i64 {
    m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis() as i64)
}
fn meta_ctime_ms(m: &fs::Metadata, fallback_mtime: i64) -> i64 {
    m.created()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .filter(|&v| v > 0)
        .unwrap_or(fallback_mtime)
}

#[derive(Clone)]
struct Cand {
    path: String,
    size: u64,
    ctime_ms: i64,
    mtime_ms: i64,
    is_net: bool,
}

fn build_dup_group(size_bytes: u64, hash: String, mut list: Vec<Cand>) -> DupGroup {
    let min_time = list.iter().map(|c| (c.mtime_ms, c.ctime_ms)).min().unwrap_or((0, 0));
    let keeper_path = list
        .iter()
        .min_by(|a, b| keeper_election_key(a).cmp(&keeper_election_key(b)))
        .map(|c| c.path.clone())
        .unwrap_or_default();
    let keeper_tier = location_tier(&keeper_path);
    let keeper_parent = parent_norm(&keeper_path);
    let category = classify_group_category(&keeper_path).to_string();

    // 组内按时间从早到晚直观展示（同毫秒时保底原件排最前）
    list.sort_by(|a, b| {
        (
            a.mtime_ms,
            a.ctime_ms,
            a.path != keeper_path,
            location_tier(&a.path),
            copy_suffix_rank(&a.path),
            a.path.len(),
        )
            .cmp(&(
                b.mtime_ms,
                b.ctime_ms,
                b.path != keeper_path,
                location_tier(&b.path),
                copy_suffix_rank(&b.path),
                b.path.len(),
            ))
    });

    let mut earliest_tagged = false;
    let files: Vec<DupFileItem> = list
        .into_iter()
        .map(|c| {
            let is_keeper = c.path == keeper_path;
            let is_earliest = !earliest_tagged && (c.mtime_ms, c.ctime_ms) == min_time;
            if is_earliest {
                earliest_tagged = true;
            }

            let fname = file_name_of(&c.path);
            let ext = Path::new(fname).extension().and_then(|e| e.to_str()).unwrap_or("");
            let tier = location_tier(&c.path);
            let suf = copy_suffix_rank(&c.path);
            let same_dir = parent_norm(&c.path) == keeper_parent;

            let (suggested_remove, role_tag) = if is_keeper {
                let tag = if is_earliest {
                    "最早原文件"
                } else if keeper_tier == 0 {
                    "正式目录留存"
                } else if keeper_tier == 1 {
                    "桌面留存原件"
                } else {
                    "保底留存原件"
                };
                (false, tag.to_string())
            } else if CAD_CONFIG_EXTS.iter().any(|x| ext.eq_ignore_ascii_case(x)) {
                (false, "CAD配置保护".into())
            } else if tier == 2 {
                // 用户明确要求：微信 / 企微 / QQ 重复接收文件默认勾选清理！
                (true, "微信/聊天重复件".into())
            } else if tier == 3 {
                (true, "下载/临时副本".into())
            } else if same_dir || suf > 0 {
                (true, if same_dir { "同目录副本".into() } else { "副本后缀".into() })
            } else if CAD_DRAWING_EXTS.iter().any(|x| ext.eq_ignore_ascii_case(x)) {
                // 两个不同正式项目目录各自存放的无后缀 CAD 图纸（如图框/外部参照 Xref 底图），默认不自动勾选防止断链
                (false, "跨目录CAD(防参照断链)".into())
            } else {
                (true, "后期重复拷贝".into())
            };

            let name = fname.to_string();
            DupFileItem {
                path: c.path,
                name,
                created_ts: c.ctime_ms,
                modified_ts: c.mtime_ms,
                is_keeper,
                is_earliest,
                suggested_remove,
                role_tag,
            }
        })
        .collect();

    let reclaimable_bytes = size_bytes.saturating_mul(files.len().saturating_sub(1) as u64);
    DupGroup { hash, size_bytes, reclaimable_bytes, category, files }
}

pub fn run_dedup_scan(cfg: &DedupConfig, abort_on_input: bool, trigger_mode: &str) -> Result<DedupReport, String> {
    let app_cfg = load_config();
    run_dedup_scan_with_exclusions(cfg, &app_cfg.excluded_paths, abort_on_input, trigger_mode)
}

pub fn run_dedup_scan_with_exclusions(
    cfg: &DedupConfig,
    excluded_raw: &[String],
    abort_on_input: bool,
    trigger_mode: &str,
) -> Result<DedupReport, String> {
    MANUAL_CANCEL.store(false, Ordering::Relaxed);
    let start = Instant::now();
    update_progress(|p| {
        *p = DedupProgress {
            running: true,
            stage: "prepare".into(),
            stage_label: "正在校验目录权限与 Windows 凭据会话连通性…".into(),
            current_path: cfg.scan_dirs.first().cloned().unwrap_or_default(),
            ..Default::default()
        };
    });
    let _pguard = ProgressGuard;

    let (roots, warnings) = dedup_roots(&cfg.scan_dirs)?;
    let any_network = roots.iter().any(|(_, is_net)| *is_net);
    let excluded = parse_excluded(excluded_raw);

    let min_bytes = cfg.min_size_kb.max(1) * 1024;
    let aborted = AtomicBool::new(false);
    let mut skipped_denied_dirs = 0usize;

    // 第 1 级：目录元数据遍历按字节分组 + 自动豁免无权限子目录 & NAS 快照/回收站隐藏目录
    let mut size_buckets: HashMap<u64, Vec<Cand>> = HashMap::new();
    let mut scanned_files = 0usize;
    update_progress(|p| {
        p.stage = "walk".into();
        p.stage_label = "第 1/3 阶段：正在高速遍历目录树与文件大小…".into();
    });

    for (root, is_net) in &roots {
        if is_excluded(root, &excluded) {
            continue;
        }
        update_progress(|p| {
            p.current_path = root.to_string_lossy().into_owned();
            p.elapsed_ms = start.elapsed().as_millis() as u64;
        });

        let walker = WalkDir::new(root).follow_links(false).into_iter().filter_entry(|e| {
            if is_excluded(e.path(), &excluded) {
                return false;
            }
            if !e.file_type().is_dir() || e.depth() == 0 {
                return true;
            }
            let n = e.file_name().to_string_lossy();
            !SKIP_DIR_NAMES.iter().any(|sk| n.eq_ignore_ascii_case(sk))
        });

        for res in walker {
            if MANUAL_CANCEL.load(Ordering::Relaxed) {
                aborted.store(true, Ordering::Relaxed);
                break;
            }
            if abort_on_input && scanned_files > 0 && scanned_files % 256 == 0 && get_user_idle_secs() < 4 {
                aborted.store(true, Ordering::Relaxed);
                break;
            }
            let entry = match res {
                Ok(e) => e,
                Err(werr) => {
                    if werr.io_error().map_or(false, |ioe| {
                        ioe.kind() == ErrorKind::PermissionDenied
                            || matches!(ioe.raw_os_error(), Some(5 | 86 | 1326))
                    }) {
                        skipped_denied_dirs += 1;
                    }
                    continue;
                }
            };
            if !entry.file_type().is_file() {
                continue;
            }
            if cfg.skip_cad_drawings
                && entry
                    .path()
                    .extension()
                    .and_then(|e| e.to_str())
                    .map_or(false, |ext| CAD_DRAWING_EXTS.iter().any(|x| ext.eq_ignore_ascii_case(x)))
            {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if meta.len() < min_bytes || is_reparse_or_dehydrated(&meta) {
                continue;
            }
            scanned_files += 1;
            if scanned_files % 64 == 0 {
                let cur_dir = entry
                    .path()
                    .parent()
                    .unwrap_or_else(|| entry.path())
                    .to_string_lossy()
                    .into_owned();
                update_progress(|p| {
                    p.scanned_files = scanned_files;
                    p.skipped_denied_dirs = skipped_denied_dirs;
                    p.current_path = cur_dir;
                    p.elapsed_ms = start.elapsed().as_millis() as u64;
                });
            }
            let mtime_ms = meta_mtime_ms(&meta);
            let ctime_ms = meta_ctime_ms(&meta, mtime_ms);
            size_buckets.entry(meta.len()).or_default().push(Cand {
                path: entry.path().to_string_lossy().into_owned(),
                size: meta.len(),
                ctime_ms,
                mtime_ms,
                is_net: *is_net,
            });
        }
        if aborted.load(Ordering::Relaxed) {
            break;
        }
    }

    let stage1: Vec<Cand> = size_buckets.into_values().filter(|v| v.len() >= 2).flatten().collect();

    // 第 2 级：首尾 4KB Pre-hash（局域网 NAS 自适应 4 并发隐藏网络延迟，本地 8 并发）+ 本地物理硬链接排重
    let s2_total = stage1.len();
    let s2_done = AtomicUsize::new(0);
    update_progress(|p| {
        p.stage = "prehash".into();
        p.stage_label = "第 2/3 阶段：正在执行首尾 4KB 极速特征预筛…".into();
        p.scanned_files = scanned_files;
        p.skipped_denied_dirs = skipped_denied_dirs;
        p.matched_candidates = s2_total;
        p.processed_candidates = 0;
        p.elapsed_ms = start.elapsed().as_millis() as u64;
    });

    let s2_workers = if any_network { 4 } else { 8 };
    let mut prehashed = par_fold_limit(
        &stage1,
        s2_workers,
        Vec::new,
        |acc, c| {
            if aborted.load(Ordering::Relaxed) || MANUAL_CANCEL.load(Ordering::Relaxed) {
                aborted.store(true, Ordering::Relaxed);
                return;
            }
            if abort_on_input && get_user_idle_secs() < 4 {
                aborted.store(true, Ordering::Relaxed);
                return;
            }
            if let Some((ph, fid)) = compute_prehash_and_id(Path::new(&c.path), c.size, c.is_net) {
                acc.push((c.clone(), ph, fid));
            }
            let done = s2_done.fetch_add(1, Ordering::Relaxed) + 1;
            if done % 32 == 0 || done == s2_total {
                update_progress(|p| {
                    p.processed_candidates = done;
                    p.current_path = c.path.clone();
                    p.elapsed_ms = start.elapsed().as_millis() as u64;
                });
            }
        },
        |mut a, mut b| {
            a.append(&mut b);
            a
        },
    );
    prehashed.sort_by(|a, b| keeper_election_key(&a.0).cmp(&keeper_election_key(&b.0)));

    let mut seen_fids: HashSet<(u32, u64)> = HashSet::new();
    let mut pre_buckets: HashMap<(u64, [u8; 32]), Vec<Cand>> = HashMap::new();
    for (c, ph, fid) in prehashed {
        if let Some(id) = fid {
            if !seen_fids.insert(id) {
                continue;
            }
        }
        pre_buckets.entry((c.size, ph)).or_default().push(c);
    }

    let stage2: Vec<(Cand, [u8; 32])> = pre_buckets
        .into_iter()
        .filter(|(_, v)| v.len() >= 2)
        .flat_map(|((_, ph), v)| v.into_iter().map(move |c| (c, ph)))
        .collect();

    // 第 3 级：毫秒级增量哈希缓存 + 全量 BLAKE3（局域网 NAS 采用 2 并发 + 256KB 顺序流防机械盘寻道抖动）
    let s3_total = stage2.len();
    let s3_done = AtomicUsize::new(0);
    update_progress(|p| {
        p.stage = "fullhash".into();
        p.stage_label = "第 3/3 阶段：正在执行全量 BLAKE3 字节级精确比对…".into();
        p.matched_candidates = s3_total;
        p.processed_candidates = 0;
        p.elapsed_ms = start.elapsed().as_millis() as u64;
    });

    let old_cache = load_hash_cache();
    let hits = AtomicUsize::new(0);
    let s3_workers = if any_network { 2 } else { 8 };
    let full_hashed = par_fold_limit(
        &stage2,
        s3_workers,
        Vec::new,
        |acc, (c, ph)| {
            if aborted.load(Ordering::Relaxed) || MANUAL_CANCEL.load(Ordering::Relaxed) {
                aborted.store(true, Ordering::Relaxed);
                return;
            }
            let key = format!("{}|{}|{}", c.path.to_ascii_lowercase(), c.size, c.mtime_ms);
            if c.size <= 8192 {
                let hex: String = ph.iter().map(|b| format!("{b:02x}")).collect();
                acc.push((c.clone(), key, hex));
            } else if let Some(h) = old_cache.get(&key) {
                hits.fetch_add(1, Ordering::Relaxed);
                acc.push((c.clone(), key, h.clone()));
            } else if let Some(h) = compute_full_blake3(Path::new(&c.path), c.is_net, abort_on_input, &aborted) {
                acc.push((c.clone(), key, h));
            }
            let done = s3_done.fetch_add(1, Ordering::Relaxed) + 1;
            if done % 8 == 0 || done == s3_total {
                update_progress(|p| {
                    p.processed_candidates = done;
                    p.current_path = c.path.clone();
                    p.elapsed_ms = start.elapsed().as_millis() as u64;
                });
            }
        },
        |mut a, mut b| {
            a.append(&mut b);
            a
        },
    );

    let mut next_cache = if old_cache.len() > 50_000 {
        old_cache.into_iter().take(30_000).collect()
    } else {
        old_cache
    };
    let mut full_buckets: HashMap<(u64, String), Vec<Cand>> = HashMap::new();
    for (c, key, hex) in full_hashed {
        next_cache.insert(key, hex.clone());
        full_buckets.entry((c.size, hex)).or_default().push(c);
    }
    save_hash_cache(next_cache);

    if MANUAL_CANCEL.swap(false, Ordering::Relaxed) {
        return Err("已按您的指令停止本次查重扫描（已计算的文件哈希已自动缓存，下次扫描可直接秒级复用）。".into());
    }

    if aborted.load(Ordering::Relaxed) {
        let mut rep = load_dedup_report().unwrap_or_default();
        rep.interrupted_by_user = true;
        rep.scanned_at = format!("{} (检测到键鼠操作已无感暂停续存)", Local::now().format("%Y-%m-%d %H:%M:%S"));
        let _ = atomic_write_json(&report_path(), &rep);
        return Ok(rep);
    }

    let mut groups: Vec<DupGroup> = full_buckets
        .into_iter()
        .filter(|(_, v)| v.len() >= 2)
        .map(|((sz, hash), list)| build_dup_group(sz, hash, list))
        .collect();

    groups.sort_by(|a, b| b.reclaimable_bytes.cmp(&a.reclaimable_bytes));
    let has_network_files = any_network
        || groups
            .iter()
            .any(|g| g.files.iter().any(|f| is_network_path(Path::new(&f.path))));
    let total_wasted_bytes = groups.iter().map(|g| g.reclaimable_bytes).sum();
    let report = DedupReport {
        scanned_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        finished_ts: Local::now().timestamp(),
        duration_ms: start.elapsed().as_millis() as u64,
        trigger_mode: trigger_mode.into(),
        interrupted_by_user: false,
        scanned_files,
        cache_hits: hits.load(Ordering::Relaxed),
        skipped_denied_dirs,
        has_network_files,
        warnings,
        total_wasted_bytes,
        groups,
    };
    let _ = atomic_write_json(&report_path(), &report);
    Ok(report)
}

fn norm_file_key(p: &str) -> String {
    let cleaned = clean_win_path(p);
    if cleaned.starts_with(r"\\") || is_network_path(Path::new(&cleaned)) {
        return cleaned.replace('/', "\\").to_lowercase();
    }
    let resolved = fs::canonicalize(&cleaned)
        .map(|c| clean_win_path(&c.to_string_lossy()))
        .unwrap_or(cleaned);
    resolved.replace('/', "\\").to_lowercase()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeleteOutcome {
    LocalRecycled,
    NasDirectDeleted,
    PermissionDenied,
    SkippedOther,
}

pub(crate) fn apply_safe_dedup_delete_detailed(
    report: &mut DedupReport,
    selected_paths: &[String],
    excluded_raw: &[String],
    batch_deleter: impl Fn(&[String]) -> HashMap<String, DeleteOutcome>,
) -> (u64, usize, usize, usize, usize) {
    let want: HashSet<String> = selected_paths.iter().map(|s| norm_file_key(s)).collect();
    let excluded = parse_excluded(excluded_raw);
    let mut skipped_guard = 0usize;
    let unchanged = |p: &str, sz: u64, mt_ms: i64| -> bool {
        fs::metadata(p).ok().map_or(false, |m| m.len() == sz && meta_mtime_ms(&m) == mt_ms)
    };

    // 第 1 步：逐组严守「最新白名单保护 + 每组必留 >=1 份未篡改原件 + 毫秒级 TOCTOU 未编辑」三重安全锁
    let mut approved: Vec<(usize, DupFileItem, u64)> = Vec::new();
    for (gi, g) in report.groups.iter_mut().enumerate() {
        let mut survivors = g
            .files
            .iter()
            .filter(|f| {
                (!want.contains(&norm_file_key(&f.path)) || is_excluded(Path::new(&f.path), &excluded))
                    && unchanged(&f.path, g.size_bytes, f.modified_ts)
            })
            .count();
        let mut kept = Vec::with_capacity(g.files.len());
        for f in g.files.drain(..) {
            if !want.contains(&norm_file_key(&f.path)) {
                if Path::new(&f.path).exists() {
                    kept.push(f);
                }
                continue;
            }
            if is_excluded(Path::new(&f.path), &excluded) {
                skipped_guard += 1;
                kept.push(f);
                continue;
            }
            if survivors == 0 {
                survivors += 1;
                skipped_guard += 1;
                kept.push(f);
                continue;
            }
            if !unchanged(&f.path, g.size_bytes, f.modified_ts) {
                skipped_guard += 1;
                kept.push(f);
                continue;
            }
            approved.push((gi, f, g.size_bytes));
        }
        g.files = kept;
    }

    // 第 2 步：本机文件走 Windows 回收站，局域网 NAS 文件走模式 B 直接按当前凭据账号权限删除（只读无权限文件自动安全保留跳过）
    let paths_to_del: Vec<String> = approved.iter().map(|(_, f, _)| f.path.clone()).collect();
    let outcomes = if paths_to_del.is_empty() {
        HashMap::new()
    } else {
        batch_deleter(&paths_to_del)
    };

    let (mut freed_bytes, mut deleted_count, mut nas_deleted_count, mut perm_denied_count) =
        (0u64, 0usize, 0usize, 0usize);
    for (gi, f, sz) in approved {
        match outcomes.get(&f.path).copied().unwrap_or(DeleteOutcome::SkippedOther) {
            DeleteOutcome::LocalRecycled => {
                freed_bytes += sz;
                deleted_count += 1;
            }
            DeleteOutcome::NasDirectDeleted => {
                freed_bytes += sz;
                deleted_count += 1;
                nas_deleted_count += 1;
            }
            DeleteOutcome::PermissionDenied => {
                perm_denied_count += 1;
                skipped_guard += 1;
                report.groups[gi].files.push(f);
            }
            DeleteOutcome::SkippedOther => {
                skipped_guard += 1;
                report.groups[gi].files.push(f);
            }
        }
    }

    for g in &mut report.groups {
        g.files.sort_by_key(|f| (f.modified_ts, f.created_ts));
        if !g.files.iter().any(|f| f.is_keeper) {
            if let Some(first) = g.files.first_mut() {
                first.is_keeper = true;
                first.suggested_remove = false;
            }
        }
        g.reclaimable_bytes = g.size_bytes.saturating_mul(g.files.len().saturating_sub(1) as u64);
    }
    report.groups.retain(|g| g.files.len() >= 2);
    report.has_network_files = report
        .groups
        .iter()
        .any(|g| g.files.iter().any(|f| is_network_path(Path::new(&f.path))));
    report.total_wasted_bytes = report.groups.iter().map(|g| g.reclaimable_bytes).sum();
    (freed_bytes, deleted_count, nas_deleted_count, perm_denied_count, skipped_guard)
}

#[cfg(test)]
pub(crate) fn apply_safe_dedup_delete(
    report: &mut DedupReport,
    selected_paths: &[String],
    excluded_raw: &[String],
    batch_deleter: impl Fn(&[String]) -> HashSet<String>,
) -> (u64, usize, usize) {
    let (freed, deleted, _, _, skipped) =
        apply_safe_dedup_delete_detailed(report, selected_paths, excluded_raw, |ps| {
            let ok = batch_deleter(ps);
            ps.iter()
                .map(|p| {
                    (
                        p.clone(),
                        if ok.contains(p) { DeleteOutcome::LocalRecycled } else { DeleteOutcome::SkippedOther },
                    )
                })
                .collect()
        });
    (freed, deleted, skipped)
}

fn batch_delete_local_and_nas(paths: &[String]) -> HashMap<String, DeleteOutcome> {
    let mut out = HashMap::with_capacity(paths.len());
    let mut local_paths: Vec<String> = Vec::new();
    let mut nas_paths: Vec<String> = Vec::new();

    for p in paths {
        if is_network_path(Path::new(p)) {
            nas_paths.push(p.clone());
        } else {
            local_paths.push(p.clone());
        }
    }

    // 1) 本机磁盘文件：批量移入 Windows 回收站
    for chunk in local_paths.chunks(80) {
        if trash::delete_all(chunk).is_ok() {
            for p in chunk {
                out.insert(p.clone(), DeleteOutcome::LocalRecycled);
            }
        } else {
            for p in chunk {
                let res = if trash::delete(p).is_ok() {
                    DeleteOutcome::LocalRecycled
                } else {
                    DeleteOutcome::SkippedOther
                };
                out.insert(p.clone(), res);
            }
        }
    }

    // 2) 局域网 NAS 文件（模式 B）：唤醒系统 Windows 凭据后直接执行删除（不强改只读属性，严格遵循当前凭据账号在 NAS 上的服务端权限）
    if !nas_paths.is_empty() {
        let mut woken_shares = HashSet::new();
        for p in &nas_paths {
            let key = clean_win_path(p).to_ascii_lowercase();
            let share_prefix = key.split('\\').take(4).collect::<Vec<_>>().join("\\");
            if woken_shares.insert(share_prefix) {
                let _ = ensure_smb_share_connected(p);
            }
        }
        let nas_res = par_fold_limit(
            &nas_paths,
            4,
            Vec::new,
            |acc, p| {
                let clean_p = clean_win_path(p);
                let mut target = PathBuf::from(&clean_p);
                if !target.exists() {
                    if let Some(unc) = resolve_mapped_drive_to_unc(&clean_p) {
                        let ub = PathBuf::from(unc);
                        if ub.exists() {
                            target = ub;
                        }
                    }
                }
                let status = if fs::metadata(&target).map_or(false, |m| m.permissions().readonly()) {
                    // 严格保护 NAS 上带只读属性 (FILE_ATTRIBUTE_READONLY) 的归档文件，防止 Rust 标准库 POSIX 删除标志绕过只读保护
                    DeleteOutcome::PermissionDenied
                } else {
                    match fs::remove_file(&target) {
                        Ok(()) => DeleteOutcome::NasDirectDeleted,
                        Err(e)
                            if e.kind() == ErrorKind::PermissionDenied
                                || matches!(e.raw_os_error(), Some(5 | 19)) =>
                        {
                            DeleteOutcome::PermissionDenied
                        }
                        Err(_) => DeleteOutcome::SkippedOther,
                    }
                };
                acc.push((p.clone(), status));
            },
            |mut a, mut b| {
                a.append(&mut b);
                a
            },
        );
        for (p, st) in nas_res {
            out.insert(p, st);
        }
    }

    out
}

pub fn trash_duplicate_files(selected_paths: &[String]) -> Result<DedupDeleteResult, String> {
    let mut report = load_dedup_report().ok_or("尚无查重报告，请先执行一次查重扫描")?;
    if selected_paths.is_empty() {
        return Ok(DedupDeleteResult {
            freed_bytes: 0,
            deleted_count: 0,
            nas_deleted_count: 0,
            permission_denied_count: 0,
            skipped_modified_or_protected: 0,
            report,
        });
    }
    let app_cfg = load_config();
    let (freed_bytes, deleted_count, nas_deleted_count, permission_denied_count, skipped_guard) =
        apply_safe_dedup_delete_detailed(
            &mut report,
            selected_paths,
            &app_cfg.excluded_paths,
            batch_delete_local_and_nas,
        );
    let _ = atomic_write_json(&report_path(), &report);
    if deleted_count > 0 {
        let local_cnt = deleted_count.saturating_sub(nas_deleted_count);
        let rule_name = if nas_deleted_count > 0 && local_cnt > 0 {
            "重复文件查重清理（本机回收站 + NAS直接删除）"
        } else if nas_deleted_count > 0 {
            "局域网 NAS 重复文件查重清理（按凭据权限直删）"
        } else {
            "重复文件查重清理（移入回收站）"
        };
        let _ = append_history(CleanReport {
            finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            duration_ms: 0,
            trigger_mode: "dedup_clean".into(),
            freed_bytes,
            deleted_count,
            skipped_count: skipped_guard,
            skipped_running_rules: vec![],
            use_recycle_bin: nas_deleted_count == 0,
            details: vec![RuleCleanDetail {
                rule_id: "dedup".into(),
                rule_name: rule_name.into(),
                freed_bytes,
                deleted_count,
                skipped_count: skipped_guard,
            }],
        });
    }
    Ok(DedupDeleteResult {
        freed_bytes,
        deleted_count,
        nas_deleted_count,
        permission_denied_count,
        skipped_modified_or_protected: skipped_guard,
        report,
    })
}

pub fn get_dedup_overview() -> DedupOverview {
    let mut cfg = load_config();
    // 自动治愈旧版本配置中可能被误截断成 UNC\192.168.x.x\... 的历史路径
    let mut healed = false;
    for d in &mut cfg.dedup.scan_dirs {
        let c = clean_win_path(d);
        if c != *d {
            *d = c;
            healed = true;
        }
    }
    if healed {
        let _ = crate::models::save_config(&cfg);
    }

    let up = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".into());
    let mut presets: Vec<DedupPresetDir> = [
        ("系统「下载」目录", format!("{up}\\Downloads")),
        ("微信接收文件目录", format!("{up}\\Documents\\WeChat Files")),
        ("新版微信文件目录", format!("{up}\\Documents\\xwechat_files")),
        ("企业微信接收文件目录", format!("{up}\\Documents\\WXWork")),
        ("系统「桌面」目录", format!("{up}\\Desktop")),
    ]
    .into_iter()
    .filter(|(_, p)| Path::new(p).exists())
    .map(|(l, p)| DedupPresetDir { label: l.into(), path: p })
    .collect();

    let user = current_user_slug();
    for d in Disks::new_with_refreshed_list().iter() {
        let mp = d.mount_point();
        for (bk, tag) in [
            (mp.join("资料备份").join(&user), format!("资料备份\\{user}")),
            (mp.join(format!("资料备份_{user}")), format!("资料备份_{user}")),
            (mp.join("资料备份"), "资料备份".to_string()),
        ] {
            if bk.exists() {
                presets.push(DedupPresetDir {
                    label: format!("{} {tag}总目录", mp.to_string_lossy()),
                    path: bk.to_string_lossy().into_owned(),
                });
                for (sub, lbl) in [("下载", "下载"), ("文档\\WeChat Files", "微信文件"), ("文档\\WXWork", "企微文件")] {
                    let sp = bk.join(sub);
                    if sp.exists() {
                        presets.push(DedupPresetDir {
                            label: format!("{} {tag}\\{lbl}", mp.to_string_lossy()),
                            path: sp.to_string_lossy().into_owned(),
                        });
                    }
                }
            }
        }
    }

    // 自动探测并展示本机已挂载的局域网 NAS 映射网络盘（如 Z:\ -> \\192.168.76.252\...）
    for (drive, unc) in list_mounted_network_drives() {
        let lbl = if unc.is_empty() {
            format!("🌐 网络映射盘 {drive}")
        } else {
            format!("🌐 NAS 映射盘 {drive} ({unc})")
        };
        presets.push(DedupPresetDir { label: lbl, path: drive });
    }

    let mut seen_canon = HashSet::new();
    let mut unique_presets = Vec::new();
    for p in presets {
        let canon = if is_network_path(Path::new(&p.path)) {
            clean_win_path(&p.path)
        } else {
            fs::canonicalize(&p.path)
                .map(|c| clean_win_path(&c.to_string_lossy()))
                .unwrap_or_else(|_| clean_win_path(&p.path))
        };
        if seen_canon.insert(canon.trim_end_matches(['\\', '/']).to_ascii_lowercase()) {
            unique_presets.push(DedupPresetDir { label: p.label, path: canon });
        }
    }
    DedupOverview {
        config: cfg.dedup,
        task_exists_in_os: query_dedup_task_exists(),
        current_idle_secs: get_user_idle_secs(),
        presets: unique_presets,
        last_report: load_dedup_report(),
    }
}

pub fn run_headless_idle_dedup_probe() {
    let cfg = load_config();
    if !cfg.dedup.enabled || cfg.dedup.scan_dirs.is_empty() {
        return;
    }
    let now = Local::now();
    if !is_in_time_window(
        (now.hour() * 60 + now.minute()) as u16,
        cfg.dedup.window_all_day,
        &cfg.dedup.window_start,
        &cfg.dedup.window_end,
    ) {
        return;
    }
    if let Some(last) = load_dedup_report() {
        if !last.interrupted_by_user && (now.timestamp() - last.finished_ts) < 12 * 3600 {
            return;
        }
    }
    if get_user_idle_secs() < (cfg.dedup.idle_minutes.max(1) as u64) * 60 || is_cpu_busy() {
        return;
    }
    enter_background_io_mode();
    let _ = run_dedup_scan_with_exclusions(&cfg.dedup, &cfg.excluded_paths, true, "idle_auto");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_time_windows_and_suffix_detection() {
        assert!(is_in_time_window(12 * 60 + 30, false, "12:00", "13:30"));
        assert!(!is_in_time_window(15 * 60, false, "12:00", "13:30"));
        assert!(is_in_time_window(23 * 60 + 10, false, "22:00", "07:00"));
        assert!(is_in_time_window(1 * 60 + 45, false, "22:00", "07:00"));
        assert!(has_numbered_copy_suffix("桥梁总图(1)"));
        assert!(has_numbered_copy_suffix("可研报告（12）"));
        assert!(!has_numbered_copy_suffix("桥梁总图(正式施工版)"));
        for (f, cat) in [
            ("预算汇总表.xlsx", "office"),
            ("汇报材料.pptx", "office"),
            ("会议纪要.docx", "office"),
            ("公文草稿.wps", "office"),
            ("审图意见.pdf", "pdf_doc"),
            ("电子发票.ofd", "pdf_doc"),
            ("说明.txt", "pdf_doc"),
            ("现场航拍.JPG", "image"),
            ("效果图.psd", "image"),
            ("手机照片.heic", "image"),
            ("无人机巡检.mp4", "video"),
            ("会议录屏.mkv", "video"),
            ("动画演示.mov", "video"),
            ("现场录音.m4a", "audio"),
            ("配音.mp3", "audio"),
            ("总平面图.dwg", "cad"),
            ("三维模型.rvt", "cad"),
            ("投标资料包.7z", "archive"),
            ("驱动安装.exe", "archive"),
            ("未知数据.bin", "other"),
        ] {
            assert_eq!(classify_group_category(f), cat, "分类断言失败: {f}");
        }
    }

    #[test]
    fn test_wechat_auto_check_ctrl_c_ctime_xref_guard_and_whitelist() {
        let grp_wx = build_dup_group(
            65536,
            "h1".into(),
            vec![
                Cand {
                    path: "D:\\资料备份\\文档\\WeChat Files\\wx1\\FileStorage\\File\\2026-12\\红线图.dwg".into(),
                    size: 65536,
                    ctime_ms: 1000,
                    mtime_ms: 1000,
                    is_net: false,
                },
                Cand {
                    path: "D:\\资料备份\\文档\\二院市政项目\\01-基础资料\\红线图.dwg".into(),
                    size: 65536,
                    ctime_ms: 5000,
                    mtime_ms: 1000,
                    is_net: false,
                },
            ],
        );
        assert!(grp_wx.files[0].is_earliest && grp_wx.files[0].suggested_remove);
        assert!(grp_wx.files[1].is_keeper && !grp_wx.files[1].suggested_remove);

        let grp_all_wx = build_dup_group(
            32768,
            "h2".into(),
            vec![
                Cand {
                    path: "C:\\Users\\A\\Documents\\WeChat Files\\u\\FileStorage\\File\\2026-11\\通知.pdf".into(),
                    size: 32768,
                    ctime_ms: 1000,
                    mtime_ms: 1000,
                    is_net: false,
                },
                Cand {
                    path: "C:\\Users\\A\\Documents\\WeChat Files\\u\\FileStorage\\File\\2026-12\\通知.pdf".into(),
                    size: 32768,
                    ctime_ms: 9000,
                    mtime_ms: 9000,
                    is_net: false,
                },
            ],
        );
        assert!(grp_all_wx.files[0].is_keeper && !grp_all_wx.files[0].suggested_remove);
        assert!(grp_all_wx.files[1].suggested_remove);

        let grp_xref = build_dup_group(
            40960,
            "h3".into(),
            vec![
                Cand {
                    path: "E:\\B\\院标图框.dwg".into(),
                    size: 40960,
                    ctime_ms: 8000,
                    mtime_ms: 2000,
                    is_net: false,
                },
                Cand {
                    path: "D:\\项目A\\底图\\院标图框.dwg".into(),
                    size: 40960,
                    ctime_ms: 2000,
                    mtime_ms: 2000,
                    is_net: false,
                },
            ],
        );
        assert_eq!(grp_xref.files[0].path, "D:\\项目A\\底图\\院标图框.dwg");
        assert!(grp_xref.files[0].is_keeper && grp_xref.files[0].is_earliest);
        assert!(!grp_xref.files[1].suggested_remove);

        let tmp = std::env::temp_dir().join(format!("oc_dedup_v061_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("proj")).unwrap();
        fs::create_dir_all(tmp.join("protected_secret")).unwrap();
        // 同时验证群晖/威联通 NAS #snapshot 与 #recycle 目录自动跳过绝不产生伪重复！
        fs::create_dir_all(tmp.join("proj").join("#snapshot").join("daily_2026")).unwrap();
        fs::create_dir_all(tmp.join("proj").join("#recycle")).unwrap();

        let payload = vec![0x5Au8; 24 * 1024];
        let f1 = tmp.join("proj").join("详图.dwg");
        let f2 = tmp.join("proj").join("详图(1).dwg");
        let f_whitelisted = tmp.join("protected_secret").join("详图_涉密备份.dwg");
        let f_snap = tmp.join("proj").join("#snapshot").join("daily_2026").join("详图.dwg");
        let f_rec = tmp.join("proj").join("#recycle").join("详图_已删.dwg");
        fs::write(&f1, &payload).unwrap();
        fs::write(&f2, &payload).unwrap();
        fs::write(&f_whitelisted, &payload).unwrap();
        fs::write(&f_snap, &payload).unwrap();
        fs::write(&f_rec, &payload).unwrap();

        let cfg = DedupConfig {
            enabled: true,
            scan_dirs: vec![tmp.to_string_lossy().into_owned()],
            min_size_kb: 16,
            ..Default::default()
        };
        let exclusions = vec![tmp.join("protected_secret").to_string_lossy().into_owned()];
        let mut rep = run_dedup_scan_with_exclusions(&cfg, &exclusions, false, "manual").unwrap();
        assert_eq!(rep.groups.len(), 1);
        assert_eq!(rep.groups[0].files.len(), 2, "#snapshot / #recycle 与白名单目录必须全部被豁免！");

        let all_paths: Vec<String> = rep.groups[0].files.iter().map(|f| f.path.clone()).collect();
        let (freed, deleted, skipped) = apply_safe_dedup_delete(&mut rep, &all_paths, &exclusions, |ps| {
            ps.iter().filter(|p| fs::remove_file(p).is_ok()).cloned().collect()
        });
        assert_eq!(deleted, 1);
        assert_eq!(skipped, 1);
        assert_eq!(freed, 24 * 1024);
        assert!(f1.exists() ^ f2.exists());
        assert!(f_whitelisted.exists());

        #[cfg(target_os = "windows")]
        {
            let junc_root = tmp.join("migrated_downloads_junction");
            junction::create(&tmp.join("proj"), &junc_root).unwrap();
            let j_cfg = DedupConfig {
                enabled: true,
                scan_dirs: vec![junc_root.to_string_lossy().into_owned()],
                min_size_kb: 16,
                ..Default::default()
            };
            fs::write(&f1, &payload).unwrap();
            fs::write(&f2, &payload).unwrap();
            let rep_j = run_dedup_scan_with_exclusions(&j_cfg, &[], false, "manual").unwrap();
            assert_eq!(rep_j.groups.len(), 1, "传入 Junction 根目录查重必须能穿透发现重复文件！");

            let pdf_payload = vec![0x77u8; 20 * 1024];
            fs::write(tmp.join("proj").join("规范.pdf"), &pdf_payload).unwrap();
            fs::write(tmp.join("proj").join("规范(1).pdf"), &pdf_payload).unwrap();
            let skip_cad_cfg = DedupConfig { skip_cad_drawings: true, ..j_cfg };
            let rep_skip = run_dedup_scan_with_exclusions(&skip_cad_cfg, &[], false, "manual").unwrap();
            assert_eq!(rep_skip.groups.len(), 1);
            assert_eq!(rep_skip.groups[0].category, "pdf_doc");

            let _ = junction::delete(&junc_root);
            let _ = fs::remove_dir(&junc_root);
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_nas_unc_share_scan_and_mode_b_readonly_permission_guard() {
        // 1) 验证裸填 NAS IP（未带共享名）时给出精准中文引导，绝不静默 0 反应
        let bare_err = dedup_roots(&[r"\\192.168.76.252".to_string()]).unwrap_err();
        assert!(bare_err.contains("共享文件夹"));

        // 2) 验证模式 B 删除遇到只读权限（PermissionDenied）文件时自动安全保留并精确统计 permission_denied_count！
        let tmp = std::env::temp_dir().join(format!("oc_nas_sim_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let nas_dir = tmp.join("nas_share");
        fs::create_dir_all(&nas_dir).unwrap();
        let data = vec![0xA5u8; 32 * 1024];
        let orig = nas_dir.join("施工总说明.docx");
        let writable_dup = nas_dir.join("施工总说明(1).docx");
        let readonly_dup = nas_dir.join("施工总说明(2).docx");
        fs::write(&orig, &data).unwrap();
        fs::write(&writable_dup, &data).unwrap();
        fs::write(&readonly_dup, &data).unwrap();

        let cfg = DedupConfig {
            enabled: true,
            scan_dirs: vec![nas_dir.to_string_lossy().into_owned()],
            min_size_kb: 16,
            ..Default::default()
        };
        let mut rep = run_dedup_scan_with_exclusions(&cfg, &[], false, "manual").unwrap();
        assert_eq!(rep.groups.len(), 1);
        assert_eq!(rep.groups[0].files.len(), 3);

        let ro_str = readonly_dup.to_string_lossy().into_owned();
        let ro_key = norm_file_key(&ro_str);
        let wr_str = writable_dup.to_string_lossy().into_owned();
        let (freed, deleted, nas_del, perm_denied, skipped) = apply_safe_dedup_delete_detailed(
            &mut rep,
            &[wr_str.clone(), ro_str.clone()],
            &[],
            |ps| {
                ps.iter()
                    .map(|p| {
                        if norm_file_key(p) == ro_key {
                            (p.clone(), DeleteOutcome::PermissionDenied)
                        } else {
                            let _ = fs::remove_file(p);
                            (p.clone(), DeleteOutcome::NasDirectDeleted)
                        }
                    })
                    .collect()
            },
        );
        assert_eq!(deleted, 1);
        assert_eq!(nas_del, 1);
        assert_eq!(perm_denied, 1);
        assert_eq!(skipped, 1);
        assert_eq!(freed, 32 * 1024);
        assert!(orig.exists(), "原文件必须留存");
        assert!(!writable_dup.exists(), "有删除权限的 NAS 副本应被直接清理");
        assert!(readonly_dup.exists(), "只读无删除权限的 NAS 副本必须安全原位保留");
        assert_eq!(rep.groups.len(), 1);
        assert_eq!(rep.groups[0].files.len(), 2);

        // 3) 64 位 Windows 真机真实 SMB 网络协议栈端到端测试（通过 \\127.0.0.1\<共享名> 走真实 LanmanWorkstation SMB 重定向器！）
        #[cfg(target_os = "windows")]
        {
            let share_name = format!("OcNasTest{}", std::process::id());
            let share_created = std::process::Command::new("net")
                .args([
                    "share",
                    &format!("{share_name}={}", nas_dir.display()),
                    "/GRANT:Everyone,FULL",
                ])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);

            // 若当前运行器开启了 Server 服务则直接测 \\127.0.0.1\OcNasTest，否则回退验证 \\127.0.0.1\C$ 管理共享
            let unc_test_dir = if share_created {
                Some(format!(r"\\127.0.0.1\{share_name}"))
            } else {
                let s = nas_dir.to_string_lossy();
                if s.len() > 3 && s.as_bytes()[1] == b':' {
                    let drive_ch = s.chars().next().unwrap();
                    let candidate = format!(r"\\127.0.0.1\{drive_ch}$\{}", &s[3..]);
                    fs::read_dir(&candidate).is_ok().then_some(candidate)
                } else {
                    None
                }
            };

            if let Some(unc_dir) = unc_test_dir {
                // 写入一份可读写目录副本 + 一份位于无删除权限子目录（icacls 拒绝 DC 子项删除与 DE 删除，精准复现 NAS 只读部门文件夹）的副本
                let ro_subdir = nas_dir.join("只读归档区");
                fs::create_dir_all(&ro_subdir).unwrap();
                let smb_orig = nas_dir.join("桥梁计算书.pdf");
                let smb_dup_del = nas_dir.join("桥梁计算书_副本.pdf");
                let smb_ro = ro_subdir.join("桥梁计算书(1).pdf");
                let pdf_bytes = vec![0x3Cu8; 28 * 1024];
                fs::write(&smb_orig, &pdf_bytes).unwrap();
                fs::write(&smb_dup_del, &pdf_bytes).unwrap();
                fs::write(&smb_ro, &pdf_bytes).unwrap();
                let acl_denied = std::process::Command::new("icacls")
                    .args([
                        &ro_subdir.to_string_lossy().into_owned(),
                        "/deny",
                        "*S-1-1-0:(OI)(CI)(DE,DC,WD,AD)",
                    ])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false);

                // 同时验证即便传入曾被旧版截断坏的 "UNC\127.0.0.1\..." 也能自动治愈并走 SMB 扫出全部重复组！
                let broken_unc_input = format!("UNC\\{}", unc_dir.trim_start_matches('\\'));
                let smb_cfg = DedupConfig {
                    enabled: true,
                    scan_dirs: vec![broken_unc_input],
                    min_size_kb: 16,
                    ..Default::default()
                };
                let mut smb_rep = run_dedup_scan_with_exclusions(&smb_cfg, &[], false, "manual")
                    .expect("真实 Windows SMB UNC 路径查重必须成功！");
                assert!(smb_rep.has_network_files, "应准确识别为局域网 SMB/NAS 文件");
                let pdf_grp = smb_rep
                    .groups
                    .iter()
                    .find(|g| g.size_bytes == 28 * 1024)
                    .expect("必须通过 SMB 检出 PDF 重复组");
                assert_eq!(pdf_grp.files.len(), 3);

                let to_clean: Vec<String> = pdf_grp
                    .files
                    .iter()
                    .filter(|f| !f.is_keeper)
                    .map(|f| f.path.clone())
                    .collect();
                assert_eq!(to_clean.len(), 2);

                let (_, del_cnt, nas_cnt, denied_cnt, _) = apply_safe_dedup_delete_detailed(
                    &mut smb_rep,
                    &to_clean,
                    &[],
                    batch_delete_local_and_nas,
                );
                if acl_denied {
                    assert_eq!(del_cnt, 1, "可写 SMB 副本应成功直接删除");
                    assert_eq!(nas_cnt, 1, "应计入 NAS 直接删除计数");
                    assert_eq!(denied_cnt, 1, "无删除权限 SMB 子目录文件应返回 PermissionDenied 并安全保留");
                    let _ = std::process::Command::new("icacls")
                        .args([&ro_subdir.to_string_lossy().into_owned(), "/reset", "/T"])
                        .output();
                    assert!(smb_ro.exists(), "无删除权限 SMB 文件必须未被强删");
                } else {
                    assert_eq!(del_cnt, 2);
                    assert_eq!(nas_cnt, 2);
                }
            }

            if share_created {
                let _ = std::process::Command::new("net")
                    .args(["share", &share_name, "/delete", "/y"])
                    .output();
            }
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
