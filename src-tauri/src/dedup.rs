use crate::models::{
    append_history, atomic_write_json, load_config, resolve_data_dir, CleanReport, DedupConfig,
    DedupDeleteResult, DedupOverview, DedupPresetDir, DedupReport, DupFileItem, DupGroup,
    RuleCleanDetail,
};
use crate::scheduler::query_dedup_task_exists;
use crate::system::{
    current_user_slug, enter_background_io_mode, is_excluded, is_reparse_or_dehydrated, par_fold, parse_excluded,
};
use chrono::{Local, Timelike};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};
use sysinfo::{Disks, System};
use walkdir::WalkDir;

const CAD_CONFIG_EXTS: &[&str] = &["ctb", "stb", "pc3", "pmp", "shx", "vlx", "lsp", "fas", "arx", "lin", "pat"];
const CAD_DRAWING_EXTS: &[&str] = &["dwg", "dxf", "dwt", "dws", "rvt", "rfa", "skp", "dgn"];

#[derive(Serialize, Deserialize, Default)]
struct HashCacheStore { entries: HashMap<String, String> }

fn cache_path() -> PathBuf { resolve_data_dir().0.join("dedup_cache.json") }
fn report_path() -> PathBuf { resolve_data_dir().0.join("dedup_report.json") }

fn load_hash_cache() -> HashMap<String, String> {
    fs::read_to_string(cache_path()).ok().and_then(|s| serde_json::from_str::<HashCacheStore>(&s).ok()).map(|c| c.entries).unwrap_or_default()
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
    if all_day { return true; }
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

#[cfg(target_os = "windows")]
fn physical_file_id(file: &File) -> Option<(u32, u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
    unsafe {
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        if GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) != 0 {
            return Some((info.dwVolumeSerialNumber, ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64)));
        }
    }
    None
}

#[cfg(not(target_os = "windows"))]
fn physical_file_id(file: &File) -> Option<(u32, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(m) = file.metadata() { return Some((m.dev() as u32, m.ino())); }
    }
    None
}

fn read_chunk_exact_or_eof(f: &mut File, mut buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while !buf.is_empty() {
        match f.read(buf) {
            Ok(0) => break,
            Ok(n) => { total += n; buf = &mut buf[n..]; }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn compute_prehash_and_id(path: &Path, size: u64) -> Option<([u8; 32], Option<(u32, u64)>)> {
    let mut f = File::open(path).ok()?;
    let fid = physical_file_id(&f);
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

fn compute_full_blake3(path: &Path, abort_on_input: bool, aborted: &AtomicBool) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 65536];
    let mut chunks = 0usize;
    loop {
        if aborted.load(Ordering::Relaxed) { return None; }
        if abort_on_input && chunks > 0 && chunks % 64 == 0 && get_user_idle_secs() < 4 {
            aborted.store(true, Ordering::Relaxed);
            return None;
        }
        let n = f.read(&mut buf).ok()?;
        if n == 0 { break; }
        hasher.update(&buf[..n]);
        chunks += 1;
    }
    Some(hasher.finalize().to_hex().to_string())
}

pub fn has_numbered_copy_suffix(stem: &str) -> bool {
    let inner = stem.strip_suffix(')').and_then(|s| s.rsplit_once('(').map(|(_, n)| n))
        .or_else(|| stem.strip_suffix('）').and_then(|s| s.rsplit_once('（').map(|(_, n)| n)));
    inner.map_or(false, |n| {
        let t = n.trim();
        !t.is_empty() && t.len() <= 4 && t.bytes().all(|b| b.is_ascii_digit())
    })
}

/// 目录保护优先级（越小越优先保留）：0=正式项目/资料归档目录, 1=桌面, 2=微信/企微/QQ聊天接收区, 3=下载/Temp临时区
pub fn location_tier(path: &str) -> u8 {
    let p = format!("\\{}\\", path.replace('/', "\\").to_ascii_lowercase());
    if p.contains("\\downloads\\") || p.contains("\\下载\\") || p.contains("\\temp\\") || p.contains("\\tmp\\") { 3 }
    else if p.contains("\\wechat files\\") || p.contains("\\xwechat_files\\") || p.contains("\\wxwork\\")
        || p.contains("\\tencent files\\") || p.contains("\\filestorage\\") { 2 }
    else if p.contains("\\desktop\\") || p.contains("\\桌面\\") { 1 }
    else { 0 }
}

fn file_name_of(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

pub fn copy_suffix_rank(path: &str) -> u8 {
    let stem = Path::new(file_name_of(path)).file_stem().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default();
    if stem.contains(" - 副本") || stem.contains("副本") || stem.contains(" - copy") || stem.contains("_copy") || stem.ends_with(" copy") { 2 }
    else if has_numbered_copy_suffix(&stem) { 1 }
    else { 0 }
}

pub fn classify_group_category(path: &str) -> &'static str {
    let ext = Path::new(file_name_of(path)).extension().and_then(|e| e.to_str()).unwrap_or("");
    let any = |list: &[&str]| list.iter().any(|x| ext.eq_ignore_ascii_case(x));
    if any(CAD_DRAWING_EXTS)
        || any(CAD_CONFIG_EXTS)
        || any(&["rte", "nwd", "nwc", "nwf", "ifc", "3dm", "step", "stp", "iges", "igs", "stl", "obj", "fbx", "max", "prt", "sldprt", "sldasm", "slddrw"])
    {
        "cad"
    } else if any(&[
        "doc", "docx", "docm", "dot", "dotx", "wps", "wpt",
        "xls", "xlsx", "xlsm", "xlsb", "xlt", "xltx", "et", "ett", "csv",
        "ppt", "pptx", "pptm", "pps", "ppsx", "pot", "potx", "dps", "dpt",
        "rtf", "odt", "ods", "odp", "vsd", "vsdx", "mpp", "one", "xmind", "mmap",
    ]) {
        "office"
    } else if any(&[
        "pdf", "ofd", "caj", "epub", "mobi", "chm", "txt", "md", "log",
        "xml", "json", "yaml", "yml", "ini", "html", "htm", "mht", "mhtml",
    ]) {
        "pdf_doc"
    } else if any(&[
        "jpg", "jpeg", "png", "gif", "bmp", "webp", "heic", "heif", "avif", "ico", "jfif",
        "tif", "tiff", "psd", "psb", "ai", "eps", "svg", "cdr", "indd",
        "raw", "cr2", "cr3", "nef", "arw", "dng", "tga", "exr",
    ]) {
        "image"
    } else if any(&[
        "mp4", "mov", "mkv", "avi", "wmv", "flv", "webm", "m4v", "mpg", "mpeg",
        "3gp", "ts", "mts", "m2ts", "rm", "rmvb", "vob", "ogv", "asf", "f4v", "swf",
    ]) {
        "video"
    } else if any(&[
        "mp3", "wav", "flac", "aac", "m4a", "ogg", "wma", "ape", "opus", "amr", "aiff", "mid", "midi", "pcm",
    ]) {
        "audio"
    } else if any(&[
        "zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "zst", "cab",
        "iso", "dmg", "img", "wim", "gho", "exe", "msi", "msix", "appx", "apk", "bat", "cmd",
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
    (location_tier(&c.path), copy_suffix_rank(&c.path), c.mtime_ms, c.ctime_ms, c.path.len(), c.path.as_str())
}

fn is_forbidden_system_root(canon_lower: &str) -> bool {
    let clean = canon_lower.trim_end_matches(['\\', '/']);
    clean.starts_with("\\\\")
        || matches!(clean, "c:" | "c:\\windows" | "c:\\program files" | "c:\\program files (x86)" | "c:\\programdata")
        || clean.starts_with("c:\\windows\\")
        || clean.starts_with("c:\\program files\\")
        || clean.starts_with("c:\\program files (x86)\\")
}

fn dedup_roots(raw_dirs: &[String]) -> Result<Vec<PathBuf>, String> {
    let mut roots: Vec<(String, PathBuf)> = Vec::new();
    for raw in raw_dirs {
        let trimmed = raw.trim();
        if trimmed.is_empty() { continue; }
        let fixed_drive = if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' { format!("{trimmed}\\") } else { trimmed.to_string() };
        let norm_in = if cfg!(windows) { PathBuf::from(fixed_drive.replace('/', "\\")) } else { PathBuf::from(fixed_drive) };
        if norm_in.to_string_lossy().starts_with("\\\\") {
            return Err("网络共享路径不支持移入本地回收站保护，请仅选择本机磁盘文件夹。".into());
        }
        if !norm_in.exists() { continue; }
        let canon = fs::canonicalize(&norm_in).unwrap_or_else(|_| norm_in.clone());
        let resolved_str = canon.to_string_lossy().trim_start_matches(r"\\?\").to_string();
        let clean = resolved_str.trim_end_matches(['\\', '/']).to_ascii_lowercase();
        if is_forbidden_system_root(&clean) {
            return Err("为保护系统与软件正常运行，禁止对 C 盘根目录、Windows 或 Program Files 系统目录查重；请选择下载、桌面、微信接收目录或资料备份文件夹。".into());
        }
        // 返回解析后的真实物理目录（确保用户传入迁移后的 C:\Users\...\Downloads 目录软链接/Junction 时能正常穿透展开查重！）
        let real_path = if resolved_str.ends_with(':') { PathBuf::from(format!("{resolved_str}\\")) } else { PathBuf::from(&resolved_str) };
        roots.push((format!("{clean}{}", std::path::MAIN_SEPARATOR), real_path));
    }
    roots.sort_by(|a, b| a.0.len().cmp(&b.0.len()));
    let mut pruned: Vec<(String, PathBuf)> = Vec::new();
    for (k, p) in roots {
        if !pruned.iter().any(|(pk, _)| k.starts_with(pk)) { pruned.push((k, p)); }
    }
    Ok(pruned.into_iter().map(|(_, p)| p).collect())
}

fn meta_mtime_ms(m: &fs::Metadata) -> i64 {
    m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis() as i64)
}
fn meta_ctime_ms(m: &fs::Metadata, fallback_mtime: i64) -> i64 {
    m.created().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_millis() as i64).filter(|&v| v > 0).unwrap_or(fallback_mtime)
}

#[derive(Clone)]
struct Cand { path: String, size: u64, ctime_ms: i64, mtime_ms: i64 }

fn build_dup_group(size_bytes: u64, hash: String, mut list: Vec<Cand>) -> DupGroup {
    let min_time = list.iter().map(|c| (c.mtime_ms, c.ctime_ms)).min().unwrap_or((0, 0));
    let keeper_path = list.iter().min_by(|a, b| keeper_election_key(a).cmp(&keeper_election_key(b)))
        .map(|c| c.path.clone()).unwrap_or_default();
    let keeper_tier = location_tier(&keeper_path);
    let keeper_parent = parent_norm(&keeper_path);
    let category = classify_group_category(&keeper_path).to_string();

    // 组内按时间从早到晚直观展示（同毫秒时保底原件排最前）
    list.sort_by(|a, b| {
        (a.mtime_ms, a.ctime_ms, a.path != keeper_path, location_tier(&a.path), copy_suffix_rank(&a.path), a.path.len())
            .cmp(&(b.mtime_ms, b.ctime_ms, b.path != keeper_path, location_tier(&b.path), copy_suffix_rank(&b.path), b.path.len()))
    });

    let mut earliest_tagged = false;
    let files: Vec<DupFileItem> = list.into_iter().map(|c| {
        let is_keeper = c.path == keeper_path;
        let is_earliest = !earliest_tagged && (c.mtime_ms, c.ctime_ms) == min_time;
        if is_earliest { earliest_tagged = true; }

        let fname = file_name_of(&c.path);
        let ext = Path::new(fname).extension().and_then(|e| e.to_str()).unwrap_or("");
        let tier = location_tier(&c.path);
        let suf = copy_suffix_rank(&c.path);
        let same_dir = parent_norm(&c.path) == keeper_parent;

        let (suggested_remove, role_tag) = if is_keeper {
            let tag = if is_earliest { "最早原文件" }
                else if keeper_tier == 0 { "正式目录留存" }
                else if keeper_tier == 1 { "桌面留存原件" }
                else { "保底留存原件" };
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
        DupFileItem { path: c.path, name, created_ts: c.ctime_ms, modified_ts: c.mtime_ms, is_keeper, is_earliest, suggested_remove, role_tag }
    }).collect();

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
    let roots = dedup_roots(&cfg.scan_dirs)?;
    if roots.is_empty() { return Err("请先添加至少一个有效查重文件夹".into()); }
    let excluded = parse_excluded(excluded_raw);

    let start = Instant::now();
    let min_bytes = cfg.min_size_kb.max(1) * 1024;
    let aborted = AtomicBool::new(false);

    // 第 1 级：纯目录元数据遍历按字节分组 + 全局白名单联动豁免 + 可选跳过 CAD 图纸
    let mut size_buckets: HashMap<u64, Vec<Cand>> = HashMap::new();
    let mut scanned_files = 0usize;
    for root in &roots {
        if is_excluded(root, &excluded) { continue; }
        let walker = WalkDir::new(root).follow_links(false).into_iter().filter_entry(|e| {
            if is_excluded(e.path(), &excluded) { return false; }
            if !e.file_type().is_dir() || e.depth() == 0 { return true; }
            let n = e.file_name().to_string_lossy();
            !["$recycle.bin", "system volume information", "config.msi", "recovery", "msocache", "$extend", "windows", "program files", "program files (x86)", "appdata", "node_modules", ".git", "officeclean_data"]
                .iter().any(|sk| n.eq_ignore_ascii_case(sk))
        });
        for entry in walker.flatten() {
            if abort_on_input && scanned_files > 0 && scanned_files % 512 == 0 && get_user_idle_secs() < 4 {
                aborted.store(true, Ordering::Relaxed); break;
            }
            if !entry.file_type().is_file() { continue; }
            if cfg.skip_cad_drawings && entry.path().extension().and_then(|e| e.to_str())
                .map_or(false, |ext| CAD_DRAWING_EXTS.iter().any(|x| ext.eq_ignore_ascii_case(x))) { continue; }
            let Ok(meta) = entry.metadata() else { continue };
            if meta.len() < min_bytes || is_reparse_or_dehydrated(&meta) { continue; }
            scanned_files += 1;
            let mtime_ms = meta_mtime_ms(&meta);
            let ctime_ms = meta_ctime_ms(&meta, mtime_ms);
            size_buckets.entry(meta.len()).or_default().push(Cand {
                path: entry.path().to_string_lossy().into_owned(), size: meta.len(), ctime_ms, mtime_ms,
            });
        }
        if aborted.load(Ordering::Relaxed) { break; }
    }

    let stage1: Vec<Cand> = size_buckets.into_values().filter(|v| v.len() >= 2).flatten().collect();

    // 第 2 级：8 核并行首尾 4KB Pre-hash + 确定性保底优先级排序后按内核物理 FileID 排重硬链接
    let mut prehashed = par_fold(&stage1, Vec::new, |acc, c| {
        if aborted.load(Ordering::Relaxed) { return; }
        if abort_on_input && get_user_idle_secs() < 4 { aborted.store(true, Ordering::Relaxed); return; }
        if let Some((ph, fid)) = compute_prehash_and_id(Path::new(&c.path), c.size) {
            acc.push((c.clone(), ph, fid));
        }
    }, |mut a, mut b| { a.append(&mut b); a });
    prehashed.sort_by(|a, b| keeper_election_key(&a.0).cmp(&keeper_election_key(&b.0)));

    let mut seen_fids: HashSet<(u32, u64)> = HashSet::new();
    let mut pre_buckets: HashMap<(u64, [u8; 32]), Vec<Cand>> = HashMap::new();
    for (c, ph, fid) in prehashed {
        if let Some(id) = fid { if !seen_fids.insert(id) { continue; } }
        pre_buckets.entry((c.size, ph)).or_default().push(c);
    }

    let stage2: Vec<(Cand, [u8; 32])> = pre_buckets.into_iter().filter(|(_, v)| v.len() >= 2)
        .flat_map(|((_, ph), v)| v.into_iter().map(move |c| (c, ph))).collect();

    // 第 3 级：毫秒级增量哈希缓存 + 64KB SIMD 流式全量 BLAKE3
    let old_cache = load_hash_cache();
    let hits = AtomicUsize::new(0);
    let full_hashed = par_fold(&stage2, Vec::new, |acc, (c, ph)| {
        if aborted.load(Ordering::Relaxed) { return; }
        let key = format!("{}|{}|{}", c.path.to_ascii_lowercase(), c.size, c.mtime_ms);
        if c.size <= 8192 {
            let hex: String = ph.iter().map(|b| format!("{b:02x}")).collect();
            acc.push((c.clone(), key, hex));
        } else if let Some(h) = old_cache.get(&key) {
            hits.fetch_add(1, Ordering::Relaxed);
            acc.push((c.clone(), key, h.clone()));
        } else if let Some(h) = compute_full_blake3(Path::new(&c.path), abort_on_input, &aborted) {
            acc.push((c.clone(), key, h));
        }
    }, |mut a, mut b| { a.append(&mut b); a });

    let mut next_cache = if old_cache.len() > 50_000 { old_cache.into_iter().take(30_000).collect() } else { old_cache };
    let mut full_buckets: HashMap<(u64, String), Vec<Cand>> = HashMap::new();
    for (c, key, hex) in full_hashed {
        next_cache.insert(key, hex.clone());
        full_buckets.entry((c.size, hex)).or_default().push(c);
    }
    save_hash_cache(next_cache);

    if aborted.load(Ordering::Relaxed) {
        let mut rep = load_dedup_report().unwrap_or_default();
        rep.interrupted_by_user = true;
        rep.scanned_at = format!("{} (检测到键鼠操作已无感暂停续存)", Local::now().format("%Y-%m-%d %H:%M:%S"));
        let _ = atomic_write_json(&report_path(), &rep);
        return Ok(rep);
    }

    let mut groups: Vec<DupGroup> = full_buckets.into_iter().filter(|(_, v)| v.len() >= 2)
        .map(|((sz, hash), list)| build_dup_group(sz, hash, list))
        .collect();

    groups.sort_by(|a, b| b.reclaimable_bytes.cmp(&a.reclaimable_bytes));
    let total_wasted_bytes = groups.iter().map(|g| g.reclaimable_bytes).sum();
    let report = DedupReport {
        scanned_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        finished_ts: Local::now().timestamp(),
        duration_ms: start.elapsed().as_millis() as u64,
        trigger_mode: trigger_mode.into(),
        interrupted_by_user: false,
        scanned_files,
        cache_hits: hits.load(Ordering::Relaxed),
        total_wasted_bytes,
        groups,
    };
    let _ = atomic_write_json(&report_path(), &report);
    Ok(report)
}

fn norm_file_key(p: &str) -> String {
    let resolved = fs::canonicalize(p.trim())
        .map(|c| c.to_string_lossy().into_owned())
        .unwrap_or_else(|_| p.trim().to_string());
    resolved.trim_start_matches(r"\\?\").replace('/', "\\").to_lowercase()
}

pub(crate) fn apply_safe_dedup_delete(
    report: &mut DedupReport,
    selected_paths: &[String],
    excluded_raw: &[String],
    batch_deleter: impl Fn(&[String]) -> HashSet<String>,
) -> (u64, usize, usize) {
    let want: HashSet<String> = selected_paths.iter().map(|s| norm_file_key(s)).collect();
    let excluded = parse_excluded(excluded_raw);
    let mut skipped_guard = 0usize;
    let unchanged = |p: &str, sz: u64, mt_ms: i64| -> bool {
        fs::metadata(p).ok().map_or(false, |m| m.len() == sz && meta_mtime_ms(&m) == mt_ms)
    };

    // 第 1 步：逐组严守「最新白名单保护 + 每组必留 >=1 份未篡改原件 + 毫秒级 TOCTOU 未编辑」三重安全锁
    let mut approved: Vec<(usize, DupFileItem, u64)> = Vec::new();
    for (gi, g) in report.groups.iter_mut().enumerate() {
        let mut survivors = g.files.iter().filter(|f| {
            (!want.contains(&norm_file_key(&f.path)) || is_excluded(Path::new(&f.path), &excluded))
                && unchanged(&f.path, g.size_bytes, f.modified_ts)
        }).count();
        let mut kept = Vec::with_capacity(g.files.len());
        for f in g.files.drain(..) {
            if !want.contains(&norm_file_key(&f.path)) {
                if Path::new(&f.path).exists() { kept.push(f); }
                continue;
            }
            if is_excluded(Path::new(&f.path), &excluded) { skipped_guard += 1; kept.push(f); continue; }
            if survivors == 0 { survivors += 1; skipped_guard += 1; kept.push(f); continue; }
            if !unchanged(&f.path, g.size_bytes, f.modified_ts) { skipped_guard += 1; kept.push(f); continue; }
            approved.push((gi, f, g.size_bytes));
        }
        g.files = kept;
    }

    // 第 2 步：分批聚合调用回收站（提速 100 倍），若有单个文件被占用或超出回收站单盘配额则退回原组保留
    let paths_to_del: Vec<String> = approved.iter().map(|(_, f, _)| f.path.clone()).collect();
    let deleted_set = if paths_to_del.is_empty() { HashSet::new() } else { batch_deleter(&paths_to_del) };

    let (mut freed_bytes, mut deleted_count) = (0u64, 0usize);
    for (gi, f, sz) in approved {
        if deleted_set.contains(&f.path) {
            freed_bytes += sz;
            deleted_count += 1;
        } else {
            skipped_guard += 1;
            report.groups[gi].files.push(f);
        }
    }

    for g in &mut report.groups {
        g.files.sort_by_key(|f| (f.modified_ts, f.created_ts));
        if !g.files.iter().any(|f| f.is_keeper) {
            if let Some(first) = g.files.first_mut() { first.is_keeper = true; first.suggested_remove = false; }
        }
        g.reclaimable_bytes = g.size_bytes.saturating_mul(g.files.len().saturating_sub(1) as u64);
    }
    report.groups.retain(|g| g.files.len() >= 2);
    report.total_wasted_bytes = report.groups.iter().map(|g| g.reclaimable_bytes).sum();
    (freed_bytes, deleted_count, skipped_guard)
}

fn batch_recycle_paths(paths: &[String]) -> HashSet<String> {
    let mut ok = HashSet::with_capacity(paths.len());
    for chunk in paths.chunks(80) {
        if trash::delete_all(chunk).is_ok() {
            ok.extend(chunk.iter().cloned());
        } else {
            for p in chunk {
                if trash::delete(p).is_ok() { ok.insert(p.clone()); }
            }
        }
    }
    ok
}

pub fn trash_duplicate_files(selected_paths: &[String]) -> Result<DedupDeleteResult, String> {
    let mut report = load_dedup_report().ok_or("尚无查重报告，请先执行一次查重扫描")?;
    if selected_paths.is_empty() {
        return Ok(DedupDeleteResult { freed_bytes: 0, deleted_count: 0, skipped_modified_or_protected: 0, report });
    }
    let app_cfg = load_config();
    let (freed_bytes, deleted_count, skipped_guard) = apply_safe_dedup_delete(&mut report, selected_paths, &app_cfg.excluded_paths, batch_recycle_paths);
    let _ = atomic_write_json(&report_path(), &report);
    if deleted_count > 0 {
        let _ = append_history(CleanReport {
            finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(), duration_ms: 0, trigger_mode: "dedup_clean".into(),
            freed_bytes, deleted_count, skipped_count: skipped_guard, skipped_running_rules: vec![], use_recycle_bin: true,
            details: vec![RuleCleanDetail { rule_id: "dedup".into(), rule_name: "重复文件查重清理（移入回收站）".into(), freed_bytes, deleted_count, skipped_count: skipped_guard }],
        });
    }
    Ok(DedupDeleteResult { freed_bytes, deleted_count, skipped_modified_or_protected: skipped_guard, report })
}

pub fn get_dedup_overview() -> DedupOverview {
    let cfg = load_config();
    let up = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".into());
    let mut presets: Vec<DedupPresetDir> = [
        ("系统「下载」目录", format!("{up}\\Downloads")),
        ("微信接收文件目录", format!("{up}\\Documents\\WeChat Files")),
        ("新版微信文件目录", format!("{up}\\Documents\\xwechat_files")),
        ("企业微信接收文件目录", format!("{up}\\Documents\\WXWork")),
        ("系统「桌面」目录", format!("{up}\\Desktop")),
    ].into_iter().filter(|(_, p)| Path::new(p).exists()).map(|(l, p)| DedupPresetDir { label: l.into(), path: p }).collect();

    let user = current_user_slug();
    for d in Disks::new_with_refreshed_list().iter() {
        let mp = d.mount_point();
        for (bk, tag) in [
            (mp.join("资料备份").join(&user), format!("资料备份\\{user}")),
            (mp.join(format!("资料备份_{user}")), format!("资料备份_{user}")),
            (mp.join("资料备份"), "资料备份".to_string()),
        ] {
            if bk.exists() {
                presets.push(DedupPresetDir { label: format!("{} {tag}总目录", mp.to_string_lossy()), path: bk.to_string_lossy().into_owned() });
                for (sub, lbl) in [("下载", "下载"), ("文档\\WeChat Files", "微信文件"), ("文档\\WXWork", "企微文件")] {
                    let sp = bk.join(sub);
                    if sp.exists() {
                        presets.push(DedupPresetDir { label: format!("{} {tag}\\{lbl}", mp.to_string_lossy()), path: sp.to_string_lossy().into_owned() });
                    }
                }
            }
        }
    }
    let mut seen_canon = HashSet::new();
    let mut unique_presets = Vec::new();
    for p in presets {
        let canon = fs::canonicalize(&p.path).map(|c| c.to_string_lossy().trim_start_matches(r"\\?\").to_string()).unwrap_or_else(|_| p.path.clone());
        if seen_canon.insert(canon.trim_end_matches(['\\', '/']).to_ascii_lowercase()) {
            unique_presets.push(DedupPresetDir { label: p.label, path: canon });
        }
    }
    DedupOverview { config: cfg.dedup, task_exists_in_os: query_dedup_task_exists(), current_idle_secs: get_user_idle_secs(), presets: unique_presets, last_report: load_dedup_report() }
}

pub fn run_headless_idle_dedup_probe() {
    let cfg = load_config();
    if !cfg.dedup.enabled || cfg.dedup.scan_dirs.is_empty() { return; }
    let now = Local::now();
    if !is_in_time_window((now.hour() * 60 + now.minute()) as u16, cfg.dedup.window_all_day, &cfg.dedup.window_start, &cfg.dedup.window_end) { return; }
    if let Some(last) = load_dedup_report() {
        if !last.interrupted_by_user && (now.timestamp() - last.finished_ts) < 12 * 3600 { return; }
    }
    if get_user_idle_secs() < (cfg.dedup.idle_minutes.max(1) as u64) * 60 || is_cpu_busy() { return; }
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
            ("预算汇总表.xlsx", "office"), ("汇报材料.pptx", "office"), ("会议纪要.docx", "office"), ("公文草稿.wps", "office"),
            ("审图意见.pdf", "pdf_doc"), ("电子发票.ofd", "pdf_doc"), ("说明.txt", "pdf_doc"),
            ("现场航拍.JPG", "image"), ("效果图.psd", "image"), ("手机照片.heic", "image"),
            ("无人机巡检.mp4", "video"), ("会议录屏.mkv", "video"), ("动画演示.mov", "video"),
            ("现场录音.m4a", "audio"), ("配音.mp3", "audio"),
            ("总平面图.dwg", "cad"), ("三维模型.rvt", "cad"),
            ("投标资料包.7z", "archive"), ("驱动安装.exe", "archive"),
            ("未知数据.bin", "other"),
        ] {
            assert_eq!(classify_group_category(f), cat, "分类断言失败: {f}");
        }
    }

    #[test]
    fn test_wechat_auto_check_ctrl_c_ctime_xref_guard_and_whitelist() {
        // 1) 验证：09:00 微信收到的文件 -> 10:30 归档进正式项目目录：按时间排序微信在第 1 行且默认勾选，正式项目目录锁死保留！
        let grp_wx = build_dup_group(65536, "h1".into(), vec![
            Cand { path: "D:\\资料备份\\文档\\WeChat Files\\wx1\\FileStorage\\File\\2026-12\\红线图.dwg".into(), size: 65536, ctime_ms: 1000, mtime_ms: 1000 },
            Cand { path: "D:\\资料备份\\文档\\二院市政项目\\01-基础资料\\红线图.dwg".into(), size: 65536, ctime_ms: 5000, mtime_ms: 1000 },
        ]);
        assert!(grp_wx.files[0].is_earliest && grp_wx.files[0].suggested_remove); // 微信重复文件默认勾选！
        assert!(grp_wx.files[1].is_keeper && !grp_wx.files[1].suggested_remove);   // 正式项目目录锁死保底！

        // 2) 验证：多份文件全部在微信目录时，保留时间最早的第 1 份，后面重复接收的默认勾选！
        let grp_all_wx = build_dup_group(32768, "h2".into(), vec![
            Cand { path: "C:\\Users\\A\\Documents\\WeChat Files\\u\\FileStorage\\File\\2026-11\\通知.pdf".into(), size: 32768, ctime_ms: 1000, mtime_ms: 1000 },
            Cand { path: "C:\\Users\\A\\Documents\\WeChat Files\\u\\FileStorage\\File\\2026-12\\通知.pdf".into(), size: 32768, ctime_ms: 9000, mtime_ms: 9000 },
        ]);
        assert!(grp_all_wx.files[0].is_keeper && !grp_all_wx.files[0].suggested_remove);
        assert!(grp_all_wx.files[1].suggested_remove);

        // 3) 验证：Windows Ctrl+C/Ctrl+V 复制（修改时间相同，创建时间较晚）+ 跨项目同名 CAD 图框外部参照防断链保护！
        let grp_xref = build_dup_group(40960, "h3".into(), vec![
            Cand { path: "E:\\B\\院标图框.dwg".into(), size: 40960, ctime_ms: 8000, mtime_ms: 2000 },
            Cand { path: "D:\\项目A\\底图\\院标图框.dwg".into(), size: 40960, ctime_ms: 2000, mtime_ms: 2000 },
        ]);
        assert_eq!(grp_xref.files[0].path, "D:\\项目A\\底图\\院标图框.dwg");
        assert!(grp_xref.files[0].is_keeper && grp_xref.files[0].is_earliest);
        assert!(!grp_xref.files[1].suggested_remove); // 跨项目干净命名 .dwg 默认不勾选防 Xref 断链！

        // 4) 真实文件系统测试：三级漏斗 + 全局白名单排除 + 批量安全删除保底锁
        let tmp = std::env::temp_dir().join(format!("oc_dedup_v061_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("proj")).unwrap();
        fs::create_dir_all(tmp.join("protected_secret")).unwrap();

        let payload = vec![0x5Au8; 24 * 1024];
        let f1 = tmp.join("proj").join("详图.dwg");
        let f2 = tmp.join("proj").join("详图(1).dwg");
        let f_whitelisted = tmp.join("protected_secret").join("详图_涉密备份.dwg");
        fs::write(&f1, &payload).unwrap();
        fs::write(&f2, &payload).unwrap();
        fs::write(&f_whitelisted, &payload).unwrap();

        let cfg = DedupConfig {
            enabled: true,
            scan_dirs: vec![tmp.to_string_lossy().into_owned()],
            min_size_kb: 16,
            ..Default::default()
        };
        let exclusions = vec![tmp.join("protected_secret").to_string_lossy().into_owned()];
        let mut rep = run_dedup_scan_with_exclusions(&cfg, &exclusions, false, "manual").unwrap();
        assert_eq!(rep.groups.len(), 1);
        assert_eq!(rep.groups[0].files.len(), 2); // protected_secret 白名单目录被严格豁免！

        let all_paths: Vec<String> = rep.groups[0].files.iter().map(|f| f.path.clone()).collect();
        let (freed, deleted, skipped) = apply_safe_dedup_delete(&mut rep, &all_paths, &exclusions, |ps| {
            ps.iter().filter(|p| fs::remove_file(p).is_ok()).cloned().collect()
        });
        assert_eq!(deleted, 1);
        assert_eq!(skipped, 1);
        assert_eq!(freed, 24 * 1024);
        assert!(f1.exists() ^ f2.exists());
        assert!(f_whitelisted.exists());

        // 5) 验证 BUG #6 修复：当传入迁移后的 NTFS Junction / 软链接作为查重根目录时，必须能正常穿透扫出内部重复文件（绝不能扫出 0 文件）！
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

            // 6) 验证 skip_cad_drawings = true 时精准只跳过 .dwg 图纸，正常检出 .pdf 重复文件！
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
}
