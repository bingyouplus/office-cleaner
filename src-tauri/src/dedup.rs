use crate::models::{
    append_history, atomic_write_json, load_config, resolve_data_dir, CleanReport, DedupConfig,
    DedupDeleteResult, DedupOverview, DedupPresetDir, DedupReport, DupFileItem, DupGroup,
    RuleCleanDetail,
};
use crate::scheduler::query_dedup_task_exists;
use crate::system::{enter_background_io_mode, is_reparse_or_dehydrated, par_fold};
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

/// 精确读取键鼠真实空闲秒数（wrapping_sub 免疫 Windows 49.7 天 u32 Tick 回绕溢出）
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

/// 第 2 级漏斗：<=8KB 一次读满即得终极 BLAKE3；>8KB 仅读首 4KB + 尾 4KB 极速预筛，并顺带提取内核物理 FileID！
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

pub fn copy_remove_priority(path: &str, mtime_ms: i64) -> (i32, i64, usize) {
    let p_norm = path.replace('/', "\\").to_ascii_lowercase();
    let stem = Path::new(path).file_stem().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default();
    let ext = Path::new(path).extension().and_then(|e| e.to_str()).unwrap_or("");
    let mut score = 0i32;
    if stem.contains(" - 副本") || stem.contains("副本") || stem.contains("copy") { score += 50; }
    if has_numbered_copy_suffix(&stem) { score += 40; }
    if p_norm.contains("\\downloads\\") || p_norm.contains("\\下载\\") || p_norm.contains("\\temp\\") { score += 25; }
    if p_norm.contains("\\filestorage\\file\\") || p_norm.contains("\\wxwork\\") { score += 15; }
    if CAD_CONFIG_EXTS.iter().any(|c| ext.eq_ignore_ascii_case(c)) { score -= 200; }
    (score, mtime_ms, path.len())
}

fn is_forbidden_system_root(canon_lower: &str) -> bool {
    let clean = canon_lower.trim_end_matches(['\\', '/']);
    matches!(clean, "c:" | "c:\\windows" | "c:\\program files" | "c:\\program files (x86)" | "c:\\programdata")
        || clean.starts_with("c:\\windows\\")
        || clean.starts_with("c:\\program files\\")
        || clean.starts_with("c:\\program files (x86)\\")
}

/// 预收敛用户输入的查重根目录：拦截系统核心区、解析软链接并剪枝父子嵌套包含目录（0 每文件 canonicalize 开销）
fn dedup_roots(raw_dirs: &[String]) -> Result<Vec<PathBuf>, String> {
    let mut roots: Vec<(String, PathBuf)> = Vec::new();
    for raw in raw_dirs {
        let trimmed = raw.trim();
        if trimmed.is_empty() { continue; }
        let norm_in = if cfg!(windows) { PathBuf::from(trimmed.replace('/', "\\")) } else { PathBuf::from(trimmed) };
        if !norm_in.exists() { continue; }
        let canon = fs::canonicalize(&norm_in).unwrap_or_else(|_| norm_in.clone());
        let clean = canon.to_string_lossy().trim_start_matches(r"\\?\").trim_end_matches(['\\', '/']).to_ascii_lowercase();
        if is_forbidden_system_root(&clean) {
            return Err("为保护系统与办公软件正常运行，禁止对 C 盘根目录、Windows 或 Program Files 系统目录查重；请选择下载、桌面、聊天接收文件或资料备份文件夹。".into());
        }
        roots.push((format!("{clean}{}", std::path::MAIN_SEPARATOR), norm_in));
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

#[derive(Clone)]
struct Cand { path: String, size: u64, mtime_ms: i64 }

pub fn run_dedup_scan(cfg: &DedupConfig, abort_on_input: bool, trigger_mode: &str) -> Result<DedupReport, String> {
    let roots = dedup_roots(&cfg.scan_dirs)?;
    if roots.is_empty() { return Err("请先添加至少一个有效查重文件夹".into()); }

    let start = Instant::now();
    let min_bytes = cfg.min_size_kb.max(1) * 1024;
    let aborted = AtomicBool::new(false);

    // 第 1 级：纯 WIN32_FIND_DATAW 元数据遍历按字节精确分组（0 CreateFileW 句柄开销，直接淘汰 ~92% 唯一大小文件！）
    let mut size_buckets: HashMap<u64, Vec<Cand>> = HashMap::new();
    let mut scanned_files = 0usize;
    for root in &roots {
        let walker = WalkDir::new(root).follow_links(false).into_iter().filter_entry(|e| {
            if !e.file_type().is_dir() || e.depth() == 0 { return true; }
            let n = e.file_name().to_string_lossy();
            !["$recycle.bin", "system volume information", "windows", "program files", "program files (x86)", "appdata", "node_modules", ".git", "officeclean_data"]
                .iter().any(|sk| n.eq_ignore_ascii_case(sk))
        });
        for entry in walker.flatten() {
            if abort_on_input && scanned_files > 0 && scanned_files % 512 == 0 && get_user_idle_secs() < 4 {
                aborted.store(true, Ordering::Relaxed); break;
            }
            if !entry.file_type().is_file() { continue; }
            let Ok(meta) = entry.metadata() else { continue };
            if meta.len() < min_bytes || is_reparse_or_dehydrated(&meta) { continue; }
            scanned_files += 1;
            size_buckets.entry(meta.len()).or_default().push(Cand {
                path: entry.path().to_string_lossy().into_owned(), size: meta.len(), mtime_ms: meta_mtime_ms(&meta),
            });
        }
        if aborted.load(Ordering::Relaxed) { break; }
    }

    let stage1: Vec<Cand> = size_buckets.into_values().filter(|v| v.len() >= 2).flatten().collect();

    // 第 2 级：8 核并行首尾 4KB Pre-hash + 确定性排序后按内核物理 FileID 排重硬链接同簇别名
    let mut prehashed = par_fold(&stage1, Vec::new, |acc, c| {
        if aborted.load(Ordering::Relaxed) { return; }
        if abort_on_input && get_user_idle_secs() < 4 { aborted.store(true, Ordering::Relaxed); return; }
        if let Some((ph, fid)) = compute_prehash_and_id(Path::new(&c.path), c.size) {
            acc.push((c.clone(), ph, fid));
        }
    }, |mut a, mut b| { a.append(&mut b); a });
    prehashed.sort_by(|a, b| copy_remove_priority(&a.0.path, a.0.mtime_ms).cmp(&copy_remove_priority(&b.0.path, b.0.mtime_ms)).then_with(|| a.0.path.cmp(&b.0.path)));

    let mut seen_fids: HashSet<(u32, u64)> = HashSet::new();
    let mut pre_buckets: HashMap<(u64, [u8; 32]), Vec<Cand>> = HashMap::new();
    for (c, ph, fid) in prehashed {
        if let Some(id) = fid { if !seen_fids.insert(id) { continue; } }
        pre_buckets.entry((c.size, ph)).or_default().push(c);
    }

    let stage2: Vec<(Cand, [u8; 32])> = pre_buckets.into_iter().filter(|(_, v)| v.len() >= 2)
        .flat_map(|((_, ph), v)| v.into_iter().map(move |c| (c, ph))).collect();

    // 第 3 级：命中毫秒级增量哈希缓存（0 读盘）或 64KB SIMD 流式全量 BLAKE3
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

    if aborted.load(Ordering::Relaxed) {
        let mut rep = load_dedup_report().unwrap_or_default();
        rep.interrupted_by_user = true;
        rep.scanned_at = format!("{} (检测到键鼠操作已无感暂停续存)", Local::now().format("%Y-%m-%d %H:%M:%S"));
        let _ = atomic_write_json(&report_path(), &rep);
        return Ok(rep);
    }

    let mut groups: Vec<DupGroup> = full_buckets.into_iter().filter(|(_, v)| v.len() >= 2).map(|((size_bytes, hash), mut list)| {
        list.sort_by_key(|c| copy_remove_priority(&c.path, c.mtime_ms));
        let files: Vec<DupFileItem> = list.into_iter().enumerate().map(|(idx, c)| {
            let suggested_remove = idx > 0 && copy_remove_priority(&c.path, c.mtime_ms).0 >= 0;
            let name = Path::new(&c.path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            // modified_ts 存储毫秒时间戳供删除时亚秒级 TOCTOU 精确校验（前端按 >1e11 自动转秒显示）
            DupFileItem { path: c.path, name, modified_ts: c.mtime_ms, suggested_remove }
        }).collect();
        let reclaimable_bytes = size_bytes.saturating_mul(files.len().saturating_sub(1) as u64);
        DupGroup { hash, size_bytes, reclaimable_bytes, files }
    }).collect();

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

fn apply_safe_dedup_delete(
    report: &mut DedupReport,
    selected_paths: &[String],
    deleter: impl Fn(&str) -> bool,
) -> (u64, usize, usize) {
    let want: HashSet<&str> = selected_paths.iter().map(|s| s.as_str()).collect();
    let (mut freed_bytes, mut deleted_count, mut skipped_guard) = (0u64, 0usize, 0usize);
    let unchanged = |p: &str, sz: u64, mt_ms: i64| -> bool {
        fs::metadata(p).ok().map_or(false, |m| m.len() == sz && meta_mtime_ms(&m) == mt_ms)
    };

    for g in &mut report.groups {
        let mut survivors = g.files.iter().filter(|f| !want.contains(f.path.as_str()) && unchanged(&f.path, g.size_bytes, f.modified_ts)).count();
        let mut kept = Vec::with_capacity(g.files.len());
        for f in g.files.drain(..) {
            if !want.contains(f.path.as_str()) {
                if Path::new(&f.path).exists() { kept.push(f); }
                continue;
            }
            if survivors == 0 { survivors += 1; skipped_guard += 1; kept.push(f); continue; }
            if !unchanged(&f.path, g.size_bytes, f.modified_ts) { skipped_guard += 1; kept.push(f); continue; }
            if deleter(&f.path) { freed_bytes += g.size_bytes; deleted_count += 1; }
            else { skipped_guard += 1; kept.push(f); }
        }
        g.files = kept;
        g.reclaimable_bytes = g.size_bytes.saturating_mul(g.files.len().saturating_sub(1) as u64);
    }
    report.groups.retain(|g| g.files.len() >= 2);
    report.total_wasted_bytes = report.groups.iter().map(|g| g.reclaimable_bytes).sum();
    (freed_bytes, deleted_count, skipped_guard)
}

pub fn trash_duplicate_files(selected_paths: &[String]) -> Result<DedupDeleteResult, String> {
    let mut report = load_dedup_report().ok_or("尚无查重报告，请先执行一次查重扫描")?;
    if selected_paths.is_empty() {
        return Ok(DedupDeleteResult { freed_bytes: 0, deleted_count: 0, skipped_modified_or_protected: 0, report });
    }
    let (freed_bytes, deleted_count, skipped_guard) = apply_safe_dedup_delete(&mut report, selected_paths, |p| trash::delete(p).is_ok());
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
        ("企业微信接收文件目录", format!("{up}\\Documents\\WXWork")),
        ("系统「桌面」目录", format!("{up}\\Desktop")),
    ].into_iter().filter(|(_, p)| Path::new(p).exists()).map(|(l, p)| DedupPresetDir { label: l.into(), path: p }).collect();

    for d in Disks::new_with_refreshed_list().iter() {
        let bk = d.mount_point().join("资料备份");
        if bk.exists() {
            presets.push(DedupPresetDir { label: format!("{} 资料备份总目录", d.mount_point().to_string_lossy()), path: bk.to_string_lossy().into_owned() });
        }
    }
    DedupOverview { config: cfg.dedup, task_exists_in_os: query_dedup_task_exists(), current_idle_secs: get_user_idle_secs(), presets, last_report: load_dedup_report() }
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
    let _ = run_dedup_scan(&cfg.dedup, true, "idle_auto");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_time_windows_and_cross_midnight() {
        assert!(is_in_time_window(12 * 60 + 30, false, "12:00", "13:30"));
        assert!(!is_in_time_window(15 * 60, false, "12:00", "13:30"));
        assert!(is_in_time_window(23 * 60 + 10, false, "22:00", "07:00"));
        assert!(is_in_time_window(1 * 60 + 45, false, "22:00", "07:00"));
        assert!(!is_in_time_window(12 * 60, false, "22:00", "07:00"));
    }

    #[test]
    fn test_pipeline_accuracy_cache_and_hardlink_safety() {
        let tmp = std::env::temp_dir().join(format!("oc_dedup_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("sub")).unwrap();

        // 32KB 同头尾不同中间字节干扰项 + 真实重复文件 + 硬链接别名
        let base = vec![0x42u8; 32 * 1024];
        let mut diff_mid = base.clone();
        diff_mid[16_384] = 0xFF;

        let orig = tmp.join("桥梁总图.dwg");
        let copy1 = tmp.join("桥梁总图(1).dwg");
        let fake = tmp.join("同头尾异体图.dwg");
        let hard = tmp.join("sub").join("硬链接同簇别名.dwg");
        fs::write(&orig, &base).unwrap();
        fs::write(&copy1, &base).unwrap();
        fs::write(&fake, &diff_mid).unwrap();
        let _ = fs::hard_link(&orig, &hard);

        let cfg = DedupConfig {
            enabled: true,
            // 故意同时传入父目录与子目录，验证 dedup_roots 父子嵌套剪枝！
            scan_dirs: vec![tmp.to_string_lossy().into_owned(), tmp.join("sub").to_string_lossy().into_owned()],
            min_size_kb: 16,
            ..Default::default()
        };
        let rep1 = run_dedup_scan(&cfg, false, "manual").unwrap();
        // 硬链接被 FileID 拦截，假阳性被第 3 级 BLAKE3 拦截，严格只剩 orig 与 copy1 一组 2 个文件！
        assert_eq!(rep1.groups.len(), 1);
        assert_eq!(rep1.groups[0].files.len(), 2);
        assert!(!rep1.groups[0].files[0].suggested_remove);
        assert!(rep1.groups[0].files[1].suggested_remove);

        // 二次复扫验证增量哈希缓存命中 > 0
        let mut rep2 = run_dedup_scan(&cfg, false, "manual").unwrap();
        assert!(rep2.cache_hits >= 2);
        assert!(has_numbered_copy_suffix("桥梁总图(1)"));
        assert!(has_numbered_copy_suffix("可研报告（12）"));
        assert!(!has_numbered_copy_suffix("桥梁总图(正式施工版)"));

        // 验证「即便前端传入整组全部路径，底层也强制保留至少 1 份未篡改原件」铁律！
        let all_paths: Vec<String> = rep2.groups[0].files.iter().map(|f| f.path.clone()).collect();
        let (freed, deleted, skipped) = apply_safe_dedup_delete(&mut rep2, &all_paths, |p| fs::remove_file(p).is_ok());
        assert_eq!(deleted, 1);
        assert_eq!(skipped, 1);
        assert_eq!(freed, 32 * 1024);
        assert!(orig.exists() ^ copy1.exists());

        let _ = fs::remove_dir_all(&tmp);
    }
}
