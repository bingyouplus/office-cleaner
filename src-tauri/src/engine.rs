use crate::models::{
    append_history, load_config, AppConfig, CleanReport, CleanRequest, CleanRule, LargeFileEntry,
    RiskLevel, RuleCleanDetail, RuleScanResult, RuleTargetKind, ScanSummary, ScannedFileItem,
};
use crate::rules::{builtin_rules, PROTECTED_EXTS};
use crate::system::{
    detect_office_running_alerts, empty_c_recycle_bin, get_running_process_names,
    is_excluded, is_reparse_or_cloud_meta, locked_root_file_size, par_fold, parse_excluded,
    query_c_recycle_bin,
};
use chrono::Local;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

#[derive(Clone)]
pub struct MatchedFile {
    pub path: PathBuf,
    pub size: u64,
    pub modified_ts: i64,
    pub readonly: bool,
}

pub struct ScanCache {
    pub summary: ScanSummary,
    pub files_by_rule: HashMap<String, Vec<MatchedFile>>,
}

fn push_top_k<T: Ord>(heap: &mut BinaryHeap<Reverse<(u64, T)>>, cap: usize, size: u64, val: T) {
    if heap.len() < cap {
        heap.push(Reverse((size, val)));
    } else if heap.peek().map_or(false, |min| size > min.0 .0) {
        heap.pop();
        heap.push(Reverse((size, val)));
    }
}

fn expand_safe_c_roots(pattern: &str) -> Vec<PathBuf> {
    let mut expanded = String::with_capacity(pattern.len() + 32);
    let mut rest = pattern;
    while let Some(s) = rest.find('%') {
        expanded.push_str(&rest[..s]);
        let after = &rest[s + 1..];
        if let Some(e) = after.find('%').filter(|&e| e > 0) {
            if let Ok(val) = std::env::var(&after[..e]) {
                expanded.push_str(&val);
                rest = &after[e + 1..];
                continue;
            }
        }
        expanded.push('%');
        rest = after;
    }
    expanded.push_str(rest);

    let norm = expanded.replace('/', "\\");
    let parts: Vec<&str> = norm.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() || !parts[0].eq_ignore_ascii_case("C:") {
        return vec![];
    }

    let mut cur = vec![PathBuf::from("C:\\")];
    for seg in &parts[1..] {
        let mut next = Vec::new();
        for base in &cur {
            if seg.contains('*') {
                if let Ok(rd) = fs::read_dir(base) {
                    for e in rd.flatten() {
                        if e.metadata().map_or(false, |m| m.is_dir() && !is_reparse_or_cloud_meta(&m))
                            && wildcard_ci(seg, &e.file_name().to_string_lossy())
                        {
                            next.push(e.path());
                        }
                    }
                }
            } else {
                let cand = base.join(seg);
                if fs::symlink_metadata(&cand).map_or(false, |m| m.is_dir() && !is_reparse_or_cloud_meta(&m)) {
                    next.push(cand);
                }
            }
        }
        cur = next;
        if cur.is_empty() { break; }
    }
    // 将 Windows %TEMP% 等可能含 8.3 短文件名（如 ADMINI~1）的扫描根目录统一展开为标准长路径，确保与用户浏览添加的长路径白名单 100% 匹配
    cur.into_iter().map(|p| {
        fs::canonicalize(&p)
            .map(|c| PathBuf::from(c.to_string_lossy().trim_start_matches(r"\\?\")))
            .ok()
            .filter(|c| c.to_string_lossy().to_ascii_uppercase().starts_with("C:"))
            .unwrap_or(p)
    }).collect()
}

#[inline]
fn wildcard_ci(pat: &str, text: &str) -> bool {
    let (pb, tb) = (pat.as_bytes(), text.as_bytes());
    if pb == b"*" { return true; }
    if let Some(i) = pb.iter().position(|&b| b == b'*') {
        let (pre, suf) = (&pb[..i], &pb[i + 1..]);
        return tb.len() >= pre.len() + suf.len()
            && tb[..pre.len()].eq_ignore_ascii_case(pre)
            && tb[tb.len() - suf.len()..].eq_ignore_ascii_case(suf);
    }
    tb.eq_ignore_ascii_case(pb)
}

#[inline]
fn has_suffix_ci(text: &str, suf: &str) -> bool {
    let (tb, sb) = (text.as_bytes(), suf.as_bytes());
    tb.len() >= sb.len() && tb[tb.len() - sb.len()..].eq_ignore_ascii_case(sb)
}

#[inline]
fn has_prefix_ci(text: &str, pre: &str) -> bool {
    let (tb, pb) = (text.as_bytes(), pre.as_bytes());
    tb.len() >= pb.len() && tb[..pb.len()].eq_ignore_ascii_case(pb)
}

#[inline]
fn is_safe_candidate(path: &Path) -> bool {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if PROTECTED_EXTS.binary_search_by(|p| p.bytes().cmp(ext.bytes().map(|b| b.to_ascii_lowercase()))).is_ok() {
            return false;
        }
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if name.starts_with("~$") || has_suffix_ci(name, ".dwl") || has_suffix_ci(name, ".dwl2") || name.eq_ignore_ascii_case("desktop.ini") {
            return false;
        }
    }
    if let Some(p) = path.parent().and_then(|p| p.to_str()).map(|s| s.trim_end_matches(['\\', '/'])) {
        if ["C:", "C:\\Windows", "C:\\Windows\\System32", "C:\\Windows\\SysWOW64", "C:\\Windows\\WinSxS", "C:\\Program Files", "C:\\Program Files (x86)", "C:\\Users"]
            .iter().any(|f| p.eq_ignore_ascii_case(f))
        {
            return false;
        }
    }
    true
}

#[inline]
fn rule_depth(r: &CleanRule) -> usize {
    if r.path_patterns.iter().any(|p| p.eq_ignore_ascii_case("%TEMP%")) && !r.extensions.is_empty() { 3 } else { 8 }
}

const CAUTION_SNAPSHOT_EXTS: &[&str] = &["sv$", "bak", "asd", "wbk", "xar"];

#[inline]
fn matches_rule(path: &Path, age_secs: u64, r: &CleanRule, min_age_secs: u64) -> bool {
    if min_age_secs > 0 && age_secs < min_age_secs { return false; }
    if r.extensions.is_empty() && r.filename_prefixes.is_empty() { return true; }
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    if !ext.is_empty() && r.extensions.iter().any(|re| ext.eq_ignore_ascii_case(re)) {
        return true;
    }
    // 严禁前缀规则（如 %TEMP% 下的 ~ 前缀）越界吞噬受 7~14 天保护期的 CAD .sv$/.bak 或 Word .asd/.wbk 恢复快照！
    if CAUTION_SNAPSHOT_EXTS.iter().any(|ce| ext.eq_ignore_ascii_case(ce)) {
        return false;
    }
    path.file_name().and_then(|n| n.to_str()).map_or(false, |nl| r.filename_prefixes.iter().any(|pre| has_prefix_ci(nl, pre)))
}

#[derive(Default)]
struct RuleAcc {
    skipped: usize,
    top: BinaryHeap<Reverse<(u64, (String, i64))>>,
    files: Vec<MatchedFile>,
}

struct RootTask { root: PathBuf, max_depth: usize, rules: Vec<usize> }

pub fn run_full_scan_cached(cfg: &AppConfig, only_ids: Option<&HashSet<&str>>) -> ScanCache {
    let start = Instant::now();
    let running = get_running_process_names();
    let running_alerts = detect_office_running_alerts(&running);
    let rules = builtin_rules();
    let excluded = parse_excluded(&cfg.excluded_paths);
    let now = SystemTime::now();

    let min_ages: Vec<u64> = rules.iter().map(|r| {
        let d = cfg.custom_rule_age_days.get(&r.id).copied().unwrap_or(r.min_age_days) as u64 * 86_400;
        let g = if r.min_age_days > 0 { cfg.global_recent_guard_hours as u64 * 3_600 } else { 0 };
        d.max(g)
    }).collect();

    let mut root_map: HashMap<String, RootTask> = HashMap::new();
    for (idx, r) in rules.iter().enumerate() {
        if only_ids.map_or(false, |f| !f.contains(r.id.as_str())) || r.target_kind != RuleTargetKind::DirectoryScan { continue; }
        let d = rule_depth(r);
        for pat in &r.path_patterns {
            for root in expand_safe_c_roots(pat) {
                let e = root_map.entry(root.to_string_lossy().to_ascii_lowercase()).or_insert_with(|| RootTask { root, max_depth: d, rules: Vec::new() });
                e.max_depth = e.max_depth.max(d);
                if !e.rules.contains(&idx) { e.rules.push(idx); }
            }
        }
    }

    let tasks: Vec<RootTask> = root_map.into_values().collect();
    let mut merged = par_fold(
        &tasks,
        || (0..rules.len()).map(|_| RuleAcc::default()).collect::<Vec<_>>(),
        |local, t| {
            let walker = WalkDir::new(&t.root).max_depth(t.max_depth).follow_links(false).into_iter()
                .filter_entry(|e| !e.file_type().is_dir() || (!is_excluded(e.path(), &excluded) && e.metadata().map_or(false, |m| !is_reparse_or_cloud_meta(&m))));
            for res in walker {
                let entry = match res {
                    Ok(e) => e,
                    Err(_) => { if let Some(&r0) = t.rules.first() { local[r0].skipped += 1; } continue; }
                };
                if !entry.file_type().is_file() || !is_safe_candidate(entry.path()) || is_excluded(entry.path(), &excluded) { continue; }
                let Ok(meta) = entry.metadata() else { continue };
                if is_reparse_or_cloud_meta(&meta) { continue; }
                let Some(age) = meta.modified().ok().and_then(|m| now.duration_since(m).ok()).map(|d| d.as_secs()) else { continue };
                for &ri in &t.rules {
                    if entry.depth() <= rule_depth(&rules[ri]) && matches_rule(entry.path(), age, &rules[ri], min_ages[ri]) {
                        let ts = meta.modified().ok().and_then(|m| m.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64);
                        let sz = meta.len();
                        push_top_k(&mut local[ri].top, 30, sz, (entry.path().to_string_lossy().into_owned(), ts));
                        local[ri].files.push(MatchedFile { path: entry.path().to_path_buf(), size: sz, modified_ts: ts, readonly: meta.permissions().readonly() });
                        break;
                    }
                }
            }
        },
        |mut a, b| {
            for (i, mut acc) in b.into_iter().enumerate() {
                a[i].skipped += acc.skipped;
                a[i].files.append(&mut acc.files);
                for Reverse((sz, p)) in acc.top.drain() { push_top_k(&mut a[i].top, 30, sz, p); }
            }
            a
        },
    );

    let mut seen = HashSet::new();
    let mut results = Vec::with_capacity(rules.len());
    let mut files_by_rule = HashMap::with_capacity(rules.len());
    let (mut total_bytes_all, mut safe_bytes_all, mut total_files_all) = (0u64, 0u64, 0usize);

    for (idx, rule) in rules.into_iter().enumerate() {
        let active_processes: Vec<String> = rule.protect_processes.iter().filter(|p| running.contains(p.as_str())).cloned().collect();
        if rule.target_kind == RuleTargetKind::RecycleBin {
            let (bytes, count) = query_c_recycle_bin();
            total_bytes_all += bytes; total_files_all += count;
            results.push(RuleScanResult {
                rule, total_bytes: bytes, file_count: count, active_processes, skipped_locked_or_denied: 0,
                sample_files: (count > 0).then(|| ScannedFileItem { path: "C:\\$Recycle.Bin (系统回收站内容)".into(), size_bytes: bytes, modified_ts: Local::now().timestamp() }).into_iter().collect(),
            });
            continue;
        }
        let acc = &mut merged[idx];
        let mut files = Vec::with_capacity(acc.files.len());
        let mut bytes = 0u64;
        for mf in acc.files.drain(..) {
            if seen.insert(mf.path.to_string_lossy().to_ascii_lowercase()) { bytes += mf.size; files.push(mf); }
        }
        let mut sample_files: Vec<ScannedFileItem> = acc.top.drain()
            .map(|Reverse((size_bytes, (path, modified_ts)))| ScannedFileItem { path, size_bytes, modified_ts }).collect();
        sample_files.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
        let count = files.len();
        total_bytes_all += bytes;
        if rule.risk == RiskLevel::Safe { safe_bytes_all += bytes; }
        total_files_all += count;
        files_by_rule.insert(rule.id.clone(), files);
        results.push(RuleScanResult { rule, total_bytes: bytes, file_count: count, sample_files, active_processes, skipped_locked_or_denied: acc.skipped });
    }

    ScanCache {
        summary: ScanSummary {
            scanned_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            duration_ms: start.elapsed().as_millis() as u64,
            total_reclaimable_bytes: total_bytes_all, safe_reclaimable_bytes: safe_bytes_all,
            total_file_count: total_files_all, running_alerts, results,
        },
        files_by_rule,
    }
}

fn parallel_unlink(files: &[MatchedFile]) -> (u64, usize, usize) {
    par_fold(files, || (0u64, 0usize, 0usize), |acc, mf| {
        if mf.readonly {
            if let Ok(m) = fs::metadata(&mf.path) { let mut p = m.permissions(); p.set_readonly(false); let _ = fs::set_permissions(&mf.path, p); }
        }
        match fs::remove_file(&mf.path) {
            Ok(()) => { acc.0 += mf.size; acc.1 += 1; }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => acc.2 += 1,
        }
    }, |a, b| (a.0 + b.0, a.1 + b.1, a.2 + b.2))
}

fn batch_trash(files: &[MatchedFile]) -> (u64, usize, usize) {
    let (mut f, mut d, mut sk) = (0u64, 0usize, 0usize);
    for chunk in files.chunks(100) {
        let paths: Vec<&Path> = chunk.iter().map(|m| m.path.as_path()).collect();
        if trash::delete_all(&paths).is_ok() {
            f += chunk.iter().map(|m| m.size).sum::<u64>(); d += chunk.len();
        } else {
            for mf in chunk {
                if trash::delete(&mf.path).is_ok() { f += mf.size; d += 1; }
                else if mf.path.exists() { sk += 1; }
            }
        }
    }
    (f, d, sk)
}

pub fn execute_clean_fast(
    req: &CleanRequest, cfg: &AppConfig, trigger_mode: &str, cached: Option<&mut ScanCache>,
) -> (CleanReport, Option<ScanSummary>) {
    let start = Instant::now();
    let running = get_running_process_names();
    let selected: HashSet<&str> = req.rule_ids.iter().map(|s| s.as_str()).collect();

    let mut owned = None;
    let is_cached = cached.is_some();
    let cache = match cached {
        Some(c) => c,
        None => owned.insert(run_full_scan_cached(cfg, Some(&selected))),
    };

    let (mut freed_all, mut del_all, mut skip_all) = (0u64, 0usize, 0usize);
    let (mut skipped_rules, mut details) = (Vec::new(), Vec::new());
    let excluded = parse_excluded(&cfg.excluded_paths);

    for res in &mut cache.summary.results {
        if !selected.contains(res.rule.id.as_str()) || (trigger_mode == "scheduled" && res.rule.risk != RiskLevel::Safe) { continue; }
        if res.rule.protect_processes.iter().any(|p| running.contains(p.as_str())) && (!req.ignore_running_processes || trigger_mode == "scheduled") {
            skipped_rules.push(res.rule.name.clone()); continue;
        }
        if res.rule.target_kind == RuleTargetKind::RecycleBin {
            let (rb_b, rb_c) = query_c_recycle_bin();
            if (rb_b > 0 || rb_c > 0) && empty_c_recycle_bin().is_ok() {
                freed_all += rb_b; del_all += rb_c;
                res.total_bytes = 0; res.file_count = 0; res.sample_files.clear();
                details.push(RuleCleanDetail { rule_id: res.rule.id.clone(), rule_name: res.rule.name.clone(), freed_bytes: rb_b, deleted_count: rb_c, skipped_count: 0 });
            }
            continue;
        }
        let Some(mut files) = cache.files_by_rule.remove(&res.rule.id).filter(|f| !f.is_empty()) else { continue };
        files.retain(|mf| !is_excluded(&mf.path, &excluded));
        if files.is_empty() { continue; }
        let (f, d, sk) = if req.use_recycle_bin && !res.rule.volatile_cache { batch_trash(&files) } else { parallel_unlink(&files) };
        freed_all += f; del_all += d; skip_all += sk;
        res.total_bytes = res.total_bytes.saturating_sub(f);
        res.file_count = res.file_count.saturating_sub(d);
        if res.file_count == 0 { res.sample_files.clear(); }
        else { res.sample_files.retain(|sf| Path::new(&sf.path).exists()); }
        if d > 0 || sk > 0 {
            details.push(RuleCleanDetail { rule_id: res.rule.id.clone(), rule_name: res.rule.name.clone(), freed_bytes: f, deleted_count: d, skipped_count: sk });
        }
    }

    cache.summary.total_reclaimable_bytes = cache.summary.results.iter().map(|r| r.total_bytes).sum();
    cache.summary.safe_reclaimable_bytes = cache.summary.results.iter().filter(|r| r.rule.risk == RiskLevel::Safe).map(|r| r.total_bytes).sum();
    cache.summary.total_file_count = cache.summary.results.iter().map(|r| r.file_count).sum();

    let report = CleanReport {
        finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        duration_ms: start.elapsed().as_millis() as u64, trigger_mode: trigger_mode.into(),
        freed_bytes: freed_all, deleted_count: del_all, skipped_count: skip_all,
        skipped_running_rules: skipped_rules, use_recycle_bin: req.use_recycle_bin, details,
    };
    let _ = append_history(report.clone());
    (report, is_cached.then(|| cache.summary.clone()))
}

pub fn run_headless_scheduled_clean() {
    crate::system::enter_background_io_mode();
    let cfg = load_config();
    if cfg.schedule.enabled && !cfg.schedule.selected_rule_ids.is_empty() {
        let req = CleanRequest { rule_ids: cfg.schedule.selected_rule_ids.clone(), use_recycle_bin: cfg.schedule.use_recycle_bin, ignore_running_processes: false };
        let _ = execute_clean_fast(&req, &cfg, "scheduled", None);
    }
}

pub fn scan_c_large_files(min_size_mb: u64, limit: usize) -> Vec<LargeFileEntry> {
    let min_bytes = min_size_mb.max(20) * 1024 * 1024;
    let cap = limit.clamp(10, 100);
    let mut heap: BinaryHeap<Reverse<(u64, (PathBuf, i64))>> = BinaryHeap::with_capacity(cap + 4);
    let up = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users".into());

    for root in [PathBuf::from(&up), PathBuf::from("C:\\Temp")] {
        if !root.exists() { continue; }
        let walker = WalkDir::new(&root).max_depth(9).follow_links(false).into_iter().filter_entry(|e| {
            if !e.file_type().is_dir() { return true; }
            let n = e.file_name().to_string_lossy();
            !["node_modules", ".git", "Cache_Data", "Code Cache", "GPUCache", "D3DSCache"].iter().any(|c| n.eq_ignore_ascii_case(c))
                && e.metadata().map_or(false, |m| !is_reparse_or_cloud_meta(&m))
        });
        for entry in walker.flatten().filter(|e| e.file_type().is_file()) {
            let Ok(meta) = entry.metadata() else { continue };
            if meta.len() >= min_bytes && !is_reparse_or_cloud_meta(&meta) {
                let ts = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64);
                push_top_k(&mut heap, cap, meta.len(), (entry.into_path(), ts));
            }
        }
    }

    let mut items: Vec<LargeFileEntry> = ["hiberfil.sys", "swapfile.sys", "pagefile.sys"]
        .into_iter()
        .filter_map(|n| locked_root_file_size(n).filter(|&l| l >= min_bytes).map(|l| LargeFileEntry {
            path: format!("C:\\{n}"), name: n.into(), size_bytes: l, modified_ts: 0,
            tag: "系统休眠/虚拟内存文件".into(), advice: "内核独占文件切勿强删；台式机可通过管理员命令 powercfg /h off 释放空间".into(),
        }))
        .collect();

    for Reverse((size_bytes, (path, modified_ts))) in heap {
        let (tag, advice) = classify_large(&path);
        items.push(LargeFileEntry {
            name: path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            path: path.to_string_lossy().into_owned(), size_bytes, modified_ts, tag: tag.into(), advice: advice.into(),
        });
    }
    items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    items.truncate(cap);
    items
}

fn classify_large(path: &Path) -> (&'static str, &'static str) {
    let s = path.to_string_lossy().to_ascii_lowercase();
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let any_ext = |list: &[&str]| list.iter().any(|c| ext.eq_ignore_ascii_case(c));
    if any_ext(&["dwg", "dxf", "rvt"]) { ("CAD / BIM 正式图纸", "重要设计原件！请勿删除，可归档移至 D 盘项目库") }
    else if any_ext(&["sv$", "bak"]) { ("CAD 备份 / 自动保存快照", "确认对应正式 .dwg 图纸正常后可移至回收站") }
    else if any_ext(&["pst", "ost"]) { ("Outlook 本地邮件数据", "切勿删除！可在 Outlook 账户数据文件设置中压缩或迁移") }
    else if s.contains("wechat files") || s.contains("wxwork") || s.contains("xwechat_files") { ("微信 / 企微工作接收文件", "建议在聊天软件「设置 -> 文件管理」无损迁移至 D 盘") }
    else if s.contains("wps cloud files") || s.contains("kingsoft") { ("WPS 云文档副本 / 备份", "建议在「WPS搬家与大文件」页一键无损迁移至其他盘") }
    else if any_ext(&["exe", "msi", "iso", "zip", "7z", "rar"]) && s.contains("downloads") { ("下载目录安装包 / 压缩包", "软件装完或解压归档后，核实无用即可清理") }
    else if any_ext(&["mp4", "mov", "mkv", "avi"]) { ("大型视频 / 会议录屏", "建议移动至非系统数据盘归档保存") }
    else if any_ext(&["dmp", "hdmp"]) { ("崩溃内存转储文件", "软件闪退产生的调试转储，办公用户可直接删除") }
    else { ("大型数据文件", "点击右侧「定位」在资源管理器核实用途后再迁移或清理") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_safe_candidate_and_sv_snapshot_prefix_isolation() {
        // 1) 硬白名单必须 100% 拦截图纸、办公文档、压缩包、图片、锁文件与系统根目录
        for protected in [
            "C:\\Temp\\总图.dwg", "C:\\Temp\\方案.DOCX", "C:\\Temp\\预算.xlsx",
            "C:\\Temp\\汇报.pptx", "C:\\Temp\\规范.pdf", "C:\\Temp\\msi_插件包.zip",
            "C:\\Temp\\现场照片.jpg", "C:\\Temp\\打印样式.ctb", "C:\\Temp\\~$正在编辑.tmp",
            "C:\\Temp\\总图.dwl", "C:\\Temp\\总图.dwl2", "C:\\Temp\\desktop.ini",
            "C:\\Windows\\foo.tmp",
        ] {
            assert!(!is_safe_candidate(Path::new(protected)), "保护失效: {protected}");
        }
        assert!(is_safe_candidate(Path::new("C:\\Users\\A\\AppData\\Local\\Temp\\~DF1234.tmp")));

        // 2) 验证 BUG #2 修复：3 天前的 ~Drawing1.sv$ 绝不能被 win_user_temp 的 ~ 前缀越界匹配！
        let rules = builtin_rules();
        let win_temp = rules.iter().find(|r| r.id == "win_user_temp").unwrap();
        let cad_sv = rules.iter().find(|r| r.id == "cad_expired_autosave").unwrap();
        let sv_path = Path::new("C:\\Users\\A\\AppData\\Local\\Temp\\~Drawing1.sv$");
        let age_3_days = 3 * 86_400;
        let age_8_days = 8 * 86_400;
        assert!(!matches_rule(sv_path, age_3_days, win_temp, 2 * 86_400));
        assert!(!matches_rule(sv_path, age_8_days, win_temp, 2 * 86_400));
        assert!(!matches_rule(sv_path, age_3_days, cad_sv, 7 * 86_400));
        assert!(matches_rule(sv_path, age_8_days, cad_sv, 7 * 86_400));

        // 3) 验证 Top-K 小顶堆与只读临时文件并行清理
        let mut heap = BinaryHeap::new();
        for sz in [10u64, 500, 30, 900, 200, 750] { push_top_k(&mut heap, 3, sz, sz); }
        let mut top3: Vec<u64> = heap.into_iter().map(|Reverse((s, _))| s).collect();
        top3.sort();
        assert_eq!(top3, vec![500, 750, 900]);
        assert_eq!(classify_large(Path::new("C:\\Users\\A\\test.dwg")).0, "CAD / BIM 正式图纸");

        let tmp = std::env::temp_dir().join(format!("oc_eng_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let ro_file = tmp.join("readonly_cache.tmp");
        fs::write(&ro_file, b"123456").unwrap();
        let mut perm = fs::metadata(&ro_file).unwrap().permissions();
        perm.set_readonly(true);
        let _ = fs::set_permissions(&ro_file, perm);

        let (freed, del, sk) = parallel_unlink(&[MatchedFile { path: ro_file.clone(), size: 6, modified_ts: 0, readonly: true }]);
        assert_eq!((freed, del, sk), (6, 1, 0));
        assert!(!ro_file.exists());
        let _ = fs::remove_dir_all(&tmp);
    }
}
