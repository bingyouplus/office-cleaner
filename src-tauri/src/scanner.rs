use crate::models::{
    AppConfig, CleanRule, LargeFileEntry, RiskLevel, RuleScanResult, RuleTargetKind, ScanSummary,
    ScannedFileItem,
};
use crate::rules::{builtin_rules, PROTECTED_OFFICE_EXTENSIONS};
use crate::system::{
    detect_office_running_alerts, get_running_process_names, locked_root_file_size,
    query_c_recycle_bin,
};
use chrono::Local;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

/// 展开路径中的 %ENV% 环境变量
pub fn expand_env_vars(pattern: &str) -> String {
    let mut result = String::with_capacity(pattern.len() + 32);
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(end_offset) = chars[i + 1..].iter().position(|&c| c == '%') {
                let end = i + 1 + end_offset;
                let var_name: String = chars[i + 1..end].iter().collect();
                if !var_name.is_empty() {
                    if let Ok(val) = std::env::var(&var_name) {
                        result.push_str(&val);
                        i = end + 1;
                        continue;
                    }
                }
            }
        }
        result.push(chars[i]);
        i += 1;
    }
    result
}

/// 展开单层或多层路径中的 `*` 通配目录段（例如 `AutoCAD*` 或 `*`）
pub fn expand_wildcard_dirs(raw_pattern: &str) -> Vec<PathBuf> {
    let expanded = expand_env_vars(raw_pattern);
    if !expanded.contains('*') {
        let p = PathBuf::from(&expanded);
        return if p.exists() { vec![p] } else { vec![] };
    }

    let normalized = expanded.replace('/', "\\");
    let parts: Vec<&str> = normalized.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return vec![];
    }

    let mut current_paths: Vec<PathBuf> = if parts[0].ends_with(':') {
        vec![PathBuf::from(format!("{}\\", parts[0]))]
    } else {
        vec![PathBuf::from(parts[0])]
    };

    for seg in &parts[1..] {
        let mut next_paths = Vec::new();
        if seg.contains('*') {
            for base in &current_paths {
                if let Ok(entries) = fs::read_dir(base) {
                    for entry in entries.flatten() {
                        let file_name = entry.file_name().to_string_lossy().to_string();
                        if wildcard_segment_match(seg, &file_name) {
                            next_paths.push(entry.path());
                        }
                    }
                }
            }
        } else {
            for base in &current_paths {
                let candidate = base.join(seg);
                if candidate.exists() {
                    next_paths.push(candidate);
                }
            }
        }
        current_paths = next_paths;
        if current_paths.is_empty() {
            break;
        }
    }

    current_paths
}

fn wildcard_segment_match(pattern: &str, text: &str) -> bool {
    let pat_lower = pattern.to_lowercase();
    let txt_lower = text.to_lowercase();
    if pat_lower == "*" {
        return true;
    }
    let pieces: Vec<&str> = pat_lower.split('*').collect();
    if pieces.len() == 2 {
        let (prefix, suffix) = (pieces[0], pieces[1]);
        return txt_lower.starts_with(prefix)
            && txt_lower.ends_with(suffix)
            && txt_lower.len() >= prefix.len() + suffix.len();
    }
    txt_lower == pat_lower
}

/// 底层硬性安全边界：绝不允许清理根目录、Windows 核心系统文件目录、Program Files、桌面及「我的文档」原件根目录
pub fn is_safe_file_target(file_path: &Path, excluded_prefixes: &[String]) -> bool {
    let path_str = file_path.to_string_lossy().to_lowercase().replace('/', "\\");

    // 1. 用户自定义排除目录白名单
    for ex in excluded_prefixes {
        let ex_norm = ex.trim().to_lowercase().replace('/', "\\");
        if !ex_norm.is_empty() && path_str.starts_with(&ex_norm) {
            return false;
        }
    }

    // 2. 禁止触碰高危系统目录或用户桌面/文档下的非缓存区
    let forbidden_exact_parents = [
        "c:\\",
        "c:\\windows",
        "c:\\windows\\system32",
        "c:\\windows\\syswow64",
        "c:\\windows\\winsxs",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\users",
    ];
    if let Some(parent) = file_path.parent() {
        let parent_str = parent.to_string_lossy().to_lowercase().replace('/', "\\");
        let trimmed = parent_str.trim_end_matches('\\');
        if forbidden_exact_parents.contains(&trimmed) {
            return false;
        }
    }

    // 3. 严格保护所有正式办公图纸与文档后缀（即使出现在 %TEMP% 中也绝不自动清理，防止用户直接从压缩包/邮件打开编辑！）
    if let Some(ext) = file_path.extension() {
        let ext_lower = ext.to_string_lossy().to_lowercase();
        if PROTECTED_OFFICE_EXTENSIONS.contains(&ext_lower.as_str()) {
            return false;
        }
    }

    // 4. 保护 Office / CAD 正在打开时的隐藏锁文件（如 ~$合同.docx, .dwl, .dwl2）
    if let Some(name) = file_path.file_name() {
        let name_lower = name.to_string_lossy().to_lowercase();
        if name_lower.starts_with("~$")
            || name_lower.ends_with(".dwl")
            || name_lower.ends_with(".dwl2")
            || name_lower == "desktop.ini"
        {
            return false;
        }
    }

    true
}

/// 判断单个文件是否符合某条规则的过滤条件与修改时间阈值
pub fn file_matches_rule(file_path: &Path, meta: &fs::Metadata, rule: &CleanRule, cfg: &AppConfig) -> bool {
    let name_lower = match file_path.file_name() {
        Some(n) => n.to_string_lossy().to_lowercase(),
        None => return false,
    };

    // 后缀或文件名前缀过滤（若两者皆为空，说明该目录本身是专用纯缓存目录，匹配其下全部非保护文件）
    let has_ext_filter = !rule.extensions.is_empty();
    let has_prefix_filter = !rule.filename_prefixes.is_empty();

    if has_ext_filter || has_prefix_filter {
        let ext_matched = if has_ext_filter {
            file_path
                .extension()
                .map(|e| {
                    let el = e.to_string_lossy().to_lowercase();
                    rule.extensions.iter().any(|re| re == &el)
                })
                .unwrap_or(false)
        } else {
            false
        };

        let prefix_matched = if has_prefix_filter {
            rule.filename_prefixes
                .iter()
                .any(|pre| name_lower.starts_with(&pre.to_lowercase()))
        } else {
            false
        };

        if !ext_matched && !prefix_matched {
            return false;
        }
    }

    // 计算文件最小保留时间（规则自定义天数 vs 全局近期文件保护小时数，取更严格者）
    let effective_days = cfg
        .custom_rule_age_days
        .get(&rule.id)
        .copied()
        .unwrap_or(rule.min_age_days);

    let rule_min_secs = (effective_days as u64) * 86_400;
    let global_guard_secs = if rule.min_age_days > 0 {
        (cfg.global_recent_guard_hours as u64) * 3_600
    } else {
        0
    };
    let required_age_secs = rule_min_secs.max(global_guard_secs);

    if required_age_secs > 0 {
        if let Ok(modified) = meta.modified() {
            if let Ok(age) = SystemTime::now().duration_since(modified) {
                if age < Duration::from_secs(required_age_secs) {
                    return false;
                }
            } else {
                // 文件时间在未来，谨慎跳过
                return false;
            }
        }
    }

    true
}

/// 扫描单条规则并返回匹配文件列表（当 `collect_all_paths` 为 true 时供清理器执行，false 时仅采集前 30 条供 UI 预览）
pub fn scan_single_rule(
    rule: &CleanRule,
    cfg: &AppConfig,
    running_procs: &HashSet<String>,
    collect_all_paths: bool,
) -> (RuleScanResult, Vec<ScannedFileItem>) {
    let active_processes: Vec<String> = rule
        .protect_processes
        .iter()
        .filter(|p| running_procs.contains(p.as_str()))
        .cloned()
        .collect();

    if rule.target_kind == RuleTargetKind::RecycleBin {
        let (bytes, count) = query_c_recycle_bin();
        let res = RuleScanResult {
            rule: rule.clone(),
            total_bytes: bytes,
            file_count: count,
            sample_files: if count > 0 {
                vec![ScannedFileItem {
                    path: "C:\\$Recycle.Bin (系统回收站内容)".into(),
                    size_bytes: bytes,
                    modified_ts: Local::now().timestamp(),
                }]
            } else {
                vec![]
            },
            active_processes,
            skipped_locked_or_denied: 0,
        };
        return (res, vec![]);
    }

    let mut seen_files: HashSet<PathBuf> = HashSet::new();
    let mut total_bytes: u64 = 0;
    let mut file_count: usize = 0;
    let mut skipped_denied: usize = 0;
    let mut sample_files: Vec<ScannedFileItem> = Vec::new();
    let mut all_matched: Vec<ScannedFileItem> = Vec::new();

    // 若规则只扫描 `%TEMP%` 下的特定后缀（如 `.ac$` / `.sv$`），限制递归深度避免重复深扫无关子目录；纯缓存目录可深扫
    let max_depth = if rule.path_patterns.iter().any(|p| p.eq_ignore_ascii_case("%TEMP%"))
        && !rule.extensions.is_empty()
    {
        3
    } else {
        8
    };

    for pattern in &rule.path_patterns {
        let roots = expand_wildcard_dirs(pattern);
        for root in roots {
            if !root.exists() {
                continue;
            }
            for entry_res in WalkDir::new(&root)
                .max_depth(max_depth)
                .follow_links(false)
                .into_iter()
            {
                let entry = match entry_res {
                    Ok(e) => e,
                    Err(_) => {
                        skipped_denied += 1;
                        continue;
                    }
                };
                if !entry.file_type().is_file() {
                    continue;
                }
                let path = entry.path();
                if !is_safe_file_target(path, &cfg.excluded_paths) {
                    continue;
                }
                let meta = match entry.metadata() {
                    Ok(m) => m,
                    Err(_) => {
                        skipped_denied += 1;
                        continue;
                    }
                };
                if !file_matches_rule(path, &meta, rule, cfg) {
                    continue;
                }
                if !seen_files.insert(path.to_path_buf()) {
                    continue;
                }

                let size = meta.len();
                let modified_ts = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);

                total_bytes = total_bytes.saturating_add(size);
                file_count += 1;

                let item = ScannedFileItem {
                    path: path.to_string_lossy().to_string(),
                    size_bytes: size,
                    modified_ts,
                };

                if sample_files.len() < 30 {
                    sample_files.push(item.clone());
                }
                if collect_all_paths {
                    all_matched.push(item);
                }
            }
        }
    }

    // 预览文件按体积从大到小排序，方便办公人员一眼看到大头
    sample_files.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));

    let result = RuleScanResult {
        rule: rule.clone(),
        total_bytes,
        file_count,
        sample_files,
        active_processes,
        skipped_locked_or_denied: skipped_denied,
    };

    (result, all_matched)
}

/// 扫描全部内置规则并汇总结果
pub fn run_full_scan(cfg: &AppConfig) -> ScanSummary {
    let start = Instant::now();
    let running_procs = get_running_process_names();
    let running_alerts = detect_office_running_alerts(&running_procs);
    let rules = builtin_rules();

    let mut results = Vec::with_capacity(rules.len());
    let mut total_reclaimable_bytes: u64 = 0;
    let mut safe_reclaimable_bytes: u64 = 0;
    let mut total_file_count: usize = 0;

    for rule in &rules {
        let (res, _) = scan_single_rule(rule, cfg, &running_procs, false);
        total_reclaimable_bytes = total_reclaimable_bytes.saturating_add(res.total_bytes);
        if rule.risk == RiskLevel::Safe {
            safe_reclaimable_bytes = safe_reclaimable_bytes.saturating_add(res.total_bytes);
        }
        total_file_count += res.file_count;
        results.push(res);
    }

    ScanSummary {
        scanned_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        duration_ms: start.elapsed().as_millis() as u64,
        total_reclaimable_bytes,
        safe_reclaimable_bytes,
        total_file_count,
        running_alerts,
        results,
    }
}

/// C 盘大文件 Top N 扫描（只读诊断，绝不自动删除，辅助办公用户找出占盘元凶）
pub fn scan_c_large_files(min_size_mb: u64, limit: usize) -> Vec<LargeFileEntry> {
    let min_bytes = min_size_mb.max(20) * 1024 * 1024;
    let user_profile = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users".into());

    // 聚焦办公用户最容易堆积大文件的用户目录与下载/文档/AppData，跳过 C:\Windows\WinSxS 硬链接干扰
    let scan_roots = vec![
        PathBuf::from(&user_profile),
        PathBuf::from("C:\\Temp"),
    ];

    let mut items: Vec<LargeFileEntry> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    // 检查根目录级系统大文件（通过目录枚举读取被内核独占锁定的休眠文件、交换文件大小）
    for sys_name in ["hiberfil.sys", "swapfile.sys", "pagefile.sys"] {
        if let Some(len) = locked_root_file_size(sys_name) {
            if len >= min_bytes {
                items.push(LargeFileEntry {
                    path: format!("C:\\{sys_name}"),
                    name: sys_name.to_string(),
                    size_bytes: len,
                    modified_ts: 0,
                    tag: "系统休眠/虚拟内存文件".into(),
                    advice: "系统内核独占管理文件，切勿强删；台式机可通过管理员命令 powercfg /h off 关闭休眠释放空间".into(),
                });
            }
        }
    }

    for root in scan_roots {
        if !root.exists() {
            continue;
        }
        for entry in WalkDir::new(&root)
            .max_depth(9)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.len() < min_bytes {
                continue;
            }
            let path = entry.path().to_path_buf();
            if !seen.insert(path.clone()) {
                continue;
            }

            let modified_ts = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);

            let (tag, advice) = classify_large_office_file(&path);
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();

            items.push(LargeFileEntry {
                path: path.to_string_lossy().to_string(),
                name,
                size_bytes: meta.len(),
                modified_ts,
                tag,
                advice,
            });
        }
    }

    items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    items.truncate(limit.max(10));
    items
}

fn classify_large_office_file(path: &Path) -> (String, String) {
    let lower = path.to_string_lossy().to_lowercase();
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    if ext == "dwg" || ext == "dxf" || ext == "rvt" {
        return (
            "CAD / BIM 正式图纸".into(),
            "重要设计原件！请勿删除，若体积过大可归档移动至 D 盘项目文件夹".into(),
        );
    }
    if ext == "sv$" || ext == "bak" {
        return (
            "CAD 备份 / 自动保存快照".into(),
            "确认对应正式 .dwg 图纸正常后，可安全移至回收站".into(),
        );
    }
    if ext == "pst" || ext == "ost" {
        return (
            "Outlook 本地邮件数据文件".into(),
            "切勿直接删除！可在 Outlook 账户数据文件设置中执行压缩或迁移路径".into(),
        );
    }
    if lower.contains("wechat files") || lower.contains("wxwork") {
        return (
            "微信 / 企业微信接收文件".into(),
            "可在聊天软件「设置 -> 文件管理」中一键将整个存储目录迁移到 D 盘".into(),
        );
    }
    if lower.contains("wps cloud files") || lower.contains("kingsoft") {
        return (
            "WPS 云文档副本 / 备份".into(),
            "建议在 WPS 客户端设置中更改云文档缓存与自动备份目录至非系统盘".into(),
        );
    }
    if matches!(ext.as_str(), "exe" | "msi" | "iso" | "zip" | "7z" | "rar") && lower.contains("downloads") {
        return (
            "下载目录大型安装包 / 压缩包".into(),
            "若软件已安装完毕或压缩包已解压归档，打开所在文件夹核实后即可删除".into(),
        );
    }
    if matches!(ext.as_str(), "mp4" | "mov" | "mkv" | "avi") {
        return (
            "大型视频 / 录屏文件".into(),
            "会议录屏或视频素材，建议移动至其他数据盘保存".into(),
        );
    }
    if ext == "dmp" || ext == "hdmp" {
        return (
            "程序崩溃内存转储文件".into(),
            "软件闪退留下的调试转储文件，普通办公用户可直接删除".into(),
        );
    }

    (
        "大型数据文件".into(),
        "点击右侧「定位文件」在资源管理器核实用途后再决定迁移或清理".into(),
    )
}
