use crate::dedup::classify_group_category;
use crate::models::{
    atomic_write_json, load_config, resolve_data_dir, BatchRenamePreview, BatchRenameRequest,
    BatchRenameResult, FastSearchHit, FastSearchReport, FastSearchRequest, GpuBindingItem,
    GpuBindingOverview, IpSwitchOverview, IpSwitchProfile, ManifestExportResult, NetAdapterInfo,
    NetCheckStep, NetDiagReport, RenamePreviewRow, RescueCandidateItem, RescueRestoreResult,
    SyncDiffItem, SyncExecuteResult, SyncPair, SyncPreviewReport, WorkstationAssetCard,
};
#[cfg(target_os = "windows")]
use crate::optimizer::{win_reg, HiveKind, SavedRegVal};
use crate::system::{
    clean_exe_path, clean_win_path, current_user_slug, ensure_smb_share_connected, humanize_io_err,
    is_network_path, is_process_elevated, is_reparse_or_dehydrated, list_mounted_network_drives,
    lookup_windows_stored_cred_user, par_fold_limit,
};
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sysinfo::{Disks, System};
use walkdir::WalkDir;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const DIRECTX_GPU_PREF_SUBKEY: &str = r"Software\Microsoft\DirectX\UserGpuPreferences";

const SEARCH_SKIP_DIRS: &[&str] = &[
    "$recycle.bin",
    "system volume information",
    "config.msi",
    "recovery",
    "msocache",
    "$extend",
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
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

fn meta_mtime_ms(m: &fs::Metadata) -> i64 {
    m.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_millis() as i64)
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn human_bytes(b: u64) -> String {
    if b == 0 {
        return "0 B".into();
    }
    const U: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut idx = 0usize;
    while v >= 1024.0 && idx + 1 < U.len() {
        v /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{b} B")
    } else if v >= 100.0 {
        format!("{v:.0} {}", U[idx])
    } else if v >= 10.0 {
        format!("{v:.1} {}", U[idx])
    } else {
        format!("{v:.2} {}", U[idx])
    }
}

fn human_age(age_secs: i64) -> String {
    if age_secs < 60 {
        "刚刚".into()
    } else if age_secs < 3600 {
        format!("{} 分钟前", age_secs / 60)
    } else if age_secs < 86_400 {
        format!("{} 小时前", age_secs / 3600)
    } else {
        format!("{} 天前", age_secs / 86_400)
    }
}

fn resolve_real_desktop_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let SavedRegVal::Sz(raw) = win_reg::query_value(
            HiveKind::Hkcu,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            "Desktop",
        ) {
            let up = std::env::var("USERPROFILE").unwrap_or_else(|_| r"C:\Users\Default".into());
            let expanded = raw.replace("%USERPROFILE%", &up).replace("%userprofile%", &up);
            let p = PathBuf::from(clean_win_path(&expanded));
            if p.exists() {
                return p;
            }
        }
    }
    let up = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".into());
    let desk = PathBuf::from(&up).join("Desktop");
    if desk.exists() { desk } else { PathBuf::from(up) }
}

/// 使用系统默认关联程序直接打开指定文件（原生 ShellExecuteW，兼容本地与局域网 NAS 路径，零 cmd.exe 转义风险）
pub fn open_file_with_default_app(target_path: &str) -> Result<(), String> {
    let cleaned = clean_win_path(target_path);
    let _ = ensure_smb_share_connected(&cleaned);
    let p = Path::new(&cleaned);
    if !p.exists() {
        return Err(format!("文件不存在或当前账号无访问权限：{cleaned}"));
    }
    #[cfg(target_os = "windows")]
    unsafe {
        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: isize,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }
        let to_w = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
        let op_w = to_w("open");
        let file_w = to_w(&cleaned);
        let dir_str = p.parent().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default();
        let dir_w = (!dir_str.is_empty()).then(|| to_w(&dir_str));
        let rc = ShellExecuteW(
            0,
            op_w.as_ptr(),
            file_w.as_ptr(),
            std::ptr::null(),
            dir_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
            1, // SW_SHOWNORMAL
        );
        if rc <= 32 {
            return Err(format!("调用默认关联程序打开失败（返回码 {rc}）"));
        }
        return Ok(());
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("仅支持 Windows 环境打开文件".into())
    }
}

// ============================================================================
// 模块 1：CAD / WPS / Office 闪退与断电未保存急救援助中心
// ============================================================================

fn read_magic_header(path: &Path) -> [u8; 8] {
    let mut buf = [0u8; 8];
    if let Ok(mut f) = File::open(path) {
        let _ = f.read(&mut buf);
    }
    buf
}

fn is_dwg_magic(hdr: &[u8; 8]) -> bool {
    &hdr[..4] == b"AC10"
}

fn is_zip_ooxml_magic(hdr: &[u8; 8]) -> bool {
    &hdr[..4] == b"PK\x03\x04"
}

fn is_ole2_doc_magic(hdr: &[u8; 8]) -> bool {
    &hdr[..4] == b"\xD0\xCF\x11\xE0"
}

/// 解析 WPS 历史备份文件名（例如 `桥梁方案.docx.202612190930.bak` 或 `预算汇总.et.bak`）还原真实扩展名与干净文件名
fn parse_wps_backup_name(fname: &str, hdr: &[u8; 8]) -> Option<(String, String)> {
    let lower = fname.to_ascii_lowercase();
    let known_exts = ["docx", "doc", "wps", "xlsx", "xls", "et", "pptx", "ppt", "dps", "pdf"];
    let stripped_bak = if lower.ends_with(".bak") { &fname[..fname.len() - 4] } else { fname };
    // 若末尾是 `.20261219...` 纯数字时间戳段则进一步剥离
    let core = match stripped_bak.rsplit_once('.') {
        Some((lhs, rhs)) if rhs.len() >= 6 && rhs.bytes().all(|b| b.is_ascii_digit() || b == b'_' || b == b'-') => lhs,
        _ => stripped_bak,
    };
    if let Some((stem, ext)) = core.rsplit_once('.') {
        if let Some(&matched) = known_exts.iter().find(|&&k| ext.eq_ignore_ascii_case(k)) {
            if !stem.trim().is_empty() {
                return Some((format!("{stem}.{matched}"), matched.to_string()));
            }
        }
    }
    if lower.ends_with(".bak") || lower.ends_with(".tmp") {
        if is_zip_ooxml_magic(hdr) {
            return Some((format!("{core}.docx"), "docx".into()));
        } else if is_ole2_doc_magic(hdr) {
            return Some((format!("{core}.doc"), "doc".into()));
        }
    }
    None
}

fn strip_cad_autosave_tail(stem: &str) -> String {
    // AutoCAD 自动保存常见命名：`总平面图_1_1_4928.sv$` -> 还原易读名称 `总平面图`
    let parts: Vec<&str> = stem.split('_').collect();
    if parts.len() >= 4
        && parts[parts.len() - 1].bytes().all(|b| b.is_ascii_digit())
        && parts[parts.len() - 2].bytes().all(|b| b.is_ascii_digit())
        && parts[parts.len() - 3].bytes().all(|b| b.is_ascii_digit())
    {
        let base = parts[..parts.len() - 3].join("_");
        if !base.trim().is_empty() {
            return base;
        }
    }
    stem.to_string()
}

pub(crate) fn scan_unsaved_rescues_in_roots(
    cad_dirs: &[(PathBuf, usize)],
    wps_dirs: &[PathBuf],
    office_dirs: &[(PathBuf, &'static str)],
    max_age_days: u32,
) -> Vec<RescueCandidateItem> {
    let now = now_ms();
    let max_age_ms = (max_age_days.clamp(1, 90) as i64) * 86_400_000;
    let mut seen_paths = HashSet::new();
    let mut items = Vec::new();

    let mut push_cand = |app_kind: &str, app_label: &str, path: &Path, display_name: String, restore_ext: &str, meta: &fs::Metadata| {
        let p_str = clean_win_path(&path.to_string_lossy());
        if !seen_paths.insert(p_str.to_ascii_lowercase()) {
            return;
        }
        let mtime = meta_mtime_ms(meta);
        if mtime <= 0 || now.saturating_sub(mtime) > max_age_ms {
            return;
        }
        let age_secs = (now.saturating_sub(mtime) / 1000).max(0);
        let id = blake3::hash(p_str.to_ascii_lowercase().as_bytes()).to_hex()[..16].to_string();
        items.push(RescueCandidateItem {
            id,
            app_kind: app_kind.into(),
            app_label: app_label.into(),
            source_path: p_str,
            display_name,
            restore_ext: restore_ext.into(),
            size_bytes: meta.len(),
            modified_ts: mtime,
            age_label: human_age(age_secs),
        });
    };

    // 1. CAD 自动保存 (.sv$ / .ac$ / .zw$ / 近期 DWG 签名头 .bak)
    for (dir, max_d) in cad_dirs {
        if !dir.exists() {
            continue;
        }
        for ent in WalkDir::new(dir).max_depth(*max_d).follow_links(false).into_iter().flatten() {
            if !ent.file_type().is_file() {
                continue;
            }
            let p = ent.path();
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
            if !matches!(ext.as_str(), "sv$" | "ac$" | "zw$" | "bak") {
                continue;
            }
            let Ok(meta) = ent.metadata() else { continue };
            if meta.len() < 1024 {
                continue;
            }
            let hdr = read_magic_header(p);
            if matches!(ext.as_str(), "ac$" | "zw$" | "bak") && !is_dwg_magic(&hdr) {
                continue;
            }
            let raw_stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "未命名图纸".into());
            let clean_stem = strip_cad_autosave_tail(&raw_stem);
            let label = match ext.as_str() {
                "sv$" => "CAD 定时自动保存快照 (.sv$)",
                "bak" => "CAD 同目录上一次保存备份 (.bak)",
                _ => "CAD 崩溃前临时图形缓存 (.ac$)",
            };
            push_cand("cad", label, p, format!("{clean_stem}.dwg"), "dwg", &meta);
        }
    }

    // 2. WPS 本地历史自动备份仓
    for dir in wps_dirs {
        if !dir.exists() {
            continue;
        }
        let real_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
        for ent in WalkDir::new(&real_dir).max_depth(5).follow_links(false).into_iter().flatten() {
            if !ent.file_type().is_file() {
                continue;
            }
            let p = ent.path();
            let Ok(meta) = ent.metadata() else { continue };
            if meta.len() < 512 {
                continue;
            }
            let fname = ent.file_name().to_string_lossy();
            let hdr = read_magic_header(p);
            if let Some((disp, rext)) = parse_wps_backup_name(&fname, &hdr) {
                push_cand("wps", "WPS Office 本地历史自动备份", p, disp, &rext, &meta);
            }
        }
    }

    // 3. Microsoft Office (Word / Excel / PowerPoint) 自动恢复快照 (.asd / .wbk / .xar / .pcb / UnsavedFiles)
    for (dir, app_hint) in office_dirs {
        if !dir.exists() {
            continue;
        }
        for ent in WalkDir::new(dir).max_depth(4).follow_links(false).into_iter().flatten() {
            if !ent.file_type().is_file() {
                continue;
            }
            let p = ent.path();
            let fname = ent.file_name().to_string_lossy();
            if fname.starts_with("~$") {
                continue; // 跳过仅 162 字节的用户名单行锁文件
            }
            let Ok(meta) = ent.metadata() else { continue };
            if meta.len() < 1024 {
                continue;
            }
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
            let hdr = read_magic_header(p);
            let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "未保存文档".into());

            let resolved: Option<(&str, &str)> = match (*app_hint, ext.as_str()) {
                (_, "asd") | (_, "wbk") => Some((
                    "Word 自动恢复未保存快照 (.asd)",
                    if is_ole2_doc_magic(&hdr) { "doc" } else { "docx" },
                )),
                (_, "xar") | (_, "xlk") => Some((
                    "Excel 自动恢复未保存表格 (.xar)",
                    if is_ole2_doc_magic(&hdr) { "xls" } else { "xlsx" },
                )),
                ("excel", "xlsb") => Some(("Excel 二进制自动恢复快照 (.xlsb)", "xlsb")),
                (_, "pcb") => Some(("PowerPoint 自动恢复演示文稿 (.pcb)", "pptx")),
                ("unsaved", _) if is_zip_ooxml_magic(&hdr) || is_ole2_doc_magic(&hdr) => {
                    let guess = if fname.to_ascii_lowercase().contains("xls") {
                        if is_ole2_doc_magic(&hdr) { "xls" } else { "xlsx" }
                    } else if fname.to_ascii_lowercase().contains("ppt") {
                        if is_ole2_doc_magic(&hdr) { "ppt" } else { "pptx" }
                    } else if is_ole2_doc_magic(&hdr) {
                        "doc"
                    } else {
                        "docx"
                    };
                    Some(("Office 未保存文档恢复仓", guess))
                }
                _ => None,
            };

            if let Some((lbl, rext)) = resolved {
                push_cand("office", lbl, p, format!("{stem}.{rext}"), rext, &meta);
            }
        }
    }

    items.sort_by(|a, b| b.modified_ts.cmp(&a.modified_ts));
    items.truncate(250);
    items
}

pub fn scan_unsaved_rescues(max_age_days: u32) -> Vec<RescueCandidateItem> {
    let up = std::env::var("USERPROFILE").unwrap_or_else(|_| r"C:\Users\Default".into());
    let appdata = std::env::var("APPDATA").unwrap_or_else(|_| format!(r"{up}\AppData\Roaming"));
    let local_app = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| format!(r"{up}\AppData\Local"));

    let mut cad_dirs: Vec<(PathBuf, usize)> = vec![
        (std::env::temp_dir(), 3),
        (PathBuf::from(format!(r"{local_app}\Temp")), 3),
        (resolve_real_desktop_dir(), 3),
        (PathBuf::from(format!(r"{up}\Documents")), 3),
    ];

    // 补充迁移后的「资料备份」桌面与文档目录
    let user = current_user_slug();
    for d in Disks::new_with_refreshed_list().iter() {
        let mp = d.mount_point();
        for bk in [mp.join("资料备份").join(&user), mp.join(format!("资料备份_{user}"))] {
            if bk.exists() {
                cad_dirs.push((bk.join("桌面"), 3));
                cad_dirs.push((bk.join("文档"), 3));
            }
        }
    }

    let wps_dirs = vec![
        PathBuf::from(format!(r"{appdata}\Kingsoft\office6\backup")),
        PathBuf::from(format!(r"{local_app}\Kingsoft\WPS Cloud Files\userdata\qing\filecache")),
    ];

    let office_dirs: Vec<(PathBuf, &'static str)> = vec![
        (PathBuf::from(format!(r"{appdata}\Microsoft\Word")), "word"),
        (PathBuf::from(format!(r"{appdata}\Microsoft\Excel")), "excel"),
        (PathBuf::from(format!(r"{appdata}\Microsoft\PowerPoint")), "ppt"),
        (PathBuf::from(format!(r"{local_app}\Microsoft\Office\UnsavedFiles")), "unsaved"),
    ];

    scan_unsaved_rescues_in_roots(&cad_dirs, &wps_dirs, &office_dirs, max_age_days)
}

pub(crate) fn restore_rescue_file_to_dir(
    source_path: &str,
    restore_ext: &str,
    dest_root: &Path,
) -> Result<RescueRestoreResult, String> {
    let cleaned_src = clean_win_path(source_path);
    let src = Path::new(&cleaned_src);
    if !src.is_file() {
        return Err(format!("未保存快照源文件已不存在或已被系统清理：{cleaned_src}"));
    }
    let clean_ext: String = restore_ext
        .trim()
        .trim_start_matches('.')
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    let final_ext = if clean_ext.is_empty() { "dwg".to_string() } else { clean_ext };

    fs::create_dir_all(dest_root)
        .map_err(|e| format!("创建桌面急救找回文件夹失败：{}", humanize_io_err(&e)))?;

    let raw_fname = src.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "找回文件".into());
    let hdr = read_magic_header(src);
    let base_stem = if let Some((wps_disp, _)) = parse_wps_backup_name(&raw_fname, &hdr) {
        Path::new(&wps_disp)
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "WPS找回文档".into())
    } else {
        let s = src.file_stem().map(|x| x.to_string_lossy().into_owned()).unwrap_or_else(|| "找回文件".into());
        strip_cad_autosave_tail(&s)
    };
    let safe_stem: String = base_stem
        .chars()
        .map(|c| if "<>:\"/\\|?*".contains(c) || c.is_control() { '_' } else { c })
        .collect::<String>()
        .trim_matches(['.', ' '])
        .to_string();
    let stem_use = if safe_stem.is_empty() { "闪退找回文件".to_string() } else { safe_stem };

    let stamp = Local::now().format("%H%M%S").to_string();
    let mut dst = dest_root.join(format!("{stem_use}_急救恢复_{stamp}.{final_ext}"));
    for seq in 1..=99 {
        if !dst.exists() {
            break;
        }
        dst = dest_root.join(format!("{stem_use}_急救恢复_{stamp}_{seq}.{final_ext}"));
    }

    let bytes = fs::copy(src, &dst)
        .map_err(|e| format!("另存还原文件失败：{}", humanize_io_err(&e)))?;
    let dst_str = clean_win_path(&dst.to_string_lossy());
    Ok(RescueRestoreResult {
        restored_path: dst_str.clone(),
        size_bytes: bytes,
        message: format!("已无损另存恢复至「{dst_str}」（原备份快照亦完整保留，可直接双击打开核对内容）！"),
    })
}

pub fn restore_rescue_file(source_path: &str, restore_ext: &str) -> Result<RescueRestoreResult, String> {
    let today = Local::now().format("%Y-%m-%d").to_string();
    let dest_dir = resolve_real_desktop_dir().join(format!("闪退急救找回_{today}"));
    restore_rescue_file_to_dir(source_path, restore_ext, &dest_dir)
}

// ============================================================================
// 模块 2：图纸与提资文件「工程级批量重命名 + 一键撤销 + Excel 交付目录台账导出」
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RenameUndoRecord {
    executed_at: String,
    folder_path: String,
    pairs: Vec<(String, String)>, // (old_path, new_path)
}

fn rename_undo_file() -> PathBuf {
    resolve_data_dir().0.join("last_batch_rename.json")
}

fn load_rename_undo() -> Option<RenameUndoRecord> {
    fs::read_to_string(rename_undo_file())
        .ok()
        .and_then(|s| serde_json::from_str::<RenameUndoRecord>(&s).ok())
        .filter(|r| !r.pairs.is_empty())
}

fn undo_status_pair() -> (bool, Option<String>) {
    match load_rename_undo() {
        Some(r) => (
            true,
            Some(format!("{} 在「{}」批量改名 {} 项", r.executed_at, r.folder_path, r.pairs.len())),
        ),
        None => (false, None),
    }
}

fn strip_trailing_copy_markers(stem: &str) -> String {
    let mut cur = stem.trim_end().to_string();
    loop {
        let mut changed = false;
        for tail in [" - 副本", "_副本", "-副本", " 副本", " - Copy", " - copy", "_copy", " copy"] {
            if cur.len() > tail.len() && cur.to_lowercase().ends_with(&tail.to_lowercase()) {
                let cut = cur.len() - tail.len();
                if cur.is_char_boundary(cut) {
                    cur.truncate(cut);
                    cur = cur.trim_end().to_string();
                    changed = true;
                    break;
                }
            }
        }
        if changed {
            continue;
        }
        // 剥离末尾 (1) / （2） 编号尾巴
        let stripped_num = cur
            .strip_suffix(')')
            .and_then(|s| s.rsplit_once('('))
            .or_else(|| cur.strip_suffix('）').and_then(|s| s.rsplit_once('（')));
        if let Some((lhs, num_part)) = stripped_num {
            let t = num_part.trim();
            if !lhs.trim().is_empty() && !t.is_empty() && t.len() <= 4 && t.bytes().all(|b| b.is_ascii_digit()) {
                cur = lhs.trim_end().to_string();
                continue;
            }
        }
        break;
    }
    cur
}

fn replace_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    // 精确字面替换优先；若未命中且均为 ASCII 字母则不区分大小写替换
    if haystack.contains(needle) {
        return haystack.replace(needle, replacement);
    }
    if needle.is_ascii() {
        let h_low = haystack.to_ascii_lowercase();
        let n_low = needle.to_ascii_lowercase();
        if !h_low.contains(&n_low) {
            return haystack.to_string();
        }
        let mut out = String::with_capacity(haystack.len());
        let mut last = 0usize;
        for (idx, _) in h_low.match_indices(&n_low) {
            if haystack.is_char_boundary(idx) && haystack.is_char_boundary(idx + needle.len()) {
                out.push_str(&haystack[last..idx]);
                out.push_str(replacement);
                last = idx + needle.len();
            }
        }
        out.push_str(&haystack[last..]);
        return out;
    }
    haystack.to_string()
}

fn matches_ext_filter(file_name: &str, ext_filter: &str) -> bool {
    let f = ext_filter.trim();
    if f.is_empty() || f.eq_ignore_ascii_case("all") {
        return true;
    }
    let cat = classify_group_category(file_name);
    if matches!(f, "cad" | "office" | "pdf_doc" | "image" | "video" | "audio" | "archive") {
        return cat == f;
    }
    let ext = Path::new(file_name).extension().and_then(|e| e.to_str()).unwrap_or("");
    f.split([',', ';', ' ', '|'])
        .map(|s| s.trim().trim_start_matches('.'))
        .filter(|s| !s.is_empty())
        .any(|want| ext.eq_ignore_ascii_case(want))
}

fn has_illegal_win_filename_char(name: &str) -> Option<&'static str> {
    if name.trim().is_empty() {
        return Some("新文件名不能为空");
    }
    if name.ends_with(' ') || name.ends_with('.') {
        return Some("Windows 文件名不能以空格或句点结尾");
    }
    if name.chars().any(|c| "<>:\"/\\|?*".contains(c) || c.is_control()) {
        return Some("包含 Windows 禁止的文件名特殊字符 (< > : \" / \\ | ? *)");
    }
    let stem_upper = Path::new(name)
        .file_stem()
        .map(|s| s.to_string_lossy().to_ascii_uppercase())
        .unwrap_or_default();
    if matches!(
        stem_upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "COM1" | "COM2" | "COM3" | "COM4" | "LPT1" | "LPT2" | "LPT3"
    ) {
        return Some("属于 Windows 保留设备名，无法创建");
    }
    None
}

pub fn preview_batch_rename(req: &BatchRenameRequest) -> Result<BatchRenamePreview, String> {
    let folder_clean = clean_win_path(&req.folder_path);
    if folder_clean.is_empty() {
        return Err("请先选择需要批量重命名的文件夹".into());
    }
    let _ = ensure_smb_share_connected(&folder_clean);
    let root = Path::new(&folder_clean);
    if !root.is_dir() {
        return Err(format!("目标文件夹不存在或当前账号无访问权限：{folder_clean}"));
    }

    let max_d = if req.include_subdirs { 8 } else { 1 };
    let mut files: Vec<PathBuf> = WalkDir::new(root)
        .max_depth(max_d)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if !e.file_type().is_dir() || e.depth() == 0 {
                return true;
            }
            let n = e.file_name().to_string_lossy();
            !SEARCH_SKIP_DIRS.iter().any(|sk| n.eq_ignore_ascii_case(sk))
        })
        .flatten()
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| {
            let fn_str = e.file_name().to_string_lossy().into_owned();
            if fn_str.starts_with("~$") || fn_str.starts_with(".__oc_ren_") || fn_str.eq_ignore_ascii_case("desktop.ini") || fn_str.eq_ignore_ascii_case("thumbs.db") {
                return None;
            }
            matches_ext_filter(&fn_str, &req.ext_filter).then(|| e.into_path())
        })
        .collect();

    files.sort_by(|a, b| a.to_string_lossy().to_lowercase().cmp(&b.to_string_lossy().to_lowercase()));

    let pad = (req.number_pad.clamp(1, 6)) as usize;
    let start_num = req.number_start;
    let sep = if req.number_sep.is_empty() { "" } else { req.number_sep.as_str() };

    let mut rows = Vec::with_capacity(files.len());
    let mut batch_old_keys: HashSet<String> = HashSet::with_capacity(files.len());
    for p in &files {
        batch_old_keys.insert(clean_win_path(&p.to_string_lossy()).to_lowercase());
    }

    let mut target_counts: HashMap<String, usize> = HashMap::with_capacity(files.len());

    for (idx, p) in files.iter().enumerate() {
        let old_path = clean_win_path(&p.to_string_lossy());
        let old_name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let ext_opt = p.extension().map(|e| e.to_string_lossy().into_owned());
        let orig_stem = match &ext_opt {
            Some(ext) if old_name.len() > ext.len() + 1 => old_name[..old_name.len() - ext.len() - 1].to_string(),
            _ => old_name.clone(),
        };

        let mut stem = orig_stem;
        if req.strip_copy_suffix {
            stem = strip_trailing_copy_markers(&stem);
        }
        if !req.find_text.is_empty() {
            stem = replace_case_insensitive(&stem, &req.find_text, &req.replace_text);
        }
        if !req.prefix.is_empty() {
            stem = format!("{}{stem}", req.prefix);
        }
        if !req.suffix.is_empty() {
            stem = format!("{stem}{}", req.suffix);
        }
        let seq_val = start_num.saturating_add(idx as u32);
        match req.number_mode.as_str() {
            "prefix" => {
                stem = format!("{seq_val:0width$}{sep}{stem}", width = pad);
            }
            "suffix" => {
                stem = format!("{stem}{sep}{seq_val:0width$}", width = pad);
            }
            _ => {}
        }

        let new_name = match &ext_opt {
            Some(ext) if !ext.is_empty() => format!("{stem}.{ext}"),
            _ => stem.clone(),
        };
        let parent = p.parent().unwrap_or(root);
        let new_path_buf = parent.join(&new_name);
        let new_path = clean_win_path(&new_path_buf.to_string_lossy());
        let rel_dir = parent
            .strip_prefix(root)
            .ok()
            .map(|r| r.to_string_lossy().into_owned())
            .unwrap_or_default();
        let changed = old_name != new_name;

        let key = new_path.to_lowercase();
        *target_counts.entry(key).or_insert(0) += 1;

        let mut conflict = false;
        let mut conflict_reason = String::new();
        if stem.trim().is_empty() {
            conflict = true;
            conflict_reason = "替换后主文件名为空".into();
        } else if let Some(illegal) = has_illegal_win_filename_char(&new_name) {
            conflict = true;
            conflict_reason = illegal.into();
        }

        rows.push(RenamePreviewRow {
            old_path,
            old_name,
            new_path,
            new_name,
            rel_dir,
            changed,
            conflict,
            conflict_reason,
        });
    }

    // 二次扫描重名碰撞（批内互相重名 + 与目录内未参与重命名的既有文件重名）
    for row in &mut rows {
        if row.conflict {
            continue;
        }
        let key = row.new_path.to_lowercase();
        if target_counts.get(&key).copied().unwrap_or(0) > 1 {
            row.conflict = true;
            row.conflict_reason = "与本批次内其他文件改名后重名冲突".into();
        } else if row.changed && !batch_old_keys.contains(&key) && Path::new(&row.new_path).exists() {
            row.conflict = true;
            row.conflict_reason = "文件夹内已存在同名文件，已拦截防覆盖".into();
        }
    }

    let changed_count = rows.iter().filter(|r| r.changed).count();
    let conflict_count = rows.iter().filter(|r| r.conflict).count();
    let (can_undo, last_undo_summary) = undo_status_pair();

    Ok(BatchRenamePreview {
        folder_path: folder_clean,
        total_matched: rows.len(),
        changed_count,
        conflict_count,
        can_undo,
        last_undo_summary,
        rows,
    })
}

/// 两阶段无冲突原子重命名引擎（先统一迁至同目录唯一临时跳板名，再迁至目标名，彻底解决 `001->002, 002->003` 顺移覆盖及中途占用半截失败问题！）
fn execute_two_phase_rename(pairs: &[(String, String)]) -> Result<(), String> {
    if pairs.is_empty() {
        return Ok(());
    }
    let pid = std::process::id();
    let mut staged: Vec<(PathBuf, PathBuf, PathBuf)> = Vec::with_capacity(pairs.len());

    for (idx, (old_s, new_s)) in pairs.iter().enumerate() {
        let old_p = PathBuf::from(old_s);
        let new_p = PathBuf::from(new_s);
        let parent = old_p.parent().ok_or_else(|| format!("无效文件路径：{old_s}"))?;
        let tmp_p = parent.join(format!(".__oc_ren_{pid}_{idx}.tmp"));
        if let Err(e) = fs::rename(&old_p, &tmp_p) {
            // 第 1 阶段任一文件被 CAD/WPS 占用或无写权限 -> 全量无损回滚已暂存项！
            for (orig, tmp_done, _) in staged.into_iter().rev() {
                let _ = fs::rename(tmp_done, orig);
            }
            return Err(format!(
                "重命名中止（所有文件已无损恢复原名）：无法重命名「{}」—— {}",
                old_p.display(),
                humanize_io_err(&e)
            ));
        }
        staged.push((old_p, tmp_p, new_p));
    }

    for i in 0..staged.len() {
        let (_, ref tmp_p, ref new_p) = staged[i];
        if let Err(e) = fs::rename(tmp_p, new_p) {
            // 回滚第 2 阶段已完成项及剩余暂存项
            for j in (0..i).rev() {
                let _ = fs::rename(&staged[j].2, &staged[j].0);
            }
            for j in i..staged.len() {
                let _ = fs::rename(&staged[j].1, &staged[j].0);
            }
            return Err(format!(
                "写入新文件名「{}」失败（已全量回滚原名）：{}",
                new_p.display(),
                humanize_io_err(&e)
            ));
        }
    }
    Ok(())
}

pub fn execute_batch_rename(req: &BatchRenameRequest) -> Result<BatchRenameResult, String> {
    let preview = preview_batch_rename(req)?;
    if preview.conflict_count > 0 {
        return Err(format!(
            "当前重命名规则存在 {} 处重名或非法字符冲突，请先调整规则消除标红冲突后再执行。",
            preview.conflict_count
        ));
    }
    let pairs: Vec<(String, String)> = preview
        .rows
        .into_iter()
        .filter(|r| r.changed)
        .map(|r| (r.old_path, r.new_path))
        .collect();
    if pairs.is_empty() {
        let (can_undo, last_undo_summary) = undo_status_pair();
        return Ok(BatchRenameResult {
            renamed_count: 0,
            can_undo,
            last_undo_summary,
            message: "当前没有需要修改名称的文件。".into(),
        });
    }

    execute_two_phase_rename(&pairs)?;

    let record = RenameUndoRecord {
        executed_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        folder_path: preview.folder_path.clone(),
        pairs: pairs.clone(),
    };
    let _ = atomic_write_json(&rename_undo_file(), &record);
    let (can_undo, last_undo_summary) = undo_status_pair();

    Ok(BatchRenameResult {
        renamed_count: pairs.len(),
        can_undo,
        last_undo_summary,
        message: format!("已成功批量重命名 {} 个文件（如发现改错，可随时点击「一键原位撤销上次重命名」恢复）！", pairs.len()),
    })
}

pub fn undo_last_batch_rename() -> Result<BatchRenameResult, String> {
    let rec = load_rename_undo().ok_or("当前没有可撤销的批量重命名记录")?;
    let _ = ensure_smb_share_connected(&rec.folder_path);

    let reverse_pairs: Vec<(String, String)> = rec
        .pairs
        .iter()
        .map(|(old_p, new_p)| (new_p.clone(), old_p.clone()))
        .collect();

    let reversed_sources: HashSet<String> = reverse_pairs.iter().map(|(src, _)| src.to_lowercase()).collect();
    for (cur_p, orig_p) in &reverse_pairs {
        if !Path::new(cur_p).exists() {
            return Err(format!("无法完整撤销：文件「{cur_p}」已被移动或再次改名"));
        }
        if !reversed_sources.contains(&orig_p.to_lowercase()) && Path::new(orig_p).exists() {
            return Err(format!("无法安全撤销：原位置「{orig_p}」已存在新生成的同名文件，已拦截防覆盖"));
        }
    }

    execute_two_phase_rename(&reverse_pairs)?;
    let _ = fs::remove_file(rename_undo_file());

    Ok(BatchRenameResult {
        renamed_count: reverse_pairs.len(),
        can_undo: false,
        last_undo_summary: None,
        message: format!("已将 {} 个文件 100% 原位恢复为改名前的原始文件名！", reverse_pairs.len()),
    })
}

fn csv_cell(val: &str) -> String {
    // 防御 Excel CSV 公式注入 (=, +, -, @) 并标准转义双引号
    let safe = if val.starts_with(['=', '+', '-', '@']) {
        format!("'{val}")
    } else {
        val.to_string()
    };
    format!("\"{}\"", safe.replace('"', "\"\""))
}

pub(crate) fn export_folder_manifest_csv_to(
    folder_path: &str,
    include_subdirs: bool,
    out_csv: &Path,
) -> Result<ManifestExportResult, String> {
    let folder_clean = clean_win_path(folder_path);
    if folder_clean.is_empty() {
        return Err("请先选择要导出交付目录台账的文件夹".into());
    }
    let _ = ensure_smb_share_connected(&folder_clean);
    let root = Path::new(&folder_clean);
    if !root.is_dir() {
        return Err(format!("目标文件夹不存在或无访问权限：{folder_clean}"));
    }

    let max_d = if include_subdirs { 12 } else { 1 };
    let mut entries: Vec<(String, String, String, u64, i64, String)> = Vec::new();
    let mut total_bytes = 0u64;

    for ent in WalkDir::new(root)
        .max_depth(max_d)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if !e.file_type().is_dir() || e.depth() == 0 {
                return true;
            }
            let n = e.file_name().to_string_lossy();
            !SEARCH_SKIP_DIRS.iter().any(|sk| n.eq_ignore_ascii_case(sk))
        })
        .flatten()
    {
        if !ent.file_type().is_file() {
            continue;
        }
        let fname = ent.file_name().to_string_lossy().into_owned();
        if fname.starts_with("~$") || fname.eq_ignore_ascii_case("desktop.ini") || fname.eq_ignore_ascii_case("thumbs.db") {
            continue;
        }
        let Ok(meta) = ent.metadata() else { continue };
        let sz = meta.len();
        total_bytes = total_bytes.saturating_add(sz);
        let mtime = meta_mtime_ms(&meta);
        let ext = ent
            .path()
            .extension()
            .map(|e| format!(".{}", e.to_string_lossy().to_uppercase()))
            .unwrap_or_else(|| "无后缀".into());
        let rel_dir = ent
            .path()
            .parent()
            .and_then(|p| p.strip_prefix(root).ok())
            .map(|r| {
                let s = r.to_string_lossy().into_owned();
                if s.is_empty() { "根目录".into() } else { s }
            })
            .unwrap_or_else(|| "根目录".into());
        let full_p = clean_win_path(&ent.path().to_string_lossy());
        entries.push((rel_dir, fname, ext, sz, mtime, full_p));
    }

    entries.sort_by(|a, b| {
        (a.0.to_lowercase(), a.1.to_lowercase()).cmp(&(b.0.to_lowercase(), b.1.to_lowercase()))
    });

    if let Some(par) = out_csv.parent() {
        fs::create_dir_all(par).map_err(|e| format!("创建导出目录失败：{}", humanize_io_err(&e)))?;
    }
    let mut f = File::create(out_csv).map_err(|e| format!("创建台账文件失败：{}", humanize_io_err(&e)))?;
    // 写入 UTF-8 BOM (\xEF\xBB\xBF)，确保中文版 Excel / WPS 表格双击打开 100% 不乱码！
    f.write_all(&[0xEF, 0xBB, 0xBF])
        .map_err(|e| format!("写入台账头失败：{e}"))?;
    writeln!(f, "序号,文件名称,格式类型,所属子目录,文件大小,精确字节数,最后修改时间,完整存储路径")
        .map_err(|e| format!("写入表头失败：{e}"))?;

    for (i, (rel_d, name, ext, sz, mtime, full_p)) in entries.iter().enumerate() {
        let dt = chrono::DateTime::from_timestamp_millis(*mtime)
            .map(|u| u.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_else(|| "-".into());
        writeln!(
            f,
            "{},{},{},{},{},{},{},{}",
            i + 1,
            csv_cell(name),
            csv_cell(ext),
            csv_cell(rel_d),
            csv_cell(&human_bytes(*sz)),
            sz,
            csv_cell(&dt),
            csv_cell(full_p),
        )
        .map_err(|e| format!("写入台账行失败：{e}"))?;
    }

    let csv_str = clean_win_path(&out_csv.to_string_lossy());
    Ok(ManifestExportResult {
        csv_path: csv_str.clone(),
        row_count: entries.len(),
        total_bytes,
        message: format!(
            "已导出 {} 个文件的交付目录台账至桌面「{}」（可直接用 Excel / WPS 表格双击打开打印或发给甲方）！",
            entries.len(),
            csv_str
        ),
    })
}

pub fn export_folder_manifest_csv(folder_path: &str, include_subdirs: bool) -> Result<ManifestExportResult, String> {
    let clean = clean_win_path(folder_path);
    let dir_name = Path::new(&clean)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "项目资料".into());
    let safe_name: String = dir_name
        .chars()
        .map(|c| if "<>:\"/\\|?*".contains(c) || c.is_control() { '_' } else { c })
        .collect();
    let stamp = Local::now().format("%Y%m%d_%H%M%S").to_string();
    let out_csv = resolve_real_desktop_dir().join(format!("{safe_name}_交付文件清单台账_{stamp}.csv"));
    export_folder_manifest_csv_to(&clean, include_subdirs, &out_csv)
}

// ============================================================================
// 模块 3：本机工作盘 ↔ 局域网 NAS / 移动硬盘「下班一键单向安全增量提资备份」
// ============================================================================

fn sync_pairs_file() -> PathBuf {
    resolve_data_dir().0.join("sync_pairs.json")
}

pub fn get_sync_pairs() -> Vec<SyncPair> {
    fs::read_to_string(sync_pairs_file())
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<SyncPair>>(&s).ok())
        .unwrap_or_default()
}

fn validate_sync_dirs(source_raw: &str, target_raw: &str) -> Result<(PathBuf, PathBuf), String> {
    let src_s = clean_win_path(source_raw);
    let dst_s = clean_win_path(target_raw);
    if src_s.is_empty() || dst_s.is_empty() {
        return Err("请完整填写「源工作目录」与「目标备份目录」".into());
    }
    let _ = ensure_smb_share_connected(&src_s);
    let _ = ensure_smb_share_connected(&dst_s);

    let src_p = PathBuf::from(&src_s);
    if !src_p.is_dir() {
        return Err(format!("源工作目录不存在或无读取权限：{src_s}"));
    }
    let dst_p = PathBuf::from(&dst_s);

    let norm_key = |p: &Path, raw: &str| -> String {
        if is_network_path(p) {
            clean_win_path(raw).replace('/', "\\").trim_end_matches('\\').to_ascii_lowercase()
        } else {
            fs::canonicalize(p)
                .map(|c| clean_win_path(&c.to_string_lossy()))
                .unwrap_or_else(|_| clean_win_path(raw))
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase()
        }
    };
    let sk = norm_key(&src_p, &src_s);
    let dk = norm_key(&dst_p, &dst_s);
    let sep = if cfg!(windows) || sk.starts_with(r"\\") { '\\' } else { '/' };
    if sk == dk || dk.starts_with(&format!("{sk}{sep}")) || sk.starts_with(&format!("{dk}{sep}")) {
        return Err("源目录与目标备份目录不能相同，也不能互为父子嵌套目录（防止循环递归备份）！".into());
    }
    Ok((src_p, dst_p))
}

pub fn save_sync_pair(mut pair: SyncPair) -> Result<Vec<SyncPair>, String> {
    let (src_p, dst_p) = validate_sync_dirs(&pair.source_dir, &pair.target_dir)?;
    pair.source_dir = src_p.to_string_lossy().into_owned();
    pair.target_dir = dst_p.to_string_lossy().into_owned();
    if pair.name.trim().is_empty() {
        let sn = src_p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "工作目录".into());
        pair.name = format!("{sn} → 增量备份");
    }
    if pair.id.trim().is_empty() {
        pair.id = format!("sp_{}", now_ms());
    }
    let mut list = get_sync_pairs();
    if let Some(ex) = list.iter_mut().find(|x| x.id == pair.id) {
        *ex = pair;
    } else {
        list.push(pair);
    }
    atomic_write_json(&sync_pairs_file(), &list)?;
    Ok(list)
}

pub fn remove_sync_pair(id: &str) -> Result<Vec<SyncPair>, String> {
    let mut list = get_sync_pairs();
    list.retain(|x| x.id != id);
    atomic_write_json(&sync_pairs_file(), &list)?;
    Ok(list)
}

fn is_temp_lock_or_junk_file(fname: &str) -> bool {
    let low = fname.to_ascii_lowercase();
    if low.starts_with("~$") || low.starts_with(".~") || low.starts_with(".__oc_") {
        return true;
    }
    if matches!(low.as_str(), "thumbs.db" | "desktop.ini" | ".ds_store") {
        return true;
    }
    let ext = Path::new(&low).extension().and_then(|e| e.to_str()).unwrap_or("");
    matches!(ext, "dwl" | "dwl2" | "ac$" | "sv$" | "tmp" | "oc_sync_tmp")
}

struct SyncPlanEntry {
    src_file: PathBuf,
    dst_file: PathBuf,
    rel_str: String,
    action: &'static str, // "add" | "update"
    size_bytes: u64,
    src_modified: Option<SystemTime>,
    src_mtime_ms: i64,
    dst_mtime_ms: i64,
}

fn compute_incremental_plan(
    src_root: &Path,
    dst_root: &Path,
    skip_temp_locks: bool,
) -> Result<(Vec<SyncPlanEntry>, usize, usize, Vec<SyncDiffItem>), String> {
    let mut to_copy: Vec<SyncPlanEntry> = Vec::new();
    let mut unchanged_count = 0usize;
    let mut skipped_newer_on_target = 0usize;
    let mut samples: Vec<SyncDiffItem> = Vec::new();

    for res in WalkDir::new(src_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if !e.file_type().is_dir() || e.depth() == 0 {
                return true;
            }
            let n = e.file_name().to_string_lossy();
            !SEARCH_SKIP_DIRS.iter().any(|sk| n.eq_ignore_ascii_case(sk))
        })
    {
        let ent = match res {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !ent.file_type().is_file() {
            continue;
        }
        let fname = ent.file_name().to_string_lossy();
        if skip_temp_locks && is_temp_lock_or_junk_file(&fname) {
            continue;
        }
        let Ok(src_meta) = ent.metadata() else { continue };
        if is_reparse_or_dehydrated(&src_meta) {
            continue;
        }
        let Ok(rel) = ent.path().strip_prefix(src_root) else { continue };
        let rel_str = rel.to_string_lossy().into_owned();
        let dst_file = dst_root.join(rel);
        let src_sz = src_meta.len();
        let src_mt = meta_mtime_ms(&src_meta);

        match fs::metadata(&dst_file) {
            Err(_) => {
                if samples.len() < 120 {
                    samples.push(SyncDiffItem {
                        rel_path: rel_str.clone(),
                        action: "add".into(),
                        size_bytes: src_sz,
                        src_mtime: src_mt,
                        dst_mtime: 0,
                    });
                }
                to_copy.push(SyncPlanEntry {
                    src_file: ent.path().to_path_buf(),
                    dst_file,
                    rel_str,
                    action: "add",
                    size_bytes: src_sz,
                    src_modified: src_meta.modified().ok(),
                    src_mtime_ms: src_mt,
                    dst_mtime_ms: 0,
                });
            }
            Ok(dst_meta) => {
                let dst_mt = meta_mtime_ms(&dst_meta);
                let dst_sz = dst_meta.len();
                // 容忍 FAT32/U盘/SMB 2 秒级时间戳精度舍入
                if dst_mt > src_mt + 2000 {
                    skipped_newer_on_target += 1;
                    if samples.len() < 120 {
                        samples.push(SyncDiffItem {
                            rel_path: rel_str,
                            action: "newer_on_target".into(),
                            size_bytes: src_sz,
                            src_mtime: src_mt,
                            dst_mtime: dst_mt,
                        });
                    }
                } else if src_mt > dst_mt + 2000 || src_sz != dst_sz {
                    if samples.len() < 120 {
                        samples.push(SyncDiffItem {
                            rel_path: rel_str.clone(),
                            action: "update".into(),
                            size_bytes: src_sz,
                            src_mtime: src_mt,
                            dst_mtime: dst_mt,
                        });
                    }
                    to_copy.push(SyncPlanEntry {
                        src_file: ent.path().to_path_buf(),
                        dst_file,
                        rel_str,
                        action: "update",
                        size_bytes: src_sz,
                        src_modified: src_meta.modified().ok(),
                        src_mtime_ms: src_mt,
                        dst_mtime_ms: dst_mt,
                    });
                } else {
                    unchanged_count += 1;
                }
            }
        }
    }

    Ok((to_copy, unchanged_count, skipped_newer_on_target, samples))
}

pub fn preview_incremental_sync(
    source_dir: &str,
    target_dir: &str,
    skip_temp_locks: bool,
) -> Result<SyncPreviewReport, String> {
    let (src_p, dst_p) = validate_sync_dirs(source_dir, target_dir)?;
    let (plan, unchanged_count, skipped_newer_on_target, samples) =
        compute_incremental_plan(&src_p, &dst_p, skip_temp_locks)?;
    let add_count = plan.iter().filter(|x| x.action == "add").count();
    let update_count = plan.iter().filter(|x| x.action == "update").count();
    let transfer_bytes = plan.iter().map(|x| x.size_bytes).sum();

    Ok(SyncPreviewReport {
        source_dir: src_p.to_string_lossy().into_owned(),
        target_dir: dst_p.to_string_lossy().into_owned(),
        add_count,
        update_count,
        unchanged_count,
        skipped_newer_on_target,
        transfer_bytes,
        samples,
    })
}

pub fn execute_incremental_sync(
    pair_id: Option<&str>,
    source_dir: &str,
    target_dir: &str,
    skip_temp_locks: bool,
) -> Result<SyncExecuteResult, String> {
    let start = Instant::now();
    let (src_p, dst_p) = validate_sync_dirs(source_dir, target_dir)?;
    fs::create_dir_all(&dst_p)
        .map_err(|e| format!("创建目标备份目录「{}」失败：{}", dst_p.display(), humanize_io_err(&e)))?;

    let (plan, unchanged_count, skipped_newer_on_target, _) =
        compute_incremental_plan(&src_p, &dst_p, skip_temp_locks)?;

    let mut parent_dirs: HashSet<PathBuf> = HashSet::new();
    for item in &plan {
        if let Some(par) = item.dst_file.parent() {
            parent_dirs.insert(par.to_path_buf());
        }
        let _ = (&item.rel_str, item.src_mtime_ms, item.dst_mtime_ms);
    }
    for dir in parent_dirs {
        fs::create_dir_all(&dir)
            .map_err(|e| format!("创建目标子目录「{}」失败：{}", dir.display(), humanize_io_err(&e)))?;
    }

    let any_net = is_network_path(&src_p) || is_network_path(&dst_p);
    let workers = if any_net { 2 } else { 6 };
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let pid = std::process::id();
    let seq = AtomicUsize::new(0);

    let (copied_files, copied_bytes) = par_fold_limit(
        &plan,
        workers,
        || (0usize, 0u64),
        |acc, item| {
            if first_err.lock().map_or(false, |g| g.is_some()) {
                return;
            }
            let n = seq.fetch_add(1, Ordering::Relaxed);
            let tmp_dst = item.dst_file.with_file_name(format!(
                ".__oc_sync_{pid}_{n}.oc_sync_tmp"
            ));
            match fs::copy(&item.src_file, &tmp_dst) {
                Ok(written) => {
                    if let Some(mt) = item.src_modified {
                        if let Ok(f) = fs::OpenOptions::new().write(true).open(&tmp_dst) {
                            let _ = f.set_modified(mt);
                        }
                    }
                    if let Err(e) = fs::rename(&tmp_dst, &item.dst_file) {
                        let _ = fs::remove_file(&tmp_dst);
                        if let Ok(mut g) = first_err.lock() {
                            g.get_or_insert_with(|| {
                                format!("写入目标文件「{}」失败：{}", item.dst_file.display(), humanize_io_err(&e))
                            });
                        }
                    } else {
                        acc.0 += 1;
                        acc.1 = acc.1.saturating_add(written);
                    }
                }
                Err(e) => {
                    let _ = fs::remove_file(&tmp_dst);
                    if let Ok(mut g) = first_err.lock() {
                        g.get_or_insert_with(|| {
                            format!("复制源文件「{}」失败：{}", item.src_file.display(), humanize_io_err(&e))
                        });
                    }
                }
            }
        },
        |a, b| (a.0 + b.0, a.1.saturating_add(b.1)),
    );

    if let Some(err_msg) = first_err.into_inner().ok().flatten() {
        return Err(err_msg);
    }

    let synced_at = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    if let Some(id) = pair_id.filter(|s| !s.trim().is_empty()) {
        let mut pairs = get_sync_pairs();
        if let Some(found) = pairs.iter_mut().find(|p| p.id == id) {
            found.last_synced_at = Some(synced_at.clone());
            let _ = atomic_write_json(&sync_pairs_file(), &pairs);
        }
    }

    let duration_ms = start.elapsed().as_millis() as u64;
    let newer_note = if skipped_newer_on_target > 0 {
        format!("；另智能保护跳过 {skipped_newer_on_target} 个目标盘修改时间更新的文件（防旧图覆盖新图）")
    } else {
        String::new()
    };
    Ok(SyncExecuteResult {
        copied_files,
        copied_bytes,
        skipped_newer_on_target,
        duration_ms,
        synced_at,
        message: format!(
            "增量提资备份完成（耗时 {duration_ms} ms）：共新增/更新 {copied_files} 个文件（{}），跳过未改动文件 {unchanged_count} 个{newer_note}！",
            human_bytes(copied_bytes)
        ),
    })
}

// ============================================================================
// 模块 4：本机与局域网 NAS「毫秒级多关键词搜图/搜文档器」
// ============================================================================

pub fn get_default_search_roots() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push_unique = |p: String| {
        let c = clean_win_path(&p);
        if !c.is_empty() && Path::new(&c).exists() && seen.insert(c.trim_end_matches('\\').to_ascii_lowercase()) {
            out.push(c);
        }
    };

    for d in Disks::new_with_refreshed_list().iter() {
        let mp = d.mount_point().to_string_lossy().into_owned();
        if !mp.to_ascii_uppercase().starts_with("C:") {
            push_unique(mp);
        }
    }
    push_unique(resolve_real_desktop_dir().to_string_lossy().into_owned());
    let up = std::env::var("USERPROFILE").unwrap_or_default();
    if !up.is_empty() {
        push_unique(format!(r"{up}\Documents"));
        push_unique(format!(r"{up}\Downloads"));
    }
    for (drv, _) in list_mounted_network_drives() {
        push_unique(drv);
    }
    for dir in load_config().dedup.scan_dirs {
        push_unique(dir);
    }
    out
}

pub fn fast_search_files(req: &FastSearchRequest) -> Result<FastSearchReport, String> {
    let keywords: Vec<String> = req
        .query
        .split_whitespace()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if keywords.is_empty() && (req.category.is_empty() || req.category == "all") && req.max_age_days == 0 {
        return Err("请输入至少一个文件名关键词（支持空格分隔多个词，如：市政 总平 dwg），或限定文件类型/时间范围".into());
    }

    let raw_roots = if req.roots.is_empty() { get_default_search_roots() } else { req.roots.clone() };
    let mut roots: Vec<(PathBuf, bool)> = Vec::new();
    for r in raw_roots {
        let c = clean_win_path(&r);
        if c.is_empty() {
            continue;
        }
        let _ = ensure_smb_share_connected(&c);
        let p = PathBuf::from(&c);
        if p.is_dir() {
            let net = is_network_path(&p);
            roots.push((p, net));
        }
    }
    if roots.is_empty() {
        return Err("未找到可搜索的有效磁盘或 NAS 文件夹，请先选择搜索范围".into());
    }

    let start = Instant::now();
    let limit = req.limit.clamp(20, 500);
    let collect_cap = limit * 6;
    let now = now_ms();
    let max_age_ms = if req.max_age_days > 0 {
        Some((req.max_age_days as i64) * 86_400_000)
    } else {
        None
    };
    let cat_filter = req.category.trim();
    let filter_cat = !cat_filter.is_empty() && !cat_filter.eq_ignore_ascii_case("all");

    // 拆解第一层子目录以便多核并行展开搜索
    let mut work_units: Vec<(PathBuf, usize, bool)> = Vec::new();
    for (root, is_net) in &roots {
        work_units.push((root.clone(), 1, *is_net));
        if let Ok(rd) = fs::read_dir(root) {
            for ent in rd.flatten() {
                if ent.file_type().map_or(false, |ft| ft.is_dir()) {
                    let name = ent.file_name().to_string_lossy().into_owned();
                    if !SEARCH_SKIP_DIRS.iter().any(|sk| name.eq_ignore_ascii_case(sk)) {
                        work_units.push((ent.path(), 24, *is_net));
                    }
                }
            }
        }
    }

    let any_net = roots.iter().any(|(_, n)| *n);
    let workers = if any_net { 4 } else { 8 };
    let scanned_files = AtomicUsize::new(0);
    let hit_counter = AtomicUsize::new(0);
    let truncated = AtomicBool::new(false);

    let mut all_hits = par_fold_limit(
        &work_units,
        workers,
        Vec::new,
        |acc, (unit_path, max_d, _)| {
            if hit_counter.load(Ordering::Relaxed) >= collect_cap {
                truncated.store(true, Ordering::Relaxed);
                return;
            }
            let walker = WalkDir::new(unit_path)
                .max_depth(*max_d)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| {
                    if !e.file_type().is_dir() || e.depth() == 0 {
                        return true;
                    }
                    let n = e.file_name().to_string_lossy();
                    !SEARCH_SKIP_DIRS.iter().any(|sk| n.eq_ignore_ascii_case(sk))
                });
            for ent in walker.flatten() {
                if hit_counter.load(Ordering::Relaxed) >= collect_cap {
                    truncated.store(true, Ordering::Relaxed);
                    break;
                }
                if !ent.file_type().is_file() {
                    continue;
                }
                scanned_files.fetch_add(1, Ordering::Relaxed);
                let fname = ent.file_name().to_string_lossy().into_owned();
                if filter_cat && classify_group_category(&fname) != cat_filter {
                    continue;
                }
                if !keywords.is_empty() {
                    let fname_low = fname.to_lowercase();
                    let full_low = ent.path().to_string_lossy().to_lowercase();
                    if !keywords.iter().all(|kw| fname_low.contains(kw) || full_low.contains(kw)) {
                        continue;
                    }
                }
                let Ok(meta) = ent.metadata() else { continue };
                let mtime = meta_mtime_ms(&meta);
                if let Some(age_lim) = max_age_ms {
                    if mtime <= 0 || now.saturating_sub(mtime) > age_lim {
                        continue;
                    }
                }
                let full_p = clean_win_path(&ent.path().to_string_lossy());
                let parent_dir = ent
                    .path()
                    .parent()
                    .map(|p| clean_win_path(&p.to_string_lossy()))
                    .unwrap_or_default();
                hit_counter.fetch_add(1, Ordering::Relaxed);
                acc.push(FastSearchHit {
                    path: full_p,
                    name: fname.clone(),
                    parent_dir,
                    category: classify_group_category(&fname).into(),
                    size_bytes: meta.len(),
                    modified_ts: mtime,
                });
            }
        },
        |mut a, mut b| {
            a.append(&mut b);
            a
        },
    );

    let mut seen_p = HashSet::new();
    all_hits.retain(|h| seen_p.insert(h.path.to_lowercase()));
    all_hits.sort_by(|a, b| b.modified_ts.cmp(&a.modified_ts));
    let is_trunc = truncated.load(Ordering::Relaxed) || all_hits.len() > limit;
    all_hits.truncate(limit);

    Ok(FastSearchReport {
        duration_ms: start.elapsed().as_millis() as u64,
        scanned_files: scanned_files.load(Ordering::Relaxed),
        truncated: is_trunc,
        hits: all_hits,
    })
}

// ============================================================================
// 模块 5：院内网 / 驻场外出「全链路网络自检（含百兆网线降速预警）+ IP 方案一键切换」
// ============================================================================

pub fn is_valid_ipv4(s: &str) -> bool {
    s.trim().parse::<Ipv4Addr>().is_ok()
}

pub fn parse_link_speed_mbps(speed_str: &str) -> u64 {
    let low = speed_str.trim().to_ascii_lowercase();
    let num_part: String = low
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == ' ')
        .collect();
    let val = num_part.trim().parse::<f64>().unwrap_or(0.0);
    if low.contains("gbps") || low.contains("gb/s") {
        (val * 1000.0).round() as u64
    } else if low.contains("mbps") || low.contains("mb/s") {
        val.round() as u64
    } else if low.contains("kbps") {
        (val / 1000.0).round() as u64
    } else {
        0
    }
}

pub fn query_active_net_adapters() -> Vec<NetAdapterInfo> {
    #[cfg(target_os = "windows")]
    {
        let ps_script = r#"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$out = @()
Get-NetAdapter -Physical | ForEach-Object {
  $na = $_
  $ipcfg = Get-NetIPConfiguration -InterfaceIndex $na.ifIndex
  $ipv4Obj = $ipcfg.IPv4Address | Select-Object -First 1
  $ip = if ($ipv4Obj) { [string]$ipv4Obj.IPAddress } else { '' }
  $prefix = if ($ipv4Obj) { [int]$ipv4Obj.PrefixLength } else { 24 }
  $maskInt = if ($prefix -gt 0 -and $prefix -le 32) { ([uint32]::MaxValue) -shl (32 - $prefix) } else { 0xFFFFFF00 }
  $mask = "{0}.{1}.{2}.{3}" -f (($maskInt -shr 24) -band 255), (($maskInt -shr 16) -band 255), (($maskInt -shr 8) -band 255), ($maskInt -band 255)
  $gw = if ($ipcfg.IPv4DefaultGateway) { [string]($ipcfg.IPv4DefaultGateway | Select-Object -First 1).NextHop } else { '' }
  $dns = @($ipcfg.DnsServer | Where-Object { $_.AddressFamily -eq 2 } | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique)
  $ifv4 = Get-NetIPInterface -InterfaceIndex $na.ifIndex -AddressFamily IPv4
  $dhcp = if ($ifv4) { $ifv4.Dhcp -eq 'Enabled' } else { $true }
  $wireless = ($na.NdisPhysicalMedium -eq 9) -or ($na.InterfaceDescription -match 'Wi-Fi|Wireless|WLAN|802\.11')
  $out += [PSCustomObject]@{
    name = [string]$na.Name
    description = [string]$na.InterfaceDescription
    macAddress = [string]$na.MacAddress
    ipv4 = $ip
    subnetMask = if ($ip) { $mask } else { '' }
    gateway = $gw
    dnsServers = $dns
    dhcpEnabled = [bool]$dhcp
    linkSpeedLabel = [string]$na.LinkSpeed
    isWireless = [bool]$wireless
    isUp = ($na.Status -eq 'Up')
  }
}
$out | ConvertTo-Json -Compress -Depth 4
"#;
        if let Ok(output) = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps_script])
            .creation_flags(0x0800_0000)
            .output()
        {
            let txt = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !txt.is_empty() {
                let vals: Vec<serde_json::Value> = if txt.starts_with('[') {
                    serde_json::from_str(&txt).unwrap_or_default()
                } else if txt.starts_with('{') {
                    serde_json::from_str::<serde_json::Value>(&txt).map(|v| vec![v]).unwrap_or_default()
                } else {
                    Vec::new()
                };
                let mut list: Vec<NetAdapterInfo> = vals
                    .into_iter()
                    .filter_map(|v| {
                        let name = v["name"].as_str()?.trim().to_string();
                        if name.is_empty() {
                            return None;
                        }
                        let spd_lbl = v["linkSpeedLabel"].as_str().unwrap_or("").trim().to_string();
                        let spd_mbps = parse_link_speed_mbps(&spd_lbl);
                        let dns_servers = v["dnsServers"]
                            .as_array()
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                                    .filter(|s| !s.is_empty())
                                    .collect()
                            })
                            .unwrap_or_default();
                        Some(NetAdapterInfo {
                            name,
                            description: v["description"].as_str().unwrap_or("").to_string(),
                            mac_address: v["macAddress"].as_str().unwrap_or("").to_string(),
                            ipv4: v["ipv4"].as_str().unwrap_or("").to_string(),
                            subnet_mask: v["subnetMask"].as_str().unwrap_or("255.255.255.0").to_string(),
                            gateway: v["gateway"].as_str().unwrap_or("").to_string(),
                            dns_servers,
                            dhcp_enabled: v["dhcpEnabled"].as_bool().unwrap_or(true),
                            link_speed_label: spd_lbl,
                            link_speed_mbps: spd_mbps,
                            is_wireless: v["isWireless"].as_bool().unwrap_or(false),
                            is_up: v["isUp"].as_bool().unwrap_or(false),
                        })
                    })
                    .collect();
                list.sort_by(|a, b| b.is_up.cmp(&a.is_up).then_with(|| a.is_wireless.cmp(&b.is_wireless)));
                if !list.is_empty() {
                    return list;
                }
            }
        }
    }
    Vec::new()
}

fn tcp_probe_ms(ip: IpAddr, port: u16, timeout_ms: u64) -> Option<u64> {
    let addr = SocketAddr::new(ip, port);
    let t0 = Instant::now();
    TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms))
        .ok()
        .map(|_| t0.elapsed().as_millis() as u64)
}

#[cfg(target_os = "windows")]
fn ping_probe_ms(host: &str, timeout_ms: u32) -> Option<u64> {
    let t0 = Instant::now();
    let out = std::process::Command::new("ping.exe")
        .args(["-n", "1", "-w", &timeout_ms.to_string(), host])
        .creation_flags(0x0800_0000)
        .output()
        .ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    (out.status.success() && (txt.contains("TTL=") || txt.contains("ttl=")))
        .then(|| t0.elapsed().as_millis() as u64)
}

#[cfg(not(target_os = "windows"))]
fn ping_probe_ms(_host: &str, _timeout_ms: u32) -> Option<u64> {
    None
}

pub fn run_network_diagnostics(nas_host_input: &str) -> NetDiagReport {
    let nas_host = {
        let t = clean_win_path(nas_host_input)
            .trim_start_matches('\\')
            .split(['\\', '/'])
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if t.is_empty() { "192.168.76.252".to_string() } else { t }
    };
    let nas_cred_user = lookup_windows_stored_cred_user(&nas_host);
    let adapters = query_active_net_adapters();
    let mut steps: Vec<NetCheckStep> = Vec::new();

    // 第 1 步：物理网卡在线状态与百兆网线降速检测
    let up_adapters: Vec<&NetAdapterInfo> = adapters.iter().filter(|a| a.is_up && !a.ipv4.is_empty()).collect();
    if let Some(primary) = up_adapters.first() {
        if !primary.is_wireless && primary.link_speed_mbps > 0 && primary.link_speed_mbps <= 100 {
            steps.push(NetCheckStep {
                id: "nic_speed".into(),
                title: "物理网卡连接与协商速率".into(),
                status: "warn".into(),
                latency_ms: None,
                summary: format!(
                    "有线网卡「{} ({})」已连接，但当前速率仅为 {}（百兆降速！）",
                    primary.name, primary.ipv4, primary.link_speed_label
                ),
                advice: "⚠️ 传大图纸到 NAS 慢 10 倍的常见元凶！正常院内千兆网应为 1 Gbps（1000 Mbps），建议重新插拔工位网线两端水晶头或更换六类网线。".into(),
            });
        } else {
            let spd_tip = if primary.link_speed_label.is_empty() {
                "速率正常".to_string()
            } else {
                format!("协商速率 {}", primary.link_speed_label)
            };
            steps.push(NetCheckStep {
                id: "nic_speed".into(),
                title: "物理网卡连接与协商速率".into(),
                status: "ok".into(),
                latency_ms: None,
                summary: format!(
                    "{}「{}」已就绪（本机 IP：{} · {}）",
                    if primary.is_wireless { "无线网卡" } else { "有线千兆网卡" },
                    primary.name,
                    primary.ipv4,
                    spd_tip
                ),
                advice: "网卡链路速率健康，无百兆降速瓶颈。".into(),
            });
        }
    } else {
        steps.push(NetCheckStep {
            id: "nic_speed".into(),
            title: "物理网卡连接与协商速率".into(),
            status: "fail".into(),
            latency_ms: None,
            summary: "未检测到已连接并获取到 IPv4 地址的物理网卡".into(),
            advice: "请检查网线是否松动脱落、Wi-Fi 是否已连接，或是否在下方切换了错误的静态 IP 方案。".into(),
        });
    }

    // 第 2 步：内网默认网关连通性
    let gw = up_adapters
        .iter()
        .find_map(|a| (!a.gateway.is_empty()).then(|| a.gateway.clone()))
        .unwrap_or_default();
    if !gw.is_empty() {
        let gw_lat = ping_probe_ms(&gw, 900).or_else(|| {
            gw.parse::<IpAddr>()
                .ok()
                .and_then(|ip| tcp_probe_ms(ip, 80, 700).or_else(|| tcp_probe_ms(ip, 443, 700)))
        });
        if let Some(ms) = gw_lat {
            steps.push(NetCheckStep {
                id: "gateway".into(),
                title: format!("内网默认网关 ({gw})"),
                status: if ms > 50 { "warn".into() } else { "ok".into() },
                latency_ms: Some(ms),
                summary: format!("网关响应正常（延迟 {ms} ms）"),
                advice: if ms > 50 { "内网延迟偏高，若正在使用 Wi-Fi 建议优先插有线网传图纸。".into() } else { "本机至楼层交换机/网关传输畅通。".into() },
            });
        } else {
            steps.push(NetCheckStep {
                id: "gateway".into(),
                title: format!("内网默认网关 ({gw})"),
                status: "warn".into(),
                latency_ms: None,
                summary: format!("网关 {gw} 未响应 Ping（可能禁用了 ICMP 回显或网关填写有误）"),
                advice: "若下方 NAS 与外网均不通，请核对固定 IP 的默认网关与子网掩码是否与本部门网段一致。".into(),
            });
        }
    }

    // 第 3 步：局域网 NAS (默认 192.168.76.252:445 SMB 文件共享端口) 连通性
    let nas_ip_opt = nas_host
        .parse::<IpAddr>()
        .ok()
        .or_else(|| (nas_host.as_str(), 445).to_socket_addrs().ok().and_then(|mut it| it.next().map(|s| s.ip())));
    if let Some(nas_ip) = nas_ip_opt {
        if let Some(ms) = tcp_probe_ms(nas_ip, 445, 1300) {
            let cred_note = match &nas_cred_user {
                Some(u) => format!("系统凭据管理器已匹配账号：{u}"),
                None => "系统凭据管理器暂未保存永久凭据（资源管理器临时登录或首次访问需输入账号）".into(),
            };
            steps.push(NetCheckStep {
                id: "nas_smb".into(),
                title: format!("局域网 NAS 文件服务 ({nas_host}:445)"),
                status: if ms > 60 { "warn".into() } else { "ok".into() },
                latency_ms: Some(ms),
                summary: format!("NAS SMB 共享端口握手畅通（耗时 {ms} ms）· {cred_note}"),
                advice: "局域网图纸共享、NAS 查重与增量提资备份均可正常使用。".into(),
            });
        } else {
            steps.push(NetCheckStep {
                id: "nas_smb".into(),
                title: format!("局域网 NAS 文件服务 ({nas_host}:445)"),
                status: "fail".into(),
                latency_ms: None,
                summary: format!("无法连接 NAS {nas_host} 的 445 文件共享端口"),
                advice: "请确认：① 当前电脑已接入二院办公内网（非手机热点/外网访客 Wi-Fi）；② NAS 服务器处于开机在线状态；③ 本机防火墙未拦截 445 端口。".into(),
            });
        }
    } else {
        steps.push(NetCheckStep {
            id: "nas_smb".into(),
            title: format!("局域网 NAS 文件服务 ({nas_host})"),
            status: "fail".into(),
            latency_ms: None,
            summary: format!("无法解析 NAS 主机地址「{nas_host}」"),
            advice: "建议直接填写 NAS 的内网 IPv4 地址（如 192.168.76.252）。".into(),
        });
    }

    // 第 4 步：外网公共路由与 DNS 解析检测
    let pub_ip = IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5));
    let internet_ms = tcp_probe_ms(pub_ip, 53, 1200).or_else(|| {
        tcp_probe_ms(IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29)), 53, 1200)
    });
    let t_dns = Instant::now();
    let dns_ok = ("www.baidu.com", 443).to_socket_addrs().map(|mut i| i.next().is_some()).unwrap_or(false);
    let dns_ms = t_dns.elapsed().as_millis() as u64;

    match (internet_ms, dns_ok) {
        (Some(ims), true) => {
            steps.push(NetCheckStep {
                id: "internet_dns".into(),
                title: "外网互联网与 DNS 域名解析".into(),
                status: "ok".into(),
                latency_ms: Some(ims),
                summary: format!("外网连通正常（{ims} ms），DNS 域名解析正常（{dns_ms} ms）"),
                advice: "微信/企微收发、WPS 云文档与软件在线升级均畅通。".into(),
            });
        }
        (Some(ims), false) => {
            steps.push(NetCheckStep {
                id: "internet_dns".into(),
                title: "外网互联网与 DNS 域名解析".into(),
                status: "warn".into(),
                latency_ms: Some(ims),
                summary: "外网 IP 可达（能登企微/QQ），但 DNS 域名解析失败（网页打不开）！".into(),
                advice: "典型的 DNS 服务器配置错误！请在下方将网卡首选 DNS 改为院内网关或公共 DNS（223.5.5.5 / 114.114.114.114）。".into(),
            });
        }
        (None, _) => {
            steps.push(NetCheckStep {
                id: "internet_dns".into(),
                title: "外网互联网与 DNS 域名解析".into(),
                status: "warn".into(),
                latency_ms: None,
                summary: "当前处于纯内网环境或外网出口未连通".into(),
                advice: "若为纯内网保密/制图机属正常现象；若需上网请检查网关与上网准入认证。".into(),
            });
        }
    }

    let has_fail = steps.iter().any(|s| s.status == "fail");
    let has_warn = steps.iter().any(|s| s.status == "warn");
    let (overall_level, overall_summary) = if has_fail {
        ("fail".into(), "发现网络连接阻断项（详见下方红色诊断卡与修复建议）".into())
    } else if has_warn {
        ("warn".into(), "网络基本可用，但检测到降速或子项告警（详见下方黄色提醒）".into())
    } else {
        ("ok".into(), "✓ 全链路体检优秀：千兆网卡速率、网关、局域网 NAS 与外网 DNS 全部畅通！".into())
    };

    NetDiagReport {
        checked_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        nas_host,
        nas_cred_user,
        overall_level,
        overall_summary,
        adapters,
        steps,
    }
}

fn ip_profiles_file() -> PathBuf {
    resolve_data_dir().0.join("ip_profiles.json")
}

fn load_ip_profiles() -> Vec<IpSwitchProfile> {
    fs::read_to_string(ip_profiles_file())
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<IpSwitchProfile>>(&s).ok())
        .unwrap_or_default()
}

pub fn get_ip_switch_overview() -> IpSwitchOverview {
    IpSwitchOverview {
        is_elevated: is_process_elevated(),
        adapters: query_active_net_adapters(),
        profiles: load_ip_profiles(),
    }
}

pub fn validate_ip_profile(p: &IpSwitchProfile) -> Result<(), String> {
    if p.name.trim().is_empty() {
        return Err("请填写方案名称（如：二院工位固定IP / 外出自动获取DHCP）".into());
    }
    if p.adapter_name.trim().is_empty() || p.adapter_name.chars().any(|c| c == '"' || c.is_control()) {
        return Err("请选择有效的目标物理网卡".into());
    }
    if !p.dhcp {
        if !is_valid_ipv4(&p.ip) {
            return Err(format!("IPv4 地址格式无效：{}", p.ip));
        }
        if !is_valid_ipv4(&p.subnet_mask) {
            return Err(format!("子网掩码格式无效（常规为 255.255.255.0）：{}", p.subnet_mask));
        }
        if !p.gateway.trim().is_empty() && !is_valid_ipv4(&p.gateway) {
            return Err(format!("默认网关格式无效：{}", p.gateway));
        }
        if !p.dns1.trim().is_empty() && !is_valid_ipv4(&p.dns1) {
            return Err(format!("首选 DNS 格式无效：{}", p.dns1));
        }
        if !p.dns2.trim().is_empty() && !is_valid_ipv4(&p.dns2) {
            return Err(format!("备用 DNS 格式无效：{}", p.dns2));
        }
    }
    Ok(())
}

pub fn save_ip_profile(mut profile: IpSwitchProfile) -> Result<IpSwitchOverview, String> {
    validate_ip_profile(&profile)?;
    profile.name = profile.name.trim().to_string();
    profile.adapter_name = profile.adapter_name.trim().to_string();
    profile.ip = profile.ip.trim().to_string();
    profile.subnet_mask = profile.subnet_mask.trim().to_string();
    profile.gateway = profile.gateway.trim().to_string();
    profile.dns1 = profile.dns1.trim().to_string();
    profile.dns2 = profile.dns2.trim().to_string();
    if profile.id.trim().is_empty() {
        profile.id = format!("ip_{}", now_ms());
    }
    let mut list = load_ip_profiles();
    if let Some(ex) = list.iter_mut().find(|x| x.id == profile.id) {
        *ex = profile;
    } else {
        list.push(profile);
    }
    atomic_write_json(&ip_profiles_file(), &list)?;
    Ok(get_ip_switch_overview())
}

pub fn delete_ip_profile(id: &str) -> Result<IpSwitchOverview, String> {
    let mut list = load_ip_profiles();
    list.retain(|x| x.id != id);
    atomic_write_json(&ip_profiles_file(), &list)?;
    Ok(get_ip_switch_overview())
}

pub fn execute_netprofile_direct(p: &IpSwitchProfile) -> Result<(), String> {
    validate_ip_profile(p)?;
    #[cfg(target_os = "windows")]
    {
        let run_netsh = |args: &[&str]| -> Result<(), String> {
            let out = std::process::Command::new("netsh.exe")
                .args(args)
                .creation_flags(0x0800_0000)
                .output()
                .map_err(|e| format!("调用 netsh 失败: {e}"))?;
            if !out.status.success() {
                let msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return Err(if msg.is_empty() {
                    format!("netsh 返回错误码 {:?}", out.status.code())
                } else {
                    msg
                });
            }
            Ok(())
        };

        let iface = format!("name={}", p.adapter_name);
        if p.dhcp {
            // 若网卡原先已经是 DHCP，netsh set address source=dhcp 可能返回提示码，忽略重复设置错误并以最终生效为准
            let _ = run_netsh(&["interface", "ipv4", "set", "address", &iface, "source=dhcp"]);
            let _ = run_netsh(&["interface", "ipv4", "set", "dnsservers", &iface, "source=dhcp"]);
        } else {
            if p.gateway.is_empty() {
                run_netsh(&["interface", "ipv4", "set", "address", &iface, "static", &p.ip, &p.subnet_mask, "none"])?;
            } else {
                run_netsh(&["interface", "ipv4", "set", "address", &iface, "static", &p.ip, &p.subnet_mask, &p.gateway, "1"])?;
            }
            if !p.dns1.is_empty() {
                let _ = run_netsh(&["interface", "ipv4", "set", "dnsservers", &iface, "static", &p.dns1, "primary", "validate=no"]);
                if !p.dns2.is_empty() {
                    let _ = run_netsh(&["interface", "ipv4", "add", "dnsservers", &iface, &p.dns2, "index=2", "validate=no"]);
                }
            } else {
                let _ = run_netsh(&["interface", "ipv4", "set", "dnsservers", &iface, "source=dhcp"]);
            }
        }
        let _ = std::process::Command::new("ipconfig.exe")
            .arg("/flushdns")
            .creation_flags(0x0800_0000)
            .status();
        return Ok(());
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("仅在 Windows 环境支持切换网卡 IP 方案".into())
    }
}

pub fn run_headless_netprofile_apply(payload_path: &str) {
    let p = Path::new(payload_path);
    if let Ok(raw) = fs::read_to_string(p) {
        let _ = fs::remove_file(p);
        if let Ok(prof) = serde_json::from_str::<IpSwitchProfile>(&raw) {
            if execute_netprofile_direct(&prof).is_err() {
                std::process::exit(2);
            }
            return;
        }
    }
    let _ = fs::remove_file(p);
    std::process::exit(1);
}

pub fn apply_ip_profile(profile_id: &str) -> Result<IpSwitchOverview, String> {
    let list = load_ip_profiles();
    let prof = list
        .into_iter()
        .find(|x| x.id == profile_id)
        .ok_or("未找到指定的 IP 切换方案")?;
    validate_ip_profile(&prof)?;

    #[cfg(target_os = "windows")]
    {
        if is_process_elevated() {
            execute_netprofile_direct(&prof)?;
        } else {
            let exe = clean_exe_path();
            if exe.is_empty() {
                return Err("无法解析当前程序路径以请求管理员提权".into());
            }
            let payload_file = std::env::temp_dir().join(format!("oc_netprof_{}.json", std::process::id()));
            let json = serde_json::to_string(&prof).map_err(|e| e.to_string())?;
            fs::write(&payload_file, json).map_err(|e| format!("写入提权参数失败: {e}"))?;
            let args = format!("--apply-netprofile \"{}\"", payload_file.display());
            let code = crate::deepcare::run_elevated_exe_sync(&exe, &args, 25_000)?;
            let _ = fs::remove_file(&payload_file);
            if code != 0 {
                return Err("切换网卡 IP 失败（请确认目标网卡处于启用状态且 IP 未与局域网其他电脑冲突）".into());
            }
        }
        std::thread::sleep(Duration::from_millis(450));
        return Ok(get_ip_switch_overview());
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = prof;
        Err("仅支持 Windows 系统".into())
    }
}

// ============================================================================
// 模块 6：CAD / 三维软件「高性能独显强制绑定」+ 📋「报修软硬件配置名片一键复制」
// ============================================================================

pub fn query_system_gpus() -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        let ps = r#"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
Get-CimInstance Win32_VideoController | ForEach-Object {
  "$($_.Name) (驱动 $($_.DriverVersion))"
}
"#;
        if let Ok(out) = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps])
            .creation_flags(0x0800_0000)
            .output()
        {
            let gpus: Vec<String> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !gpus.is_empty() {
                return gpus;
            }
        }
    }
    Vec::new()
}

pub fn parse_is_high_perf_gpu_val(reg_val: &str) -> bool {
    reg_val
        .split(';')
        .any(|seg| seg.trim().eq_ignore_ascii_case("GpuPreference=2"))
}

pub fn merge_high_perf_gpu_val(existing: &str, enable_high_perf: bool) -> Option<String> {
    let mut kept: Vec<&str> = existing
        .split(';')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.to_ascii_lowercase().starts_with("gpupreference="))
        .collect();
    if enable_high_perf {
        kept.push("GpuPreference=2");
    }
    if kept.is_empty() {
        None
    } else {
        Some(format!("{};", kept.join(";")))
    }
}

const DESIGN_APP_SIGNATURES: &[(&str, &str)] = &[
    ("acad.exe", "AutoCAD 制图主程序"),
    ("zwcad.exe", "中望 CAD 主程序"),
    ("gcad.exe", "浩辰 CAD 主程序"),
    ("tgstart.exe", "天正建筑/专业 CAD 启动器"),
    ("revit.exe", "Autodesk Revit BIM 三维"),
    ("roamer.exe", "Autodesk Navisworks 审图"),
    ("sketchup.exe", "SketchUp 草图大师"),
    ("rhino.exe", "Rhino 犀牛三维建模"),
    ("3dsmax.exe", "Autodesk 3ds Max 渲染"),
    ("lumion.exe", "Lumion 建筑漫游渲染"),
    ("d5_immerse.exe", "D5 渲染器核心引擎"),
    ("photoshop.exe", "Adobe Photoshop 图像设计"),
    ("illustrator.exe", "Adobe Illustrator 矢量图"),
    ("blender.exe", "Blender 三维渲染"),
];

fn discover_design_app_exes() -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut add = |path: PathBuf, label: &str| {
        if path.is_file() {
            let s = clean_win_path(&path.to_string_lossy());
            if seen.insert(s.to_ascii_lowercase()) {
                found.push((s, label.to_string()));
            }
        }
    };

    #[cfg(target_os = "windows")]
    {
        // 1) 从系统 App Paths 注册表秒级精准定位已装设计软件
        for (exe_name, label) in DESIGN_APP_SIGNATURES {
            let sub = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe_name}");
            for hive in [HiveKind::Hklm, HiveKind::Hkcu] {
                if let SavedRegVal::Sz(p) = win_reg::query_value(hive, &sub, "") {
                    let clean_p = clean_win_path(p.trim().trim_matches('"'));
                    add(PathBuf::from(clean_p), label);
                }
            }
        }

        // 2) 轻量扫描各盘 Program Files 下的 Autodesk / ZWSOFT / Gstarsoft / SketchUp / Adobe 目录（深度 <= 4）
        let vendor_roots = ["Autodesk", "ZWSOFT", "Gstarsoft", "SketchUp", "Adobe", "Rhino 7", "Rhino 8", "Tangent"];
        for drv in ["C:\\Program Files", "C:\\Program Files (x86)", "D:\\Program Files", "D:\\Program Files (x86)"] {
            let base = Path::new(drv);
            if !base.exists() {
                continue;
            }
            for vr in vendor_roots {
                let vp = base.join(vr);
                if !vp.exists() {
                    continue;
                }
                for ent in WalkDir::new(&vp).max_depth(4).follow_links(false).into_iter().flatten() {
                    if !ent.file_type().is_file() {
                        continue;
                    }
                    let fn_low = ent.file_name().to_string_lossy().to_ascii_lowercase();
                    if let Some((_, lbl)) = DESIGN_APP_SIGNATURES.iter().find(|(k, _)| *k == fn_low) {
                        add(ent.into_path(), lbl);
                    }
                }
            }
        }
    }
    let _ = &mut add;
    found
}

pub fn get_gpu_bindings() -> GpuBindingOverview {
    let detected_gpus = query_system_gpus();
    let has_dual_gpu = detected_gpus.len() >= 2
        || detected_gpus
            .iter()
            .any(|g| g.to_ascii_lowercase().contains("nvidia") || g.to_ascii_lowercase().contains("radeon") || g.to_ascii_lowercase().contains("arc"));

    let mut map: HashMap<String, GpuBindingItem> = HashMap::new();
    for (exe_path, app_label) in discover_design_app_exes() {
        let exe_name = Path::new(&exe_path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| exe_path.clone());
        map.insert(
            exe_path.to_ascii_lowercase(),
            GpuBindingItem {
                exe_path,
                exe_name,
                app_label,
                high_perf_bound: false,
                exists_on_disk: true,
            },
        );
    }

    #[cfg(target_os = "windows")]
    {
        for (val_name, raw_str) in win_reg::enum_string_values(HiveKind::Hkcu, DIRECTX_GPU_PREF_SUBKEY) {
            let clean_p = clean_win_path(&val_name);
            if !clean_p.to_ascii_lowercase().ends_with(".exe") {
                continue;
            }
            let is_high = parse_is_high_perf_gpu_val(&raw_str);
            let key = clean_p.to_ascii_lowercase();
            if let Some(item) = map.get_mut(&key) {
                item.high_perf_bound = is_high;
            } else if is_high {
                let exe_name = Path::new(&clean_p)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| clean_p.clone());
                let lbl = DESIGN_APP_SIGNATURES
                    .iter()
                    .find(|(k, _)| exe_name.eq_ignore_ascii_case(k))
                    .map(|(_, l)| (*l).to_string())
                    .unwrap_or_else(|| "自定义绑定专业软件".into());
                let exists = Path::new(&clean_p).is_file();
                map.insert(
                    key,
                    GpuBindingItem {
                        exe_path: clean_p,
                        exe_name,
                        app_label: lbl,
                        high_perf_bound: true,
                        exists_on_disk: exists,
                    },
                );
            }
        }
    }

    let mut items: Vec<GpuBindingItem> = map.into_values().collect();
    items.sort_by(|a, b| {
        b.high_perf_bound
            .cmp(&a.high_perf_bound)
            .then_with(|| a.exe_name.to_lowercase().cmp(&b.exe_name.to_lowercase()))
    });

    GpuBindingOverview {
        detected_gpus,
        has_dual_gpu,
        items,
    }
}

pub fn set_app_high_perf_gpu(exe_path: &str, enable_high_perf: bool) -> Result<GpuBindingOverview, String> {
    let clean_p = clean_win_path(exe_path);
    if clean_p.is_empty() || !clean_p.to_ascii_lowercase().ends_with(".exe") {
        return Err("请选择有效的 .exe 应用程序主程序文件".into());
    }
    if enable_high_perf && !Path::new(&clean_p).is_file() {
        return Err(format!("未找到目标程序文件：{clean_p}"));
    }
    #[cfg(target_os = "windows")]
    {
        let existing = match win_reg::query_value(HiveKind::Hkcu, DIRECTX_GPU_PREF_SUBKEY, &clean_p) {
            SavedRegVal::Sz(s) => s,
            _ => String::new(),
        };
        match merge_high_perf_gpu_val(&existing, enable_high_perf) {
            Some(merged) => {
                win_reg::write_value(HiveKind::Hkcu, DIRECTX_GPU_PREF_SUBKEY, &clean_p, &SavedRegVal::Sz(merged))?;
            }
            None => {
                let _ = win_reg::write_value(HiveKind::Hkcu, DIRECTX_GPU_PREF_SUBKEY, &clean_p, &SavedRegVal::Missing);
            }
        }
    }
    Ok(get_gpu_bindings())
}

pub fn apply_all_recommended_gpu() -> Result<GpuBindingOverview, String> {
    let cur = get_gpu_bindings();
    #[cfg(target_os = "windows")]
    for it in &cur.items {
        if it.exists_on_disk && !it.high_perf_bound {
            let _ = set_app_high_perf_gpu(&it.exe_path, true);
        }
    }
    let _ = cur;
    Ok(get_gpu_bindings())
}

pub fn get_workstation_asset_card() -> WorkstationAssetCard {
    let mut sys = System::new_all();
    sys.refresh_all();

    let hostname = System::host_name()
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_else(|| "Unknown-PC".into());
    let username = current_user_slug();
    let os_name = System::long_os_version().unwrap_or_else(|| "Windows".into());
    let os_ver = System::os_version().unwrap_or_default();
    let os_version = if os_ver.is_empty() || os_name.contains(&os_ver) {
        os_name
    } else {
        format!("{os_name} (Build {os_ver})")
    };

    let up_secs = System::uptime();
    let uptime_label = if up_secs >= 86_400 {
        format!("{}天{}小时", up_secs / 86_400, (up_secs % 86_400) / 3600)
    } else {
        format!("{}小时{}分", up_secs / 3600, (up_secs % 3600) / 60)
    };

    let cpu_brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "x86_64 Processor".into());
    let cpu_model = format!("{cpu_brand} ({} 逻辑核心)", sys.cpus().len().max(1));

    let total_ram = sys.total_memory();
    let used_ram = sys.used_memory();
    let ram_pct = if total_ram > 0 { (used_ram as f64 / total_ram as f64) * 100.0 } else { 0.0 };
    let ram_summary = format!(
        "总计 {}（当前已用 {} · {:.0}%）",
        human_bytes(total_ram),
        human_bytes(used_ram),
        ram_pct
    );

    let gpus = {
        let g = query_system_gpus();
        if g.is_empty() { vec!["标准系统显示适配器".into()] } else { g }
    };

    let adapters = query_active_net_adapters();
    let network_summary: Vec<String> = if adapters.is_empty() {
        vec!["未检测到活动物理网卡信息".into()]
    } else {
        adapters
            .iter()
            .map(|a| {
                let st = if a.is_up { "已连接" } else { "未连接" };
                let ip_part = if a.ipv4.is_empty() { "无IP".into() } else { format!("IP: {}", a.ipv4) };
                let gw_part = if a.gateway.is_empty() { String::new() } else { format!(" · 网关: {}", a.gateway) };
                let spd_part = if a.link_speed_label.is_empty() { String::new() } else { format!(" · 速率: {}", a.link_speed_label) };
                format!("{} [{}] · {ip_part}{gw_part}{spd_part} · MAC: {}", a.name, st, a.mac_address)
            })
            .collect()
    };

    let disks_summary: Vec<String> = Disks::new_with_refreshed_list()
        .iter()
        .map(|d| {
            let mp = d.mount_point().to_string_lossy();
            let fs_name = d.file_system().to_string_lossy();
            format!(
                "{} ({})：可用 {} / 总计 {}",
                mp,
                fs_name,
                human_bytes(d.available_space()),
                human_bytes(d.total_space())
            )
        })
        .collect();

    let generated_at = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let formatted_text = format!(
        "【粤建二院 · 办公电脑软硬件报修配置名片】\n\
         生成时间：{generated_at}\n\
         计算机名：{hostname}  |  登录账号：{username}\n\
         系统版本：{os_version}（已连续开机 {uptime_label}）\n\
         处理器  ：{cpu_model}\n\
         物理内存：{ram_summary}\n\
         显卡驱动：{}\n\
         网络配置：\n  - {}\n\
         磁盘空间：\n  - {}",
        gpus.join(" / "),
        network_summary.join("\n  - "),
        disks_summary.join("\n  - "),
    );

    WorkstationAssetCard {
        generated_at,
        hostname,
        username,
        os_version,
        uptime_label,
        cpu_model,
        ram_summary,
        gpus,
        network_summary,
        disks_summary,
        formatted_text,
    }
}

// ============================================================================
// 单元测试与 64 位 Windows 真机全链路内核测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rescue_magic_batch_rename_two_phase_undo_and_csv_manifest() {
        let tmp = std::env::temp_dir().join(format!("oc_daily_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let cad_dir = tmp.join("cad_temp");
        let wps_dir = tmp.join("wps_bak");
        let off_dir = tmp.join("word_ar");
        let desk_out = tmp.join("desktop_restore");
        fs::create_dir_all(&cad_dir).unwrap();
        fs::create_dir_all(&wps_dir).unwrap();
        fs::create_dir_all(&off_dir).unwrap();

        // 1) 闪退急救：写入真实 AC1032 DWG 头 .sv$ / .ac$、WPS 历史备份、Word .asd 快照
        let mut dwg_payload = vec![0u8; 4096];
        dwg_payload[..6].copy_from_slice(b"AC1032");
        fs::write(cad_dir.join("市政排水总图_1_2_8891.sv$"), &dwg_payload).unwrap();
        fs::write(cad_dir.join("伪造非图纸垃圾.ac$"), b"NOT_A_DWG_FILE_AT_ALL_1234567890").unwrap();

        let mut docx_payload = vec![0u8; 2048];
        docx_payload[..4].copy_from_slice(b"PK\x03\x04");
        fs::write(wps_dir.join("投标技术标书.docx.202612190915.bak"), &docx_payload).unwrap();
        fs::write(off_dir.join("AutoRecovery save of 预算编制说明.asd"), &docx_payload).unwrap();

        let found = scan_unsaved_rescues_in_roots(
            &[(cad_dir.clone(), 2)],
            &[wps_dir.clone()],
            &[(off_dir.clone(), "word")],
            7,
        );
        // 伪造非 AC10 头的 .ac$ 必须被过滤，真实 3 份快照必须全部检出！
        assert_eq!(found.len(), 3);
        let cad_hit = found.iter().find(|x| x.app_kind == "cad").unwrap();
        assert_eq!(cad_hit.display_name, "市政排水总图.dwg");
        assert_eq!(cad_hit.restore_ext, "dwg");
        let res_restore = restore_rescue_file_to_dir(&cad_hit.source_path, &cad_hit.restore_ext, &desk_out).unwrap();
        assert!(Path::new(&res_restore.restored_path).is_file());
        assert!(Path::new(&cad_hit.source_path).is_file(), "只读提取绝不能删除原自动保存快照！");

        // 2) 工程级批量重命名：测试副本尾巴剥离 + 词替换 + 补零编号 + 顺移重名无损两阶段改名 + 一键原位撤销！
        let ren_dir = tmp.join("rename_proj");
        fs::create_dir_all(&ren_dir).unwrap();
        fs::write(ren_dir.join("初设版_道路平纵(1).dwg"), b"DWG_A").unwrap();
        fs::write(ren_dir.join("初设版_桥梁横断面 - 副本.dwg"), b"DWG_B").unwrap();
        // 植入一个 Excel 公式注入风险命名文件验证 CSV 安全转义
        fs::write(ren_dir.join("=SUM(1+1)_说明.pdf"), b"PDF_C").unwrap();

        let req = BatchRenameRequest {
            folder_path: ren_dir.to_string_lossy().into_owned(),
            include_subdirs: false,
            ext_filter: "cad".into(),
            find_text: "初设版".into(),
            replace_text: "施工图".into(),
            strip_copy_suffix: true,
            prefix: "S_".into(),
            suffix: "_终版".into(),
            number_mode: "prefix".into(),
            number_start: 1,
            number_pad: 3,
            number_sep: "_".into(),
        };
        let prev = preview_batch_rename(&req).unwrap();
        assert_eq!(prev.total_matched, 2);
        assert_eq!(prev.changed_count, 2);
        assert_eq!(prev.conflict_count, 0);
        // Unicode 码位顺序：'桥'(U+6865) < '道'(U+9053)
        assert_eq!(prev.rows[0].new_name, "001_S_施工图_桥梁横断面_终版.dwg");
        assert_eq!(prev.rows[1].new_name, "002_S_施工图_道路平纵_终版.dwg");

        let exec_res = execute_batch_rename(&req).unwrap();
        assert_eq!(exec_res.renamed_count, 2);
        assert!(ren_dir.join("001_S_施工图_桥梁横断面_终版.dwg").exists());
        assert!(ren_dir.join("002_S_施工图_道路平纵_终版.dwg").exists());

        // 一键撤销必须 100% 还原为改名前的文件名！
        let undo_res = undo_last_batch_rename().unwrap();
        assert_eq!(undo_res.renamed_count, 2);
        assert!(ren_dir.join("初设版_道路平纵(1).dwg").exists());
        assert!(ren_dir.join("初设版_桥梁横断面 - 副本.dwg").exists());

        // 2b) 顺移覆盖防碰撞验证：002(1).dwg -> 002.dwg 且 002.dwg -> 003.dwg 两阶段暂存绝不互相覆盖，且撤销同样零损还原！
        let shift_dir = tmp.join("shift_proj");
        fs::create_dir_all(&shift_dir).unwrap();
        fs::write(shift_dir.join("002(1).dwg"), b"FIRST_DRAWING").unwrap();
        fs::write(shift_dir.join("002.dwg"), b"SECOND_DRAWING").unwrap();
        let shift_init = BatchRenameRequest {
            folder_path: shift_dir.to_string_lossy().into_owned(),
            include_subdirs: false,
            ext_filter: "cad".into(),
            find_text: "002".into(),
            replace_text: "".into(),
            strip_copy_suffix: true,
            prefix: "".into(),
            suffix: "".into(),
            number_mode: "prefix".into(),
            number_start: 2,
            number_pad: 3,
            number_sep: "".into(),
        };
        let shift_prev = preview_batch_rename(&shift_init).unwrap();
        assert_eq!(shift_prev.conflict_count, 0);
        execute_batch_rename(&shift_init).unwrap();
        assert_eq!(fs::read(shift_dir.join("002.dwg")).unwrap(), b"FIRST_DRAWING");
        assert_eq!(fs::read(shift_dir.join("003.dwg")).unwrap(), b"SECOND_DRAWING");
        let undo_shift = undo_last_batch_rename().unwrap();
        assert_eq!(undo_shift.renamed_count, 2);
        assert_eq!(fs::read(shift_dir.join("002(1).dwg")).unwrap(), b"FIRST_DRAWING");
        assert_eq!(fs::read(shift_dir.join("002.dwg")).unwrap(), b"SECOND_DRAWING");

        // 3) 导出 Excel UTF-8 BOM 交付目录台账 (.csv) 并验证公式注入防御
        let csv_out = tmp.join("交付台账.csv");
        let csv_res = export_folder_manifest_csv_to(&ren_dir.to_string_lossy(), false, &csv_out).unwrap();
        assert_eq!(csv_res.row_count, 3);
        let raw_csv = fs::read(&csv_out).unwrap();
        assert_eq!(&raw_csv[..3], &[0xEF, 0xBB, 0xBF], "必须包含 UTF-8 BOM 防中文 Excel 乱码");
        let csv_txt = String::from_utf8_lossy(&raw_csv[3..]);
        assert!(csv_txt.contains("\"'=SUM(1+1)_说明.pdf\""), "必须阻断 CSV 公式注入");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_incremental_sync_newer_target_guard_fast_search_gpu_and_asset_card() {
        let tmp = std::env::temp_dir().join(format!("oc_sync_search_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let src = tmp.join("work_local");
        let dst = tmp.join("nas_backup");
        fs::create_dir_all(src.join("01_桥梁")).unwrap();
        fs::create_dir_all(dst.join("01_桥梁")).unwrap();

        // 父子嵌套防呆拦截测试
        assert!(validate_sync_dirs(&src.to_string_lossy(), &src.join("01_桥梁").to_string_lossy()).is_err());

        // 写入新文件 + CAD 临时锁文件 (.dwl 必须被跳过) + 目标盘更新的图纸（防旧覆盖新保护！）
        fs::write(src.join("01_桥梁").join("主桥桩基施工图.dwg"), vec![0x41u8; 4096]).unwrap();
        fs::write(src.join("01_桥梁").join("主桥桩基施工图.dwl"), b"CAD_LOCK").unwrap();
        fs::write(dst.join("历史旧归档_绝不能被删.pdf"), b"KEEP_ME_ON_NAS").unwrap();

        let conflict_src = src.join("01_桥梁").join("同事已在NAS更新的图.dwg");
        let conflict_dst = dst.join("01_桥梁").join("同事已在NAS更新的图.dwg");
        fs::write(&conflict_src, b"OLDER_LOCAL").unwrap();
        fs::write(&conflict_dst, b"NEWER_ON_NAS_BY_COLLEAGUE").unwrap();
        // 将源文件时间拨早 60 秒，模拟目标盘上的版本更新
        let older_time = SystemTime::now() - Duration::from_secs(60);
        File::options().write(true).open(&conflict_src).unwrap().set_modified(older_time).unwrap();

        let prev = preview_incremental_sync(&src.to_string_lossy(), &dst.to_string_lossy(), true).unwrap();
        assert_eq!(prev.add_count, 1);
        assert_eq!(prev.skipped_newer_on_target, 1);

        let sync_res = execute_incremental_sync(None, &src.to_string_lossy(), &dst.to_string_lossy(), true).unwrap();
        assert_eq!(sync_res.copied_files, 1);
        assert_eq!(sync_res.skipped_newer_on_target, 1);
        assert!(dst.join("01_桥梁").join("主桥桩基施工图.dwg").exists());
        assert!(!dst.join("01_桥梁").join("主桥桩基施工图.dwl").exists(), "临时锁文件绝不污染备份盘");
        assert!(dst.join("历史旧归档_绝不能被删.pdf").exists(), "单向增量备份绝不删除目标盘历史文件");
        assert_eq!(
            fs::read(&conflict_dst).unwrap(),
            b"NEWER_ON_NAS_BY_COLLEAGUE",
            "目标盘较新的图纸绝不能被本地旧版本覆盖！"
        );

        // 二次同步应 0 文件需要传输（2s 时间戳容差验证）
        let prev2 = preview_incremental_sync(&src.to_string_lossy(), &dst.to_string_lossy(), true).unwrap();
        assert_eq!(prev2.add_count + prev2.update_count, 0);
        assert_eq!(prev2.unchanged_count, 1);

        // 模块 4：毫秒级多关键词组合搜图测试
        let s_rep = fast_search_files(&FastSearchRequest {
            roots: vec![dst.to_string_lossy().into_owned()],
            query: "桥梁 桩基".into(),
            category: "cad".into(),
            max_age_days: 7,
            limit: 50,
        })
        .unwrap();
        assert_eq!(s_rep.hits.len(), 1);
        assert_eq!(s_rep.hits[0].name, "主桥桩基施工图.dwg");

        // 模块 5 & 6：速率解析、IPv4 校验、DirectX 独显参数无损合并与真机注册表读写往返 + 报修配置卡测试
        assert_eq!(parse_link_speed_mbps("1 Gbps"), 1000);
        assert_eq!(parse_link_speed_mbps("100 Mbps"), 100);
        assert_eq!(parse_link_speed_mbps("2.5 Gbps"), 2500);
        assert!(is_valid_ipv4("192.168.76.252"));
        assert!(!is_valid_ipv4("192.168.76.999"));
        assert_eq!(
            merge_high_perf_gpu_val("SwapEffectUpgradeEnable=1;", true).as_deref(),
            Some("SwapEffectUpgradeEnable=1;GpuPreference=2;")
        );
        assert_eq!(
            merge_high_perf_gpu_val("SwapEffectUpgradeEnable=1;GpuPreference=2;", false).as_deref(),
            Some("SwapEffectUpgradeEnable=1;")
        );
        assert_eq!(merge_high_perf_gpu_val("GpuPreference=2;", false), None);

        let card = get_workstation_asset_card();
        assert!(card.formatted_text.contains("粤建二院"));
        assert!(!card.hostname.is_empty());

        #[cfg(target_os = "windows")]
        {
            let dummy_exe = tmp.join("MockCadApp.exe");
            fs::write(&dummy_exe, b"MZ_MOCK").unwrap();
            let dummy_str = dummy_exe.to_string_lossy().into_owned();
            let ov1 = set_app_high_perf_gpu(&dummy_str, true).unwrap();
            assert!(ov1.items.iter().any(|i| i.exe_path.eq_ignore_ascii_case(&dummy_str) && i.high_perf_bound));
            let ov2 = set_app_high_perf_gpu(&dummy_str, false).unwrap();
            assert!(!ov2.items.iter().any(|i| i.exe_path.eq_ignore_ascii_case(&dummy_str) && i.high_perf_bound));
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
