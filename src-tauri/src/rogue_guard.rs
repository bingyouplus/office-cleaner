use crate::deepcare::run_elevated_exe_sync;
use crate::models::{
    atomic_write_json, resolve_data_dir, CustomRogueBlockItem, InstallerInspectReport,
    RogueFeedStatus, RogueRuleItem, RogueShieldOverview, SimpleCleanResult,
};
#[cfg(target_os = "windows")]
use crate::optimizer::{win_reg, HiveKind, SavedRegVal};
use crate::powertools::collect_installed_and_active_app_tokens;
use crate::system::{clean_exe_path, is_process_elevated};
use crate::updater::{http_get_bytes, sha256_bytes_hex, sha256_file_hex};
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::PathBuf;

#[cfg(target_os = "windows")]
const IFEO_BASE_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
#[cfg(target_os = "windows")]
const DEFENDER_POLICY_SUBKEY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";
#[cfg(target_os = "windows")]
const SRP_BASE_SUBKEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers";
#[cfg(target_os = "windows")]
const SRP_PATHS_SUBKEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers\0\Paths";
#[cfg(target_os = "windows")]
const SHIELD_MARKER_NAME: &str = "OfficeCleanShield";
#[cfg(target_os = "windows")]
const SRP_INIT_MARKER_NAME: &str = "OfficeCleanSrpManaged";
#[cfg(target_os = "windows")]
const SILENT_NOOP_STUB: &str = r"C:\Windows\System32\rundll32.exe";
#[cfg(target_os = "windows")]
const SAFER_LEVELID_FULLYTRUSTED: u32 = 0x0004_0000;

const BUILTIN_FEED_JSON: &str = include_str!("../../rules/officeclean-rogue-feed.json");
const FEED_SYNC_INTERVAL_SECS: i64 = 3 * 86_400; // 3 天（72 小时）自动静默热同步周期

// 多路静态规则信源（官方 Raw + 国内加速镜像与 CDN 兜底，纯静态文件拉取不受 GitHub API 60次/小时限流！）
const FEED_REMOTE_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/bingyouplus/office-cleaner/main/rules/officeclean-rogue-feed.json",
    "https://ghfast.top/https://raw.githubusercontent.com/bingyouplus/office-cleaner/main/rules/officeclean-rogue-feed.json",
    "https://gh-proxy.com/https://raw.githubusercontent.com/bingyouplus/office-cleaner/main/rules/officeclean-rogue-feed.json",
    "https://fastly.jsdelivr.net/gh/bingyouplus/office-cleaner@main/rules/officeclean-rogue-feed.json",
];

// ============================================================================
// 0. 零依赖纯安全 Rust Base64 解码器（用于解析规则信源中的二进制 X.509 DER 证书）
// ============================================================================

pub fn decode_base64_clean(input: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => 255,
            _ => return None,
        };
        vals.push(v);
    }
    if vals.is_empty() || vals.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() / 4) * 3);
    for chunk in vals.chunks_exact(4) {
        if chunk[0] == 255 || chunk[1] == 255 {
            return None;
        }
        let n0 = (chunk[0] as u32) << 18 | (chunk[1] as u32) << 12;
        out.push(((n0 >> 16) & 0xFF) as u8);
        if chunk[2] != 255 {
            let n1 = n0 | ((chunk[2] as u32) << 6);
            out.push(((n1 >> 8) & 0xFF) as u8);
            if chunk[3] != 255 {
                let n2 = n1 | (chunk[3] as u32);
                out.push((n2 & 0xFF) as u8);
            }
        } else if chunk[3] != 255 {
            return None;
        }
    }
    Some(out)
}

// ============================================================================
// 1. 原生 Win32 Crypt32 数字签名叶子证书提取与 Windows Disallowed 证书黑名单库操作
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct ExtractedAuthenticode {
    pub has_signature: bool,
    pub publisher: String,
    pub issuer: String,
    pub thumbprint_hex: String,
    pub cert_der: Vec<u8>,
}

#[cfg(target_os = "windows")]
mod win_cert {
    use super::ExtractedAuthenticode;
    use std::collections::HashSet;
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    const CERT_QUERY_OBJECT_FILE: u32 = 1;
    const CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED: u32 = 1 << 10;
    const CERT_QUERY_FORMAT_FLAG_BINARY: u32 = 2;

    const X509_ASN_ENCODING: u32 = 0x0000_0001;
    const PKCS_7_ASN_ENCODING: u32 = 0x0001_0000;
    const ENCODING_BOTH: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

    const CERT_NAME_SIMPLE_DISPLAY_TYPE: u32 = 4;
    const CERT_NAME_ISSUER_FLAG: u32 = 1;
    const CERT_SHA1_HASH_PROP_ID: u32 = 3;

    const CERT_STORE_PROV_SYSTEM_W: *const u8 = 10usize as *const u8;
    const CERT_SYSTEM_STORE_CURRENT_USER: u32 = 0x0001_0000;
    const CERT_SYSTEM_STORE_LOCAL_MACHINE: u32 = 0x0002_0000;
    const CERT_STORE_OPEN_EXISTING_FLAG: u32 = 0x0000_4000;
    const CERT_STORE_READONLY_FLAG: u32 = 0x0000_8000;
    const CERT_STORE_ADD_REPLACE_EXISTING: u32 = 3;
    const CERT_FIND_SHA1_HASH: u32 = 1 << 16;

    #[repr(C)]
    struct CertContext {
        dw_cert_encoding_type: u32,
        pb_cert_encoded: *const u8,
        cb_cert_encoded: u32,
        p_cert_info: *const c_void,
        h_cert_store: isize,
    }

    #[repr(C)]
    struct CryptHashBlob {
        cb_data: u32,
        pb_data: *const u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptQueryObject(
            dw_object_type: u32,
            pv_object: *const c_void,
            dw_expected_content_type_flags: u32,
            dw_expected_format_type_flags: u32,
            dw_flags: u32,
            pdw_msg_and_cert_encoding_type: *mut u32,
            pdw_content_type: *mut u32,
            pdw_format_type: *mut u32,
            ph_cert_store: *mut isize,
            ph_msg: *mut isize,
            ppv_context: *mut *const c_void,
        ) -> i32;
        fn CryptMsgClose(h_crypt_msg: isize) -> i32;
        fn CertCloseStore(h_cert_store: isize, dw_flags: u32) -> i32;
        fn CertEnumCertificatesInStore(h_store: isize, prev: *const CertContext) -> *const CertContext;
        fn CertFreeCertificateContext(ctx: *const CertContext) -> i32;
        fn CertCreateCertificateContext(encoding: u32, pb_encoded: *const u8, cb_encoded: u32) -> *const CertContext;
        fn CertGetNameStringW(
            ctx: *const CertContext,
            dw_type: u32,
            dw_flags: u32,
            pv_type_para: *const c_void,
            psz_name: *mut u16,
            cch_name: u32,
        ) -> u32;
        fn CertGetCertificateContextProperty(
            ctx: *const CertContext,
            prop_id: u32,
            pv_data: *mut u8,
            pcb_data: *mut u32,
        ) -> i32;
        fn CertOpenStore(
            provider: *const u8,
            encoding: u32,
            h_prov: usize,
            flags: u32,
            pv_para: *const c_void,
        ) -> isize;
        fn CertAddCertificateContextToStore(
            h_store: isize,
            ctx: *const CertContext,
            disposition: u32,
            pp_store_ctx: *mut *const CertContext,
        ) -> i32;
        fn CertFindCertificateInStore(
            h_store: isize,
            encoding: u32,
            find_flags: u32,
            find_type: u32,
            pv_find_para: *const CryptHashBlob,
            prev: *const CertContext,
        ) -> *const CertContext;
        fn CertDeleteCertificateFromStore(ctx: *const CertContext) -> i32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    unsafe fn cert_display_name(ctx: *const CertContext, issuer: bool) -> String {
        let mut buf = [0u16; 256];
        let flags = if issuer { CERT_NAME_ISSUER_FLAG } else { 0 };
        let len = CertGetNameStringW(
            ctx,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            flags,
            std::ptr::null(),
            buf.as_mut_ptr(),
            buf.len() as u32,
        );
        if len <= 1 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..(len as usize - 1).min(buf.len())]).trim().to_string()
    }

    unsafe fn cert_sha1_hex(ctx: *const CertContext) -> String {
        let mut hash = [0u8; 20];
        let mut len = 20u32;
        if CertGetCertificateContextProperty(ctx, CERT_SHA1_HASH_PROP_ID, hash.as_mut_ptr(), &mut len) == 0 || len != 20 {
            return String::new();
        }
        let mut out = String::with_capacity(40);
        for b in hash {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02X}");
        }
        out
    }

    pub fn is_ca_or_tsa_name(subject: &str) -> bool {
        let low = subject.to_ascii_lowercase();
        const CA_KEYWORDS: &[&str] = &[
            "root", "authority", " ca", "ca ", "digicert", "sectigo", "globalsign",
            "verisign", "symantec", "thawte", "entrust", "comodo", "godaddy", "certum",
            "cfca", "trustasia", "wosign", "time-stamp", "timestamp", "time stamping",
            "codesigning", "code signing ca", "issuing",
        ];
        CA_KEYWORDS.iter().any(|&k| low.contains(k))
    }

    /// 二次深度核验：在将任何二进制 DER 证书写入 Windows Disallowed 前，直接用 Crypt32 提取真实主体与指纹！
    pub fn inspect_der_subject_and_sha1(der: &[u8]) -> Option<(String, String, String)> {
        if der.is_empty() {
            return None;
        }
        unsafe {
            let ctx = CertCreateCertificateContext(ENCODING_BOTH, der.as_ptr(), der.len() as u32);
            if ctx.is_null() {
                return None;
            }
            let subject = cert_display_name(ctx, false);
            let issuer = cert_display_name(ctx, true);
            let sha1 = cert_sha1_hex(ctx);
            let _ = CertFreeCertificateContext(ctx);
            if subject.is_empty() || sha1.len() != 40 || subject.eq_ignore_ascii_case(&issuer) || is_ca_or_tsa_name(&subject) {
                return None;
            }
            Some((subject, issuer, sha1))
        }
    }

    pub fn extract_leaf_authenticode(file_path: &Path) -> ExtractedAuthenticode {
        let wide = to_wide(&file_path.to_string_lossy());
        unsafe {
            let (mut enc, mut content, mut fmt) = (0u32, 0u32, 0u32);
            let (mut h_store, mut h_msg) = (0isize, 0isize);
            let ok = CryptQueryObject(
                CERT_QUERY_OBJECT_FILE,
                wide.as_ptr().cast(),
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                &mut enc,
                &mut content,
                &mut fmt,
                &mut h_store,
                &mut h_msg,
                std::ptr::null_mut(),
            );
            if ok == 0 || h_store == 0 {
                if h_msg != 0 { let _ = CryptMsgClose(h_msg); }
                if h_store != 0 { let _ = CertCloseStore(h_store, 0); }
                return ExtractedAuthenticode::default();
            }

            struct RawCertRow {
                subject: String,
                issuer: String,
                sha1: String,
                der: Vec<u8>,
            }

            let mut rows = Vec::new();
            let mut all_issuers = HashSet::new();
            let mut cur: *const CertContext = std::ptr::null();
            loop {
                cur = CertEnumCertificatesInStore(h_store, cur);
                if cur.is_null() {
                    break;
                }
                let subject = cert_display_name(cur, false);
                let issuer = cert_display_name(cur, true);
                let sha1 = cert_sha1_hex(cur);
                let c_ref = &*cur;
                let der = if !c_ref.pb_cert_encoded.is_null() && c_ref.cb_cert_encoded > 0 && c_ref.cb_cert_encoded < 65536 {
                    std::slice::from_raw_parts(c_ref.pb_cert_encoded, c_ref.cb_cert_encoded as usize).to_vec()
                } else {
                    Vec::new()
                };
                if !issuer.is_empty() {
                    all_issuers.insert(issuer.to_ascii_lowercase());
                }
                rows.push(RawCertRow { subject, issuer, sha1, der });
            }

            if h_msg != 0 { let _ = CryptMsgClose(h_msg); }
            let _ = CertCloseStore(h_store, 0);

            let leaf = rows.into_iter().find(|r| {
                !r.subject.is_empty()
                    && !r.sha1.is_empty()
                    && !r.subject.eq_ignore_ascii_case(&r.issuer)
                    && !all_issuers.contains(&r.subject.to_ascii_lowercase())
                    && !is_ca_or_tsa_name(&r.subject)
            });

            if let Some(l) = leaf {
                ExtractedAuthenticode {
                    has_signature: true,
                    publisher: l.subject,
                    issuer: l.issuer,
                    thumbprint_hex: l.sha1,
                    cert_der: l.der,
                }
            } else {
                ExtractedAuthenticode::default()
            }
        }
    }

    fn hex_to_20_bytes(hex: &str) -> Option<[u8; 20]> {
        let clean = hex.trim();
        if clean.len() != 40 {
            return None;
        }
        let mut out = [0u8; 20];
        for i in 0..20 {
            out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(out)
    }

    pub fn is_thumbprint_disallowed(thumbprint_hex: &str) -> bool {
        let Some(bytes) = hex_to_20_bytes(thumbprint_hex) else { return false };
        let store_name = to_wide("Disallowed");
        let blob = CryptHashBlob { cb_data: 20, pb_data: bytes.as_ptr() };
        unsafe {
            for loc in [CERT_SYSTEM_STORE_CURRENT_USER, CERT_SYSTEM_STORE_LOCAL_MACHINE] {
                let h = CertOpenStore(
                    CERT_STORE_PROV_SYSTEM_W,
                    0,
                    0,
                    loc | CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG,
                    store_name.as_ptr().cast(),
                );
                if h != 0 {
                    let hit = CertFindCertificateInStore(h, ENCODING_BOTH, 0, CERT_FIND_SHA1_HASH, &blob, std::ptr::null());
                    if !hit.is_null() {
                        let _ = CertFreeCertificateContext(hit);
                        let _ = CertCloseStore(h, 0);
                        return true;
                    }
                    let _ = CertCloseStore(h, 0);
                }
            }
        }
        false
    }

    /// 一次性打开系统 Disallowed 证书库批量查询指纹集合（避免在概览页重复打开 75 次系统句柄！）
    pub fn count_disallowed_in_set(thumbprints: &[String]) -> usize {
        if thumbprints.is_empty() {
            return 0;
        }
        let store_name = to_wide("Disallowed");
        let mut found = HashSet::new();
        unsafe {
            for loc in [CERT_SYSTEM_STORE_CURRENT_USER, CERT_SYSTEM_STORE_LOCAL_MACHINE] {
                let h = CertOpenStore(
                    CERT_STORE_PROV_SYSTEM_W,
                    0,
                    0,
                    loc | CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG,
                    store_name.as_ptr().cast(),
                );
                if h != 0 {
                    for tp in thumbprints {
                        if found.contains(tp.as_str()) {
                            continue;
                        }
                        if let Some(bytes) = hex_to_20_bytes(tp) {
                            let blob = CryptHashBlob { cb_data: 20, pb_data: bytes.as_ptr() };
                            let hit = CertFindCertificateInStore(h, ENCODING_BOTH, 0, CERT_FIND_SHA1_HASH, &blob, std::ptr::null());
                            if !hit.is_null() {
                                let _ = CertFreeCertificateContext(hit);
                                found.insert(tp.as_str());
                            }
                        }
                    }
                    let _ = CertCloseStore(h, 0);
                }
            }
        }
        found.len()
    }

    pub fn block_cert_der_in_disallowed(der: &[u8]) -> bool {
        if der.is_empty() {
            return false;
        }
        // 客户端底层第二道防误封安全闸门：使用 Windows Crypt32 亲自读取 DER 主体名称，若命中办公保护名单则拒绝写入！
        if let Some((subj, _iss, _sha1)) = inspect_der_subject_and_sha1(der) {
            if super::is_protected_cert_subject(&subj) {
                return false;
            }
        } else {
            return false;
        }

        let store_name = to_wide("Disallowed");
        unsafe {
            let ctx = CertCreateCertificateContext(ENCODING_BOTH, der.as_ptr(), der.len() as u32);
            if ctx.is_null() {
                return false;
            }
            let mut ok_any = false;
            let mut locs = vec![CERT_SYSTEM_STORE_CURRENT_USER];
            if crate::system::is_process_elevated() {
                locs.push(CERT_SYSTEM_STORE_LOCAL_MACHINE);
            }
            for loc in locs {
                let h = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, loc, store_name.as_ptr().cast());
                if h != 0 {
                    if CertAddCertificateContextToStore(h, ctx, CERT_STORE_ADD_REPLACE_EXISTING, std::ptr::null_mut()) != 0 {
                        ok_any = true;
                    }
                    let _ = CertCloseStore(h, 0);
                }
            }
            let _ = CertFreeCertificateContext(ctx);
            ok_any
        }
    }

    pub fn unblock_thumbprint_from_disallowed(thumbprint_hex: &str) {
        let Some(bytes) = hex_to_20_bytes(thumbprint_hex) else { return };
        let store_name = to_wide("Disallowed");
        let blob = CryptHashBlob { cb_data: 20, pb_data: bytes.as_ptr() };
        unsafe {
            let mut locs = vec![CERT_SYSTEM_STORE_CURRENT_USER];
            if crate::system::is_process_elevated() {
                locs.push(CERT_SYSTEM_STORE_LOCAL_MACHINE);
            }
            for loc in locs {
                let h = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, loc, store_name.as_ptr().cast());
                if h != 0 {
                    let hit = CertFindCertificateInStore(h, ENCODING_BOTH, 0, CERT_FIND_SHA1_HASH, &blob, std::ptr::null());
                    if !hit.is_null() {
                        let _ = CertDeleteCertificateFromStore(hit);
                    }
                    let _ = CertCloseStore(h, 0);
                }
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod win_cert {
    use super::ExtractedAuthenticode;
    use std::path::Path;
    pub fn extract_leaf_authenticode(_file_path: &Path) -> ExtractedAuthenticode { ExtractedAuthenticode::default() }
    pub fn is_thumbprint_disallowed(_thumbprint_hex: &str) -> bool { false }
    pub fn count_disallowed_in_set(_thumbprints: &[String]) -> usize { 0 }
    pub fn block_cert_der_in_disallowed(_der: &[u8]) -> bool { false }
    pub fn unblock_thumbprint_from_disallowed(_thumbprint_hex: &str) {}
}

// ============================================================================
// 2. 云端每 3 天自动清洗信源包解析、SHA-256 完整性校验与客户端静默热同步引擎
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedCertEntry {
    pub thumbprint: String,
    pub group: String,
    #[serde(default)]
    pub source_file: String,
    pub subject: String,
    pub der_base64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedDangerKeyword {
    pub keyword: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RogueFeedData {
    #[serde(default)]
    pub schema_version: u32,
    pub feed_version: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default = "default_sync_days")]
    pub sync_interval_days: u32,
    #[serde(default)]
    pub certs: Vec<FeedCertEntry>,
    #[serde(default)]
    pub extra_srp_patterns: Vec<String>,
    #[serde(default)]
    pub extra_ifeo_exes: Vec<String>,
    #[serde(default)]
    pub extra_danger_keywords: Vec<FeedDangerKeyword>,
    #[serde(default)]
    pub ad_domains: Vec<String>,
    pub payload_sha256: String,
}

fn default_sync_days() -> u32 {
    3
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LocalFeedMeta {
    last_sync_ts: i64,
    last_sync_msg: String,
    applied_cert_thumbprints: Vec<String>,
}

fn feed_cache_path() -> PathBuf {
    resolve_data_dir().0.join("rogue_feed_cache.json")
}

fn feed_meta_path() -> PathBuf {
    resolve_data_dir().0.join("rogue_feed_meta.json")
}

fn load_feed_meta() -> LocalFeedMeta {
    fs::read_to_string(feed_meta_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_feed_meta(meta: &LocalFeedMeta) {
    let _ = atomic_write_json(&feed_meta_path(), meta);
}

pub fn compute_feed_payload_sha256(feed: &RogueFeedData) -> String {
    let mut cert_lines: Vec<(String, String)> = feed
        .certs
        .iter()
        .map(|c| (c.thumbprint.clone(), format!("{}:{}", c.thumbprint, c.der_base64)))
        .collect();
    cert_lines.sort_by(|a, b| a.0.cmp(&b.0));

    let mut srp_sorted = feed.extra_srp_patterns.clone();
    srp_sorted.sort();
    let mut ifeo_sorted = feed.extra_ifeo_exes.clone();
    ifeo_sorted.sort();
    let mut dom_sorted = feed.ad_domains.clone();
    dom_sorted.sort();

    let mut lines: Vec<String> = cert_lines.into_iter().map(|(_, line)| line).collect();
    lines.extend(srp_sorted.into_iter().map(|p| format!("srp:{p}")));
    lines.extend(ifeo_sorted.into_iter().map(|e| format!("ifeo:{e}")));
    lines.extend(dom_sorted.into_iter().map(|d| format!("dom:{d}")));

    sha256_bytes_hex(lines.join("\n").as_bytes())
}

pub fn verify_and_parse_feed(raw_json: &str) -> Result<RogueFeedData, String> {
    let mut feed: RogueFeedData = serde_json::from_str(raw_json).map_err(|e| format!("解析流氓特征信源 JSON 失败: {e}"))?;
    if feed.certs.len() < 10 {
        return Err("信源证书数量异常偏少，已拒绝加载".into());
    }
    let calc_sha = compute_feed_payload_sha256(&feed);
    if !calc_sha.eq_ignore_ascii_case(feed.payload_sha256.trim()) {
        return Err(format!(
            "规则信源 SHA-256 完整性指纹不匹配（期望 {}，实测 {}），已拒绝加载！",
            feed.payload_sha256, calc_sha
        ));
    }

    // 客户端二次白名单强制清洗：剔除任何可能触碰办公软件/360浏览器/微信/WPS 的条目
    feed.certs.retain(|c| {
        !is_protected_cert_subject(&c.subject)
            && c.thumbprint.len() == 40
            && decode_base64_clean(&c.der_base64).map_or(false, |d| d.first() == Some(&0x30))
    });
    feed.extra_ifeo_exes.retain(|e| is_safe_exe_to_block(e));
    feed.extra_srp_patterns.retain(|p| is_safe_srp_pattern(p));
    feed.ad_domains.retain(|d| crate::worksuite::is_safe_hosts_ad_domain(d));

    Ok(feed)
}

pub fn load_active_feed() -> (RogueFeedData, &'static str) {
    if let Ok(cached_raw) = fs::read_to_string(feed_cache_path()) {
        if let Ok(feed) = verify_and_parse_feed(&cached_raw) {
            return (feed, "cloud_synced");
        }
    }
    let builtin = verify_and_parse_feed(BUILTIN_FEED_JSON).expect("内置流氓特征规则包必须通过完整性校验");
    (builtin, "builtin_snapshot")
}

/// 每 3 天静默热同步最新开源流氓特征库（`force = true` 为用户点击手动立即同步；`force = false` 为启动/计划任务 3 天到期自动同步）
pub fn sync_rogue_feed(force: bool) -> Result<RogueShieldOverview, String> {
    let now = chrono::Utc::now().timestamp();
    let mut meta = load_feed_meta();

    if !force && meta.last_sync_ts > 0 && (now - meta.last_sync_ts) < FEED_SYNC_INTERVAL_SECS {
        return Ok(get_rogue_shield_overview());
    }

    let mut last_err = String::new();
    let mut fetched_feed: Option<(String, RogueFeedData)> = None;

    for &url in FEED_REMOTE_URLS {
        match http_get_bytes(url, 3_500, 8_000, 3 * 1024 * 1024) {
            Ok(bytes) => {
                if let Ok(txt) = String::from_utf8(bytes) {
                    match verify_and_parse_feed(&txt) {
                        Ok(parsed) => {
                            fetched_feed = Some((txt, parsed));
                            break;
                        }
                        Err(ve) => last_err = ve,
                    }
                }
            }
            Err(ne) => last_err = ne,
        }
    }

    if let Some((raw_txt, new_feed)) = fetched_feed {
        let _ = fs::write(feed_cache_path(), raw_txt.as_bytes());
        meta.last_sync_ts = now;
        meta.last_sync_msg = format!(
            "已同步最新云端清洗信源 v{}（共 {} 张流氓证书 · {}）",
            new_feed.feed_version,
            new_feed.certs.len(),
            Local::now().format("%m-%d %H:%M")
        );

        // 若本机已开启对应流氓拦截规则，当场零弹窗将新增证书静默补齐至当前用户 Disallowed 证书库（若已提权则一并同步全局库）！
        let mut newly_added_b64 = Vec::new();
        for spec in BUILTIN_ROGUE_SPECS {
            if !spec.cert_groups.is_empty() && is_rule_currently_active(spec, &new_feed) {
                for cert in &new_feed.certs {
                    if spec.cert_groups.iter().any(|g| g.eq_ignore_ascii_case(&cert.group)) {
                        if let Some(der) = decode_base64_clean(&cert.der_base64) {
                            if win_cert::block_cert_der_in_disallowed(&der) {
                                if !meta.applied_cert_thumbprints.iter().any(|x| x.eq_ignore_ascii_case(&cert.thumbprint)) {
                                    meta.applied_cert_thumbprints.push(cert.thumbprint.clone());
                                }
                                newly_added_b64.push(cert.der_base64.clone());
                            }
                        }
                    }
                }
            }
        }
        save_feed_meta(&meta);

        // 如果当前本身已具备管理员权限，顺带静默同步新增的全局证书库及已开启的 Hosts 广告域名盾（不主动弹 UAC 打扰用户）
        if is_process_elevated() {
            if !newly_added_b64.is_empty() {
                let payload = RogueElevationPayload {
                    certs_der_b64_to_block: newly_added_b64,
                    ..Default::default()
                };
                let _ = execute_rogue_elevation_direct(&payload);
            }
            crate::worksuite::refresh_hosts_shield_if_active_and_elevated(&new_feed.ad_domains);
        }

        return Ok(get_rogue_shield_overview());
    }

    // 离线内网环境优雅兜底：绝不弹窗打扰，自动沿用本地缓存或出厂内置的 75 张证书快照！
    if !force {
        if meta.last_sync_msg.is_empty() {
            meta.last_sync_msg = "离线内网环境，已自动启用内置安全清洗规则库".into();
            save_feed_meta(&meta);
        }
        return Ok(get_rogue_shield_overview());
    }

    meta.last_sync_msg = format!("未连外网，继续使用本地规则库（{}）", if last_err.is_empty() { "离线模式" } else { &last_err });
    save_feed_meta(&meta);
    Ok(get_rogue_shield_overview())
}

pub fn maybe_auto_sync_rogue_feed_headless() {
    let _ = sync_rogue_feed(false);
}

// ============================================================================
// 3. WPS Office 弹窗与「WPS 热点」无损去广告引擎（升级不反弹 · 100% 不触碰文档编辑与云登录）
// ============================================================================

const WPS_AD_EXES: &[&str] = &[
    "wpsnotify.exe",   // WPS 右下角广告气泡与会员促销通知弹窗核心进程
    "kwpsnotify.exe",  // WPS 新版消息推送弹窗子进程
    "kpromotesvr.exe", // 金山办公后台商业推广服务进程
    "wpspictips.exe",  // 看图商业推广提示弹窗
    "wspopup.exe",     // 活动迷你弹窗辅助进程
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct WpsAdblockBackup {
    active: bool,
    original_cfg_ini: Option<String>,
    cfg_ini_path: Option<String>,
}

fn wps_backup_path() -> PathBuf {
    resolve_data_dir().0.join("wps_adblock_backup.json")
}

fn load_wps_backup() -> WpsAdblockBackup {
    fs::read_to_string(wps_backup_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// 无损更新 WPS 官方 `cfg.ini` 内容：完整保留用户原有所有章节与最近文档配置，仅写入/修改官方免打扰开关
pub fn update_wps_cfg_ini_content(existing: &str, disable_ads: bool) -> String {
    const TARGET_KEYS: &[(&str, &str)] = &[
        ("WPSHot", "false"),
        ("ShowWpsHot", "0"),
        ("EnableAd", "false"),
        ("ShowAd", "0"),
        ("ReceiveAdPush", "0"),
        ("DisableNotify", "true"),
    ];

    let line_ending = if existing.contains("\r\n") { "\r\n" } else { "\n" };
    let mut lines: Vec<String> = existing.lines().map(String::from).collect();

    if !disable_ads {
        // 仅清理我们标记或切换回允许默认状态
        lines.retain(|l| !l.trim().starts_with("; OfficeCleanWpsAdblock"));
        return lines.join(line_ending);
    }

    let mut replaced = HashSet::new();
    for line in &mut lines {
        let trimmed = line.trim();
        if trimmed.starts_with('[') || trimmed.starts_with(';') || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, _)) = trimmed.split_once('=') {
            let k_owned = k.trim().to_string();
            for &(tk, tv) in TARGET_KEYS {
                if k_owned.eq_ignore_ascii_case(tk) {
                    *line = format!("{tk}={tv}");
                    replaced.insert(tk.to_ascii_lowercase());
                    break;
                }
            }
        }
    }

    // 找到 [Other] 或 [Setup] 节点追加缺失的免打扰键值；若均不存在则在末尾创建 [Other]
    let missing: Vec<(&str, &str)> = TARGET_KEYS
        .iter()
        .copied()
        .filter(|(tk, _)| !replaced.contains(&tk.to_ascii_lowercase()))
        .collect();

    if !missing.is_empty() {
        let sec_pos = lines
            .iter()
            .position(|l| l.trim().eq_ignore_ascii_case("[Other]"))
            .or_else(|| lines.iter().position(|l| l.trim().eq_ignore_ascii_case("[Setup]")));

        if let Some(pos) = sec_pos {
            for (idx, (tk, tv)) in missing.into_iter().enumerate() {
                lines.insert(pos + 1 + idx, format!("{tk}={tv}"));
            }
        } else {
            if !lines.is_empty() && !lines.last().map_or(true, |s| s.is_empty()) {
                lines.push(String::new());
            }
            lines.push("[Other]".into());
            lines.push("; OfficeCleanWpsAdblock".into());
            for (tk, tv) in missing {
                lines.push(format!("{tk}={tv}"));
            }
        }
    }

    lines.join(line_ending)
}

fn apply_wps_user_level_adblock(enable: bool) {
    let mut bkp = load_wps_backup();

    // 1) 更新当前用户 %APPDATA%\kingsoft\office6\cfg.ini 官方免打扰配置文件（仅在机器装有 WPS 目录时写入）
    if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
        let wps_dir = appdata.join("kingsoft").join("office6");
        let cfg_path = wps_dir.join("cfg.ini");
        if enable {
            if wps_dir.is_dir() {
                let orig = fs::read_to_string(&cfg_path).ok();
                if bkp.original_cfg_ini.is_none() {
                    bkp.original_cfg_ini = orig.clone();
                    bkp.cfg_ini_path = Some(cfg_path.to_string_lossy().into_owned());
                }
                let updated = update_wps_cfg_ini_content(orig.as_deref().unwrap_or(""), true);
                let _ = fs::write(&cfg_path, updated.as_bytes());
            }
        } else if let Some(saved_path_str) = bkp.cfg_ini_path.take() {
            let p = PathBuf::from(saved_path_str);
            if let Some(orig_txt) = bkp.original_cfg_ini.take() {
                let _ = fs::write(&p, orig_txt.as_bytes());
            } else if p.is_file() {
                if let Ok(cur) = fs::read_to_string(&p) {
                    let cleaned = update_wps_cfg_ini_content(&cur, false);
                    let _ = fs::write(&p, cleaned.as_bytes());
                }
            }
        }
    }

    // 2) 同步写入 HKCU\Software\kingsoft\Office\6.0\Common 官方热点与商业推送免打扰注册表键值
    #[cfg(target_os = "windows")]
    {
        let common_key = r"Software\kingsoft\Office\6.0\Common";
        let space_key = r"Software\kingsoft\Office\6.0\plugins\officespace";
        if enable {
            // 仅在检测到本机装有 kingsoft\Office 注册表树或开启净化时写入当前用户免打扰项
            let _ = win_reg::write_value(HiveKind::Hkcu, common_key, "WPSHot", &SavedRegVal::Sz("false".into()));
            let _ = win_reg::write_value(HiveKind::Hkcu, common_key, "EnableAd", &SavedRegVal::Sz("false".into()));
            let _ = win_reg::write_value(HiveKind::Hkcu, common_key, "ShowAd", &SavedRegVal::Dword(0));
            let _ = win_reg::write_value(HiveKind::Hkcu, space_key, "ReceivePush", &SavedRegVal::Dword(0));
        } else {
            let _ = win_reg::write_value(HiveKind::Hkcu, common_key, "WPSHot", &SavedRegVal::Missing);
            let _ = win_reg::write_value(HiveKind::Hkcu, common_key, "EnableAd", &SavedRegVal::Missing);
            let _ = win_reg::write_value(HiveKind::Hkcu, common_key, "ShowAd", &SavedRegVal::Missing);
            let _ = win_reg::write_value(HiveKind::Hkcu, space_key, "ReceivePush", &SavedRegVal::Missing);
        }
    }

    bkp.active = enable;
    let _ = atomic_write_json(&wps_backup_path(), &bkp);
}

// ============================================================================
// 4. 粤建二院默认安装前直接阻断目录（三层联防：厂商证书黑名单 + SRP 通配路径 + 全链路 IFEO）
// ============================================================================

struct BuiltinRogueRuleSpec {
    id: &'static str,
    title: &'static str,
    tier: &'static str,
    description: &'static str,
    detect_tokens: &'static [&'static str],
    exes: &'static [&'static str],
    srp_patterns: &'static [&'static str],
    cert_groups: &'static [&'static str],
    is_pua_switch: bool,
    is_wps_adblock: bool,
}

const BUILTIN_ROGUE_SPECS: &[BuiltinRogueRuleSpec] = &[
    BuiltinRogueRuleSpec {
        id: "wps_office_adblock",
        title: "✨ WPS Office 弹窗广告与「WPS 热点」无损净化（升级不反弹 · 不影响登录与云文档）",
        tier: "must_block",
        description: "内核级阻断 WPS 独立右下角促销弹窗与热点新闻子进程 (wpsnotify / kpromotesvr)，并自动写入 WPS 官方免打扰配置；WPS 自动升级后依然不反弹，文字/表格/演示/PDF 与扫码云同步 100% 正常。",
        detect_tokens: &[],
        exes: WPS_AD_EXES,
        srp_patterns: &[],
        cert_groups: &[],
        is_pua_switch: false,
        is_wps_adblock: true,
    },
    BuiltinRogueRuleSpec {
        id: "win_pua_engine",
        title: "微软官方潜在流氓捆绑下载器拦截引擎 (Defender SmartScreen PUA)",
        tier: "must_block",
        description: "激活 Windows 10/11 系统内置但默认未开启的官方 PUA 反捆绑拦截策略，在浏览器下载与解压阶段自动拦截全球已知广告捆绑包。",
        detect_tokens: &[],
        exes: &[],
        srp_patterns: &[],
        cert_groups: &[],
        is_pua_switch: true,
        is_wps_adblock: false,
    },
    BuiltinRogueRuleSpec {
        id: "block_360_guard",
        title: "360 安全卫士 / 360 软件管家 / 360 杀毒（安装前直接禁止 · 100% 放行 360 浏览器）",
        tier: "must_block",
        description: "通过 SRP 通配符与全套安装器/托盘进程内核封锁，在双击安装包或被第三方软件静默捆绑拉起时直接禁止安装；精准放行 360 安全/极速浏览器，不影响住建审图系统与网银 U 盾使用。",
        detect_tokens: &["360safe"],
        exes: &[
            "360SafeSetup.exe", "Inst360Safe.exe", "360SoftMgrSetup.exe", "360safe.exe",
            "360tray.exe", "zhudongfangyu.exe", "360SoftMgr.exe", "360sd.exe", "360rp.exe",
            "360rps.exe", "LiveUpdate360.exe", "360DesktopLite.exe", "360NewsMini.exe",
        ],
        srp_patterns: &[
            "*360safesetup*.exe", "*360safe_setup*.exe", "*inst360safe*.exe",
            "*360softmgr*.exe", "*360drvmgr*.exe", "*360sd_*.exe",
        ],
        cert_groups: &[],
        is_pua_switch: false,
        is_wps_adblock: false,
    },
    BuiltinRogueRuleSpec {
        id: "block_360_zip",
        title: "360 压缩全版本安装前屏蔽（屏蔽后请使用 7-Zip / WinRAR / Bandizip 解压图纸）",
        tier: "must_block",
        description: "通配阻断任意版本号的 360 压缩安装包 (*360zip*.exe) 及主程序弹窗模块，防止捆绑带入全家桶。（提示：如本机旧图纸曾关联 360 压缩，屏蔽后请改用正规无广告的 7-Zip 或 WinRAR 打开）",
        detect_tokens: &["360zip"],
        exes: &[
            "360zip_setup.exe", "360zipSetup.exe", "360zip.exe", "360zipUpdate.exe", "360zipPop.exe",
        ],
        srp_patterns: &["*360zip*.exe"],
        cert_groups: &[],
        is_pua_switch: false,
        is_wps_adblock: false,
    },
    BuiltinRogueRuleSpec {
        id: "block_ludashi",
        title: "鲁大师 (ComputerZ) 及游戏中心弹窗组件（数字证书 + 通配 + 内核三层封死）",
        tier: "must_block",
        description: "直接封禁鲁大师（成都奇鲁科技）官方代码签名证书并叠加工厂通配拦截，哪怕安装包被改名为 1.exe 或随显卡驱动捆绑释放，在安装前即被系统内核直接禁止。",
        detect_tokens: &["ludashi", "computerz"],
        exes: &[
            "LudashiSetup.exe", "ComputerZ_CN.exe", "ComputerZService.exe", "ComputerZTray.exe",
            "LDSGameCenter.exe", "LdsLite.exe", "LdsPop.exe", "UtilsKit.exe",
        ],
        srp_patterns: &["*ludashi*.exe", "*computerz*.exe"],
        cert_groups: &["360"],
        is_pua_switch: false,
        is_wps_adblock: false,
    },
    BuiltinRogueRuleSpec {
        id: "block_kingsoft_duba",
        title: "金山毒霸 / 猎豹安全推广全家桶（三层封死 · 100% 保护 WPS Office 正常办公）",
        tier: "must_block",
        description: "封禁北京金山安全（毒霸/猎豹系）全部数字签名证书与安装引导器；底层严格白名单隔离保护珠海金山办公 (WPS Office)，确保办公文档 100% 零影响。",
        detect_tokens: &["kingsoft antivirus", "duba"],
        exes: &[
            "duba_setup.exe", "duba.exe", "kxesetup.exe", "kxetray.exe", "kxecore.exe",
            "kislive.exe", "ksafe.exe", "ksafetray.exe", "knewvip.exe", "dgsetup.exe",
        ],
        srp_patterns: &[
            "*duba_setup*.exe", "*duba*install*.exe", "*inst_duba*.exe",
            "*kxesetup*.exe", "*cheetahbrowser*.exe",
        ],
        cert_groups: &["Kingsoft", "Rising"],
        is_pua_switch: false,
        is_wps_adblock: false,
    },
    BuiltinRogueRuleSpec {
        id: "block_qqpcmgr",
        title: "腾讯电脑管家及桌面加速球推广包（安装前直接禁止 · 100% 保护微信 / 企业微信 / QQ）",
        tier: "must_block",
        description: "采用 SRP 通配 (*qqpcmgr*.exe) + 全套安装器与核心服务 IFEO 精准封死电脑管家捆绑安装，绝不触碰腾讯共享证书，确保微信、企业微信、QQ、腾讯会议 100% 正常使用。",
        detect_tokens: &["qqpcmgr"],
        exes: &[
            "QQPCMgrSetup.exe", "QQPCPatch.exe", "QQPCMgr.exe", "QQPCTray.exe",
            "QQPCRTP.exe", "QQPCRealTimeSpeedup.exe", "QQPCNetFlow.exe", "QMDeskTopGC.exe",
        ],
        srp_patterns: &["*qqpcmgr*.exe", "*pcmgr_setup*.exe"],
        cert_groups: &[],
        is_pua_switch: false,
        is_wps_adblock: false,
    },
    BuiltinRogueRuleSpec {
        id: "rogue_2345_family",
        title: "2345 / 7654 / 6789 全家桶系列（2345王牌浏览器 / 好压 / 看图王 / 小黑记事本）",
        tier: "must_block",
        description: "封禁上海二三四五、展盟(7654)、6789 全系 20 张数字签名证书 + 通配拦截，彻底杜绝后台静默捆绑与浏览器主页篡改。",
        detect_tokens: &["2345explorer", "2345soft"],
        exes: &[
            "2345Explorer.exe", "2345MiniPage.exe", "2345PicHome.exe", "2345Pic.exe",
            "2345SafeCenter.exe", "2345SafeTray.exe", "2345Pack.exe", "2345Upgrade.exe",
            "HaoZip.exe", "HaoZipHomePage.exe", "7654Browser.exe", "XiaoheiNotepad.exe",
        ],
        srp_patterns: &[
            "*2345explorer*.exe", "*2345pack*.exe", "*2345pic*.exe", "*haozip*.exe", "*7654browser*.exe",
        ],
        cert_groups: &["2345", "6789", "HeiNote"],
        is_pua_switch: false,
        is_wps_adblock: false,
    },
    BuiltinRogueRuleSpec {
        id: "rogue_fake_zips",
        title: "快压 (KuaiZip) / 布丁压缩 / 闪电压缩 / 麻花压缩 / 极速压缩捆绑包",
        tier: "must_block",
        description: "封禁上海广乐（快压）数字证书与全系山寨压缩安装包，防止通过网页下载器静默装入电脑劫持右键与弹窗。",
        detect_tokens: &["kuaizip", "budingzip", "shandianzip", "mahuazip"],
        exes: &[
            "KuaiZip.exe", "KuaiZip_Setup.exe", "KuaiZipUpdate.exe", "KZReport.exe",
            "BudingZip.exe", "ShandianZip.exe", "MahuaZip.exe", "JisuZip.exe",
        ],
        srp_patterns: &[
            "*kuaizip*.exe", "*budingzip*.exe", "*shandianzip*.exe", "*mahuazip*.exe", "*jisuzip*.exe",
        ],
        cert_groups: &["KuaiZip"],
        is_pua_switch: false,
        is_wps_adblock: false,
    },
    BuiltinRogueRuleSpec {
        id: "rogue_wallpapers",
        title: "小鸟壁纸 / 轻颜壁纸 / 动态壁纸锁桌面推广捆绑器",
        tier: "must_block",
        description: "拦截常隐藏在字体包、CAD素材下载器中静默安装的流氓壁纸软件，避免锁死桌面并吃掉大量显存与内存。",
        detect_tokens: &["birdwallpaper", "qingyanwallpaper"],
        exes: &["BirdWallpaper.exe", "BirdWallpaperSetup.exe", "BirdService.exe", "QingyanWallpaper.exe"],
        srp_patterns: &["*birdwallpaper*.exe", "*qingyanwallpaper*.exe"],
        cert_groups: &[],
        is_pua_switch: false,
        is_wps_adblock: false,
    },
    BuiltinRogueRuleSpec {
        id: "rogue_fast_downloaders",
        title: "网页伪装“高速下载器 / P2P下载器 (@系列)”捆绑联盟母体",
        tier: "must_block",
        description: "同步 Malware-Patch 收录的日月同行、星辰、风起、奥格威、百胜通、永楚、云傲、迅读等 19 张高速下载器联盟数字证书，从源头掐断一口气拉下 5～8 款流氓软件的下载器壳。",
        detect_tokens: &[],
        exes: &[
            "FastDownloader.exe", "GaosuDownload.exe", "GaosuDownloader.exe",
            "SoftDownloader.exe", "P2PDownloader.exe", "XuanfengDownloader.exe",
            "XunduPdfPop.exe", "ShajiHelper.exe",
        ],
        srp_patterns: &[
            "*gaosudownload*.exe", "*fastdownloader*.exe", "*p2pdownloader*.exe", "*softdownloader*.exe",
        ],
        cert_groups: &["Riyue", "Aogewei", "Baishengtong", "Shaji", "WindSoul", "Yunbiao", "Xundu"],
        is_pua_switch: false,
        is_wps_adblock: false,
    },
    BuiltinRogueRuleSpec {
        id: "rogue_driver_promos",
        title: "驱动人生 / 驱动总裁推广弹窗 & 重橙国内特供版 Flash 广告中心",
        tier: "must_block",
        description: "封禁驱动人生推广证书与重庆重橙（国内特供版 Flash Helper 弹窗中心）证书及弹窗服务进程。",
        detect_tokens: &[],
        exes: &[
            "DriveTheLifePop.exe", "DTLPop.exe", "DrvCeoPop.exe", "UpDrvPop.exe",
            "FlashHelperService.exe", "FFNews.exe",
        ],
        srp_patterns: &[],
        cert_groups: &["DriverLife", "ZhongCheng"],
        is_pua_switch: false,
        is_wps_adblock: false,
    },
    BuiltinRogueRuleSpec {
        id: "rogue_webgame_popups",
        title: "贪玩 / 传奇页游桌面微端与开机迷你新闻弹窗 (MiniNews / 东方头条)",
        tier: "must_block",
        description: "封禁东方头条等迷你弹窗数字证书与页游桌面微端进程，根治办公电脑右下角低俗新闻弹窗与莫名页游图标。",
        detect_tokens: &["tanwangame"],
        exes: &[
            "TanwanGame.exe", "XYGameBox.exe", "37GameBox.exe", "9377Game.exe",
            "MiniNews.exe", "PopNews.exe", "TodayHot.exe", "PopupAD.exe", "DongfangToutiao.exe",
        ],
        srp_patterns: &["*tanwangame*.exe", "*mininews*.exe"],
        cert_groups: &["DongfangToutiao"],
        is_pua_switch: false,
        is_wps_adblock: false,
    },
];

// ============================================================================
// 5. SRP 通配路径策略 + IFEO 映像劫持 + Disallowed 证书批量提权执行器
// ============================================================================

pub fn srp_guid_for_pattern(pattern: &str) -> String {
    let h = sha256_bytes_hex(format!("oc_srp:{}", pattern.trim().to_ascii_lowercase()).as_bytes());
    format!("{{{}-{}-4{}-8{}-{}}}", &h[0..8], &h[8..12], &h[13..16], &h[17..20], &h[20..32])
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CustomBlockStore {
    items: Vec<CustomRogueBlockItem>,
}

fn custom_store_path() -> PathBuf {
    resolve_data_dir().0.join("rogue_custom_blocks.json")
}

fn load_custom_blocks() -> CustomBlockStore {
    fs::read_to_string(custom_store_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_custom_blocks(store: &CustomBlockStore) -> Result<(), String> {
    atomic_write_json(&custom_store_path(), store)
}

fn is_pua_protection_enabled() -> bool {
    #[cfg(target_os = "windows")]
    {
        if let SavedRegVal::Dword(v) = win_reg::query_value(HiveKind::Hklm, DEFENDER_POLICY_SUBKEY, "PUAProtection") {
            if v == 1 {
                return true;
            }
        }
        if let SavedRegVal::Dword(v) = win_reg::query_value(HiveKind::Hkcu, r"Software\Microsoft\Edge", "SmartScreenPuaEnabled") {
            if v == 1 {
                return true;
            }
        }
    }
    false
}

pub fn is_exe_ifeo_blocked_by_us(exe_name: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        let sub = format!(r"{IFEO_BASE_SUBKEY}\{exe_name}");
        let has_marker = matches!(win_reg::query_value(HiveKind::Hklm, &sub, SHIELD_MARKER_NAME), SavedRegVal::Sz(_));
        let has_dbg = matches!(win_reg::query_value(HiveKind::Hklm, &sub, "Debugger"), SavedRegVal::Sz(s) if !s.trim().is_empty());
        return has_marker && has_dbg;
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = exe_name;
        false
    }
}

pub fn is_srp_pattern_blocked_by_us(pattern: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        let guid = srp_guid_for_pattern(pattern);
        let sub = format!(r"{SRP_PATHS_SUBKEY}\{guid}");
        let has_desc = matches!(win_reg::query_value(HiveKind::Hklm, &sub, "Description"), SavedRegVal::Sz(s) if s.starts_with("OfficeCleanShield"));
        let has_item = matches!(win_reg::query_value(HiveKind::Hklm, &sub, "ItemData"), SavedRegVal::Sz(s) if !s.trim().is_empty());
        return has_desc && has_item;
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = pattern;
        false
    }
}

fn is_any_our_srp_active() -> bool {
    #[cfg(target_os = "windows")]
    {
        for sub_guid in win_reg::enum_subkeys(HiveKind::Hklm, SRP_PATHS_SUBKEY) {
            let sub = format!(r"{SRP_PATHS_SUBKEY}\{sub_guid}");
            if matches!(win_reg::query_value(HiveKind::Hklm, &sub, "Description"), SavedRegVal::Sz(s) if s.starts_with("OfficeCleanShield")) {
                return true;
            }
        }
    }
    false
}

fn is_rule_currently_active(spec: &BuiltinRogueRuleSpec, _feed: &RogueFeedData) -> bool {
    if spec.is_pua_switch {
        return is_pua_protection_enabled();
    }
    let ifeo_ok = !spec.exes.is_empty() && spec.exes.iter().all(|e| is_exe_ifeo_blocked_by_us(e));
    let srp_ok = spec.srp_patterns.iter().all(|p| is_srp_pattern_blocked_by_us(p));
    ifeo_ok && srp_ok
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RogueElevationPayload {
    #[serde(default)]
    exes_to_block: Vec<String>,
    #[serde(default)]
    exes_to_unblock: Vec<String>,
    #[serde(default)]
    srp_to_block: Vec<String>,
    #[serde(default)]
    srp_to_unblock: Vec<String>,
    #[serde(default)]
    certs_der_b64_to_block: Vec<String>,
    #[serde(default)]
    certs_sha1_to_unblock: Vec<String>,
    #[serde(default)]
    set_pua: Option<bool>,
    #[serde(default)]
    clear_all_our_srp: bool,
}

fn execute_rogue_elevation_direct(payload: &RogueElevationPayload) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        // 1. PUA 官方反捆绑引擎
        if let Some(enable_pua) = payload.set_pua {
            if enable_pua {
                let _ = win_reg::write_value(HiveKind::Hkcu, r"Software\Microsoft\Edge", "SmartScreenPuaEnabled", &SavedRegVal::Dword(1));
                let _ = win_reg::write_value(HiveKind::Hklm, DEFENDER_POLICY_SUBKEY, "PUAProtection", &SavedRegVal::Dword(1));
            } else {
                let _ = win_reg::write_value(HiveKind::Hkcu, r"Software\Microsoft\Edge", "SmartScreenPuaEnabled", &SavedRegVal::Missing);
                let _ = win_reg::write_value(HiveKind::Hklm, DEFENDER_POLICY_SUBKEY, "PUAProtection", &SavedRegVal::Missing);
            }
        }

        // 2. 全局 Disallowed 证书库写入 / 卸载（提权后自动同步至 HKLM 系统级证书库！）
        for b64 in &payload.certs_der_b64_to_block {
            if let Some(der) = decode_base64_clean(b64) {
                let _ = win_cert::block_cert_der_in_disallowed(&der);
            }
        }
        for sha1 in &payload.certs_sha1_to_unblock {
            win_cert::unblock_thumbprint_from_disallowed(sha1);
        }

        // 3. IFEO 映像劫持写入（强制过安全白名单锁，绝不触碰核心办公进程！）
        for exe in &payload.exes_to_block {
            let clean = exe.trim();
            if !is_safe_exe_to_block(clean) {
                continue;
            }
            let sub = format!(r"{IFEO_BASE_SUBKEY}\{clean}");
            win_reg::write_value(HiveKind::Hklm, &sub, "Debugger", &SavedRegVal::Sz(SILENT_NOOP_STUB.into()))?;
            win_reg::write_value(HiveKind::Hklm, &sub, SHIELD_MARKER_NAME, &SavedRegVal::Sz("1".into()))?;
        }

        for exe in &payload.exes_to_unblock {
            let clean = exe.trim();
            if clean.is_empty() || clean.contains(['\\', '/', '"', '&', '|']) {
                continue;
            }
            if is_exe_ifeo_blocked_by_us(clean) {
                let sub = format!(r"{IFEO_BASE_SUBKEY}\{clean}");
                let _ = win_reg::write_value(HiveKind::Hklm, &sub, "Debugger", &SavedRegVal::Missing);
                let _ = win_reg::write_value(HiveKind::Hklm, &sub, SHIELD_MARKER_NAME, &SavedRegVal::Missing);
                let _ = win_reg::delete_subkey(HiveKind::Hklm, &sub);
            }
        }

        // 4. Windows 原生 SRP (Safer\CodeIdentifiers) 安装前通配文件名阻断策略
        if !payload.srp_to_block.is_empty() {
            // 铁律：确保 DefaultLevel = 0x00040000 (FullyTrusted 默认全部放行！)，仅阻断明确列入 0\Paths 的流氓安装包！
            if matches!(win_reg::query_value(HiveKind::Hklm, SRP_BASE_SUBKEY, "DefaultLevel"), SavedRegVal::Missing) {
                win_reg::write_value(HiveKind::Hklm, SRP_BASE_SUBKEY, "DefaultLevel", &SavedRegVal::Dword(SAFER_LEVELID_FULLYTRUSTED))?;
                win_reg::write_value(HiveKind::Hklm, SRP_BASE_SUBKEY, "TransparentEnabled", &SavedRegVal::Dword(1))?;
                win_reg::write_value(HiveKind::Hklm, SRP_BASE_SUBKEY, "PolicyScope", &SavedRegVal::Dword(0))?;
                win_reg::write_value(HiveKind::Hklm, SRP_BASE_SUBKEY, "AuthenticodeEnabled", &SavedRegVal::Dword(0))?;
                let _ = win_reg::write_value(HiveKind::Hklm, SRP_BASE_SUBKEY, SRP_INIT_MARKER_NAME, &SavedRegVal::Sz("1".into()));
            } else if matches!(win_reg::query_value(HiveKind::Hklm, SRP_BASE_SUBKEY, SRP_INIT_MARKER_NAME), SavedRegVal::Sz(_)) {
                win_reg::write_value(HiveKind::Hklm, SRP_BASE_SUBKEY, "DefaultLevel", &SavedRegVal::Dword(SAFER_LEVELID_FULLYTRUSTED))?;
                win_reg::write_value(HiveKind::Hklm, SRP_BASE_SUBKEY, "TransparentEnabled", &SavedRegVal::Dword(1))?;
            }

            for pat in &payload.srp_to_block {
                let clean = pat.trim();
                if !is_safe_srp_pattern(clean) {
                    continue;
                }
                let guid = srp_guid_for_pattern(clean);
                let sub = format!(r"{SRP_PATHS_SUBKEY}\{guid}");
                win_reg::write_value(HiveKind::Hklm, &sub, "ItemData", &SavedRegVal::Sz(clean.into()))?;
                win_reg::write_value(HiveKind::Hklm, &sub, "SaferFlags", &SavedRegVal::Dword(0))?;
                win_reg::write_value(HiveKind::Hklm, &sub, "Description", &SavedRegVal::Sz(SHIELD_MARKER_NAME.into()))?;
                let _ = win_reg::write_value(HiveKind::Hklm, &sub, "LastModified", &SavedRegVal::Binary(vec![0u8; 8]));
            }
        }

        if payload.clear_all_our_srp {
            for sub_guid in win_reg::enum_subkeys(HiveKind::Hklm, SRP_PATHS_SUBKEY) {
                let sub = format!(r"{SRP_PATHS_SUBKEY}\{sub_guid}");
                if matches!(win_reg::query_value(HiveKind::Hklm, &sub, "Description"), SavedRegVal::Sz(s) if s.starts_with("OfficeCleanShield")) {
                    let _ = win_reg::write_value(HiveKind::Hklm, &sub, "ItemData", &SavedRegVal::Missing);
                    let _ = win_reg::write_value(HiveKind::Hklm, &sub, "SaferFlags", &SavedRegVal::Missing);
                    let _ = win_reg::write_value(HiveKind::Hklm, &sub, "Description", &SavedRegVal::Missing);
                    let _ = win_reg::write_value(HiveKind::Hklm, &sub, "LastModified", &SavedRegVal::Missing);
                    let _ = win_reg::delete_subkey(HiveKind::Hklm, &sub);
                }
            }
        } else {
            for pat in &payload.srp_to_unblock {
                let guid = srp_guid_for_pattern(pat.trim());
                let sub = format!(r"{SRP_PATHS_SUBKEY}\{guid}");
                if matches!(win_reg::query_value(HiveKind::Hklm, &sub, "Description"), SavedRegVal::Sz(s) if s.starts_with("OfficeCleanShield")) {
                    let _ = win_reg::write_value(HiveKind::Hklm, &sub, "ItemData", &SavedRegVal::Missing);
                    let _ = win_reg::write_value(HiveKind::Hklm, &sub, "SaferFlags", &SavedRegVal::Missing);
                    let _ = win_reg::write_value(HiveKind::Hklm, &sub, "Description", &SavedRegVal::Missing);
                    let _ = win_reg::write_value(HiveKind::Hklm, &sub, "LastModified", &SavedRegVal::Missing);
                    let _ = win_reg::delete_subkey(HiveKind::Hklm, &sub);
                }
            }
        }

        // 若 0\Paths 已无任何规则且根键由本软件初始化，彻底还原 Safer 根键，保持注册表零残留！
        if (!payload.srp_to_unblock.is_empty() || payload.clear_all_our_srp)
            && win_reg::enum_subkeys(HiveKind::Hklm, SRP_PATHS_SUBKEY).is_empty()
            && matches!(win_reg::query_value(HiveKind::Hklm, SRP_BASE_SUBKEY, SRP_INIT_MARKER_NAME), SavedRegVal::Sz(_))
        {
            let _ = win_reg::delete_subkey(HiveKind::Hklm, SRP_PATHS_SUBKEY);
            let _ = win_reg::delete_subkey(HiveKind::Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers\0");
            let _ = win_reg::write_value(HiveKind::Hklm, SRP_BASE_SUBKEY, "TransparentEnabled", &SavedRegVal::Missing);
            let _ = win_reg::write_value(HiveKind::Hklm, SRP_BASE_SUBKEY, "DefaultLevel", &SavedRegVal::Missing);
            let _ = win_reg::write_value(HiveKind::Hklm, SRP_BASE_SUBKEY, "PolicyScope", &SavedRegVal::Missing);
            let _ = win_reg::write_value(HiveKind::Hklm, SRP_BASE_SUBKEY, "AuthenticodeEnabled", &SavedRegVal::Missing);
            let _ = win_reg::write_value(HiveKind::Hklm, SRP_BASE_SUBKEY, SRP_INIT_MARKER_NAME, &SavedRegVal::Missing);
        }

        return Ok(());
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = payload;
        Err("仅支持 Windows 系统".into())
    }
}

pub fn run_headless_rogue_shield_apply(payload_path: &str) {
    if let Ok(raw) = fs::read_to_string(payload_path) {
        if let Ok(payload) = serde_json::from_str::<RogueElevationPayload>(&raw) {
            let _ = execute_rogue_elevation_direct(&payload);
        }
    }
}

fn dispatch_rogue_elevation_payload(payload: &RogueElevationPayload) -> Result<(), String> {
    let is_noop = payload.exes_to_block.is_empty()
        && payload.exes_to_unblock.is_empty()
        && payload.srp_to_block.is_empty()
        && payload.srp_to_unblock.is_empty()
        && payload.certs_der_b64_to_block.is_empty()
        && payload.certs_sha1_to_unblock.is_empty()
        && payload.set_pua.is_none()
        && !payload.clear_all_our_srp;
    if is_noop {
        return Ok(());
    }

    if is_process_elevated() {
        return execute_rogue_elevation_direct(payload);
    }

    let exe = clean_exe_path();
    if exe.is_empty() {
        return Err("无法定位当前程序路径执行提权写入".into());
    }
    let json_path = resolve_data_dir().0.join(format!(".rogue_batch_{}.json", std::process::id()));
    atomic_write_json(&json_path, payload)?;
    let params = format!("--apply-rogue-shield \"{}\"", json_path.display());
    let res = run_elevated_exe_sync(&exe, &params, 25_000);
    let _ = fs::remove_file(&json_path);
    res?;
    Ok(())
}

fn certs_for_groups(feed: &RogueFeedData, groups: &[&str]) -> Vec<FeedCertEntry> {
    if groups.is_empty() {
        return Vec::new();
    }
    feed.certs
        .iter()
        .filter(|c| groups.iter().any(|g| g.eq_ignore_ascii_case(&c.group)))
        .cloned()
        .collect()
}

pub fn get_rogue_shield_overview() -> RogueShieldOverview {
    let installed_tokens = collect_installed_and_active_app_tokens();
    let pua_enabled = is_pua_protection_enabled();
    let (feed, source_kind) = load_active_feed();
    let meta = load_feed_meta();

    let all_feed_tps: Vec<String> = feed.certs.iter().map(|c| c.thumbprint.clone()).collect();
    let cert_blocked_active = win_cert::count_disallowed_in_set(&all_feed_tps);
    let srp_active = is_any_our_srp_active();

    let mut rules = Vec::new();
    let mut must_block_total = 0usize;
    let mut must_block_active = 0usize;
    let mut wps_adblock_active = false;

    for spec in BUILTIN_ROGUE_SPECS {
        let blocked = is_rule_currently_active(spec, &feed);
        if spec.is_wps_adblock {
            wps_adblock_active = blocked;
        }
        let installed_locally = spec.detect_tokens.iter().any(|t| installed_tokens.contains(*t));
        if spec.tier == "must_block" {
            must_block_total += 1;
            if blocked {
                must_block_active += 1;
            }
        }

        let group_cert_cnt = certs_for_groups(&feed, spec.cert_groups).len();
        let targets_hint = if spec.is_pua_switch {
            "系统级 Defender PUAProtection + Edge SmartScreen 反捆绑策略".into()
        } else {
            let mut parts = Vec::new();
            if group_cert_cnt > 0 {
                parts.push(format!("厂商证书封禁 {group_cert_cnt} 张"));
            }
            if !spec.srp_patterns.is_empty() {
                parts.push(format!("安装前通配 ({})", spec.srp_patterns.join(", ")));
            }
            if !spec.exes.is_empty() {
                parts.push(format!("内核映像 ({})", spec.exes.join(", ")));
            }
            parts.join(" + ")
        };

        rules.push(RogueRuleItem {
            id: spec.id.into(),
            title: spec.title.into(),
            tier: spec.tier.into(),
            description: spec.description.into(),
            targets_hint,
            blocked,
            installed_locally,
        });
    }

    let now = chrono::Utc::now().timestamp();
    let next_due_ts = if meta.last_sync_ts > 0 {
        meta.last_sync_ts + FEED_SYNC_INTERVAL_SECS
    } else {
        0
    };
    let is_due = meta.last_sync_ts <= 0 || (now - meta.last_sync_ts) >= FEED_SYNC_INTERVAL_SECS;

    let feed_status = RogueFeedStatus {
        feed_version: feed.feed_version.clone(),
        updated_at: if feed.updated_at.is_empty() { "内置快照".into() } else { feed.updated_at.clone() },
        sync_interval_days: feed.sync_interval_days.max(1),
        last_sync_ts: meta.last_sync_ts,
        next_due_ts,
        is_due,
        source_kind: source_kind.into(),
        cert_total: feed.certs.len(),
        cert_blocked_active,
        srp_active,
        last_sync_msg: if meta.last_sync_msg.is_empty() {
            format!("当前加载安全清洗规则包 v{}（每 3 天自动同步上游开源信源）", feed.feed_version)
        } else {
            meta.last_sync_msg
        },
    };

    RogueShieldOverview {
        is_elevated: is_process_elevated(),
        pua_enabled,
        wps_adblock_active,
        must_block_total,
        must_block_active,
        feed: feed_status,
        rules,
        custom_blocks: load_custom_blocks().items,
    }
}

pub fn set_rogue_rule_state(rule_id: &str, block: bool) -> Result<RogueShieldOverview, String> {
    let spec = BUILTIN_ROGUE_SPECS
        .iter()
        .find(|s| s.id == rule_id)
        .ok_or_else(|| "未找到对应的流氓软件拦截规则".to_string())?;

    let (feed, _) = load_active_feed();
    let mut meta = load_feed_meta();

    if spec.is_wps_adblock {
        apply_wps_user_level_adblock(block);
    }

    if spec.is_pua_switch {
        let payload = RogueElevationPayload {
            set_pua: Some(block),
            ..Default::default()
        };
        dispatch_rogue_elevation_payload(&payload)?;
        return Ok(get_rogue_shield_overview());
    }

    let matched_certs = certs_for_groups(&feed, spec.cert_groups);
    let mut certs_b64_block = Vec::new();
    let mut certs_sha1_unblock = Vec::new();

    if block {
        for c in &matched_certs {
            if let Some(der) = decode_base64_clean(&c.der_base64) {
                let _ = win_cert::block_cert_der_in_disallowed(&der);
                if !meta.applied_cert_thumbprints.iter().any(|x| x.eq_ignore_ascii_case(&c.thumbprint)) {
                    meta.applied_cert_thumbprints.push(c.thumbprint.clone());
                }
                certs_b64_block.push(c.der_base64.clone());
            }
        }
    } else {
        for c in &matched_certs {
            win_cert::unblock_thumbprint_from_disallowed(&c.thumbprint);
            meta.applied_cert_thumbprints.retain(|x| !x.eq_ignore_ascii_case(&c.thumbprint));
            certs_sha1_unblock.push(c.thumbprint.clone());
        }
    }
    save_feed_meta(&meta);

    let exes: Vec<String> = spec.exes.iter().map(|s| (*s).to_string()).collect();
    let srps: Vec<String> = spec.srp_patterns.iter().map(|s| (*s).to_string()).collect();

    let payload = if block {
        RogueElevationPayload {
            exes_to_block: exes,
            srp_to_block: srps,
            certs_der_b64_to_block: certs_b64_block,
            ..Default::default()
        }
    } else {
        RogueElevationPayload {
            exes_to_unblock: exes,
            srp_to_unblock: srps,
            certs_sha1_to_unblock: certs_sha1_unblock,
            ..Default::default()
        }
    };
    dispatch_rogue_elevation_payload(&payload)?;
    Ok(get_rogue_shield_overview())
}

pub fn apply_recommended_rogue_shield() -> Result<RogueShieldOverview, String> {
    let (feed, _) = load_active_feed();
    let mut meta = load_feed_meta();

    // 1. 启用 WPS 官方免打扰配置（当前用户级无损生效）
    apply_wps_user_level_adblock(true);

    // 2. 批量拉黑信源内全部经过粤建二院白名单安全清洗的流氓厂商数字签名证书（HKCU 即刻生效 + 随提权写入 HKLM）
    let mut certs_b64 = Vec::with_capacity(feed.certs.len());
    for c in &feed.certs {
        if let Some(der) = decode_base64_clean(&c.der_base64) {
            let _ = win_cert::block_cert_der_in_disallowed(&der);
            if !meta.applied_cert_thumbprints.iter().any(|x| x.eq_ignore_ascii_case(&c.thumbprint)) {
                meta.applied_cert_thumbprints.push(c.thumbprint.clone());
            }
            certs_b64.push(c.der_base64.clone());
        }
    }
    save_feed_meta(&meta);

    // 3. 汇总内置必拦清单 + 云端信源扩展的 SRP 通配规则与 IFEO 映像名单，一次提权毫秒级全量写入！
    let mut exes_to_block: Vec<String> = Vec::new();
    let mut srp_to_block: Vec<String> = Vec::new();

    for spec in BUILTIN_ROGUE_SPECS {
        if spec.tier == "must_block" && !spec.is_pua_switch {
            exes_to_block.extend(spec.exes.iter().map(|s| (*s).to_string()));
            srp_to_block.extend(spec.srp_patterns.iter().map(|s| (*s).to_string()));
        }
    }
    for e in &feed.extra_ifeo_exes {
        if is_safe_exe_to_block(e) && !exes_to_block.iter().any(|x| x.eq_ignore_ascii_case(e)) {
            exes_to_block.push(e.clone());
        }
    }
    for p in &feed.extra_srp_patterns {
        if is_safe_srp_pattern(p) && !srp_to_block.iter().any(|x| x.eq_ignore_ascii_case(p)) {
            srp_to_block.push(p.clone());
        }
    }

    let payload = RogueElevationPayload {
        exes_to_block,
        srp_to_block,
        certs_der_b64_to_block: certs_b64,
        set_pua: Some(true),
        ..Default::default()
    };
    dispatch_rogue_elevation_payload(&payload)?;
    Ok(get_rogue_shield_overview())
}

pub fn restore_all_rogue_shield() -> Result<RogueShieldOverview, String> {
    let (feed, _) = load_active_feed();
    let mut meta = load_feed_meta();

    // 1. 还原 WPS 免打扰配置
    apply_wps_user_level_adblock(false);

    // 2. 汇集所有由本软件写入的证书指纹（内置规则库 + 历史同步记录 + 自定义拉黑记录），从 HKCU 与 HKLM 完整移除
    let mut sha1_to_remove: Vec<String> = feed.certs.iter().map(|c| c.thumbprint.clone()).collect();
    for tp in meta.applied_cert_thumbprints.drain(..) {
        if !sha1_to_remove.iter().any(|x| x.eq_ignore_ascii_case(&tp)) {
            sha1_to_remove.push(tp);
        }
    }

    let mut exes_to_unblock: Vec<String> = feed.extra_ifeo_exes.clone();
    for spec in BUILTIN_ROGUE_SPECS {
        if !spec.is_pua_switch {
            exes_to_unblock.extend(spec.exes.iter().map(|s| (*s).to_string()));
        }
    }

    let store = load_custom_blocks();
    for item in &store.items {
        if !item.exe_name.is_empty() {
            exes_to_unblock.push(item.exe_name.clone());
        }
        if !item.cert_thumbprint.is_empty() && !sha1_to_remove.iter().any(|x| x.eq_ignore_ascii_case(&item.cert_thumbprint)) {
            sha1_to_remove.push(item.cert_thumbprint.clone());
        }
    }

    for tp in &sha1_to_remove {
        win_cert::unblock_thumbprint_from_disallowed(tp);
    }
    save_feed_meta(&meta);

    let payload = RogueElevationPayload {
        exes_to_unblock,
        certs_sha1_to_unblock: sha1_to_remove,
        set_pua: Some(false),
        clear_all_our_srp: true,
        ..Default::default()
    };
    let _ = dispatch_rogue_elevation_payload(&payload);
    let _ = save_custom_blocks(&CustomBlockStore::default());
    Ok(get_rogue_shield_overview())
}

// ============================================================================
// 6. 办公核心软件防误封白名单安全锁 + 陌生 .exe 安装包双击前流氓捆绑静态预判器
// ============================================================================

/// 绝对禁止被 IFEO / SRP / 自定义黑名单阻断的核心系统与粤建二院日常办公/设计/360浏览器进程
const PROTECTED_CORE_EXES: &[&str] = &[
    "explorer.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "svchost.exe", "taskmgr.exe",
    "regedit.exe", "rundll32.exe", "msiexec.exe", "conhost.exe", "dwm.exe", "lsass.exe",
    "csrss.exe", "winlogon.exe", "services.exe", "notepad.exe", "officeclean.exe",
    // 设计院 CAD / BIM 核心主程序
    "acad.exe", "zwcad.exe", "gcad.exe", "revit.exe", "sketchup.exe", "rhino.exe",
    // WPS Office 核心主程序与云同步登录服务（注意：wpsnotify.exe / kpromotesvr.exe 独立广告进程不在此列！）
    "wps.exe", "et.exe", "wpp.exe", "wpspdf.exe", "wpscloudsvr.exe", "ksolaunch.exe", "wpscenter.exe",
    // Microsoft Office
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
    // 微信 / 企业微信 / QQ / 腾讯会议 / 钉钉 / 飞书 / 百度网盘
    "wechat.exe", "weixin.exe", "wxwork.exe", "qq.exe", "wemeetapp.exe",
    "dingtalk.exe", "feishu.exe", "baidunetdisk.exe",
    // 浏览器（含专门放行的 360安全浏览器 / 360极速浏览器！）与正规压缩工具
    "360se.exe", "360se6.exe", "360chrome.exe", "360chromex.exe",
    "chrome.exe", "msedge.exe", "firefox.exe",
    "7z.exe", "7zfm.exe", "winrar.exe", "bandizip.exe",
];

/// 严禁打入 Windows Disallowed 证书黑名单库的正常办公/共享厂商证书主体关键词
/// （注：珠海金山办公 WPS 与北京金山安全毒霸严格区分；北京奇虎 360浏览器共享证书与腾讯微信共享证书严禁入证书黑名单！）
const PROTECTED_CERT_SUBJECT_KEYWORDS: &[&str] = &[
    "microsoft", "windows", "autodesk", "adobe",
    "zhuhai kingsoft office", "kingsoft office software", "金山办公",
    "beijing qihu technology", "qihoo 360 software",
    "tencent", "shenzhen tencent", "腾讯",
    "baidu", "duyou", "百度",
    "alibaba", "阿里巴巴", "dingtalk", "bytedance", "beijing feishu", "feishu",
    "zwsoft", "guangzhou zwsoft", "中望", "gstarsoft", "浩辰",
    "sogou", "搜狗", "netease", "网易", "thunder networking", "深圳市迅雷",
    "google", "mozilla", "apple", "nvidia", "intel", "advanced micro devices",
    "igor pavlov", "win.rar gmbh", "bandisoft", "voidtools",
    "jetbrains", "github", "python software foundation", "nodejs",
];

const KNOWN_ROGUE_PUBLISHERS_AND_MARKERS: &[(&str, &str)] = &[
    ("360safesetup", "命中院内默认禁止清单：『360安全卫士』安装包（不影响 360 浏览器）"),
    ("360softmgr", "命中院内默认禁止清单：『360软件管家』安装包"),
    ("360zip", "命中院内默认禁止清单：『360压缩』安装包（请改用 7-Zip / WinRAR 解压图纸）"),
    ("ludashi", "命中院内默认禁止清单：『鲁大师 (ComputerZ)』推广安装包"),
    ("computerz", "命中院内默认禁止清单：『鲁大师 (ComputerZ)』主程序特征"),
    ("chengdu qilu", "命中院内默认禁止清单：『鲁大师（成都奇鲁科技）』厂商签名"),
    ("成都奇鲁", "命中院内默认禁止清单：『鲁大师（成都奇鲁科技）』厂商签名"),
    ("kingsoft security", "命中院内默认禁止清单：『金山毒霸（北京金山安全）』厂商签名（不影响 WPS Office）"),
    ("duba_setup", "命中院内默认禁止清单：『金山毒霸』安装引导器"),
    ("kxesetup", "命中院内默认禁止清单：『金山毒霸』静默安装引导器"),
    ("qqpcmgr", "命中院内默认禁止清单：『腾讯电脑管家』推广安装包（不影响微信/企业微信）"),
    ("2345", "检出『2345全家桶』推广特征或厂商标识"),
    ("二三四五", "检出『上海二三四五』全家桶推广厂商特征"),
    ("kuaizip", "检出『快压 (KuaiZip)』静默捆绑家族特征"),
    ("快压", "检出『快压』流氓压缩包特征"),
    ("广乐网络", "检出『快压（上海广乐网络）』数字签名特征"),
    ("haoziphomepage", "检出好压主页劫持推广模块特征"),
    ("birdwallpaper", "检出『小鸟壁纸』捆绑锁桌面组件特征"),
    ("小鸟壁纸", "检出『小鸟壁纸』捆绑组件特征"),
    ("budingzip", "检出『布丁压缩』推广包特征"),
    ("shandianzip", "检出『闪电压缩』推广包特征"),
    ("mahuazip", "检出『麻花压缩』推广包特征"),
    ("tanwan", "检出『贪玩页游』捆绑桌面微端特征"),
    ("mininews", "检出开机右下角迷你弹窗广告 (MiniNews) 模块特征"),
    ("p2pdownloader", "检出网页伪装 P2P 捆绑高速下载器母体特征"),
    ("gaosudownload", "检出网页伪装『高速下载器』捆绑壳特征"),
    ("softdownloader", "检出网页下载站捆绑下载器外壳特征"),
    ("riyue tongxing", "检出『日月同行 (@系列) 高速下载器联盟』数字签名"),
    ("xingchen network", "检出『星辰网络 (@系列) 高速下载器联盟』数字签名"),
    ("fengqi technology", "检出『风起科技 (@系列) 高速下载器联盟』数字签名"),
];

pub fn is_protected_cert_subject(subject: &str) -> bool {
    let low = subject.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    PROTECTED_CERT_SUBJECT_KEYWORDS.iter().any(|&kw| low.contains(kw))
}

pub fn is_safe_exe_to_block(exe_name: &str) -> bool {
    let clean = exe_name.trim();
    if clean.is_empty()
        || !clean.to_ascii_lowercase().ends_with(".exe")
        || clean.contains(['\\', '/', '"', '&', '|', '*', '?'])
    {
        return false;
    }
    let low = clean.to_ascii_lowercase();
    !PROTECTED_CORE_EXES.iter().any(|&p| p == low)
}

pub fn is_safe_srp_pattern(pattern: &str) -> bool {
    let clean = pattern.trim().to_ascii_lowercase();
    // 严格要求 SRP 规则必须带具体品牌特征前缀（去星号后 >= 5 字符）且以 .exe 结尾、不含路径分隔符，彻底杜绝通配过宽误杀！
    if !clean.ends_with(".exe") || clean.contains(['\\', '/', ':', '"']) {
        return false;
    }
    let stem_alpha: String = clean
        .trim_end_matches(".exe")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if stem_alpha.len() < 5 {
        return false;
    }
    // 确保该通配模式绝不会命中任何受保护的核心办公程序（包括 360se6.exe / 360chrome.exe / wps.exe / wechat.exe 等！）
    !PROTECTED_CORE_EXES.iter().any(|&core| wildcard_match_ascii(&clean, core))
}

pub fn wildcard_match_ascii(pattern_low: &str, text_low: &str) -> bool {
    let p = pattern_low.as_bytes();
    let t = text_low.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi].to_ascii_lowercase() == t[ti].to_ascii_lowercase()) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn is_explicit_blocked_product_filename(fname_low: &str) -> bool {
    const EXPLICIT_BLOCK_TOKENS: &[&str] = &[
        "360safesetup", "360safe_setup", "inst360safe", "360softmgr", "360zip",
        "ludashi", "computerz", "duba", "kxesetup", "qqpcmgr", "pcmgr_setup",
        "2345", "kuaizip", "budingzip", "shandianzip", "mahuazip", "birdwallpaper",
    ];
    EXPLICIT_BLOCK_TOKENS.iter().any(|&tok| fname_low.contains(tok))
}

fn is_protected_core_target(exe_name: &str, publisher: &str) -> bool {
    let el = exe_name.trim().to_ascii_lowercase();
    if PROTECTED_CORE_EXES.iter().any(|&x| x == el) {
        return true;
    }
    // 如果文件名本身明确属于院内点名封禁的推广安装包（如 QQPCMgrSetup.exe / 360zip_setup.exe），允许对其文件名执行进程级拉黑（但绝不封共享证书！）
    if is_explicit_blocked_product_filename(&el) {
        return false;
    }
    is_protected_cert_subject(publisher)
}

fn extract_printable_strings_lower(raw: &[u8]) -> String {
    let mut combined = String::with_capacity((raw.len() / 8).min(512 * 1024));
    let mut run_start = None;
    for (i, &b) in raw.iter().enumerate() {
        if (0x20..=0x7E).contains(&b) {
            if run_start.is_none() {
                run_start = Some(i);
            }
        } else if let Some(st) = run_start.take() {
            if i - st >= 5 && combined.len() < 1_500_000 {
                for &ch in &raw[st..i] {
                    combined.push((ch as char).to_ascii_lowercase());
                }
                combined.push('\n');
            }
        }
    }
    let mut u16_run: Vec<u16> = Vec::new();
    for chunk in raw.chunks_exact(2) {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if (0x0020..=0x007E).contains(&u) || (0x4E00..=0x9FFF).contains(&u) {
            u16_run.push(u);
        } else {
            if u16_run.len() >= 4 && combined.len() < 2_200_000 {
                combined.push_str(&String::from_utf16_lossy(&u16_run).to_lowercase());
                combined.push('\n');
            }
            u16_run.clear();
        }
    }
    combined
}

fn count_embedded_pe_stubs(raw: &[u8]) -> usize {
    const DOS_STUB: &[u8] = b"This program cannot be run in DOS mode";
    if raw.len() < DOS_STUB.len() {
        return 0;
    }
    raw.windows(DOS_STUB.len()).filter(|&w| w == DOS_STUB).count()
}

pub fn inspect_installer_file(file_path: &str) -> Result<InstallerInspectReport, String> {
    let trimmed = file_path.trim().trim_matches('"');
    let p = PathBuf::from(trimmed);
    if !p.is_file() {
        return Err("所选安装包文件不存在".into());
    }
    let meta = fs::metadata(&p).map_err(|e| format!("读取文件属性失败: {e}"))?;
    let size_bytes = meta.len();
    if size_bytes < 64 {
        return Err("文件体积过小，不是有效的 Windows 可执行安装包".into());
    }

    let file_name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let fname_low = file_name.to_ascii_lowercase();

    let mut f = fs::File::open(&p).map_err(|e| format!("无法打开文件: {e}"))?;
    let head_cap = (size_bytes as usize).min(16 * 1024 * 1024);
    let mut sample = vec![0u8; head_cap];
    let _ = f.read_exact(&mut sample);
    if size_bytes > 24 * 1024 * 1024 {
        use std::io::{Seek, SeekFrom};
        let mut tail = vec![0u8; 8 * 1024 * 1024];
        if f.seek(SeekFrom::End(-(8 * 1024 * 1024))).is_ok() && f.read_exact(&mut tail).is_ok() {
            sample.extend_from_slice(&tail);
        }
    }
    drop(f);

    if sample.len() < 2 || &sample[..2] != b"MZ" {
        return Err("该文件不是 Windows 可执行程序 (.exe / PE 格式)".into());
    }

    let (feed, _) = load_active_feed();
    let sha256 = sha256_file_hex(&p).unwrap_or_default();
    let auth = win_cert::extract_leaf_authenticode(&p);

    let srp_hit = BUILTIN_ROGUE_SPECS
        .iter()
        .flat_map(|s| s.srp_patterns.iter().copied())
        .chain(feed.extra_srp_patterns.iter().map(String::as_str))
        .any(|pat| wildcard_match_ascii(&pat.to_ascii_lowercase(), &fname_low) && is_srp_pattern_blocked_by_us(pat));

    let feed_cert_hit = !auth.thumbprint_hex.is_empty()
        && feed.certs.iter().any(|c| c.thumbprint.eq_ignore_ascii_case(&auth.thumbprint_hex));

    let cert_already_blocked = (!auth.thumbprint_hex.is_empty() && win_cert::is_thumbprint_disallowed(&auth.thumbprint_hex))
        || is_exe_ifeo_blocked_by_us(&file_name)
        || srp_hit;

    let strings_low = extract_printable_strings_lower(&sample);
    let pe_stub_count = count_embedded_pe_stubs(&sample);

    let mut danger_score = 0i32;
    let mut caution_score = 0i32;
    let mut findings = Vec::new();

    if cert_already_blocked {
        danger_score += 100;
        findings.push("🚫 该安装包已命中本机内核拦截防线（证书 Disallowed / SRP 通配 / IFEO），在本机已被系统禁止安装！".into());
    } else if feed_cert_hit {
        danger_score += 85;
        findings.push("🔴 该安装包的数字签名证书命中开源流氓特征库（建议开启下方一键全量免疫直接阻断）！".into());
    }

    if fname_low.contains("高速下载")
        || fname_low.contains("极速下载")
        || (fname_low.contains('@') && size_bytes < 5 * 1024 * 1024)
        || (fname_low.contains("downloader") && size_bytes < 4 * 1024 * 1024)
    {
        danger_score += 70;
        findings.push("🔴 文件名与体积高度符合国内下载站伪装『高速下载器』（本体并非真软件，双击后会后台静默拉取多款流氓全家桶）！".into());
    }

    let pub_low = auth.publisher.to_lowercase();
    let mut hit_reasons = HashSet::new();
    for &(kw, msg) in KNOWN_ROGUE_PUBLISHERS_AND_MARKERS {
        let kw_low = kw.to_lowercase();
        if pub_low.contains(&kw_low) || fname_low.contains(&kw_low) || strings_low.contains(&kw_low) {
            if hit_reasons.insert(msg.to_string()) {
                danger_score += 65;
                findings.push(format!("🔴 {msg}"));
            }
        }
    }
    for dk in &feed.extra_danger_keywords {
        let kw_low = dk.keyword.to_lowercase();
        if !kw_low.is_empty() && (pub_low.contains(&kw_low) || fname_low.contains(&kw_low) || strings_low.contains(&kw_low)) {
            if hit_reasons.insert(dk.reason.clone()) {
                danger_score += 65;
                findings.push(format!("🔴 {}", dk.reason));
            }
        }
    }

    let is_trusted_vendor = is_protected_cert_subject(&auth.publisher) && danger_score == 0;
    if auth.has_signature {
        if is_trusted_vendor {
            findings.push(format!("🟢 已通过知名正规厂商数字签名校验（发行商：{}）", auth.publisher));
        } else {
            findings.push(format!("ℹ️ 检出开发商数字签名：{}（颁发机构：{}）", auth.publisher, auth.issuer));
        }
    } else {
        caution_score += 35;
        findings.push("🟡 该安装包没有任何数字签名（正规官方发行软件通常均带厂商代码签名，无签名安装包存在被第三方二次打包篡改的可能）".into());
    }

    if pe_stub_count >= 3 && !is_trusted_vendor {
        caution_score += 40;
        findings.push(format!(
            "🟡 安装包内部嵌套了 {pe_stub_count} 个独立可执行程序头（常见于打包了附加推广组件的复合安装器）"
        ));
    }

    let has_bundle_keywords = strings_low.contains("recommend_soft")
        || strings_low.contains("bundle_install")
        || strings_low.contains("silentinstall")
        || strings_low.contains("channel_id=")
        || strings_low.contains("捆绑")
        || strings_low.contains("静默安装");
    if has_bundle_keywords && !is_trusted_vendor {
        danger_score += 50;
        findings.push("🔴 二进制内部检出『渠道推广 / 静默捆绑安装 (bundle / silent)』控制指令特征！".into());
    } else if !is_trusted_vendor && (strings_low.contains("/verysilent") || strings_low.contains("/s /d=")) {
        caution_score += 25;
        findings.push("🟡 内部包含静默无人值守安装参数 (/S 或 /VERYSILENT)，安装时请仔细留意每一步勾选框".into());
    }

    let (risk_level, verdict_title, summary_advice) = if danger_score >= 50 {
        (
            "danger",
            "🔴 高危流氓 / 院内禁装预警：强烈建议不要运行！",
            "该文件命中粤建二院默认禁装软件清单或伪装『高速下载器』特征！建议直接移入回收站，或点击下方按钮一键开启内核永久阻断。",
        )
    } else if caution_score >= 30 {
        (
            "caution",
            "🟡 中度风险提醒：未签名或含复合打包特征，请谨慎安装",
            "若该工具确实是您工作所需的冷门小软件，安装时请务必选择『自定义安装』而非『一键极速安装』，并仔细取消所有默认勾选的附加推广项。",
        )
    } else {
        (
            "safe",
            "🟢 静态预检安全：未检出已知流氓全家桶与禁装推广包特征",
            "该安装包签名信息与二进制结构正常，未发现流氓捆绑母体特征，可放心正常安装。",
        )
    };

    let can_custom_block = !is_protected_core_target(&file_name, &auth.publisher) && !cert_already_blocked;

    Ok(InstallerInspectReport {
        file_path: p.to_string_lossy().into_owned(),
        file_name,
        size_bytes,
        sha256,
        has_signature: auth.has_signature,
        publisher: if auth.has_signature { auth.publisher } else { "未签名（未知来源）".into() },
        issuer: auth.issuer,
        cert_thumbprint: auth.thumbprint_hex,
        cert_already_blocked,
        risk_level: risk_level.into(),
        verdict_title: verdict_title.into(),
        summary_advice: summary_advice.into(),
        findings,
        can_custom_block,
    })
}


pub fn block_custom_rogue_executable(file_path: &str) -> Result<RogueShieldOverview, String> {
    let trimmed = file_path.trim().trim_matches('"');
    let p = PathBuf::from(trimmed);
    if !p.is_file() {
        return Err("所选程序文件不存在".into());
    }
    let exe_name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !exe_name.to_ascii_lowercase().ends_with(".exe") {
        return Err("请选择 .exe 可执行程序文件进行拦截拉黑".into());
    }

    let auth = win_cert::extract_leaf_authenticode(&p);
    if is_protected_core_target(&exe_name, &auth.publisher) {
        return Err(format!(
            "安全保护拦截：「{}」属于 Windows 系统核心或正规办公/设计院必备软件（含 360浏览器 / WPS / 微信 / CAD），禁止将其加入黑名单！",
            exe_name
        ));
    }

    // 关键保护逻辑：若用户选入的是 QQ电脑管家 或 360卫士/360压缩安装包，它们共用腾讯/北京奇虎总证书；
    // 此时仅拦截该进程文件名，绝不将腾讯或北京奇虎共享证书打入 Disallowed，从而 100% 保护微信与 360浏览器！
    let mut blocked_thumbprint = String::new();
    let mut certs_b64 = Vec::new();
    if auth.has_signature
        && !auth.cert_der.is_empty()
        && !auth.thumbprint_hex.is_empty()
        && !is_protected_cert_subject(&auth.publisher)
    {
        if win_cert::block_cert_der_in_disallowed(&auth.cert_der) {
            blocked_thumbprint = auth.thumbprint_hex.clone();
            // 用简易标准 Base64 编码供提权同步至 HKLM\Disallowed
            certs_b64.push(encode_base64(&auth.cert_der));
        }
    }

    let payload = RogueElevationPayload {
        exes_to_block: vec![exe_name.clone()],
        certs_der_b64_to_block: certs_b64,
        ..Default::default()
    };
    dispatch_rogue_elevation_payload(&payload)?;

    let mut store = load_custom_blocks();
    let id = format!("{}:{}", exe_name.to_ascii_lowercase(), blocked_thumbprint);
    store.items.retain(|x| x.id != id && !x.exe_name.eq_ignore_ascii_case(&exe_name));
    store.items.insert(
        0,
        CustomRogueBlockItem {
            id,
            exe_name,
            publisher: if auth.has_signature {
                if blocked_thumbprint.is_empty() {
                    format!("{}（共享证书已智能保护，仅按程序名内核阻断）", auth.publisher)
                } else {
                    auth.publisher
                }
            } else {
                "无签名程序（按进程名内核阻断）".into()
            },
            cert_thumbprint: blocked_thumbprint,
            added_at: Local::now().format("%Y-%m-%d %H:%M").to_string(),
        },
    );
    save_custom_blocks(&store)?;

    Ok(get_rogue_shield_overview())
}

fn encode_base64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((data.len() + 2) / 3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

pub fn remove_custom_rogue_block(id: &str) -> Result<RogueShieldOverview, String> {
    let mut store = load_custom_blocks();
    if let Some(pos) = store.items.iter().position(|x| x.id == id) {
        let removed = store.items.remove(pos);
        let mut sha1s = Vec::new();
        if !removed.cert_thumbprint.is_empty() {
            win_cert::unblock_thumbprint_from_disallowed(&removed.cert_thumbprint);
            sha1s.push(removed.cert_thumbprint.clone());
        }
        let exes = if removed.exe_name.is_empty() { Vec::new() } else { vec![removed.exe_name.clone()] };
        let payload = RogueElevationPayload {
            exes_to_unblock: exes,
            certs_sha1_to_unblock: sha1s,
            ..Default::default()
        };
        let _ = dispatch_rogue_elevation_payload(&payload);
        save_custom_blocks(&store)?;
    }
    Ok(get_rogue_shield_overview())
}

pub fn trash_dangerous_installer(file_path: &str) -> Result<SimpleCleanResult, String> {
    let trimmed = file_path.trim().trim_matches('"');
    let p = PathBuf::from(trimmed);
    if !p.is_file() {
        return Err("安装包文件已不存在".into());
    }
    let fname = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if is_protected_core_target(&fname, "") {
        return Err("禁止删除系统核心或受保护办公主程序".into());
    }
    let sz = fs::metadata(&p).map_or(0, |m| m.len());
    trash::delete(&p).map_err(|e| format!("移入回收站失败: {e}"))?;
    Ok(SimpleCleanResult {
        freed_bytes: sz,
        deleted_count: 1,
        skipped_count: 0,
        message: format!("已将高危安装包「{fname}」安全移入 Windows 回收站！"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_feed_sha256_der_whitelist_wps_adblock_and_precheck() {
        // 1) 校验编译内置的 Malware-Patch 清洗信源包 SHA-256 完整性、75 张 DER ASN.1 结构与白名单零漏网！
        let feed = verify_and_parse_feed(BUILTIN_FEED_JSON).expect("内置流氓特征规则包必须 100% 通过 SHA-256 与白名单核验");
        assert!(feed.certs.len() >= 60, "清洗后流氓证书数量应 >= 60 张，实测 {}", feed.certs.len());
        for c in &feed.certs {
            let der = decode_base64_clean(&c.der_base64).expect("证书 Base64 必须有效");
            assert_eq!(der[0], 0x30, "DER 首字节必须为 ASN.1 SEQUENCE (0x30)");
            let roundtrip = decode_base64_clean(&encode_base64(&der)).unwrap();
            assert_eq!(der, roundtrip);
            assert!(!is_protected_cert_subject(&c.subject), "办公受保护证书绝不能出现在黑名单信源中: {}", c.subject);
        }

        // 2) 核心办公软件 + 360浏览器防误封白名单锁测试（同时确保毒霸/鲁大师/360卫士/360压缩/电脑管家不被误放行！）
        assert!(is_protected_core_target("acad.exe", ""));
        assert!(is_protected_core_target("wps.exe", ""));
        assert!(is_protected_core_target("wpscloudsvr.exe", ""));
        assert!(is_protected_core_target("360chrome.exe", "Beijing Qihu Technology Co., Ltd."));
        assert!(is_protected_core_target("360se6.exe", "Beijing Qihu Technology Co., Ltd."));
        assert!(is_protected_core_target("WeChatSetup.exe", "Tencent Technology (Shenzhen) Company Limited"));
        assert!(is_protected_core_target("WPS_Setup.exe", "Zhuhai Kingsoft Office Software Co., Ltd."));

        // 院内明确要求禁止安装的五大推广包与 WPS 独立弹窗子进程必须允许被拦截！
        assert!(!is_protected_core_target("360zip_setup_4.0.1520.exe", "Beijing Qihu Technology Co., Ltd."));
        assert!(!is_protected_core_target("360SafeSetup.exe", "Beijing Qihu Technology Co., Ltd."));
        assert!(!is_protected_core_target("QQPCMgr_Setup.exe", "Tencent Technology (Shenzhen) Company Limited"));
        assert!(!is_protected_core_target("duba_setup_2026.exe", "Beijing Kingsoft Security software Co.,Ltd"));
        assert!(!is_protected_core_target("ludashi_v6.1024.exe", "成都奇鲁科技有限公司"));
        assert!(is_safe_exe_to_block("wpsnotify.exe"));
        assert!(is_safe_exe_to_block("kpromotesvr.exe"));
        assert!(!is_safe_exe_to_block("wps.exe"));
        assert!(!is_safe_exe_to_block("360chrome.exe"));

        // 3) 所有内置 SRP 通配模式安全边界核验：必须命中目标带版本号安装包，且 100% 不命中 360浏览器 / WPS / 微信 / CAD
        for spec in BUILTIN_ROGUE_SPECS {
            for &pat in spec.srp_patterns {
                assert!(is_safe_srp_pattern(pat), "SRP 通配规则未通过安全边界校验: {pat}");
            }
        }
        assert!(wildcard_match_ascii("*360zip*.exe", "360zip_setup_4.0.0.1520.exe"));
        assert!(!wildcard_match_ascii("*360safesetup*.exe", "360chrome_13.5.exe"));
        assert!(!wildcard_match_ascii("*360zip*.exe", "360se6.exe"));

        // 4) WPS 官方 cfg.ini 无损去广告改写与最近文档无损保留测试
        let sample_ini = "[RecentFiles]\r\nFile1=D:\\粤建二院施工图\\总平面图.xls\r\n[Other]\r\nWPSHot=true\r\nCustomZoom=125\r\n";
        let purified = update_wps_cfg_ini_content(sample_ini, true);
        assert!(purified.contains("File1=D:\\粤建二院施工图\\总平面图.xls"));
        assert!(purified.contains("CustomZoom=125"));
        assert!(purified.contains("WPSHot=false"));
        assert!(purified.contains("EnableAd=false"));
        assert!(purified.contains("DisableNotify=true"));

        // 5) 双击前静态预检器：验证 360压缩 / 鲁大师 / 金山毒霸 / 腾讯管家 / 伪装高速下载器 100% 在运行前标红预警！
        let dir = std::env::temp_dir().join(format!("oc_rogue_sim_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        for bad_name in [
            "CAD图纸转换器_高速下载@8891.exe",
            "360zip_setup_4.0.0.1520.exe",
            "ludashi_setup_v6.1024.exe",
            "duba_setup_ch99.exe",
            "QQPCMgr_Setup_16.exe",
        ] {
            let p = dir.join(bad_name);
            let mut fake_pe = vec![b'M', b'Z'];
            fake_pe.extend_from_slice(&[0u8; 256]);
            fake_pe.extend_from_slice(b"This program cannot be run in DOS mode\r\n");
            fake_pe.resize(256 * 1024, 0x00);
            fs::write(&p, &fake_pe).unwrap();
            let rep = inspect_installer_file(&p.to_string_lossy()).unwrap();
            assert_eq!(rep.risk_level, "danger", "禁装安装包 {bad_name} 必须被静态预判为高危 danger");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_live_windows_3layer_disallowed_srp_safer_and_ifeo_kernel() {
        #[cfg(target_os = "windows")]
        {
            use std::ffi::OsStr;
            use std::os::windows::ffi::OsStrExt;
            use std::os::windows::process::CommandExt;

            // Win32 advapi32!SaferIdentifyLevel & SaferCloseLevel 内核级 SRP 判定实机绑定验证！
            const SAFER_CRITERIA_IMAGEPATH: u32 = 0x00001;
            const SAFER_LEVELID_DISALLOWED: u32 = 0;

            #[repr(C)]
            struct SaferCodePropertiesV1 {
                cb_size: u32,
                dw_check_flags: u32,
                image_path: *const u16,
                h_image_file_handle: isize,
                url_zone_id: u32,
                image_hash: [u8; 64],
                dw_image_hash_size: u32,
                image_size: i64,
                alg_id: u32,
                p_byte_block: *const u8,
                h_wnd_parent: isize,
                dw_wvt_ui_choice: u32,
            }

            #[link(name = "advapi32")]
            extern "system" {
                fn SaferIdentifyLevel(
                    num_props: u32,
                    code_props: *const SaferCodePropertiesV1,
                    p_level_handle: *mut isize,
                    reserved: *const u8,
                ) -> i32;
                fn SaferGetLevelInformation(
                    level_handle: isize,
                    dw_info_type: u32, // 1 = SaferObjectLevelId
                    lp_query_buffer: *mut u32,
                    dw_in_buffer_size: u32,
                    lpdw_out_buffer_size: *mut u32,
                ) -> i32;
                fn SaferCloseLevel(level_handle: isize) -> i32;
            }

            fn query_kernel_safer_level_id(path_str: &str) -> Option<u32> {
                let wide: Vec<u16> = OsStr::new(path_str).encode_wide().chain(std::iter::once(0)).collect();
                let prop = SaferCodePropertiesV1 {
                    cb_size: std::mem::size_of::<SaferCodePropertiesV1>() as u32,
                    dw_check_flags: SAFER_CRITERIA_IMAGEPATH,
                    image_path: wide.as_ptr(),
                    h_image_file_handle: 0,
                    url_zone_id: 0,
                    image_hash: [0u8; 64],
                    dw_image_hash_size: 0,
                    image_size: 0,
                    alg_id: 0,
                    p_byte_block: std::ptr::null(),
                    h_wnd_parent: 0,
                    dw_wvt_ui_choice: 0,
                };
                unsafe {
                    let mut h_level: isize = 0;
                    if SaferIdentifyLevel(1, &prop, &mut h_level, std::ptr::null()) == 0 || h_level == 0 {
                        return None;
                    }
                    let mut level_id: u32 = 0xFFFF_FFFF;
                    let mut out_sz: u32 = 0;
                    let ok = SaferGetLevelInformation(h_level, 1, &mut level_id, 4, &mut out_sz);
                    let _ = SaferCloseLevel(h_level);
                    if ok != 0 { Some(level_id) } else { None }
                }
            }

            // 1) 验证系统 explorer.exe 绝不可拉黑
            let sys_root = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
            let explorer_path = sys_root.join("explorer.exe");
            if explorer_path.is_file() {
                let rep = inspect_installer_file(&explorer_path.to_string_lossy()).unwrap();
                assert!(!rep.can_custom_block, "系统 explorer.exe 必须被底层锁定禁止拉黑");
            }

            // 2) 第一层真机验证：从内置信源取真实鲁大师/2345 DER 证书 -> Crypt32 解析 -> 写入 Windows Disallowed -> 验证命中 -> 彻底移除！
            let feed = verify_and_parse_feed(BUILTIN_FEED_JSON).unwrap();
            let sample_cert = feed.certs.first().expect("信源必须包含真实证书");
            let sample_der = decode_base64_clean(&sample_cert.der_base64).unwrap();
            let (_subj, _iss, real_sha1) = win_cert::inspect_der_subject_and_sha1(&sample_der)
                .expect("Windows Crypt32 必须能原生解析信源中的二进制 DER 证书");
            assert_eq!(real_sha1, sample_cert.thumbprint);

            assert!(win_cert::block_cert_der_in_disallowed(&sample_der), "写入 Windows Disallowed 证书黑名单库必须成功");
            assert!(win_cert::is_thumbprint_disallowed(&real_sha1), "写入后 Windows Disallowed 库必须能查到该流氓证书指纹");
            win_cert::unblock_thumbprint_from_disallowed(&real_sha1);
            assert!(!win_cert::is_thumbprint_disallowed(&real_sha1), "解除后流氓证书必须从 Disallowed 库彻底清除");

            if is_process_elevated() {
                // 3) 第二层真机验证：写入 SRP 通配规则 `*ocsim360zip*.exe`，调用 Windows advapi32!SaferIdentifyLevel 实测：
                //    带版本号后缀的 `ocsim360zip_setup_4.0.1520.exe` 必须返回 DISALLOWED (0)；
                //    而 `360chrome_13.5.exe`、`wps_setup.exe`、`explorer.exe` 必须 100% 返回 FULLYTRUSTED (0x40000)！
                let test_pat = "*ocsim360zip*.exe".to_string();
                let srp_apply = RogueElevationPayload {
                    srp_to_block: vec![test_pat.clone()],
                    ..Default::default()
                };
                execute_rogue_elevation_direct(&srp_apply).unwrap();
                assert!(is_srp_pattern_blocked_by_us(&test_pat));

                if let Some(lvl_blocked) = query_kernel_safer_level_id(r"C:\Temp\ocsim360zip_setup_4.0.1520.exe") {
                    assert_eq!(lvl_blocked, SAFER_LEVELID_DISALLOWED, "SRP 通配规则必须在安装前将带版本号的 360压缩模拟包判定为 DISALLOWED(0)");
                }
                if let Some(lvl_360browser) = query_kernel_safer_level_id(r"C:\Temp\360chrome_13.5_official.exe") {
                    assert_eq!(lvl_360browser, SAFER_LEVELID_FULLYTRUSTED, "360浏览器安装包必须 100% 保持 FULLYTRUSTED 放行");
                }
                if let Some(lvl_wps) = query_kernel_safer_level_id(r"C:\Temp\WPS_Office_Setup_12.1.exe") {
                    assert_eq!(lvl_wps, SAFER_LEVELID_FULLYTRUSTED, "WPS Office 安装包必须 100% 保持 FULLYTRUSTED 放行");
                }

                let srp_remove = RogueElevationPayload {
                    srp_to_unblock: vec![test_pat.clone()],
                    ..Default::default()
                };
                execute_rogue_elevation_direct(&srp_remove).unwrap();
                assert!(!is_srp_pattern_blocked_by_us(&test_pat));

                // 4) 第三层真机验证：IFEO 内核启动拦截（模拟流氓安装器 / WPS 独立广告弹窗子进程阻断与无损还原）
                let sim_dir = std::env::temp_dir().join(format!("oc_ifeo_live_{}", std::process::id()));
                let _ = fs::remove_dir_all(&sim_dir);
                fs::create_dir_all(&sim_dir).unwrap();

                let rogue_exe_name = format!("OcSimWpsNotifyAd_{}.exe", std::process::id());
                let rogue_exe_path = sim_dir.join(&rogue_exe_name);
                fs::copy(sys_root.join(r"System32\hostname.exe"), &rogue_exe_path).unwrap();

                let baseline = std::process::Command::new(&rogue_exe_path)
                    .creation_flags(0x0800_0000)
                    .output()
                    .expect("拦截前模拟程序应能正常启动");
                assert!(!baseline.stdout.trim_ascii().is_empty());

                execute_rogue_elevation_direct(&RogueElevationPayload {
                    exes_to_block: vec![rogue_exe_name.clone()],
                    ..Default::default()
                }).unwrap();
                assert!(is_exe_ifeo_blocked_by_us(&rogue_exe_name));

                let blocked_out = std::process::Command::new(&rogue_exe_path)
                    .creation_flags(0x0800_0000)
                    .output()
                    .unwrap();
                assert!(blocked_out.stdout.trim_ascii().is_empty(), "IFEO 阻断后弹窗/流氓进程自身逻辑不得执行");

                execute_rogue_elevation_direct(&RogueElevationPayload {
                    exes_to_unblock: vec![rogue_exe_name.clone()],
                    ..Default::default()
                }).unwrap();
                assert!(!is_exe_ifeo_blocked_by_us(&rogue_exe_name));
                let restored_out = std::process::Command::new(&rogue_exe_path)
                    .creation_flags(0x0800_0000)
                    .output()
                    .unwrap();
                assert_eq!(restored_out.stdout, baseline.stdout);

                let _ = fs::remove_dir_all(&sim_dir);
            }
        }
    }
}
