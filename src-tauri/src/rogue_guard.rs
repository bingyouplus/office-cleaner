use crate::deepcare::run_elevated_exe_sync;
use crate::models::{
    atomic_write_json, resolve_data_dir, CustomRogueBlockItem, InstallerInspectReport,
    RogueRuleItem, RogueShieldOverview, SimpleCleanResult,
};
#[cfg(target_os = "windows")]
use crate::optimizer::{win_reg, HiveKind, SavedRegVal};
use crate::powertools::collect_installed_and_active_app_tokens;
use crate::system::{clean_exe_path, is_process_elevated};
use crate::updater::sha256_file_hex;
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const IFEO_BASE_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
const DEFENDER_POLICY_SUBKEY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";
const SHIELD_MARKER_NAME: &str = "OfficeCleanShield";
const SILENT_NOOP_STUB: &str = r"C:\Windows\System32\rundll32.exe";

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

    fn is_ca_or_tsa_name(subject: &str) -> bool {
        let low = subject.to_ascii_lowercase();
        const CA_KEYWORDS: &[&str] = &[
            "root", "authority", " ca", "ca ", "digicert", "sectigo", "globalsign",
            "verisign", "symantec", "thawte", "entrust", "comodo", "godaddy", "certum",
            "cfca", "trustasia", "wosign", "time-stamp", "timestamp", "time stamping",
            "codesigning", "code signing ca", "issuing",
        ];
        CA_KEYWORDS.iter().any(|&k| low.contains(k))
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

            // 严格挑选终端软件开发商叶子签名证书（排除自签名根证书、任何充当上级的中间 CA 以及时间戳服务器证书！）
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

    pub fn block_cert_der_in_disallowed(der: &[u8]) -> bool {
        if der.is_empty() {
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
                        // CertDeleteCertificateFromStore 内部会释放传入的 hit 上下文指针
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
    pub fn block_cert_der_in_disallowed(_der: &[u8]) -> bool { false }
    pub fn unblock_thumbprint_from_disallowed(_thumbprint_hex: &str) {}
}

// ============================================================================
// 2. 零后台「流氓软件分级免疫盾」目录（内置纯流氓必拦组 + 争议推广自选组 + 自定义永久拉黑）
// ============================================================================

struct BuiltinRogueRuleSpec {
    id: &'static str,
    title: &'static str,
    tier: &'static str, // "must_block" | "optional_block"
    description: &'static str,
    detect_tokens: &'static [&'static str],
    exes: &'static [&'static str],
    is_pua_switch: bool,
}

const BUILTIN_ROGUE_SPECS: &[BuiltinRogueRuleSpec] = &[
    BuiltinRogueRuleSpec {
        id: "win_pua_engine",
        title: "微软官方潜在流氓捆绑下载器拦截引擎 (Defender SmartScreen PUA)",
        tier: "must_block",
        description: "激活 Windows 10/11 系统内置但默认未开启的官方 PUA 反捆绑拦截策略，在网页下载与解压阶段自动拦截全球已知广告捆绑器。",
        detect_tokens: &[],
        exes: &[],
        is_pua_switch: true,
    },
    BuiltinRogueRuleSpec {
        id: "rogue_2345_family",
        title: "2345 全家桶系列（2345浏览器 / 好压推广端 / 看图王推广包 / 安全中心）",
        tier: "must_block",
        description: "拦截国内最常见的静默捆绑篡改主页全家桶，阻止其他小工具在后台偷偷拉起安装。",
        detect_tokens: &["2345explorer", "2345soft"],
        exes: &[
            "2345Explorer.exe", "2345MiniPage.exe", "2345PicHome.exe", "2345SafeCenter.exe",
            "2345Pack.exe", "2345Upgrade.exe", "HaoZipHomePage.exe",
        ],
        is_pua_switch: false,
    },
    BuiltinRogueRuleSpec {
        id: "rogue_fake_zips",
        title: "快压 (KuaiZip) / 布丁压缩 / 闪电压缩 / 麻花压缩 / 极速压缩捆绑包",
        tier: "must_block",
        description: "此类山寨压缩软件常通过网页下载器静默装入电脑并劫持右键与弹窗，建议用正规 7-Zip / WinRAR / Bandizip 替代。",
        detect_tokens: &["kuaizip", "budingzip", "shandianzip", "mahuazip"],
        exes: &[
            "KuaiZip.exe", "KuaiZip_Setup.exe", "KuaiZipUpdate.exe", "KZReport.exe",
            "BudingZip.exe", "ShandianZip.exe", "MahuaZip.exe", "JisuZip.exe",
        ],
        is_pua_switch: false,
    },
    BuiltinRogueRuleSpec {
        id: "rogue_wallpapers",
        title: "小鸟壁纸 / 轻颜壁纸 / 动态壁纸推广捆绑安装器",
        tier: "must_block",
        description: "常隐藏在字体包、CAD素材下载器中静默安装，装上后锁死桌面并吃掉大量显卡与内存资源。",
        detect_tokens: &["birdwallpaper", "qingyanwallpaper"],
        exes: &["BirdWallpaper.exe", "BirdWallpaperSetup.exe", "BirdService.exe", "QingyanWallpaper.exe"],
        is_pua_switch: false,
    },
    BuiltinRogueRuleSpec {
        id: "rogue_fast_downloaders",
        title: "网页伪装“高速下载器 / 极速下载器”捆绑母体",
        tier: "must_block",
        description: "专门针对搜索软件时误点的几百 KB 伪装“高速下载器”，阻止其后台一口气静默拉下 5～8 款流氓推广软件。",
        detect_tokens: &[],
        exes: &[
            "FastDownloader.exe", "GaosuDownload.exe", "GaosuDownloader.exe",
            "SoftDownloader.exe", "P2PDownloader.exe", "XuanfengDownloader.exe",
        ],
        is_pua_switch: false,
    },
    BuiltinRogueRuleSpec {
        id: "rogue_driver_promos",
        title: "驱动人生 / 驱动总裁推广弹窗模块与捆绑推送端",
        tier: "must_block",
        description: "精准阻断驱动工具附带的后台资讯弹窗与捆绑软件推送进程。",
        detect_tokens: &[],
        exes: &["DriveTheLifePop.exe", "DTLPop.exe", "DrvCeoPop.exe", "UpDrvPop.exe"],
        is_pua_switch: false,
    },
    BuiltinRogueRuleSpec {
        id: "rogue_webgame_popups",
        title: "贪玩 / 传奇页游桌面微端与开机迷你新闻弹窗 (MiniNews)",
        tier: "must_block",
        description: "拦截办公电脑常见的右下角低俗新闻弹窗与桌面莫名出现的页游图标程序。",
        detect_tokens: &["tanwangame"],
        exes: &[
            "TanwanGame.exe", "XYGameBox.exe", "37GameBox.exe", "9377Game.exe",
            "MiniNews.exe", "PopNews.exe", "TodayHot.exe", "PopupAD.exe",
        ],
        is_pua_switch: false,
    },
    BuiltinRogueRuleSpec {
        id: "opt_ludashi",
        title: "鲁大师 (ComputerZ) 捆绑安装包与游戏中心弹窗",
        tier: "optional_block",
        description: "若本机无需跑分测温，勾选后可防止安装驱动或小工具时被后台偷偷捆绑装上鲁大师及弹窗组件。",
        detect_tokens: &["ludashi", "computerz"],
        exes: &["LudashiSetup.exe", "ComputerZ_CN.exe", "LDSGameCenter.exe", "LdsLite.exe"],
        is_pua_switch: false,
    },
    BuiltinRogueRuleSpec {
        id: "opt_duba",
        title: "金山毒霸 / 猎豹推广安装包（不影响 WPS Office 正常办公！）",
        tier: "optional_block",
        description: "仅拦截毒霸安装引导器，100% 不触碰 WPS 文字/表格/演示办公组件。",
        detect_tokens: &["kingsoft antivirus", "duba"],
        exes: &["duba_setup.exe", "kxesetup.exe", "kislive.exe"],
        is_pua_switch: false,
    },
    BuiltinRogueRuleSpec {
        id: "opt_360safe_installer",
        title: "360 安全卫士 / 软件管家捆绑安装引导器（不影响独立版 360 压缩）",
        tier: "optional_block",
        description: "仅阻断安全卫士捆绑安装器（防止被第三方软件静默捆绑装入）；若本机已在用请勿勾选。",
        detect_tokens: &["360safe"],
        exes: &["360SafeSetup.exe", "360SoftMgrSetup.exe", "Inst360Safe.exe"],
        is_pua_switch: false,
    },
    BuiltinRogueRuleSpec {
        id: "opt_qqpcmgr_installer",
        title: "腾讯电脑管家捆绑推广安装器（100% 不影响微信 / 企业微信 / QQ）",
        tier: "optional_block",
        description: "仅阻断管家捆绑推广安装引导包，防止看视频或装插件时误装。",
        detect_tokens: &["qqpcmgr"],
        exes: &["QQPCMgrSetup.exe", "QQPCPatch.exe"],
        is_pua_switch: false,
    },
];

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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RogueElevationPayload {
    exes_to_block: Vec<String>,
    exes_to_unblock: Vec<String>,
    set_pua: Option<bool>,
}

fn execute_ifeo_and_pua_direct(payload: &RogueElevationPayload) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        if let Some(enable_pua) = payload.set_pua {
            if enable_pua {
                let _ = win_reg::write_value(HiveKind::Hkcu, r"Software\Microsoft\Edge", "SmartScreenPuaEnabled", &SavedRegVal::Dword(1));
                let _ = win_reg::write_value(HiveKind::Hklm, DEFENDER_POLICY_SUBKEY, "PUAProtection", &SavedRegVal::Dword(1));
            } else {
                let _ = win_reg::write_value(HiveKind::Hkcu, r"Software\Microsoft\Edge", "SmartScreenPuaEnabled", &SavedRegVal::Missing);
                let _ = win_reg::write_value(HiveKind::Hklm, DEFENDER_POLICY_SUBKEY, "PUAProtection", &SavedRegVal::Missing);
            }
        }

        for exe in &payload.exes_to_block {
            let clean = exe.trim();
            if clean.is_empty() || clean.contains(['\\', '/', '"', '&', '|']) {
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
            // 安全红线：仅移除确实带有本软件 OfficeCleanShield 标记的 IFEO 子项，绝不误删系统或开发调试器配置！
            if is_exe_ifeo_blocked_by_us(clean) {
                let sub = format!(r"{IFEO_BASE_SUBKEY}\{clean}");
                let _ = win_reg::write_value(HiveKind::Hklm, &sub, "Debugger", &SavedRegVal::Missing);
                let _ = win_reg::write_value(HiveKind::Hklm, &sub, SHIELD_MARKER_NAME, &SavedRegVal::Missing);
                let _ = win_reg::delete_subkey(HiveKind::Hklm, &sub);
            }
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
            let _ = execute_ifeo_and_pua_direct(&payload);
        }
    }
}

pub fn apply_ifeo_and_pua_batch(
    exes_to_block: &[String],
    exes_to_unblock: &[String],
    set_pua: Option<bool>,
) -> Result<(), String> {
    if exes_to_block.is_empty() && exes_to_unblock.is_empty() && set_pua.is_none() {
        return Ok(());
    }
    let payload = RogueElevationPayload {
        exes_to_block: exes_to_block.to_vec(),
        exes_to_unblock: exes_to_unblock.to_vec(),
        set_pua,
    };

    if is_process_elevated() {
        return execute_ifeo_and_pua_direct(&payload);
    }

    let exe = clean_exe_path();
    if exe.is_empty() {
        return Err("无法定位当前程序路径执行提权写入".into());
    }
    let json_path = resolve_data_dir().0.join(format!(".rogue_batch_{}.json", std::process::id()));
    atomic_write_json(&json_path, &payload)?;
    let params = format!("--apply-rogue-shield \"{}\"", json_path.display());
    let res = run_elevated_exe_sync(&exe, &params, 25_000);
    let _ = fs::remove_file(&json_path);
    res?;
    Ok(())
}

pub fn get_rogue_shield_overview() -> RogueShieldOverview {
    let installed_tokens = collect_installed_and_active_app_tokens();
    let pua_enabled = is_pua_protection_enabled();

    let mut rules = Vec::new();
    let mut must_block_total = 0usize;
    let mut must_block_active = 0usize;

    for spec in BUILTIN_ROGUE_SPECS {
        let blocked = if spec.is_pua_switch {
            pua_enabled
        } else {
            !spec.exes.is_empty() && spec.exes.iter().all(|e| is_exe_ifeo_blocked_by_us(e))
        };
        let installed_locally = spec.detect_tokens.iter().any(|t| installed_tokens.contains(*t));
        if spec.tier == "must_block" {
            must_block_total += 1;
            if blocked {
                must_block_active += 1;
            }
        }
        rules.push(RogueRuleItem {
            id: spec.id.into(),
            title: spec.title.into(),
            tier: spec.tier.into(),
            description: spec.description.into(),
            targets_hint: if spec.is_pua_switch {
                "系统级 Defender / SmartScreen PUA 反捆绑策略".into()
            } else {
                spec.exes.join(", ")
            },
            blocked,
            installed_locally,
        });
    }

    let custom_blocks = load_custom_blocks().items;

    RogueShieldOverview {
        is_elevated: is_process_elevated(),
        pua_enabled,
        must_block_total,
        must_block_active,
        rules,
        custom_blocks,
    }
}

pub fn set_rogue_rule_state(rule_id: &str, block: bool) -> Result<RogueShieldOverview, String> {
    let spec = BUILTIN_ROGUE_SPECS
        .iter()
        .find(|s| s.id == rule_id)
        .ok_or_else(|| "未找到对应的流氓软件拦截规则".to_string())?;

    if spec.is_pua_switch {
        apply_ifeo_and_pua_batch(&[], &[], Some(block))?;
    } else {
        let list: Vec<String> = spec.exes.iter().map(|s| (*s).to_string()).collect();
        if block {
            apply_ifeo_and_pua_batch(&list, &[], None)?;
        } else {
            apply_ifeo_and_pua_batch(&[], &list, None)?;
        }
    }
    Ok(get_rogue_shield_overview())
}

pub fn apply_recommended_rogue_shield() -> Result<RogueShieldOverview, String> {
    let mut to_block = Vec::new();
    for spec in BUILTIN_ROGUE_SPECS {
        if spec.tier == "must_block" && !spec.is_pua_switch {
            to_block.extend(spec.exes.iter().map(|s| (*s).to_string()));
        }
    }
    apply_ifeo_and_pua_batch(&to_block, &[], Some(true))?;
    Ok(get_rogue_shield_overview())
}

pub fn restore_all_rogue_shield() -> Result<RogueShieldOverview, String> {
    let mut to_unblock = Vec::new();
    for spec in BUILTIN_ROGUE_SPECS {
        if !spec.is_pua_switch {
            to_unblock.extend(spec.exes.iter().map(|s| (*s).to_string()));
        }
    }
    let store = load_custom_blocks();
    for item in &store.items {
        if !item.exe_name.is_empty() {
            to_unblock.push(item.exe_name.clone());
        }
        if !item.cert_thumbprint.is_empty() {
            win_cert::unblock_thumbprint_from_disallowed(&item.cert_thumbprint);
        }
    }
    let _ = apply_ifeo_and_pua_batch(&[], &to_unblock, Some(false));
    let _ = save_custom_blocks(&CustomBlockStore::default());
    Ok(get_rogue_shield_overview())
}

// ============================================================================
// 3. 陌生 .exe 安装包「双击前流氓捆绑静态预判器」 + 自定义提取证书/文件名永久拉黑
// ============================================================================

const PROTECTED_CORE_EXES: &[&str] = &[
    "explorer.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "svchost.exe", "taskmgr.exe",
    "regedit.exe", "rundll32.exe", "msiexec.exe", "conhost.exe", "dwm.exe", "lsass.exe",
    "csrss.exe", "winlogon.exe", "services.exe", "notepad.exe", "officeclean.exe",
    "acad.exe", "zwcad.exe", "gcad.exe", "revit.exe", "wps.exe", "et.exe", "wpp.exe",
    "wpspdf.exe", "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
    "wechat.exe", "weixin.exe", "wxwork.exe", "dingtalk.exe", "feishu.exe",
    "chrome.exe", "msedge.exe", "firefox.exe", "7z.exe", "7zfm.exe", "winrar.exe",
];

const TRUSTED_PUBLISHERS: &[&str] = &[
    "microsoft", "windows", "autodesk", "adobe", "kingsoft", "zhuhai kingsoft",
    "tencent", "shenzhen tencent", "google", "mozilla", "apple", "nvidia", "intel",
    "advanced micro devices", "igor pavlov", "win.rar gmbh", "bandisoft", "voidtools",
    "zwsoft", "guangzhou zwsoft", "gstarsoft", "bytedance", "beijing feishu", "dingtalk",
    "jetbrains", "github", "python software foundation", "nodejs",
];

const KNOWN_ROGUE_PUBLISHERS_AND_MARKERS: &[(&str, &str)] = &[
    ("2345", "检出『2345全家桶』推广特征或厂商标识"),
    ("二三四五", "检出『上海二三四五』全家桶推广厂商特征"),
    ("kuaizip", "检出『快压 (KuaiZip)』静默捆绑家族特征"),
    ("快压", "检出『快压』流氓压缩包特征"),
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
];

fn is_protected_core_target(exe_name: &str, publisher: &str) -> bool {
    let el = exe_name.trim().to_ascii_lowercase();
    if PROTECTED_CORE_EXES.iter().any(|&x| x == el) {
        return true;
    }
    let pl = publisher.trim().to_ascii_lowercase();
    !pl.is_empty() && TRUSTED_PUBLISHERS.iter().any(|&tp| pl.contains(tp))
}

fn extract_printable_strings_lower(raw: &[u8]) -> String {
    let mut combined = String::with_capacity((raw.len() / 8).min(512 * 1024));
    // 1) 提取连续 >= 5 个字节的 ASCII 可打印字符串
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
    // 2) 提取 UTF-16LE 双字节内嵌中文/英文字符串（Windows 安装包资源段常用编码）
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

    // 仅流式读取头部 16MB + 尾部附加包 Overlay 8MB 进行零执行静态特征扫描（速度 < 80ms 且内存恒定安全）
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

    let sha256 = sha256_file_hex(&p).unwrap_or_default();
    let auth = win_cert::extract_leaf_authenticode(&p);
    let cert_already_blocked = (!auth.thumbprint_hex.is_empty() && win_cert::is_thumbprint_disallowed(&auth.thumbprint_hex))
        || is_exe_ifeo_blocked_by_us(&file_name);

    let strings_low = extract_printable_strings_lower(&sample);
    let pe_stub_count = count_embedded_pe_stubs(&sample);

    let mut danger_score = 0i32;
    let mut caution_score = 0i32;
    let mut findings = Vec::new();

    if cert_already_blocked {
        danger_score += 100;
        findings.push("🚫 该程序或其开发商数字证书已被列入本机拦截黑名单！".into());
    }

    // 信号 1：文件名典型网页“高速下载器”伪装特征（如 xxx_高速下载.exe、xxx@12345.exe 且体积小于 4.5MB）
    if fname_low.contains("高速下载")
        || fname_low.contains("极速下载")
        || (fname_low.contains('@') && size_bytes < 5 * 1024 * 1024)
        || (fname_low.contains("downloader") && size_bytes < 4 * 1024 * 1024)
    {
        danger_score += 70;
        findings.push("🔴 文件名与体积高度符合国内下载站伪装『高速下载器』（本体并非真软件，双击后会后台静默拉取多款流氓全家桶）！".into());
    }

    // 信号 2：已知流氓厂商证书或内嵌流氓品牌特征命中
    let pub_low = auth.publisher.to_ascii_lowercase();
    for &(kw, msg) in KNOWN_ROGUE_PUBLISHERS_AND_MARKERS {
        if pub_low.contains(kw) || fname_low.contains(kw) || strings_low.contains(kw) {
            danger_score += 65;
            findings.push(format!("🔴 {msg}"));
        }
    }

    // 信号 3：可信大厂数字签名核验 vs 无数字签名风险
    let is_trusted_vendor = !pub_low.is_empty() && TRUSTED_PUBLISHERS.iter().any(|&tp| pub_low.contains(tp));
    if auth.has_signature {
        if is_trusted_vendor && danger_score == 0 {
            findings.push(format!("🟢 已通过知名正规厂商数字签名校验（发行商：{}）", auth.publisher));
        } else {
            findings.push(format!("ℹ️ 检出开发商数字签名：{}（颁发机构：{}）", auth.publisher, auth.issuer));
        }
    } else {
        caution_score += 35;
        findings.push("🟡 该安装包没有任何数字签名（正规官方发行软件通常均带厂商代码签名，无签名安装包存在被第三方二次打包篡改的可能）".into());
    }

    // 信号 4：内嵌多个子 EXE 载荷 (Nested PE Payloads)
    if pe_stub_count >= 3 && !is_trusted_vendor {
        caution_score += 40;
        findings.push(format!(
            "🟡 安装包内部嵌套了 {pe_stub_count} 个独立可执行程序头（常见于打包了附加推广组件的复合安装器）"
        ));
    }

    // 信号 5：静默捆绑与渠道推广指令特征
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
            "🔴 高危流氓捆绑预警：强烈建议不要运行！",
            "该文件命中典型流氓全家桶或网页伪装『高速下载器』特征！建议直接移入回收站（前往软件官网找“普通本地下载”），或点击下方按钮将其签名与文件名永久拉黑。",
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
            "🟢 静态预检安全：未检出已知流氓全家桶与捆绑下载器特征",
            "该安装包签名信息与二进制结构正常，未发现已知流氓捆绑母体特征，可放心正常安装。",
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
            "安全保护拦截：「{}」属于 Windows 系统核心或正规办公/设计院必备软件，禁止将其加入黑名单以防影响正常工作！",
            exe_name
        ));
    }

    // 1) 若该流氓程序带有厂商代码签名证书，直接打入 Windows 原生 Disallowed 不受信任证书黑名单库（封杀同厂商全系变种！）
    let mut blocked_thumbprint = String::new();
    if auth.has_signature && !auth.cert_der.is_empty() && !auth.thumbprint_hex.is_empty() {
        if win_cert::block_cert_der_in_disallowed(&auth.cert_der) {
            blocked_thumbprint = auth.thumbprint_hex.clone();
        }
    }

    // 2) 同时写入系统 IFEO 内核启动拦截（封杀无签名或换证书同名主程序！）
    apply_ifeo_and_pua_batch(std::slice::from_ref(&exe_name), &[], None)?;

    let mut store = load_custom_blocks();
    let id = format!("{}:{}", exe_name.to_ascii_lowercase(), blocked_thumbprint);
    store.items.retain(|x| x.id != id && !x.exe_name.eq_ignore_ascii_case(&exe_name));
    store.items.insert(
        0,
        CustomRogueBlockItem {
            id,
            exe_name,
            publisher: if auth.has_signature { auth.publisher } else { "无签名程序（按进程名内核阻断）".into() },
            cert_thumbprint: blocked_thumbprint,
            added_at: Local::now().format("%Y-%m-%d %H:%M").to_string(),
        },
    );
    save_custom_blocks(&store)?;

    Ok(get_rogue_shield_overview())
}

pub fn remove_custom_rogue_block(id: &str) -> Result<RogueShieldOverview, String> {
    let mut store = load_custom_blocks();
    if let Some(pos) = store.items.iter().position(|x| x.id == id) {
        let removed = store.items.remove(pos);
        if !removed.cert_thumbprint.is_empty() {
            win_cert::unblock_thumbprint_from_disallowed(&removed.cert_thumbprint);
        }
        if !removed.exe_name.is_empty() {
            let _ = apply_ifeo_and_pua_batch(&[], std::slice::from_ref(&removed.exe_name), None);
        }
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
        return Err("禁止删除系统核心或受保护主程序".into());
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
    fn test_static_installer_rogue_precheck_and_core_app_protection() {
        // 1) 核心系统与办公/CAD 主程序防误封锁测试
        assert!(is_protected_core_target("acad.exe", ""));
        assert!(is_protected_core_target("wps.exe", ""));
        assert!(is_protected_core_target("explorer.exe", ""));
        assert!(is_protected_core_target("UnknownInstaller.exe", "Autodesk, Inc."));
        assert!(!is_protected_core_target("2345Pack_Setup.exe", "Shanghai 2345 Network"));

        // 2) 模拟构造伪装“高速下载器”捆绑流氓安装包，验证免运行静态预判器 100% 标红拦截！
        let dir = std::env::temp_dir().join(format!("oc_rogue_sim_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let fake_dl = dir.join("CAD图纸转换器_高速下载@8891.exe");
        let mut fake_pe = vec![b'M', b'Z'];
        fake_pe.extend_from_slice(&[0u8; 256]);
        fake_pe.extend_from_slice(b"This program cannot be run in DOS mode\r\n");
        fake_pe.extend_from_slice(b"https://dl.2345.com/bundle_install?channel_id=998&kuaizip=1 /S /D=C:\\Program Files\r\n");
        fake_pe.resize(512 * 1024, 0x00);
        fs::write(&fake_dl, &fake_pe).unwrap();

        let rep = inspect_installer_file(&fake_dl.to_string_lossy()).unwrap();
        assert_eq!(rep.risk_level, "danger", "伪装高速下载器捆绑包必须被判定为高危 danger");
        assert!(rep.can_custom_block);
        assert!(rep.findings.len() >= 3);
        assert_eq!(rep.sha256.len(), 64);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_live_windows_ifeo_kernel_interception_and_authenticode() {
        #[cfg(target_os = "windows")]
        {
            // 1) 实机验证 Crypt32 Authenticode 数字签名解析（读取系统自带签名程序 explorer.exe / cmd.exe 不崩溃且决不误把微软根证书当流氓）
            let sys_root = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
            let explorer_path = sys_root.join("explorer.exe");
            if explorer_path.is_file() {
                let rep = inspect_installer_file(&explorer_path.to_string_lossy()).unwrap();
                assert!(!rep.can_custom_block, "系统 explorer.exe 必须被底层锁定禁止拉黑");
            }

            // 2) 真实 Windows 内核级 IFEO 流氓安装拦截全链路仿真（在管理员权限 CI 主机上真刀真枪验证！）
            if is_process_elevated() {
                use std::os::windows::process::CommandExt;
                let sim_dir = std::env::temp_dir().join(format!("oc_ifeo_live_{}", std::process::id()));
                let _ = fs::remove_dir_all(&sim_dir);
                fs::create_dir_all(&sim_dir).unwrap();

                let rogue_exe_name = format!("OcSim2345Bundle_{}.exe", std::process::id());
                let rogue_exe_path = sim_dir.join(&rogue_exe_name);
                fs::copy(sys_root.join(r"System32\hostname.exe"), &rogue_exe_path).unwrap();

                // 基准验证：拦截前该程序可以正常启动并输出主机名
                let baseline = std::process::Command::new(&rogue_exe_path)
                    .creation_flags(0x0800_0000)
                    .output()
                    .expect("拦截前模拟程序应能正常启动");
                assert!(!baseline.stdout.trim_ascii().is_empty());

                // 开启内核免疫拦截该模拟流氓安装器
                apply_ifeo_and_pua_batch(std::slice::from_ref(&rogue_exe_name), &[], None).unwrap();
                assert!(is_exe_ifeo_blocked_by_us(&rogue_exe_name));

                // 尝试运行该“流氓安装器” -> 必须被 Windows 内核在启动瞬间直接掐断重定向，自身代码 1 字节都不能执行！
                let blocked_out = std::process::Command::new(&rogue_exe_path)
                    .creation_flags(0x0800_0000)
                    .output()
                    .unwrap();
                assert!(
                    blocked_out.stdout.trim_ascii().is_empty(),
                    "开启流氓免疫盾后，被拦截的安装器必须被 Windows 内核阻断，绝不能执行原程序逻辑！"
                );

                // 一键解除该项免疫 -> 再次运行必须 100% 恢复原程序输出！
                apply_ifeo_and_pua_batch(&[], std::slice::from_ref(&rogue_exe_name), None).unwrap();
                assert!(!is_exe_ifeo_blocked_by_us(&rogue_exe_name));
                let restored_out = std::process::Command::new(&rogue_exe_path)
                    .creation_flags(0x0800_0000)
                    .output()
                    .unwrap();
                assert_eq!(restored_out.stdout, baseline.stdout, "解除免疫后程序必须 100% 恢复正常启动执行！");

                let _ = fs::remove_dir_all(&sim_dir);
            }
        }
    }
}
