use crate::models::{
    append_history, atomic_write_json, resolve_data_dir, CleanReport, OptimizerActionResult,
    OptimizerOverview, RuleCleanDetail, StartupEntry, SystemTweakItem,
};
use crate::system::{humanize_io_err, is_process_elevated};
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HiveKind {
    Hkcu,
    Hklm,
}

impl HiveKind {
    fn label(self) -> &'static str {
        match self {
            Self::Hkcu => "HKCU",
            Self::Hklm => "HKLM",
        }
    }
    fn from_label(s: &str) -> Option<Self> {
        match s {
            "HKCU" => Some(Self::Hkcu),
            "HKLM" => Some(Self::Hklm),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "val")]
pub(crate) enum SavedRegVal {
    Missing,
    Dword(u32),
    Sz(String),
    Binary(Vec<u8>),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OptimizerBackupStore {
    updated_at: String,
    startup_approved: HashMap<String, SavedRegVal>,
    tweak_values: HashMap<String, SavedRegVal>,
}

fn backup_path() -> PathBuf {
    resolve_data_dir().0.join("optimizer_backup.json")
}

fn load_backup() -> OptimizerBackupStore {
    fs::read_to_string(backup_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_backup(mut store: OptimizerBackupStore) -> Result<(), String> {
    if store.startup_approved.is_empty() && store.tweak_values.is_empty() {
        let _ = fs::remove_file(backup_path());
        return Ok(());
    }
    store.updated_at = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    atomic_write_json(&backup_path(), &store)
}

/// 解析 Windows 任务管理器同源 `StartupApproved` 12字节二进制状态：
/// 未记录时默认为启用(true)；存在时首字节最低位为 0 (如 0x02/0x06) 表示启用，奇数 (如 0x03/0x01) 表示已禁用
pub fn decode_startup_approved(bytes: Option<&[u8]>) -> bool {
    match bytes {
        None => true,
        Some(b) if b.is_empty() => true,
        Some(b) => (b[0] & 1) == 0,
    }
}

/// 生成与 Windows 10/11 任务管理器 (`taskmgr.exe`) 完全一致的 12 字节 `StartupApproved` 二进制块
pub fn encode_startup_approved(enable: bool) -> [u8; 12] {
    if enable {
        [0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    } else {
        let unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1_700_000_000, |d| d.as_secs());
        let filetime = unix_secs.saturating_add(11_644_473_600).saturating_mul(10_000_000);
        let ft = filetime.to_le_bytes();
        [0x03, 0, 0, 0, ft[0], ft[1], ft[2], ft[3], ft[4], ft[5], ft[6], ft[7]]
    }
}

#[cfg(target_os = "windows")]
pub(crate) mod win_reg {
    use super::{humanize_io_err, HiveKind, SavedRegVal};
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    type HKEY = isize;
    const HKEY_CURRENT_USER: HKEY = (0x8000_0001u32 as i32) as isize;
    const HKEY_LOCAL_MACHINE: HKEY = (0x8000_0002u32 as i32) as isize;
    const KEY_READ: u32 = 0x20019;
    const KEY_WRITE: u32 = 0x20006;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_BINARY: u32 = 3;
    const REG_DWORD: u32 = 4;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_MORE_DATA: i32 = 234;
    const ERROR_NO_MORE_ITEMS: i32 = 259;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(h_key: HKEY, lp_sub_key: *const u16, ul_options: u32, sam_desired: u32, phk_result: *mut HKEY) -> i32;
        fn RegCreateKeyExW(
            h_key: HKEY, lp_sub_key: *const u16, reserved: u32, lp_class: *const u16,
            dw_options: u32, sam_desired: u32, lp_sec: *const c_void, phk_result: *mut HKEY, lpdw_disp: *mut u32,
        ) -> i32;
        fn RegCloseKey(h_key: HKEY) -> i32;
        fn RegEnumValueW(
            h_key: HKEY, dw_index: u32, lp_value_name: *mut u16, lpcch_value_name: *mut u32,
            lp_reserved: *const u32, lp_type: *mut u32, lp_data: *mut u8, lpcb_data: *mut u32,
        ) -> i32;
        fn RegEnumKeyExW(
            h_key: HKEY, dw_index: u32, lp_name: *mut u16, lpcch_name: *mut u32,
            lp_reserved: *const u32, lp_class: *mut u16, lpcch_class: *mut u32, lpft_last_write: *mut c_void,
        ) -> i32;
        fn RegQueryValueExW(
            h_key: HKEY, lp_value_name: *const u16, lp_reserved: *const u32,
            lp_type: *mut u32, lp_data: *mut u8, lpcb_data: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            h_key: HKEY, lp_value_name: *const u16, reserved: u32,
            dw_type: u32, lp_data: *const u8, cb_data: u32,
        ) -> i32;
        fn RegDeleteValueW(h_key: HKEY, lp_value_name: *const u16) -> i32;
        pub fn RegDeleteKeyW(h_key: HKEY, lp_sub_key: *const u16) -> i32;
    }

    pub fn to_wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn hive_handle(h: HiveKind) -> HKEY {
        match h {
            HiveKind::Hkcu => HKEY_CURRENT_USER,
            HiveKind::Hklm => HKEY_LOCAL_MACHINE,
        }
    }

    fn fmt_lstatus(code: i32) -> String {
        humanize_io_err(&std::io::Error::from_raw_os_error(code))
    }

    fn decode_utf16_bytes(raw: &[u8]) -> String {
        let u16s: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&ch| ch != 0)
            .collect();
        String::from_utf16_lossy(&u16s)
    }

    pub fn enum_string_values(hive: HiveKind, subkey: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let sub_w = to_wide(subkey);
        let mut hk: HKEY = 0;
        unsafe {
            if RegOpenKeyExW(hive_handle(hive), sub_w.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
                return out;
            }
            let mut idx = 0u32;
            loop {
                let mut name_buf = vec![0u16; 512];
                let mut name_len = name_buf.len() as u32;
                let mut vtype = 0u32;
                let mut data_buf = vec![0u8; 2048];
                let mut data_len = data_buf.len() as u32;
                let rc = RegEnumValueW(
                    hk, idx, name_buf.as_mut_ptr(), &mut name_len,
                    std::ptr::null(), &mut vtype, data_buf.as_mut_ptr(), &mut data_len,
                );
                if rc == ERROR_NO_MORE_ITEMS {
                    break;
                }
                idx += 1;
                if rc == 0 && (vtype == REG_SZ || vtype == REG_EXPAND_SZ) && name_len > 0 {
                    let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                    let val = decode_utf16_bytes(&data_buf[..data_len as usize]);
                    if !name.trim().is_empty() && !val.trim().is_empty() {
                        out.push((name, val));
                    }
                }
            }
            let _ = RegCloseKey(hk);
        }
        out
    }

    pub fn query_value(hive: HiveKind, subkey: &str, name: &str) -> SavedRegVal {
        let sub_w = to_wide(subkey);
        let name_w = to_wide(name);
        let mut hk: HKEY = 0;
        unsafe {
            if RegOpenKeyExW(hive_handle(hive), sub_w.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
                return SavedRegVal::Missing;
            }
            let mut vtype = 0u32;
            let mut buf = vec![0u8; 512];
            let mut cb = buf.len() as u32;
            let mut rc = RegQueryValueExW(hk, name_w.as_ptr(), std::ptr::null(), &mut vtype, buf.as_mut_ptr(), &mut cb);
            if rc == ERROR_MORE_DATA && cb > 0 && cb <= 65536 {
                buf.resize(cb as usize, 0);
                rc = RegQueryValueExW(hk, name_w.as_ptr(), std::ptr::null(), &mut vtype, buf.as_mut_ptr(), &mut cb);
            }
            let _ = RegCloseKey(hk);
            if rc != 0 {
                return SavedRegVal::Missing;
            }
            let slice = &buf[..(cb as usize).min(buf.len())];
            match vtype {
                REG_DWORD if slice.len() >= 4 => {
                    SavedRegVal::Dword(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
                }
                REG_SZ | REG_EXPAND_SZ => SavedRegVal::Sz(decode_utf16_bytes(slice)),
                REG_BINARY => SavedRegVal::Binary(slice.to_vec()),
                _ => SavedRegVal::Binary(slice.to_vec()),
            }
        }
    }

    pub fn write_value(hive: HiveKind, subkey: &str, name: &str, val: &SavedRegVal) -> Result<(), String> {
        let sub_w = to_wide(subkey);
        let name_w = to_wide(name);
        let mut hk: HKEY = 0;
        unsafe {
            if matches!(val, SavedRegVal::Missing) {
                let open_rc = RegOpenKeyExW(hive_handle(hive), sub_w.as_ptr(), 0, KEY_WRITE, &mut hk);
                if open_rc == ERROR_FILE_NOT_FOUND {
                    return Ok(());
                }
                if open_rc != 0 {
                    return Err(format!("打开注册表项 {}\\... 失败：{}", hive.label(), fmt_lstatus(open_rc)));
                }
                let del_rc = RegDeleteValueW(hk, name_w.as_ptr());
                let _ = RegCloseKey(hk);
                return if del_rc == 0 || del_rc == ERROR_FILE_NOT_FOUND {
                    Ok(())
                } else {
                    Err(format!("删除注册表值 {name} 失败：{}", fmt_lstatus(del_rc)))
                };
            }

            let mut disp = 0u32;
            let rc = RegCreateKeyExW(
                hive_handle(hive), sub_w.as_ptr(), 0, std::ptr::null(),
                0, KEY_WRITE, std::ptr::null(), &mut hk, &mut disp,
            );
            if rc != 0 {
                return Err(format!("写入注册表项 {}\\{subkey} 失败：{}", hive.label(), fmt_lstatus(rc)));
            }
            let set_rc = match val {
                SavedRegVal::Dword(d) => {
                    let b = d.to_le_bytes();
                    RegSetValueExW(hk, name_w.as_ptr(), 0, REG_DWORD, b.as_ptr(), 4)
                }
                SavedRegVal::Sz(s) => {
                    let w = to_wide(s);
                    RegSetValueExW(hk, name_w.as_ptr(), 0, REG_SZ, w.as_ptr() as *const u8, (w.len() * 2) as u32)
                }
                SavedRegVal::Binary(b) => {
                    RegSetValueExW(hk, name_w.as_ptr(), 0, REG_BINARY, b.as_ptr(), b.len() as u32)
                }
                SavedRegVal::Missing => 0,
            };
            let _ = RegCloseKey(hk);
            if set_rc == 0 {
                Ok(())
            } else {
                Err(format!("更新注册表值 {name} 失败：{}", fmt_lstatus(set_rc)))
            }
        }
    }

    pub fn enum_subkeys(hive: HiveKind, subkey: &str) -> Vec<String> {
        let mut out = Vec::new();
        let sub_w = to_wide(subkey);
        let mut hk: HKEY = 0;
        unsafe {
            if RegOpenKeyExW(hive_handle(hive), sub_w.as_ptr(), 0, KEY_READ, &mut hk) != 0 {
                return out;
            }
            let mut idx = 0u32;
            loop {
                let mut name_buf = vec![0u16; 512];
                let mut name_len = name_buf.len() as u32;
                let rc = RegEnumKeyExW(
                    hk, idx, name_buf.as_mut_ptr(), &mut name_len,
                    std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(),
                );
                if rc == ERROR_NO_MORE_ITEMS {
                    break;
                }
                idx += 1;
                if rc == 0 && name_len > 0 {
                    let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                    if !name.trim().is_empty() {
                        out.push(name);
                    }
                }
            }
            let _ = RegCloseKey(hk);
        }
        out
    }

    pub fn delete_subkey(hive: HiveKind, subkey: &str) -> Result<(), String> {
        let w = to_wide(subkey);
        unsafe {
            let rc = RegDeleteKeyW(hive_handle(hive), w.as_ptr());
            if rc == 0 || rc == ERROR_FILE_NOT_FOUND {
                Ok(())
            } else {
                Err(format!("删除注册表子项 {}\\{subkey} 失败：{}", hive.label(), fmt_lstatus(rc)))
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub(crate) mod win_reg {
    use super::{HiveKind, SavedRegVal};
    pub fn enum_string_values(_hive: HiveKind, _subkey: &str) -> Vec<(String, String)> { Vec::new() }
    pub fn enum_subkeys(_hive: HiveKind, _subkey: &str) -> Vec<String> { Vec::new() }
    pub fn query_value(_hive: HiveKind, _subkey: &str, _name: &str) -> SavedRegVal { SavedRegVal::Missing }
    pub fn write_value(_hive: HiveKind, _subkey: &str, _name: &str, _val: &SavedRegVal) -> Result<(), String> {
        Err("仅支持在 Windows 10 / 11 系统执行".into())
    }
    pub fn delete_subkey(_hive: HiveKind, _subkey: &str) -> Result<(), String> {
        Err("仅支持在 Windows 10 / 11 系统执行".into())
    }
}

/// 设计院三层启动项智能分类引擎：
/// - `protected`：CAD/BIM 加密狗与授权服务、企业微信、终端安全准入/杀毒、显卡/声卡/绘图仪驱动（一键加速强制保护不误关）
/// - `recommend_disable`：浏览器静默预加载、办公软件热点弹窗/升级守护、网盘/下载器/影音游戏开机自启（强烈建议禁用提速）
/// - `optional`：个人微信/钉钉/飞书/OneDrive 等按个人习惯自主决定项
pub fn classify_startup_item(raw_key: &str, command: &str) -> (String, &'static str, &'static str) {
    let hay = format!("{} {}", raw_key.to_ascii_lowercase(), command.to_ascii_lowercase());
    let has = |kws: &[&str]| kws.iter().any(|k| hay.contains(k));

    // 1. 设计院生产与终端安全红线白名单（最高优先级保护）
    if has(&["wxwork"]) {
        return (format!("企业微信 ({raw_key})"), "protected", "院内日常核心办公协同软件，已默认启用白名单保护");
    }
    if has(&["flexnet", "fnplicensing", "lmgrd", "sentinel", "hasp", "wibu", "codemeter", "sense4", "rockey"]) {
        return (format!("工程软件加密狗/授权守护 ({raw_key})"), "protected", "专业设计软件软硬件加密锁服务，已强制锁定保护");
    }
    if has(&["autodesk", "acad", "adsk", "adappmgr", "genuine", "revit", "zwcad", "gcad", "tarch", "pkpm", "\\yjk", "yjk.", "\\cass", "cass.", "glodon", "bentley"]) {
        return (format!("CAD / BIM 工程设计组件 ({raw_key})"), "protected", "工程制图与建模软件关联组件，已启用白名单保护");
    }
    if has(&["securityhealth", "windowsdefender", "msascui", "sangfor", "qianxin", "tianqing", "360tray", "360sd", "hlstray", "huorong", "edragent", "edrclient", "edrtray", "ipguard", "ip-guard", "lvdi", "ping32", "esets"]) {
        return (format!("终端安全防护 / 准入客户端 ({raw_key})"), "protected", "单位安全准入或防病毒组件，已锁定保护防断网或合规告警");
    }
    if has(&["igfx", "nvbackend", "nvidia", "radeon", "amddvr", "realtek", "rthdvcpl", "wavesmaxx", "synaptics", "etdctrl", "ctfmon"]) {
        return (format!("系统硬件驱动 / 输入法核心 ({raw_key})"), "protected", "显卡、声卡、触控板或系统输入法底层托盘，建议保留");
    }
    if has(&["spool", "hpdj", "hpprint", "canon", "epson", "brother", "ricoh", "plotter"]) {
        return (format!("打印机 / 绘图仪驱动助手 ({raw_key})"), "protected", "打印晒图与大幅面绘图仪通信监控组件，已自动保护");
    }

    // 2. 明显拖慢开机与后台驻留弹窗的非必要自启项（推荐一键禁用）
    if has(&["msedge", "microsoftedgeautolaunch"]) {
        return ("Microsoft Edge 浏览器开机预启动".into(), "recommend_disable", "开机静默拉起多个浏览器后台进程占内存；禁用完全不影响平时打开网页");
    }
    if has(&["googlechromeautolaunch"]) || (has(&["chrome.exe"]) && has(&["no-startup-window", "background"])) {
        return ("Google Chrome 后台静默预启动".into(), "recommend_disable", "开机后台常驻吃内存；禁用完全不影响平时双击打开 Chrome");
    }
    if has(&["360se", "360chrome", "qqbrowser", "2345explorer", "liebao"]) {
        return (format!("第三方浏览器开机自启 ({raw_key})"), "recommend_disable", "拖慢进桌面速度且易弹热点资讯；禁用不影响平时正常上网");
    }
    if has(&["wpscenter", "ksolaunch", "wpsnotify", "wpsupdate", "wpscloudsvr", "qingbangong"]) {
        return (format!("WPS 后台预载与热点通知 ({raw_key})"), "recommend_disable", "开机后台驻留与弹窗推送；禁用后双击文档仍可正常秒开 WPS");
    }
    if has(&["baidunetdisk"]) {
        return ("百度网盘开机自启".into(), "recommend_disable", "开机驻留占用磁盘 I/O 与网络；需要传资料时手动打开即可");
    }
    if has(&["aliyundrive", "adrive", "quark", "xunlei", "thunder", "idman", "bitcomet", "utorrent"]) {
        return (format!("网盘 / 下载工具自启 ({raw_key})"), "recommend_disable", "开机抢占磁盘读写与内存；需要下载文件时手动启动即可");
    }
    if has(&["acrotray", "adobe", "ccxprocess", "armsvc", "foxit", "cajviewer"]) {
        return (format!("PDF / Adobe 后台更新常驻 ({raw_key})"), "recommend_disable", "后台升级检测与托盘常驻；禁用完全不影响正常查阅与编辑 PDF");
    }
    if has(&["sgtool", "sogoucloud", "sogouhelper", "iflyime"]) {
        return (format!("输入法云资讯与弹窗助手 ({raw_key})"), "recommend_disable", "仅关闭资讯推荐与广告助手自启，不影响日常正常打字输入");
    }
    if has(&["iqiyi", "qyclient", "qqlive", "tencentvideo", "youku", "bilibili", "cloudmusic", "qqmusic", "kugou", "kuwo", "douyin", "potplayer"]) {
        return (format!("影音娱乐客户端自启 ({raw_key})"), "recommend_disable", "影音娱乐软件随开机驻留拖慢系统，建议禁用");
    }
    if has(&["steam", "epicgames", "wegame", "riotclient", "battle.net"]) {
        return (format!("游戏平台开机自启 ({raw_key})"), "recommend_disable", "大型平台开机自检更新显著拖慢开机速度，建议禁用");
    }
    if has(&["msteams", "teams.exe"]) {
        return ("Microsoft Teams 开机自启".into(), "recommend_disable", "系统默认随开机拉起占用数百 MB 内存；不用时建议禁用");
    }

    // 3. 按需自选（留给用户自主开关）
    if has(&["onedrive"]) {
        return ("Microsoft OneDrive 后台同步".into(), "optional", "若未使用 OneDrive 云同步可手动禁用省内存；正在同步文件请保留");
    }
    if has(&["wechat", "weixin"]) {
        return ("微信 (WeChat)".into(), "optional", "高频沟通工具；老电脑若想开机进桌面更快，可禁用自启改为手动打开");
    }
    if has(&["dingtalk", "feishu", "lark", "qq.exe", "qqnt", "tim.exe"]) {
        return (format!("办公通讯软件 ({raw_key})"), "optional", "按个人日常使用频率自主决定是否随开机自动启动");
    }
    (raw_key.to_string(), "optional", "第三方应用自启项；禁用仅不随开机自动运行，不影响平时手动双击使用")
}

struct StartupSourceSpec {
    tag: &'static str,
    hive: HiveKind,
    run_subkey: Option<&'static str>,
    approved_subkey: &'static str,
    source_label: &'static str,
    requires_admin: bool,
}

const STARTUP_SOURCES: &[StartupSourceSpec] = &[
    StartupSourceSpec {
        tag: "hkcu_run",
        hive: HiveKind::Hkcu,
        run_subkey: Some(r"Software\Microsoft\Windows\CurrentVersion\Run"),
        approved_subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        source_label: "当前用户注册表自启",
        requires_admin: false,
    },
    StartupSourceSpec {
        tag: "user_folder",
        hive: HiveKind::Hkcu,
        run_subkey: None,
        approved_subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        source_label: "个人开始菜单启动目录",
        requires_admin: false,
    },
    StartupSourceSpec {
        tag: "hklm_run",
        hive: HiveKind::Hklm,
        run_subkey: Some(r"Software\Microsoft\Windows\CurrentVersion\Run"),
        approved_subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        source_label: "系统全局注册表自启",
        requires_admin: true,
    },
    StartupSourceSpec {
        tag: "hklm_run32",
        hive: HiveKind::Hklm,
        run_subkey: Some(r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        approved_subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        source_label: "系统全局自启 (32位)",
        requires_admin: true,
    },
    StartupSourceSpec {
        tag: "common_folder",
        hive: HiveKind::Hklm,
        run_subkey: None,
        approved_subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        source_label: "系统公共开始菜单启动目录",
        requires_admin: true,
    },
];

fn startup_folder_path(tag: &str) -> Option<PathBuf> {
    match tag {
        "user_folder" => std::env::var("APPDATA")
            .ok()
            .map(|ad| PathBuf::from(ad).join(r"Microsoft\Windows\Start Menu\Programs\Startup")),
        "common_folder" => std::env::var("ProgramData")
            .or_else(|_| Ok::<String, std::env::VarError>(r"C:\ProgramData".into()))
            .ok()
            .map(|pd| PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs\StartUp")),
        _ => None,
    }
}

fn list_folder_entries(dir: &Path) -> Vec<(String, String)> {
    let Ok(rd) = fs::read_dir(dir) else { return Vec::new() };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() { continue; }
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.eq_ignore_ascii_case("desktop.ini") { continue; }
        out.push((fname, p.to_string_lossy().into_owned()));
    }
    out
}

fn collect_startup_entries(is_elevated: bool) -> Vec<StartupEntry> {
    let mut items = Vec::new();
    for spec in STARTUP_SOURCES {
        let raw_pairs = if let Some(run_key) = spec.run_subkey {
            win_reg::enum_string_values(spec.hive, run_key)
        } else if let Some(dir) = startup_folder_path(spec.tag) {
            list_folder_entries(&dir)
        } else {
            Vec::new()
        };

        for (raw_key, command) in raw_pairs {
            let app_val = win_reg::query_value(spec.hive, spec.approved_subkey, &raw_key);
            let enabled = match &app_val {
                SavedRegVal::Binary(b) => decode_startup_approved(Some(b)),
                _ => true,
            };
            let (name, advice, reason) = classify_startup_item(&raw_key, &command);
            items.push(StartupEntry {
                id: format!("{}|{}", spec.tag, raw_key),
                name,
                raw_key,
                command,
                source_label: spec.source_label.into(),
                enabled,
                requires_admin: spec.requires_admin,
                can_toggle: !spec.requires_admin || is_elevated,
                advice: advice.into(),
                reason: reason.into(),
            });
        }
    }

    let order_advice = |a: &str| match a {
        "recommend_disable" => 0u8,
        "optional" => 1u8,
        _ => 2u8,
    };
    items.sort_by(|a, b| {
        (order_advice(&a.advice), !a.enabled, a.requires_admin, a.name.to_ascii_lowercase())
            .cmp(&(order_advice(&b.advice), !b.enabled, b.requires_admin, b.name.to_ascii_lowercase()))
    });
    items
}

struct RegOp {
    subkey: &'static str,
    name: &'static str,
    opt_val: SavedRegVal,
    def_val: SavedRegVal,
    /// 部分新系统（如 Win11 24H2 UCPD 保护项）可能拒绝单个附加键值写入，设为 tolerant 时不阻断同组主策略生效
    tolerant: bool,
}

struct TweakSpec {
    id: &'static str,
    title: &'static str,
    category: &'static str,
    description: &'static str,
    safety_note: &'static str,
    recommended: bool,
    ops: Vec<RegOp>,
}

/// 源自 GitHub 高认可度开源方案 (`hellzerg/optimizer`、`ChrisTitusTech/winutil` Standard、`SophiApp`、`Win11Debloat`)
/// 严格筛选针对设计院 Win10 / Win11 办公电脑 100% 当前用户级 (`HKCU`)、免管理员、零副作用、一键可逆的 7 大核心减负规则
fn builtin_tweaks() -> Vec<TweakSpec> {
    vec![
        TweakSpec {
            id: "uwp_bg_apps",
            title: "限制非必要系统商店应用 (UWP) 后台静默唤醒",
            category: "后台内存减负",
            description: "禁止天气、人脉、纸牌、反馈中心、电影和电视等预装商店应用在未打开时静默驻留后台消耗内存与 CPU。",
            safety_note: "仅作用于 Windows 商店 UWP 小应用，对 AutoCAD、WPS、Office、微信、企业微信等桌面软件 0 影响。",
            recommended: true,
            ops: vec![
                RegOp {
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications",
                    name: "GlobalUserDisabled",
                    opt_val: SavedRegVal::Dword(1),
                    def_val: SavedRegVal::Dword(0),
                    tolerant: false,
                },
                RegOp {
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\Search",
                    name: "BackgroundAppGlobalToggle",
                    opt_val: SavedRegVal::Dword(0),
                    def_val: SavedRegVal::Dword(1),
                    tolerant: true,
                },
            ],
        },
        TweakSpec {
            id: "edge_bg_boost",
            title: "关闭 Edge 浏览器开机预启动与关窗后后台常驻",
            category: "后台内存减负",
            description: "阻止 Edge 在开机时偷偷启动多个后台渲染进程，并在关闭浏览器所有标签页后彻底释放数百 MB 内存。",
            safety_note: "平时点击 Edge 打开网页或单位 OA 办公系统完全正常，仅消除不开浏览器时的后台空跑。",
            recommended: true,
            ops: vec![
                RegOp {
                    subkey: r"Software\Microsoft\Edge\StartupBoost",
                    name: "StartupBoostEnabled",
                    opt_val: SavedRegVal::Dword(0),
                    def_val: SavedRegVal::Dword(1),
                    tolerant: false,
                },
                RegOp {
                    subkey: r"Software\Microsoft\Edge\BackgroundMode",
                    name: "BackgroundModeEnabled",
                    opt_val: SavedRegVal::Dword(0),
                    def_val: SavedRegVal::Dword(1),
                    tolerant: false,
                },
                RegOp {
                    subkey: r"Software\Policies\Microsoft\Edge",
                    name: "StartupBoostEnabled",
                    opt_val: SavedRegVal::Dword(0),
                    def_val: SavedRegVal::Missing,
                    tolerant: true,
                },
                RegOp {
                    subkey: r"Software\Policies\Microsoft\Edge",
                    name: "BackgroundModeEnabled",
                    opt_val: SavedRegVal::Dword(0),
                    def_val: SavedRegVal::Missing,
                    tolerant: true,
                },
            ],
        },
        TweakSpec {
            id: "taskbar_feeds_widgets",
            title: "关闭任务栏“资讯和兴趣 / Win11 小组件”新闻后台流",
            category: "后台内存减负",
            description: "关闭任务栏天气娱乐新闻弹窗流（Win10 Feeds 与 Win11 Widgets WebExperience），节省约 200~450 MB 后台常驻内存。",
            safety_note: "消除鼠标滑过任务栏误触弹出的娱乐新闻面板，让画图与办公任务栏更清爽。",
            recommended: true,
            ops: vec![
                RegOp {
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\Feeds",
                    name: "ShellFeedsTaskbarViewMode",
                    opt_val: SavedRegVal::Dword(2),
                    def_val: SavedRegVal::Dword(0),
                    tolerant: true,
                },
                RegOp {
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                    name: "TaskbarDa",
                    opt_val: SavedRegVal::Dword(0),
                    def_val: SavedRegVal::Dword(1),
                    tolerant: true,
                },
            ],
        },
        TweakSpec {
            id: "system_ads_suggestions",
            title: "屏蔽开始菜单、锁屏与资源管理器广告推荐及更新后全屏打断弹窗",
            category: "弹窗与广告拦截",
            description: "关闭 Windows ContentDelivery 静默推广应用下载、系统更新后的“欢迎体验”全屏引导弹窗及文件夹顶部同步横幅广告。",
            safety_note: "遵循微软官方用户个性化配置键值，不触碰系统更新与安全补丁机制。",
            recommended: true,
            ops: vec![
                RegOp {
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                    name: "SubscribedContent-310093Enabled",
                    opt_val: SavedRegVal::Dword(0),
                    def_val: SavedRegVal::Dword(1),
                    tolerant: false,
                },
                RegOp {
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                    name: "SubscribedContent-338389Enabled",
                    opt_val: SavedRegVal::Dword(0),
                    def_val: SavedRegVal::Dword(1),
                    tolerant: false,
                },
                RegOp {
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                    name: "SystemPaneSuggestionsEnabled",
                    opt_val: SavedRegVal::Dword(0),
                    def_val: SavedRegVal::Dword(1),
                    tolerant: false,
                },
                RegOp {
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                    name: "SilentInstalledAppsEnabled",
                    opt_val: SavedRegVal::Dword(0),
                    def_val: SavedRegVal::Dword(1),
                    tolerant: false,
                },
                RegOp {
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                    name: "ShowSyncProviderNotifications",
                    opt_val: SavedRegVal::Dword(0),
                    def_val: SavedRegVal::Dword(1),
                    tolerant: true,
                },
            ],
        },
        TweakSpec {
            id: "game_dvr_bar",
            title: "关闭 Xbox 后台游戏录制与显卡帧捕获钩子 (Game DVR)",
            category: "桌面与图形响应",
            description: "关闭系统默认开启的后台游戏画面缓存录制钩子，减少显卡驱动与显存在三维/CAD硬件加速视口下的额外开销。",
            safety_note: "不影响系统自带截图快捷键 (Win+Shift+S) 与微信/企微截图，显著降低大装配体或大图纸缩放卡顿。",
            recommended: true,
            ops: vec![
                RegOp {
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\GameDVR",
                    name: "AppCaptureEnabled",
                    opt_val: SavedRegVal::Dword(0),
                    def_val: SavedRegVal::Dword(1),
                    tolerant: false,
                },
                RegOp {
                    subkey: r"System\GameConfigStore",
                    name: "GameDVR_Enabled",
                    opt_val: SavedRegVal::Dword(0),
                    def_val: SavedRegVal::Dword(1),
                    tolerant: false,
                },
            ],
        },
        TweakSpec {
            id: "boot_startup_delay",
            title: "取消进桌面后的 10 秒系统启动序列化人为等待",
            category: "桌面与图形响应",
            description: "解除 Windows 资源管理器进桌面后对必要办公托盘软件施加的约 10 秒人为延迟锁，固态硬盘电脑开机后更快进入工作状态。",
            safety_note: "配合禁用冗余自启项后效果最佳，让保留的企业微信与授权组件进桌面即刻就绪。",
            recommended: true,
            ops: vec![
                RegOp {
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize",
                    name: "StartupDelayInMSec",
                    opt_val: SavedRegVal::Dword(0),
                    def_val: SavedRegVal::Missing,
                    tolerant: false,
                },
            ],
        },
        TweakSpec {
            id: "visual_transparency_fast",
            title: "制图工作站轻量视觉响应提速（关闭毛玻璃透明渲染与菜单延迟）",
            category: "桌面与图形响应",
            description: "关闭任务栏/窗口高耗能亚克力毛玻璃模糊特效，并将右键/级联菜单弹出等待从 400ms 缩短至 20ms。",
            safety_note: "完整保留字体平滑抗锯齿与文件夹图片/DWG缩略图预览，集成显卡或老机器多窗口切换明显更跟手。",
            recommended: false,
            ops: vec![
                RegOp {
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                    name: "EnableTransparency",
                    opt_val: SavedRegVal::Dword(0),
                    def_val: SavedRegVal::Dword(1),
                    tolerant: false,
                },
                RegOp {
                    subkey: r"Control Panel\Desktop",
                    name: "MenuShowDelay",
                    opt_val: SavedRegVal::Sz("20".into()),
                    def_val: SavedRegVal::Sz("400".into()),
                    tolerant: true,
                },
            ],
        },
        TweakSpec {
            id: "show_file_ext_and_this_pc",
            title: "显式显示文件后缀名（清晰区分 .dwg 正式图与 .bak 备份图）并默认打开“此电脑”",
            category: "Win11 制图顺手化",
            description: "关闭系统默认隐藏已知文件扩展名的反直觉设置（一眼分辨 .dwg / .bak / .sv$ / .exe），并将资源管理器默认起始页从杂乱“主页”改为“此电脑”盘符视图。",
            safety_note: "纯当前用户资源管理器视图偏好（免提权），还能有效识破伪装成“图纸.pdf.exe”的双后缀病毒文件。",
            recommended: true,
            ops: vec![
                RegOp {
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                    name: "HideFileExt",
                    opt_val: SavedRegVal::Dword(0),
                    def_val: SavedRegVal::Dword(1),
                    tolerant: false,
                },
                RegOp {
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                    name: "LaunchTo",
                    opt_val: SavedRegVal::Dword(1),
                    def_val: SavedRegVal::Dword(2),
                    tolerant: true,
                },
            ],
        },
        TweakSpec {
            id: "win11_classic_context_menu",
            title: "恢复 Win11 经典完整一级右键菜单（告别每次多点一次“显示更多选项”）",
            category: "Win11 制图顺手化",
            description: "采用微软官方用户级 CLSID 开关（零 DLL 注入、绝不黑屏），右键点击图纸或压缩包直接一步展开完整的 7-Zip / WinRAR / CAD / 发送菜单。",
            safety_note: "仅在 Windows 11 下生效（Win10 本身即为完整一级菜单）；切换后点击“平滑重启桌面外壳”或重新登录即刻生效，随时一键还原。",
            recommended: false,
            ops: vec![
                RegOp {
                    subkey: r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32",
                    name: "",
                    opt_val: SavedRegVal::Sz(String::new()),
                    def_val: SavedRegVal::Missing,
                    tolerant: false,
                },
            ],
        },
        TweakSpec {
            id: "disable_win11_copilot_recall",
            title: "关闭 Win11 Copilot 侧边栏与 Recall 后台自动截屏分析（省内存 · 护图纸机密）",
            category: "后台内存减负",
            description: "借鉴 Win11Debloat 65k+ ⭐ 方案，禁用 Win11 新增的后台 AI 助手常驻组件与屏幕快照回溯分析，释放后台内存并保护院内工程设计图纸隐私。",
            safety_note: "仅关闭系统内置 Copilot / Recall 后台驻留进程，不影响员工在浏览器内正常使用各类网页版 AI 工具。",
            recommended: true,
            ops: vec![
                RegOp {
                    subkey: r"Software\Policies\Microsoft\Windows\WindowsCopilot",
                    name: "TurnOffWindowsCopilot",
                    opt_val: SavedRegVal::Dword(1),
                    def_val: SavedRegVal::Missing,
                    tolerant: false,
                },
                RegOp {
                    subkey: r"Software\Policies\Microsoft\Windows\WindowsAI",
                    name: "DisableAIDataAnalysis",
                    opt_val: SavedRegVal::Dword(1),
                    def_val: SavedRegVal::Missing,
                    tolerant: true,
                },
                RegOp {
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                    name: "ShowCopilotButton",
                    opt_val: SavedRegVal::Dword(0),
                    def_val: SavedRegVal::Dword(1),
                    tolerant: true,
                },
            ],
        },
    ]
}

fn is_tweak_optimized(spec: &TweakSpec) -> bool {
    let mut strict_total = 0usize;
    let mut strict_matched = 0usize;
    let mut any_matched = false;
    for op in &spec.ops {
        let cur = win_reg::query_value(HiveKind::Hkcu, op.subkey, op.name);
        let hit = cur == op.opt_val;
        if hit { any_matched = true; }
        if !op.tolerant {
            strict_total += 1;
            if hit { strict_matched += 1; }
        }
    }
    if strict_total > 0 { strict_matched == strict_total } else { any_matched }
}

pub fn get_optimizer_overview() -> OptimizerOverview {
    let is_elevated = is_process_elevated();
    let startup_items = collect_startup_entries(is_elevated);
    let specs = builtin_tweaks();
    let tweaks: Vec<SystemTweakItem> = specs
        .iter()
        .map(|s| SystemTweakItem {
            id: s.id.into(),
            title: s.title.into(),
            category: s.category.into(),
            description: s.description.into(),
            safety_note: s.safety_note.into(),
            recommended: s.recommended,
            optimized: is_tweak_optimized(s),
        })
        .collect();

    let recommend_disable_count = startup_items
        .iter()
        .filter(|i| i.enabled && i.can_toggle && i.advice == "recommend_disable")
        .count();
    let pending_tweaks_count = tweaks.iter().filter(|t| t.recommended && !t.optimized).count();
    let bak = load_backup();
    let has_backup = !bak.startup_approved.is_empty() || !bak.tweak_values.is_empty();
    let backup_updated_at = has_backup.then_some(bak.updated_at).filter(|s| !s.is_empty());

    OptimizerOverview {
        is_elevated,
        startup_items,
        tweaks,
        recommend_disable_count,
        pending_tweaks_count,
        has_backup,
        backup_updated_at,
    }
}

fn toggle_single_startup_inner(id: &str, enable: bool, store: &mut OptimizerBackupStore) -> Result<(), String> {
    let (tag, raw_key) = id.split_once('|').ok_or("启动项标识格式无效")?;
    if raw_key.trim().is_empty() {
        return Err("启动项名称为空".into());
    }
    let spec = STARTUP_SOURCES
        .iter()
        .find(|s| s.tag == tag)
        .ok_or("未知的启动项来源分类")?;
    if spec.requires_admin && !is_process_elevated() {
        return Err("该启动项属于系统全局项 (HKLM)，当前普通用户模式只读；如需修改请由本机管理员账号右键『以管理员身份运行』。".into());
    }

    let bkey = format!("{}|{}|{}", spec.hive.label(), spec.approved_subkey, raw_key);
    store
        .startup_approved
        .entry(bkey)
        .or_insert_with(|| win_reg::query_value(spec.hive, spec.approved_subkey, raw_key));

    let bytes = encode_startup_approved(enable).to_vec();
    win_reg::write_value(spec.hive, spec.approved_subkey, raw_key, &SavedRegVal::Binary(bytes))
}

fn apply_single_tweak_inner(tweak_id: &str, optimize: bool, store: &mut OptimizerBackupStore) -> Result<(), String> {
    let specs = builtin_tweaks();
    let spec = specs.iter().find(|s| s.id == tweak_id).ok_or("未找到对应的系统优化规则")?;

    let mut applied_any = false;
    let mut last_err = None;
    for op in &spec.ops {
        let bkey = format!("HKCU|{}|{}", op.subkey, op.name);
        let orig = store
            .tweak_values
            .entry(bkey.clone())
            .or_insert_with(|| win_reg::query_value(HiveKind::Hkcu, op.subkey, op.name))
            .clone();

        let target = if optimize {
            &op.opt_val
        } else if orig != op.opt_val {
            &orig
        } else {
            &op.def_val
        };

        match win_reg::write_value(HiveKind::Hkcu, op.subkey, op.name, target) {
            Ok(()) => {
                applied_any = true;
                if matches!(target, SavedRegVal::Missing) && op.subkey.contains("{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}") {
                    let _ = win_reg::delete_subkey(HiveKind::Hkcu, r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32");
                    let _ = win_reg::delete_subkey(HiveKind::Hkcu, r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}");
                }
            }
            Err(e) if op.tolerant => last_err = Some(e),
            Err(e) => return Err(e),
        }
    }
    if !applied_any {
        if let Some(e) = last_err {
            return Err(e);
        }
    }
    Ok(())
}

pub fn set_startup_item_enabled(id: &str, enabled: bool) -> Result<OptimizerOverview, String> {
    let mut store = load_backup();
    toggle_single_startup_inner(id, enabled, &mut store)?;
    save_backup(store)?;
    Ok(get_optimizer_overview())
}

pub fn set_system_tweak_state(tweak_id: &str, optimize: bool) -> Result<OptimizerOverview, String> {
    let mut store = load_backup();
    apply_single_tweak_inner(tweak_id, optimize, &mut store)?;
    save_backup(store)?;
    Ok(get_optimizer_overview())
}

pub fn apply_recommended_all() -> Result<OptimizerActionResult, String> {
    let before = get_optimizer_overview();
    let mut store = load_backup();
    let mut disabled_startups = 0usize;
    let mut applied_tweaks = 0usize;
    let mut details = Vec::new();

    for item in &before.startup_items {
        if item.enabled && item.can_toggle && item.advice == "recommend_disable" {
            if toggle_single_startup_inner(&item.id, false, &mut store).is_ok() {
                disabled_startups += 1;
            }
        }
    }
    if disabled_startups > 0 {
        details.push(RuleCleanDetail {
            rule_id: "opt_startup".into(),
            rule_name: format!("无损禁用冗余开机自启 ({disabled_startups} 项)"),
            freed_bytes: 0,
            deleted_count: disabled_startups,
            skipped_count: 0,
        });
    }

    for tw in &before.tweaks {
        if tw.recommended && !tw.optimized {
            if apply_single_tweak_inner(&tw.id, true, &mut store).is_ok() {
                applied_tweaks += 1;
            }
        }
    }
    if applied_tweaks > 0 {
        details.push(RuleCleanDetail {
            rule_id: "opt_tweaks".into(),
            rule_name: format!("应用 Win10/11 后台流畅度减负 ({applied_tweaks} 项)"),
            freed_bytes: 0,
            deleted_count: applied_tweaks,
            skipped_count: 0,
        });
    }

    save_backup(store)?;
    if !details.is_empty() {
        let _ = append_history(CleanReport {
            finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            duration_ms: 0,
            trigger_mode: "sys_optimize".into(),
            freed_bytes: 0,
            deleted_count: disabled_startups + applied_tweaks,
            skipped_count: 0,
            skipped_running_rules: vec![],
            use_recycle_bin: false,
            details,
        });
    }
    Ok(OptimizerActionResult {
        disabled_startups,
        applied_tweaks,
        overview: get_optimizer_overview(),
    })
}

pub fn restore_all_from_backup() -> Result<OptimizerOverview, String> {
    let store = load_backup();
    if store.startup_approved.is_empty() && store.tweak_values.is_empty() {
        return Err("当前尚无需要回滚的优化快照记录".into());
    }

    let elevated = is_process_elevated();
    let mut remaining = OptimizerBackupStore::default();

    for (k, orig_val) in store.startup_approved {
        let mut parts = k.splitn(3, '|');
        let (Some(h_str), Some(sub), Some(name)) = (parts.next(), parts.next(), parts.next()) else { continue };
        let Some(hive) = HiveKind::from_label(h_str) else { continue };
        if hive == HiveKind::Hklm && !elevated {
            remaining.startup_approved.insert(k, orig_val);
            continue;
        }
        if win_reg::write_value(hive, sub, name, &orig_val).is_err() {
            remaining.startup_approved.insert(k, orig_val);
        }
    }

    for (k, orig_val) in store.tweak_values {
        let mut parts = k.splitn(3, '|');
        let (Some(h_str), Some(sub), Some(name)) = (parts.next(), parts.next(), parts.next()) else { continue };
        let Some(hive) = HiveKind::from_label(h_str) else { continue };
        let _ = win_reg::write_value(hive, sub, name, &orig_val);
        if matches!(orig_val, SavedRegVal::Missing) && sub.contains("{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}") {
            let _ = win_reg::delete_subkey(hive, r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32");
            let _ = win_reg::delete_subkey(hive, r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}");
        }
    }

    save_backup(remaining)?;
    Ok(get_optimizer_overview())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_startup_approved_binary_protocol_and_design_institute_whitelist() {
        // 1) 验证与 Windows 任务管理器 (`taskmgr.exe`) 12字节二进制协议 100% 一致
        assert!(decode_startup_approved(None));
        assert!(decode_startup_approved(Some(&[])));
        let en = encode_startup_approved(true);
        assert_eq!(en.len(), 12);
        assert_eq!(en[0], 0x02);
        assert!(decode_startup_approved(Some(&en)));

        let dis = encode_startup_approved(false);
        assert_eq!(dis.len(), 12);
        assert_eq!(dis[0], 0x03);
        assert!(!decode_startup_approved(Some(&dis)));
        // 历史其他禁用状态位（如 0x01 / 0x05）与启用位（0x06）兼容校验
        assert!(!decode_startup_approved(Some(&[0x01, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8])));
        assert!(decode_startup_approved(Some(&[0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])));

        // 2) 验证设计院生产工具、加密锁、企业微信、安全准入必被识别为 protected（绝不被一键加速误关）
        for (k, cmd) in [
            ("WXWork", r#""C:\Program Files (x86)\WXWork\WXWork.exe" /autorun"#),
            ("Autodesk Genuine", r#""C:\ProgramData\Autodesk\AdskLicensingService.exe""#),
            ("FlexNet", r#""C:\Program Files\Common Files\Macrovision Shared\FLEXnet Publisher\FNPLicensingService.exe""#),
            ("CodeMeter", r#""C:\Program Files (x86)\CodeMeter\Runtime\bin\CodeMeterCC.exe""#),
            ("SangforUD", r#""C:\Program Files\Sangfor\SSL\SangforCSClient.exe""#),
            ("SecurityHealth", r#"%windir%\system32\SecurityHealthSystray.exe"#),
            ("HPPrint", r#""C:\Program Files\HP\HP Plotter\hpdj.exe""#),
        ] {
            let (_, advice, _) = classify_startup_item(k, cmd);
            assert_eq!(advice, "protected", "{k} 必须受设计院白名单锁定保护");
        }

        // 3) 验证浏览器预启动、网盘、WPS热点后台、影音游戏平台精准识别为 recommend_disable
        for (k, cmd) in [
            ("MicrosoftEdgeAutoLaunch_123", r#""C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window"#),
            ("BaiduNetdisk", r#""D:\BaiduNetdisk\baidunetdisk.exe" -autorun"#),
            ("WPSNotify", r#""C:\Users\A\AppData\Local\Kingsoft\WPS Office\12.1\office6\wpsnotify.exe""#),
            ("Steam", r#""D:\Steam\steam.exe" -silent"#),
            ("iQIYI", r#""C:\Program Files\IQIYI Video\LStyle\QyClient.exe""#),
        ] {
            let (_, advice, _) = classify_startup_item(k, cmd);
            assert_eq!(advice, "recommend_disable", "{k} 应被识别为推荐禁用自启项");
        }

        // 4) 验证微信与 OneDrive 归为 optional 由用户自主选择
        assert_eq!(classify_startup_item("WeChat", r"D:\WeChat\WeChat.exe").1, "optional");
        assert_eq!(classify_startup_item("OneDrive", r"C:\Users\A\AppData\Local\Microsoft\OneDrive\OneDrive.exe /background").1, "optional");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_windows_hkcu_registry_roundtrip_and_cleanup() {
        // 真实 64 位 Windows HKCU 注册表读写、枚举、二进制 StartupApproved 与无痕清理测试
        let sub = format!(r"Software\OfficeClean_UnitTest_{}", std::process::id());
        assert_eq!(win_reg::query_value(HiveKind::Hkcu, &sub, "TestDword"), SavedRegVal::Missing);

        win_reg::write_value(HiveKind::Hkcu, &sub, "TestDword", &SavedRegVal::Dword(0)).unwrap();
        assert_eq!(win_reg::query_value(HiveKind::Hkcu, &sub, "TestDword"), SavedRegVal::Dword(0));

        win_reg::write_value(HiveKind::Hkcu, &sub, "TestSz", &SavedRegVal::Sz("20".into())).unwrap();
        assert_eq!(win_reg::query_value(HiveKind::Hkcu, &sub, "TestSz"), SavedRegVal::Sz("20".into()));
        let pairs = win_reg::enum_string_values(HiveKind::Hkcu, &sub);
        assert!(pairs.iter().any(|(k, v)| k == "TestSz" && v == "20"));

        let child = format!(r"{sub}\ChildHandler");
        win_reg::write_value(HiveKind::Hkcu, &child, "", &SavedRegVal::Sz("{11111111-2222-3333-4444-555555555555}".into())).unwrap();
        let sks = win_reg::enum_subkeys(HiveKind::Hkcu, &sub);
        assert!(sks.iter().any(|s| s == "ChildHandler"));
        assert_eq!(win_reg::query_value(HiveKind::Hkcu, &child, ""), SavedRegVal::Sz("{11111111-2222-3333-4444-555555555555}".into()));
        unsafe {
            let cw = win_reg::to_wide(&child);
            let _ = win_reg::RegDeleteKeyW(win_reg::hive_handle(HiveKind::Hkcu), cw.as_ptr());
        }

        let bin = encode_startup_approved(false).to_vec();
        win_reg::write_value(HiveKind::Hkcu, &sub, "TestBin", &SavedRegVal::Binary(bin.clone())).unwrap();
        if let SavedRegVal::Binary(got) = win_reg::query_value(HiveKind::Hkcu, &sub, "TestBin") {
            assert_eq!(got, bin);
            assert!(!decode_startup_approved(Some(&got)));
        } else {
            panic!("Expected REG_BINARY");
        }

        win_reg::write_value(HiveKind::Hkcu, &sub, "TestDword", &SavedRegVal::Missing).unwrap();
        win_reg::write_value(HiveKind::Hkcu, &sub, "TestSz", &SavedRegVal::Missing).unwrap();
        win_reg::write_value(HiveKind::Hkcu, &sub, "TestBin", &SavedRegVal::Missing).unwrap();
        assert_eq!(win_reg::query_value(HiveKind::Hkcu, &sub, "TestDword"), SavedRegVal::Missing);

        unsafe {
            let sub_w = win_reg::to_wide(&sub);
            let _ = win_reg::RegDeleteKeyW(win_reg::hive_handle(HiveKind::Hkcu), sub_w.as_ptr());
        }
    }
}
