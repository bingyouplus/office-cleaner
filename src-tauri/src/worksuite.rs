use crate::deepcare::run_elevated_exe_sync;
use crate::models::{
    atomic_write_json, resolve_data_dir, AssocCandidateApp, DpiFixItem, FileAssocItem,
    HostsShieldStatus, LanPrintShareStatus, UsbDriveInfo, UsbRescueReport, WinUpdateGuardStatus,
};
#[cfg(target_os = "windows")]
use crate::optimizer::{win_reg, HiveKind, SavedRegVal};
use crate::rogue_guard::{is_exe_ifeo_blocked_by_us, load_active_feed};
use crate::system::{clean_exe_path, is_process_elevated};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const HOSTS_MARKER_BEGIN: &str = "# === BEGIN OFFICECLEAN SHIELD (DO NOT EDIT) ===";
const HOSTS_MARKER_END: &str = "# === END OFFICECLEAN SHIELD ===";

#[cfg(target_os = "windows")]
const PRINT_CTRL_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Control\Print";
#[cfg(target_os = "windows")]
const PRINT_RPC_POLICY_SUBKEY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC";
#[cfg(target_os = "windows")]
const PRINT_POLICY_SUBKEY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\Printers";
#[cfg(target_os = "windows")]
const SMB_POLICY_SUBKEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation";
#[cfg(target_os = "windows")]
const SMB_PARAM_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters";

#[cfg(target_os = "windows")]
const WU_AU_POLICY_SUBKEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
#[cfg(target_os = "windows")]
const WU_BASE_POLICY_SUBKEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
#[cfg(target_os = "windows")]
const WU_UX_SETTINGS_SUBKEY: &str = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings";
#[cfg(target_os = "windows")]
const APPCOMPAT_LAYERS_SUBKEY: &str = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers";

// ============================================================================
// 0. 统一系统级 (HKLM / Hosts / Spooler) 免脚本直写提权调度器 (--apply-worksuite)
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorksuiteElevationPayload {
    /// Some(true) = 一键打通局域网共享打图机与 Win11 NAS 共享盘；Some(false) = 还原系统默认策略
    #[serde(default)]
    pub lan_print_share: Option<bool>,
    /// Windows 更新护图锁：(no_auto_reboot, lock_gpu_drivers, pause_days: Option<u32>)
    #[serde(default)]
    pub wu_no_auto_reboot: Option<bool>,
    #[serde(default)]
    pub wu_lock_gpu_drivers: Option<bool>,
    #[serde(default)]
    pub wu_pause_days: Option<u32>,
    /// Some(true) = 开启/刷新 Hosts 广告与遥测域名净网盾；Some(false) = 移除净网区块还原原状
    #[serde(default)]
    pub hosts_enable: Option<bool>,
    #[serde(default)]
    pub hosts_domains: Vec<String>,
}

#[cfg(target_os = "windows")]
fn run_hidden_cmd(prog: &str, args: &[&str]) {
    use std::os::windows::process::CommandExt;
    let _ = std::process::Command::new(prog)
        .args(args)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .status();
}

pub fn execute_worksuite_elevation_direct(payload: &WorksuiteElevationPayload) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        // 1. 局域网共享打图机 (0x0000011b / 0x00000709 / 0x00000bc4) & Win11 24H2 内网共享图纸盘打通
        if let Some(apply_fix) = payload.lan_print_share {
            if apply_fix {
                // 修复 0x0000011b (RPC 隐私认证级别不兼容)
                win_reg::write_value(HiveKind::Hklm, PRINT_CTRL_SUBKEY, "RpcAuthnLevelPrivacyEnabled", &SavedRegVal::Dword(0))?;
                // 修复 Win11 22H2~24H2 0x00000709 / 0x00000bc4 (启用命名管道 RPC 协议与驱动拷贝兼容)
                let _ = win_reg::write_value(HiveKind::Hklm, PRINT_RPC_POLICY_SUBKEY, "RpcUseNamedPipeProtocol", &SavedRegVal::Dword(1));
                let _ = win_reg::write_value(HiveKind::Hklm, PRINT_RPC_POLICY_SUBKEY, "RpcProtocols", &SavedRegVal::Dword(0x7));
                let _ = win_reg::write_value(HiveKind::Hklm, PRINT_POLICY_SUBKEY, "CopyFilesPolicy", &SavedRegVal::Dword(1));
                // 修复 Win11 24H2 无法访问院内老 NAS 图纸服务器 / 部门匿名共享盘
                win_reg::write_value(HiveKind::Hklm, SMB_POLICY_SUBKEY, "AllowInsecureGuestAuth", &SavedRegVal::Dword(1))?;
                let _ = win_reg::write_value(HiveKind::Hklm, SMB_PARAM_SUBKEY, "AllowInsecureGuestAuth", &SavedRegVal::Dword(1));
                let _ = win_reg::write_value(HiveKind::Hklm, SMB_PARAM_SUBKEY, "RequireSecuritySignature", &SavedRegVal::Dword(0));
            } else {
                let _ = win_reg::write_value(HiveKind::Hklm, PRINT_CTRL_SUBKEY, "RpcAuthnLevelPrivacyEnabled", &SavedRegVal::Missing);
                let _ = win_reg::write_value(HiveKind::Hklm, PRINT_RPC_POLICY_SUBKEY, "RpcUseNamedPipeProtocol", &SavedRegVal::Missing);
                let _ = win_reg::write_value(HiveKind::Hklm, PRINT_RPC_POLICY_SUBKEY, "RpcProtocols", &SavedRegVal::Missing);
                let _ = win_reg::write_value(HiveKind::Hklm, PRINT_POLICY_SUBKEY, "CopyFilesPolicy", &SavedRegVal::Missing);
                let _ = win_reg::write_value(HiveKind::Hklm, SMB_POLICY_SUBKEY, "AllowInsecureGuestAuth", &SavedRegVal::Missing);
                let _ = win_reg::write_value(HiveKind::Hklm, SMB_PARAM_SUBKEY, "AllowInsecureGuestAuth", &SavedRegVal::Missing);
            }
            // 平滑重启打印后台处理服务使 RPC 策略无需重启电脑即刻生效
            run_hidden_cmd("net.exe", &["stop", "spooler"]);
            run_hidden_cmd("net.exe", &["start", "spooler"]);
        }

        // 2. Windows 更新「防半夜强行重启丢图锁 + 禁自动覆盖显卡驱动 + 封图冲刺期暂停更新」
        if let Some(no_reboot) = payload.wu_no_auto_reboot {
            if no_reboot {
                win_reg::write_value(HiveKind::Hklm, WU_AU_POLICY_SUBKEY, "NoAutoRebootWithLoggedOnUsers", &SavedRegVal::Dword(1))?;
            } else {
                let _ = win_reg::write_value(HiveKind::Hklm, WU_AU_POLICY_SUBKEY, "NoAutoRebootWithLoggedOnUsers", &SavedRegVal::Missing);
            }
        }
        if let Some(lock_drv) = payload.wu_lock_gpu_drivers {
            if lock_drv {
                win_reg::write_value(HiveKind::Hklm, WU_BASE_POLICY_SUBKEY, "ExcludeWUDriversInQualityUpdate", &SavedRegVal::Dword(1))?;
            } else {
                let _ = win_reg::write_value(HiveKind::Hklm, WU_BASE_POLICY_SUBKEY, "ExcludeWUDriversInQualityUpdate", &SavedRegVal::Missing);
            }
        }
        if let Some(days) = payload.wu_pause_days {
            if days == 0 {
                for k in [
                    "PauseFeatureUpdatesStartTime",
                    "PauseFeatureUpdatesEndTime",
                    "PauseQualityUpdatesStartTime",
                    "PauseQualityUpdatesEndTime",
                    "PauseUpdatesExpiryTime",
                ] {
                    let _ = win_reg::write_value(HiveKind::Hklm, WU_UX_SETTINGS_SUBKEY, k, &SavedRegVal::Missing);
                }
            } else {
                let clamped = days.min(365);
                let now_utc = Utc::now();
                let end_utc = now_utc + Duration::days(clamped as i64);
                let start_iso = now_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string();
                let end_iso = end_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string();
                let _ = win_reg::write_value(HiveKind::Hklm, WU_UX_SETTINGS_SUBKEY, "FlightSettingsMaxPauseDays", &SavedRegVal::Dword(365));
                win_reg::write_value(HiveKind::Hklm, WU_UX_SETTINGS_SUBKEY, "PauseFeatureUpdatesStartTime", &SavedRegVal::Sz(start_iso.clone()))?;
                win_reg::write_value(HiveKind::Hklm, WU_UX_SETTINGS_SUBKEY, "PauseFeatureUpdatesEndTime", &SavedRegVal::Sz(end_iso.clone()))?;
                win_reg::write_value(HiveKind::Hklm, WU_UX_SETTINGS_SUBKEY, "PauseQualityUpdatesStartTime", &SavedRegVal::Sz(start_iso))?;
                win_reg::write_value(HiveKind::Hklm, WU_UX_SETTINGS_SUBKEY, "PauseQualityUpdatesEndTime", &SavedRegVal::Sz(end_iso.clone()))?;
                win_reg::write_value(HiveKind::Hklm, WU_UX_SETTINGS_SUBKEY, "PauseUpdatesExpiryTime", &SavedRegVal::Sz(end_iso))?;
            }
        }

        // 3. 系统级 Hosts 广告/遥测域名净网盾（原地读写保留 NTFS NETWORK SERVICE 权限，100% 不动院内 OA/内网条目！）
        if let Some(enable_hosts) = payload.hosts_enable {
            let hosts_path = system_hosts_path();
            apply_hosts_shield_to_file(&hosts_path, enable_hosts, &payload.hosts_domains)?;
            run_hidden_cmd("ipconfig.exe", &["/flushdns"]);
        }

        return Ok(());
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = payload;
        Err("仅支持 Windows 系统".into())
    }
}

pub fn run_headless_worksuite_apply(payload_path: &str) {
    if let Ok(raw) = fs::read_to_string(payload_path) {
        if let Ok(payload) = serde_json::from_str::<WorksuiteElevationPayload>(&raw) {
            let _ = execute_worksuite_elevation_direct(&payload);
        }
    }
}

fn dispatch_worksuite_elevation(payload: &WorksuiteElevationPayload) -> Result<(), String> {
    if is_process_elevated() {
        return execute_worksuite_elevation_direct(payload);
    }
    let exe = clean_exe_path();
    if exe.is_empty() {
        return Err("无法定位当前程序路径执行管理员授权写入".into());
    }
    let json_path = resolve_data_dir().0.join(format!(".worksuite_batch_{}.json", std::process::id()));
    atomic_write_json(&json_path, payload)?;
    let params = format!("--apply-worksuite \"{}\"", json_path.display());
    let res = run_elevated_exe_sync(&exe, &params, 25_000);
    let _ = fs::remove_file(&json_path);
    res?;
    Ok(())
}

// ============================================================================
// 1. 局域网共享打图机报错 (0x0000011b / 709 / bc4) & Win11 内网图纸共享盘一键打通
// ============================================================================

pub fn get_lan_print_share_status() -> LanPrintShareStatus {
    #[cfg(target_os = "windows")]
    {
        let print_rpc_fixed = matches!(
            win_reg::query_value(HiveKind::Hklm, PRINT_CTRL_SUBKEY, "RpcAuthnLevelPrivacyEnabled"),
            SavedRegVal::Dword(0)
        );
        let smb_nas_unlocked = matches!(
            win_reg::query_value(HiveKind::Hklm, SMB_POLICY_SUBKEY, "AllowInsecureGuestAuth"),
            SavedRegVal::Dword(1)
        ) || matches!(
            win_reg::query_value(HiveKind::Hklm, SMB_PARAM_SUBKEY, "AllowInsecureGuestAuth"),
            SavedRegVal::Dword(1)
        );

        let status_summary = match (print_rpc_fixed, smb_nas_unlocked) {
            (true, true) => "共享打图机防报错 (11b/709/bc4) 与 Win11 内网图纸共享盘兼容策略均已打通".into(),
            (true, false) => "共享打图机兼容已开启；Win11 匿名 NAS 共享盘尚未放行".into(),
            (false, true) => "内网 NAS 共享盘已放行；共享打图机 11b/709 防报错尚未开启".into(),
            (false, false) => "当前为 Windows 默认严格限制模式（若遇连不上部门共享打图机或老 NAS 图纸盘，可一键打通）".into(),
        };
        return LanPrintShareStatus {
            print_rpc_fixed,
            smb_nas_unlocked,
            status_summary,
        };
    }
    #[cfg(not(target_os = "windows"))]
    {
        LanPrintShareStatus {
            print_rpc_fixed: false,
            smb_nas_unlocked: false,
            status_summary: "仅在 Windows 环境检测".into(),
        }
    }
}

pub fn set_lan_print_share_fix(enable: bool) -> Result<LanPrintShareStatus, String> {
    let payload = WorksuiteElevationPayload {
        lan_print_share: Some(enable),
        ..Default::default()
    };
    dispatch_worksuite_elevation(&payload)?;
    Ok(get_lan_print_share_status())
}

// ============================================================================
// 2. Windows 更新「防半夜强行重启丢图锁 + 禁自动覆盖显卡驱动 + 封图冲刺期暂停更新」
// ============================================================================

pub fn get_win_update_guard_status() -> WinUpdateGuardStatus {
    #[cfg(target_os = "windows")]
    {
        let no_auto_reboot = matches!(
            win_reg::query_value(HiveKind::Hklm, WU_AU_POLICY_SUBKEY, "NoAutoRebootWithLoggedOnUsers"),
            SavedRegVal::Dword(1)
        );
        let lock_gpu_drivers = matches!(
            win_reg::query_value(HiveKind::Hklm, WU_BASE_POLICY_SUBKEY, "ExcludeWUDriversInQualityUpdate"),
            SavedRegVal::Dword(1)
        );

        let raw_end = match win_reg::query_value(HiveKind::Hklm, WU_UX_SETTINGS_SUBKEY, "PauseUpdatesExpiryTime") {
            SavedRegVal::Sz(s) if !s.trim().is_empty() => s,
            _ => match win_reg::query_value(HiveKind::Hklm, WU_UX_SETTINGS_SUBKEY, "PauseQualityUpdatesEndTime") {
                SavedRegVal::Sz(s) => s,
                _ => String::new(),
            },
        };

        let mut paused_until = String::new();
        let mut is_paused = false;
        if raw_end.len() >= 10 {
            let date_part = &raw_end[..10];
            let today_utc = Utc::now().format("%Y-%m-%d").to_string();
            if date_part > today_utc.as_str() {
                is_paused = true;
                paused_until = date_part.to_string();
            }
        }

        return WinUpdateGuardStatus {
            no_auto_reboot,
            lock_gpu_drivers,
            paused_until,
            is_paused,
        };
    }
    #[cfg(not(target_os = "windows"))]
    {
        WinUpdateGuardStatus {
            no_auto_reboot: false,
            lock_gpu_drivers: false,
            paused_until: String::new(),
            is_paused: false,
        }
    }
}

pub fn set_win_update_guard(
    no_auto_reboot: Option<bool>,
    lock_gpu_drivers: Option<bool>,
    pause_days: Option<u32>,
) -> Result<WinUpdateGuardStatus, String> {
    let payload = WorksuiteElevationPayload {
        wu_no_auto_reboot: no_auto_reboot,
        wu_lock_gpu_drivers: lock_gpu_drivers,
        wu_pause_days: pause_days,
        ..Default::default()
    };
    dispatch_worksuite_elevation(&payload)?;
    Ok(get_win_update_guard_status())
}

// ============================================================================
// 3. U 盘「晒图店快捷方式病毒急救」& 被隐藏图纸原位找回 + autorun.inf 免疫接种
// ============================================================================

#[cfg(target_os = "windows")]
mod win_fs_attr {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    pub const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
    pub const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
    pub const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
    pub const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
    pub const DRIVE_REMOVABLE: u32 = 2;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileAttributesW(lp_file_name: *const u16) -> u32;
        fn SetFileAttributesW(lp_file_name: *const u16, dw_file_attributes: u32) -> i32;
        fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
    }

    fn to_wide(p: &Path) -> Vec<u16> {
        OsStr::new(p).encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn get_attrs(p: &Path) -> Option<u32> {
        let w = to_wide(p);
        let a = unsafe { GetFileAttributesW(w.as_ptr()) };
        if a == INVALID_FILE_ATTRIBUTES { None } else { Some(a) }
    }

    pub fn set_attrs(p: &Path, attrs: u32) -> bool {
        let w = to_wide(p);
        unsafe { SetFileAttributesW(w.as_ptr(), attrs) != 0 }
    }

    pub fn clear_readonly(p: &Path) {
        if let Some(a) = get_attrs(p) {
            if (a & FILE_ATTRIBUTE_READONLY) != 0 {
                let _ = set_attrs(p, a & !FILE_ATTRIBUTE_READONLY);
            }
        }
    }

    pub fn drive_type(root: &Path) -> u32 {
        let w = to_wide(root);
        unsafe { GetDriveTypeW(w.as_ptr()) }
    }
}

fn is_usb_immunized(root: &Path) -> bool {
    let autorun = root.join("autorun.inf");
    autorun.is_dir() && autorun.join("OfficeClean_USB防毒免疫盾_请勿删除.txt").exists()
}

pub fn list_removable_usb_drives() -> Vec<UsbDriveInfo> {
    use sysinfo::Disks;
    let sys_drive = std::env::var("SystemDrive")
        .unwrap_or_else(|_| "C:".into())
        .to_ascii_uppercase();

    let disks = Disks::new_with_refreshed_list();
    let mut out = Vec::new();
    for d in disks.list() {
        let mp = d.mount_point();
        let mp_str = mp.to_string_lossy().to_string();
        let mp_up = mp_str.to_ascii_uppercase();
        if mp_up.starts_with(&sys_drive) || mp_up.starts_with("C:") {
            continue;
        }
        let is_usb = {
            #[cfg(target_os = "windows")]
            {
                d.is_removable() || win_fs_attr::drive_type(mp) == win_fs_attr::DRIVE_REMOVABLE
            }
            #[cfg(not(target_os = "windows"))]
            {
                d.is_removable()
            }
        };
        if !is_usb {
            continue;
        }
        let name = d.name().to_string_lossy().trim().to_string();
        out.push(UsbDriveInfo {
            mount_point: mp_str.clone(),
            label: if name.is_empty() { format!("移动存储 ({})", mp_str.trim_end_matches('\\')) } else { format!("{name} ({})", mp_str.trim_end_matches('\\')) },
            total_bytes: d.total_space(),
            available_bytes: d.available_space(),
            immunized: is_usb_immunized(mp),
        });
    }
    out
}

fn is_system_volume_meta_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "system volume information"
            | "$recycle.bin"
            | "recycler"
            | "recycled"
            | ".trashes"
            | ".spotlight-v100"
            | ".fseventsd"
            | "found.000"
            | "found.001"
            | "autorun.inf"
    )
}

/// 解析 `.lnk` 快捷方式二进制字节：仅当确认其属于「同名文件夹伪装蠕虫」或「调用 cmd/powershell/wscript/mshta/vbs 恶意脚本解释器」时才判定为病毒快捷方式！
pub fn is_malicious_worm_lnk(lnk_path: &Path, parent_dir: &Path) -> bool {
    let stem = lnk_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

    // 特征 1：U 盘同级目录下存在一个被隐藏的同名真实文件夹（100% 经典图文店同名文件夹快捷方式病毒！）
    if !stem.is_empty() && parent_dir.join(&stem).is_dir() {
        return true;
    }

    let Ok(mut f) = fs::File::open(lnk_path) else { return false };
    let mut buf = Vec::with_capacity(16384);
    let _ = (&mut f).take(65536).read_to_end(&mut buf);
    if buf.len() < 20 || &buf[..4] != &[0x4C, 0x00, 0x00, 0x00] {
        return false;
    }

    // 同时提取 ASCII 与 UTF-16LE 可打印文本检查快捷方式指向的目标命令行
    let mut text_low = String::with_capacity(buf.len());
    for &b in &buf {
        if (0x20..=0x7E).contains(&b) {
            text_low.push((b as char).to_ascii_lowercase());
        }
    }
    let u16s: Vec<u16> = buf
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .filter(|&u| (0x0020..=0x007E).contains(&u))
        .collect();
    text_low.push(' ');
    text_low.push_str(&String::from_utf16_lossy(&u16s).to_ascii_lowercase());

    const WORM_LAUNCHERS: &[&str] = &[
        "cmd.exe", "\\cmd ", "powershell", "pwsh.exe", "wscript", "cscript",
        "mshta", "rundll32", "regsvr32", ".vbs", ".vbe", ".wsf", ".jse", "recycler\\",
    ];
    WORM_LAUNCHERS.iter().any(|&kw| text_low.contains(kw))
}

fn strip_hidden_system_attr_if_needed(path: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        if let Some(attrs) = win_fs_attr::get_attrs(path) {
            let mask = win_fs_attr::FILE_ATTRIBUTE_HIDDEN | win_fs_attr::FILE_ATTRIBUTE_SYSTEM;
            if (attrs & mask) != 0 {
                let mut next = attrs & !mask;
                if next == 0 {
                    next = 0x80; // FILE_ATTRIBUTE_NORMAL
                }
                return win_fs_attr::set_attrs(path, next);
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = path;
    }
    false
}

fn safe_quarantine_worm_file(p: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        if let Some(a) = win_fs_attr::get_attrs(p) {
            let clean = a & !(win_fs_attr::FILE_ATTRIBUTE_READONLY | win_fs_attr::FILE_ATTRIBUTE_HIDDEN | win_fs_attr::FILE_ATTRIBUTE_SYSTEM);
            let _ = win_fs_attr::set_attrs(p, if clean == 0 { 0x80 } else { clean });
        }
    }
    trash::delete(p).is_ok() || fs::remove_file(p).is_ok()
}

fn to_win_verbatim_path(p: &Path) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let s = p.to_string_lossy();
        if s.starts_with(r"\\?\") || s.starts_with(r"\\.\") {
            return p.to_path_buf();
        }
        if let Some(rest) = s.strip_prefix(r"\\") {
            return PathBuf::from(format!(r"\\?\UNC\{rest}"));
        }
        if p.is_absolute() {
            return PathBuf::from(format!(r"\\?\{s}"));
        }
    }
    p.to_path_buf()
}

pub fn rescue_usb_directory_inner(root: &Path, immunize: bool) -> Result<UsbRescueReport, String> {
    if !root.is_dir() {
        return Err("所选 U 盘或移动盘路径不存在或已拔出".into());
    }

    let mut unhidden_folders = 0usize;
    let mut unhidden_files = 0usize;
    let mut quarantined_malicious_lnks = 0usize;
    let mut quarantined_worm_scripts = 0usize;
    let mut recovered_samples = Vec::new();

    // 第 1 步：清除根目录恶意 autorun.inf 文件（若为文件而非免疫目录）
    let autorun_path = root.join("autorun.inf");
    if autorun_path.is_file() && safe_quarantine_worm_file(&autorun_path) {
        quarantined_worm_scripts += 1;
    }

    // 第 2 步：扫描根目录条目（直接读取 DirEntry::file_type 并对尾随空格/句点目录启用 \\?\ NT Verbatim 路径穿透！）
    let entries: Vec<(PathBuf, Option<fs::FileType>)> = fs::read_dir(root)
        .map_err(|e| format!("无法读取存储盘目录: {e}"))?
        .filter_map(|e| e.ok().map(|x| {
            let ft = x.file_type().ok();
            (x.path(), ft)
        }))
        .collect();

    let mut nameless_seq = 1usize;
    for (entry_path, ft_opt) in entries {
        let fname = entry_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if fname.is_empty() || is_system_volume_meta_name(&fname) {
            continue;
        }
        let needs_verbatim = fname.ends_with(' ') || fname.ends_with('.');
        let safe_entry = if needs_verbatim {
            to_win_verbatim_path(&entry_path)
        } else {
            entry_path.clone()
        };
        let is_file = ft_opt.as_ref().map_or_else(|| safe_entry.is_file(), |t| t.is_file());
        let is_dir = ft_opt.as_ref().map_or_else(|| safe_entry.is_dir(), |t| t.is_dir());
        let fname_low = fname.to_ascii_lowercase();

        if is_file {
            if fname_low.ends_with(".lnk") && is_malicious_worm_lnk(&safe_entry, root) {
                if safe_quarantine_worm_file(&safe_entry) {
                    quarantined_malicious_lnks += 1;
                }
                continue;
            }
            if fname_low.ends_with(".vbs") || fname_low.ends_with(".vbe") || fname_low.ends_with(".wsf") {
                let is_hidden_script = {
                    #[cfg(target_os = "windows")]
                    {
                        win_fs_attr::get_attrs(&safe_entry).map_or(false, |a| {
                            (a & (win_fs_attr::FILE_ATTRIBUTE_HIDDEN | win_fs_attr::FILE_ATTRIBUTE_SYSTEM)) != 0
                        })
                    }
                    #[cfg(not(target_os = "windows"))]
                    {
                        fname_low.contains("worm") || fname_low.starts_with('.')
                    }
                };
                if is_hidden_script && safe_quarantine_worm_file(&safe_entry) {
                    quarantined_worm_scripts += 1;
                    continue;
                }
            }

            if strip_hidden_system_attr_if_needed(&safe_entry) {
                unhidden_files += 1;
                if recovered_samples.len() < 12 {
                    recovered_samples.push(fname);
                }
            }
        } else if is_dir {
            // 专治“无名空格文件夹”U盘蠕虫（同时穿透支持 \\?\ 尾随 ASCII 空格目录与 \u{00A0} / \u{3000} 特殊空白隐藏目录！）
            let mut active_dir = safe_entry;
            let mut display_name = fname.clone();
            if fname.chars().all(|c| c.is_whitespace() || c == '\u{00A0}' || c == '\u{3000}') {
                let _ = strip_hidden_system_attr_if_needed(&active_dir);
                let rescued_name = format!("已找回隐藏图纸目录_{nameless_seq}");
                nameless_seq += 1;
                let target_dir = root.join(&rescued_name);
                let target_rename = if needs_verbatim { to_win_verbatim_path(&target_dir) } else { target_dir.clone() };
                if !target_dir.exists() && fs::rename(&active_dir, &target_rename).is_ok() {
                    active_dir = target_dir;
                    display_name = rescued_name;
                    unhidden_folders += 1;
                    if recovered_samples.len() < 12 {
                        recovered_samples.push(format!("{display_name}/ (原无名隐藏夹)"));
                    }
                }
            } else if strip_hidden_system_attr_if_needed(&active_dir) {
                unhidden_folders += 1;
                if recovered_samples.len() < 12 {
                    recovered_samples.push(format!("{display_name}/"));
                }
            }

            // 穿透恢复一级子目录内部同样被病毒批量加上 +S +H 隐藏属性的图纸文件
            if let Ok(sub_entries) = fs::read_dir(&active_dir) {
                for sub in sub_entries.flatten() {
                    let sp = sub.path();
                    let sname = sp.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    if is_system_volume_meta_name(&sname) {
                        continue;
                    }
                    if sp.is_dir() {
                        if strip_hidden_system_attr_if_needed(&sp) {
                            unhidden_folders += 1;
                        }
                    } else if sp.is_file() {
                        if sname.to_ascii_lowercase().ends_with(".lnk") && is_malicious_worm_lnk(&sp, &active_dir) {
                            if safe_quarantine_worm_file(&sp) {
                                quarantined_malicious_lnks += 1;
                            }
                        } else if strip_hidden_system_attr_if_needed(&sp) {
                            unhidden_files += 1;
                        }
                    }
                }
            }
        }
    }

    // 第 3 步：建立防篡改 autorun.inf 免疫盾目录，防止下次去图文店打图再次感染自启病毒
    if immunize && !autorun_path.exists() {
        if fs::create_dir_all(&autorun_path).is_ok() {
            let guard_file = autorun_path.join("OfficeClean_USB防毒免疫盾_请勿删除.txt");
            let _ = fs::write(
                &guard_file,
                "此文件夹由「办公清道夫（粤建二院专用）」创建，用于占位免疫 U 盘 autorun.inf 自启蠕虫病毒，不占空间，请勿删除。\r\n",
            );
            #[cfg(target_os = "windows")]
            {
                let _ = win_fs_attr::set_attrs(
                    &autorun_path,
                    win_fs_attr::FILE_ATTRIBUTE_READONLY
                        | win_fs_attr::FILE_ATTRIBUTE_HIDDEN
                        | win_fs_attr::FILE_ATTRIBUTE_SYSTEM,
                );
            }
        }
    }

    let now_immunized = is_usb_immunized(root);
    let summary_msg = if unhidden_folders + unhidden_files + quarantined_malicious_lnks + quarantined_worm_scripts == 0 {
        format!(
            "扫描完成：该 U 盘未发现被病毒隐藏的文件夹或恶意伪装快捷方式{}！",
            if now_immunized { "，且防感染免疫盾已就绪" } else { "" }
        )
    } else {
        format!(
            "救图完成！已原位找回隐藏文件夹 {} 个、隐藏文件 {} 个，清除恶意病毒快捷方式 {} 个、蠕虫自启脚本 {} 个{}！",
            unhidden_folders,
            unhidden_files,
            quarantined_malicious_lnks,
            quarantined_worm_scripts,
            if now_immunized { "，并已完成 U 盘防毒免疫接种" } else { "" }
        )
    };

    Ok(UsbRescueReport {
        drive: root.to_string_lossy().into_owned(),
        unhidden_folders,
        unhidden_files,
        quarantined_malicious_lnks,
        quarantined_worm_scripts,
        immunized: now_immunized,
        recovered_samples,
        summary_msg,
    })
}

pub fn rescue_usb_drive(drive_root: &str, immunize: bool) -> Result<UsbRescueReport, String> {
    let trimmed = drive_root.trim();
    if trimmed.is_empty() {
        return Err("请先选择要扫描急救的 U 盘盘符".into());
    }
    let sys_drive = std::env::var("SystemDrive")
        .unwrap_or_else(|_| "C:".into())
        .to_ascii_uppercase();
    let up = trimmed.to_ascii_uppercase();
    if up.starts_with(&sys_drive) || up.starts_with("C:") {
        return Err("安全保护拦截：严禁对系统盘 (C:) 执行 U 盘属性剥离操作！".into());
    }
    rescue_usb_directory_inner(Path::new(trimmed), immunize)
}

// ============================================================================
// 4. 系统级 Hosts 广告/遥测域名净网盾（接入每 3 天云端自动洗库热同步 · 100% 保护院内 OA/内网既有条目）
// ============================================================================

const PROTECTED_DOMAIN_KEYWORDS: &[&str] = &[
    "account.", "login.", "passport.", "auth.", "cloud.", "drive.", "kdocs.cn",
    "weixin.qq.com", "wx.qq.com", "work.weixin", "meeting.tencent", "pan.baidu",
    "pcs.baidu", "autodesk.", "windowsupdate.", "microsoftonline.", "live.com",
    "office.com", "office365.", "github.com", "githubusercontent.com", ".gov.cn",
];

pub fn is_safe_hosts_ad_domain(domain: &str) -> bool {
    let clean = domain.trim().to_ascii_lowercase();
    if clean.len() < 4
        || !clean.contains('.')
        || clean.starts_with('.')
        || clean.ends_with('.')
        || clean.bytes().any(|b| !(b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
    {
        return false;
    }
    if matches!(clean.as_str(), "localhost" | "broadcasthost" | "local") {
        return false;
    }
    !PROTECTED_DOMAIN_KEYWORDS.iter().any(|&kw| clean.contains(kw))
}

fn system_hosts_path() -> PathBuf {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    PathBuf::from(sys_root).join(r"System32\drivers\etc\hosts")
}

/// 纯函数：仅在 `# === BEGIN OFFICECLEAN SHIELD ===` 与 `# === END OFFICECLEAN SHIELD ===` 沙箱区块内增删改，
/// 院内原有的任何 OA / ERP / 审图内网 IP 映射与注释 100% 原封不动！
pub fn merge_hosts_content(existing: &str, enable: bool, raw_domains: &[String]) -> String {
    let mut kept_lines: Vec<String> = Vec::new();
    let mut inside_our_block = false;
    for line in existing.lines() {
        let tr = line.trim();
        if tr == HOSTS_MARKER_BEGIN {
            inside_our_block = true;
            continue;
        }
        if tr == HOSTS_MARKER_END {
            inside_our_block = false;
            continue;
        }
        if !inside_our_block {
            kept_lines.push(line.to_string());
        }
    }

    // 去除末尾多余空行，保持文件整洁
    while kept_lines.last().map_or(false, |l| l.trim().is_empty()) {
        kept_lines.pop();
    }

    if enable {
        let mut safe_domains: Vec<String> = raw_domains
            .iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| is_safe_hosts_ad_domain(d))
            .collect();
        safe_domains.sort();
        safe_domains.dedup();

        if !safe_domains.is_empty() {
            if !kept_lines.is_empty() {
                kept_lines.push(String::new());
            }
            kept_lines.push(HOSTS_MARKER_BEGIN.into());
            kept_lines.push("# 由办公清道夫（粤建二院专用）自动维护：仅屏蔽商业弹窗与遥测域名，绝不触碰上方院内既有内网映射".into());
            for dom in safe_domains {
                kept_lines.push(format!("0.0.0.0 {dom}"));
            }
            kept_lines.push(HOSTS_MARKER_END.into());
        }
    }

    let mut out = kept_lines.join("\r\n");
    if !out.is_empty() {
        out.push_str("\r\n");
    }
    out
}

pub fn inspect_hosts_content(content: &str) -> (bool, usize, usize) {
    let mut inside = false;
    let mut our_domains = 0usize;
    let mut custom_intranet = 0usize;
    for line in content.lines() {
        let tr = line.trim();
        if tr == HOSTS_MARKER_BEGIN {
            inside = true;
            continue;
        }
        if tr == HOSTS_MARKER_END {
            inside = false;
            continue;
        }
        if tr.is_empty() || tr.starts_with('#') {
            continue;
        }
        if inside {
            our_domains += 1;
        } else {
            custom_intranet += 1;
        }
    }
    (our_domains > 0, our_domains, custom_intranet)
}

fn apply_hosts_shield_to_file(hosts_path: &Path, enable: bool, domains: &[String]) -> Result<(), String> {
    let existing = if hosts_path.is_file() {
        let bytes = fs::read(hosts_path).map_err(|e| format!("读取系统 hosts 文件失败: {e}"))?;
        // 首次修改前自动留存一份原始备份于数据目录，双重保险
        let bak = resolve_data_dir().0.join("hosts.original.bak");
        if !bak.exists() {
            let _ = fs::write(&bak, &bytes);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        String::new()
    };

    let merged = merge_hosts_content(&existing, enable, domains);
    #[cfg(target_os = "windows")]
    win_fs_attr::clear_readonly(hosts_path);

    // 原地覆写以 100% 保留 etc\hosts 原有的 NTFS NETWORK SERVICE (Dnscache) 访问控制列表 (DACL)！
    fs::write(hosts_path, merged.as_bytes()).map_err(|e| format!("写入系统 hosts 文件失败: {e}"))
}

pub fn get_hosts_shield_status() -> HostsShieldStatus {
    let (feed, _) = load_active_feed();
    let hosts_path = system_hosts_path();
    let raw = fs::read(&hosts_path)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    let (active, blocked_domain_count, custom_intranet_lines) = inspect_hosts_content(&raw);
    HostsShieldStatus {
        active,
        blocked_domain_count,
        available_domain_count: feed.ad_domains.len(),
        custom_intranet_lines,
        feed_version: feed.feed_version,
    }
}

pub fn set_hosts_ad_shield(enable: bool) -> Result<HostsShieldStatus, String> {
    let (feed, _) = load_active_feed();
    let payload = WorksuiteElevationPayload {
        hosts_enable: Some(enable),
        hosts_domains: if enable { feed.ad_domains } else { Vec::new() },
        ..Default::default()
    };
    dispatch_worksuite_elevation(&payload)?;
    Ok(get_hosts_shield_status())
}

/// 供每 3 天自动同步信源调用：若本机已开启 Hosts 净网盾且当前具备管理员权限，静默刷新最新广告域名！
pub fn refresh_hosts_shield_if_active_and_elevated(domains: &[String]) {
    if !is_process_elevated() || domains.is_empty() {
        return;
    }
    let st = get_hosts_shield_status();
    if st.active {
        let _ = apply_hosts_shield_to_file(&system_hosts_path(), true, domains);
        #[cfg(target_os = "windows")]
        run_hidden_cmd("ipconfig.exe", &["/flushdns"]);
    }
}

// ============================================================================
// 5. 老款工程 / CAD / 造价软件 2K/4K 高分屏模糊发虚一键清晰修复器（纯 HKCU · 免提权）
// ============================================================================

const DPI_TOKENS_ALL: &[&str] = &[
    "GDIDPISCALING",
    "DPIUNAWARE",
    "HIGHDPIAWARE",
    "PERPROCESSSYSTEMDPIFORCEON",
    "PERPROCESSSYSTEMDPIFORCEOFF",
];

/// 无损合成或剥离 AppCompatFlags\Layers 字符串：完整保留软件原有的管理员运行 (RUNASADMIN) 或兼容模式标记！
pub fn merge_appcompat_dpi_flags(existing: &str, mode: &str) -> Option<String> {
    let mut kept_tokens: Vec<&str> = existing
        .split_whitespace()
        .filter(|&t| t != "~" && !DPI_TOKENS_ALL.iter().any(|&dt| dt.eq_ignore_ascii_case(t)))
        .collect();

    match mode {
        "gdi_enhanced" => {
            kept_tokens.push("GDIDPISCALING");
            kept_tokens.push("DPIUNAWARE");
        }
        "app_aware" => {
            kept_tokens.push("HIGHDPIAWARE");
        }
        _ => {} // "restore"
    }

    if kept_tokens.is_empty() {
        None
    } else {
        Some(format!("~ {}", kept_tokens.join(" ")))
    }
}

#[cfg(target_os = "windows")]
fn parse_dpi_mode_from_flags(flags: &str) -> Option<(&'static str, &'static str)> {
    let up = flags.to_ascii_uppercase();
    if up.contains("GDIDPISCALING") {
        Some(("gdi_enhanced", "系统(增强) GDI 矢量锐化（最适合老版天正/造价/计算工具）"))
    } else if up.contains("HIGHDPIAWARE") {
        Some(("app_aware", "应用程序原生高 DPI 直出（适合制图/三维主程序）"))
    } else {
        None
    }
}

pub fn get_dpi_fixes() -> Vec<DpiFixItem> {
    #[cfg(target_os = "windows")]
    {
        let mut out = Vec::new();
        for (exe_path, val) in win_reg::enum_string_values(HiveKind::Hkcu, APPCOMPAT_LAYERS_SUBKEY) {
            if let Some((mode, mode_label)) = parse_dpi_mode_from_flags(&val) {
                let p = PathBuf::from(&exe_path);
                let exe_name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| exe_path.clone());
                out.push(DpiFixItem {
                    exists_on_disk: p.is_file(),
                    exe_path,
                    exe_name,
                    mode: mode.into(),
                    mode_label: mode_label.into(),
                });
            }
        }
        out.sort_by(|a, b| a.exe_name.to_ascii_lowercase().cmp(&b.exe_name.to_ascii_lowercase()));
        return out;
    }
    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

pub fn set_exe_dpi_fix(exe_path: &str, mode: &str) -> Result<Vec<DpiFixItem>, String> {
    let trimmed = exe_path.trim().trim_matches('"');
    if trimmed.is_empty() || !trimmed.to_ascii_lowercase().ends_with(".exe") {
        return Err("请选择有效的软件主程序 (.exe) 文件".into());
    }
    if mode != "restore" && !Path::new(trimmed).is_file() {
        return Err("所选 .exe 程序路径不存在".into());
    }

    #[cfg(target_os = "windows")]
    {
        let existing = match win_reg::query_value(HiveKind::Hkcu, APPCOMPAT_LAYERS_SUBKEY, trimmed) {
            SavedRegVal::Sz(s) => s,
            _ => String::new(),
        };
        match merge_appcompat_dpi_flags(&existing, mode) {
            Some(new_flags) => {
                win_reg::write_value(HiveKind::Hkcu, APPCOMPAT_LAYERS_SUBKEY, trimmed, &SavedRegVal::Sz(new_flags))?;
            }
            None => {
                win_reg::write_value(HiveKind::Hkcu, APPCOMPAT_LAYERS_SUBKEY, trimmed, &SavedRegVal::Missing)?;
            }
        }
        return Ok(get_dpi_fixes());
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = mode;
        Err("仅支持 Windows 系统".into())
    }
}

// ============================================================================
// 6. 图纸与办公文件关联 (.dwg / .dxf / .pdf / .docx / .xlsx / .zip / .rar / .7z) 断裂与劫持诊断修复
// ============================================================================

#[cfg(target_os = "windows")]
struct AssocExtSpec {
    ext: &'static str,
    category: &'static str,
    candidate_group: &'static str, // "cad" | "pdf" | "word" | "excel" | "ppt" | "archive"
}

#[cfg(target_os = "windows")]
const ASSOC_SPECS: &[AssocExtSpec] = &[
    AssocExtSpec { ext: ".dwg", category: "CAD 施工图纸", candidate_group: "cad" },
    AssocExtSpec { ext: ".dxf", category: "CAD 交换图纸", candidate_group: "cad" },
    AssocExtSpec { ext: ".pdf", category: "PDF 审图与文档", candidate_group: "pdf" },
    AssocExtSpec { ext: ".docx", category: "Word 办公文档", candidate_group: "word" },
    AssocExtSpec { ext: ".xlsx", category: "Excel 工程表格", candidate_group: "excel" },
    AssocExtSpec { ext: ".pptx", category: "PPT 汇报方案", candidate_group: "ppt" },
    AssocExtSpec { ext: ".zip", category: "ZIP 压缩图包", candidate_group: "archive" },
    AssocExtSpec { ext: ".rar", category: "RAR 压缩图包", candidate_group: "archive" },
    AssocExtSpec { ext: ".7z", category: "7Z 高比压缩包", candidate_group: "archive" },
];

pub fn expand_win_env_vars(raw: &str) -> String {
    let mut s = raw.to_string();
    for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "LOCALAPPDATA", "APPDATA", "SystemRoot", "windir"] {
        let token = format!("%{var}%");
        if let Ok(val) = std::env::var(var) {
            while let Some(pos) = s.to_ascii_lowercase().find(&token.to_ascii_lowercase()) {
                s.replace_range(pos..pos + token.len(), &val);
            }
        }
    }
    s
}

/// 从注册表 `shell\open\command`（如 `"C:\Program Files\7-Zip\7zFM.exe" "%1"` 或 `rundll32.exe ...`）提取真实可执行程序路径
pub fn extract_exe_from_open_command(cmd: &str) -> String {
    let expanded = expand_win_env_vars(cmd.trim());
    if expanded.is_empty() {
        return String::new();
    }
    if let Some(rest) = expanded.strip_prefix('"') {
        if let Some(end_q) = rest.find('"') {
            return rest[..end_q].trim().to_string();
        }
    }
    let low = expanded.to_ascii_lowercase();
    if let Some(exe_idx) = low.find(".exe") {
        return expanded[..exe_idx + 4].trim().to_string();
    }
    expanded.split_whitespace().next().unwrap_or("").to_string()
}

#[cfg(target_os = "windows")]
const HIJACK_OR_BLOCKED_ASSOC_EXES: &[&str] = &[
    "360zip.exe",
    "kuaizip.exe",
    "budingzip.exe",
    "shandianzip.exe",
    "mahuazip.exe",
    "jisuzip.exe",
    "haozip.exe",
    "2345pic.exe",
    "2345pichome.exe",
    "2345explorer.exe",
];

#[cfg(target_os = "windows")]
fn lookup_app_path_reg(exe_name: &str) -> Option<PathBuf> {
    let sub = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe_name}");
    for hive in [HiveKind::Hkcu, HiveKind::Hklm] {
        if let SavedRegVal::Sz(p) = win_reg::query_value(hive, &sub, "") {
            let clean = expand_win_env_vars(p.trim().trim_matches('"'));
            let pb = PathBuf::from(&clean);
            if pb.is_file() {
                return Some(pb);
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn discover_installed_candidates() -> Vec<(&'static str, String, String)> {
    // 返回 (group, friendly_name, exe_path)
    let mut found: Vec<(&'static str, String, String)> = Vec::new();
    let mut add_if_exists = |grp: &'static str, label: &str, p: PathBuf| {
        if p.is_file() {
            let ps = p.to_string_lossy().into_owned();
            if !found.iter().any(|(g, _, ep)| *g == grp && ep.eq_ignore_ascii_case(&ps)) {
                found.push((grp, label.to_string(), ps));
            }
        }
    };

    let pf = PathBuf::from(std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into()));
    let pf86 = PathBuf::from(std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into()));
    let local_app = PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_default());
    let sys_root = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));

    // 1. 压缩软件：7-Zip / WinRAR / Bandizip / Windows 资源管理器
    for base in [&pf, &pf86, &PathBuf::from(r"D:\Program Files")] {
        add_if_exists("archive", "7-Zip 压缩管理器（无广告推荐）", base.join(r"7-Zip\7zFM.exe"));
        add_if_exists("archive", "WinRAR 压缩管理器", base.join(r"WinRAR\WinRAR.exe"));
        add_if_exists("archive", "Bandizip 压缩管理器", base.join(r"Bandizip\Bandizip.exe"));
    }
    for (exe, lbl) in [("7zFM.exe", "7-Zip 压缩管理器"), ("WinRAR.exe", "WinRAR 压缩管理器"), ("Bandizip.exe", "Bandizip 压缩管理器")] {
        if let Some(p) = lookup_app_path_reg(exe) {
            add_if_exists("archive", lbl, p);
        }
    }
    add_if_exists("archive", "Windows 资源管理器内置解压", sys_root.join("explorer.exe"));

    // 2. CAD 制图软件：AutoCAD / 中望CAD / 浩辰CAD
    for base in [&pf, &PathBuf::from(r"D:\Program Files")] {
        let adsk = base.join("Autodesk");
        if let Ok(rd) = fs::read_dir(&adsk) {
            for e in rd.flatten() {
                let acad = e.path().join("acad.exe");
                if acad.is_file() {
                    let folder_name = e.file_name().to_string_lossy().into_owned();
                    add_if_exists("cad", &format!("Autodesk {folder_name}"), acad);
                }
            }
        }
        let zw = base.join("ZWSOFT");
        if let Ok(rd) = fs::read_dir(&zw) {
            for e in rd.flatten() {
                let zexe = e.path().join("ZWCAD.exe");
                if zexe.is_file() {
                    let folder_name = e.file_name().to_string_lossy().into_owned();
                    add_if_exists("cad", &format!("中望 {folder_name}"), zexe);
                }
            }
        }
    }
    for (exe, lbl) in [("acad.exe", "AutoCAD 制图主程序"), ("ZWCAD.exe", "中望 CAD"), ("gcad.exe", "浩辰 CAD")] {
        if let Some(p) = lookup_app_path_reg(exe) {
            add_if_exists("cad", lbl, p);
        }
    }

    // 3. WPS Office & Microsoft Office & PDF 阅读器
    let kso_root = local_app.join(r"Kingsoft\WPS Office");
    if let Ok(rd) = fs::read_dir(&kso_root) {
        for e in rd.flatten() {
            let off6 = e.path().join("office6");
            if off6.is_dir() {
                add_if_exists("word", "WPS 文字", off6.join("wps.exe"));
                add_if_exists("excel", "WPS 表格", off6.join("et.exe"));
                add_if_exists("ppt", "WPS 演示", off6.join("wpp.exe"));
                add_if_exists("pdf", "WPS PDF", off6.join("wpspdf.exe"));
                add_if_exists("pdf", "WPS Office 主程序", off6.join("wps.exe"));
            }
        }
    }
    for (grp, exe, lbl) in [
        ("word", "WINWORD.EXE", "Microsoft Word"),
        ("excel", "EXCEL.EXE", "Microsoft Excel"),
        ("ppt", "POWERPNT.EXE", "Microsoft PowerPoint"),
        ("word", "wps.exe", "WPS 文字"),
        ("excel", "et.exe", "WPS 表格"),
        ("ppt", "wpp.exe", "WPS 演示"),
        ("pdf", "Acrobat.exe", "Adobe Acrobat"),
        ("pdf", "AcroRd32.exe", "Adobe Acrobat Reader"),
        ("pdf", "msedge.exe", "Microsoft Edge 内置 PDF 阅读器"),
        ("pdf", "chrome.exe", "Google Chrome 内置 PDF 阅读器"),
    ] {
        if let Some(p) = lookup_app_path_reg(exe) {
            add_if_exists(grp, lbl, p);
        }
    }
    add_if_exists("pdf", "Microsoft Edge 内置 PDF 阅读器", pf86.join(r"Microsoft\Edge\Application\msedge.exe"));
    add_if_exists("pdf", "Microsoft Edge 内置 PDF 阅读器", pf.join(r"Microsoft\Edge\Application\msedge.exe"));

    found
}

#[cfg(target_os = "windows")]
fn resolve_progid_command_and_delegate(prog_id: &str) -> (String, bool) {
    let cmd_sub = format!(r"Software\Classes\{prog_id}\shell\open\command");
    for hive in [HiveKind::Hkcu, HiveKind::Hklm] {
        let has_delegate = matches!(win_reg::query_value(hive, &cmd_sub, "DelegateExecute"), SavedRegVal::Sz(s) if !s.trim().is_empty());
        if let SavedRegVal::Sz(cmd) = win_reg::query_value(hive, &cmd_sub, "") {
            if !cmd.trim().is_empty() {
                return (cmd, has_delegate);
            }
        }
        if has_delegate {
            return (String::new(), true);
        }
    }
    (String::new(), false)
}

pub fn diagnose_file_associations() -> Vec<FileAssocItem> {
    #[cfg(target_os = "windows")]
    {
        let all_candidates = discover_installed_candidates();
        let sys_root = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
        let mut items = Vec::new();

        for spec in ASSOC_SPECS {
            let uc_sub = format!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{}\UserChoice", spec.ext);
            let mut prog_id = match win_reg::query_value(HiveKind::Hkcu, &uc_sub, "ProgId") {
                SavedRegVal::Sz(s) => s.trim().to_string(),
                _ => String::new(),
            };
            if prog_id.is_empty() {
                let cls_sub = format!(r"Software\Classes\{}", spec.ext);
                for hive in [HiveKind::Hkcu, HiveKind::Hklm] {
                    if let SavedRegVal::Sz(s) = win_reg::query_value(hive, &cls_sub, "") {
                        if !s.trim().is_empty() {
                            prog_id = s.trim().to_string();
                            break;
                        }
                    }
                }
            }

            let candidates: Vec<AssocCandidateApp> = all_candidates
                .iter()
                .filter(|(g, _, _)| {
                    *g == spec.candidate_group
                        && !(spec.ext != ".zip" && (*g == "archive") && false)
                })
                .filter(|(_, _, ep)| {
                    // Windows explorer.exe 原生旧版仅直接保证 .zip，Win11 23H2+ 也支持 .rar/.7z，但对 .rar/.7z 优先排 7-Zip/WinRAR 在前
                    !(ep.to_ascii_lowercase().ends_with("explorer.exe") && (spec.ext == ".rar" || spec.ext == ".7z"))
                })
                .map(|(_, name, exe_path)| AssocCandidateApp {
                    name: name.clone(),
                    exe_path: exe_path.clone(),
                })
                .collect();

            if prog_id.is_empty() {
                items.push(FileAssocItem {
                    ext: spec.ext.into(),
                    category: spec.category.into(),
                    prog_id: "未绑定".into(),
                    current_app_name: "未设置默认打开程序".into(),
                    current_exe_path: String::new(),
                    health: "unassigned".into(),
                    problem_detail: "当前未关联默认程序，双击可能弹出询问框；可从下方已安装软件中一键绑定。".into(),
                    candidates,
                });
                continue;
            }

            let (raw_cmd, has_delegate) = resolve_progid_command_and_delegate(&prog_id);
            let prog_low = prog_id.to_ascii_lowercase();

            // 识别 Windows 10/11 原生现代应用 / 内置 Shell 处理（如 MSEdgePDF、CompressedFolder、AppX...）
            if prog_low.starts_with("appx")
                || prog_low == "compressedfolder"
                || prog_low.contains("msedgepdf")
                || (has_delegate && raw_cmd.is_empty())
            {
                let friendly = if prog_low.contains("msedge") {
                    "Microsoft Edge 内置阅读器"
                } else if prog_low == "compressedfolder" {
                    "Windows 资源管理器内置解压"
                } else {
                    "Windows 系统内置关联应用"
                };
                items.push(FileAssocItem {
                    ext: spec.ext.into(),
                    category: spec.category.into(),
                    prog_id,
                    current_app_name: friendly.into(),
                    current_exe_path: String::new(),
                    health: "healthy".into(),
                    problem_detail: "系统原生关联正常".into(),
                    candidates,
                });
                continue;
            }

            let exe_raw = extract_exe_from_open_command(&raw_cmd);
            let exe_resolved = if !exe_raw.is_empty() && !exe_raw.contains('\\') {
                let s32 = sys_root.join("System32").join(&exe_raw);
                let wr = sys_root.join(&exe_raw);
                if s32.is_file() {
                    s32.to_string_lossy().into_owned()
                } else if wr.is_file() {
                    wr.to_string_lossy().into_owned()
                } else {
                    lookup_app_path_reg(&exe_raw).map(|p| p.to_string_lossy().into_owned()).unwrap_or(exe_raw)
                }
            } else {
                exe_raw
            };

            let exe_fname = Path::new(&exe_resolved)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let exe_low = exe_fname.to_ascii_lowercase();

            let is_hijacked_or_blocked = (!exe_fname.is_empty() && is_exe_ifeo_blocked_by_us(&exe_fname))
                || HIJACK_OR_BLOCKED_ASSOC_EXES.iter().any(|&h| h == exe_low);

            if is_hijacked_or_blocked {
                items.push(FileAssocItem {
                    ext: spec.ext.into(),
                    category: spec.category.into(),
                    prog_id,
                    current_app_name: if exe_fname.is_empty() { "已被屏蔽的推广程序".into() } else { exe_fname },
                    current_exe_path: exe_resolved,
                    health: "hijacked".into(),
                    problem_detail: "⚠️ 当前关联在已被屏蔽或推广捆绑软件上（如 360压缩 / 快压 / 2345看图），双击会提示被阻止或无法打开！请一键改绑为下方正规软件。".into(),
                    candidates,
                });
            } else if exe_resolved.is_empty() || (!has_delegate && !Path::new(&exe_resolved).is_file()) {
                items.push(FileAssocItem {
                    ext: spec.ext.into(),
                    category: spec.category.into(),
                    prog_id,
                    current_app_name: if exe_fname.is_empty() { "失效死路径".into() } else { format!("{exe_fname} (已卸载丢失)") },
                    current_exe_path: exe_resolved,
                    health: "broken".into(),
                    problem_detail: "🔴 关联断裂：注册表指向的程序文件已不存在（常见于卸载旧版 CAD 或旧压缩工具后残留死路径），导致图标变白双击打不开！".into(),
                    candidates,
                });
            } else {
                items.push(FileAssocItem {
                    ext: spec.ext.into(),
                    category: spec.category.into(),
                    prog_id,
                    current_app_name: exe_fname,
                    current_exe_path: exe_resolved,
                    health: "healthy".into(),
                    problem_detail: "关联路径有效且正常可用".into(),
                    candidates,
                });
            }
        }
        return items;
    }
    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "windows")]
fn notify_shell_assoc_changed() {
    #[link(name = "shell32")]
    extern "system" {
        fn SHChangeNotify(w_event_id: i32, u_flags: u32, dw_item1: *const u8, dw_item2: *const u8);
    }
    unsafe {
        // SHCNE_ASSOCCHANGED = 0x08000000, SHCNF_IDLIST = 0
        SHChangeNotify(0x0800_0000, 0, std::ptr::null(), std::ptr::null());
    }
}

pub fn repair_file_association(ext: &str, target_exe: &str) -> Result<Vec<FileAssocItem>, String> {
    let clean_ext = ext.trim().to_ascii_lowercase();
    if !clean_ext.starts_with('.') || clean_ext.len() < 2 || clean_ext.contains(['\\', '/']) {
        return Err("无效的文件扩展名".into());
    }
    let clean_exe = target_exe.trim().trim_matches('"');
    if !Path::new(clean_exe).is_file() {
        return Err("所选目标软件程序文件不存在".into());
    }

    #[cfg(target_os = "windows")]
    {
        let ext_tag = clean_ext.trim_start_matches('.');
        let exe_fname = Path::new(clean_exe)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "app.exe".into());

        // 若选定的是 Windows 资源管理器内置解压 (.zip -> CompressedFolder)
        let custom_prog_id = if exe_fname.eq_ignore_ascii_case("explorer.exe") && clean_ext == ".zip" {
            "CompressedFolder".to_string()
        } else {
            let pid = format!("OfficeClean.Assoc.{ext_tag}");
            let open_cmd = format!("\"{clean_exe}\" \"%1\"");
            let icon_val = format!("\"{clean_exe}\",0");

            win_reg::write_value(
                HiveKind::Hkcu,
                &format!(r"Software\Classes\{pid}\shell\open\command"),
                "",
                &SavedRegVal::Sz(open_cmd.clone()),
            )?;
            let _ = win_reg::write_value(
                HiveKind::Hkcu,
                &format!(r"Software\Classes\{pid}\DefaultIcon"),
                "",
                &SavedRegVal::Sz(icon_val),
            );
            let _ = win_reg::write_value(
                HiveKind::Hkcu,
                &format!(r"Software\Classes\Applications\{exe_fname}\shell\open\command"),
                "",
                &SavedRegVal::Sz(open_cmd),
            );
            pid
        };

        // 写入当前用户 Classes\<ext> 默认关联 + OpenWithProgids 候选置顶
        win_reg::write_value(
            HiveKind::Hkcu,
            &format!(r"Software\Classes\{clean_ext}"),
            "",
            &SavedRegVal::Sz(custom_prog_id.clone()),
        )?;
        let _ = win_reg::write_value(
            HiveKind::Hkcu,
            &format!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{clean_ext}\OpenWithProgids"),
            &custom_prog_id,
            &SavedRegVal::Binary(Vec::new()),
        );

        // 清除指向已失效/被封禁软件的旧 UserChoice 锁（注：Win11 UCPD 仅拦截 .pdf/.http/.https 的删除，其他如 .dwg/.zip/.rar/.docx 均可直接重置！）
        let uc_sub = format!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{clean_ext}\UserChoice");
        let _ = win_reg::delete_subkey(HiveKind::Hkcu, &uc_sub);

        notify_shell_assoc_changed();
        return Ok(diagnose_file_associations());
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("仅支持 Windows 系统".into())
    }
}

pub fn open_system_default_apps_panel(ext: &str) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        // 若传入了具体后缀（如 .pdf），创建零字节临时样本调起原生「选择始终打开此文件的应用」官方弹窗；否则打开系统默认应用设置页
        let clean_ext = ext.trim().to_ascii_lowercase();
        if clean_ext.starts_with('.') && clean_ext.len() >= 2 && !clean_ext.contains(['\\', '/']) {
            let sample = resolve_data_dir().0.join(format!("双击关联测试样本{clean_ext}"));
            if !sample.exists() {
                let _ = fs::write(&sample, b"");
            }
            let _ = std::process::Command::new("rundll32.exe")
                .args(["shell32.dll,OpenAs_RunDLL", &sample.to_string_lossy()])
                .creation_flags(0x0800_0000)
                .spawn();
        } else {
            let _ = std::process::Command::new("cmd.exe")
                .args(["/C", "start", "", "ms-settings:defaultapps"])
                .creation_flags(0x0800_0000)
                .spawn();
        }
        return Ok(());
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = ext;
        Err("仅支持 Windows 系统".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hosts_sandbox_dpi_flag_merger_and_open_cmd_parser() {
        // 1) Hosts 沙箱区块无损注入、幂等更新与 100% 保留院内 OA/审图内网条目验证
        let corp_hosts = "127.0.0.1 localhost\r\n# 粤建二院审图与协同 OA 内网映射\r\n192.168.76.10 oa.yuejian2.local\r\n192.168.76.22 cad-license.yuejian2.local\r\n";
        let domains = vec![
            "ad.wps.cn".to_string(),
            "popup.2345.com".to_string(),
            "account.wps.cn".to_string(), // 受保护登录域名，必须被安全阀自动剔除！
            "weixin.qq.com".to_string(),  // 受保护微信域名，必须被安全阀自动剔除！
        ];
        let enabled_txt = merge_hosts_content(corp_hosts, true, &domains);
        assert!(enabled_txt.contains("192.168.76.10 oa.yuejian2.local"), "院内既有 OA 映射必须 100% 保留");
        assert!(enabled_txt.contains("192.168.76.22 cad-license.yuejian2.local"), "院内 CAD 授权服务器映射必须 100% 保留");
        assert!(enabled_txt.contains("0.0.0.0 ad.wps.cn"));
        assert!(enabled_txt.contains("0.0.0.0 popup.2345.com"));
        assert!(!enabled_txt.contains("account.wps.cn"), "WPS 账号登录域名严禁被写入 Hosts");
        assert!(!enabled_txt.contains("weixin.qq.com"), "微信域名严禁被写入 Hosts");

        let (active, our_cnt, corp_cnt) = inspect_hosts_content(&enabled_txt);
        assert!(active);
        assert_eq!(our_cnt, 2);
        assert_eq!(corp_cnt, 3);

        // 关闭净网盾后，必须一字不差还原出原有的全部院内内网映射！
        let restored_txt = merge_hosts_content(&enabled_txt, false, &[]);
        assert_eq!(restored_txt, corp_hosts);

        // 2) 高分屏 AppCompatFlags 无损合成与还原测试（确保不丢失用户原有的 RUNASADMIN 标记）
        assert_eq!(
            merge_appcompat_dpi_flags("~ RUNASADMIN", "gdi_enhanced").as_deref(),
            Some("~ RUNASADMIN GDIDPISCALING DPIUNAWARE")
        );
        assert_eq!(
            merge_appcompat_dpi_flags("~ RUNASADMIN GDIDPISCALING DPIUNAWARE", "app_aware").as_deref(),
            Some("~ RUNASADMIN HIGHDPIAWARE")
        );
        assert_eq!(
            merge_appcompat_dpi_flags("~ RUNASADMIN HIGHDPIAWARE", "restore").as_deref(),
            Some("~ RUNASADMIN")
        );
        assert_eq!(merge_appcompat_dpi_flags("~ GDIDPISCALING DPIUNAWARE", "restore"), None);

        // 3) 注册表打开方式命令行解析验证
        assert_eq!(
            extract_exe_from_open_command(r#""C:\Program Files\7-Zip\7zFM.exe" "%1""#),
            r"C:\Program Files\7-Zip\7zFM.exe"
        );
        assert_eq!(
            extract_exe_from_open_command(r"D:\Autodesk\AutoCAD 2024\acad.exe /nologo %1"),
            r"D:\Autodesk\AutoCAD 2024\acad.exe"
        );
    }

    #[test]
    fn test_live_windows_usb_worm_rescue_update_guard_dpi_and_file_assoc() {
        // 1) 真实仿真“图文快印店 U 盘快捷方式蠕虫病毒”感染现场，验证 100% 找回隐藏图纸 + 精准清除病毒 .lnk + 零误伤正常快捷方式 + autorun.inf 免疫！
        let usb_sim = std::env::temp_dir().join(format!("oc_usb_worm_sim_{}", std::process::id()));
        let _ = fs::remove_dir_all(&usb_sim);
        fs::create_dir_all(&usb_sim).unwrap();

        let hidden_cad_dir = usb_sim.join("粤建二院_施工图总图");
        fs::create_dir_all(&hidden_cad_dir).unwrap();
        let hidden_dwg = hidden_cad_dir.join("A-01首层平面图.dwg");
        fs::write(&hidden_dwg, b"AC1032_REAL_DWG_DATA").unwrap();

        // 模拟两种真实无名隐藏文件夹蠕虫：① \\?\ NT 路径尾随 ASCII 空格目录 ("   ")；② Unicode 不换行空格目录 ("\u{00A0}")
        let nameless_dir = to_win_verbatim_path(&usb_sim.join("   "));
        fs::create_dir_all(&nameless_dir).unwrap();
        fs::write(to_win_verbatim_path(&usb_sim.join("   ").join("结构计算书.xlsx")), b"PK_REAL_XLSX").unwrap();

        let nbsp_dir = usb_sim.join("\u{00A0}");
        fs::create_dir_all(&nbsp_dir).unwrap();
        fs::write(nbsp_dir.join("给排水大样图.dwg"), b"AC1032_DWG_2").unwrap();

        // 模拟病毒创建的同名文件夹伪装快捷方式 + 调用 cmd/wscript 的恶意快捷方式 + 正常快捷方式
        let worm_lnk_1 = usb_sim.join("粤建二院_施工图总图.lnk");
        fs::write(&worm_lnk_1, b"\x4C\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46C:\\Windows\\System32\\cmd.exe /c wscript.exe worm.vbs").unwrap();

        let worm_lnk_2 = usb_sim.join("打开U盘资料.lnk");
        fs::write(&worm_lnk_2, b"\x4C\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46powershell.exe -ep bypass -f payload.ps1").unwrap();

        let legit_lnk = usb_sim.join("正常记事本快捷参考.lnk");
        fs::write(&legit_lnk, b"\x4C\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46C:\\Windows\\System32\\notepad.exe readme.txt").unwrap();

        fs::write(usb_sim.join("autorun.inf"), b"[autorun]\r\nopen=worm.vbs\r\n").unwrap();
        let worm_vbs = usb_sim.join("worm.vbs");
        fs::write(&worm_vbs, b"CreateObject(\"WScript.Shell\").Run \"cmd\"").unwrap();

        #[cfg(target_os = "windows")]
        {
            let hs = win_fs_attr::FILE_ATTRIBUTE_HIDDEN | win_fs_attr::FILE_ATTRIBUTE_SYSTEM;
            assert!(win_fs_attr::set_attrs(&hidden_cad_dir, hs));
            assert!(win_fs_attr::set_attrs(&hidden_dwg, hs));
            assert!(win_fs_attr::set_attrs(&nameless_dir, hs));
            assert!(win_fs_attr::set_attrs(&nbsp_dir, hs));
            assert!(win_fs_attr::set_attrs(&worm_vbs, hs));
        }

        let rep = rescue_usb_directory_inner(&usb_sim, true).unwrap();
        assert_eq!(rep.quarantined_malicious_lnks, 2, "两个恶意病毒快捷方式必须被精准清除");
        assert!(rep.quarantined_worm_scripts >= 1, "autorun.inf 与隐藏蠕虫脚本必须被清除");
        assert!(legit_lnk.is_file(), "正常的非恶意快捷方式必须 100% 原样保留零误删");
        assert!(hidden_dwg.is_file(), "真实图纸文件必须完好无损");
        assert!(
            usb_sim.join("已找回隐藏图纸目录_1").exists() && usb_sim.join("已找回隐藏图纸目录_2").exists(),
            "两种无名空格隐藏文件夹（NT Verbatim ASCII 空格与 Unicode 空白）均必须被自动重命名救出"
        );
        assert!(rep.immunized && usb_sim.join("autorun.inf").is_dir(), "U盘防毒免疫文件夹必须成功接种");

        #[cfg(target_os = "windows")]
        {
            let cad_attrs = win_fs_attr::get_attrs(&hidden_cad_dir).unwrap();
            assert_eq!(cad_attrs & (win_fs_attr::FILE_ATTRIBUTE_HIDDEN | win_fs_attr::FILE_ATTRIBUTE_SYSTEM), 0, "真实图纸目录的 +S +H 隐藏属性必须被彻底剥离");

            // 2) 真机验证系统盘 C: 防误操作硬锁
            assert!(rescue_usb_drive("C:\\", false).is_err(), "必须严禁对系统盘 C:\\ 执行 U盘急救");

            // 3) 真机验证老工程软件高 DPI 清晰度修复写入与无损还原
            let sys_notepad = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join("notepad.exe");
            if sys_notepad.is_file() {
                let np_str = sys_notepad.to_string_lossy().into_owned();
                let list_after_set = set_exe_dpi_fix(&np_str, "gdi_enhanced").unwrap();
                assert!(list_after_set.iter().any(|x| x.exe_path.eq_ignore_ascii_case(&np_str) && x.mode == "gdi_enhanced"));
                let list_after_restore = set_exe_dpi_fix(&np_str, "restore").unwrap();
                assert!(!list_after_restore.iter().any(|x| x.exe_path.eq_ignore_ascii_case(&np_str)));
            }

            // 4) 真机验证文件关联诊断引擎运行顺畅不崩溃且覆盖全部 9 类工程/办公后缀
            let assocs = diagnose_file_associations();
            assert_eq!(assocs.len(), 9);
            assert!(assocs.iter().any(|a| a.ext == ".dwg"));
            assert!(assocs.iter().any(|a| a.ext == ".zip"));

            // 5) 若当前在管理员 CI 环境，真机验证 Windows 更新防重启锁与暂停更新闭环及还原
            if is_process_elevated() {
                let st1 = set_win_update_guard(Some(true), Some(true), Some(35)).unwrap();
                assert!(st1.no_auto_reboot && st1.lock_gpu_drivers && st1.is_paused);
                let st2 = set_win_update_guard(Some(false), Some(false), Some(0)).unwrap();
                assert!(!st2.no_auto_reboot && !st2.lock_gpu_drivers && !st2.is_paused);
            }
        }

        let _ = fs::remove_dir_all(&usb_sim);
    }
}
