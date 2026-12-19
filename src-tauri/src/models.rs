use crate::rules::builtin_rules;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel { Safe, Caution, Deep }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory { Cad, Wps, Office, CommBrowser, System }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTargetKind { DirectoryScan, RecycleBin }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScheduleFrequency { Daily, Weekly, Monthly }

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanRule {
    pub id: String, pub name: String, pub category: RuleCategory, pub description: String,
    pub risk: RiskLevel, pub default_checked: bool, pub target_kind: RuleTargetKind,
    pub volatile_cache: bool, pub path_patterns: Vec<String>, pub extensions: Vec<String>,
    pub filename_prefixes: Vec<String>, pub min_age_days: u32, pub protect_processes: Vec<String>,
    pub safety_note: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannedFileItem { pub path: String, pub size_bytes: u64, pub modified_ts: i64 }
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunningAppAlert { pub app_label: String, pub process_name: String, pub advice: String }
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanRequest { pub rule_ids: Vec<String>, pub use_recycle_bin: bool, pub ignore_running_processes: bool }
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleCleanDetail {
    pub rule_id: String, pub rule_name: String, pub freed_bytes: u64, pub deleted_count: usize, pub skipped_count: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleScanResult {
    pub rule: CleanRule, pub total_bytes: u64, pub file_count: usize,
    pub sample_files: Vec<ScannedFileItem>, pub active_processes: Vec<String>, pub skipped_locked_or_denied: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanSummary {
    pub scanned_at: String, pub duration_ms: u64, pub total_reclaimable_bytes: u64,
    pub safe_reclaimable_bytes: u64, pub total_file_count: usize,
    pub running_alerts: Vec<RunningAppAlert>, pub results: Vec<RuleScanResult>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskSpaceInfo {
    pub drive: String, pub total_bytes: u64, pub available_bytes: u64, pub used_bytes: u64,
    pub used_percent: f64, pub is_portable_mode: bool, pub current_exe_path: String, pub data_dir_path: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanReport {
    pub finished_at: String, pub duration_ms: u64, pub trigger_mode: String, pub freed_bytes: u64,
    pub deleted_count: usize, pub skipped_count: usize, pub skipped_running_rules: Vec<String>,
    pub use_recycle_bin: bool, pub details: Vec<RuleCleanDetail>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleConfig {
    pub enabled: bool, pub frequency: ScheduleFrequency, pub time_of_day: String, pub day_of_period: u8,
    pub run_only_when_idle: bool, pub use_recycle_bin: bool, pub selected_rule_ids: Vec<String>,
    pub registered_exe_path: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleStatus {
    pub config: ScheduleConfig, pub task_exists_in_os: bool, pub path_drifted: bool,
    pub current_exe_path: String, pub task_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DedupConfig {
    pub enabled: bool,
    pub scan_dirs: Vec<String>,
    pub min_size_kb: u64,
    pub idle_minutes: u32,
    pub window_all_day: bool,
    pub window_start: String,
    pub window_end: String,
    #[serde(default)]
    pub skip_cad_drawings: bool,
    pub registered_exe_path: Option<String>,
}

impl Default for DedupConfig {
    fn default() -> Self {
        Self {
            enabled: false, scan_dirs: vec![], min_size_kb: 1024, idle_minutes: 20,
            window_all_day: false, window_start: "12:00".into(), window_end: "13:30".into(),
            skip_cad_drawings: false, registered_exe_path: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DupFileItem {
    pub path: String,
    pub name: String,
    #[serde(default)]
    pub created_ts: i64,
    pub modified_ts: i64,
    #[serde(default)]
    pub is_keeper: bool,
    #[serde(default)]
    pub is_earliest: bool,
    pub suggested_remove: bool,
    #[serde(default)]
    pub role_tag: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DupGroup {
    pub hash: String,
    pub size_bytes: u64,
    pub reclaimable_bytes: u64,
    #[serde(default)]
    pub category: String,
    pub files: Vec<DupFileItem>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DedupReport {
    pub scanned_at: String,
    pub finished_ts: i64,
    pub duration_ms: u64,
    pub trigger_mode: String,
    pub interrupted_by_user: bool,
    pub scanned_files: usize,
    pub cache_hits: usize,
    #[serde(default)]
    pub skipped_denied_dirs: usize,
    #[serde(default)]
    pub has_network_files: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub total_wasted_bytes: u64,
    pub groups: Vec<DupGroup>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DedupProgress {
    pub running: bool,
    pub stage: String,
    pub stage_label: String,
    pub scanned_files: usize,
    pub matched_candidates: usize,
    pub processed_candidates: usize,
    pub skipped_denied_dirs: usize,
    pub current_path: String,
    pub elapsed_ms: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DedupDirCheck {
    pub input_path: String,
    pub resolved_path: String,
    pub is_network: bool,
    pub reachable: bool,
    pub cred_user: Option<String>,
    pub status_label: String,
    pub detail: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DedupPresetDir { pub label: String, pub path: String }
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DedupOverview {
    pub config: DedupConfig, pub task_exists_in_os: bool, pub current_idle_secs: u64,
    pub presets: Vec<DedupPresetDir>, pub last_report: Option<DedupReport>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DedupDeleteResult {
    pub freed_bytes: u64,
    pub deleted_count: usize,
    #[serde(default)]
    pub nas_deleted_count: usize,
    #[serde(default)]
    pub permission_denied_count: usize,
    pub skipped_modified_or_protected: usize,
    pub report: DedupReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppConfig {
    pub use_recycle_bin: bool, pub global_recent_guard_hours: u32, pub excluded_paths: Vec<String>,
    #[serde(default)] pub custom_rule_age_days: HashMap<String, u32>,
    pub schedule: ScheduleConfig,
    #[serde(default)] pub dedup: DedupConfig,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LargeFileEntry {
    pub path: String, pub name: String, pub size_bytes: u64, pub modified_ts: i64, pub tag: String, pub advice: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfficeStorageAdvisorItem {
    pub app_name: String, pub path: String, pub size_bytes: u64, pub advice: String, pub exists: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetDriveOption { pub mount_point: String, pub available_bytes: u64, pub total_bytes: u64 }
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WpsFolderStatus {
    pub id: String, pub kind: String, pub title: String, pub path: String,
    pub c_drive_bytes: u64, pub file_count: usize, pub already_migrated: bool,
    pub target_broken: bool, pub has_cloud_stubs: bool,
    pub migrated_target: Option<String>, pub manual_guide: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WpsRelocationOverview {
    pub wps_installed_on_c: bool, pub total_c_bytes: u64, pub should_alert: bool,
    pub editor_running: Vec<String>, pub daemon_running: Vec<String>,
    pub target_drives: Vec<TargetDriveOption>, pub folders: Vec<WpsFolderStatus>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WpsRelocateResult {
    pub folder_id: String, pub new_target_path: String, pub freed_c_bytes: u64,
    pub moved_files: usize, pub duration_ms: u64, pub overview: WpsRelocationOverview,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriveFitOption {
    pub mount_point: String,
    pub target_root: String,
    pub available_bytes: u64,
    pub total_bytes: u64,
    pub writable: bool,
    pub block_reason: Option<String>,
    pub can_fit: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserFolderItem {
    pub id: String, pub name: String, pub current_path: String, pub on_c_drive: bool,
    pub size_bytes: u64, pub file_count: usize, pub onedrive_managed: bool, pub has_cloud_stubs: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserFoldersOverview {
    pub current_user: String,
    pub is_elevated: bool,
    pub any_on_c: bool, pub count_on_c: usize, pub total_c_bytes: u64, pub required_bytes: u64,
    pub self_in_source: bool, pub onedrive_folders: Vec<String>, pub active_apps: Vec<String>,
    pub drives: Vec<DriveFitOption>, pub folders: Vec<UserFolderItem>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserFoldersRelocateResult {
    pub target_backup_root: String, pub migrated_folders: Vec<String>,
    pub freed_c_bytes: u64, pub moved_files: usize, pub duration_ms: u64, pub overview: UserFoldersOverview,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupEntry {
    pub id: String,
    pub name: String,
    pub raw_key: String,
    pub command: String,
    pub source_label: String,
    pub enabled: bool,
    pub requires_admin: bool,
    pub can_toggle: bool,
    pub advice: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemTweakItem {
    pub id: String,
    pub title: String,
    pub category: String,
    pub description: String,
    pub safety_note: String,
    pub recommended: bool,
    pub optimized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OptimizerOverview {
    pub is_elevated: bool,
    pub startup_items: Vec<StartupEntry>,
    pub tweaks: Vec<SystemTweakItem>,
    pub recommend_disable_count: usize,
    pub pending_tweaks_count: usize,
    pub has_backup: bool,
    pub backup_updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OptimizerActionResult {
    pub disabled_startups: usize,
    pub applied_tweaks: usize,
    pub overview: OptimizerOverview,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockingProcessItem {
    pub pid: u32,
    pub name: String,
    pub exe_path: String,
    pub kind: String,
    pub reason: String,
    pub can_kill: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileLockReport {
    pub target_path: String,
    pub exists: bool,
    pub processes: Vec<LockingProcessItem>,
    pub lock_hint_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRemnantItem {
    pub id: String,
    pub app_name: String,
    pub path: String,
    pub old_version: String,
    pub kept_version: String,
    pub size_bytes: u64,
    pub modified_ts: i64,
    pub requires_admin: bool,
    pub can_clean: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeavyFolderItem {
    pub path: String,
    pub name: String,
    pub size_bytes: u64,
    pub file_count: usize,
    pub tag: String,
    pub advice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextMenuItem {
    pub clsid: String,
    pub name: String,
    pub dll_path: String,
    pub scope_label: String,
    pub enabled: bool,
    pub advice: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextMenuOverview {
    pub items: Vec<ContextMenuItem>,
    pub recommend_count: usize,
    pub has_backup: bool,
    pub backup_updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirstAidResult {
    pub action_id: String,
    pub success: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatCleanBucket {
    pub id: String,
    pub app_name: String,
    pub category_title: String,
    pub path_hint: String,
    pub size_bytes: u64,
    pub file_count: usize,
    pub cleanable: bool,
    pub default_checked: bool,
    pub safety_note: String,
    pub sample_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatStorageOverview {
    pub detected_roots: Vec<String>,
    pub min_age_days: u32,
    pub cleanable_bytes: u64,
    pub protected_bytes: u64,
    pub buckets: Vec<ChatCleanBucket>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimpleCleanResult {
    pub freed_bytes: u64,
    pub deleted_count: usize,
    pub skipped_count: usize,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemGiantsOverview {
    pub is_elevated: bool,
    pub has_battery: bool,
    pub device_kind_label: String,
    pub total_ram_bytes: u64,
    pub hiber_enabled: bool,
    pub hiber_mode: String,
    pub hiber_mode_label: String,
    pub hiberfil_bytes: u64,
    pub est_save_reduced_bytes: u64,
    pub est_save_off_bytes: u64,
    pub pagefile_bytes: u64,
    pub win_update_cache_bytes: u64,
    pub win_update_file_count: usize,
    pub win_update_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateFontItem {
    pub path: String,
    pub file_name: String,
    pub primary_path: String,
    pub size_bytes: u64,
    pub modified_ts: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FontFixOverview {
    pub system_font_count: usize,
    pub user_font_count: usize,
    pub font_cache_bytes: u64,
    pub font_cache_files: usize,
    pub duplicate_fonts: Vec<DuplicateFontItem>,
    pub duplicate_total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskHealthItem {
    pub name: String,
    pub media_type: String,
    pub size_bytes: u64,
    pub health_level: String,
    pub status_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZombieProcessItem {
    pub pid: u32,
    pub name: String,
    pub role_label: String,
    pub memory_bytes: u64,
    pub running_mins: u64,
    pub exe_path: String,
    pub reason: String,
    pub default_checked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrashEventItem {
    pub timestamp_ts: i64,
    pub time_str: String,
    pub app_label: String,
    pub fault_module: String,
    pub event_kind: String,
    pub diagnosis: String,
    pub report_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkstationHealthOverview {
    pub uptime_secs: u64,
    pub uptime_label: String,
    pub uptime_level: String,
    pub uptime_advice: String,
    pub total_mem_bytes: u64,
    pub used_mem_bytes: u64,
    pub mem_used_percent: f64,
    pub mem_level: String,
    pub mem_advice: String,
    pub c_free_bytes: u64,
    pub c_total_bytes: u64,
    pub c_level: String,
    pub c_advice: String,
    pub disks: Vec<DiskHealthItem>,
    pub zombies: Vec<ZombieProcessItem>,
    pub zombie_total_mem_bytes: u64,
    pub recent_crashes: Vec<CrashEventItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemTrimResult {
    pub before_used_bytes: u64,
    pub after_used_bytes: u64,
    pub freed_ram_bytes: u64,
    pub before_percent: f64,
    pub after_percent: f64,
    pub trimmed_processes: usize,
    pub standby_purged: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactAppItem {
    pub name: String,
    pub path: String,
    pub tag: String,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub saved_bytes: u64,
    pub est_further_save_bytes: u64,
    pub ratio_percent: f64,
    pub is_compressed: bool,
    pub active_running: bool,
    pub requires_admin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrphanAppDataItem {
    pub name: String,
    pub path: String,
    pub scope_label: String,
    pub size_bytes: u64,
    pub file_count: usize,
    pub last_active_ts: i64,
    pub inactive_days: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AwakeGuardStatus {
    pub active: bool,
    pub keep_screen_on: bool,
    pub mode_label: String,
    pub until_ts: i64,
    pub remaining_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckInfo {
    pub checked_ok: bool,
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    pub release_title: String,
    pub release_notes: String,
    pub published_at: String,
    pub html_url: String,
    pub asset_name: String,
    pub asset_size: u64,
    pub asset_url: String,
    pub expected_sha256: String,
    pub install_kind: String,
    pub status_msg: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateApplyResult {
    pub success: bool,
    pub new_version: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RogueRuleItem {
    pub id: String,
    pub title: String,
    pub tier: String, // "must_block" | "optional_block"
    pub description: String,
    pub targets_hint: String,
    pub blocked: bool,
    pub installed_locally: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomRogueBlockItem {
    pub id: String,
    pub exe_name: String,
    pub publisher: String,
    pub cert_thumbprint: String,
    pub added_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RogueFeedStatus {
    pub feed_version: String,
    pub updated_at: String,
    pub sync_interval_days: u32,
    pub last_sync_ts: i64,
    pub next_due_ts: i64,
    pub is_due: bool,
    pub source_kind: String, // "cloud_synced" | "builtin_snapshot"
    pub cert_total: usize,
    pub cert_blocked_active: usize,
    pub srp_active: bool,
    pub last_sync_msg: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RogueShieldOverview {
    pub is_elevated: bool,
    pub pua_enabled: bool,
    pub wps_adblock_active: bool,
    pub must_block_total: usize,
    pub must_block_active: usize,
    pub feed: RogueFeedStatus,
    pub rules: Vec<RogueRuleItem>,
    pub custom_blocks: Vec<CustomRogueBlockItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallerInspectReport {
    pub file_path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub has_signature: bool,
    pub publisher: String,
    pub issuer: String,
    pub cert_thumbprint: String,
    pub cert_already_blocked: bool,
    pub risk_level: String, // "safe" | "caution" | "danger"
    pub verdict_title: String,
    pub summary_advice: String,
    pub findings: Vec<String>,
    pub can_custom_block: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanPrintShareStatus {
    pub print_rpc_fixed: bool,
    pub smb_nas_unlocked: bool,
    pub status_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WinUpdateGuardStatus {
    pub no_auto_reboot: bool,
    pub lock_gpu_drivers: bool,
    pub paused_until: String,
    pub is_paused: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbDriveInfo {
    pub mount_point: String,
    pub label: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub immunized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbRescueReport {
    pub drive: String,
    pub unhidden_folders: usize,
    pub unhidden_files: usize,
    pub quarantined_malicious_lnks: usize,
    pub quarantined_worm_scripts: usize,
    pub immunized: bool,
    pub recovered_samples: Vec<String>,
    pub summary_msg: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostsShieldStatus {
    pub active: bool,
    pub blocked_domain_count: usize,
    pub available_domain_count: usize,
    pub custom_intranet_lines: usize,
    pub feed_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DpiFixItem {
    pub exe_path: String,
    pub exe_name: String,
    pub mode: String, // "gdi_enhanced" | "app_aware"
    pub mode_label: String,
    pub exists_on_disk: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssocCandidateApp {
    pub name: String,
    pub exe_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileAssocItem {
    pub ext: String,
    pub category: String,
    pub prog_id: String,
    pub current_app_name: String,
    pub current_exe_path: String,
    pub health: String, // "healthy" | "broken" | "hijacked" | "unassigned"
    pub problem_detail: String,
    pub candidates: Vec<AssocCandidateApp>,
}

// ============================================================================
// 日常办公提效六大模块数据结构 (v1.0.0-beta.6)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RescueCandidateItem {
    pub id: String,
    pub app_kind: String, // "cad" | "wps" | "office"
    pub app_label: String,
    pub source_path: String,
    pub display_name: String,
    pub restore_ext: String,
    pub size_bytes: u64,
    pub modified_ts: i64,
    pub age_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RescueRestoreResult {
    pub restored_path: String,
    pub size_bytes: u64,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct BatchRenameRequest {
    pub folder_path: String,
    pub include_subdirs: bool,
    pub ext_filter: String, // "all" | "cad" | "pdf_doc" | "office" | "image" | custom
    pub find_text: String,
    pub replace_text: String,
    pub strip_copy_suffix: bool,
    pub prefix: String,
    pub suffix: String,
    pub number_mode: String, // "none" | "prefix" | "suffix"
    pub number_start: u32,
    pub number_pad: u8,
    pub number_sep: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RenamePreviewRow {
    pub old_path: String,
    pub old_name: String,
    pub new_path: String,
    pub new_name: String,
    pub rel_dir: String,
    pub changed: bool,
    pub conflict: bool,
    pub conflict_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchRenamePreview {
    pub folder_path: String,
    pub total_matched: usize,
    pub changed_count: usize,
    pub conflict_count: usize,
    pub can_undo: bool,
    pub last_undo_summary: Option<String>,
    pub rows: Vec<RenamePreviewRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchRenameResult {
    pub renamed_count: usize,
    pub can_undo: bool,
    pub last_undo_summary: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestExportResult {
    pub csv_path: String,
    pub row_count: usize,
    pub total_bytes: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncPair {
    pub id: String,
    pub name: String,
    pub source_dir: String,
    pub target_dir: String,
    #[serde(default = "default_true")]
    pub skip_temp_locks: bool,
    #[serde(default)]
    pub last_synced_at: Option<String>,
}

fn default_true() -> bool { true }

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncDiffItem {
    pub rel_path: String,
    pub action: String, // "add" | "update" | "newer_on_target"
    pub size_bytes: u64,
    pub src_mtime: i64,
    pub dst_mtime: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncPreviewReport {
    pub source_dir: String,
    pub target_dir: String,
    pub add_count: usize,
    pub update_count: usize,
    pub unchanged_count: usize,
    pub skipped_newer_on_target: usize,
    pub transfer_bytes: u64,
    pub samples: Vec<SyncDiffItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncExecuteResult {
    pub copied_files: usize,
    pub copied_bytes: u64,
    pub skipped_newer_on_target: usize,
    pub duration_ms: u64,
    pub synced_at: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct FastSearchRequest {
    pub roots: Vec<String>,
    pub query: String,
    pub category: String, // "all" | "cad" | "office" | "pdf_doc" | "image" | "video" | "archive"
    pub max_age_days: u32,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FastSearchHit {
    pub path: String,
    pub name: String,
    pub parent_dir: String,
    pub category: String,
    pub size_bytes: u64,
    pub modified_ts: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FastSearchReport {
    pub duration_ms: u64,
    pub scanned_files: usize,
    pub truncated: bool,
    pub hits: Vec<FastSearchHit>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetCheckStep {
    pub id: String,
    pub title: String,
    pub status: String, // "ok" | "warn" | "fail"
    pub latency_ms: Option<u64>,
    pub summary: String,
    pub advice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetAdapterInfo {
    pub name: String,
    pub description: String,
    pub mac_address: String,
    pub ipv4: String,
    pub subnet_mask: String,
    pub gateway: String,
    pub dns_servers: Vec<String>,
    pub dhcp_enabled: bool,
    pub link_speed_label: String,
    pub link_speed_mbps: u64,
    pub is_wireless: bool,
    pub is_up: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetDiagReport {
    pub checked_at: String,
    pub nas_host: String,
    pub nas_cred_user: Option<String>,
    pub overall_level: String, // "ok" | "warn" | "fail"
    pub overall_summary: String,
    pub adapters: Vec<NetAdapterInfo>,
    pub steps: Vec<NetCheckStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpSwitchProfile {
    pub id: String,
    pub name: String,
    pub adapter_name: String,
    pub dhcp: bool,
    pub ip: String,
    pub subnet_mask: String,
    pub gateway: String,
    pub dns1: String,
    pub dns2: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpSwitchOverview {
    pub is_elevated: bool,
    pub adapters: Vec<NetAdapterInfo>,
    pub profiles: Vec<IpSwitchProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GpuBindingItem {
    pub exe_path: String,
    pub exe_name: String,
    pub app_label: String,
    pub high_perf_bound: bool,
    pub exists_on_disk: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GpuBindingOverview {
    pub detected_gpus: Vec<String>,
    pub has_dual_gpu: bool,
    pub items: Vec<GpuBindingItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkstationAssetCard {
    pub generated_at: String,
    pub hostname: String,
    pub username: String,
    pub os_version: String,
    pub uptime_label: String,
    pub cpu_model: String,
    pub ram_summary: String,
    pub gpus: Vec<String>,
    pub network_summary: Vec<String>,
    pub disks_summary: Vec<String>,
    pub formatted_text: String,
}

pub fn resolve_data_dir() -> (PathBuf, bool) {
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
        if dir.join("portable.flag").exists() {
            let p = dir.join("OfficeClean_Data");
            let _ = fs::create_dir_all(&p);
            return (p, true);
        }
    }
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir).join("OfficeClean");
    let _ = fs::create_dir_all(&base);
    (base, false)
}

pub fn atomic_write_json<T: Serialize>(path: &Path, val: &T) -> Result<(), String> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let json = serde_json::to_vec_pretty(val).map_err(|e| format!("序列化失败: {e}"))?;
    if let Some(par) = path.parent() { let _ = fs::create_dir_all(par); }
    let fname = path.file_name().map_or_else(|| "data.json".into(), |n| n.to_string_lossy().into_owned());
    let tmp = path.with_file_name(format!(".{fname}.{}.{}.tmp", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    fs::write(&tmp, json).map_err(|e| format!("写入临时文件失败: {e}"))?;
    let mut last_err = None;
    for attempt in 0..5 {
        match fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt < 4 { std::thread::sleep(std::time::Duration::from_millis(20)); }
            }
        }
    }
    let _ = fs::remove_file(&tmp);
    Err(format!("原子写入失败: {}", last_err.map(|e| e.to_string()).unwrap_or_default()))
}

pub fn load_config() -> AppConfig {
    let p = resolve_data_dir().0.join("config.json");
    fs::read_to_string(&p).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| {
        let selected_rule_ids = builtin_rules().into_iter().filter(|r| r.risk == RiskLevel::Safe && r.default_checked).map(|r| r.id).collect();
        let cfg = AppConfig {
            use_recycle_bin: true, global_recent_guard_hours: 12, excluded_paths: vec![], custom_rule_age_days: HashMap::new(),
            schedule: ScheduleConfig {
                enabled: false, frequency: ScheduleFrequency::Weekly, time_of_day: "12:30".into(),
                day_of_period: 5, run_only_when_idle: false, use_recycle_bin: true, selected_rule_ids, registered_exe_path: None,
            },
            dedup: DedupConfig::default(),
        };
        let _ = atomic_write_json(&p, &cfg);
        cfg
    })
}

pub fn save_config(cfg: &AppConfig) -> Result<(), String> { atomic_write_json(&resolve_data_dir().0.join("config.json"), cfg) }
pub fn load_history() -> Vec<CleanReport> {
    fs::read_to_string(resolve_data_dir().0.join("history.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}
pub fn append_history(report: CleanReport) -> Result<(), String> {
    let mut list = load_history();
    list.insert(0, report);
    list.truncate(50);
    atomic_write_json(&resolve_data_dir().0.join("history.json"), &list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_atomic_write_json_concurrent_safety() {
        let dir = std::env::temp_dir().join(format!("oc_models_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("config.json");
        std::thread::scope(|s| {
            for i in 0..8 {
                let p = &target;
                s.spawn(move || {
                    atomic_write_json(p, &serde_json::json!({"worker": i, "ok": true})).unwrap();
                });
            }
        });
        let loaded: serde_json::Value = serde_json::from_str(&fs::read_to_string(&target).unwrap()).unwrap();
        assert_eq!(loaded["ok"], true);
        let _ = fs::remove_dir_all(&dir);
    }
}
