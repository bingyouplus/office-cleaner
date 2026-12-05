use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    /// 绝对安全：纯缓存、日志、过期临时文件，支持定期自动静默清理
    Safe,
    /// 谨慎清理：如超过 N 天的 CAD 自动保存 (.sv$)、WPS 历史备份、Office 未保存恢复残留
    Caution,
    /// 深度清理：如系统更新下载缓存，通常需管理员权限手动触发
    Deep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    Cad,
    Wps,
    Office,
    CommBrowser,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTargetKind {
    DirectoryScan,
    RecycleBin,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanRule {
    pub id: String,
    pub name: String,
    pub category: RuleCategory,
    pub description: String,
    pub risk: RiskLevel,
    pub default_checked: bool,
    pub target_kind: RuleTargetKind,
    /// 支持 %TEMP%, %LOCALAPPDATA%, %APPDATA%, %USERPROFILE% 及目录级单层 * 通配符
    pub path_patterns: Vec<String>,
    /// 若为空则匹配目录下所有非受保护文件；非空则仅匹配指定后缀（小写，不含点，如 "ac$", "sv$", "log", "tmp"）或前缀通配
    pub extensions: Vec<String>,
    /// 文件名通配前缀（可选，如 "thumbcache_"）
    pub filename_prefixes: Vec<String>,
    /// 仅清理修改时间早于 N 天的文件（0 表示不限天数，仅跳过正在占用的文件）
    pub min_age_days: u32,
    /// 关联的进程名（小写，如 "acad.exe", "wps.exe"）；检测到运行时触发安全保护提示
    pub protect_processes: Vec<String>,
    /// 办公安全说明（在前端展示为什么安全或需要注意什么）
    pub safety_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannedFileItem {
    pub path: String,
    pub size_bytes: u64,
    pub modified_ts: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleScanResult {
    pub rule: CleanRule,
    pub total_bytes: u64,
    pub file_count: usize,
    pub sample_files: Vec<ScannedFileItem>,
    pub active_processes: Vec<String>,
    pub skipped_locked_or_denied: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanSummary {
    pub scanned_at: String,
    pub duration_ms: u64,
    pub total_reclaimable_bytes: u64,
    pub safe_reclaimable_bytes: u64,
    pub total_file_count: usize,
    pub running_alerts: Vec<RunningAppAlert>,
    pub results: Vec<RuleScanResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunningAppAlert {
    pub app_label: String,
    pub process_name: String,
    pub advice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskSpaceInfo {
    pub drive: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub used_percent: f64,
    pub is_portable_mode: bool,
    pub current_exe_path: String,
    pub data_dir_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanRequest {
    pub rule_ids: Vec<String>,
    pub use_recycle_bin: bool,
    /// 手动清理时用户是否确认忽略正在运行的关联软件继续清理可删缓存
    pub ignore_running_processes: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanReport {
    pub finished_at: String,
    pub trigger_mode: String, // "manual" | "scheduled"
    pub freed_bytes: u64,
    pub deleted_count: usize,
    pub skipped_count: usize,
    pub skipped_running_rules: Vec<String>,
    pub use_recycle_bin: bool,
    pub details: Vec<RuleCleanDetail>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleCleanDetail {
    pub rule_id: String,
    pub rule_name: String,
    pub freed_bytes: u64,
    pub deleted_count: usize,
    pub skipped_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScheduleFrequency {
    Daily,
    Weekly,
    Monthly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleConfig {
    pub enabled: bool,
    pub frequency: ScheduleFrequency,
    /// "HH:MM" 24小时制，如 "12:30"（午休时间）或 "18:30"
    pub time_of_day: String,
    /// Weekly: 1(周一)..=7(周日)；Monthly: 1..=28
    pub day_of_period: u8,
    /// 仅在系统空闲时执行
    pub run_only_when_idle: bool,
    /// 定时清理时是否移入回收站（默认 true，给办公人员留后悔药）
    pub use_recycle_bin: bool,
    /// 定时任务绑定的安全规则 ID 列表
    pub selected_rule_ids: Vec<String>,
    /// 上次注册计划任务时记录的 exe 绝对路径（用于绿色单文件移动位置后的路径漂移检测）
    pub registered_exe_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleStatus {
    pub config: ScheduleConfig,
    pub task_exists_in_os: bool,
    pub path_drifted: bool,
    pub current_exe_path: String,
    pub task_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppConfig {
    pub use_recycle_bin: bool,
    /// 全局附加保护：永不清理修改时间在 N 小时内的普通临时文件
    pub global_recent_guard_hours: u32,
    /// 自定义排除目录白名单
    pub excluded_paths: Vec<String>,
    /// 覆盖单条规则的保留天数（可选）
    pub custom_rule_age_days: std::collections::HashMap<String, u32>,
    pub schedule: ScheduleConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LargeFileEntry {
    pub path: String,
    pub name: String,
    pub size_bytes: u64,
    pub modified_ts: i64,
    pub tag: String,
    pub advice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfficeStorageAdvisorItem {
    pub app_name: String,
    pub path: String,
    pub size_bytes: u64,
    pub advice: String,
    pub exists: bool,
}
