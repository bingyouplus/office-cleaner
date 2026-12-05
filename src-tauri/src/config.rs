use crate::models::{AppConfig, CleanReport, RiskLevel, ScheduleConfig, ScheduleFrequency};
use crate::rules::builtin_rules;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

/// 判断是否启用绿色便携模式：若当前 exe 同级目录存在 `portable.flag` 文件，则配置与日志全部存储在同级 `data/` 目录
pub fn resolve_data_dir() -> (PathBuf, bool) {
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            if exe_dir.join("portable.flag").exists() {
                let portable_data = exe_dir.join("OfficeClean_Data");
                let _ = fs::create_dir_all(&portable_data);
                return (portable_data, true);
            }
        }
    }

    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let dir = PathBuf::from(local_app_data).join("OfficeClean");
        let _ = fs::create_dir_all(&dir);
        return (dir, false);
    }

    let fallback = std::env::temp_dir().join("OfficeClean");
    let _ = fs::create_dir_all(&fallback);
    (fallback, false)
}

pub fn default_app_config() -> AppConfig {
    let safe_rule_ids: Vec<String> = builtin_rules()
        .into_iter()
        .filter(|r| r.risk == RiskLevel::Safe && r.default_checked)
        .map(|r| r.id)
        .collect();

    AppConfig {
        use_recycle_bin: true,
        global_recent_guard_hours: 12,
        excluded_paths: vec![],
        custom_rule_age_days: HashMap::new(),
        schedule: ScheduleConfig {
            enabled: false,
            frequency: ScheduleFrequency::Weekly,
            time_of_day: "12:30".into(), // 办公电脑常在中午开机且午休空闲，比凌晨关机时间更实用
            day_of_period: 5,            // 周五午休自动清理一周办公缓存
            run_only_when_idle: false,
            use_recycle_bin: true,
            selected_rule_ids: safe_rule_ids,
            registered_exe_path: None,
        },
    }
}

fn config_file_path() -> PathBuf {
    resolve_data_dir().0.join("config.json")
}

fn history_file_path() -> PathBuf {
    resolve_data_dir().0.join("history.json")
}

pub fn load_config() -> AppConfig {
    let path = config_file_path();
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(cfg) = serde_json::from_str::<AppConfig>(&raw) {
            return cfg;
        }
    }
    let cfg = default_app_config();
    let _ = save_config(&cfg);
    cfg
}

pub fn save_config(cfg: &AppConfig) -> Result<(), String> {
    let path = config_file_path();
    let json = serde_json::to_string_pretty(cfg).map_err(|e| format!("序列化配置失败: {e}"))?;
    fs::write(&path, json).map_err(|e| format!("写入配置文件失败: {e}"))
}

pub fn load_history() -> Vec<CleanReport> {
    let path = history_file_path();
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(list) = serde_json::from_str::<Vec<CleanReport>>(&raw) {
            return list;
        }
    }
    vec![]
}

pub fn append_history(report: CleanReport) -> Result<(), String> {
    let mut list = load_history();
    list.insert(0, report);
    if list.len() > 50 {
        list.truncate(50);
    }
    let path = history_file_path();
    let json = serde_json::to_string_pretty(&list).map_err(|e| format!("序列化清理日志失败: {e}"))?;
    fs::write(&path, json).map_err(|e| format!("保存清理日志失败: {e}"))
}
