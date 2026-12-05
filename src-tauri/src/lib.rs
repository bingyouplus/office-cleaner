pub mod cleaner;
pub mod config;
pub mod models;
pub mod rules;
pub mod scheduler;
pub mod scanner;
pub mod system;

use models::{
    AppConfig, CleanReport, CleanRequest, CleanRule, DiskSpaceInfo, LargeFileEntry,
    OfficeStorageAdvisorItem, ScanSummary, ScheduleConfig, ScheduleStatus,
};

#[tauri::command]
fn get_rules_catalog() -> Vec<CleanRule> {
    rules::builtin_rules()
}

#[tauri::command]
async fn get_disk_overview() -> Result<DiskSpaceInfo, String> {
    tauri::async_runtime::spawn_blocking(system::get_c_drive_info)
        .await
        .map_err(|e| format!("获取磁盘信息失败: {e}"))
}

#[tauri::command]
async fn scan_junk() -> Result<ScanSummary, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let cfg = config::load_config();
        scanner::run_full_scan(&cfg)
    })
    .await
    .map_err(|e| format!("扫描任务异常: {e}"))
}

#[tauri::command]
async fn clean_selected(request: CleanRequest) -> Result<CleanReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cfg = config::load_config();
        cleaner::execute_clean(&request, &cfg, "manual")
    })
    .await
    .map_err(|e| format!("清理执行异常: {e}"))
}

#[tauri::command]
async fn get_app_config() -> Result<AppConfig, String> {
    Ok(config::load_config())
}

#[tauri::command]
async fn update_app_config(new_config: AppConfig) -> Result<AppConfig, String> {
    config::save_config(&new_config)?;
    Ok(new_config)
}

#[tauri::command]
async fn get_schedule_info() -> Result<ScheduleStatus, String> {
    tauri::async_runtime::spawn_blocking(scheduler::get_schedule_status)
        .await
        .map_err(|e| format!("读取定时任务状态失败: {e}"))
}

#[tauri::command]
async fn save_schedule(schedule: ScheduleConfig) -> Result<ScheduleStatus, String> {
    tauri::async_runtime::spawn_blocking(move || scheduler::apply_schedule_config(schedule))
        .await
        .map_err(|e| format!("保存定时任务异常: {e}"))?
}

#[tauri::command]
async fn repair_schedule_path() -> Result<ScheduleStatus, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let cfg = config::load_config();
        scheduler::apply_schedule_config(cfg.schedule)
    })
    .await
    .map_err(|e| format!("修复定时任务路径失败: {e}"))?
}

#[tauri::command]
async fn get_clean_history() -> Result<Vec<CleanReport>, String> {
    Ok(config::load_history())
}

#[tauri::command]
async fn scan_large_files(min_size_mb: u64, limit: usize) -> Result<Vec<LargeFileEntry>, String> {
    tauri::async_runtime::spawn_blocking(move || scanner::scan_c_large_files(min_size_mb, limit))
        .await
        .map_err(|e| format!("扫描大文件异常: {e}"))
}

#[tauri::command]
async fn get_storage_advisors() -> Result<Vec<OfficeStorageAdvisorItem>, String> {
    tauri::async_runtime::spawn_blocking(system::inspect_office_storage_advisors)
        .await
        .map_err(|e| format!("空间迁移诊断异常: {e}"))
}

#[tauri::command]
fn open_in_explorer(path: String) -> Result<(), String> {
    system::reveal_in_explorer(&path)
}

/// 供 `main.rs` 识别 `--silent-clean` 参数时直接调用的无窗口静默清理逻辑
pub fn run_silent_scheduled_clean() {
    cleaner::run_headless_scheduled_clean();
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            get_rules_catalog,
            get_disk_overview,
            scan_junk,
            clean_selected,
            get_app_config,
            update_app_config,
            get_schedule_info,
            save_schedule,
            repair_schedule_path,
            get_clean_history,
            scan_large_files,
            get_storage_advisors,
            open_in_explorer,
        ])
        .run(tauri::generate_context!())
        .expect("启动 OfficeClean 应用程序失败");
}
