pub mod dedup;
pub mod engine;
pub mod models;
pub mod profile_dirs;
pub mod rules;
pub mod scheduler;
pub mod system;
pub mod wps;

use engine::ScanCache;
use models::*;
use serde::Serialize;
use std::sync::{Arc, Mutex};
use tauri::State;

#[derive(Default)]
struct SharedScanState(Arc<Mutex<Option<ScanCache>>>);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CleanActionResult {
    report: CleanReport,
    updated_summary: Option<ScanSummary>,
    disk: DiskSpaceInfo,
}

async fn bg<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())
}

#[tauri::command]
fn get_rules_catalog() -> Vec<CleanRule> { rules::builtin_rules() }
#[tauri::command]
async fn get_disk_overview() -> Result<DiskSpaceInfo, String> { bg(system::get_c_drive_info).await }

#[tauri::command]
async fn scan_junk(state: State<'_, SharedScanState>) -> Result<ScanSummary, String> {
    let arc = state.0.clone();
    bg(move || {
        let cache = engine::run_full_scan_cached(&models::load_config(), None);
        let summary = cache.summary.clone();
        if let Ok(mut g) = arc.lock() { *g = Some(cache); }
        summary
    }).await
}

#[tauri::command]
async fn clean_selected(request: CleanRequest, state: State<'_, SharedScanState>) -> Result<CleanActionResult, String> {
    let arc = state.0.clone();
    bg(move || {
        let mut cfg = models::load_config();
        if cfg.use_recycle_bin != request.use_recycle_bin {
            cfg.use_recycle_bin = request.use_recycle_bin;
            let _ = models::save_config(&cfg);
        }
        let mut g = arc.lock().map_err(|_| "扫描缓存锁异常".to_string())?;
        let (report, updated_summary) = engine::execute_clean_fast(&request, &cfg, "manual", g.as_mut());
        drop(g);
        Ok(CleanActionResult { report, updated_summary, disk: system::get_c_drive_info() })
    }).await?
}

#[tauri::command]
fn get_app_config() -> AppConfig { models::load_config() }
#[tauri::command]
fn update_app_config(new_config: AppConfig, state: State<'_, SharedScanState>) -> Result<AppConfig, String> {
    let mut latest = models::load_config();
    latest.use_recycle_bin = new_config.use_recycle_bin;
    latest.global_recent_guard_hours = new_config.global_recent_guard_hours;
    latest.excluded_paths = new_config.excluded_paths;
    latest.custom_rule_age_days = new_config.custom_rule_age_days;
    models::save_config(&latest)?;
    if let Ok(mut g) = state.0.lock() { *g = None; }
    Ok(latest)
}

#[tauri::command]
async fn get_schedule_info() -> Result<ScheduleStatus, String> { bg(scheduler::get_schedule_status).await }
#[tauri::command]
async fn save_schedule(schedule: ScheduleConfig) -> Result<ScheduleStatus, String> {
    bg(move || scheduler::apply_schedule_config(schedule)).await?
}
#[tauri::command]
async fn repair_schedule_path() -> Result<ScheduleStatus, String> {
    bg(|| {
        let cfg = models::load_config();
        if cfg.dedup.enabled { let _ = scheduler::apply_dedup_config(cfg.dedup); }
        scheduler::apply_schedule_config(cfg.schedule)
    }).await?
}

#[tauri::command]
fn get_clean_history() -> Vec<CleanReport> { models::load_history() }
#[tauri::command]
async fn scan_large_files(min_size_mb: u64, limit: usize) -> Result<Vec<LargeFileEntry>, String> {
    bg(move || engine::scan_c_large_files(min_size_mb, limit)).await
}
#[tauri::command]
async fn get_storage_advisors() -> Result<Vec<OfficeStorageAdvisorItem>, String> {
    bg(system::inspect_office_storage_advisors).await
}
#[tauri::command]
fn open_in_explorer(path: String) -> Result<(), String> { system::reveal_in_explorer(&path) }
#[tauri::command]
async fn pick_folders_dialog() -> Result<Vec<String>, String> { bg(system::pick_folders).await }

#[tauri::command]
async fn get_wps_relocation() -> Result<WpsRelocationOverview, String> { bg(wps::inspect_wps_relocation).await }
#[tauri::command]
async fn relocate_wps_dir(folder_id: String, target_drive: String) -> Result<WpsRelocateResult, String> {
    bg(move || wps::relocate_wps_folder(&folder_id, &target_drive)).await?
}
#[tauri::command]
async fn repair_wps_junction(folder_id: String) -> Result<WpsRelocationOverview, String> {
    bg(move || wps::repair_broken_wps_junction(&folder_id)).await?
}

#[tauri::command]
async fn get_user_folders_status() -> Result<UserFoldersOverview, String> { bg(profile_dirs::inspect_user_folders).await }
#[tauri::command]
async fn relocate_user_folders(target_drive: String) -> Result<UserFoldersRelocateResult, String> {
    bg(move || profile_dirs::relocate_all_user_folders(&target_drive)).await?
}

#[tauri::command]
async fn get_dedup_state() -> Result<DedupOverview, String> { bg(dedup::get_dedup_overview).await }
#[tauri::command]
async fn save_dedup_settings(config: DedupConfig) -> Result<DedupOverview, String> {
    bg(move || { scheduler::apply_dedup_config(config)?; Ok(dedup::get_dedup_overview()) }).await?
}
#[tauri::command]
async fn run_dedup_now(config: DedupConfig) -> Result<DedupReport, String> {
    bg(move || {
        let saved = scheduler::apply_dedup_config(config)?;
        dedup::run_dedup_scan(&saved, false, "manual")
    }).await?
}
#[tauri::command]
async fn delete_dedup_files(paths: Vec<String>) -> Result<DedupDeleteResult, String> {
    bg(move || dedup::trash_duplicate_files(&paths)).await?
}

pub fn run_silent_scheduled_clean() { engine::run_headless_scheduled_clean(); }
pub fn run_silent_idle_dedup() { dedup::run_headless_idle_dedup_probe(); }

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(SharedScanState::default())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            get_rules_catalog, get_disk_overview, scan_junk, clean_selected,
            get_app_config, update_app_config, get_schedule_info, save_schedule,
            repair_schedule_path, get_clean_history, scan_large_files,
            get_storage_advisors, open_in_explorer, pick_folders_dialog, get_wps_relocation,
            relocate_wps_dir, repair_wps_junction, get_user_folders_status,
            relocate_user_folders, get_dedup_state, save_dedup_settings,
            run_dedup_now, delete_dedup_files,
        ])
        .run(tauri::generate_context!())
        .expect("启动 OfficeClean 失败");
}
