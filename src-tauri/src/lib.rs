pub mod dailytools;
pub mod dedup;
pub mod deepcare;
pub mod engine;
pub mod models;
pub mod optimizer;
pub mod powertools;
pub mod profile_dirs;
pub mod rogue_guard;
pub mod rules;
pub mod scheduler;
pub mod system;
pub mod toolkit;
pub mod updater;
pub mod worksuite;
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

const AUTH_DENIED_MSG: &str = "请向粤建二院申请权限";

fn require_auth() -> Result<(), String> {
    if system::check_org_permission() { Ok(()) } else { Err(AUTH_DENIED_MSG.into()) }
}

async fn bg<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    require_auth()?;
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())
}

#[tauri::command]
fn check_org_auth() -> bool { system::check_org_permission() }
#[tauri::command]
fn get_rules_catalog() -> Result<Vec<CleanRule>, String> { require_auth()?; Ok(rules::builtin_rules()) }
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
fn get_app_config() -> Result<AppConfig, String> { require_auth()?; Ok(models::load_config()) }
#[tauri::command]
fn update_app_config(new_config: AppConfig, state: State<'_, SharedScanState>) -> Result<AppConfig, String> {
    require_auth()?;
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
fn get_clean_history() -> Result<Vec<CleanReport>, String> { require_auth()?; Ok(models::load_history()) }
#[tauri::command]
async fn scan_large_files(min_size_mb: u64, limit: usize) -> Result<Vec<LargeFileEntry>, String> {
    bg(move || engine::scan_c_large_files(min_size_mb, limit)).await
}
#[tauri::command]
async fn get_storage_advisors() -> Result<Vec<OfficeStorageAdvisorItem>, String> {
    bg(system::inspect_office_storage_advisors).await
}
#[tauri::command]
fn open_in_explorer(path: String) -> Result<(), String> { require_auth()?; system::reveal_in_explorer(&path) }
#[tauri::command]
async fn pick_folders_dialog() -> Result<Vec<String>, String> { bg(system::pick_folders).await }
#[tauri::command]
async fn pick_file_dialog() -> Result<Option<String>, String> { bg(system::pick_single_file).await }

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
        let saved = match scheduler::apply_dedup_config(config.clone()) {
            Ok(s) => s,
            Err(_) => {
                let mut app_cfg = models::load_config();
                app_cfg.dedup = config.clone();
                let _ = models::save_config(&app_cfg);
                config
            }
        };
        dedup::run_dedup_scan(&saved, false, "manual")
    }).await?
}
#[tauri::command]
async fn delete_dedup_files(paths: Vec<String>) -> Result<DedupDeleteResult, String> {
    bg(move || dedup::trash_duplicate_files(&paths)).await?
}
#[tauri::command]
fn get_dedup_progress() -> Result<DedupProgress, String> {
    require_auth()?;
    Ok(dedup::get_dedup_progress())
}
#[tauri::command]
fn cancel_dedup_scan() -> Result<(), String> {
    require_auth()?;
    dedup::cancel_dedup_scan();
    Ok(())
}
#[tauri::command]
async fn inspect_dedup_dirs(dirs: Vec<String>) -> Result<Vec<DedupDirCheck>, String> {
    bg(move || dedup::inspect_dedup_dirs(&dirs)).await
}

#[tauri::command]
async fn get_optimizer_state() -> Result<OptimizerOverview, String> {
    bg(optimizer::get_optimizer_overview).await
}
#[tauri::command]
async fn set_startup_enabled(id: String, enabled: bool) -> Result<OptimizerOverview, String> {
    bg(move || optimizer::set_startup_item_enabled(&id, enabled)).await?
}
#[tauri::command]
async fn set_system_tweak(id: String, optimize: bool) -> Result<OptimizerOverview, String> {
    bg(move || optimizer::set_system_tweak_state(&id, optimize)).await?
}
#[tauri::command]
async fn apply_recommended_optimizations() -> Result<OptimizerActionResult, String> {
    bg(optimizer::apply_recommended_all).await?
}
#[tauri::command]
async fn restore_optimizer_backup() -> Result<OptimizerOverview, String> {
    bg(optimizer::restore_all_from_backup).await?
}

#[tauri::command]
async fn inspect_file_locks(target_path: String) -> Result<FileLockReport, String> {
    bg(move || toolkit::inspect_file_locks(&target_path)).await?
}
#[tauri::command]
async fn unlock_file_processes(target_path: String, pids: Vec<u32>) -> Result<FileLockReport, String> {
    bg(move || toolkit::unlock_file_processes(&target_path, &pids)).await?
}
#[tauri::command]
async fn scan_app_remnants() -> Result<Vec<AppRemnantItem>, String> {
    bg(toolkit::scan_app_remnants).await
}
#[tauri::command]
async fn clean_app_remnants(paths: Vec<String>) -> Result<SimpleCleanResult, String> {
    bg(move || toolkit::clean_app_remnants(&paths)).await?
}
#[tauri::command]
async fn scan_heavy_folders(limit: usize) -> Result<Vec<HeavyFolderItem>, String> {
    bg(move || toolkit::scan_c_heavy_folders(limit)).await
}
#[tauri::command]
async fn get_context_menus() -> Result<ContextMenuOverview, String> {
    bg(toolkit::get_context_menu_overview).await
}
#[tauri::command]
async fn set_context_menu_state(clsid: String, enabled: bool) -> Result<ContextMenuOverview, String> {
    bg(move || toolkit::set_context_menu_enabled(&clsid, enabled)).await?
}
#[tauri::command]
async fn apply_recommended_context_menus() -> Result<ContextMenuOverview, String> {
    bg(toolkit::apply_recommended_context_menus).await?
}
#[tauri::command]
async fn restore_context_menus() -> Result<ContextMenuOverview, String> {
    bg(toolkit::restore_context_menus).await?
}
#[tauri::command]
async fn run_first_aid(action_id: String) -> Result<FirstAidResult, String> {
    bg(move || toolkit::execute_first_aid(&action_id)).await?
}
#[tauri::command]
async fn scan_chat_storage(min_age_days: u32) -> Result<ChatStorageOverview, String> {
    bg(move || toolkit::scan_chat_storage(min_age_days)).await
}
#[tauri::command]
async fn clean_chat_storage(bucket_ids: Vec<String>, min_age_days: u32) -> Result<SimpleCleanResult, String> {
    bg(move || toolkit::clean_chat_storage(&bucket_ids, min_age_days)).await?
}

#[tauri::command]
async fn get_system_giants() -> Result<SystemGiantsOverview, String> {
    bg(deepcare::get_system_giants).await
}
#[tauri::command]
async fn set_hibernation_mode(mode: String) -> Result<SimpleCleanResult, String> {
    bg(move || deepcare::set_hibernation_mode(&mode)).await?
}
#[tauri::command]
async fn clean_windows_update_cache() -> Result<SimpleCleanResult, String> {
    bg(deepcare::clean_windows_update_cache).await?
}
#[tauri::command]
async fn get_font_fix_overview() -> Result<FontFixOverview, String> {
    bg(deepcare::get_font_fix_overview).await
}
#[tauri::command]
async fn rebuild_font_cache() -> Result<SimpleCleanResult, String> {
    bg(deepcare::rebuild_font_cache).await?
}
#[tauri::command]
async fn clean_duplicate_fonts(paths: Vec<String>) -> Result<SimpleCleanResult, String> {
    bg(move || deepcare::clean_duplicate_fonts(&paths)).await?
}
#[tauri::command]
async fn get_workstation_health() -> Result<WorkstationHealthOverview, String> {
    bg(deepcare::get_workstation_health).await
}
#[tauri::command]
async fn kill_zombie_processes(pids: Vec<u32>) -> Result<SimpleCleanResult, String> {
    bg(move || deepcare::kill_zombie_processes(&pids)).await?
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CompactActionResult {
    item: CompactAppItem,
    result: SimpleCleanResult,
}

#[tauri::command]
async fn trim_system_memory(deep_standby: bool) -> Result<MemTrimResult, String> {
    bg(move || powertools::trim_system_memory(deep_standby)).await?
}
#[tauri::command]
async fn scan_compactable_apps() -> Result<Vec<CompactAppItem>, String> {
    bg(powertools::scan_compactable_apps).await
}
#[tauri::command]
async fn inspect_compact_dir(target_dir: String) -> Result<CompactAppItem, String> {
    bg(move || powertools::inspect_compact_dir(&target_dir)).await?
}
#[tauri::command]
async fn compact_app_directory(target_dir: String, compress: bool) -> Result<CompactActionResult, String> {
    bg(move || {
        let (item, result) = powertools::compact_app_directory(&target_dir, compress)?;
        Ok(CompactActionResult { item, result })
    }).await?
}
#[tauri::command]
async fn clean_winsxs_store() -> Result<SimpleCleanResult, String> {
    bg(powertools::clean_winsxs_store).await?
}
#[tauri::command]
async fn scan_orphaned_appdata(min_inactive_days: u32) -> Result<Vec<OrphanAppDataItem>, String> {
    bg(move || powertools::scan_orphaned_appdata(min_inactive_days)).await
}
#[tauri::command]
async fn clean_orphaned_appdata(paths: Vec<String>) -> Result<SimpleCleanResult, String> {
    bg(move || powertools::clean_orphaned_appdata(&paths)).await?
}
#[tauri::command]
fn get_awake_status() -> Result<AwakeGuardStatus, String> {
    require_auth()?;
    Ok(powertools::get_awake_status())
}
#[tauri::command]
async fn set_awake_guard(minutes: u32, until_morning: bool, keep_screen_on: bool) -> Result<AwakeGuardStatus, String> {
    bg(move || powertools::set_awake_guard(minutes, until_morning, keep_screen_on)).await
}

#[tauri::command]
async fn check_app_update() -> Result<UpdateCheckInfo, String> {
    bg(updater::check_app_update).await
}
#[tauri::command]
async fn perform_online_update() -> Result<UpdateApplyResult, String> {
    bg(updater::perform_online_update).await?
}
#[tauri::command]
async fn get_rogue_shield() -> Result<RogueShieldOverview, String> {
    bg(rogue_guard::get_rogue_shield_overview).await
}
#[tauri::command]
async fn set_rogue_rule(rule_id: String, block: bool) -> Result<RogueShieldOverview, String> {
    bg(move || rogue_guard::set_rogue_rule_state(&rule_id, block)).await?
}
#[tauri::command]
async fn apply_recommended_rogue_shield() -> Result<RogueShieldOverview, String> {
    bg(rogue_guard::apply_recommended_rogue_shield).await?
}
#[tauri::command]
async fn restore_all_rogue_shield() -> Result<RogueShieldOverview, String> {
    bg(rogue_guard::restore_all_rogue_shield).await?
}
#[tauri::command]
async fn inspect_installer_file(file_path: String) -> Result<InstallerInspectReport, String> {
    bg(move || rogue_guard::inspect_installer_file(&file_path)).await?
}
#[tauri::command]
async fn block_custom_rogue_exe(file_path: String) -> Result<RogueShieldOverview, String> {
    bg(move || rogue_guard::block_custom_rogue_executable(&file_path)).await?
}
#[tauri::command]
async fn remove_custom_rogue_block(id: String) -> Result<RogueShieldOverview, String> {
    bg(move || rogue_guard::remove_custom_rogue_block(&id)).await?
}
#[tauri::command]
async fn trash_dangerous_installer(file_path: String) -> Result<SimpleCleanResult, String> {
    bg(move || rogue_guard::trash_dangerous_installer(&file_path)).await?
}
#[tauri::command]
async fn sync_rogue_feed(force: bool) -> Result<RogueShieldOverview, String> {
    bg(move || rogue_guard::sync_rogue_feed(force)).await?
}

#[tauri::command]
async fn get_lan_print_share_status() -> Result<LanPrintShareStatus, String> {
    bg(worksuite::get_lan_print_share_status).await
}
#[tauri::command]
async fn set_lan_print_share_fix(enable: bool) -> Result<LanPrintShareStatus, String> {
    bg(move || worksuite::set_lan_print_share_fix(enable)).await?
}
#[tauri::command]
async fn get_win_update_guard() -> Result<WinUpdateGuardStatus, String> {
    bg(worksuite::get_win_update_guard_status).await
}
#[tauri::command]
async fn set_win_update_guard(
    no_auto_reboot: Option<bool>,
    lock_gpu_drivers: Option<bool>,
    pause_days: Option<u32>,
) -> Result<WinUpdateGuardStatus, String> {
    bg(move || worksuite::set_win_update_guard(no_auto_reboot, lock_gpu_drivers, pause_days)).await?
}
#[tauri::command]
async fn list_usb_drives() -> Result<Vec<UsbDriveInfo>, String> {
    bg(worksuite::list_removable_usb_drives).await
}
#[tauri::command]
async fn rescue_usb_drive(drive_root: String, immunize: bool) -> Result<UsbRescueReport, String> {
    bg(move || worksuite::rescue_usb_drive(&drive_root, immunize)).await?
}
#[tauri::command]
async fn get_hosts_shield_status() -> Result<HostsShieldStatus, String> {
    bg(worksuite::get_hosts_shield_status).await
}
#[tauri::command]
async fn set_hosts_ad_shield(enable: bool) -> Result<HostsShieldStatus, String> {
    bg(move || worksuite::set_hosts_ad_shield(enable)).await?
}
#[tauri::command]
async fn get_dpi_fixes() -> Result<Vec<DpiFixItem>, String> {
    bg(worksuite::get_dpi_fixes).await
}
#[tauri::command]
async fn set_exe_dpi_fix(exe_path: String, mode: String) -> Result<Vec<DpiFixItem>, String> {
    bg(move || worksuite::set_exe_dpi_fix(&exe_path, &mode)).await?
}
#[tauri::command]
async fn diagnose_file_associations() -> Result<Vec<FileAssocItem>, String> {
    bg(worksuite::diagnose_file_associations).await
}
#[tauri::command]
async fn repair_file_association(ext: String, target_exe: String) -> Result<Vec<FileAssocItem>, String> {
    bg(move || worksuite::repair_file_association(&ext, &target_exe)).await?
}
#[tauri::command]
async fn open_default_apps_panel(ext: String) -> Result<(), String> {
    bg(move || worksuite::open_system_default_apps_panel(&ext)).await?
}

#[tauri::command]
fn open_file_default(path: String) -> Result<(), String> {
    require_auth()?;
    dailytools::open_file_with_default_app(&path)
}
#[tauri::command]
async fn scan_unsaved_rescues(max_age_days: u32) -> Result<Vec<RescueCandidateItem>, String> {
    bg(move || dailytools::scan_unsaved_rescues(max_age_days)).await
}
#[tauri::command]
async fn restore_rescue_file(source_path: String, restore_ext: String) -> Result<RescueRestoreResult, String> {
    bg(move || dailytools::restore_rescue_file(&source_path, &restore_ext)).await?
}
#[tauri::command]
async fn preview_batch_rename(request: BatchRenameRequest) -> Result<BatchRenamePreview, String> {
    bg(move || dailytools::preview_batch_rename(&request)).await?
}
#[tauri::command]
async fn execute_batch_rename(request: BatchRenameRequest) -> Result<BatchRenameResult, String> {
    bg(move || dailytools::execute_batch_rename(&request)).await?
}
#[tauri::command]
async fn undo_last_batch_rename() -> Result<BatchRenameResult, String> {
    bg(dailytools::undo_last_batch_rename).await?
}
#[tauri::command]
async fn export_folder_manifest_csv(folder_path: String, include_subdirs: bool) -> Result<ManifestExportResult, String> {
    bg(move || dailytools::export_folder_manifest_csv(&folder_path, include_subdirs)).await?
}
#[tauri::command]
fn get_sync_pairs() -> Result<Vec<SyncPair>, String> {
    require_auth()?;
    Ok(dailytools::get_sync_pairs())
}
#[tauri::command]
async fn save_sync_pair(pair: SyncPair) -> Result<Vec<SyncPair>, String> {
    bg(move || dailytools::save_sync_pair(pair)).await?
}
#[tauri::command]
async fn remove_sync_pair(id: String) -> Result<Vec<SyncPair>, String> {
    bg(move || dailytools::remove_sync_pair(&id)).await?
}
#[tauri::command]
async fn preview_incremental_sync(
    source_dir: String,
    target_dir: String,
    skip_temp_locks: bool,
) -> Result<SyncPreviewReport, String> {
    bg(move || dailytools::preview_incremental_sync(&source_dir, &target_dir, skip_temp_locks)).await?
}
#[tauri::command]
async fn execute_incremental_sync(
    pair_id: Option<String>,
    source_dir: String,
    target_dir: String,
    skip_temp_locks: bool,
) -> Result<SyncExecuteResult, String> {
    bg(move || dailytools::execute_incremental_sync(pair_id.as_deref(), &source_dir, &target_dir, skip_temp_locks)).await?
}
#[tauri::command]
async fn get_default_search_roots() -> Result<Vec<String>, String> {
    bg(dailytools::get_default_search_roots).await
}
#[tauri::command]
async fn fast_search_files(request: FastSearchRequest) -> Result<FastSearchReport, String> {
    bg(move || dailytools::fast_search_files(&request)).await?
}
#[tauri::command]
async fn run_network_diagnostics(nas_host: String) -> Result<NetDiagReport, String> {
    bg(move || dailytools::run_network_diagnostics(&nas_host)).await
}
#[tauri::command]
async fn get_ip_switch_overview() -> Result<IpSwitchOverview, String> {
    bg(dailytools::get_ip_switch_overview).await
}
#[tauri::command]
async fn save_ip_profile(profile: IpSwitchProfile) -> Result<IpSwitchOverview, String> {
    bg(move || dailytools::save_ip_profile(profile)).await?
}
#[tauri::command]
async fn delete_ip_profile(id: String) -> Result<IpSwitchOverview, String> {
    bg(move || dailytools::delete_ip_profile(&id)).await?
}
#[tauri::command]
async fn apply_ip_profile(profile_id: String) -> Result<IpSwitchOverview, String> {
    bg(move || dailytools::apply_ip_profile(&profile_id)).await?
}
#[tauri::command]
async fn get_gpu_bindings() -> Result<GpuBindingOverview, String> {
    bg(dailytools::get_gpu_bindings).await
}
#[tauri::command]
async fn set_app_high_perf_gpu(exe_path: String, enable_high_perf: bool) -> Result<GpuBindingOverview, String> {
    bg(move || dailytools::set_app_high_perf_gpu(&exe_path, enable_high_perf)).await?
}
#[tauri::command]
async fn apply_all_recommended_gpu() -> Result<GpuBindingOverview, String> {
    bg(dailytools::apply_all_recommended_gpu).await?
}
#[tauri::command]
async fn get_workstation_asset_card() -> Result<WorkstationAssetCard, String> {
    bg(dailytools::get_workstation_asset_card).await
}

pub fn run_silent_netprofile_apply(payload_path: &str) {
    if !system::check_org_permission() { return; }
    dailytools::run_headless_netprofile_apply(payload_path);
}

pub fn run_silent_standby_trim() {
    if !system::check_org_permission() { return; }
    powertools::run_headless_standby_trim();
}
pub fn run_silent_rogue_shield_apply(payload_path: &str) {
    if !system::check_org_permission() { return; }
    rogue_guard::run_headless_rogue_shield_apply(payload_path);
}
pub fn run_silent_worksuite_apply(payload_path: &str) {
    if !system::check_org_permission() { return; }
    worksuite::run_headless_worksuite_apply(payload_path);
}

pub fn run_silent_scheduled_clean() {
    if !system::check_org_permission() { return; }
    engine::run_headless_scheduled_clean();
    rogue_guard::maybe_auto_sync_rogue_feed_headless();
}
pub fn run_silent_idle_dedup() {
    if !system::check_org_permission() { return; }
    dedup::run_headless_idle_dedup_probe();
    rogue_guard::maybe_auto_sync_rogue_feed_headless();
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    updater::cleanup_previous_update_remnants();
    tauri::Builder::default()
        .manage(SharedScanState::default())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            check_org_auth, get_rules_catalog, get_disk_overview, scan_junk, clean_selected,
            get_app_config, update_app_config, get_schedule_info, save_schedule,
            repair_schedule_path, get_clean_history, scan_large_files,
            get_storage_advisors, open_in_explorer, pick_folders_dialog, get_wps_relocation,
            relocate_wps_dir, repair_wps_junction, get_user_folders_status,
            relocate_user_folders, get_dedup_state, save_dedup_settings,
            run_dedup_now, delete_dedup_files, get_dedup_progress,
            cancel_dedup_scan, inspect_dedup_dirs, get_optimizer_state,
            set_startup_enabled, set_system_tweak, apply_recommended_optimizations,
            restore_optimizer_backup, pick_file_dialog, inspect_file_locks,
            unlock_file_processes, scan_app_remnants, clean_app_remnants,
            scan_heavy_folders, get_context_menus, set_context_menu_state,
            apply_recommended_context_menus, restore_context_menus, run_first_aid,
            scan_chat_storage, clean_chat_storage,
            get_system_giants, set_hibernation_mode, clean_windows_update_cache,
            get_font_fix_overview, rebuild_font_cache, clean_duplicate_fonts,
            get_workstation_health, kill_zombie_processes,
            trim_system_memory, scan_compactable_apps, inspect_compact_dir,
            compact_app_directory, clean_winsxs_store, scan_orphaned_appdata,
            clean_orphaned_appdata, get_awake_status, set_awake_guard,
            check_app_update, perform_online_update, get_rogue_shield,
            set_rogue_rule, apply_recommended_rogue_shield, restore_all_rogue_shield,
            inspect_installer_file, block_custom_rogue_exe, remove_custom_rogue_block,
            trash_dangerous_installer, sync_rogue_feed,
            get_lan_print_share_status, set_lan_print_share_fix,
            get_win_update_guard, set_win_update_guard,
            list_usb_drives, rescue_usb_drive,
            get_hosts_shield_status, set_hosts_ad_shield,
            get_dpi_fixes, set_exe_dpi_fix,
            diagnose_file_associations, repair_file_association, open_default_apps_panel,
            open_file_default, scan_unsaved_rescues, restore_rescue_file,
            preview_batch_rename, execute_batch_rename, undo_last_batch_rename,
            export_folder_manifest_csv, get_sync_pairs, save_sync_pair, remove_sync_pair,
            preview_incremental_sync, execute_incremental_sync,
            get_default_search_roots, fast_search_files,
            run_network_diagnostics, get_ip_switch_overview, save_ip_profile,
            delete_ip_profile, apply_ip_profile,
            get_gpu_bindings, set_app_high_perf_gpu, apply_all_recommended_gpu,
            get_workstation_asset_card,
        ])
        .run(tauri::generate_context!())
        .expect("启动 OfficeClean 失败");
}

#[cfg(test)]
mod e2e_tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_chaos_legacy_schema_and_long_chinese_path_e2e_lifecycle() {
        // 视角 A（混沌与旧版升级兼容）：模拟 v0.1.0 老配置缺失 customRuleAgeDays / dedup 字段，或残缺 dedup 对象
        let legacy_json = r#"{
            "useRecycleBin": true,
            "globalRecentGuardHours": 12,
            "excludedPaths": ["D:\\涉密归档"],
            "schedule": {
                "enabled": false, "frequency": "weekly", "timeOfDay": "12:30",
                "dayOfPeriod": 5, "runOnlyWhenIdle": false, "useRecycleBin": true,
                "selectedRuleIds": [], "registeredExePath": null
            },
            "dedup": { "enabled": true }
        }"#;
        let parsed: AppConfig = serde_json::from_str(legacy_json).expect("旧版或局部配置反序列化必须 100% 兼容");
        assert!(parsed.dedup.enabled);
        assert_eq!(parsed.dedup.min_size_kb, 1024);
        assert_eq!(parsed.dedup.idle_minutes, 20);

        // 视角 B（超 280 字符深层中文路径 + 多次迁移三重同名异大小冲突零覆盖 + 扫描后追加白名单拦截）
        let base = std::env::temp_dir().join(format!("oc_e2e_long_{}", std::process::id()));
        let _ = system::remove_dir_fast(&base);

        let deep_seg = "2026年度市政道桥设计院二院重大专项工程施工图设计成果归档目录_桥梁与隧道专业第三标段提交审图中心正式版";
        let mut src_deep = base.join("C_Src");
        let mut dst_deep = base.join("D_Dst");
        for _ in 0..5 { src_deep = src_deep.join(deep_seg); dst_deep = dst_deep.join(deep_seg); }
        // 严格超越 Windows 传统 260 UTF-16 字符 (MAX_PATH) 上限，实测超长中文工程路径读写、拷贝与查重！
        assert!(src_deep.to_string_lossy().chars().count() > 280);
        fs::create_dir_all(&src_deep).unwrap();
        fs::create_dir_all(&dst_deep).unwrap();

        // 1) 三重同名异大小合并拷贝测试（原文件 vs _原C盘迁入 vs _原C盘迁入_2 绝不覆盖）
        fs::write(dst_deep.join("施组报告.pdf"), vec![0x11u8; 20_000]).unwrap();
        fs::write(dst_deep.join("施组报告_原C盘迁入.pdf"), vec![0x22u8; 21_000]).unwrap();
        fs::write(src_deep.join("施组报告.pdf"), vec![0x33u8; 22_000]).unwrap();
        system::copy_dir_parallel_verified(&base.join("C_Src"), &base.join("D_Dst"), true, |_| false).unwrap();
        assert_eq!(fs::metadata(dst_deep.join("施组报告.pdf")).unwrap().len(), 20_000);
        assert_eq!(fs::metadata(dst_deep.join("施组报告_原C盘迁入.pdf")).unwrap().len(), 21_000);
        assert_eq!(fs::metadata(dst_deep.join("施组报告_原C盘迁入_2.pdf")).unwrap().len(), 22_000);

        // 2) 在 >285 字节超长中文目录下创建重复文件并执行三级漏斗查重
        let dup_a = dst_deep.join("桥梁总说明.pdf");
        let dup_b = base.join("Downloads").join("桥梁总说明(1).pdf");
        fs::create_dir_all(base.join("Downloads")).unwrap();
        let dup_body = vec![0x66u8; 25_000];
        fs::write(&dup_a, &dup_body).unwrap();
        fs::write(&dup_b, &dup_body).unwrap();

        let d_cfg = DedupConfig {
            enabled: true,
            scan_dirs: vec![base.join("D_Dst").to_string_lossy().into_owned(), base.join("Downloads").to_string_lossy().into_owned()],
            min_size_kb: 16,
            ..Default::default()
        };
        let mut rep = dedup::run_dedup_scan_with_exclusions(&d_cfg, &[], false, "manual").unwrap();
        assert_eq!(rep.groups.len(), 1);
        assert_eq!(rep.groups[0].files.len(), 2);

        // 3) 视角 C（先查重、后把 Downloads 加入白名单、未重扫直接点删除）：后端删除层必须即时拦截保护新白名单文件！
        let late_whitelist = vec![base.join("Downloads").to_string_lossy().into_owned()];
        let try_del = vec![dup_b.to_string_lossy().into_owned()];
        let (freed, deleted, skipped) = dedup::apply_safe_dedup_delete(&mut rep, &try_del, &late_whitelist, |ps| {
            ps.iter().filter(|p| fs::remove_file(p).is_ok()).cloned().collect()
        });
        assert_eq!((freed, deleted, skipped), (0, 0, 1));
        assert!(dup_a.exists() && dup_b.exists(), "扫描后新加入白名单的目录在删除阶段必须被底层即时拦截保护！");

        // 4) 移除白名单后正常清理 Downloads 副本，保留超长中文正式目录原件
        let (freed2, deleted2, _) = dedup::apply_safe_dedup_delete(&mut rep, &try_del, &[], |ps| {
            ps.iter().filter(|p| fs::remove_file(p).is_ok()).cloned().collect()
        });
        assert_eq!((freed2, deleted2), (25_000, 1));
        assert!(dup_a.exists() && !dup_b.exists());

        // 5) 首次启动 180 天有效期边界、签名防篡改与防时间回拨测试
        let t0 = 1_765_000_000i64;
        assert!(system::is_lease_valid_at(t0, t0, t0));
        assert!(system::is_lease_valid_at(t0, t0 + 90 * 86_400, t0 + 90 * 86_400));
        assert!(system::is_lease_valid_at(t0, t0 + 180 * 86_400, t0 + 180 * 86_400));
        assert!(!system::is_lease_valid_at(t0, t0 + 180 * 86_400, t0 + 180 * 86_400 + 1));
        // 验证到期后人为把系统时间往回调 100 天仍被 max_seen_ts 识别拦截
        assert!(!system::is_lease_valid_at(t0, t0 + 181 * 86_400, t0 + 80 * 86_400));
        let tok = system::encode_lease_token(t0, t0 + 3600);
        assert_eq!(system::decode_lease_token(&tok), Some((t0, t0 + 3600)));
        assert!(system::decode_lease_token(&format!("{}:{}:deadbeef", t0 + 99999, t0 + 99999)).is_none());
        assert!(system::check_org_permission());
        assert_eq!(AUTH_DENIED_MSG, "请向粤建二院申请权限");

        system::remove_dir_fast(&base).unwrap();
    }
}
