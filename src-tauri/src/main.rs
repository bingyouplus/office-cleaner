#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--silent-clean") {
        office_cleaner_lib::run_silent_scheduled_clean();
        return;
    }
    if args.iter().any(|a| a == "--idle-dedup") {
        office_cleaner_lib::run_silent_idle_dedup();
        return;
    }
    if args.iter().any(|a| a == "--trim-standby") {
        office_cleaner_lib::run_silent_standby_trim();
        return;
    }
    if let Some(pos) = args.iter().position(|a| a == "--apply-rogue-shield") {
        if let Some(p) = args.get(pos + 1) {
            office_cleaner_lib::run_silent_rogue_shield_apply(p);
        }
        return;
    }
    if let Some(pos) = args.iter().position(|a| a == "--apply-worksuite") {
        if let Some(p) = args.get(pos + 1) {
            office_cleaner_lib::run_silent_worksuite_apply(p);
        }
        return;
    }
    if let Some(pos) = args.iter().position(|a| a == "--apply-netprofile") {
        if let Some(p) = args.get(pos + 1) {
            office_cleaner_lib::run_silent_netprofile_apply(p);
        }
        return;
    }
    if let Some(pos) = args.iter().position(|a| a == "--relaunch-after-update") {
        if let Some(pid_str) = args.get(pos + 1) {
            if let Ok(old_pid) = pid_str.parse::<u32>() {
                office_cleaner_lib::updater::wait_for_old_process_exit(old_pid, 6_000);
            }
        }
    }
    office_cleaner_lib::run();
}
