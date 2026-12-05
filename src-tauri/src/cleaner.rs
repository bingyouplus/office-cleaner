use crate::config::{append_history, load_config};
use crate::models::{
    AppConfig, CleanReport, CleanRequest, RiskLevel, RuleCleanDetail, RuleTargetKind,
};
use crate::rules::builtin_rules;
use crate::scanner::scan_single_rule;
use crate::system::{empty_c_recycle_bin, get_running_process_names, query_c_recycle_bin};
use chrono::Local;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

/// 执行所选规则的安全清理（支持手动触发和 `--silent-clean` 计划任务后台触发）
pub fn execute_clean(req: &CleanRequest, cfg: &AppConfig, trigger_mode: &str) -> CleanReport {
    let running_procs = get_running_process_names();
    let selected_set: HashSet<&str> = req.rule_ids.iter().map(|s| s.as_str()).collect();
    let rules = builtin_rules();

    let mut total_freed: u64 = 0;
    let mut total_deleted: usize = 0;
    let mut total_skipped: usize = 0;
    let mut skipped_running_rules: Vec<String> = Vec::new();
    let mut details: Vec<RuleCleanDetail> = Vec::new();

    for rule in rules {
        if !selected_set.contains(rule.id.as_str()) {
            continue;
        }

        // 无人值守后台定时任务强制安全锁：绝不自动执行非 Safe 级别规则（即使配置文件被手工篡改）
        if trigger_mode == "scheduled" && rule.risk != RiskLevel::Safe {
            continue;
        }

        // 检查关联办公软件（如 AutoCAD / WPS / Word / Excel）是否正在运行
        let is_app_running = rule
            .protect_processes
            .iter()
            .any(|p| running_procs.contains(p.as_str()));

        if is_app_running && (!req.ignore_running_processes || trigger_mode == "scheduled") {
            skipped_running_rules.push(rule.name.clone());
            continue;
        }

        // 回收站专项处理
        if rule.target_kind == RuleTargetKind::RecycleBin {
            let (rb_bytes, rb_count) = query_c_recycle_bin();
            if rb_count > 0 || rb_bytes > 0 {
                match empty_c_recycle_bin() {
                    Ok(()) => {
                        total_freed = total_freed.saturating_add(rb_bytes);
                        total_deleted += rb_count;
                        details.push(RuleCleanDetail {
                            rule_id: rule.id,
                            rule_name: rule.name,
                            freed_bytes: rb_bytes,
                            deleted_count: rb_count,
                            skipped_count: 0,
                        });
                    }
                    Err(_) => {
                        total_skipped += rb_count.max(1);
                    }
                }
            }
            continue;
        }

        let (_, matched_files) = scan_single_rule(&rule, cfg, &running_procs, true);
        if matched_files.is_empty() {
            continue;
        }

        let mut rule_freed: u64 = 0;
        let mut rule_deleted: usize = 0;
        let mut rule_skipped: usize = 0;

        if req.use_recycle_bin {
            // 批量移入回收站（每批 80 个文件调用一次系统 Shell API，兼顾极速与被占用单文件降级跳过）
            for chunk in matched_files.chunks(80) {
                let paths: Vec<PathBuf> = chunk.iter().map(|i| PathBuf::from(&i.path)).collect();
                if trash::delete_all(&paths).is_ok() {
                    let chunk_bytes: u64 = chunk.iter().map(|i| i.size_bytes).sum();
                    rule_freed = rule_freed.saturating_add(chunk_bytes);
                    rule_deleted += chunk.len();
                } else {
                    // 批次中存在被进程锁定的文件，逐个安全重试，锁定的自动跳过
                    for item in chunk {
                        if trash::delete(&item.path).is_ok() {
                            rule_freed = rule_freed.saturating_add(item.size_bytes);
                            rule_deleted += 1;
                        } else {
                            rule_skipped += 1;
                        }
                    }
                }
            }
        } else {
            for item in &matched_files {
                match fs::remove_file(&item.path) {
                    Ok(()) => {
                        rule_freed = rule_freed.saturating_add(item.size_bytes);
                        rule_deleted += 1;
                    }
                    Err(_) => {
                        rule_skipped += 1;
                    }
                }
            }
        }

        total_freed = total_freed.saturating_add(rule_freed);
        total_deleted += rule_deleted;
        total_skipped += rule_skipped;

        if rule_deleted > 0 || rule_skipped > 0 {
            details.push(RuleCleanDetail {
                rule_id: rule.id,
                rule_name: rule.name,
                freed_bytes: rule_freed,
                deleted_count: rule_deleted,
                skipped_count: rule_skipped,
            });
        }
    }

    let report = CleanReport {
        finished_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        trigger_mode: trigger_mode.to_string(),
        freed_bytes: total_freed,
        deleted_count: total_deleted,
        skipped_count: total_skipped,
        skipped_running_rules,
        use_recycle_bin: req.use_recycle_bin,
        details,
    };

    let _ = append_history(report.clone());
    report
}

/// 供 Windows 任务计划程序 (`--silent-clean`) 无界面静默调用的入口
pub fn run_headless_scheduled_clean() {
    let cfg = load_config();
    if !cfg.schedule.enabled || cfg.schedule.selected_rule_ids.is_empty() {
        return;
    }

    let req = CleanRequest {
        rule_ids: cfg.schedule.selected_rule_ids.clone(),
        use_recycle_bin: cfg.schedule.use_recycle_bin,
        ignore_running_processes: false, // 后台清理严格避让正在运行的 CAD/WPS/Office
    };

    let _ = execute_clean(&req, &cfg, "scheduled");
}
