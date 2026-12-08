use crate::models::{load_config, save_config, DedupConfig, ScheduleConfig, ScheduleFrequency, ScheduleStatus};
use crate::system::clean_exe_path;
use std::io::Write;
use std::path::Path;
use std::process::Command;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

pub const TASK_NAME: &str = "OfficeClean_AutoCleanup";
pub const DEDUP_TASK_NAME: &str = "OfficeClean_IdleDedup";

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

fn valid_hms(hhmm: &str) -> String {
    let mut it = hhmm.trim().split(':');
    if let (Some(h), Some(m), None) = (it.next(), it.next(), it.next()) {
        if let (Ok(h), Ok(m)) = (h.parse::<u8>(), m.parse::<u8>()) {
            if h < 24 && m < 60 { return format!("{h:02}:{m:02}:00"); }
        }
    }
    "12:30:00".into()
}

fn wrap_task_xml(desc: &str, trigger: &str, run_only_if_idle: bool, exe: &str, arg: &str) -> String {
    let idle = if run_only_if_idle { "true" } else { "false" };
    let cmd = xml_escape(exe);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>{desc}</Description></RegistrationInfo>
  <Triggers>{trigger}</Triggers>
  <Principals><Principal id="Author"><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled><Hidden>false</Hidden>
    <RunOnlyIfIdle>{idle}</RunOnlyIfIdle><WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT2H</ExecutionTimeLimit><Priority>7</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>{cmd}</Command><Arguments>{arg}</Arguments></Exec></Actions>
</Task>"#
    )
}

fn build_clean_task_xml(cfg: &ScheduleConfig, exe: &str) -> String {
    let start = format!("2026-01-01T{}", valid_hms(&cfg.time_of_day));
    let trigger = match cfg.frequency {
        ScheduleFrequency::Daily => format!("<CalendarTrigger><StartBoundary>{start}</StartBoundary><Enabled>true</Enabled><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>"),
        ScheduleFrequency::Weekly => {
            let day = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"].get(cfg.day_of_period as usize % 7).copied().unwrap_or("Friday");
            format!("<CalendarTrigger><StartBoundary>{start}</StartBoundary><Enabled>true</Enabled><ScheduleByWeek><DaysOfWeek><{day} /></DaysOfWeek><WeeksInterval>1</WeeksInterval></ScheduleByWeek></CalendarTrigger>")
        }
        ScheduleFrequency::Monthly => {
            let dom = cfg.day_of_period.clamp(1, 28);
            format!("<CalendarTrigger><StartBoundary>{start}</StartBoundary><Enabled>true</Enabled><ScheduleByMonth><DaysOfMonth><Day>{dom}</Day></DaysOfMonth><Months><January /><February /><March /><April /><May /><June /><July /><August /><September /><October /><November /><December /></Months></ScheduleByMonth></CalendarTrigger>")
        }
    };
    wrap_task_xml("OfficeClean 定期安全清理任务", &trigger, cfg.run_only_when_idle, exe, "--silent-clean")
}

fn build_dedup_probe_xml(exe: &str) -> String {
    // 每 15 分钟无感唤醒一次轻量探针，由 Rust 内部 GetLastInputInfo + CPU 负载 + 自定义时间窗精准裁决是否启动查重
    let trigger = "<CalendarTrigger><StartBoundary>2026-01-01T00:05:00</StartBoundary><Enabled>true</Enabled><Repetition><Interval>PT15M</Interval><Duration>P1D</Duration></Repetition><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>";
    wrap_task_xml("OfficeClean 自定义闲时文件查重探针", trigger, false, exe, "--idle-dedup")
}

fn write_utf16le(path: &Path, xml: &str) -> Result<(), String> {
    let mut buf = Vec::with_capacity(xml.len() * 2 + 2);
    buf.extend_from_slice(&[0xFF, 0xFE]);
    for u in xml.encode_utf16() { buf.extend_from_slice(&u.to_le_bytes()); }
    std::fs::File::create(path).and_then(|mut f| f.write_all(&buf)).map_err(|e| format!("写入计划任务 XML 失败: {e}"))
}

fn schtasks() -> Command {
    let mut cmd = Command::new("schtasks");
    #[cfg(target_os = "windows")]
    cmd.creation_flags(0x0800_0000);
    cmd
}

fn query_task(name: &str) -> bool {
    #[cfg(target_os = "windows")]
    { return schtasks().args(["/Query", "/TN", name]).output().map(|o| o.status.success()).unwrap_or(false); }
    #[cfg(not(target_os = "windows"))]
    { let _ = name; false }
}

fn upsert_or_remove_task(task_name: &str, enabled: bool, xml_fn: impl FnOnce() -> String) -> Result<(), String> {
    if enabled {
        #[cfg(target_os = "windows")]
        {
            let xml_path = std::env::temp_dir().join(format!("{task_name}_{}.xml", std::process::id()));
            write_utf16le(&xml_path, &xml_fn())?;
            let out = schtasks().args(["/Create", "/TN", task_name, "/XML", &xml_path.to_string_lossy(), "/F"]).output().map_err(|e| format!("执行 schtasks 失败: {e}"))?;
            let _ = std::fs::remove_file(&xml_path);
            if !out.status.success() {
                return Err(format!("注册计划任务失败: {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
        }
        #[cfg(not(target_os = "windows"))]
        { let _ = (task_name, xml_fn(), write_utf16le as fn(&Path, &str) -> Result<(), String>, schtasks as fn() -> Command); }
    } else if query_task(task_name) {
        let _ = schtasks().args(["/Delete", "/TN", task_name, "/F"]).output();
    }
    Ok(())
}

pub fn query_os_task_exists() -> bool { query_task(TASK_NAME) }
pub fn query_dedup_task_exists() -> bool { query_task(DEDUP_TASK_NAME) }

pub fn apply_schedule_config(mut sched: ScheduleConfig) -> Result<ScheduleStatus, String> {
    let exe = clean_exe_path();
    if exe.is_empty() { return Err("无法解析当前程序路径".into()); }
    sched.day_of_period = match sched.frequency {
        ScheduleFrequency::Daily => 1,
        ScheduleFrequency::Weekly => if (1..=7).contains(&sched.day_of_period) { sched.day_of_period } else { 5 },
        ScheduleFrequency::Monthly => sched.day_of_period.clamp(1, 28),
    };
    upsert_or_remove_task(TASK_NAME, sched.enabled, || build_clean_task_xml(&sched, &exe))?;
    sched.registered_exe_path = sched.enabled.then_some(exe);
    let mut cfg = load_config();
    cfg.schedule = sched;
    save_config(&cfg)?;
    Ok(get_schedule_status())
}

pub fn apply_dedup_config(mut dedup: DedupConfig) -> Result<DedupConfig, String> {
    let exe = clean_exe_path();
    if exe.is_empty() { return Err("无法解析当前程序路径".into()); }
    upsert_or_remove_task(DEDUP_TASK_NAME, dedup.enabled && !dedup.scan_dirs.is_empty(), || build_dedup_probe_xml(&exe))?;
    dedup.registered_exe_path = dedup.enabled.then_some(exe);
    let mut cfg = load_config();
    cfg.dedup = dedup.clone();
    save_config(&cfg)?;
    Ok(dedup)
}

pub fn get_schedule_status() -> ScheduleStatus {
    let cfg = load_config();
    let exe = clean_exe_path();
    let task_exists_in_os = query_os_task_exists();
    let clean_drift = cfg.schedule.enabled && (!task_exists_in_os || cfg.schedule.registered_exe_path.as_deref().map_or(true, |r| !r.eq_ignore_ascii_case(&exe)));
    let dedup_drift = cfg.dedup.enabled && !cfg.dedup.scan_dirs.is_empty() && (!query_dedup_task_exists() || cfg.dedup.registered_exe_path.as_deref().map_or(true, |r| !r.eq_ignore_ascii_case(&exe)));
    ScheduleStatus {
        config: cfg.schedule, task_exists_in_os, path_drifted: clean_drift || dedup_drift,
        current_exe_path: exe, task_name: TASK_NAME.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_task_xml_generation_escaping_and_weekdays() {
        let mut cfg = ScheduleConfig {
            enabled: true, frequency: ScheduleFrequency::Weekly, time_of_day: "12:30".into(),
            day_of_period: 7, run_only_when_idle: true, use_recycle_bin: true,
            selected_rule_ids: vec!["win_user_temp".into()], registered_exe_path: None,
        };
        let xml_sun = build_clean_task_xml(&cfg, r"D:\R&D's Tools\OfficeClean.exe");
        assert!(xml_sun.contains("<Sunday />"));
        assert!(xml_sun.contains(r"D:\R&amp;D&apos;s Tools\OfficeClean.exe"));
        assert!(xml_sun.contains("<RunOnlyIfIdle>true</RunOnlyIfIdle>"));

        cfg.day_of_period = 1;
        assert!(build_clean_task_xml(&cfg, "C:\\a.exe").contains("<Monday />"));

        cfg.frequency = ScheduleFrequency::Monthly;
        cfg.day_of_period = 31; // 应自动收敛至 28 号防 2 月越界
        assert!(build_clean_task_xml(&cfg, "C:\\a.exe").contains("<Day>28</Day>"));
        assert_eq!(valid_hms("9:05"), "09:05:00");
        assert_eq!(valid_hms("99:99"), "12:30:00");
    }
}
