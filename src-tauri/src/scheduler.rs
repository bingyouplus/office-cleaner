use crate::models::{load_config, save_config, ScheduleConfig, ScheduleFrequency, ScheduleStatus};
use crate::system::clean_exe_path;
use std::io::Write;
use std::path::Path;
use std::process::Command;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

pub const TASK_NAME: &str = "OfficeClean_AutoCleanup";

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn valid_hms(hhmm: &str) -> String {
    let mut it = hhmm.trim().split(':');
    if let (Some(h), Some(m), None) = (it.next(), it.next(), it.next()) {
        if let (Ok(h), Ok(m)) = (h.parse::<u8>(), m.parse::<u8>()) {
            if h < 24 && m < 60 {
                return format!("{h:02}:{m:02}:00");
            }
        }
    }
    "12:30:00".into()
}

fn build_task_xml(cfg: &ScheduleConfig, exe: &str) -> String {
    let start = format!("2026-01-01T{}", valid_hms(&cfg.time_of_day));
    let trigger = match cfg.frequency {
        ScheduleFrequency::Daily => format!(
            "<CalendarTrigger><StartBoundary>{start}</StartBoundary><Enabled>true</Enabled><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>"
        ),
        ScheduleFrequency::Weekly => {
            let day = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]
                .get(cfg.day_of_period as usize % 7).copied().unwrap_or("Friday");
            format!("<CalendarTrigger><StartBoundary>{start}</StartBoundary><Enabled>true</Enabled><ScheduleByWeek><DaysOfWeek><{day} /></DaysOfWeek><WeeksInterval>1</WeeksInterval></ScheduleByWeek></CalendarTrigger>")
        }
        ScheduleFrequency::Monthly => {
            let dom = cfg.day_of_period.clamp(1, 28);
            format!(
                "<CalendarTrigger><StartBoundary>{start}</StartBoundary><Enabled>true</Enabled><ScheduleByMonth><DaysOfMonth><Day>{dom}</Day></DaysOfMonth><Months><January /><February /><March /><April /><May /><June /><July /><August /><September /><October /><November /><December /></Months></ScheduleByMonth></CalendarTrigger>"
            )
        }
    };
    let idle = if cfg.run_only_when_idle { "true" } else { "false" };
    let cmd = xml_escape(exe);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>OfficeClean 办公清道夫定期安全清理任务</Description></RegistrationInfo>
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
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit><Priority>7</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>{cmd}</Command><Arguments>--silent-clean</Arguments></Exec></Actions>
</Task>"#
    )
}

fn write_utf16le(path: &Path, xml: &str) -> Result<(), String> {
    let mut buf = Vec::with_capacity(xml.len() * 2 + 2);
    buf.extend_from_slice(&[0xFF, 0xFE]);
    for u in xml.encode_utf16() {
        buf.extend_from_slice(&u.to_le_bytes());
    }
    std::fs::File::create(path)
        .and_then(|mut f| f.write_all(&buf))
        .map_err(|e| format!("写入计划任务 XML 失败: {e}"))
}

fn schtasks() -> Command {
    let mut cmd = Command::new("schtasks");
    #[cfg(target_os = "windows")]
    cmd.creation_flags(0x0800_0000);
    cmd
}

pub fn query_os_task_exists() -> bool {
    #[cfg(target_os = "windows")]
    {
        return schtasks()
            .args(["/Query", "/TN", TASK_NAME])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
    }
    #[cfg(not(target_os = "windows"))]
    false
}

pub fn apply_schedule_config(mut sched: ScheduleConfig) -> Result<ScheduleStatus, String> {
    let exe = clean_exe_path();
    if exe.is_empty() {
        return Err("无法解析当前程序路径".into());
    }
    if sched.enabled {
        #[cfg(target_os = "windows")]
        {
            let xml_path = std::env::temp_dir().join(format!("office_clean_{}.xml", std::process::id()));
            write_utf16le(&xml_path, &build_task_xml(&sched, &exe))?;
            let out = schtasks()
                .args(["/Create", "/TN", TASK_NAME, "/XML", &xml_path.to_string_lossy(), "/F"])
                .output()
                .map_err(|e| format!("执行 schtasks 失败: {e}"))?;
            let _ = std::fs::remove_file(&xml_path);
            if !out.status.success() {
                return Err(format!("注册计划任务失败: {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (build_task_xml(&sched, &exe), write_utf16le as fn(&Path, &str) -> Result<(), String>, schtasks as fn() -> Command);
        }
        sched.registered_exe_path = Some(exe);
    } else {
        #[cfg(target_os = "windows")]
        if query_os_task_exists() {
            let _ = schtasks().args(["/Delete", "/TN", TASK_NAME, "/F"]).output();
        }
        sched.registered_exe_path = None;
    }

    let mut cfg = load_config();
    cfg.schedule = sched;
    save_config(&cfg)?;
    Ok(get_schedule_status())
}

pub fn get_schedule_status() -> ScheduleStatus {
    let cfg = load_config();
    let exe = clean_exe_path();
    let task_exists_in_os = query_os_task_exists();
    let path_drifted = cfg.schedule.enabled
        && (!task_exists_in_os
            || cfg
                .schedule
                .registered_exe_path
                .as_deref()
                .map_or(true, |r| !r.eq_ignore_ascii_case(&exe)));

    ScheduleStatus {
        config: cfg.schedule,
        task_exists_in_os,
        path_drifted,
        current_exe_path: exe,
        task_name: TASK_NAME.into(),
    }
}
