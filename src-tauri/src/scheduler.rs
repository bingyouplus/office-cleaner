use crate::config::{load_config, save_config};
use crate::models::{ScheduleConfig, ScheduleFrequency, ScheduleStatus};
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::process::Command;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

pub const TASK_NAME: &str = "OfficeClean_AutoCleanup";

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn parse_valid_time(hhmm: &str) -> String {
    let parts: Vec<&str> = hhmm.trim().split(':').collect();
    if parts.len() == 2 {
        if let (Ok(h), Ok(m)) = (parts[0].parse::<u8>(), parts[1].parse::<u8>()) {
            if h < 24 && m < 60 {
                return format!("{h:02}:{m:02}:00");
            }
        }
    }
    "12:30:00".to_string()
}

fn weekday_xml_tag(day: u8) -> &'static str {
    match day {
        1 => "<Monday />",
        2 => "<Tuesday />",
        3 => "<Wednesday />",
        4 => "<Thursday />",
        5 => "<Friday />",
        6 => "<Saturday />",
        _ => "<Sunday />",
    }
}

/// 生成符合 Windows Task Scheduler 1.2 标准的 XML（支持错过时间开机自动补执行、无需管理员提权）
fn build_task_xml(cfg: &ScheduleConfig, exe_path: &str) -> String {
    let time_part = parse_valid_time(&cfg.time_of_day);
    let start_boundary = format!("2026-01-01T{time_part}");

    let trigger_body = match cfg.frequency {
        ScheduleFrequency::Daily => format!(
            r#"    <CalendarTrigger>
      <StartBoundary>{start_boundary}</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
    </CalendarTrigger>"#
        ),
        ScheduleFrequency::Weekly => {
            let day_tag = weekday_xml_tag(cfg.day_of_period);
            format!(
                r#"    <CalendarTrigger>
      <StartBoundary>{start_boundary}</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByWeek>
        <DaysOfWeek>
          {day_tag}
        </DaysOfWeek>
        <WeeksInterval>1</WeeksInterval>
      </ScheduleByWeek>
    </CalendarTrigger>"#
            )
        }
        ScheduleFrequency::Monthly => {
            let dom = cfg.day_of_period.clamp(1, 28);
            format!(
                r#"    <CalendarTrigger>
      <StartBoundary>{start_boundary}</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByMonth>
        <DaysOfMonth>
          <Day>{dom}</Day>
        </DaysOfMonth>
        <Months>
          <January /><February /><March /><April /><May /><June />
          <July /><August /><September /><October /><November /><December />
        </Months>
      </ScheduleByMonth>
    </CalendarTrigger>"#
            )
        }
    };

    let run_only_if_idle = if cfg.run_only_when_idle {
        "true"
    } else {
        "false"
    };
    let escaped_exe = xml_escape(exe_path);

    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>OfficeClean 办公清道夫定期安全清理 C 盘缓存任务</Description>
  </RegistrationInfo>
  <Triggers>
{trigger_body}
  </Triggers>
  <Principals>
    <Principal id="Author">
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>{run_only_if_idle}</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escaped_exe}</Command>
      <Arguments>--silent-clean</Arguments>
    </Exec>
  </Actions>
</Task>"#
    )
}

/// 将 XML 按 UTF-16LE（带 BOM）写入临时文件，满足 Windows `schtasks.exe /XML` 编码要求
fn write_utf16le_xml(path: &Path, xml: &str) -> Result<(), String> {
    let mut bytes: Vec<u8> = Vec::with_capacity(xml.len() * 2 + 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]); // UTF-16LE BOM
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let mut file = File::create(path).map_err(|e| format!("创建临时任务 XML 失败: {e}"))?;
    file.write_all(&bytes)
        .map_err(|e| format!("写入临时任务 XML 失败: {e}"))
}

fn new_silent_schtasks() -> Command {
    let mut cmd = Command::new("schtasks");
    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// 查询 Windows 任务计划程序中是否已存在本任务
pub fn query_os_task_exists() -> bool {
    #[cfg(target_os = "windows")]
    {
        let mut cmd = new_silent_schtasks();
        cmd.args(["/Query", "/TN", TASK_NAME]);
        return cmd.output().map(|o| o.status.success()).unwrap_or(false);
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

/// 应用并同步定期清理配置至系统任务计划程序
pub fn apply_schedule_config(mut new_schedule: ScheduleConfig) -> Result<ScheduleStatus, String> {
    let current_exe = std::env::current_exe()
        .map_err(|e| format!("无法获取当前程序路径: {e}"))?
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_string();

    if new_schedule.enabled {
        #[cfg(target_os = "windows")]
        {
            let xml = build_task_xml(&new_schedule, &current_exe);
            let temp_xml = std::env::temp_dir().join("office_clean_task.xml");
            write_utf16le_xml(&temp_xml, &xml)?;

            let mut cmd = new_silent_schtasks();
            cmd.args([
                "/Create",
                "/TN",
                TASK_NAME,
                "/XML",
                &temp_xml.to_string_lossy(),
                "/F",
            ]);
            let output = cmd
                .output()
                .map_err(|e| format!("调用系统 schtasks 失败: {e}"))?;
            let _ = std::fs::remove_file(&temp_xml);

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(format!("注册 Windows 计划任务失败: {}", stderr.trim()));
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (
                build_task_xml(&new_schedule, &current_exe),
                write_utf16le_xml as fn(&Path, &str) -> Result<(), String>,
                new_silent_schtasks as fn() -> Command,
            );
        }
        new_schedule.registered_exe_path = Some(current_exe);
    } else {
        #[cfg(target_os = "windows")]
        {
            if query_os_task_exists() {
                let mut cmd = new_silent_schtasks();
                cmd.args(["/Delete", "/TN", TASK_NAME, "/F"]);
                let _ = cmd.output();
            }
        }
        new_schedule.registered_exe_path = None;
    }

    let mut app_cfg = load_config();
    app_cfg.schedule = new_schedule;
    save_config(&app_cfg)?;

    Ok(get_schedule_status())
}

/// 获取当前定时任务状态，并自动检测绿色单文件移动导致的路径漂移
pub fn get_schedule_status() -> ScheduleStatus {
    let app_cfg = load_config();
    let current_exe = std::env::current_exe()
        .map(|p| {
            p.to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_string()
        })
        .unwrap_or_default();
    let task_exists_in_os = query_os_task_exists();

    let path_drifted = if app_cfg.schedule.enabled {
        match &app_cfg.schedule.registered_exe_path {
            Some(reg) => !reg.eq_ignore_ascii_case(&current_exe),
            None => true,
        }
    } else {
        false
    };

    ScheduleStatus {
        config: app_cfg.schedule,
        task_exists_in_os,
        path_drifted,
        current_exe_path: current_exe,
        task_name: TASK_NAME.to_string(),
    }
}
