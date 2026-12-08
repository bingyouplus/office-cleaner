use crate::models::{CleanRule, RiskLevel, RuleCategory, RuleTargetKind};

pub const PROTECTED_EXTS: &[&str] = &[
    "3dm", "7z", "accdb", "ai", "arx", "bmp", "cdr", "csv", "ctb", "dgn", "doc", "docm", "docx",
    "dot", "dotx", "dps", "dpt", "dwg", "dws", "dwt", "dxf", "et", "ett", "fas", "gif", "jpeg",
    "jpg", "lsp", "md", "mdb", "mp4", "ofd", "one", "onetoc2", "ost", "pc3", "pdf", "pmp", "png",
    "pot", "potx", "ppt", "pptm", "pptx", "psd", "pst", "rar", "rfa", "rtf", "rvt", "shx", "skp",
    "stb", "tif", "tiff", "txt", "vlx", "wps", "wpt", "xls", "xlsb", "xlsm", "xlsx", "xlt", "xltx",
    "zip",
];

macro_rules! rule {
    ($id:expr, $name:expr, $cat:ident, $risk:ident, $chk:expr, $vol:expr, $age:expr,
     paths: [$($p:expr),*], exts: [$($e:expr),*], pre: [$($pr:expr),*], procs: [$($pc:expr),*],
     desc: $desc:expr, note: $note:expr) => {
        CleanRule {
            id: $id.into(),
            name: $name.into(),
            category: RuleCategory::$cat,
            description: $desc.into(),
            risk: RiskLevel::$risk,
            default_checked: $chk,
            target_kind: RuleTargetKind::DirectoryScan,
            volatile_cache: $vol,
            path_patterns: vec![$($p.into()),*],
            extensions: vec![$($e.into()),*],
            filename_prefixes: vec![$($pr.into()),*],
            min_age_days: $age,
            protect_processes: vec![$($pc.into()),*],
            safety_note: $note.into(),
        }
    };
}

pub fn builtin_rules() -> Vec<CleanRule> {
    vec![
        rule!("cad_runtime_temp", "CAD 运行时交换与临时碎片 (*.ac$ / *.err)", Cad, Safe, true, false, 1,
            paths: ["%TEMP%", "%LOCALAPPDATA%\\ZWSOFT\\*\\*\\Temp", "%APPDATA%\\Gstarsoft\\*\\*\\Temp"],
            exts: ["ac$", "err"], pre: ["undo", "ac$"], procs: ["acad.exe", "accoreconsole.exe", "zwcad.exe", "gcad.exe"],
            desc: "清理 AutoCAD / 中望CAD / 浩辰CAD 退出后遗留的临时交换碎片、撤销缓冲及错误日志",
            note: "仅清理 24 小时前遗留碎片，绝不触碰 .dwg/.dxf 图纸及同目录 .bak 备份。"),
        rule!("cad_web_and_cer_cache", "Autodesk 组件缓存与崩溃日志", Cad, Safe, true, true, 1,
            paths: ["%LOCALAPPDATA%\\Autodesk\\WebServices\\Log", "%LOCALAPPDATA%\\Autodesk\\CER",
                    "%LOCALAPPDATA%\\Autodesk\\AutoCAD*\\*\\*\\BrowserCache", "%LOCALAPPDATA%\\Autodesk\\Autodesk Desktop App\\BrowserCache"],
            exts: [], pre: [], procs: ["acad.exe"],
            desc: "清理 AutoCAD 欢迎页浏览器缓存、Autodesk WebServices 日志与 CER 崩溃报告",
            note: "纯日志与网页渲染缓存，不影响 CAD 插件、打印样式表（.ctb）与自定义工作空间。"),
        rule!("cad_expired_autosave", "CAD 过期自动保存快照 (*.sv$，保留近7天)", Cad, Caution, false, false, 7,
            paths: ["%TEMP%"], exts: ["sv$"], pre: [], procs: ["acad.exe", "zwcad.exe", "gcad.exe"],
            desc: "AutoCAD 默认每 10 分钟在 Temp 生成庞大 .sv$ 快照，长期堆积常占数十 GB",
            note: "严格保留近 7 天快照，仅清理 7 天前过期 .sv$，默认移入回收站留足后悔期。"),
        rule!("wps_app_cache_logs", "WPS 运行缓存、内置网页与日志", Wps, Safe, true, true, 1,
            paths: ["%LOCALAPPDATA%\\Kingsoft\\WPS Office\\cache", "%LOCALAPPDATA%\\Kingsoft\\WPS Office\\logs",
                    "%LOCALAPPDATA%\\Kingsoft\\WPS Office\\ksohtml", "%APPDATA%\\Kingsoft\\office6\\logs",
                    "%APPDATA%\\Kingsoft\\office6\\OfficeSpace\\cache", "%APPDATA%\\Kingsoft\\wps\\httpcache"],
            exts: [], pre: [], procs: ["wps.exe", "et.exe", "wpp.exe", "wpspdf.exe"],
            desc: "清理 WPS Office 资讯流/内置浏览器缓存、更新残留与诊断日志",
            note: "纯渲染与日志缓存，不触碰 WPS 云文档同步副本及账号登录态。"),
        rule!("wps_expired_backups", "WPS 本地历史自动备份瘦身 (保留近14天)", Wps, Caution, false, false, 14,
            paths: ["%APPDATA%\\Kingsoft\\office6\\backup"], exts: ["bak", "tmp"], pre: [], procs: ["wps.exe", "et.exe", "wpp.exe"],
            desc: "WPS 每次保存都在 office6\\backup 累积历史副本，是办公机 C盘爆满头号元凶之一",
            note: "仅清理超过 14 天的旧备份并移入回收站，完整保留近两周文档历史版本。"),
        rule!("office_wef_diagnostics", "Microsoft Office 加载项缓存与遥测日志", Office, Safe, true, true, 1,
            paths: ["%LOCALAPPDATA%\\Microsoft\\Office\\16.0\\Wef", "%LOCALAPPDATA%\\Microsoft\\Office\\15.0\\Wef",
                    "%LOCALAPPDATA%\\Microsoft\\Office\\OTele", "%LOCALAPPDATA%\\Microsoft\\Office\\16.0\\DTS"],
            exts: [], pre: [], procs: ["winword.exe", "excel.exe", "powerpnt.exe"],
            desc: "清理 Word / Excel / PPT 的 Web 加载项缓存 (Wef) 与诊断遥测日志 (OTele)",
            note: "安全缓存，不影响 Office 激活、宏模板、词典及 Outlook 邮件（.pst/.ost）。"),
        rule!("office_expired_unsaved", "Office 过期未保存恢复文件 (*.asd，保留近14天)", Office, Caution, false, false, 14,
            paths: ["%LOCALAPPDATA%\\Microsoft\\Office\\UnsavedFiles", "%APPDATA%\\Microsoft\\Word",
                    "%APPDATA%\\Microsoft\\Excel", "%APPDATA%\\Microsoft\\PowerPoint"],
            exts: ["asd", "wbk", "xar"], pre: [], procs: ["winword.exe", "excel.exe", "powerpnt.exe"],
            desc: "清理 Word / Excel / PPT 异常关闭后长期遗留在 UnsavedFiles 中的陈旧恢复残留",
            note: "严格保留近 14 天恢复文件；近期无崩溃丢稿即可安全移入回收站。"),
        rule!("browser_edge_chrome_cache", "Edge / Chrome 全账号网页与渲染缓存", CommBrowser, Safe, true, true, 0,
            paths: ["%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\*\\Cache\\Cache_Data",
                    "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\*\\Code Cache",
                    "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\*\\GPUCache",
                    "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\*\\Cache\\Cache_Data",
                    "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\*\\Code Cache",
                    "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\*\\GPUCache"],
            exts: [], pre: [], procs: [],
            desc: "覆盖 Default 与多工作账号 Profile 的静态缓存，绝不删除密码、Cookie 登录态和书签",
            note: "仅清理纯缓存目录，OA 系统密码、登录会话与收藏夹完好无损。"),
        rule!("office_im_web_cache", "微信 / 企微 / 钉钉 / 飞书 内置浏览与小程序缓存", CommBrowser, Safe, true, true, 1,
            paths: ["%APPDATA%\\Tencent\\WeChat\\All Users\\CefCache",
                    "%APPDATA%\\Tencent\\WeChat\\XPlugin\\Plugins\\RadiumWMPF\\*\\Cache",
                    "%APPDATA%\\Tencent\\xwechat\\radium\\web\\profiles\\*\\Cache",
                    "%LOCALAPPDATA%\\Tencent\\WeChat\\Temp", "%APPDATA%\\Tencent\\WXWork\\Cache",
                    "%APPDATA%\\DingTalk\\cache", "%LOCALAPPDATA%\\LarkShell\\sdk_storage\\*\\Cache"],
            exts: [], pre: [], procs: [],
            desc: "清理办公沟通软件内置 CEF/WebView 网页与小程序运行包，绝不触碰聊天记录与工作附件",
            note: "严禁触碰 WeChat Files / WXWork 下的聊天数据库、图片与接收的办公原件。"),
        rule!("win_user_temp", "Windows 用户与系统临时目录 (%TEMP%)", System, Safe, true, false, 2,
            paths: ["%TEMP%", "C:\\Windows\\Temp"], exts: ["tmp", "temp", "log", "old", "etl", "chk"], pre: ["~", "cab_", "msi"], procs: [],
            desc: "清理安装包解压残留、打印假脱机临时碎片与常规系统临时垃圾",
            note: "自动跳过 48 小时内新建文件与占用句柄，且受办公原件后缀硬白名单保护。"),
        rule!("win_crash_wer_thumbs", "系统错误报告、崩溃转储 (*.dmp) 与缩略图缓存", System, Safe, true, true, 1,
            paths: ["%LOCALAPPDATA%\\CrashDumps", "%LOCALAPPDATA%\\Microsoft\\Windows\\WER\\ReportArchive",
                    "%LOCALAPPDATA%\\Microsoft\\Windows\\WER\\ReportQueue",
                    "C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive", "%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer"],
            exts: ["dmp", "wer", "hdmp", "mdmp"], pre: ["thumbcache_"], procs: [],
            desc: "清理应用闪退产生的大型 CrashDumps 转储、WER 报告及资源管理器缩略图缓存",
            note: "软件闪退一次常产生数百 MB 的 .dmp 调试转储，直接清理不影响系统稳定。"),
        rule!("gpu_shader_cache", "显卡硬件加速着色器缓存 (DirectX / NVIDIA / AMD)", System, Safe, true, true, 3,
            paths: ["%LOCALAPPDATA%\\D3DSCache", "%LOCALAPPDATA%\\NVIDIA\\DXCache",
                    "%LOCALAPPDATA%\\NVIDIA\\GLCache", "%LOCALAPPDATA%\\AMD\\DxCache"],
            exts: [], pre: [], procs: ["acad.exe"],
            desc: "CAD 3D 视口硬件加速长期积累的着色器编译缓存，清理后按需自动重建",
            note: "活动缓存受显卡驱动锁定自动跳过，旧驱动遗留死缓存可极速释放。"),
        rule!("win_update_download_cache", "Windows 系统更新补丁安装包残留 (需管理员)", System, Deep, false, true, 7,
            paths: ["C:\\Windows\\SoftwareDistribution\\Download"], exts: [], pre: [], procs: [],
            desc: "清理 SoftwareDistribution\\Download 下已安装完毕的历史更新下载包",
            note: "需右键「以管理员身份运行」方可完全清理；仅清理 7 天前下载包，不影响已装补丁。"),
        CleanRule {
            id: "win_recycle_bin".into(),
            name: "C 盘系统回收站".into(),
            category: RuleCategory::System,
            description: "清空 C 盘回收站中已删除的文件以彻底腾出物理磁盘空间".into(),
            risk: RiskLevel::Caution,
            default_checked: false,
            target_kind: RuleTargetKind::RecycleBin,
            volatile_cache: true,
            path_patterns: vec!["C:\\$Recycle.Bin".into()],
            extensions: vec![],
            filename_prefixes: vec![],
            min_age_days: 0,
            protect_processes: vec![],
            safety_note: "清空后不可恢复，因此永不纳入后台自动清理，请确认无误删图纸文档后手动勾选。".into(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protected_exts_strictly_sorted_and_rules_valid() {
        assert!(PROTECTED_EXTS.windows(2).all(|w| w[0] < w[1]), "PROTECTED_EXTS 必须严格按字典序升序排列以保证二分查找正确！");
        let rules = builtin_rules();
        assert!(rules.len() >= 14);
        let recycle = rules.iter().find(|r| r.id == "win_recycle_bin").unwrap();
        assert_eq!(recycle.risk, RiskLevel::Caution);
        assert!(!recycle.default_checked);
    }
}
