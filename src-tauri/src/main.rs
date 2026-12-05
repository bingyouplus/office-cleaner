// 在 Release 构建下隐藏 Windows 控制台黑框
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--silent-clean") {
        // 由 Windows 任务计划程序触发：不加载 WebView2 窗口，纯 Rust 毫秒级静默清理后直接退出
        office_cleaner_lib::run_silent_scheduled_clean();
        return;
    }

    office_cleaner_lib::run();
}
