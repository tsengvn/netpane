#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // Handle `--version` / `-V`, `netpane-desktop watchdog --journal <path> [--mock-state-file <path>]`,
    // and `netpane-desktop mcp [--runtime-file <path>]` before initializing
    // Tauri/WebView2/WKWebView so packaged builds are self-contained.
    if let Some(exit_code) = netpane_desktop_lib::try_run_cli_subcommand(std::env::args_os()) {
        std::process::exit(exit_code);
    }
    netpane_desktop_lib::run();
}
