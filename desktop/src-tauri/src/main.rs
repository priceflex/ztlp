// Prevents an additional console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod hardware_key;
mod ipc;
mod peruser;
mod setup;
mod state;
mod tray;
mod tunnel;

use state::AppState;
use tauri::{Manager, WebviewWindowBuilder};

/// HW-5: install the desktop presence-prompt bridge as the process-wide
/// proto `PresenceCallback` so any agent-side presence challenge emits a
/// `ztlp://presence-prompt` Tauri event the tray/UI can render. Only the
/// FIRST install wins (later installs no-op), matching the proto contract.
///
/// NOTE: The shipped Windows build runs the agent as a separate child process
/// (peruser.rs:844). This registration lives in the desktop process and is
/// NOT visible to the child agent process. The `PresenceRetryHandler` and the
/// automatic 428 retry path are library helpers only in this PR; wiring them
/// into the agent's production client path requires cross-process IPC (the
/// agent would need to forward challenges to the desktop over the control
/// socket). This PR lands the proto-side infrastructure + desktop UI bridge;
/// the end-to-end agent↔desktop challenge flow is a follow-up.
fn install_presence_callback(app: &tauri::App) {
    use std::sync::Arc;
    let bridge = Arc::new(hardware_key::DesktopPresenceCallback::new());
    bridge.set_emitter(app.handle().clone());
    let _ = ztlp_proto::agent::hardware_key::set_presence_callback(bridge);
}

fn main() {
    // Started at logon by the installer's Run entry: stay in the tray.
    let autostart = std::env::args().any(|a| a == "--autostart");
    tauri::Builder::default()
        // A second launch (Start menu while the logon instance runs) just
        // shows the existing window: one app, one agent per user.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.show();
                let _ = w.unminimize();
                let _ = w.set_focus();
            }
        }))
        .plugin(tauri_plugin_shell::init())
        .manage(AppState::default())
        .setup(move |app| {
            // HW-5: bridge agent presence challenges into Tauri events so the
            // tray/UI can show a native touch/PIN prompt.
            install_presence_callback(app);
            // Windows: this app runs the per-user agent (no service).
            peruser::start_background();
            // Ensure the main window is VISIBLE on launch.
            //
            // The window is declared in tauri.conf.json (label "main") but the
            // shipped entrypoint never showed it, so the build was a tray-only
            // shell with no GUI. Two cases:
            //   (a) Tauri auto-created the config window but left it hidden
            //       -> just show + focus it.
            //   (b) It was never created -> build it, then show + focus.
            match app.get_webview_window("main") {
                Some(existing) if autostart => {
                    let _ = existing.hide();
                }
                Some(existing) => {
                    let _ = existing.show();
                    let _ = existing.set_focus();
                    let _ = existing.set_always_on_top(false);
                }
                None => {
                    let window = WebviewWindowBuilder::new(
                        app,
                        "main",
                        tauri::WebviewUrl::App("index.html".into()),
                    )
                    .title("ZTLP")
                    .inner_size(900.0, 700.0)
                    .min_inner_size(720.0, 500.0)
                    .center()
                    .resizable(true)
                    .visible(!autostart)
                    .build()?;
                    if !autostart {
                        let _ = window.show();
                        let _ = window.set_focus();
                    }
                }
            }
            tray::setup_tray(app.handle())?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::connect,
            commands::disconnect,
            commands::get_status,
            commands::get_identity,
            commands::get_attached,
            commands::enroll,
            commands::record_attestation,
            commands::get_services,
            commands::get_config,
            commands::save_config,
            commands::get_traffic_stats,
            hardware_key::hardware_key_status,
            hardware_key::enrollment_key_status,
            hardware_key::enroll_hardware_key,
            hardware_key::request_user_presence,
            hardware_key::presence_cache_status,
            hardware_key::clear_presence_cache,
            setup::setup_status,
            setup::setup_run_ca_init,
            setup::setup_install_service,
            setup::setup_install_ca,
            setup::setup_install_dns,
            setup::setup_test_browse,
            setup::setup_create_identity,
            peruser::platform_info,
            peruser::health_report,
            peruser::repair_machine,
        ])
        .on_window_event(|window, event| {
            // Closing the window keeps ZTLP running in the tray (the agent
            // lives as long as the app); Quit is in the tray menu.
            if peruser::PER_USER_AGENT {
                if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                    let _ = window.hide();
                    api.prevent_close();
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running ZTLP desktop application");
}
